"""
The live pipeline: a growing log file in, alerts out.

    read ──queue──▶ analyse ──queue──▶ score ──queue──▶ emit
    tailer          parse, windows,    ML models,       alerts, incidents,
                    rules              in batches       saved position

Each stage is one task, so requests stay in log order (the per-IP windows
need that). The rules that keep it safe to leave running:

  * Queues are BOUNDED. When a stage can't keep up, the ones before it wait,
    all the way back to the tailer. The backlog then sits in the log file on
    disk, not in memory, and nothing is dropped.
  * The position is saved only AFTER a line's alert was written. A crash
    repeats a few lines, it never skips one. Repeated lines keep their id, so
    alerts can be recognised as duplicates, and Redis doesn't count them twice.
    With a database, alerts and position are saved in one transaction and
    nothing repeats at all.
  * One bad line, a broken model or an unreachable Redis lowers the quality
    of a verdict (counted in Stats); it doesn't stop detection. Failing to
    WRITE alerts does stop it: carrying on would lose them silently.
"""

import asyncio
import contextlib
import math
import time
from collections import deque
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass, field

from redis.exceptions import RedisError

from app.core.detection.incidents import Incident, IncidentTracker
from app.core.detection.inference import InferenceEngine
from app.core.detection.rules import RuleEngine, RuleResult
from app.core.detection.severity import Severity
from app.core.detection.site_profile import SiteProfile
from app.core.features.aggregator import WindowAggregator
from app.core.features.encoder import encode
from app.core.features.event_store import EventStore
from app.core.features.extractor import extract_request_features
from app.core.ingestion.client_ip import NO_TRUSTED_PROXIES, TrustedProxies, resolve_client
from app.core.ingestion.parsers import ParsedLogEntry, parse_line
from app.core.ingestion.tailer import LogLine, LogTailer, Position


@dataclass(frozen=True)
class PipelineConfig:
    queue_size: int = 1000        # lines waiting between two stages
    batch_size: int = 64          # most requests per model call
    max_wait: float = 0.05        # seconds a request may wait for its batch to fill
    poll_interval: float = 0.25   # seconds between looks at a quiet log
    save_interval: float = 1.0    # seconds between saved positions
    heartbeat: float = 5.0        # seconds between signs of life when nothing happens
    # The forest was trained on a simulated site. On a real one it may raise
    # a request some rule flagged, but not alert by itself (Step 13).
    models_alert_alone: bool = False


@dataclass
class Stats:
    lines: int = 0
    malformed: int = 0
    failed: int = 0               # lines that raised an unexpected error
    alerts: int = 0
    batches: int = 0
    without_history: int = 0      # scored without behaviour: the store was unreachable
    without_models: int = 0       # scored by rules only: the models failed
    max_queued: int = 0
    last_error: str = ""
    # Seconds from reading a line to having judged it, for the latest requests.
    latencies: deque[float] = field(default_factory=lambda: deque(maxlen=100_000))

    def to_dict(self) -> dict:
        """What the dashboard shows about the detector's health."""
        return {"lines": self.lines, "malformed": self.malformed, "failed": self.failed,
                "alerts": self.alerts, "without_history": self.without_history,
                "without_models": self.without_models}

    def latency(self, share: float) -> float:
        """e.g. latency(0.99): 99% of requests were judged within this many seconds."""
        if not self.latencies:
            return 0.0
        ranked = sorted(self.latencies)
        return ranked[min(int(share * len(ranked)), len(ranked) - 1)]


@dataclass(slots=True)
class _Work:
    """One line on its way through the stages. entry=None: nothing to judge."""

    line: LogLine
    read_at: float
    entry: ParsedLogEntry | None = None
    rules: RuleResult | None = None
    vector: tuple[float, ...] | None = None
    score: float = 0.0
    severity: Severity = Severity.LOW
    model_scores: dict[str, float] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class Alert:
    id: str
    entry: ParsedLogEntry
    score: float
    severity: Severity
    rules: tuple[str, ...]
    model_scores: dict[str, float]
    incident: Incident
    news: bool                    # first of its incident, or worse than before

    def to_dict(self) -> dict:
        e = self.entry
        return {"id": self.id, "incident": self.incident.id,
                "time": e.timestamp.isoformat(), "ip": e.ip,
                "severity": str(self.severity), "score": round(self.score, 4),
                "rules": list(self.rules),
                "models": {k: round(v, 4) for k, v in self.model_scores.items()},
                "method": e.method, "path": e.path, "query": e.query_string,
                "status": e.status_code, "user_agent": e.user_agent}


_END = None     # goes through the queues after the last line
_Queue = asyncio.Queue[_Work | None]
# Stores a batch of alerts and the position after them, together (AlertStore.save).
SaveBatch = Callable[[list[Alert], Position | None, dict], Awaitable[None]]


class Pipeline:
    def __init__(self, tailer: LogTailer, store: EventStore,
                 on_alert: Callable[[Alert], None],
                 engine: InferenceEngine | None = None,
                 profile: SiteProfile | None = None,
                 trusted: TrustedProxies = NO_TRUSTED_PROXIES,
                 save_position: Callable[[Position], None] | None = None,
                 config: PipelineConfig = PipelineConfig(),
                 save_batch: SaveBatch | None = None,
                 open_incidents: Iterable[Incident] = ()) -> None:
        self._tailer = tailer
        self._aggregator = WindowAggregator(store, profile.asset_prefixes if profile else ())
        self._rules = RuleEngine(profile=profile)
        self._engine = engine
        self._trusted = trusted
        self._on_alert = on_alert
        self._save_position = save_position
        self._save_batch = save_batch
        self._config = config
        self._stopping = asyncio.Event()
        self.incidents = IncidentTracker()
        self.incidents.restore(open_incidents)
        self.stats = Stats()

    def stop(self) -> None:
        """Finish the lines already read, save the position, then return from run()."""
        self._stopping.set()

    @property
    def stopping(self) -> bool:
        return self._stopping.is_set()

    async def run(self, until_caught_up: bool = False) -> Stats:
        size = self._config.queue_size
        parsed, judged, done = _Queue(size), _Queue(size), _Queue(size)
        await self._save([], self._tailer.position())
        async with asyncio.TaskGroup() as tasks:    # one stage fails -> all stop
            tasks.create_task(self._read(parsed, until_caught_up))
            tasks.create_task(self._analyse(parsed, judged))
            tasks.create_task(self._score(judged, done))
            tasks.create_task(self._emit(done))
        return self.stats

    # ---- stage 1 ---------------------------------------------------------------

    async def _read(self, out: _Queue, until_caught_up: bool) -> None:
        while not self._stopping.is_set():
            lines = self._tailer.read(self._config.batch_size)
            now = time.perf_counter()
            for line in lines:
                await out.put(_Work(line, now))
            self.stats.max_queued = max(self.stats.max_queued, out.qsize())
            if lines:
                await asyncio.sleep(0)          # let the other stages run
                continue
            if until_caught_up and self._tailer.caught_up():
                break
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(self._stopping.wait(), self._config.poll_interval)
        await out.put(_END)

    # ---- stage 2 ---------------------------------------------------------------

    async def _analyse(self, inbox: _Queue, out: _Queue) -> None:
        while (work := await inbox.get()) is not _END:
            self.stats.lines += 1
            try:
                await self._analyse_one(work)
            except Exception as exc:
                # An attacker chooses what's in a line. If one could stop the
                # detector, that would be the first line of every attack.
                self.stats.failed += 1
                self.stats.last_error = f"{type(exc).__name__}: {exc}"
                work.entry = None
            await out.put(work)
        await out.put(_END)

    async def _analyse_one(self, work: _Work) -> None:
        entry = parse_line(work.line.text)
        if entry is None:
            self.stats.malformed += 1
            return
        entry = resolve_client(entry, self._trusted)
        try:
            behaviour = await self._aggregator.observe(entry, request_id=work.line.id)
        except (RedisError, OSError) as exc:
            behaviour = None                    # signatures still work without history
            self.stats.without_history += 1
            self.stats.last_error = f"{type(exc).__name__}: {exc}"
        work.rules = self._rules.score(entry, behaviour=behaviour)
        work.score, work.severity = work.rules.score, work.rules.severity
        if self._engine is not None and behaviour is not None:
            work.vector = encode(extract_request_features(entry), behaviour)
        work.entry = entry

    # ---- stage 3 ---------------------------------------------------------------

    async def _next_batch(self, inbox: _Queue) -> tuple[list[_Work], bool]:
        """Wait for one item, then take what arrives within max_wait. True = that was all."""
        first = await inbox.get()
        if first is _END:
            return [], True
        batch = [first]
        loop = asyncio.get_running_loop()
        deadline = loop.time() + self._config.max_wait
        while len(batch) < self._config.batch_size:
            if not inbox.empty():
                work = inbox.get_nowait()
            elif self._engine is None:
                break                           # nothing to gain from waiting
            else:
                try:
                    async with asyncio.timeout_at(deadline):
                        work = await inbox.get()
                except TimeoutError:
                    break
            if work is _END:
                return batch, True
            batch.append(work)
        return batch, False

    async def _score(self, inbox: _Queue, out: _Queue) -> None:
        last = False
        while not last:
            batch, last = await self._next_batch(inbox)
            rows = [w for w in batch if w.vector is not None]
            if rows:
                self.stats.batches += 1
                try:
                    # In a thread: onnxruntime releases the GIL, so reading and
                    # parsing go on while the models run.
                    await asyncio.to_thread(self._run_models, rows)
                except Exception as exc:        # keep the rule scores
                    self.stats.without_models += len(rows)
                    self.stats.last_error = f"{type(exc).__name__}: {exc}"
            for work in batch:
                await out.put(work)
        await out.put(_END)

    def _run_models(self, rows: list[_Work]) -> None:
        assert self._engine is not None
        scores, verdict = self._engine.score(
            [w.vector for w in rows], [w.rules.score for w in rows],
            self._config.models_alert_alone)
        names = ("random_forest", "autoencoder", "isolation_forest")
        columns = [getattr(scores, name).tolist() for name in names]
        for i, work in enumerate(rows):
            if verdict is not None and not math.isfinite(verdict.score[i]):
                self.stats.without_models += 1  # NaN compares as "not an attack"
                self.stats.last_error = "a model returned a score that isn't a number"
                continue
            work.model_scores = {name: c[i] for name, c in zip(names, columns, strict=True)}
            if verdict is not None:             # None: models from before the fusion
                work.score, work.severity = float(verdict.score[i]), verdict.severity[i]

    # ---- stage 4 ---------------------------------------------------------------

    async def _emit(self, inbox: _Queue) -> None:
        position = self._tailer.position()
        saved_at = time.perf_counter()
        last = False
        while not last:
            batch: list[_Work] = []
            try:                                # an idle log still gives a sign of life
                async with asyncio.timeout(self._config.heartbeat):
                    work = await inbox.get()
                while work is not _END:         # take along what's already waiting
                    batch.append(work)
                    if inbox.empty() or len(batch) >= self._config.batch_size:
                        break
                    work = inbox.get_nowait()
                last = work is _END
            except TimeoutError:
                pass
            now = time.perf_counter()
            self.stats.latencies.extend(now - w.read_at for w in batch)
            alerts = [self._alert(w) for w in batch
                      if w.entry is not None and w.severity != Severity.LOW]
            if batch:
                position = batch[-1].line.position()
            if alerts or last or not batch or now - saved_at >= self._config.save_interval:
                await self._save(alerts, position)
                saved_at = now

    async def _save(self, alerts: list[Alert], position: Position | None) -> None:
        """Alerts first, position last: see the top of this file."""
        if self._save_batch is not None:
            await self._save_batch(alerts, position, self.stats.to_dict())
        for alert in alerts:
            self._on_alert(alert)
        if self._save_position is not None and position is not None:
            self._save_position(position)

    def _alert(self, work: _Work) -> Alert:
        entry, result = work.entry, work.rules
        assert entry is not None and result is not None
        rules = tuple(m.rule for m in result.matches)
        incident, news = self.incidents.add(entry.ip, entry.timestamp.timestamp(),
                                            work.line.id, work.severity, rules)
        self.stats.alerts += 1
        return Alert(work.line.id, entry, work.score, work.severity, rules,
                     work.model_scores, incident, news)
