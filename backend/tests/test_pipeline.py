"""
Tests for the live pipeline (Step 14).

It must give the same answers as reading a finished log, and it must keep
going, or stop loudly, when something around it breaks.
"""

import asyncio
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import fakeredis
import numpy as np
import pytest

from app.__main__ import main
from app.core.detection.fusion import Fusion
from app.core.detection.incidents import IncidentTracker
from app.core.detection.rules import RuleEngine
from app.core.detection.severity import Severity
from app.core.features.aggregator import WindowAggregator
from app.core.features.event_store import InMemoryEventStore, RedisEventStore
from app.core.ingestion.parsers import parse_line
from app.core.ingestion.tailer import LogTailer
from app.pipeline import Pipeline, PipelineConfig

BACKEND = Path(__file__).resolve().parents[1]
FAST = PipelineConfig(poll_interval=0.01, max_wait=0.01, save_interval=0)
ONE_BY_ONE = PipelineConfig(batch_size=1, poll_interval=0.01, save_interval=0)


def line(ip="198.51.100.7", second=0, uri="/", status=200, method="GET"):
    return (f'{ip} - - [01/Dec/2026:10:{second // 60:02d}:{second % 60:02d} +0000] '
            f'"{method} {uri} HTTP/1.1" {status} 10 "-" "Mozilla/5.0"\n')


SQLI = "/p?id=1%27%20UNION%20SELECT%20password%20FROM%20users--"


class FakeEngine:
    """The forest says `p` for every request; the fusion is the real one."""

    def __init__(self, p=0.99, error=None):
        self.p, self.error, self.batches = p, error, []
        self.fusion = Fusion(("random_forest", "rules"), (2.0, 2.0), -0.5,
                             {"random_forest": 0.5})

    def score(self, rows, rule_scores, models_alert_alone):
        if self.error:
            raise self.error
        self.batches.append(len(rows))
        p = np.full(len(rows), self.p)
        scores = {n: p for n in ("random_forest", "autoencoder", "isolation_forest")}
        return SimpleNamespace(**scores), self.fusion.verdict(scores, rule_scores,
                                                              models_alert_alone)


def build(log, alerts, store=None, config=FAST, **kwargs):
    tailer = kwargs.pop("tailer", None) or LogTailer(log, from_start=True, rotate_wait=0.05)
    return Pipeline(tailer, store or InMemoryEventStore(), alerts.append, config=config,
                    **kwargs)


@pytest.fixture
def log(tmp_path):
    path = tmp_path / "access.log"
    path.touch()
    return path


# ---- same answers as a finished log ------------------------------------------------

async def test_same_verdicts_as_scoring_the_file_line_by_line(sample_log_path):
    expected = []
    aggregator, rules = WindowAggregator(InMemoryEventStore()), RuleEngine()
    for text in sample_log_path.read_text(encoding="utf-8").splitlines():
        if (entry := parse_line(text)) is not None:
            result = rules.score(entry, await aggregator.observe(entry))
            if result.severity != Severity.LOW:
                expected.append((entry.raw_line, result.score))
    alerts = []
    stats = await build(sample_log_path, alerts).run(until_caught_up=True)
    assert [(a.entry.raw_line, a.score) for a in alerts] == expected
    assert (stats.lines, stats.malformed, stats.failed) == (34, 2, 0)


@pytest.mark.parametrize("queue_size, batch_size", [(1, 1), (2, 64), (1000, 7)])
async def test_order_and_completeness_do_not_depend_on_the_sizes(log, queue_size, batch_size):
    log.write_text("".join(line(ip=f"10.0.{i // 250}.{i % 250}", uri=f"{SQLI}{i}")
                           for i in range(500)))
    alerts, engine = [], FakeEngine()
    config = PipelineConfig(queue_size, batch_size, max_wait=0.01)
    stats = await build(log, alerts, engine=engine, config=config).run(until_caught_up=True)
    assert [a.entry.query_string.rsplit("--", 1)[1] for a in alerts] == [
        str(i) for i in range(500)]
    assert max(engine.batches) <= batch_size
    assert stats.max_queued <= queue_size


async def test_a_slow_stage_holds_the_reader_back(log):
    log.write_text(line() * 5000)

    class SlowEngine(FakeEngine):
        def score(self, *args):
            time.sleep(0.02)
            return super().score(*args)

    tailer = LogTailer(log, from_start=True)
    config = PipelineConfig(queue_size=20, batch_size=10, poll_interval=0.01)
    pipeline = build(log, [], engine=SlowEngine(), tailer=tailer, config=config)
    task = asyncio.create_task(pipeline.run())
    await asyncio.sleep(0.2)
    # Three queues, a few batches in hand: far less than the 5,000 lines waiting on disk.
    assert 0 < tailer.position().offset < 300 * len(line())
    pipeline.stop()
    await task


# ---- what the models may do --------------------------------------------------------

async def test_models_do_not_alert_alone_but_raise_a_flagged_request(log):
    log.write_text(line(ip="10.0.0.1") + line(ip="10.0.0.2", uri="/a%2527"))  # double encoding
    alerts = []
    await build(log, alerts, engine=FakeEngine(0.99)).run(until_caught_up=True)
    assert [(a.entry.ip, a.rules) for a in alerts] == [("10.0.0.2", ("DOUBLE_ENCODING",))]
    assert alerts[0].model_scores["random_forest"] == 0.99
    alerts.clear()
    trusting = PipelineConfig(poll_interval=0.01, models_alert_alone=True)
    await build(log, alerts, engine=FakeEngine(0.99), config=trusting).run(until_caught_up=True)
    assert len(alerts) == 2


# ---- things that break ---------------------------------------------------------------

@pytest.mark.parametrize("engine", [FakeEngine(error=RuntimeError("boom")),
                                    FakeEngine(p=float("nan"))])
async def test_broken_models_leave_the_rules(log, engine):
    log.write_text(line(uri=SQLI))
    alerts = []
    stats = await build(log, alerts, engine=engine).run(until_caught_up=True)
    assert [a.rules for a in alerts] == [("SQL_INJECTION",)]
    assert stats.without_models == 1


async def test_unreachable_redis_leaves_the_signatures(log):
    class Down:
        async def record_and_fetch(self, ip, event):
            raise ConnectionError("no redis")

    log.write_text(line(uri=SQLI) + line())
    alerts = []
    stats = await build(log, alerts, store=Down(), engine=FakeEngine()).run(until_caught_up=True)
    assert len(alerts) == 1
    assert stats.without_history == 2


async def test_one_poisonous_line_does_not_stop_detection(log, monkeypatch):
    import app.pipeline as module
    real = module.parse_line
    monkeypatch.setattr(module, "parse_line",
                        lambda text: 1 / 0 if "poison" in text else real(text))
    log.write_text(line(uri="/poison") + line(uri=SQLI))
    alerts = []
    stats = await build(log, alerts).run(until_caught_up=True)
    assert len(alerts) == 1
    assert stats.failed == 1
    assert "ZeroDivisionError" in stats.last_error


async def test_failing_to_write_alerts_stops_and_does_not_save_the_position(log):
    log.write_text(line() + line(uri=SQLI))
    saved = []

    def full_disk(alert):
        raise OSError("disk full")

    pipeline = Pipeline(LogTailer(log, from_start=True), InMemoryEventStore(), full_disk,
                        save_position=saved.append, config=ONE_BY_ONE)
    with pytest.raises(ExceptionGroup):
        await asyncio.wait_for(pipeline.run(until_caught_up=True), 5)
    assert max(p.offset for p in saved) == len(line())       # not past the lost alert


# ---- live ------------------------------------------------------------------------------

async def test_alert_arrives_while_the_log_is_being_written_and_across_a_rotation(log):
    alerts = []
    pipeline = build(log, alerts, tailer=LogTailer(log, rotate_wait=0.05))
    task = asyncio.create_task(pipeline.run())
    await asyncio.sleep(0.05)

    async def attack_and_wait(ip, count):
        with log.open("a") as f:
            f.write(line(ip=ip, uri=SQLI))
        async with asyncio.timeout(5):
            while len(alerts) < count:
                await asyncio.sleep(0.01)

    await attack_and_wait("10.0.0.1", 1)
    log.rename(log.with_name("access.log.1"))
    log.touch()
    await attack_and_wait("10.0.0.2", 2)
    pipeline.stop()
    stats = await asyncio.wait_for(task, 5)
    assert [a.entry.ip for a in alerts] == ["10.0.0.1", "10.0.0.2"]
    assert stats.lines == 2


async def test_crash_and_restart_loses_nothing_and_counts_nothing_twice(log):
    """Killed after an old saved position: lines repeat, ids and window counts don't."""
    failures = [line(second=i, uri="/login", status=401, method="POST") for i in range(3)]
    log.write_text("".join(failures))
    store = RedisEventStore(fakeredis.FakeAsyncRedis(decode_responses=True))
    saved, before, after = [], [], []
    await build(log, before, store=store, save_position=saved.append,
                config=ONE_BY_ONE).run(until_caught_up=True)

    # The position saved last is lost; only the one after line 1 is on disk.
    after_line_1 = next(p for p in saved if p.offset == len(failures[0]))
    tailer = LogTailer(log, position=after_line_1)
    stats = await build(log, after, store=store, tailer=tailer).run(until_caught_up=True)
    assert stats.lines == 2                               # lines 2 and 3 again
    assert len(await store._redis.zrange("window:ip:198.51.100.7", 0, -1)) == 3


# ---- incidents ---------------------------------------------------------------------------

def test_incidents_group_by_client_and_time():
    t = IncidentTracker()
    first, news = t.add("a", 0, "1", Severity.MEDIUM, ("X",))
    assert news
    same, news = t.add("a", 1800, "2", Severity.MEDIUM, ("Y",))
    assert same is first and not news and same.rules == {"X", "Y"} and same.alerts == 2
    _, news = t.add("a", 1801, "3", Severity.HIGH, ("X",))
    assert news                                           # got worse
    _, news = t.add("a", 1802, "4", Severity.MEDIUM, ("X",))
    assert not news
    other, news = t.add("b", 1802, "5", Severity.MEDIUM, ("X",))
    assert news and other.id == "5"
    again, news = t.add("a", 1802 + 1801, "6", Severity.MEDIUM, ("X",))
    assert news and again.id == "6"
    assert t.opened == 3


def test_closed_incidents_are_forgotten():
    t = IncidentTracker()
    for i in range(100):
        t.add(f"10.0.0.{i}", i, str(i), Severity.HIGH, ())
    t.add("z", 10_000, "z", Severity.HIGH, ())
    assert list(t._open) == ["z"]


# ---- command line --------------------------------------------------------------------------

def test_watch_once_writes_alerts_and_continues_from_its_state(log, tmp_path, capsys):
    log.write_text(line(uri=SQLI) + line(uri=SQLI) + line())
    out, state = tmp_path / "alerts.jsonl", tmp_path / "state.json"
    args = ["watch", str(log), "--once", "--from-start", "--state", str(state),
            "--alerts", str(out)]
    assert main(args) == 0
    shown = capsys.readouterr().out
    assert "3 lines" in shown and "2 alerts in 1 incidents" in shown
    assert shown.count("SQL_INJECTION") == 1              # one incident, shown once
    alerts = [json.loads(x) for x in out.read_text().splitlines()]
    assert len(alerts) == 2                               # but every alert is in the file
    assert alerts[0]["incident"] == alerts[1]["incident"] == alerts[0]["id"]

    with log.open("a") as f:
        f.write(line(ip="10.9.9.9", uri=SQLI))
    assert main(args) == 0
    assert "1 lines" in capsys.readouterr().out
    assert len(out.read_text().splitlines()) == 3


def test_alerts_after_a_torn_last_line_start_on_a_new_line(log, tmp_path):
    log.write_text(line(uri=SQLI))
    out = tmp_path / "alerts.jsonl"
    out.write_text('{"id": "cut off by a power fai')
    assert main(["watch", str(log), "--once", "--from-start", "--alerts", str(out)]) == 0
    assert json.loads(out.read_text().splitlines()[1])["rules"] == ["SQL_INJECTION"]


def test_watch_refuses_a_broken_state_file(log, tmp_path, capsys):
    (tmp_path / "s.json").write_text("{}")
    assert main(["watch", str(log), "--state", str(tmp_path / "s.json")]) == 2
    assert "error: --state" in capsys.readouterr().err


def test_terminal_never_gets_control_codes_from_a_request(log, capsys):
    log.write_text(line(uri=SQLI + "\x1b[2J"))
    main(["watch", str(log), "--once", "--from-start"])
    out = capsys.readouterr().out
    assert "SQL_INJECTION" in out and "\x1b" not in out


@pytest.mark.parametrize("sig", [signal.SIGTERM, signal.SIGKILL])
def test_killed_process_continues_without_losing_an_alert(log, tmp_path, sig):
    out, state = tmp_path / "alerts.jsonl", tmp_path / "state.json"
    command = [sys.executable, "-m", "app", "watch", str(log), "--from-start",
               "--state", str(state), "--alerts", str(out)]
    n = 6000
    log.write_text("".join(line(ip=f"10.1.{i // 250}.{i % 250}", uri=f"{SQLI}{i}")
                           for i in range(n)))
    process = subprocess.Popen(command, cwd=BACKEND, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL)
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline and not (out.exists() and out.stat().st_size > 50_000):
        time.sleep(0.005)
    os.kill(process.pid, sig)
    process.wait(20)
    first = out.read_text().count("\n")
    assert 0 < first < n                                  # really stopped in the middle

    subprocess.run([*command, "--once"], cwd=BACKEND, check=True, capture_output=True)
    ids = [json.loads(x)["id"] for x in out.read_text().splitlines()]
    assert len(set(ids)) == n
    if sig == signal.SIGTERM:                             # asked nicely: not even a repeat
        assert len(ids) == n
