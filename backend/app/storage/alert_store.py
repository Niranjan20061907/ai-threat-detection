"""
Where the live pipeline writes: alerts, their incidents and its position.

    store = AlertStore(pool, source="/var/log/nginx/access.log")
    position, open_incidents = await store.load()
    await store.save(alerts, position, stats)

One save is one transaction. Either the alerts AND the position after them
are stored, or neither is. So after a crash the pipeline continues exactly
where the database is. Alerts that are already there (the same log read a
second time) are left out, and don't count towards their incident again.
"""

import asyncio
import sys
from collections.abc import Callable, Sequence
from typing import TYPE_CHECKING

from psycopg import AsyncConnection, OperationalError
from psycopg.types.json import Jsonb
from psycopg_pool import AsyncConnectionPool

from app.core.detection.incidents import INCIDENT_GAP_SECONDS, Incident
from app.core.detection.severity import Severity
from app.core.ingestion.tailer import Position

if TYPE_CHECKING:
    from app.pipeline import Alert

CHANNEL = "incidents"           # NOTIFY channel the API listens on
_MAX_IP = 64


def _text(value: str) -> str:
    """Postgres can't store NUL in text. An attacker's NUL must not stop the detector."""
    return value.replace("\x00", "\N{REPLACEMENT CHARACTER}")


class AlertStore:
    def __init__(self, pool: AsyncConnectionPool, source: str) -> None:
        self._pool = pool
        self._source = source

    async def load(self) -> tuple[Position | None, list[Incident]]:
        """Where to continue, and the incidents that were still open there."""
        async with self._pool.connection() as conn:
            row = await (await conn.execute(
                "SELECT position FROM detectors WHERE source = %s", (self._source,))).fetchone()
            if row is None:
                return None, []
            rows = await (await conn.execute(
                """SELECT DISTINCT ON (ip) id, ip, last_seen, severity::text AS severity,
                          alert_count, rules
                   FROM incidents
                   WHERE source = %(source)s AND last_seen >= (
                       SELECT max(last_seen) FROM incidents WHERE source = %(source)s
                   ) - make_interval(secs => %(gap)s)
                   ORDER BY ip, last_seen DESC""",
                {"source": self._source, "gap": INCIDENT_GAP_SECONDS})).fetchall()
        return Position.from_dict(row["position"]), [
            Incident(r["id"], r["ip"], r["last_seen"].timestamp(), Severity(r["severity"]),
                     r["alert_count"], set(r["rules"])) for r in rows]

    async def save(self, alerts: Sequence["Alert"], position: Position | None,
                   stats: dict) -> None:
        async with self._pool.connection() as conn:
            if alerts:
                await self._insert(conn, alerts)
            if position is not None:
                await conn.execute(
                    """INSERT INTO detectors (source, position, stats) VALUES (%s, %s, %s)
                       ON CONFLICT (source) DO UPDATE SET position = excluded.position,
                           stats = excluded.stats, updated_at = now()""",
                    (self._source, Jsonb(position.to_dict()), Jsonb(stats)))

    async def _insert(self, conn: AsyncConnection, alerts: Sequence["Alert"]) -> None:
        known = {r["id"] for r in await (await conn.execute(
            "SELECT id FROM alerts WHERE id = ANY(%s)", ([a.id for a in alerts],))).fetchall()}
        new = {a.id: a for a in alerts if a.id not in known}
        groups: dict[str, list[Alert]] = {}
        for alert in new.values():
            groups.setdefault(alert.incident.id, []).append(alert)
        if not groups:
            return

        async with conn.cursor() as cur:
            # In id order, so two detectors can't each wait for the other's row.
            await cur.executemany(
                """INSERT INTO incidents AS i (id, source, ip, first_seen, last_seen, severity,
                                               alert_count, rules)
                   VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                   ON CONFLICT (id) DO UPDATE SET
                       first_seen = least(i.first_seen, excluded.first_seen),
                       last_seen = greatest(i.last_seen, excluded.last_seen),
                       severity = greatest(i.severity, excluded.severity),
                       alert_count = i.alert_count + excluded.alert_count,
                       rules = ARRAY(SELECT DISTINCT unnest(i.rules || excluded.rules)
                                     ORDER BY 1)""",
                [self._incident_row(key, groups[key]) for key in sorted(groups)])
            await cur.executemany(
                """INSERT INTO alerts (id, incident_id, time, severity, score, rules, models,
                                       method, path, query, status, referer, user_agent, ip)
                   VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
                [_alert_row(a) for a in new.values()])
        # Delivered on commit, so nobody hears of an incident that was rolled back.
        await conn.execute("SELECT pg_notify(%s, id) FROM unnest(%s::text[]) AS id",
                           (CHANNEL, sorted(groups)))

    def _incident_row(self, key: str, alerts: list["Alert"]) -> tuple:
        times = [a.entry.timestamp for a in alerts]
        order = list(Severity)
        return (key, self._source, _text(alerts[0].incident.ip)[:_MAX_IP], min(times), max(times),
                str(max((a.severity for a in alerts), key=order.index)), len(alerts),
                sorted({r for a in alerts for r in a.rules}))


class PatientStore:
    """
    AlertStore.save, but waits while the database is away instead of failing.
    Nothing is lost meanwhile: the pipeline's queues fill up, it stops
    reading, and the backlog stays in the log file.
    """

    def __init__(self, store: AlertStore, stopping: Callable[[], bool],
                 longest_wait: float = 10.0, first_wait: float = 0.5) -> None:
        self._store = store
        self._stopping = stopping
        self._longest_wait = longest_wait
        self._first_wait = first_wait

    async def save(self, alerts: Sequence["Alert"], position: Position | None,
                   stats: dict) -> None:
        wait = self._first_wait
        while True:
            try:
                await self._store.save(alerts, position, stats)
            except OperationalError as exc:
                if self._stopping():            # asked to stop: the next start continues here
                    raise
                print(f"warning: can't save to the database, trying again: {exc}",
                      file=sys.stderr)
                await asyncio.sleep(wait)
                wait = min(wait * 2, self._longest_wait)
            else:
                return


def _alert_row(a: "Alert") -> tuple:
    e = a.entry
    return (a.id, a.incident.id, e.timestamp, str(a.severity), a.score, list(a.rules),
            Jsonb({k: round(v, 6) for k, v in a.model_scores.items()}), e.method,
            _text(e.path), _text(e.query_string),
            e.status_code if 0 <= e.status_code <= 999 else 0,
            _text(e.referer), _text(e.user_agent), _text(e.ip)[:_MAX_IP])
