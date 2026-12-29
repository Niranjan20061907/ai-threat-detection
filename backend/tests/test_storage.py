"""Tests for storing alerts in Postgres (Step 15), against a real Postgres."""

import random
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import psycopg
import pytest

from app.core.detection.incidents import IncidentTracker
from app.core.detection.severity import Severity
from app.core.features.event_store import InMemoryEventStore
from app.core.ingestion.parsers import parse_line
from app.core.ingestion.tailer import LogTailer, Position
from app.pipeline import Alert, Pipeline, PipelineConfig
from app.storage.alert_store import AlertStore
from app.storage.database import create_pool, migrate

START = datetime(2026, 12, 1, 10, tzinfo=UTC)
HERE = Position(1, 100, 5, "abc")


@pytest.fixture
async def pool(database_url):
    async with create_pool(database_url) as pool:
        await migrate(pool)
        yield pool


async def rows(pool, sql):
    async with pool.connection() as conn:
        return await (await conn.execute(sql)).fetchall()


def make_alerts(*specs, tracker=None):
    """(id, ip, minute, severity, rules) -> alerts, grouped as the pipeline does it."""
    tracker = tracker or IncidentTracker()
    out = []
    for key, ip, minute, severity, rules in specs:
        when = START + timedelta(minutes=minute)
        entry = replace(parse_line(
            '10.0.0.0 - - [01/Dec/2026:10:00:00 +0000] "GET /a?b=1 HTTP/1.1" 200 1 "-" "UA"'),
            ip=ip, timestamp=when)
        incident, news = tracker.add(ip, when.timestamp(), key, severity, rules)
        out.append(Alert(key, entry, 0.9, severity, rules, {"random_forest": 0.5}, incident, news))
    return out


async def test_migrations_run_once(pool):
    assert await migrate(pool) == []
    assert len(await rows(pool, "SELECT * FROM migrations")) >= 1


async def test_alerts_are_grouped_into_incidents(pool):
    store = AlertStore(pool, "log")
    alerts = make_alerts(("a", "10.0.0.1", 0, Severity.MEDIUM, ("XSS",)),
                         ("b", "10.0.0.1", 5, Severity.HIGH, ("SQL_INJECTION",)),
                         ("c", "10.0.0.2", 6, Severity.MEDIUM, ("XSS",)))
    await store.save(alerts[:1], HERE, {})
    await store.save(alerts[1:], HERE, {})
    first, second = await rows(pool, "SELECT *, severity::text AS s FROM incidents ORDER BY id")
    assert (first["id"], first["alert_count"], first["s"]) == ("a", 2, "HIGH")
    assert first["rules"] == ["SQL_INJECTION", "XSS"]
    assert first["last_seen"] - first["first_seen"] == timedelta(minutes=5)
    assert second["id"] == "c"


async def test_the_same_alert_twice_counts_once(pool):
    store = AlertStore(pool, "log")
    specs = [("a", "10.0.0.1", 0, Severity.HIGH, ("XSS",)),
             ("b", "10.0.0.1", 1, Severity.HIGH, ("XSS",))]
    await store.save(make_alerts(*specs), HERE, {})
    await store.save(make_alerts(*specs), HERE, {})
    # Only the second line again, and nobody remembers that "a" opened the incident:
    await store.save(make_alerts(specs[1]), HERE, {})
    assert [r["alert_count"] for r in await rows(pool, "SELECT * FROM incidents")] == [2]
    assert len(await rows(pool, "SELECT * FROM alerts")) == 2


async def test_alerts_and_position_are_saved_together_or_not_at_all(pool):
    store = AlertStore(pool, "log")
    await store.save([], HERE, {})
    broken = make_alerts(("a", "10.0.0.1", 0, Severity.HIGH, ("XSS",)))
    broken.append(replace(broken[0], id="b", severity="NO SUCH SEVERITY"))
    with pytest.raises(ValueError):
        await store.save(broken, replace(HERE, offset=999), {})
    broken[1] = replace(broken[0], id="b", score="not a number")
    with pytest.raises(psycopg.Error):
        await store.save(broken, replace(HERE, offset=999), {})
    assert await rows(pool, "SELECT * FROM incidents") == []
    assert (await store.load())[0] == HERE


async def test_load_returns_the_position_and_only_open_incidents(pool):
    store = AlertStore(pool, "log")
    assert await store.load() == (None, [])
    await store.save(make_alerts(("old", "10.0.0.1", 0, Severity.HIGH, ("XSS",)),
                                 ("open", "10.0.0.2", 100, Severity.HIGH, ("XSS",)),
                                 ("new", "10.0.0.3", 120, Severity.HIGH, ("XSS",))), HERE, {})
    position, incidents = await store.load()
    assert position == HERE
    assert {i.id for i in incidents} == {"open", "new"}
    assert await AlertStore(pool, "another log").load() == (None, [])


async def test_no_request_an_attacker_writes_can_break_a_save(pool):
    rng = random.Random(5)
    store = AlertStore(pool, "log")
    alerts = []
    for i in range(300):
        raw = bytes(rng.randrange(256) for _ in range(rng.randrange(80)))
        junk = raw.decode("utf-8", "replace")
        alert = make_alerts((f"id{i}", f"ip{junk}" * 3, i, Severity.HIGH, ("XSS",)))[0]
        entry = replace(alert.entry, path=junk + "\x00", query_string=junk, user_agent=junk,
                        referer=junk, status_code=10 ** rng.randrange(30))
        alerts.append(replace(alert, entry=entry))
    await store.save(alerts, HERE, {})
    assert len(await rows(pool, "SELECT * FROM alerts")) == 300


async def test_pipeline_continues_from_the_database_as_one_incident(pool, tmp_path):
    log = tmp_path / "access.log"

    def attack(second):
        return (f'10.0.0.1 - - [01/Dec/2026:10:00:{second:02d} +0000] "GET /?q=%3Cscript%3E{second}'
                ' HTTP/1.1" 200 1 "-" "UA"\n')

    async def run():
        store = AlertStore(pool, str(log))
        position, still_open = await store.load()
        shown = []
        pipeline = Pipeline(LogTailer(log, position=position, from_start=True),
                            InMemoryEventStore(), shown.append,
                            config=PipelineConfig(poll_interval=0.01),
                            save_batch=store.save, open_incidents=still_open)
        await pipeline.run(until_caught_up=True)
        return shown

    log.write_text(attack(1) + attack(2))
    assert [a.news for a in await run()] == [True, False]
    assert await run() == []                                  # nothing new, nothing repeated
    with log.open("a") as f:
        f.write(attack(3))
    assert [a.news for a in await run()] == [False]           # the same incident goes on
    assert [r["alert_count"] for r in await rows(pool, "SELECT * FROM incidents")] == [3]
    detector = (await rows(pool, "SELECT * FROM detectors"))[0]
    assert detector["position"]["offset"] == log.stat().st_size
    assert detector["stats"]["lines"] == 1


async def test_a_quiet_log_still_gives_a_sign_of_life(tmp_path):
    log = tmp_path / "access.log"
    log.touch()
    calls = []

    async def save(alerts, position, stats):
        calls.append(alerts)
        if len(calls) == 4:
            pipeline.stop()

    pipeline = Pipeline(LogTailer(log), InMemoryEventStore(), print, save_batch=save,
                        config=PipelineConfig(poll_interval=0.01, heartbeat=0.02))
    await pipeline.run()
    assert len(calls) >= 4


# ---- command line ---------------------------------------------------------------------------

def test_watch_with_a_database(database_url, sample_log_path, capsys):
    from app.__main__ import main
    args = ["watch", str(sample_log_path), "--once", "--from-start", "--db", database_url]
    assert main(args) == 0
    assert "34 lines" in capsys.readouterr().out
    assert main(args) == 0
    assert "0 lines" in capsys.readouterr().out             # continues where it stopped
    with psycopg.connect(database_url) as conn:
        alerts, incidents = conn.execute(
            "SELECT (SELECT count(*) FROM alerts), (SELECT count(*) FROM incidents)").fetchone()
        assert conn.execute("SELECT sum(alert_count) FROM incidents").fetchone()[0] == alerts
    assert alerts > incidents > 1


def test_database_command_errors(sample_log_path, tmp_path, monkeypatch, capsys):
    from app.__main__ import main
    monkeypatch.delenv("THREAT_DB_URL", raising=False)
    assert main(["serve"]) == 2
    assert main(["watch", str(sample_log_path), "--db", "x", "--state", "y"]) == 2
    assert main(["prune", "--days", "1", "--db", "postgresql://127.0.0.1:1/x"]) == 1
    assert "error: database" in capsys.readouterr().err


def test_user_command(database_url, monkeypatch, capsys):
    from app.__main__ import main
    typed = iter(["long enough password", "something else 123"] + ["short"] * 2
                 + ["long enough password"] * 2)
    monkeypatch.setattr("getpass.getpass", lambda prompt: next(typed))
    assert [main(["user", "ana", "--db", database_url]) for _ in range(3)] == [2, 2, 0]


async def test_an_ipv6_incident_is_a_network_and_its_alerts_keep_the_address(pool):
    alerts = make_alerts(("a", "2001:db8:1:2::1", 0, Severity.HIGH, ("XSS",)),
                         ("b", "2001:db8:1:2::2", 1, Severity.HIGH, ("XSS",)))
    await AlertStore(pool, "log").save(alerts, HERE, {})
    [incident] = await rows(pool, "SELECT ip, alert_count FROM incidents")
    assert incident == {"ip": "2001:db8:1:2::/64", "alert_count": 2}
    assert [r["ip"] for r in await rows(pool, "SELECT ip FROM alerts ORDER BY id")] == [
        "2001:db8:1:2::1", "2001:db8:1:2::2"]
