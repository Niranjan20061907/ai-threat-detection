"""Tests for the API (Step 15): who gets in, what they see, and live updates."""

import asyncio
import re
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from app.core.detection import rules as rules_module
from app.core.detection.severity import Severity
from app.storage import queries, users
from app.storage.alert_store import AlertStore, PatientStore
from app.storage.database import create_pool, migrate
from app.web.live import _BACKLOG, RELOAD, LiveUpdates
from app.web.server import STATIC, create_app
from tests.test_storage import HERE, make_alerts

PASSWORD = "correct horse battery"      # only for the throwaway test database
SPECS = (("a1", "10.0.0.1", 0, Severity.MEDIUM, ("XSS",)),
         ("a2", "10.0.0.1", 1, Severity.HIGH, ("SQL_INJECTION", "XSS")),
         ("b1", "10.0.0.2", 90, Severity.MEDIUM, ("BRUTE_FORCE",)))


def in_database(url, work):
    async def run():
        async with create_pool(url) as pool:
            await migrate(pool)
            return await work(pool)
    return asyncio.run(run())


def save(url, *specs):
    in_database(url, lambda pool: AlertStore(pool, "log").save(make_alerts(*specs), HERE,
                                                               {"lines": 7}))


@pytest.fixture
def anonymous(database_url):
    in_database(database_url, lambda pool: users.set_password(pool, "ana", PASSWORD))
    save(database_url, *SPECS)
    with TestClient(create_app(database_url)) as client:
        yield client


@pytest.fixture
def client(anonymous):
    assert anonymous.post("/api/login", json={"name": "ana", "password": PASSWORD}
                          ).status_code == 200
    return anonymous


# ---- who gets in ---------------------------------------------------------------------

@pytest.mark.parametrize("path", ["/api/me", "/api/overview", "/api/incidents",
                                  "/api/incidents/a1"])
def test_nothing_without_a_login(anonymous, path):
    assert anonymous.get(path).status_code == 401
    assert anonymous.post("/api/incidents/a1/review", json={"verdict": "real"}).status_code == 401
    with pytest.raises(WebSocketDisconnect), anonymous.websocket_connect("/api/live"):
        pass


def test_health_needs_no_login_and_says_nothing_else(anonymous):
    response = anonymous.get("/api/health")
    assert (response.status_code, response.json()) == (200, {"ok": True})


def test_wrong_logins_are_refused_and_then_blocked(anonymous):
    for name, password in [("ana", "wrong"), ("nobody", PASSWORD), ("a\x00", "x")] + [
            ("ana", "wrong")] * 7:
        assert anonymous.post("/api/login", json={"name": name, "password": password}
                              ).status_code == 401
    right = anonymous.post("/api/login", json={"name": "ana", "password": PASSWORD})
    assert right.status_code == 429


def test_session_cookie_is_protected_and_ends_with_the_logout(client):
    cookie = client.post("/api/login", json={"name": "ana", "password": PASSWORD}
                         ).headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie
    token = client.cookies["session"]
    assert client.get("/api/me").json() == {"name": "ana"}
    client.post("/api/logout")
    client.cookies.set("session", token)                # someone kept a copy
    assert client.get("/api/me").status_code == 401


def test_a_new_password_ends_old_sessions(client, database_url):
    in_database(database_url, lambda pool: users.set_password(pool, "ana", PASSWORD + "2"))
    assert client.get("/api/me").status_code == 401


def test_the_database_holds_neither_passwords_nor_tokens(client, database_url):
    async def everything(pool):
        async with pool.connection() as conn:
            return [await (await conn.execute(f"SELECT * FROM {t}")).fetchall()
                    for t in ("users", "sessions")]
    stored = str(in_database(database_url, everything))
    assert PASSWORD not in stored and client.cookies["session"] not in stored


def test_short_passwords_are_refused():
    with pytest.raises(ValueError):
        users.hash_password("short")


def test_other_sites_cannot_use_our_session(client):
    evil = {"origin": "https://evil.example"}
    assert client.post("/api/incidents/a1/review", json={"verdict": "false"}, headers=evil
                       ).status_code == 403
    with pytest.raises(WebSocketDisconnect), client.websocket_connect("/api/live", headers=evil):
        pass
    ours = {"origin": "http://testserver"}
    assert client.post("/api/incidents/a1/review", json={"verdict": "real"}, headers=ours
                       ).status_code == 200


def test_security_headers(client):
    for path in ("/", "/api/me", "/api/incidents/nope"):
        headers = client.get(path).headers
        assert "script-src 'self'" in headers["content-security-policy"]
        assert "unsafe" not in headers["content-security-policy"]
        assert headers["x-content-type-options"] == "nosniff"
    assert client.get("/api/me").headers["cache-control"] == "no-store"
    assert client.get("/docs").status_code == 404


# ---- what they see ---------------------------------------------------------------------

@pytest.mark.parametrize("query, expected", [
    ("", ["b1", "a1"]), ("?sort=severity", ["a1", "b1"]), ("?severity=HIGH", ["a1"]),
    ("?rule=BRUTE_FORCE", ["b1"]), ("?ip=10.0.0.1", ["a1"]), ("?review=open", ["b1", "a1"]),
    ("?review=real", []), ("?offset=1", ["a1"]), ("?ip=' OR 1=1--", []),
])
def test_filters_and_order(client, query, expected):
    answer = client.get("/api/incidents" + query).json()
    assert [i["id"] for i in answer["incidents"]] == expected


@pytest.mark.parametrize("query", ["?severity=EXTREME", "?sort=ip;drop", "?offset=-1",
                                   "?rule=x'", "?ip=%00"])
def test_nonsense_filters_are_refused(client, query):
    assert client.get("/api/incidents" + query).status_code == 422


def test_incident_detail_explains_why(client):
    incident = client.get("/api/incidents/a1").json()
    assert (incident["severity"], incident["alert_count"]) == ("HIGH", 2)
    assert [a["rules"] for a in incident["alerts"]] == [["XSS"], ["SQL_INJECTION", "XSS"]]
    assert incident["alerts"][0]["models"] == {"random_forest": 0.5}
    assert client.get("/api/incidents/nope").status_code == 404
    assert client.get("/api/incidents/%00").status_code == 404


def test_review_can_be_given_and_taken_back(client, database_url):
    r = client.post("/api/incidents/a1/review", json={"verdict": "real", "note": "sqlmap"}).json()
    assert (r["verdict"], r["note"], r["reviewed_by"], r["alerts_since_review"]) == (
        "real", "sqlmap", "ana", 0)
    save(database_url, *SPECS[:2], ("a3", "10.0.0.1", 2, Severity.HIGH, ("XSS",)))
    changed = client.get("/api/incidents/a1").json()
    assert changed["verdict"] == "real"
    assert changed["alerts_since_review"] == 1              # it went on after the review
    r = client.post("/api/incidents/a1/review", json={"verdict": None}).json()
    assert (r["verdict"], r["reviewed_by"], r["reviewed_at"]) == (None, None, None)
    assert client.post("/api/incidents/nope/review", json={"verdict": "real"}).status_code == 404
    assert client.post("/api/incidents/a1/review", json={"verdict": "maybe"}).status_code == 422


def test_overview(client):
    client.post("/api/incidents/a1/review", json={"verdict": "false"})
    o = client.get("/api/overview").json()
    assert {s["severity"]: (s["incidents"], s["open"]) for s in o["severities"]} == {
        "HIGH": (1, 0), "MEDIUM": (1, 1)}
    assert sum(h["alerts"] for h in o["hours"]) == 3
    assert {h["hours_ago"] for h in o["hours"]} == {0, 2}   # 90 and 89 minutes before the newest
    assert o["rules"][-1] == {"rule": "XSS", "incidents": 1, "real": 0, "false": 1}
    assert o["detectors"][0]["stats"] == {"lines": 7}
    assert o["detectors"][0]["seconds_ago"] < 60


def test_overview_of_an_empty_database(database_url):
    o = in_database(database_url, queries.overview)
    assert o["until"] is None and o["severities"] == [] and o["hours"] == []


def test_prune_deletes_old_incidents_with_their_alerts(client, database_url):
    assert in_database(database_url, lambda pool: queries.prune(pool, 36500)) == 0

    async def prune_all(pool):
        async with pool.connection() as conn:
            await conn.execute("UPDATE incidents SET last_seen = now() - interval '40 days' "
                               "WHERE id = 'a1'")
        deleted = await queries.prune(pool, 30)
        return deleted, await queries.incident_alerts(pool, "a1")
    assert in_database(database_url, prune_all) == (1, [])


# ---- live ----------------------------------------------------------------------------------

def test_new_incidents_and_reviews_arrive_over_the_websocket(client, database_url):
    deadline = time.monotonic() + 5
    while not client.app.state.live.listening.is_set() and time.monotonic() < deadline:
        time.sleep(0.01)
    with client.websocket_connect("/api/live") as socket:
        save(database_url, ("n1", "10.0.0.9", 100, Severity.HIGH, ("LOG4SHELL",)))
        message = socket.receive_json()
        while message == RELOAD:
            message = socket.receive_json()
        assert [i["id"] for i in message["incidents"]] == ["n1"]
        client.post("/api/incidents/n1/review", json={"verdict": "real"})
        assert socket.receive_json()["incidents"][0]["verdict"] == "real"


async def test_a_slow_browser_is_told_to_reload():
    live = LiveUpdates("", None)
    async with live.subscribe() as queue:
        for i in range(_BACKLOG + 1):
            live.publish({"incidents": [i]})
        assert queue.qsize() == 1
        assert queue.get_nowait() == RELOAD


# ---- when the database goes away --------------------------------------------------------------

async def test_saving_waits_for_the_database(capsys):
    from psycopg import OperationalError
    calls = []

    class Flaky:
        async def save(self, *args):
            calls.append(args)
            if len(calls) < 3:
                raise OperationalError("gone")

    await PatientStore(Flaky(), lambda: False, first_wait=0.001).save([], None, {})
    assert len(calls) == 3
    assert capsys.readouterr().err.count("trying again") == 2

    class Down:
        async def save(self, *args):
            raise OperationalError("gone")

    with pytest.raises(OperationalError):                   # asked to stop: don't wait for ever
        await PatientStore(Down(), lambda: True).save([], None, {})


# ---- the dashboard's files ------------------------------------------------------

def test_the_dashboard_never_turns_text_into_html():
    """The texts it shows were written by attackers."""
    script = (STATIC / "app.js").read_text()
    for unsafe in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write",
                   "DOMParser", "createContextualFragment", "srcdoc", "eval(", "Function("):
        assert unsafe not in script, unsafe


def test_the_page_works_under_its_own_security_policy(anonymous):
    page = anonymous.get("/").text
    assert not re.search(r"<script(?![^>]*\ssrc=)|<style|\sstyle=|\son\w+=|https?://", page)
    files = re.findall(r'(?:src|href)="([^"]+)"', page)
    assert "app.js" in files
    for name in files:
        assert anonymous.get(f"/{name}").status_code == 200, name


def test_the_dashboard_explains_every_rule():
    script = (STATIC / "app.js").read_text()
    explained = set(re.findall(r"^  ([A-Z0-9_]+): \[", script, re.MULTILINE))
    rules = Path(rules_module.__file__).read_text()
    names = set(re.findall(r'(?:PatternRule|BehaviourRule|RuleMatch)\(\s*"([A-Z0-9_]+)"', rules))
    assert len(names) >= 15 and explained == names
