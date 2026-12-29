"""
Tests of the running system: real nginx, Postgres, Redis and a real browser.

    docker compose up -d --build --wait
    cd backend && uv run --group e2e playwright install chromium
    uv run --group e2e pytest ../e2e

They add a user and simulated traffic to that system, and the last one
restarts parts of it. Don't point them at one you use.
"""

import json
import os
import secrets
import socket
import subprocess
from pathlib import Path

import pytest
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
DASHBOARD = os.environ.get("E2E_DASHBOARD", "http://localhost:8000")
SITE = ("localhost", 8080)


def compose(*args: str, text: str | None = None, check: bool = True) -> str:
    done = subprocess.run(["docker", "compose", *args], cwd=ROOT, input=text, text=True,
                          capture_output=True, timeout=400)
    if check and done.returncode:
        raise AssertionError(f"docker compose {' '.join(args)}:\n{done.stdout}\n{done.stderr}")
    return done.stdout


def query(sql: str) -> list[dict]:
    out = compose("exec", "-T", "postgres", "psql", "-U", "threats", "-qAt", "-c",
                  f"SELECT coalesce(json_agg(q), '[]') FROM ({sql}) q")
    return json.loads(out)


def send(uri: str, ip: str, user_agent: str = "Mozilla/5.0") -> int:
    """One request, exactly as written, from `ip`. Returns nginx's status."""
    with socket.create_connection(SITE, timeout=5) as s:
        s.sendall(f"GET {uri} HTTP/1.1\r\nHost: shop\r\nUser-Agent: {user_agent}\r\n"
                  f"X-Forwarded-For: {ip}\r\nConnection: close\r\n\r\n".encode())
        return int(s.makefile("rb").readline().split()[1])


@pytest.fixture(scope="session")
def account() -> tuple[str, str]:
    if "E2E_USER" in os.environ:
        return os.environ["E2E_USER"], os.environ["E2E_PASSWORD"]
    name, password = "e2e", secrets.token_urlsafe(16)
    compose("run", "--rm", "-T", "dashboard", "user", name, text=f"{password}\n{password}\n")
    return name, password


@pytest.fixture(scope="session")
def browser():
    with sync_playwright() as p:
        browser = p.chromium.launch(channel=os.environ.get("E2E_CHANNEL"))
        yield browser
        browser.close()


@pytest.fixture
def page(browser):
    context = browser.new_context(viewport={"width": 1280, "height": 800})
    page = context.new_page()
    problems: list[str] = []
    page.on("pageerror", lambda error: problems.append(str(error)))
    page.on("console", lambda m: problems.append(m.text)
            if m.type == "error" and "Content Security Policy" in m.text else None)
    yield page
    context.close()
    assert problems == []


@pytest.fixture
def desk(page, account):
    """The dashboard, logged in."""
    page.goto(DASHBOARD)
    page.get_by_label("Name").fill(account[0])
    page.get_by_label("Password").fill(account[1])
    page.get_by_role("button", name="Log in").click()
    page.get_by_text("Live", exact=True).wait_for()
    return page
