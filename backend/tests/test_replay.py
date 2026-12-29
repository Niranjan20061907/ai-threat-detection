"""Tests for sending simulated traffic to a real server (Step 16)."""

import asyncio
import itertools

import pytest

from ml.replay import Row, compare, replay, schedule, to_bytes
from ml.traffic import generate


@pytest.fixture(scope="module")
def planned():
    return schedule(generate("test", 100, seed=3), seconds=120, seed=3)


def test_everything_fits_in_the_window_in_order_and_at_its_own_pace(planned):
    times = [r.at for r in planned]
    assert times == sorted(times) and times[0] >= 0 and times[-1] <= 120
    session = [r for r in planned if r.record.session == planned[0].record.session]
    for a, b in itertools.pairwise(session):
        assert b.at - a.at == pytest.approx((b.record.ts - a.record.ts).total_seconds())


def test_the_same_seed_gives_the_same_traffic(planned):
    assert schedule(generate("test", 100, seed=3), 120, 3) == planned


def test_requests_go_out_exactly_as_written(planned):
    for r in planned:
        first, *headers = to_bytes(r.entry, "site").decode().split("\r\n")
        assert f'"{first}"' in r.record.line            # not tidied up
        assert f"X-Forwarded-For: {r.entry.ip}" in headers


async def test_replay_sends_everything_and_counts_failures(planned):
    seen = []

    async def answer(reader, writer):
        seen.append((await reader.readuntil(b"\r\n\r\n")).split(b"\r\n")[0])
        if len(seen) % 10:                              # every tenth gets no answer
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
        writer.close()

    server = await asyncio.start_server(answer, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    now = [type(r)(0.0, r.entry, r.record) for r in planned[:50]]
    async with server:
        assert await replay(f"http://127.0.0.1:{port}", now) == (45, 5)
    assert len(seen) == 50


async def test_only_http_addresses():
    with pytest.raises(ValueError, match="http://"):
        await replay("ftp://example.com", [])


def test_compare_counts_actors_not_requests(planned):
    attackers = {r.entry.ip for r in planned if r.record.label == "attack"}
    rows = compare(planned, attackers)
    normal = {"api", "browse", "crawler", "monitor"}
    assert all(row.flagged == 0 for kind, row in rows.items() if kind in normal)
    assert all(row.flagged == row.sessions > 0 for kind, row in rows.items()
               if kind not in normal)
    assert compare(planned, set())["browse"] == Row(rows["browse"].sessions, 0)
