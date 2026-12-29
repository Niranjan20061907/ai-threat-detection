"""
Tests for Step 4: per-IP sliding-window features.

Three layers, tested separately:
  1. compute_window_features: pure maths on a list of events (no storage)
  2. event stores: the SAME contract tests run against the in-memory store
     and the Redis store, so we know they behave identically
  3. the aggregator on the labelled sample log
"""

import itertools
import random
import statistics
from itertools import pairwise

import fakeredis
import pytest

from app.core.features.aggregator import WindowAggregator
from app.core.features.event_store import (
    InMemoryEventStore,
    RedisEventStore,
    RememberedEventStore,
)
from app.core.features.window import (
    MAX_EVENTS_PER_IP,
    NO_PREVIOUS_GAP_MS,
    WINDOW_FEATURE_NAMES,
    Event,
    compute_window_features,
)
from app.core.ingestion.parsers import parse_line

NOW = 1_000_000.0  # an arbitrary "current time" in seconds
_ids = itertools.count()


def ev(ts, status=200, method="GET", path="/", ua="Mozilla/5.0", size=100, rid=None):
    return Event.create(ts=ts, status=status, method=method, size=size, path=path,
                        user_agent=ua, request_id=rid or f"req{next(_ids)}")


# ---- 1. the maths ----------------------------------------------------------

def test_single_request():
    w = compute_window_features([ev(NOW)], NOW)
    assert (w.req_count_1m, w.req_count_5m, w.req_count_10m) == (1, 1, 1)
    assert w.error_rate_5m == 0.0
    assert w.unique_paths_5m == 1
    assert w.top_path_share_5m == 1.0
    assert w.method_entropy_5m == 0.0
    # No earlier request: the gap is "at least the whole window", NOT 0 ms.
    # 0 ms would tell the model "machine-speed bot", the opposite of the truth.
    assert w.inter_request_mean_ms == NO_PREVIOUS_GAP_MS
    assert w.inter_request_std_ms == 0.0


def test_window_boundaries():
    events = [ev(NOW - 400), ev(NOW - 90), ev(NOW - 60), ev(NOW - 30), ev(NOW)]
    w = compute_window_features(events, NOW)
    # windows are (now - size, now]: an event exactly 60 s old is OUT of 1m
    assert w.req_count_1m == 2
    assert w.req_count_5m == 4
    assert w.req_count_10m == 5


def test_events_in_the_future_are_ignored():
    # Can happen when replaying logs out of order.
    w = compute_window_features([ev(NOW), ev(NOW + 5)], NOW)
    assert w.req_count_1m == 1


def test_status_based_features():
    events = [ev(NOW - 4, 200), ev(NOW - 3, 401), ev(NOW - 2, 403),
              ev(NOW - 1, 404), ev(NOW, 500)]
    w = compute_window_features(events, NOW)
    assert w.error_rate_5m == pytest.approx(4 / 5)
    assert w.auth_failure_count_5m == 2   # 401 + 403
    assert w.not_found_count_5m == 1


def test_path_features():
    events = [ev(NOW - i, path="/login") for i in range(4)] + [ev(NOW - 5, path="/home")]
    w = compute_window_features(events, NOW)
    assert w.unique_paths_5m == 2
    assert w.top_path_share_5m == pytest.approx(4 / 5)


def test_client_features():
    events = [ev(NOW - 1, method="GET", ua="a", size=100),
              ev(NOW, method="POST", ua="b", size=300)]
    w = compute_window_features(events, NOW)
    assert w.method_entropy_5m == pytest.approx(1.0)  # 50/50 GET/POST = 1 bit
    assert w.unique_uas_10m == 2
    assert w.avg_response_size_5m == pytest.approx(200)


@pytest.mark.parametrize(
    "offsets, mean_ms, std_ms",
    [
        ([3, 2, 1, 0], 1000, 0),      # a metronome: perfectly regular = bot-like
        ([3, 2, 0], 1500, 500),       # gaps of 1 s and 2 s
        ([1, 0], 1000, 0),            # one gap: std needs at least two gaps
    ],
)
def test_inter_request_timing(offsets, mean_ms, std_ms):
    w = compute_window_features([ev(NOW - o) for o in offsets], NOW)
    assert w.inter_request_mean_ms == pytest.approx(mean_ms)
    assert w.inter_request_std_ms == pytest.approx(std_ms)


def test_fast_maths_agrees_with_the_statistics_module():
    rng = random.Random(4)
    for n in (1, 2, 3, 50, 900):
        events = [ev(1000 + rng.uniform(0, 700), size=rng.randint(0, 10**7), rid=str(i))
                  for i in range(n)]
        now = max(e.ts for e in events)
        f = compute_window_features(events, now)
        inside = sorted(e.ts for e in events if now - 600 < e.ts <= now)
        gaps = [(b - a) * 1000 for a, b in pairwise(inside)] or [600_000.0]
        sizes = [e.size for e in events if now - 300 < e.ts <= now]
        assert f.inter_request_mean_ms == pytest.approx(statistics.mean(gaps), rel=1e-12)
        assert f.inter_request_std_ms == pytest.approx(statistics.pstdev(gaps), rel=1e-9)
        assert f.avg_response_size_5m == pytest.approx(statistics.mean(sizes), rel=1e-12)


def test_feature_names():
    assert len(WINDOW_FEATURE_NAMES) == len(set(WINDOW_FEATURE_NAMES)) == 17


def test_event_hides_raw_path_and_user_agent():
    e = ev(NOW, path="/secret/admin", ua="MyBrowser")
    encoded = e.encode()
    assert "/secret/admin" not in encoded and "MyBrowser" not in encoded
    assert Event.decode(encoded, NOW) == e


# ---- 2. the stores: one contract, two implementations -----------------------

@pytest.fixture(params=["memory", "redis", "remembered"])
def make_store(request):
    def factory(max_events=MAX_EVENTS_PER_IP):
        if request.param == "memory":
            return InMemoryEventStore(max_events=max_events)
        client = fakeredis.FakeAsyncRedis(server=fakeredis.FakeServer(),
                                          decode_responses=True)
        redis = RedisEventStore(client, max_events=max_events)
        if request.param == "remembered":
            return RememberedEventStore(redis, max_events=max_events)
        return redis
    return factory


async def test_store_returns_history_including_new_event(make_store):
    store = make_store()
    await store.record_and_fetch("1.1.1.1", ev(NOW - 10))
    events = await store.record_and_fetch("1.1.1.1", ev(NOW))
    assert sorted(e.ts for e in events) == [NOW - 10, NOW]


async def test_store_keeps_ips_separate(make_store):
    store = make_store()
    await store.record_and_fetch("1.1.1.1", ev(NOW - 1))
    events = await store.record_and_fetch("2.2.2.2", ev(NOW))
    assert len(events) == 1


async def test_store_drops_events_older_than_ten_minutes(make_store):
    store = make_store()
    await store.record_and_fetch("1.1.1.1", ev(NOW - 601))
    events = await store.record_and_fetch("1.1.1.1", ev(NOW))
    assert [e.ts for e in events] == [NOW]


async def test_store_caps_events_per_ip(make_store):
    # An attacker flooding us must not make one IP's history grow forever.
    store = make_store(max_events=3)
    for i in range(5):
        events = await store.record_and_fetch("1.1.1.1", ev(NOW - 5 + i))
    assert sorted(e.ts for e in events) == [NOW - 3, NOW - 2, NOW - 1]


async def test_store_keeps_simultaneous_requests(make_store):
    # Same second, same path: still two requests. (In Redis a sorted set
    # keeps one copy per MEMBER, so members must be unique per request.)
    store = make_store()
    await store.record_and_fetch("1.1.1.1", ev(NOW, rid="a"))
    events = await store.record_and_fetch("1.1.1.1", ev(NOW, rid="b"))
    assert len(events) == 2


async def test_store_round_trips_events(make_store):
    store = make_store()
    original = ev(NOW, status=404, method="POST", path="/x", ua="y", size=7)
    assert await store.record_and_fetch("1.1.1.1", original) == [original]


async def test_memory_store_forgets_idle_ips():
    store = InMemoryEventStore()
    for i in range(50):
        await store.record_and_fetch(f"10.0.0.{i}", ev(1000 + i, rid=str(i)))
    await store.record_and_fetch("10.0.1.1", ev(1000 + 600, rid="a"))
    assert len(store._events) == 51                      # idle, but not for 15 minutes yet
    await store.record_and_fetch("10.0.1.1", ev(1049 + 900, rid="b"))
    assert list(store._events) == ["10.0.1.1"]


async def test_redis_keys_expire():
    # Idle IPs must disappear by themselves, or memory grows with every
    # IP that ever visited.
    client = fakeredis.FakeAsyncRedis(server=fakeredis.FakeServer(), decode_responses=True)
    store = RedisEventStore(client)
    await store.record_and_fetch("1.1.1.1", ev(NOW))
    assert 0 < await client.ttl(store.key_for("1.1.1.1")) <= 900


# ---- 3. the aggregator on the labelled sample --------------------------------

async def window_features_for_sample(labelled_lines):
    aggregator = WindowAggregator(InMemoryEventStore())
    out = {}
    for sample in labelled_lines:
        entry = parse_line(sample.text)
        if entry is not None:
            out[sample.line_no] = await aggregator.observe(entry)
    return out


async def test_brute_force_burst_is_visible(labelled_lines):
    w = (await window_features_for_sample(labelled_lines))[31]  # the final login
    assert w.req_count_1m == 5
    assert w.auth_failure_count_5m == 4          # four 401s before it
    assert w.top_path_share_5m == 1.0             # every request hit /login
    assert w.inter_request_mean_ms == pytest.approx(500)  # 2 s / 4 gaps


async def test_scanner_burst_is_visible(labelled_lines):
    w = (await window_features_for_sample(labelled_lines))[26]  # last Nikto line
    assert w.req_count_1m == 5
    assert w.not_found_count_5m == 5
    assert w.unique_paths_5m == 5


async def test_first_request_from_an_ip_has_no_gap(labelled_lines):
    w = (await window_features_for_sample(labelled_lines))[1]
    assert w.req_count_10m == 1
    assert w.inter_request_mean_ms == NO_PREVIOUS_GAP_MS


# ---- memory in front of Redis (Step 16) -----------------------------------------

async def test_remembered_history_survives_a_restart():
    client = fakeredis.FakeAsyncRedis(server=fakeredis.FakeServer(), decode_responses=True)
    before = RememberedEventStore(RedisEventStore(client))
    for i in range(5):
        await before.record_and_fetch("1.1.1.1", ev(NOW - 10 + i))
    after = RememberedEventStore(RedisEventStore(client))
    history = await after.record_and_fetch("1.1.1.1", ev(NOW))
    assert [e.ts for e in history] == [NOW - 10, NOW - 9, NOW - 8, NOW - 7, NOW - 6, NOW]


async def test_a_known_ip_is_not_fetched_again(monkeypatch):
    """Fetching thousands of events per request is what made a flood so expensive."""
    client = fakeredis.FakeAsyncRedis(server=fakeredis.FakeServer(), decode_responses=True)
    redis = RedisEventStore(client)
    store = RememberedEventStore(redis)
    await store.record_and_fetch("1.1.1.1", ev(NOW - 1))

    async def fetched(*args):
        raise AssertionError("fetched the history again")
    monkeypatch.setattr(redis, "record_and_load", fetched)
    monkeypatch.setattr(redis, "record_and_fetch", fetched)
    assert len(await store.record_and_fetch("1.1.1.1", ev(NOW))) == 2
    assert await client.zcard(redis.key_for("1.1.1.1")) == 2


async def test_all_stores_agree_on_a_messy_sequence():
    """Late events, idle gaps, more events than the cap."""
    rng = random.Random(4)
    client = fakeredis.FakeAsyncRedis(server=fakeredis.FakeServer(), decode_responses=True)
    other = fakeredis.FakeAsyncRedis(server=fakeredis.FakeServer(), decode_responses=True)
    stores = [InMemoryEventStore(30), RedisEventStore(client, 30),
              RememberedEventStore(RedisEventStore(other, 30), 30)]
    now = NOW
    for _ in range(600):
        now += rng.choice((0, 1, 1, 2, 5, 400, 1000) if rng.random() < 0.1 else (0, 1, 1, 2))
        ip, event = rng.choice("abc"), ev(now - rng.choice((0, 0, 0, 3)))
        a, b, c = [sorted((e.ts, e.request_id) for e in await s.record_and_fetch(ip, event))
                   for s in stores]
        assert a == b == c


async def test_lines_read_again_after_a_crash_count_once():
    """
    The log position is saved after the alerts, so after a crash some lines
    are read twice. nginx logs whole seconds, so many events share a time.
    """
    client = fakeredis.FakeAsyncRedis(server=fakeredis.FakeServer(), decode_responses=True)
    events = [ev(NOW + i // 4) for i in range(20)]
    before = RememberedEventStore(RedisEventStore(client))
    calm = [len(await before.record_and_fetch("1.1.1.1", e)) for e in events]

    after = RememberedEventStore(RedisEventStore(client))
    again = [len(await after.record_and_fetch("1.1.1.1", e)) for e in events[9:]]
    assert again[-1] == calm[-1] == 20
    # Known events of the same second are already there, but never twice.
    assert all(a <= b <= 4 * (1 + (9 + i) // 4)
               for i, (a, b) in enumerate(zip(calm[9:], again, strict=True)))
    assert len(await after.record_and_fetch("1.1.1.1", ev(NOW + 5))) == 21
