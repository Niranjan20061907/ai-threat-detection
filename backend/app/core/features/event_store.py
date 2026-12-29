"""
Where per-IP request history lives.

Three implementations of ONE contract (record an event, get back that IP's
recent history including it):

  * InMemoryEventStore: a dict in this process. No setup, used by the CLI
    and tests. Lost on restart and can't be shared between processes.
  * RedisEventStore: shared by several processes, survives restarts, and
    Redis expires idle IPs by itself. Fetches the whole history every time.
  * RememberedEventStore: reads from memory, writes to Redis too, and reads
    Redis only for an IP it doesn't know yet. Survives restarts and stays
    fast when one IP floods the site. Used by the live pipeline, where one
    process sees all requests of a log.

The same contract tests run against all three (tests/test_window.py), so code
using a store never needs to know which one it has.
"""

import bisect
from typing import Protocol

import redis.asyncio as aioredis

from app.core.features.window import (
    KEY_TTL_SECONDS,
    MAX_EVENTS_PER_IP,
    RETENTION_SECONDS,
    Event,
)

SWEEP_SECONDS = 60       # how often the in-memory store looks for idle IPs


class EventStore(Protocol):
    async def record_and_fetch(self, ip: str, event: Event) -> list[Event]:
        """Store the event; return this IP's events in (ts - retention, ts]."""
        ...


class InMemoryEventStore:
    def __init__(self, max_events: int = MAX_EVENTS_PER_IP) -> None:
        self._max_events = max_events
        self._events: dict[str, list[Event]] = {}
        self._seeded: dict[str, set[str]] = {}      # IDs that came from seed()
        self._last_sweep = float("-inf")

    def __contains__(self, ip: str) -> bool:
        return ip in self._events

    def seed(self, ip: str, history: list[Event]) -> None:
        """Start an IP with events recorded earlier. If one is recorded again, it counts once."""
        self._events[ip] = sorted(history, key=lambda e: e.ts)
        self._seeded[ip] = {e.request_id for e in history}

    async def record_and_fetch(self, ip: str, event: Event) -> list[Event]:
        history = self._events.setdefault(ip, [])
        if event.request_id not in self._seeded.get(ip, ()):
            bisect.insort(history, event, key=lambda e: e.ts)   # keep sorted by time

        if event.ts - self._last_sweep >= SWEEP_SECONDS:
            self._forget_idle(event.ts)

        cutoff = event.ts - RETENTION_SECONDS
        first_kept = bisect.bisect_right(history, cutoff, key=lambda e: e.ts)
        del history[:first_kept]                             # drop too-old events
        del history[:-self._max_events]                      # drop beyond the cap (oldest first)

        return history[:bisect.bisect_right(history, event.ts, key=lambda e: e.ts)]

    def _forget_idle(self, now: float) -> None:
        """What Redis does with EXPIRE; without it a live service grows for ever."""
        self._last_sweep = now
        idle = [ip for ip, history in self._events.items()
                if history[-1].ts <= now - KEY_TTL_SECONDS]
        for ip in idle:
            del self._events[ip]
            self._seeded.pop(ip, None)


class RedisEventStore:
    """
    One Redis SORTED SET per IP. Member = the encoded event, score = its
    timestamp. A sorted set keeps members ordered by score, so "all events
    between t1 and t2" is a single fast range query: a sliding window.
    """

    def __init__(self, client: aioredis.Redis, max_events: int = MAX_EVENTS_PER_IP,
                 key_prefix: str = "window:ip:") -> None:
        # The client must be created with decode_responses=True (str, not bytes).
        self._redis = client
        self._max_events = max_events
        self._prefix = key_prefix

    def key_for(self, ip: str) -> str:
        return self._prefix + ip

    async def record_and_fetch(self, ip: str, event: Event) -> list[Event]:
        return await self._record_and_read(ip, event, until=event.ts)

    async def record_and_load(self, ip: str, event: Event) -> list[Event]:
        """Like record_and_fetch, but with events later than this one, if there are any."""
        return await self._record_and_read(ip, event, until="+inf")

    async def _record_and_read(self, ip: str, event: Event, until: float | str) -> list[Event]:
        key = self.key_for(ip)
        cutoff = event.ts - RETENTION_SECONDS

        # All five commands go in ONE network round trip (pipeline) and run
        # as ONE unit (transaction=True: MULTI/EXEC), so two workers handling
        # the same IP at once can't interleave and see half-updated data.
        async with self._redis.pipeline(transaction=True) as pipe:
            self._write(pipe, key, event)
            pipe.zrangebyscore(key, f"({cutoff}", until, withscores=True)  # "(" = exclusive
            results = await pipe.execute()

        return [Event.decode(member, score) for member, score in results[-1]]

    async def record(self, ip: str, event: Event) -> None:
        """Store it without asking for the history back."""
        async with self._redis.pipeline(transaction=True) as pipe:
            self._write(pipe, self.key_for(ip), event)
            await pipe.execute()

    def _write(self, pipe: aioredis.client.Pipeline, key: str, event: Event) -> None:
        pipe.zadd(key, {event.encode(): event.ts})
        pipe.zremrangebyscore(key, "-inf", event.ts - RETENTION_SECONDS)    # forget old events
        pipe.zremrangebyrank(key, 0, -(self._max_events + 1))   # cap: drop oldest extras
        pipe.expire(key, KEY_TTL_SECONDS)                       # idle IP -> key disappears


class RememberedEventStore:
    """
    Memory for speed, Redis as the copy that survives a restart.

    An IP's history can be 5,000 events. Fetching it for every request made a
    flood from one IP sixteen times slower to analyse than with memory alone,
    and while the detector works through a flood, every other alert waits.

    Only for ONE process per set of IPs: what another process writes to Redis
    is seen when an IP is new here, not afterwards.
    """

    def __init__(self, redis: RedisEventStore, max_events: int = MAX_EVENTS_PER_IP) -> None:
        self._redis = redis
        self._memory = InMemoryEventStore(max_events)

    async def record_and_fetch(self, ip: str, event: Event) -> list[Event]:
        if ip not in self._memory:
            self._memory.seed(ip, await self._redis.record_and_load(ip, event))
        else:
            await self._redis.record(ip, event)
        return await self._memory.record_and_fetch(ip, event)
