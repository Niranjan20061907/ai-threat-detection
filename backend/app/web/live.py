"""
Tell every open dashboard about changed incidents.

Postgres NOTIFY says which incidents changed, once they are committed. One
connection listens; changes are collected for a moment (an attack changes
its incident many times a second) and sent to all subscribers.
"""

import asyncio
import contextlib
from collections.abc import AsyncIterator, Awaitable, Callable

import psycopg

from app.storage.alert_store import CHANNEL

RELOAD = {"reload": True}       # "you may have missed something, fetch the list again"
_COLLECT_SECONDS = 0.25
_MOST_AT_ONCE = 100
_BACKLOG = 20                   # messages a slow browser may be behind


class LiveUpdates:
    def __init__(self, url: str, fetch: Callable[[list[str]], Awaitable[list[dict]]]) -> None:
        self._url = url
        self._fetch = fetch
        self._subscribers: set[asyncio.Queue[dict]] = set()
        self.listening = asyncio.Event()

    @contextlib.asynccontextmanager
    async def subscribe(self) -> AsyncIterator[asyncio.Queue[dict]]:
        queue: asyncio.Queue[dict] = asyncio.Queue(_BACKLOG)
        self._subscribers.add(queue)
        try:
            yield queue
        finally:
            self._subscribers.discard(queue)

    def publish(self, message: dict) -> None:
        for queue in self._subscribers:
            if queue.full():                    # too slow: forget the details, start over
                while not queue.empty():
                    queue.get_nowait()
                queue.put_nowait(RELOAD)
            else:
                queue.put_nowait(message)

    async def run(self) -> None:
        """Until cancelled. Reconnects when the database goes away."""
        while True:
            with contextlib.suppress(psycopg.OperationalError):
                async with await psycopg.AsyncConnection.connect(self._url,
                                                                 autocommit=True) as conn:
                    await conn.execute(f"LISTEN {CHANNEL}")
                    self.listening.set()
                    self.publish(RELOAD)        # whatever changed while we weren't listening
                    await self._forward(conn)
            self.listening.clear()
            await asyncio.sleep(1)

    async def _forward(self, conn: psycopg.AsyncConnection) -> None:
        while True:
            ids = {n.payload async for n in conn.notifies(stop_after=1)}
            ids |= {n.payload async for n in conn.notifies(timeout=_COLLECT_SECONDS)}
            if len(ids) > _MOST_AT_ONCE:
                self.publish(RELOAD)
            elif self._subscribers:
                self.publish({"incidents": await self._fetch(list(ids))})
