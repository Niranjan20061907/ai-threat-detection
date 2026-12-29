"""
WindowAggregator: the one object the rest of the system talks to.

    features = await aggregator.observe(entry)

It turns the log entry into an Event, asks the store for the IP's recent
history (including this request), and computes the window features.
"""

import uuid

from app.core.features.event_store import EventStore
from app.core.features.window import Event, WindowFeatures, compute_window_features
from app.core.ingestion.client_ip import client_network
from app.core.ingestion.parsers import ParsedLogEntry


class WindowAggregator:
    def __init__(self, store: EventStore, asset_prefixes: tuple[str, ...] = ()) -> None:
        self._store = store
        self._asset_prefixes = asset_prefixes

    async def observe(self, entry: ParsedLogEntry, request_id: str | None = None) -> WindowFeatures:
        event = Event.from_entry(entry, request_id or uuid.uuid4().hex[:16],
                                 self._asset_prefixes)
        history = await self._store.record_and_fetch(client_network(entry.ip), event)
        return compute_window_features(history, now=event.ts, current=event)
