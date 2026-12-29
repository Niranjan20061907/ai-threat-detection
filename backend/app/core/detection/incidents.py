"""
Group alerts into incidents: one client, gaps of at most 30 minutes.

A brute-force run is thousands of alerts and one thing to look at. The same
definition gave the incident counts of Steps 11-13 (ml/reallogs.py).
"""

from collections.abc import Iterable
from dataclasses import dataclass, field

from app.core.detection.severity import Severity
from app.core.ingestion.client_ip import client_network

INCIDENT_GAP_SECONDS = 30 * 60
_RANK = {Severity.LOW: 0, Severity.MEDIUM: 1, Severity.HIGH: 2}


@dataclass(slots=True)
class Incident:
    id: str                 # the id of the alert that opened it
    ip: str                 # an IPv6 client is its /64 network
    last: float
    severity: Severity
    alerts: int = 0
    rules: set[str] = field(default_factory=set)


class IncidentTracker:
    def __init__(self, gap: float = INCIDENT_GAP_SECONDS) -> None:
        self._gap = gap
        self._open: dict[str, Incident] = {}
        self._last_sweep = float("-inf")
        self.opened = 0

    def restore(self, incidents: Iterable[Incident]) -> None:
        """After a restart: an attack that is still going on stays one incident."""
        self._open.update({i.ip: i for i in incidents})

    def add(self, ip: str, ts: float, alert_id: str, severity: Severity,
            rules: tuple[str, ...]) -> tuple[Incident, bool]:
        """
        Returns (incident, news). `news` is True when a person should see
        this alert: a new incident, or an open one that became more severe.
        """
        ip = client_network(ip)
        self._forget_closed(ts)
        incident = self._open.get(ip)
        news = False
        if incident is None or ts - incident.last > self._gap:
            incident = self._open[ip] = Incident(alert_id, ip, ts, severity)
            self.opened += 1
            news = True
        elif _RANK[severity] > _RANK[incident.severity]:
            incident.severity = severity
            news = True
        incident.last = max(incident.last, ts)
        incident.alerts += 1
        incident.rules.update(rules)
        return incident, news

    def _forget_closed(self, now: float) -> None:
        if now - self._last_sweep < self._gap:
            return
        self._last_sweep = now
        for ip in [ip for ip, i in self._open.items() if now - i.last > self._gap]:
            del self._open[ip]
