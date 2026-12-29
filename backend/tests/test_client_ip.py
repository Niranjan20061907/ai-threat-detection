"""
Tests for finding the real client IP behind proxies (Step 9).

Behind a load balancer or CDN, nginx sees the proxy's address for every
request, so per-IP behaviour would merge all users into one. The proxy
passes the client's address in X-Forwarded-For, but that header is just
text the client can also send. The rules:

  * only believe X-Forwarded-For when the request came from a proxy you trust
  * read it right to left: each trusted proxy appends the address it saw, so
    the first untrusted address from the right is the real client. Anything
    further left was written by the client and may be invented.
"""

import pytest

from app.core.detection.rules import RuleEngine
from app.core.features.aggregator import WindowAggregator
from app.core.features.event_store import InMemoryEventStore
from app.core.ingestion.client_ip import (
    TrustedProxies,
    client_ip,
    client_network,
    resolve_client,
)
from app.core.ingestion.parsers import parse_line

PROXIES = TrustedProxies.parse(["10.0.0.0/8"])


@pytest.mark.parametrize("remote, xff, trusted, expected", [
    # no trusted proxies configured: X-Forwarded-For is ignored entirely
    ("203.0.113.5", "6.6.6.6", TrustedProxies.parse([]), "203.0.113.5"),
    # a direct client can't pick its own IP by sending the header
    ("203.0.113.5", "6.6.6.6", PROXIES, "203.0.113.5"),
    # via one trusted proxy
    ("10.0.0.5", "203.0.113.9", PROXIES, "203.0.113.9"),
    # the client prepended a fake address: the proxy appended the real one
    ("10.0.0.5", "6.6.6.6, 203.0.113.9", PROXIES, "203.0.113.9"),
    # two trusted hops (CDN -> load balancer -> nginx)
    ("10.0.0.5", "203.0.113.9, 10.0.0.7", PROXIES, "203.0.113.9"),
    # every hop trusted (e.g. an internal health check): the leftmost
    ("10.0.0.5", "10.0.0.8, 10.0.0.7", PROXIES, "10.0.0.8"),
    # trusted proxy but no header: the proxy itself is all we know
    ("10.0.0.5", "", PROXIES, "10.0.0.5"),
    # garbage in the chain: stop at the last address we can trust
    ("10.0.0.5", "203.0.113.9, not-an-ip", PROXIES, "10.0.0.5"),
    ("10.0.0.5", "unknown, 203.0.113.9", PROXIES, "203.0.113.9"),
    # IPv6 clients and proxies
    ("10.0.0.5", "2001:db8::1", PROXIES, "2001:db8::1"),
    ("fd00::5", "203.0.113.9", TrustedProxies.parse(["fd00::/8"]), "203.0.113.9"),
    # whitespace and empty items are tolerated
    ("10.0.0.5", " 203.0.113.9 ,, ", PROXIES, "203.0.113.9"),
])
def test_client_ip(remote, xff, trusted, expected):
    assert client_ip(remote, xff, trusted) == expected


def test_invalid_proxy_network_is_rejected_at_startup():
    with pytest.raises(ValueError):
        TrustedProxies.parse(["10.0.0.0/33"])


def _main_line(remote: str, xff: str) -> str:
    return (f'{remote} - - [01/Dec/2026:10:00:00 +0000] "GET /a HTTP/1.1" 200 10 '
            f'"-" "Mozilla/5.0" "{xff}"')


def test_resolve_client_replaces_the_ip_and_keeps_the_evidence():
    entry = parse_line(_main_line("10.0.0.5", "203.0.113.9"))
    resolved = resolve_client(entry, PROXIES)
    assert resolved.ip == "203.0.113.9"
    assert resolved.raw_line.startswith("10.0.0.5 ")      # the original line is untouched


def test_resolve_client_without_proxies_returns_the_same_entry():
    entry = parse_line(_main_line("10.0.0.5", "203.0.113.9"))
    assert resolve_client(entry, TrustedProxies.parse([])) is entry


@pytest.mark.parametrize("ip, expected", [
    ("203.0.113.9", "203.0.113.9"),
    ("2001:db8:1:2::1", "2001:db8:1:2::/64"),
    ("2001:DB8:1:2:ffff:1:2:3", "2001:db8:1:2::/64"),       # same customer, other address
    ("2001:db8:1:3::1", "2001:db8:1:3::/64"),
    ("::ffff:203.0.113.9", "203.0.113.9"),
    ("not:an:ip", "not:an:ip"),
    ("-", "-"),
])
def test_an_ipv6_client_is_its_network(ip, expected):
    assert client_network(ip) == expected


async def test_changing_the_ipv6_address_doesnt_reset_the_limits():
    """Before this, brute force with a new address per request was never noticed."""
    aggregator = WindowAggregator(InMemoryEventStore())
    engine = RuleEngine()
    for i in range(6):
        entry = parse_line(f'2001:db8:1:2::{i + 1:x} - - [01/Dec/2026:10:00:{i:02d} +0000] '
                           '"POST /login HTTP/1.1" 401 1 "-" "Mozilla/5.0"')
        result = engine.score(entry, behaviour=await aggregator.observe(entry))
    assert "BRUTE_FORCE" in [m.rule for m in result.matches]
