"""
The real client IP behind proxies.

Behind a load balancer or CDN, nginx's $remote_addr is the proxy, so every
user would share one IP and per-IP behaviour (brute force, scanning) would
merge them all. Proxies pass the client's address in X-Forwarded-For, but a
client can send that header too, with anything in it. So:

  1. Only read X-Forwarded-For when the request came from a TRUSTED proxy.
     Default: no trusted proxies, header ignored. Spoofing is then useless.
  2. Read it RIGHT to LEFT. Each proxy appends the address it received the
     request from, so the rightmost entries were written by your proxies and
     the leftmost by whoever sent the request. Skip trusted proxies; the
     first untrusted address is the client. Anything left of it is unverified.
  3. If an entry isn't an IP address, stop and use the last trusted hop:
     beyond garbage, nothing can be verified.

(The alternative is nginx's realip module, which does this inside nginx and
rewrites $remote_addr. Then no trusted proxies are configured here.)
"""

import dataclasses
import ipaddress
from collections.abc import Iterable
from dataclasses import dataclass

from app.core.ingestion.parsers import ParsedLogEntry

_Network = ipaddress.IPv4Network | ipaddress.IPv6Network


@dataclass(frozen=True, slots=True)
class TrustedProxies:
    networks: tuple[_Network, ...] = ()

    @classmethod
    def parse(cls, cidrs: Iterable[str]) -> "TrustedProxies":
        """Raises ValueError on a bad network, so a typo fails at startup."""
        return cls(tuple(ipaddress.ip_network(c.strip(), strict=False) for c in cidrs))

    def __contains__(self, ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(addr in net for net in self.networks if net.version == addr.version)


def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True


def client_ip(remote_addr: str, forwarded_for: str, trusted: TrustedProxies) -> str:
    """The address of the client that sent the request."""
    if not trusted.networks or remote_addr not in trusted:
        return remote_addr
    candidate = remote_addr
    hops = [h.strip() for h in forwarded_for.split(",") if h.strip()]
    for hop in reversed(hops):
        if not _is_ip(hop):
            return candidate
        candidate = hop
        if hop not in trusted:
            return hop
    return candidate


def resolve_client(entry: ParsedLogEntry, trusted: TrustedProxies) -> ParsedLogEntry:
    """The entry with .ip set to the real client. raw_line keeps the original."""
    ip = client_ip(entry.ip, entry.forwarded_for, trusted)
    return entry if ip == entry.ip else dataclasses.replace(entry, ip=ip)


def client_network(ip: str) -> str:
    """
    What counts as ONE client for limits and incidents. An IPv6 customer gets
    a whole /64 (2^64 addresses) and can use a new one for every request, so
    counting single addresses would never reach a limit. IPv4 stays as it is.
    """
    if ":" not in ip:
        return ip
    try:
        address = ipaddress.IPv6Address(ip)
    except ValueError:
        return ip
    if address.ipv4_mapped is not None:         # ::ffff:203.0.113.9 is an IPv4 client
        return str(address.ipv4_mapped)
    return str(ipaddress.IPv6Network((int(address) >> 64 << 64, 64)))


NO_TRUSTED_PROXIES = TrustedProxies()  # the default: X-Forwarded-For is ignored
