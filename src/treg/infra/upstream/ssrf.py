"""Framework-neutral SSRF guards for upstream and webhook targets."""

from __future__ import annotations

import ipaddress
import logging
import socket
from urllib.parse import urlsplit

logger = logging.getLogger(__name__)


def _is_public_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    # is_global also accepts multicast and the NAT64 translation prefix 64:ff9b::/96,
    # including mappings to non-global IPv4 addresses. is_reserved blocks that prefix.
    return ip.is_global and not ip.is_multicast and not ip.is_reserved


def parse_allow_hosts(raw: str) -> tuple[str, ...]:
    """Parse a comma-separated allow-list: exact hostnames or `*.suffix` wildcards. Malformed entries
    (a bare `*`, a `*` elsewhere, an empty suffix) are dropped, never widened."""
    out = []
    for part in raw.split(","):
        e = part.strip().lower().rstrip(".")
        if not e:
            continue
        if e.startswith("*."):
            if len(e) > 2 and "*" not in e[1:]:
                out.append(e)
                continue
        elif "*" not in e:
            out.append(e)
            continue
        logger.warning("ssrf allow-list: dropped malformed entry %r (fail-closed)", e)
    return tuple(out)


def _is_numeric_host(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    try:
        socket.inet_aton(host)
        return True
    except (OSError, ValueError):
        return False


def host_allowed(host: str, allow_hosts: tuple[str, ...]) -> bool:
    """True when `host` is a DNS name on the operator allow-list (exact, or a subdomain under `*.suffix`).
    IP literals and numeric forms never match. The wildcard needs the dot, so `*.int.example` matches
    `a.int.example` but neither `int.example` nor `evilint.example`."""
    if not allow_hosts or not host:
        return False
    h = host.lower().rstrip(".")
    if not h or _is_numeric_host(h):
        return False
    for entry in allow_hosts:
        if entry.startswith("*."):
            if h.endswith(entry[1:]) and len(h) > len(entry) - 1:
                return True
        elif h == entry:
            return True
    return False


# Known cloud-metadata endpoints that are not link-local: Alibaba, Oracle, AWS IPv6 (a ULA address).
_METADATA_IPS = frozenset(ipaddress.ip_address(a) for a in ("100.100.100.200", "192.0.0.192", "fd00:ec2::254"))


# Special-purpose ranges that no legitimate internal tool host lives in (RFC 6890 / 3068 / 5737 / 2544 / 3849).
_SPECIAL_NETS = tuple(ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "198.18.0.0/15",
    "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32", "100::/64"))


def _always_blocked(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Never reachable, even for an allow-listed host: cloud metadata (link-local and the known
    non-link-local endpoints), loopback, unspecified, multicast, and reserved space (which includes the
    NAT64 prefix 64:ff9b::/96, a translation path to arbitrary IPv4 targets)."""
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return (ip.is_link_local or ip.is_loopback or ip.is_unspecified or ip.is_multicast
            or ip.is_reserved or ip in _METADATA_IPS
            or any(ip.version == n.version and ip in n for n in _SPECIAL_NETS))


def safe_webhook_url(url: str | None, allow_hosts: tuple[str, ...] = ()) -> bool:
    """Allow only globally routable unicast addresses for HTTP(S) webhook targets.

    DNS names are checked at call time; local names and non-public literals are refused here
    so webhooks cannot target metadata endpoints or internal services through blind SSRF.
    """
    if not url:
        return False
    try:
        u = urlsplit(url)
    except ValueError:
        return False
    if u.scheme not in ("http", "https") or not u.hostname:
        return False
    host = u.hostname.lower()
    if host_allowed(host, allow_hosts):
        return True  # operator allow-list; the call-time check still refuses metadata/loopback
    if host == "localhost" or host.endswith(".local") or host.endswith(".internal"):
        return False
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        # Not a standard literal — but decimal/hex/octal/short forms (2130706433, 0x7f000001, 127.1) still
        # resolve to an IP and would reach loopback/internal. Normalize via inet_aton and re-check; a real
        # DNS name fails inet_aton and gets the best-effort allow (call-time resolution catches rebinding).
        try:
            ip = ipaddress.ip_address(socket.inet_aton(host))
        except (OSError, ValueError):
            return True  # a genuine DNS name
    return _is_public_ip(ip)


def host_is_public(host: str, allow_hosts: tuple[str, ...] = ()) -> bool:
    """Call-time SSRF guard: RESOLVE `host` and require every address to be public. Defeats DNS
    rebinding — a name that passed the registration check but now points at an internal IP. (A narrow
    resolve-vs-connect race remains; pinning the IP would need a custom transport.)"""
    if not host:
        return False
    allowed = host_allowed(host, allow_hosts)
    used_allow_list = False
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError:
        return False  # unresolvable → refuse rather than let httpx try
    for info in infos:
        try:
            ip = ipaddress.ip_address(info[4][0].split("%")[0])
        except ValueError:
            return False
        if allowed:
            if _always_blocked(ip):
                return False
            if not _is_public_ip(ip):
                used_allow_list = True
        elif not _is_public_ip(ip):
            return False
    if used_allow_list:
        logger.info("ssrf allow-list: %s resolves to a non-public address and is allowed by the operator allow-list", host)
    return True
