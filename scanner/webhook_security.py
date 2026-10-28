from __future__ import annotations

"""Outbound webhook URL safety.

Customer webhooks POST to attacker-influenced URLs, so delivery must resolve the
hostname and refuse private/loopback/link-local targets (SSRF protection), with
a re-check at delivery time to defeat DNS rebinding.
"""

import ipaddress
import socket
from urllib.parse import urlsplit

BLOCKED_HOSTNAMES = {
    "localhost",
    "metadata.google.internal",
    "metadata.google",
    "instance-data",
}

BLOCKED_PORTS = {0, 22, 23, 25, 53, 111, 135, 137, 138, 139, 445, 1433, 1521, 3306, 3389, 5432, 6379, 9200, 11211, 27017}


class UnsafeUrlError(ValueError):
    pass


def _is_blocked_ip(ip: str) -> bool:
    try:
        address = ipaddress.ip_address(ip.strip("[]"))
    except ValueError:
        return True
    return (
        address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_reserved
        or address.is_unspecified
    )


def validate_webhook_url(url: str, *, resolve: bool = True) -> str:
    """Raise UnsafeUrlError unless the URL is a safe public http(s) endpoint."""
    parsed = urlsplit((url or "").strip())
    if parsed.scheme not in {"https", "http"}:
        raise UnsafeUrlError("webhook url must use https")
    if parsed.scheme == "http":
        raise UnsafeUrlError("webhook url must use https")
    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        raise UnsafeUrlError("webhook url has no hostname")
    if hostname in BLOCKED_HOSTNAMES:
        raise UnsafeUrlError("webhook url host is not allowed")
    try:
        port = parsed.port
    except ValueError as exc:
        raise UnsafeUrlError("webhook url has an invalid port") from exc
    if port is not None and port in BLOCKED_PORTS:
        raise UnsafeUrlError("webhook url port is not allowed")
    if resolve:
        try:
            infos = socket.getaddrinfo(hostname, port or 443, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise UnsafeUrlError("webhook url hostname could not be resolved") from exc
        for info in infos:
            address = info[4][0]
            if _is_blocked_ip(address):
                raise UnsafeUrlError("webhook url resolves to a private address")
    return url
