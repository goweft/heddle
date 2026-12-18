"""Heddle network guard -- keep agent-supplied URLs off internal networks.

A tool that fetches a URL chosen by a model (a browser, a scraper) is an
SSRF primitive: a prompt-injected model can point it at the host's own
services. This guard rejects any URL that is not plain http(s) to a
globally routable address.

Scope and limits, stated plainly because published claims must match
behavior:

* It checks the URL the agent asked for. It does not see redirects or
  sub-requests the remote fetcher makes afterwards.
* Hostnames are resolved here, then resolved again by the fetcher, so a
  DNS-rebinding attacker can pass this check. A network-level egress
  control on the fetcher is the real boundary; this is the cheap first
  layer in front of it.

Frameworks: OWASP Agentic ASI02 (Tool Misuse and Exploitation),
OWASP API7 (SSRF), MAESTRO Validation layer
"""

from __future__ import annotations

import ipaddress
import socket
from typing import Callable, Iterable
from urllib.parse import urlsplit

Resolver = Callable[[str], Iterable[str]]

_ALLOWED_SCHEMES = {"http", "https"}


class UrlNotAllowed(Exception):
    """The URL targets a scheme or network the agent may not reach."""


def _system_resolver(host: str) -> list[str]:
    infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    return [info[4][0] for info in infos]


def _is_public(addr: str) -> bool:
    ip = ipaddress.ip_address(addr.split("%", 1)[0])
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip.is_global


def check_public_url(url: str, resolver: Resolver | None = None) -> None:
    """Raise :class:`UrlNotAllowed` unless ``url`` is http(s) to a public host.

    Rejects loopback, private, link-local (cloud metadata), CGNAT and
    other non-global ranges, for literal IPs and for every address a
    hostname resolves to. Fails closed when the host cannot be resolved.
    """
    if not isinstance(url, str) or not url.strip():
        raise UrlNotAllowed("empty URL")
    parts = urlsplit(url.strip())
    scheme = parts.scheme.lower()
    if scheme not in _ALLOWED_SCHEMES:
        raise UrlNotAllowed(f"scheme {scheme or '(none)'!r} is not allowed; use http or https")
    if parts.username is not None or parts.password is not None:
        raise UrlNotAllowed("URLs with embedded credentials are not allowed")
    host = parts.hostname
    if not host:
        raise UrlNotAllowed("URL has no host")

    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None

    if literal is not None:
        addrs = [str(literal)]
    else:
        if host.lower() == "localhost" or host.lower().endswith(".localhost"):
            raise UrlNotAllowed(f"host {host!r} is a loopback name")
        try:
            addrs = list((resolver or _system_resolver)(host))
        except Exception as exc:
            raise UrlNotAllowed(f"host {host!r} could not be resolved: {exc}") from exc
        if not addrs:
            raise UrlNotAllowed(f"host {host!r} resolved to no addresses")

    for addr in addrs:
        try:
            public = _is_public(addr)
        except ValueError:
            public = False
        if not public:
            raise UrlNotAllowed(
                f"host {host!r} resolves to non-public address {addr}; "
                "internal networks are blocked"
            )


def is_loopback(host: str) -> bool:
    """True if a server bound to ``host`` only accepts connections from this machine."""
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


_WILDCARD_HOSTS = {"", "0.0.0.0", "::", "[::]"}


def advertised_host(bind_host: str | None) -> str:
    """The host to record for a server bound to ``bind_host``.

    A wildcard bind is not an address a client can dial, so it is recorded
    as ``localhost``; any specific address (loopback, a VPN interface) is
    recorded as given.
    """
    if bind_host is None or bind_host in _WILDCARD_HOSTS:
        return "localhost"
    return bind_host
