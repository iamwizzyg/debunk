"""Decide whether headers meant for one URL may be sent to another.

A finding's headers often hold a real login, and findings come from AI
agents. They must only reach the server the finding names as its target.
"""

from __future__ import annotations

from urllib.parse import urlsplit

_DEFAULT_PORTS = {"http": 80, "https": 443}


def _parts(url: str) -> tuple[str, str, int | None]:
    parts = urlsplit(url)
    port = parts.port
    if port is None:
        port = _DEFAULT_PORTS.get(parts.scheme)
    return parts.scheme, parts.hostname or "", port


def server_name(url: str) -> str:
    """scheme://host:port, with no path, query or password."""
    scheme, host, port = _parts(url)
    if ":" in host:
        host = f"[{host}]"
    return f"{scheme}://{host}:{port}"


def keeps_credentials(first: str, then: str) -> bool:
    """True when `then` is the same server as `first`, or its https upgrade."""
    try:
        scheme, host, port = _parts(first)
        new_scheme, new_host, new_port = _parts(then)
    except ValueError:
        return False  # unreadable URL: assume it is somewhere else
    if not host or host != new_host:
        return False
    if (scheme, port) == (new_scheme, new_port):
        return True
    return (scheme, port, new_scheme, new_port) == ("http", 80, "https", 443)


def host_header_matches(target: str, headers: dict[str, str]) -> bool:
    """A Host header must not steer the request to another site on the server."""
    wanted = urlsplit(target).hostname
    for name, value in headers.items():
        if name.lower() == "host":
            try:
                if urlsplit(f"//{value.strip()}").hostname != wanted:
                    return False
            except ValueError:
                return False
    return True
