"""Spot an attack that sits after "#" in the address.

A browser never sends that part to the server; only a script in the page can
read it. debunk does not run JavaScript, so it cannot test such a claim, and
must not say it is UNCONFIRMED.
"""

from __future__ import annotations

from urllib.parse import quote, unquote

from debunk.baseline import _swap_payload, replay_request
from debunk.schema import Finding

# Shorter payloads ("1") turn up inside ordinary anchors such as #section1.
_MIN_PAYLOAD_INSIDE = 4


def _carries_attack(url: str, payload: str) -> bool:
    _, mark, fragment = url.partition("#")
    if not mark or not fragment:
        return False
    # "#/page" and "#!page" are page addresses a script reads, and so is
    # "#name=value". A plain "#results" is only a place to scroll to.
    if fragment.startswith(("/", "!")) or "=" in fragment:
        return True
    if not payload:
        return False
    text = unquote(fragment)
    if payload in (text, "#" + text):
        return True
    if len(payload) >= _MIN_PAYLOAD_INSIDE and payload in text:
        return True
    # A payload with its own unencoded "#" is cut in two there.
    return "#" in payload and payload in unquote(url)


def attack_after_hash(finding: Finding) -> bool:
    urls = [replay_request(finding).url]
    # For XSS the target is the page the claim is about, even when the
    # finding also gives a request of its own.
    if finding.vuln_class == "xss_reflected":
        urls.append(finding.target)
    return any(_carries_attack(url, finding.payload) for url in urls)


def _hash_route(url: str) -> bool:
    return url.partition("#")[2].startswith(("/", "!"))


def _with_hash_param(url: str, name: str, value: str) -> str:
    """Set a parameter inside a "#/route?x=y" address."""
    base, _, fragment = url.partition("#")
    route, _, query = fragment.partition("?")
    pieces = [p for p in query.split("&") if p]
    new = f"{quote(name, safe='')}={quote(value, safe='')}"
    for i, piece in enumerate(pieces):
        if unquote(piece.partition("=")[0]) == name:
            pieces[i] = new
            break
    else:
        pieces.append(new)
    return f"{base}#{route}?{'&'.join(pieces)}"


def _swap_in_fragment(url: str, payload: str, value: str) -> str | None:
    base, mark, fragment = url.partition("#")
    decoded = unquote(fragment)
    if not mark or payload not in decoded:
        return None
    return base + "#" + quote(decoded.replace(payload, value), safe="/?=&:@!")


def attack_url(finding: Finding, value: str | None = None) -> str | None:
    """The address to open in a browser, with `value` in place of the payload
    (the harmless comparison). None if it cannot be built safely."""
    payload = finding.payload
    shown = payload if value is None else value
    target = finding.target
    if finding.parameter and _hash_route(target):
        return _with_hash_param(target, finding.parameter, shown)
    for url in (replay_request(finding).url, target):
        if not _carries_attack(url, payload):
            continue
        if shown == payload:
            return url
        return _swap_payload(url, payload, shown) or _swap_in_fragment(
            url, payload, shown
        )
    return None
