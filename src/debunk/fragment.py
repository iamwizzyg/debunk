"""Spot an attack that sits after "#" in the address.

A browser never sends that part to the server; only a script in the page can
read it. debunk does not run JavaScript, so it cannot test such a claim, and
must not say it is UNCONFIRMED.
"""

from __future__ import annotations

from urllib.parse import unquote

from debunk.baseline import replay_request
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
