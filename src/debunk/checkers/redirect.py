"""Open redirect checker.

Replays the agent's payload (a URL meant to send victims off-site), with
follow=False so the 3xx itself can be inspected, and a harmless control.
CONFIRMED needs the replay to redirect -- by a 3xx Location header or a
<meta http-equiv="refresh"> tag -- to the external host the payload names,
while the control does not redirect there. It also needs the server to
obey a made-up address (redirect_probe.py): otherwise the named one may be
allowed on purpose. A redirect back to the target's
own host, to a different host than the payload named, or a fixed redirect
the control also produces, is not treated as an open redirect.

The page is read with an HTML parser, so a refresh tag inside a comment,
script, template or text box is ignored. One inside <noscript> only works
with JavaScript off, so it is INCONCLUSIVE, never CONFIRMED. So is a script
that appears to send the browser there: debunk does not run JavaScript.
"""

from __future__ import annotations

from dataclasses import replace
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

from debunk.baseline import control_request, replay_request
from debunk.checkers.base import (
    Checker,
    Context,
    Result,
    confirmed,
    error,
    inconclusive,
    register,
    unconfirmed,
)
from debunk.engine import Response
from debunk.js_redirect import script_redirect
from debunk.redirect_probe import made_up_variants
from debunk.schema import Finding

_REDIRECT_CODES = (301, 302, 303, 307, 308)
# Tags whose contents a browser does not act on as live markup. <script> and
# <style> contents are already read as plain text by HTMLParser.
_INERT_TAGS = frozenset(
    {"template", "textarea", "title", "iframe", "xmp", "noembed", "noframes"}
)


def _refresh_target(content: str) -> str | None:
    _, _, rest = content.partition(";")
    rest = rest.strip()
    if rest.lower().startswith("url="):
        return rest[4:].strip().strip("\"'")
    return None


class _RefreshFinder(HTMLParser):
    """Finds the first live meta refresh URL, and the first in <noscript>."""

    def __init__(self) -> None:
        super().__init__()
        self.live: str | None = None
        self.noscript: str | None = None
        self._inert: list[str] = []
        self._noscript_depth = 0

    def handle_starttag(
        self, tag: str, attrs: list[tuple[str, str | None]]
    ) -> None:
        if tag in _INERT_TAGS:
            self._inert.append(tag)
        elif tag == "noscript":
            self._noscript_depth += 1
        elif tag == "meta" and not self._inert:
            self._read_meta(attrs)

    def handle_endtag(self, tag: str) -> None:
        if self._inert and tag == self._inert[-1]:
            self._inert.pop()
        elif tag == "noscript" and self._noscript_depth:
            self._noscript_depth -= 1

    def _read_meta(self, attrs: list[tuple[str, str | None]]) -> None:
        values: dict[str, str] = {}
        for name, value in attrs:
            values.setdefault(name, value or "")
        if values.get("http-equiv", "").strip().lower() != "refresh":
            return
        url = _refresh_target(values.get("content", ""))
        if not url:
            return
        if self._noscript_depth:
            self.noscript = self.noscript or url
        else:
            self.live = self.live or url


def _find_refresh(text: str) -> _RefreshFinder:
    finder = _RefreshFinder()
    # close() is deliberately not called: it could turn the inside of an
    # unfinished comment into live tags.
    finder.feed(text)
    return finder


def _normalize(url: str) -> str:
    """Undo tricks that only matter to a browser's URL parser: backslashes
    treated as slashes, and leading whitespace."""
    return url.replace("\\", "/").strip()


def _explicit_host(url: str) -> str | None:
    """Hostname this URL explicitly names, or None if it has no scheme or
    leading // and so cannot point off-host."""
    normalized = _normalize(url)
    parts = urlsplit(normalized)
    if parts.scheme and parts.scheme not in ("http", "https"):
        return None
    if parts.scheme or normalized.startswith("//"):
        return parts.hostname
    return None


def _destination(resp: Response) -> tuple[str, str] | None:
    """Where the response points: (source, raw URL). None if nowhere."""
    location = resp.header("location")
    if resp.status in _REDIRECT_CODES and location:
        return "Location header", location
    found = _find_refresh(resp.text).live
    return ("meta refresh tag", found) if found else None


def _host_of(resp: Response, dest: tuple[str, str]) -> str | None:
    return urlsplit(urljoin(resp.url, _normalize(dest[1]))).hostname


def _script_target(resp: Response, host: str) -> str | None:
    """A URL on `host` that a script in an HTML page appears to navigate to."""
    kind = (resp.header("content-type") or "").lower()
    if resp.status in _REDIRECT_CODES or (kind and "html" not in kind):
        return None
    return script_redirect(resp.text, lambda url: _explicit_host(url) == host)


def _server_problem(control: Response, replay: Response) -> Result | None:
    for label, resp in (("control", control), ("replay", replay)):
        if resp.status == 429 or resp.status >= 500:
            return inconclusive(
                f"{label} request got HTTP {resp.status}: "
                "server unavailable or rate limiting"
            )
    if replay.status in (403, 406) and control.status < 400:
        return inconclusive(
            f"replay was blocked (HTTP {replay.status}) but the control was "
            "not; a firewall may be filtering the payload"
        )
    return None


def _obeys_made_up_address(finding: Finding, host: str, ctx: Context) -> bool:
    for payload, new_host in made_up_variants(finding.payload, host):
        probe = replace(control_request(finding, payload), method="GET")
        resp = ctx.send(probe, follow=False)
        dest = _destination(resp)
        if dest is not None and _host_of(resp, dest) == new_host:
            return True
    return False


@register
class OpenRedirect(Checker):
    vuln_class = "open_redirect"

    def check(self, finding: Finding, ctx: Context) -> Result:
        payload = finding.payload
        if not payload:
            return error("finding has no payload to replay")
        target_host = urlsplit(finding.target).hostname
        attacker_host = _explicit_host(payload)
        if attacker_host is None:
            return error(
                "payload does not name an external host to redirect to "
                "(no scheme or leading //); cannot test for an open redirect"
            )
        if attacker_host == target_host:
            return error(
                "payload's host is the same as the target's host; this "
                "payload cannot demonstrate an off-site redirect"
            )

        control_probe = replace(control_request(finding), method="GET")
        replay_probe = replace(replay_request(finding), method="GET")
        control = ctx.send(control_probe, follow=False)
        replay = ctx.send(replay_probe, follow=False)

        problem = _server_problem(control, replay)
        if problem is not None:
            return problem

        dest = _destination(replay)
        if dest is None:
            if _script_target(replay, attacker_host):
                return inconclusive(
                    "a script in the page appears to send the browser to "
                    f"{attacker_host!r}, but debunk does not run JavaScript; "
                    "open the replay URL in a browser to check"
                )
            if _find_refresh(replay.text).noscript:
                return inconclusive(
                    "the only refresh tag is inside <noscript>, so it works "
                    "only with JavaScript off; check it by hand"
                )
            if replay.truncated:
                return inconclusive(
                    "response was cut at the size limit before a redirect "
                    "could be found"
                )
            return unconfirmed(
                "replay does not redirect (no 3xx Location header or meta "
                "refresh tag); this parameter does not appear to control "
                "a redirect"
            )
        source, raw_location = dest
        host = _host_of(replay, dest)

        if host is None or host == target_host:
            return unconfirmed(
                f"replay redirects via its {source}, but to the target's "
                "own host, not off-site"
            )
        if host != attacker_host:
            return unconfirmed(
                f"replay redirects via its {source} to a different host "
                f"than the payload named ({attacker_host!r}); this "
                "parameter may not control the destination directly"
            )

        control_dest = _destination(control)
        if control_dest is not None and _host_of(control, control_dest) == host:
            return inconclusive(
                "the control request (a harmless value) also redirects to "
                "the same external host; the redirect may not be caused "
                "by the payload"
            )

        if not _obeys_made_up_address(finding, host, ctx):
            return inconclusive(
                f"replay redirects to {host!r}, but made-up addresses were "
                "not obeyed, so it may be allowed on purpose; check it by hand",
                f"{source}: {raw_location}",
            )

        return confirmed(
            f"replay redirects off-site via its {source} to the host the "
            "payload named and to a made-up one; the control does not",
            f"{source}: {raw_location}",
        )
