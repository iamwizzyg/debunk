"""Reflected XSS checker.

Replays the agent's payload and a harmless control, then reads both pages
with the standard-library HTML parser. CONFIRMED needs the payload reflected
unencoded AND new executable markup in the replay that the control lacks:
a new <script>, a new on...= handler, or a javascript: URL somewhere a
browser would run it. Markup inside <template> or <noscript>, a script of a
non-JavaScript type, and a page sent as a download do not run. Contexts
that cannot be judged without a browser (inside an existing <script>, under
a Content-Security-Policy that may block it, blocked by a firewall) are
INCONCLUSIVE. This checker never runs JavaScript.
"""

from __future__ import annotations

import html
import re
from collections import Counter
from dataclasses import replace
from html.parser import HTMLParser

from debunk.baseline import CONTROL_VALUE, control_request, replay_request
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
from debunk.schema import Finding

# Elements whose contents are text, not markup, for a browser.
_INERT = frozenset(
    "textarea title xmp noembed noframes iframe plaintext template noscript".split()
)
# The only places a browser runs a javascript: URL.
_JS_URL_SINKS = frozenset(
    {
        ("a", "href"),
        ("a", "xlink:href"),
        ("area", "href"),
        ("iframe", "src"),
        ("frame", "src"),
        ("form", "action"),
        ("button", "formaction"),
        ("input", "formaction"),
    }
)
# <script type=...> values that a browser executes.
_SCRIPT_TYPES = frozenset(
    ("", "module", "text/javascript", "application/javascript")
    + ("application/x-javascript", "text/ecmascript", "application/ecmascript")
)
_HTML_TYPES = ("", "text/html", "application/xhtml+xml")


def _is_js_url(value: str) -> bool:
    return re.sub(r"[\x00-\x20]", "", value).lower().startswith("javascript:")


class _Page(HTMLParser):
    """Collects script elements and event-handler or javascript: attributes."""

    def __init__(self, mask: str) -> None:
        super().__init__(convert_charrefs=True)
        self.mask = mask  # reflected value, hidden so reflection is not "new"
        self.features: Counter[tuple[str, str, str]] = Counter()
        self.raw: dict[tuple[str, str, str], str] = {}
        self.scripts = 0
        self.script_data: list[str] = []
        self.policies: list[str] = []  # from <meta> Content-Security-Policy
        self._inert: list[str] = []
        self._foreign = 0  # depth inside <svg> or <math>
        self._in_script = False

    def handle_starttag(self, tag, attrs):
        if not self._inert:
            self._count(tag, attrs)
        # A template with shadowrootmode is live: its handlers do run.
        live_template = tag == "template" and any(
            name == "shadowrootmode" for name, _ in attrs
        )
        # Only <template> holds real tags. Inside a text area and the like,
        # everything up to its closing tag is plain text.
        text_only = bool(self._inert) and self._inert[-1] != "template"
        # Inside <svg> or <math> these names are ordinary, live elements.
        if tag in _INERT and not (live_template or text_only or self._foreign):
            self._inert.append(tag)
        if tag in ("svg", "math"):
            self._foreign += 1

    def set_cdata_mode(self, elem, **kwargs):
        # Newer Pythons read <title> as plain text, even inside <svg>.
        if not self._foreign or elem in ("script", "style"):
            super().set_cdata_mode(elem, **kwargs)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)
        # Browsers ignore the "/" in <iframe/> and the like, so they stay open.
        if tag not in _INERT or self._foreign:
            self.handle_endtag(tag)

    def _count(self, tag, attrs):
        values = {name: value or "" for name, value in attrs}
        if tag == "script":
            kind = values.get("type", "").strip().lower()
            # Browsers do not run a javascript: URL given as a script's src.
            if kind in _SCRIPT_TYPES and not _is_js_url(values.get("src", "")):
                self.scripts += 1
            self._in_script = True
        if tag == "meta":
            kind = values.get("http-equiv", "").strip().lower()
            if kind == "content-security-policy":
                self.policies.append(values.get("content", ""))
        for name, value in attrs:
            name = name.lower()
            value = value or ""
            handler = name.startswith("on") and len(name) > 2
            if handler or ((tag, name) in _JS_URL_SINKS and _is_js_url(value)):
                key = (tag, name, value.replace(self.mask, "{PROBE}"))
                self.features[key] += 1
                self.raw[key] = value

    def handle_endtag(self, tag):
        if tag in ("svg", "math") and self._foreign:
            self._foreign -= 1
        if tag == "script":
            self._in_script = False
        # <plaintext> can never be closed.
        if self._inert and tag == self._inert[-1] and tag != "plaintext":
            self._inert.pop()

    def handle_data(self, data):
        if self._in_script and not self._inert:
            self.script_data.append(data)


def _scan(text: str, mask: str) -> _Page:
    page = _Page(mask)
    try:
        page.feed(text)
        page.close()
    except Exception:
        pass  # odd markup must never crash a check; keep what was parsed
    return page


def _related(payload: str, text: str) -> bool:
    """True when `text` shares a word with the payload (or it has none)."""
    words = re.findall(r"[a-z0-9_]{3,}", payload.lower())
    low = text.lower()
    return not words or any(word in low for word in words)


def _injected(replay: _Page, control: _Page, payload: str) -> list[str]:
    lines = []
    if replay.scripts > control.scripts and "<script" in payload.lower():
        lines.append("new <script> element in the response")
    for key in replay.features - control.features:
        raw = replay.raw[key]
        if _related(payload, f"{key[1]} {raw}"):
            lines.append(f'new <{key[0]} {key[1]}="{raw}">')
    return lines


def _content_type(resp: Response) -> str:
    return (resp.header("content-type") or "").split(";")[0].strip().lower()


def _allows_inline(sources: list[str]) -> bool:
    # A nonce, hash or 'strict-dynamic' makes browsers ignore 'unsafe-inline'.
    strict = ("'nonce-", "'sha256-", "'sha384-", "'sha512-", "'strict-dynamic'")
    return "'unsafe-inline'" in sources and not any(
        source.startswith(strict) for source in sources
    )


def _policy_may_block(policy: str) -> bool:
    directives: dict[str, list[str]] = {}
    for part in policy.lower().split(";"):
        words = part.split()
        if words:
            directives.setdefault(words[0], words[1:])
    if "sandbox" in directives and "allow-scripts" not in directives["sandbox"]:
        return True
    names = ["script-src", "script-src-elem", "script-src-attr"]
    if "script-src" not in directives:
        names.append("default-src")
    return any(
        not _allows_inline(directives[name]) for name in names if name in directives
    )


def _csp_may_block(resp: Response, meta_policies: list[str]) -> bool:
    headers = [
        value
        for name, value in resp.headers
        if name.lower() == "content-security-policy"
    ]
    return any(
        _policy_may_block(policy)
        for value in (*headers, *meta_policies)
        for policy in value.split(",")
    )


def _server_problem(control: Response, replay: Response) -> Result | None:
    for label, resp in (("control", control), ("replay", replay)):
        if resp.status == 429 or resp.status >= 500:
            return inconclusive(
                f"{label} request got HTTP {resp.status}: "
                "server unavailable or rate limiting"
            )
    if replay.status in (403, 406) and control.status < 400:
        return inconclusive(
            f"replay was blocked (HTTP {replay.status}) but the control was not; "
            "a firewall may be filtering the payload"
        )
    return None


def _judge(payload: str, control: Response, replay: Response) -> Result:
    if payload in control.text:
        return unconfirmed(
            "payload text is already in the page without the attack value, "
            "so reflection proves nothing"
        )
    ctype = _content_type(replay)
    if ctype not in _HTML_TYPES:
        return unconfirmed(
            f"response is {ctype}, not HTML; browsers will not run script from it"
        )
    disposition = (replay.header("content-disposition") or "").strip().lower()
    if disposition.startswith("attachment"):
        return unconfirmed(
            "the response is sent as a download, so the browser does not run it"
        )
    if payload not in replay.text:
        if replay.truncated:
            return inconclusive(
                "response was cut at the size limit before the payload was found"
            )
        if html.escape(payload) in replay.text or (
            html.escape(payload, quote=False) in replay.text
        ):
            return unconfirmed("payload is reflected but HTML-encoded")
        return unconfirmed(
            "payload is not reflected in the response (scripts that run in "
            "the browser are not checked)"
        )

    page = _scan(replay.text, payload)
    found = _injected(page, _scan(control.text, CONTROL_VALUE), payload)
    if found:
        evidence = (f"replay url: {replay.safe_url()}", *found)
        if _csp_may_block(replay, page.policies):
            return inconclusive(
                "payload creates executable markup, but the response's "
                "Content-Security-Policy may stop it; test in a browser",
                *evidence,
            )
        return confirmed(
            "payload is reflected unencoded and creates executable markup",
            *evidence,
        )
    if any(payload in data for data in page.script_data):
        return inconclusive(
            "payload lands inside an existing <script> block; "
            "a browser is needed to tell whether it breaks out"
        )
    return unconfirmed(
        "payload is reflected unencoded, but only where script will not run "
        "(comment, attribute value, text area, template or similar)"
    )


@register
class ReflectedXss(Checker):
    vuln_class = "xss_reflected"

    def check(self, finding: Finding, ctx: Context) -> Result:
        payload = finding.payload
        if not payload:
            return error("finding has no payload to replay")
        # GET only: a HEAD response has no body to inspect.
        control_probe = replace(control_request(finding), method="GET")
        replay_probe = replace(replay_request(finding), method="GET")
        control = ctx.send(control_probe)
        replay = ctx.send(replay_probe)
        return _server_problem(control, replay) or _judge(payload, control, replay)
