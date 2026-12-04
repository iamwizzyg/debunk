"""Spot a page script that appears to send the browser to another host.

debunk never runs JavaScript, so a hit cannot prove a redirect: the line may
sit in a function nobody calls. The open redirect checker therefore reports a
hit as INCONCLUSIVE, never CONFIRMED.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from html.parser import HTMLParser

# <script type=...> values that a browser executes.
_SCRIPT_TYPES = frozenset(
    ("", "module", "text/javascript", "application/javascript")
    + ("application/x-javascript", "text/ecmascript", "application/ecmascript")
)
# Handlers that fire without the visitor doing anything.
_AUTO_HANDLERS = frozenset({"onload", "onerror", "onpageshow"})
# A /pattern/ literal is matched too, so a quote inside it is not a string.
_TOKEN = re.compile(
    r"//[^\n]*|/\*.*?\*/"
    r"|(?P<before>[=(,:\[!&|?;{}]\s*)/(?![/*])"
    r"(?:\\.|\[(?:\\.|[^\]\\\n])*\]|[^/\\\n\[])+/"
    r"|\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'|`(?:\\.|[^`\\])*`",
    re.S,
)
# window["location"] means window.location.
_BRACKETS = re.compile(r"\[\s*§(\d+)§\s*\]")
_ESCAPE = re.compile(r"\\(?:u([0-9a-fA-F]{4})|x([0-9a-fA-F]{2})|(.))", re.S)
# location = X, window.location.href = X, location.assign(X) and .replace(X).
# "user.location = X" is a different thing, so a leading "." rules it out.
_NAVIGATE = re.compile(
    r"(?<![\w$.])(?:(?:window|document|self|top|parent|globalThis)\s*\.\s*)*"
    r"location(?:(?:\s*\.\s*href)?\s*=(?!=)|\s*\.\s*(?:assign|replace)\s*\()"
    r"\s*(?P<arg>[^;\n}]*)"
)
_ONLY_A_STRING = re.compile(r"§(\d+)§\s*(?:\)|,|$)")
_STARTS_WITH_STRING = re.compile(r"§(\d+)§")


def _unescape(match: re.Match[str]) -> str:
    code = match.group(1) or match.group(2)
    return chr(int(code, 16)) if code else match.group(3)


def _split_strings(script: str) -> tuple[str, list[str]]:
    """Drop comments and swap each string literal for a numbered marker."""
    strings: list[str] = []

    def swap(match: re.Match[str]) -> str:
        token = match.group(0)
        if match.group("before"):
            return f"{match.group('before')}0"
        if token.startswith("/"):
            return " "
        strings.append(_ESCAPE.sub(_unescape, token[1:-1]))
        return f"§{len(strings) - 1}§"

    def dotted(match: re.Match[str]) -> str:
        name = strings[int(match.group(1))]
        return f".{name}" if name in ("location", "href") else match.group(0)

    code = _TOKEN.sub(swap, script.replace("§", " "))
    return _BRACKETS.sub(dotted, code), strings


def _navigates(script: str, wanted: Callable[[str], bool]) -> str | None:
    code, strings = _split_strings(script)
    for match in _NAVIGATE.finditer(code):
        arg = match.group("arg").strip()
        only = _ONLY_A_STRING.match(arg)
        if only:
            # A fixed destination: it counts only if it is the wanted one.
            candidates = [strings[int(only.group(1))]]
        else:
            # A computed destination (variable or joined text).
            first = _STARTS_WITH_STRING.match(arg)
            if first and strings[int(first.group(1))].startswith("/"):
                if not strings[int(first.group(1))].startswith("//"):
                    continue  # begins with a path on the same site
            candidates = strings
        for url in candidates:
            if wanted(url):
                return url
    return None


class _ScriptCollector(HTMLParser):
    """Collects the code a browser runs without any click."""

    def __init__(self) -> None:
        super().__init__()
        self.scripts: list[str] = []
        self._buffer: list[str] | None = None
        self._inert = 0

    def handle_starttag(
        self, tag: str, attrs: list[tuple[str, str | None]]
    ) -> None:
        if tag in ("template", "noscript", "textarea", "title"):
            self._inert += 1
            return
        if self._inert:
            return
        values: dict[str, str] = {}
        for name, value in attrs:
            values.setdefault(name, value or "")
        self.scripts += [v for k, v in values.items() if k in _AUTO_HANDLERS]
        kind = values.get("type", "").strip().lower()
        if tag == "script" and "src" not in values and kind in _SCRIPT_TYPES:
            self._buffer = []

    def handle_startendtag(
        self, tag: str, attrs: list[tuple[str, str | None]]
    ) -> None:
        if tag != "script":
            super().handle_startendtag(tag, attrs)

    def handle_endtag(self, tag: str) -> None:
        if tag in ("template", "noscript", "textarea", "title"):
            self._inert = max(0, self._inert - 1)
        elif tag == "script" and self._buffer is not None:
            self.scripts.append("".join(self._buffer))
            self._buffer = None

    def handle_data(self, data: str) -> None:
        if self._buffer is not None:
            self._buffer.append(data)


def script_redirect(page: str, wanted: Callable[[str], bool]) -> str | None:
    """The first URL passing `wanted` that a script appears to navigate to."""
    collector = _ScriptCollector()
    collector.feed(page)
    for script in collector.scripts:
        url = _navigates(script, wanted)
        if url is not None:
            return url
    return None
