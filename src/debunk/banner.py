"""The name banner shown above the help text.

It only appears when a person is looking: never in a pipe, a file or a
pipeline log, and never as part of a report.
"""

from __future__ import annotations

import os
from typing import TextIO

# One row per line: the prompt, "de" and "bunk", kept apart so each can
# have its own colour.
_ART = (
    ("  ", r"          ", r" "),
    ("  ", r"    _     ", r" _              _    "),
    ("  ", r" __| |___ ", r"| |__ _  _ _ _ | |__ "),
    (">_", r"/ _` / -_)", r"| '_ \ || | ' \| / / "),
    ("  ", r"\__,_\___|", r"|_.__/\_,_|_||_|_\_\ "),
)
_TAGLINE = ("Re-test AI findings", "before you trust them")
_WIDTH = 33  # the art; a phone terminal is about 34 columns

_GREEN = "32"
_BOLD = "1"  # not white: white text disappears on a light terminal


def _columns(stream: TextIO) -> int:
    try:
        return os.get_terminal_size(stream.fileno()).columns or 80
    except (AttributeError, OSError, ValueError):
        return 80


def _paint(text: str, code: str, color: bool) -> str:
    return f"\033[{code}m{text}\033[0m" if color else text


def render(stream: TextIO | None) -> str:
    """The banner to write to `stream`, or "" if it is not a terminal."""
    isatty = getattr(stream, "isatty", None)
    if isatty is None or not isatty():
        return ""
    color = not os.environ.get("NO_COLOR")
    if _columns(stream) < _WIDTH:
        name = (
            _paint(">_ ", _GREEN, color)
            + _paint("de", _BOLD, color)
            + _paint("bunk", _GREEN, color)
        )
        return f"{name}\n\n"
    lines = [
        _paint(prompt, _GREEN, color)
        + " "
        + _paint(de, _BOLD, color)
        + _paint(bunk.rstrip(), _GREEN, color)
        for prompt, de, bunk in _ART
    ]
    return "\n".join([*lines[1:], *_TAGLINE]) + "\n\n"
