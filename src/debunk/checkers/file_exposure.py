"""Sensitive file exposure checker.

Fetches the claimed file, plus a "page that cannot exist" sibling to catch
servers that return 200 to everything.

CONFIRMED needs the whole response to be shaped like a sensitive file, not
merely to mention one, and where it holds a password or key, a value that
is not an obvious placeholder. A response that only mentions a signature is
INCONCLUSIVE, as is a bare commit id anywhere but .git/HEAD.
UNCONFIRMED needs a refusal, an empty reply, or the same page a made-up
address gets. Anything else that downloads may be a file debunk does not
recognise, so it is INCONCLUSIVE.
debunk never tries a secret, so it cannot know that it works.
"""

from __future__ import annotations

import re
from dataclasses import replace
from urllib.parse import unquote, urlsplit

from debunk.baseline import nonexistent_url, replay_request
from debunk.checkers.base import (
    Checker,
    Context,
    Result,
    confirmed,
    inconclusive,
    register,
    unconfirmed,
)
from debunk.differ import compare, same_page
from debunk.engine import Response
from debunk.json_secrets import CONFIRMED, MENTIONED, json_secret
from debunk.schema import Finding

_REDIRECT_CODES = (301, 302, 303, 307, 308)
_MIN_ENV_ASSIGNMENTS = 2

_KEY_LABEL = r"(?:RSA |EC |OPENSSH |DSA |)PRIVATE KEY-----"

# Loose patterns: something sensitive is mentioned. Never enough to CONFIRM.
_MENTIONS = tuple(
    re.compile(pattern, re.I | re.M)
    for pattern in (
        "-----BEGIN " + _KEY_LABEL,
        r"\[core\]|repositoryformatversion",
        r"^ref:\s*refs/",
        r"-- (MySQL dump|PostgreSQL database dump)|^CREATE TABLE\b",
        r":\{SHA\}|:\$apr1\$|:\$2[aby]\$",
        r"define\(\s*['\"]DB_(HOST|NAME|USER|PASSWORD)",
        r"aws_access_key_id\s*=|aws_secret_access_key\s*=",
        r"^(?:export\s+)?\w*"
        r"(?:SECRET|PASSWORD|TOKEN|API_KEY|PRIVATE_KEY|DATABASE_URL)\w*\s*=",
    )
)
_ENV_ASSIGNMENT = re.compile(r"^(?:export\s+)?[A-Z][A-Z0-9_]{2,}\s*=\s*\S+", re.M)

# Strict patterns: the response as a whole has the shape of the file.
_PRIVATE_KEY = re.compile(
    "-----BEGIN " + _KEY_LABEL + r"\n(?P<body>[A-Za-z0-9+/=\s]{40,}?)"
    "-----END " + _KEY_LABEL
)
_GIT_HEAD = re.compile(r"ref: refs/\S+")
# A detached HEAD holds only a commit id (SHA-1 or SHA-256).
_COMMIT_ID = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")
_SQL_HEADER = re.compile(
    r"(?:--[ \t]*\n)*-- (?:MySQL dump|PostgreSQL database dump)"
)
_HTPASSWD_LINE = re.compile(r"[^\s:<>]+:(?:\{SHA\}|\$apr1\$|\$2[aby]\$)\S+")
_PHP_PASSWORD = re.compile(
    r"define\(\s*['\"]DB_PASSWORD['\"]\s*,\s*(['\"])(?P<value>.*?)\1", re.I
)
_ASSIGNMENT = re.compile(r"(?:export\s+)?([A-Za-z_]\w*)\s*=\s*(.*)")
_SECRET_NAME = re.compile(
    r"(?:SECRET|SECRET_KEY|SECRET_ACCESS_KEY|PASSWORD|PASSWD|TOKEN|API_KEY|"
    r"PRIVATE_KEY|DATABASE_URL)$",
    re.I,
)
_PLACEHOLDER = re.compile(
    r"|change[-_ ]?me|replace[-_ ]?me|password|secret|example|placeholder|"
    r"dummy|test|todo|none|null|true|false|\d{1,5}|x{3,}|\*{3,}|\.{3,}|"
    r"<.*>|\$\{.*\}|\{\{.*\}\}|your[-_ ].*|.*[-_ ]here",
    re.I,
)


def _is_real_value(value: str) -> bool:
    return not _PLACEHOLDER.fullmatch(value.strip().strip("'\""))


def _assignments(lines: list[str]) -> list[tuple[str, str]] | None:
    """Name and value pairs, or None if any line is something else."""
    pairs = []
    for line in lines:
        match = _ASSIGNMENT.fullmatch(line)
        if match is None:
            return None
        pairs.append((match.group(1), match.group(2)))
    return pairs


def _has_secret(pairs: list[tuple[str, str]] | None) -> bool:
    return any(
        _SECRET_NAME.search(name) and _is_real_value(value)
        for name, value in pairs or ()
    )


def _is_placeholder(value: str) -> bool:
    return not _is_real_value(value)


def _file_shape(text: str, url: str) -> str | None:
    """Name the sensitive file this response is, or None if unproven."""
    body = text.lstrip("\ufeff").replace("\r\n", "\n").strip()
    lines = [line.strip() for line in body.split("\n")]
    lines = [line for line in lines if line and not line.startswith(("#", ";"))]
    if not lines:
        return None
    if _PRIVATE_KEY.match(body):
        return "a private key"
    if lines[0] == "[core]" and "repositoryformatversion" in body:
        return "a .git repository config"
    if _GIT_HEAD.fullmatch(body):
        return "a .git HEAD file"
    if _COMMIT_ID.fullmatch(body):
        # Checksums and version files look the same, so the path must agree.
        is_head = unquote(urlsplit(url).path).endswith("/.git/HEAD")
        return "a detached .git HEAD file" if is_head else None
    if body.startswith("{"):
        if json_secret(body, _is_placeholder) == CONFIRMED:
            return "a JSON config with a secret"
        return None
    if _SQL_HEADER.match(body):
        return "a database dump"
    if all(_HTPASSWD_LINE.fullmatch(line) for line in lines):
        return "an htpasswd credentials file"
    if body.startswith("<?php"):
        match = _PHP_PASSWORD.search(body)
        if match and _is_real_value(match.group("value")):
            return "a PHP database config"
        return None
    if lines[0].startswith("["):
        settings = [line for line in lines if not line.startswith("[")]
        pairs = _assignments(settings)
        if _has_secret(pairs) and any(
            name.lower().startswith("aws_") for name, _ in pairs or ()
        ):
            return "AWS credentials"
        return None
    if _has_secret(_assignments(lines)):
        return "an .env file with a secret-looking variable"
    return None


def _mentions_secret(text: str) -> bool:
    if _COMMIT_ID.fullmatch(text.strip()):
        return True
    if json_secret(text.strip(), _is_placeholder) == MENTIONED:
        return True
    if any(pattern.search(text) for pattern in _MENTIONS):
        return True
    return len(_ENV_ASSIGNMENT.findall(text)) >= _MIN_ENV_ASSIGNMENTS


def _server_problem(replay: Response, catchall: Response) -> Result | None:
    for label, resp in (("replay", replay), ("catch-all probe", catchall)):
        if resp.status == 429 or resp.status >= 500:
            return inconclusive(
                f"{label} request got HTTP {resp.status}: "
                "server unavailable or rate limiting"
            )
    return None


def _same_as_made_up(replay: Response, catchall: Response, probes) -> bool:
    """True when the server answers a made-up address the same way."""
    asked, made_up = (urlsplit(url).path for url in probes)
    return compare(catchall, replay, made_up, asked).identical


@register
class FileExposure(Checker):
    vuln_class = "file_exposure"

    def check(self, finding: Finding, ctx: Context) -> Result:
        replay_probe = replace(replay_request(finding), method="GET")
        replay = ctx.send(replay_probe, follow=False)
        catchall_probe = replace(replay_probe, url=nonexistent_url(replay_probe.url))
        catchall = ctx.send(catchall_probe, follow=False)

        problem = _server_problem(replay, catchall)
        if problem is not None:
            return problem
        if replay.status in _REDIRECT_CODES or replay.status >= 400:
            return unconfirmed(
                f"replay returned HTTP {replay.status}, not a successful "
                "response; the file does not appear to be exposed"
            )
        if replay.truncated:
            return inconclusive(
                "response was cut at the size limit before a signature "
                "could be checked"
            )

        label = _file_shape(replay.text, replay_probe.url)
        if label is None:
            if _mentions_secret(replay.text):
                return inconclusive(
                    "the response mentions something sensitive but is not "
                    "shaped like a secret file with a real-looking value; "
                    "check it by hand",
                    f"replay status {replay.status}",
                )
            if not replay.body.strip():
                return unconfirmed("the server sent an empty reply")
            probes = (replay_probe.url, catchall_probe.url)
            if _same_as_made_up(replay, catchall, probes):
                return unconfirmed(
                    "the server sends the same page for a made-up address, "
                    "so this is not the file"
                )
            return inconclusive(
                "something was served that debunk does not recognise as a "
                "secret file; open it and check by hand",
                f"replay status {replay.status}",
            )

        if catchall.status == 200:
            # Judged as if at the same path: only the content is compared.
            catchall_label = _file_shape(catchall.text, replay_probe.url)
            diff = compare(replay, catchall)
            if catchall_label == label or same_page(diff):
                return inconclusive(
                    "a nonexistent sibling path also returned HTTP 200 "
                    "with a matching signature; this server may return "
                    "200 to everything (catch-all)",
                    f"catch-all status {catchall.status}",
                )

        return confirmed(
            f"the response is shaped like {label}, and a nonexistent "
            "sibling path is not",
            f"replay status {replay.status}, catch-all status {catchall.status}",
        )
