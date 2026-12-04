"""Find secrets in a response that is wholly a JSON object.

Public JSON is full of words like "password": translations, form schemas, API
examples. So `confirmed` needs a key that names a private secret AND a value
that looks machine-made. Anything weaker is only `mentioned`, which the
checker reports as INCONCLUSIVE.
"""

from __future__ import annotations

import json
import re

CONFIRMED = "confirmed"
MENTIONED = "mentioned"

# Compared with the key in lower case, without "_", "-" or ".".
_PRIVATE_NAMES = (
    "password",
    "passwd",
    "dbpass",
    "dbpwd",
    "clientsecret",
    "appsecret",
    "secretkey",
    "secretaccesskey",
    "privatekey",
)
_URL_NAMES = ("databaseurl", "databaseuri", "connectionstring")
# Tokens and API keys are often public on purpose, so never enough to confirm.
_ANY_SECRET = re.compile(r"pass(word|wd)|secret|token|apikey|privatekey")
_DESCRIBES = frozenset(
    "example examples properties schema definitions components paths mock "
    "mocks fixtures openapi swagger $schema".split()
)
# Paths, references, page selectors and validation rules such as "required|min:8".
_NOT_A_VALUE = re.compile(
    r"(?i)^([/$%{<#.\[]|https?:|env:|vault:|arn:|enc[\[(:]|required|string|min|max)|.*\|"
)
_LOGIN_IN_URL = re.compile(r"^[a-z][a-z0-9+.-]*://[^/\s:@]*:(?P<pw>[^/\s@]+)@", re.I)
_PEM = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----\s*[A-Za-z0-9+/=\s]{40,}")


def _machine_made(value: str, is_placeholder) -> bool:
    """Six or more characters, no spaces, with both letters and digits."""
    return (
        len(value) >= 6
        and not any(char.isspace() for char in value)
        and any(char.isdigit() for char in value)
        and any(char.isalpha() for char in value)
        and not _NOT_A_VALUE.match(value)
        and not is_placeholder(value)
    )


def _is_secret(name: str, value: str, is_placeholder) -> bool:
    login = _LOGIN_IN_URL.match(value)
    if login and name.endswith(_URL_NAMES):
        return not is_placeholder(login.group("pw"))
    if not name.endswith(_PRIVATE_NAMES):
        return False
    return bool(_PEM.match(value)) or _machine_made(value, is_placeholder)


def json_secret(text: str, is_placeholder) -> str | None:
    """CONFIRMED, MENTIONED, or None (also None if this is not a JSON object)."""
    try:
        document = json.loads(text.lstrip("﻿"))
    except (ValueError, RecursionError):
        return None
    if not isinstance(document, dict):
        return None
    found = None
    pending = [(document, False)]  # (node, inside an example or schema)
    while pending:
        node, described = pending.pop()
        if isinstance(node, list):
            pending.extend((item, described) for item in node)
            continue
        if not isinstance(node, dict):
            continue
        described = described or any(key.lower() in _DESCRIBES for key in node)
        for key, value in node.items():
            name = re.sub(r"[_.-]", "", key.lower())
            if not isinstance(value, str):
                pending.append((value, described or key.lower() in _DESCRIBES))
                continue
            if not described and _is_secret(name, value, is_placeholder):
                return CONFIRMED
            if _ANY_SECRET.search(name) or name.endswith(_URL_NAMES):
                if value and not is_placeholder(value):
                    found = MENTIONED
    return found
