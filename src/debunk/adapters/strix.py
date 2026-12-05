"""Strix 1.7.1: turn a run directory into a draft debunk findings file.

Strix writes strix_runs/<run>/vulnerabilities.json, a JSON list of reports.
A report states a title, target, and sometimes endpoint, method and CWE. It
does not state which parameter was attacked or what was sent; that is only in
free text. debunk does not guess it, because testing the wrong thing could
call a real hole UNCONFIRMED. So this adapter makes a draft for a person to
finish, and sends nothing.

Only vulnerabilities.json is read. Report text is written by an AI agent, so
it is treated as untrusted. The proof of concept is not copied into the draft.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit, urlunsplit

from debunk.adapters.base import Adapter, AdapterError, register
from debunk.schema import SCHEMA_VERSION, LoadResult, parse_document

REPORTS_NAME = "vulnerabilities.json"
_MAX_BYTES = 20_000_000

# CWE ids that match one debunk check. Broad ids such as CWE-200 or CWE-862
# are left out on purpose: the wrong check could give a wrong UNCONFIRMED.
CWE_CLASSES = {
    "CWE-79": "xss_reflected",
    "CWE-89": "sqli_boolean",
    "CWE-601": "open_redirect",
    "CWE-639": "idor",
    "CWE-287": "auth_bypass",
    "CWE-306": "auth_bypass",
    "CWE-527": "file_exposure",
    "CWE-530": "file_exposure",
    "CWE-538": "file_exposure",
    "CWE-552": "file_exposure",
}
TODO = {
    "xss_reflected": "fill in parameter and payload (XSS must be reflected)",
    "sqli_boolean": "fill in parameter and a true condition as payload",
    "open_redirect": "fill in parameter and payload (the outside URL)",
    "idor": "fill in parameter, payload (the other id), victim_text, and a "
    "request with your login",
    "auth_bypass": "add the request that got in (method, url, headers) and "
    "protected_text",
    "file_exposure": "check the address is the exposed file itself",
}
# Code hosts: the "target" of a source-code scan, not a site to send tests to.
_CODE_HOSTS = frozenset({"github.com", "gitlab.com", "bitbucket.org"})
_PLACEHOLDER = re.compile(r"[{}<>*]|/:\w")


@dataclass
class Draft:
    document: dict
    added: list[tuple[str, str, str]] = field(default_factory=list)  # id, class, url
    skipped: list[tuple[str, str]] = field(default_factory=list)  # id, reason


def _text(report: dict, name: str) -> str:
    value = report.get(name)
    return value.strip() if isinstance(value, str) else ""


def _web_url(value: str) -> bool:
    try:
        parts = urlsplit(value)
        _ = parts.port
    except ValueError:
        return False
    return parts.scheme in ("http", "https") and bool(parts.hostname)


def _address(target: str, endpoint: str) -> str:
    """The URL a report points at. Raises ValueError with the reason."""
    # Some reports write the endpoint as "GET /path".
    endpoint = re.sub(r"^(GET|HEAD)\s+", "", endpoint)
    absolute = endpoint.lower().startswith(("http://", "https://"))
    if not _web_url(target):
        raise ValueError("target is not a web address (http:// or https://)")
    base = urlsplit(target)
    host = (base.hostname or "").lower()
    if host in _CODE_HOSTS or base.path.endswith(".git"):
        raise ValueError("target is a code repository, not a running website")
    if not endpoint:
        url = target
    elif absolute:
        other = urlsplit(endpoint)
        if (other.scheme, other.netloc.lower()) != (base.scheme, base.netloc.lower()):
            raise ValueError("endpoint is on a different server from the target")
        url = endpoint
    else:
        # Joined by hand: "//other.host" must stay a path on the target.
        url = urlunsplit((base.scheme, base.netloc, "", "", ""))
        url += "/" + endpoint.lstrip("/")
    if any(c.isspace() or ord(c) < 32 for c in url) or not _web_url(url):
        raise ValueError("endpoint is not a plain address; add this one by hand")
    if _PLACEHOLDER.search(urlsplit(url).path):
        raise ValueError("endpoint has a placeholder such as {id}")
    return url


def _entry(report: dict, finding_id: str) -> dict:
    """One draft finding. Raises ValueError with the reason it cannot be."""
    if _text(report, "finding_class").lower() == "dependency":
        raise ValueError("a dependency report; there is no request to replay")
    cwe = _text(report, "cwe").upper()
    vuln_class = CWE_CLASSES.get(cwe)
    if vuln_class is None:
        reason = f"{cwe} matches no debunk check" if cwe else "no CWE stated"
        raise ValueError(reason)
    method = _text(report, "method").upper()
    if method and method not in ("GET", "HEAD"):
        raise ValueError(f"found with {method}; debunk only sends GET and HEAD")
    url = _address(_text(report, "target"), _text(report, "endpoint"))
    # With nothing but the home page, a file check would test the wrong thing.
    if vuln_class == "file_exposure" and urlsplit(url).path in ("", "/"):
        raise ValueError("no path to the exposed file is stated")

    entry = {
        "id": finding_id,
        "class": vuln_class,
        "target": url,
        "title": _text(report, "title")[:500],
        "evidence": f"Strix {cwe}. See vulnerabilities/{finding_id}.md in the run.",
    }
    # No "request" block here: with one, debunk would send it as it stands
    # and ignore the parameter and payload filled in beside it.
    if vuln_class not in ("auth_bypass", "file_exposure"):
        entry.update(parameter="", payload="")
    if vuln_class == "idor":
        entry["victim_text"] = ""
    if vuln_class == "auth_bypass":
        entry["protected_text"] = ""
    return entry


def _read_reports(path: str) -> list:
    if not os.path.isdir(path):
        raise AdapterError(f"{path} is not a Strix run directory")
    reports_path = os.path.join(path, REPORTS_NAME)
    try:
        with open(reports_path, "rb") as handle:
            raw = handle.read(_MAX_BYTES + 1)
    except FileNotFoundError as exc:
        raise AdapterError(
            f"{reports_path} was not found. Strix writes it once a scan has "
            "a finding; point debunk at strix_runs/<run>"
        ) from exc
    except OSError as exc:
        raise AdapterError(f"cannot read {reports_path}: {exc.strerror}") from exc
    if len(raw) > _MAX_BYTES:
        raise AdapterError(f"{reports_path} is too large")
    try:
        data = json.loads(raw.decode("utf-8-sig"))
    except (ValueError, RecursionError) as exc:
        raise AdapterError(f"{reports_path} is not valid JSON") from exc
    if not isinstance(data, list):
        raise AdapterError(
            f"{reports_path} is not a list; this does not look like Strix 1.7.x"
        )
    return data


@register
class StrixAdapter(Adapter):
    name = "strix"

    def load(self, path: str) -> LoadResult:
        raise AdapterError(
            "Strix reports do not say what to send, so they cannot be tested "
            "directly. Make a draft with: debunk RUN_DIR --format strix "
            "--draft findings.json"
        )

    def draft(self, path: str) -> Draft:
        """Read a run directory. Anything not converted is listed with why."""
        draft = Draft({"schema_version": SCHEMA_VERSION, "findings": []})
        seen: set[str] = set()
        for index, report in enumerate(_read_reports(path), start=1):
            finding_id = f"report-{index}"
            try:
                if not isinstance(report, dict):
                    raise ValueError("not a report object")
                stated = _text(report, "id")
                if re.fullmatch(r"[\w.-]{1,200}", stated):
                    finding_id = stated
                if finding_id in seen:
                    raise ValueError("duplicate id")
                seen.add(finding_id)
                entry = _entry(report, finding_id)
                check = parse_document(
                    {"schema_version": SCHEMA_VERSION, "findings": [entry]}
                )
                if check.errors:
                    raise ValueError(check.errors[0].message)
            except ValueError as exc:
                draft.skipped.append((finding_id, str(exc)))
                continue
            draft.document["findings"].append(entry)
            draft.added.append((finding_id, entry["class"], entry["target"]))
        return draft
