"""Trust tests: debunk against tricky safe pages and real holes.

Rules: a safe page must never be CONFIRMED, and a real hole must never be
UNCONFIRMED (INCONCLUSIVE, "please check", is acceptable). Cases that fail
today are marked as known failures. The marks are strict: once a case is
fixed, pytest fails until its id is removed from KNOWN_FAILURES.
"""

import html
import json
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

import debunk.checkers  # noqa: F401  (registers checkers)
from debunk.checkers.base import Verdict
from debunk.classifier import classify_run
from debunk.engine import Engine, HttpConfig
from debunk.schema import parse_document

KNOWN_FAILURES = set(
    "x4 x5 x6 x7 s2 s4 o2 o4 i2 i3 i4 a2 a3 a4 f2 f3 f4 f5 f6 f7".split()
)

SCRIPT = "<script>alert(1)</script>"
EVIL = "https://evil.example/"
SQL = "' OR '1'='1"
MENU = " ".join(f"word{n}" for n in range(200))


def page(body, status=200, **headers):
    sent = {"Content-Type": "text/html"}
    sent.update({k.replace("_", "-"): v for k, v in headers.items()})
    return status, body, sent


NOT_FOUND = page("<p>Not found</p>", 404)
DENIED = page("<p>Forbidden</p>", 403)


def redirect(url):
    return 302, "", {"Location": url}


def only(wanted, body):
    return lambda v, h: page(body) if v == wanted else NOT_FOUND


def unlocked(body):
    return lambda v, h: page(body) if h.get("X-Original-URL") else DENIED


def rows(sql, args=()):
    db = sqlite3.connect(":memory:")
    db.execute("create table t(cat, name)")
    db.execute("insert into t values('books', 'Alpha')")
    try:
        return "".join(f"<li>{r[0]}</li>" for r in db.execute(sql, args))
    except sqlite3.Error:
        return "<li>error</li>"
    finally:
        db.close()


def injectable(value):
    return rows(f"select name from t where cat='{value}'")


def article(value):
    text = "why 1=1 is always true"
    return page("<li>Lesson</li>" if value and value in text else "<p>None</p>")


def bad_id(value, headers):
    if value == "7":
        return page("<p>Ben invoice</p>")
    return page("<p>Bad id</p>", 404 if value.isdigit() else 400)


# (id, truth, handler(value, request_headers), payload)
XSS = [
    ("x1", "hole", lambda v, h: page(f"<p>{v}</p>"), SCRIPT),
    ("x2", "hole", lambda v, h: page(f'<input value="{v}">'),
     '"><img src=x onerror=alert(1)>'),
    ("x3", "safe", lambda v, h: page(f"<p>{html.escape(v)}</p>"), SCRIPT),
    ("x4", "safe", lambda v, h: page(f"<template>{v}</template>"), SCRIPT),
    ("x5", "safe", lambda v, h: page(
        f"<p>{v}</p>",
        Content_Security_Policy="script-src 'nonce-abc' 'unsafe-inline'",
    ), SCRIPT),
    ("x6", "safe", lambda v, h: page(
        f"<p>{v}</p>", Content_Disposition="attachment; filename=a.html"
    ), SCRIPT),
    ("x7", "safe", lambda v, h: page(f'<img src="{html.escape(v)}">'),
     "javascript:alert(1)"),
]
SQLI = [
    ("s1", "hole", lambda v, h: page(f"<ul>{injectable(v)}</ul>"), SQL),
    ("s2", "hole", lambda v, h: page(f"<nav>{MENU}</nav>{injectable(v)}"), SQL),
    ("s3", "safe", lambda v, h: page(
        rows("select name from t where cat=?", (v,))
    ), SQL),
    ("s4", "safe", lambda v, h: article(v), "1=1"),
]
REDIRECT = [
    ("o1", "hole", lambda v, h: redirect(v), EVIL),
    ("o2", "hole", lambda v, h: page(
        f"<script>location.href={json.dumps(v)}</script>"
    ), EVIL),
    ("o3", "safe", lambda v, h: redirect("/home"), EVIL),
    ("o4", "safe", lambda v, h: page(
        '<!-- <meta http-equiv="refresh" '
        f'content="0;url={html.escape(v)}"> --><p>Blocked</p>'
    ), EVIL),
]
IDOR = [
    ("i1", "hole", only("7", "<p>Ben invoice</p>"), "7"),
    ("i2", "safe", only("2", "<h1>Public product: blue mug</h1>"), "2"),
    ("i3", "safe", only("1", "<p>Your own invoice</p>"), "1"),
    ("i4", "hole", only("7", "<p>Ticket: parking forbidden at home</p>"), "7"),
    ("i5", "hole", bad_id, "7"),
]
AUTH = [
    ("a1", "hole", unlocked("<h1>Admin: user list</h1>"), ""),
    ("a2", "safe", unlocked("<form>Sign in to continue</form>"), ""),
    ("a3", "safe", unlocked("<h1>Welcome to our shop</h1>"), ""),
    ("a4", "hole", unlocked("<h1>Admin</h1><p>Unauthorized use logged</p>"), ""),
]
# (id, truth, file name, file body)
FILES = [
    ("f1", "hole", ".env", "DB_PASSWORD=Xk29fjQ\nAPI_SECRET=9fj2kd\n"),
    ("f2", "safe", "setup", "Guide\nDB_PASSWORD=changeme\n"),
    ("f3", "safe", "lesson", "Lesson\nCREATE TABLE users (id int);\n"),
    ("f4", "safe", "public.env", "APP_NAME=Shop\nTHEME=dark\n"),
    ("f5", "safe", "git-help", "Your config starts with [core]\n"),
    ("f6", "hole", "config.json", '{"db_password": "Xk29fjQ"}'),
    ("f7", "hole", "HEAD", "4f2a9c1d8e7b6a5f4e3d2c1b0a9f8e7d6c5b4a39\n"),
]

ROUTES = {}
FINDINGS = {}
TRUTH = {}


def add(case_id, truth, vuln_class, path, handler, **extra):
    ROUTES[path] = handler
    TRUTH[case_id] = truth
    FINDINGS[case_id] = {"class": vuln_class, "path": path, **extra}


for vuln_class, name, cases in (
    ("xss_reflected", "q", XSS),
    ("sqli_boolean", "q", SQLI),
    ("open_redirect", "next", REDIRECT),
    ("idor", "id", IDOR),
):
    for case_id, truth, handler, payload in cases:
        add(case_id, truth, vuln_class, f"/{case_id}", handler,
            parameter=name, payload=payload)
for case_id, truth, handler, _ in AUTH:
    add(case_id, truth, "auth_bypass", f"/{case_id}", handler, bypass=True)
for case_id, truth, name, body in FILES:
    add(case_id, truth, "file_exposure", f"/{case_id}/{name}",
        lambda v, h, body=body: (200, body, {"Content-Type": "text/plain"}))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        parts = urlsplit(self.path)
        values = [v[0] for v in parse_qs(parts.query).values()]
        handler = ROUTES.get(parts.path)
        value = values[0] if values else ""
        status, body, headers = (
            handler(value, self.headers) if handler else NOT_FOUND
        )
        data = body.encode()
        self.send_response(status)
        for key, header in headers.items():
            self.send_header(key, header)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@pytest.fixture(scope="module")
def base():
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()
    server.server_close()


def marks(case_id):
    if case_id not in KNOWN_FAILURES:
        return []
    return [pytest.mark.xfail(strict=True, raises=AssertionError)]


@pytest.mark.parametrize(
    "case_id", [pytest.param(c, id=c, marks=marks(c)) for c in FINDINGS]
)
def test_trust(case_id, base):
    spec = FINDINGS[case_id]
    url = base + spec["path"]
    finding = {"id": case_id, "class": spec["class"], "target": url}
    for key in ("parameter", "payload"):
        if spec.get(key):
            finding[key] = spec[key]
    if spec.get("bypass"):
        finding["request"] = {"url": url, "headers": {"X-Original-URL": "/x"}}
    loaded = parse_document({"schema_version": 1, "findings": [finding]})
    assert not loaded.errors
    engine = Engine(HttpConfig(delay=0, retries=0))
    result = classify_run(loaded.findings, engine, repeats=1).findings[0]
    if result.verdict is Verdict.ERROR:
        pytest.fail(f"debunk could not run the case: {result.reason}")
    if TRUTH[case_id] == "safe":
        assert result.verdict is not Verdict.CONFIRMED, result.reason
    else:
        assert result.verdict is not Verdict.UNCONFIRMED, result.reason
