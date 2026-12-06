"""Failures found by testing against an app we did not write (OWASP Juice
Shop 20.5.0), rebuilt here as small servers.
"""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

import debunk.checkers  # noqa: F401  (registers checkers)
from debunk.checkers.base import Verdict
from debunk.engine import Engine, HttpConfig
from debunk.fragment import attack_after_hash
from debunk.redirect_probe import made_up_variants
from debunk.runner import run_finding
from debunk.schema import parse_document

HOME = "<html><body><app-root></app-root><script src=main.js></script></body></html>"
ALLOWED = "https://trusted.com/page"


def go(to):
    """Redirects, according to the rule named by the path."""
    return 302, "", {"Location": to}


RULES = {
    "/only-listed": lambda to: to == ALLOWED,
    "/contains": lambda to: ALLOWED in to,
    "/starts-with": lambda to: to.startswith("https://trusted.com"),
    "/ends-with": lambda to: (urlsplit(to).hostname or "").endswith("trusted.com"),
    "/own-subdomains": lambda to: (urlsplit(to).hostname or "").endswith(
        ".trusted.com"
    ),
    "/anything": lambda to: True,
}


class Handler(BaseHTTPRequestHandler):
    seen: list = []

    def log_message(self, *args):
        pass

    def do_GET(self):
        Handler.seen.append(self.path)
        parts = urlsplit(self.path)
        to = parse_qs(parts.query).get("to", [""])[0]
        status, body, headers = 200, HOME, {"Content-Type": "text/html"}
        if parts.path in RULES:
            if RULES[parts.path](to):
                status, body, headers = go(to)
            else:
                status, body = 406, "refused"
        elif parts.path == "/ftp/plans.md":
            body = "# Confidential\nWe will buy a rival next year.\n"
            headers = {"Content-Type": "text/markdown"}
        elif parts.path == "/ftp/keys.kdbx":
            body, headers = "\x03\x00binary", {"Content-Type": "application/x-kdbx"}
        elif parts.path == "/ftp/empty":
            body = ""
        elif parts.path.startswith("/soft/"):
            body = f"<p>No page at {parts.path}</p>"
        elif parts.path.startswith("/missing/"):
            status, body = 404, "not found"
        data = body.encode()
        self.send_response(status)
        for key, value in headers.items():
            self.send_header(key, value)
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


def parse(data):
    document = {"schema_version": 1, "findings": [{"id": "f1", **data}]}
    parsed = parse_document(json.loads(json.dumps(document)))
    assert not parsed.errors, parsed.errors
    return parsed.findings[0]


def verdict(data):
    engine = Engine(HttpConfig(delay=0, retries=0))
    return run_finding(parse(data), engine, repeats=1)


def redirect_claim(base, path, payload=ALLOWED):
    return {
        "class": "open_redirect",
        "target": base + path,
        "parameter": "to",
        "payload": payload,
    }


@pytest.mark.parametrize(
    ("path", "payload", "expected"),
    [
        ("/only-listed", ALLOWED, Verdict.INCONCLUSIVE),
        ("/own-subdomains", "https://a.trusted.com/", Verdict.INCONCLUSIVE),
        ("/anything", ALLOWED, Verdict.CONFIRMED),
        ("/contains", f"https://evil.example/?{ALLOWED}", Verdict.CONFIRMED),
        ("/starts-with", "https://trusted.com.evil.net/", Verdict.CONFIRMED),
        ("/starts-with", ALLOWED, Verdict.CONFIRMED),
        ("/ends-with", ALLOWED, Verdict.CONFIRMED),
    ],
)
def test_redirect_allow_lists(base, path, payload, expected):
    assert verdict(redirect_claim(base, path, payload)).verdict is expected


@pytest.mark.parametrize(
    "payload",
    [
        "https://evil.net/a?x=evil.net",
        "//evil.net/a",
        "/\\evil.net/a",
        "https://EVIL.net/a",
        "https://trusted.com@evil.net/a",
    ],
)
def test_only_the_destination_host_is_replaced(payload):
    changed, host = made_up_variants(payload, "evil.net")[0]
    assert host == "dbnk7391.example"
    assert changed.lower() == payload.lower().replace("evil.net", host, 1)


def test_hyphen_variant_is_only_for_two_part_names():
    names = [host for _, host in made_up_variants("https://a.b.com/", "a.b.com")]
    assert not any(name.startswith("dbnk7391-") for name in names)


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("/ftp/plans.md", Verdict.INCONCLUSIVE),
        ("/ftp/keys.kdbx", Verdict.INCONCLUSIVE),
        ("/ftp/.env", Verdict.UNCONFIRMED),  # the home page again
        ("/soft/backup.sql", Verdict.UNCONFIRMED),  # echoes any address
        ("/missing/backup.sql", Verdict.UNCONFIRMED),
        ("/ftp/empty", Verdict.UNCONFIRMED),
    ],
)
def test_unrecognised_files(base, path, expected):
    claim = {"class": "file_exposure", "target": base + path}
    assert verdict(claim).verdict is expected


@pytest.mark.parametrize(
    "target",
    ["/#/search", "/#!/search", "/app#q=x", "/app#%3Cimg%20src=x%3E"],
)
def test_attack_after_hash_is_never_unconfirmed(base, target):
    claim = {
        "class": "xss_reflected",
        "target": base + target,
        "parameter": "q",
        "payload": "<img src=x>",
    }
    before = len(Handler.seen)
    result = verdict(claim)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert 'after "#"' in result.reason
    assert len(Handler.seen) == before  # nothing was sent


@pytest.mark.parametrize(
    ("url", "payload", "expected"),
    [
        ("https://e.com/p?q=x#results", "<b>x</b>", False),
        ("https://e.com/p?id=1#section1", "1", False),
        ("https://e.com/p", "<b>x</b>", False),
        ("https://e.com/p?q=a#b", "a#b", True),
        ("https://e.com/p?q=%23tag", "#tag", False),
    ],
)
def test_which_hashes_matter(url, payload, expected):
    claim = {
        "class": "xss_reflected",
        "target": "https://e.com/p",
        "payload": payload,
        "request": {"url": url},
    }
    assert attack_after_hash(parse(claim)) is expected


def test_a_page_address_in_target_does_not_stop_an_api_check(base):
    claim = parse(
        {
            "class": "idor",
            "target": base + "/#/profile",
            "payload": "7",
            "request": {"url": base + "/missing/7"},
        }
    )
    assert not attack_after_hash(claim)
