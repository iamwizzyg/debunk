"""A finding's login headers must only reach the server named as its target."""

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from debunk.checkers.base import Verdict
from debunk.engine import Engine, HttpConfig
from debunk.origin import keeps_credentials, server_name
from debunk.runner import run_finding
from debunk.schema import Finding, Request

SECRETS = {"Authorization": "Bearer FAKE", "X-My-Login": "FAKE"}


class Recorder(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        self.server.seen.append(self.headers.get("X-My-Login"))
        location = self.server.location
        self.send_response(302 if location else 200)
        if location:
            self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        self.end_headers()


@pytest.fixture
def servers():
    made = []
    for _ in range(2):
        srv = ThreadingHTTPServer(("127.0.0.1", 0), Recorder)
        srv.seen, srv.location = [], ""
        srv.url = f"http://127.0.0.1:{srv.server_port}"
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        made.append(srv)
    yield made
    for srv in made:
        srv.shutdown()
        srv.server_close()


@pytest.mark.parametrize(
    "first, then",
    [
        ("https://a.com/x", "https://a.com/y?q=1"),
        ("https://a.com/x", "https://A.COM:443/y"),
        ("http://a.com/x", "https://a.com/x"),
        ("http://a.com:8080/x", "http://a.com:8080/y"),
    ],
)
def test_same_server_keeps_credentials(first, then):
    assert keeps_credentials(first, then)


@pytest.mark.parametrize(
    "then",
    [
        "https://evil.com/x",
        "https://sub.a.com/x",
        "https://a.com.evil.com/x",
        "https://a.com@evil.com/x",
        "https://a.com:8443/x",
        "http://a.com/x",
        "https://a.com:99999/x",
        "/relative",
    ],
)
def test_other_server_does_not_keep_credentials(then):
    assert not keeps_credentials("https://a.com/x", then)


def test_server_name_has_no_password_or_query():
    assert server_name("https://u:pw@a.com/p?token=1") == "https://a.com:443"


@pytest.mark.parametrize(
    "vuln_class",
    [
        "xss_reflected",
        "sqli_boolean",
        "open_redirect",
        "idor",
        "auth_bypass",
        "file_exposure",
    ],
)
def test_finding_aimed_at_another_server_sends_nothing(servers, vuln_class):
    target, other = servers
    finding = Finding(
        id="f1",
        vuln_class=vuln_class,
        target=f"{target.url}/s",
        parameter="q",
        payload="1 OR 1=1",
        request=Request("GET", f"{other.url}/s?q=1", SECRETS),
    )
    result = run_finding(finding, Engine(HttpConfig(delay=0)))
    assert result.verdict is Verdict.ERROR
    assert "nothing was sent" in result.reason
    assert target.seen == other.seen == []


def test_redirect_to_another_server_drops_every_header(servers):
    first, other = servers
    first.location = f"{other.url}/landed"
    Engine(HttpConfig(delay=0)).request("GET", f"{first.url}/go", SECRETS)
    assert first.seen == ["FAKE"]
    assert other.seen == [None]


def test_redirect_on_the_same_server_keeps_headers(servers):
    first, _ = servers
    first.location = "/again"
    engine = Engine(HttpConfig(delay=0, max_redirects=1))
    with pytest.raises(Exception, match="redirects"):
        engine.request("GET", f"{first.url}/go", SECRETS)
    assert first.seen == ["FAKE", "FAKE"]


@pytest.mark.parametrize(
    "host, verdict_is_error",
    [("evil.invalid", True), ("a@evil.invalid", True), ("127.0.0.1:9", False)],
)
def test_host_header_must_name_the_target(servers, host, verdict_is_error):
    target, _ = servers
    finding = Finding(
        id="f1",
        vuln_class="xss_reflected",
        target=f"{target.url}/s",
        parameter="q",
        payload="<script>1</script>",
        request=Request("GET", f"{target.url}/s?q=1", {"Host": host, **SECRETS}),
    )
    result = run_finding(finding, Engine(HttpConfig(delay=0)))
    assert (result.verdict is Verdict.ERROR) is verdict_is_error
    assert (target.seen == []) is verdict_is_error
