import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from debunk.checkers.auth import AuthBypass
from debunk.checkers.base import Context, Verdict, registry
from debunk.cli import main
from debunk.engine import Response
from debunk.schema import Finding, Request

HTML = (("Content-Type", "text/html; charset=utf-8"),)


class FakeEngine:
    def __init__(self, respond):
        self.respond = respond
        self.calls = []

    def request(self, method, url, headers=None, follow=None):
        headers = dict(headers or {})
        self.calls.append((method, url, headers, follow))
        return self.respond(method, url, headers)


def resp(status=200, body="", truncated=False):
    return Response("https://e.com/admin", status, HTML, body.encode(), body, truncated)


def redirect_resp(location, status=302):
    return Response("https://e.com/admin", status, (("Location", location),), b"", "")


def finding(request=None, **kw):
    fields = {"id": "f1", "vuln_class": "auth_bypass", "target": "https://e.com/admin"}
    fields.update(kw)
    if request is not None:
        fields["request"] = request
    return Finding(**fields)


PHRASE = "Admin control room"
BYPASS = {"X-Original-URL": "/admin"}


def run(respond, request, **kw):
    engine = FakeEngine(respond)
    result = AuthBypass().check(finding(request=request, **kw), Context(engine))
    return result, engine


def test_checker_is_registered():
    assert isinstance(registry.get("auth_bypass"), AuthBypass)


def via_header(method="GET", url="https://e.com/admin", extra=None):
    return Request(method, url, {**BYPASS, **(extra or {})})


def unlocked(page=f"<h1>{PHRASE}</h1>", status=200):
    """The extra header opens the page; everyone else gets a 403."""

    def respond(method, url, headers):
        if "X-Original-URL" in headers:
            return resp(status, page)
        return resp(403, "<p>forbidden</p>")

    return respond


def test_confirmed_when_only_the_bypass_shows_the_phrase():
    result, engine = run(unlocked(), via_header(), protected_text=PHRASE)
    assert result.verdict is Verdict.CONFIRMED
    assert [c[1] for c in engine.calls[2:]] == [
        "https://e.com/admin",
        "https://e.com/",
    ]
    assert engine.calls[0][2] == {}
    assert engine.calls[1][2] == BYPASS
    assert engine.calls[0][3] is False and engine.calls[1][3] is False
    assert PHRASE not in result.reason + " ".join(result.evidence)


def test_confirmed_via_path_trick():
    def respond(method, url, headers):
        return resp(200, PHRASE) if ".." in url else resp(403, "<p>no</p>")

    req = Request("GET", "https://e.com/public/../admin")
    result, _ = run(respond, req, protected_text=PHRASE)
    assert result.verdict is Verdict.CONFIRMED


def test_confirmed_even_if_the_protected_page_says_unauthorized():
    page = f"{PHRASE}. Unauthorized use is logged."
    result, _ = run(unlocked(page), via_header(), protected_text=PHRASE)
    assert result.verdict is Verdict.CONFIRMED


@pytest.mark.parametrize(
    "page",
    [
        "<h1>Admin: user list</h1>",
        "<form>Sign in to continue</form>",
        "<h1>Welcome to our shop</h1>",
    ],
)
def test_a_page_that_loads_is_not_confirmed_without_the_phrase(page):
    for extra in ({}, {"protected_text": PHRASE}):
        result, _ = run(unlocked(page), via_header(), **extra)
        assert result.verdict is Verdict.INCONCLUSIVE


@pytest.mark.parametrize("where", ["https://e.com/admin", "https://e.com/"])
def test_phrase_a_normal_visitor_can_reach_is_inconclusive(where):
    def respond(method, url, headers):
        if "X-Original-URL" in headers:
            return resp(200, PHRASE)
        followed = engine.calls[-1][3]
        if url == where and followed:
            return resp(200, f"public {PHRASE}")
        return resp(403, "no")

    engine = FakeEngine(respond)
    f = finding(request=via_header(), protected_text=PHRASE)
    result = AuthBypass().check(f, Context(engine))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "normal visitor" in result.reason


def test_phrase_on_the_plain_response_is_inconclusive():
    result, _ = run(
        lambda m, u, h: resp(200, PHRASE), via_header(), protected_text=PHRASE
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "normal visitor" in result.reason


@pytest.mark.parametrize("name", ["X-My-Session", "Api-Key", "X-Token"])
def test_leftover_login_header_blocks_confirmation(name):
    request = via_header(extra={name: "abc"})
    result, _ = run(unlocked(), request, protected_text=PHRASE)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "looks like a login" in result.reason


def test_bypass_header_with_auth_in_its_name_can_be_confirmed():
    request = via_header(extra={"X-Custom-IP-Authorization": "127.0.0.1"})
    result, _ = run(unlocked(), request, protected_text=PHRASE)
    assert result.verdict is Verdict.CONFIRMED


@pytest.mark.parametrize(
    "refusal",
    [resp(401), resp(403), redirect_resp("https://e.com/login")],
)
def test_unconfirmed_when_the_bypass_is_refused(refusal):
    result, _ = run(lambda m, u, h: refusal, via_header(), protected_text=PHRASE)
    assert result.verdict is Verdict.UNCONFIRMED
    assert "no sign of a bypass" in result.reason


def test_unconfirmed_when_both_get_the_same_refusal_page():
    result, _ = run(lambda m, u, h: resp(200, "Access denied"), via_header())
    assert result.verdict is Verdict.UNCONFIRMED


@pytest.mark.parametrize(
    "kw, text",
    [
        ({"protected_text": "admin"}, "too short"),
        ({"protected_text": "/admin-area"}, "in the request itself"),
    ],
)
def test_unusable_phrase_is_an_error_before_any_request(kw, text):
    request = via_header(url="https://e.com/admin-area")
    request = Request("GET", "https://e.com/x/admin-area", request.headers)
    result, engine = run(unlocked(), request, **kw)
    assert result.verdict is Verdict.ERROR
    assert text in result.reason
    assert engine.calls == []


def test_server_error_is_inconclusive():
    def respond(method, url, headers):
        return resp(500) if "X-Original-URL" in headers else resp(403)

    req = Request("GET", "https://e.com/admin", {"X-Original-URL": "/admin"})
    result, _ = run(respond, req)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "HTTP 500" in result.reason


def test_rate_limited_control_is_inconclusive():
    result, _ = run(lambda m, u, h: resp(429), Request("GET", "https://e.com/admin"))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "control request got HTTP 429" in result.reason


def test_truncated_response_is_inconclusive():
    def respond(method, url, headers):
        if "X-Original-URL" in headers:
            return resp(200, "<p>ok</p>", truncated=True)
        return resp(403, "<p>no</p>")

    result, _ = run(respond, via_header())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "size limit" in result.reason


def test_missing_request_data_is_an_error():
    engine = FakeEngine(lambda m, u, h: resp(200))
    result = AuthBypass().check(finding(), Context(engine))
    assert result.verdict is Verdict.ERROR
    assert "no request data" in result.reason
    assert engine.calls == []


def test_credentials_are_stripped_from_every_request():
    def respond(method, url, headers):
        assert "Cookie" not in headers
        assert "Authorization" not in headers
        assert "token=" not in url
        return unlocked()(method, url, headers)

    req = via_header(
        url="https://e.com/admin?token=abc123",
        extra={"Cookie": "session=real", "Authorization": "Bearer abc"},
    )
    result, engine = run(respond, req, protected_text=PHRASE)
    assert result.verdict is Verdict.CONFIRMED
    assert len(engine.calls) == 4


def test_head_request_cannot_prove_a_page():
    def respond(method, url, headers):
        assert method == "HEAD"
        return resp(200, "") if "X-Original-URL" in headers else resp(403, "")

    result, _ = run(respond, via_header("HEAD"), protected_text=PHRASE)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "HEAD" in result.reason


class Site(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.headers.get("X-Original-URL"):
            status, body = 200, PHRASE
        elif self.path == "/admin":
            status, body = 403, "Forbidden"
        else:
            status, body = 200, "Shop"
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body.encode())


@pytest.mark.parametrize(
    "options, verdict, code",
    [([], "INCONCLUSIVE", 0), (["--protected-text", PHRASE], "CONFIRMED", 2)],
)
def test_command_line_option(tmp_path, capsys, options, verdict, code):
    server = ThreadingHTTPServer(("127.0.0.1", 0), Site)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_address[1]}/admin"
    item = {
        "id": "a",
        "class": "auth_bypass",
        "target": url,
        "request": {"url": url, "headers": BYPASS},
    }
    path = tmp_path / "findings.json"
    path.write_text(json.dumps({"schema_version": 1, "findings": [item]}))
    try:
        exit_code = main([str(path), "--json", "--delay", "0", *options])
    finally:
        server.shutdown()
        server.server_close()
    output = capsys.readouterr().out
    assert exit_code == code
    assert json.loads(output)["findings"][0]["verdict"] == verdict
    assert PHRASE not in output
