import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

from debunk.baseline import BaselineError
from debunk.checkers.base import Context, Verdict, registry
from debunk.checkers.idor import Idor
from debunk.cli import main
from debunk.engine import Response
from debunk.schema import Finding, Request, parse_document

HTML = (("Content-Type", "text/html; charset=utf-8"),)
PHRASE = "purple-giraffe-42"
ADA = {"Cookie": "session=ada"}


class FakeEngine:
    def __init__(self, respond):
        self.respond = respond
        self.methods = []
        self.sent = []

    def request(self, method, url, headers=None, follow=None):
        headers = dict(headers or {})
        self.methods.append(method)
        self.sent.append((url, headers))
        idval = parse_qs(urlsplit(url).query).get("id", [""])[0]
        status, body, *cut = self.respond(idval, headers)
        return Response(url, status, HTML, body.encode(), body, bool(cut))


def finding(payload="42", headers=ADA, **kw):
    url = f"https://e.com/invoice?id={payload}"
    fields = {
        "id": "f1",
        "vuln_class": "idor",
        "target": "https://e.com/invoice",
        "parameter": "id",
        "payload": payload,
        "request": Request("GET", url, dict(headers)),
    }
    fields.update(kw)
    return Finding(**fields)


def run(respond, **kw):
    engine = FakeEngine(respond)
    result = Idor().check(finding(**kw), Context(engine))
    return result, engine


def leaky(idval, headers):
    """Any logged-in user can read record 42 (Ben's)."""
    if "Cookie" not in headers:
        return 401, "<p>Please log in</p>"
    if idval == "42":
        return 200, f"<p>Invoice for Ben. {PHRASE}</p>"
    return 404, "<p>Not found</p>"


def test_checker_is_registered():
    assert isinstance(registry.get("idor"), Idor)


def test_confirmed_when_only_a_login_and_the_victim_id_show_the_phrase():
    result, engine = run(leaky, victim_text=PHRASE)
    assert result.verdict is Verdict.CONFIRMED
    assert engine.methods == ["GET"] * 3
    assert engine.sent[-1][1] == {}
    assert PHRASE not in result.reason + " ".join(result.evidence)


def test_same_leak_without_a_phrase_is_never_confirmed():
    result, engine = run(leaky)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "cannot tell who owns" in result.reason
    assert len(engine.methods) == 2


@pytest.mark.parametrize("body", ["Public product: blue mug", "Your own invoice"])
def test_public_page_or_own_record_is_not_confirmed(body):
    def respond(idval, headers):
        return (200, body) if idval == "42" else (404, "no")

    for extra in ({}, {"victim_text": PHRASE}):
        result, _ = run(respond, **extra)
        assert result.verdict is Verdict.INCONCLUSIVE


def test_phrase_visible_without_login_is_inconclusive():
    def respond(idval, headers):
        return (200, PHRASE) if idval == "42" else (404, "no")

    result, _ = run(respond, victim_text=PHRASE)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no login" in result.reason


def test_phrase_on_every_page_of_this_login_is_inconclusive():
    result, _ = run(lambda idval, h: (200, f"menu {PHRASE}"), victim_text=PHRASE)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "made-up id also shows" in result.reason


def test_confirmed_even_if_the_record_says_forbidden():
    def respond(idval, headers):
        if idval == "42" and headers:
            return 200, f"Ticket: parking forbidden. {PHRASE}"
        return 404, "no"

    result, _ = run(respond, victim_text=PHRASE)
    assert result.verdict is Verdict.CONFIRMED


@pytest.mark.parametrize("status", [403, 404])
def test_refused_payload_id_is_unconfirmed(status):
    result, _ = run(lambda idval, h: (status, "no"), victim_text=PHRASE)
    assert result.verdict is Verdict.UNCONFIRMED


def test_same_refusal_page_with_200_is_unconfirmed():
    result, _ = run(lambda idval, h: (200, "<p>Access denied</p>"))
    assert result.verdict is Verdict.UNCONFIRMED


def test_expired_login_is_inconclusive_not_unconfirmed():
    result, _ = run(lambda idval, h: (401, "no"), victim_text=PHRASE)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "expired" in result.reason


@pytest.mark.parametrize("code", [429, 500])
@pytest.mark.parametrize("failing", ["replay", "logged-out"])
def test_server_trouble_is_inconclusive(code, failing):
    def respond(idval, headers):
        logged_out = "Cookie" not in headers
        if (failing == "logged-out") == logged_out and idval == "42":
            return code, "oops"
        return leaky(idval, headers)

    result, _ = run(respond, victim_text=PHRASE)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert f"HTTP {code}" in result.reason


@pytest.mark.parametrize("cut", ["made-up", "logged-out"])
def test_truncated_proof_request_is_inconclusive(cut):
    def respond(idval, headers):
        which = "logged-out" if not headers else "made-up"
        status, body = leaky(idval, headers)
        hide = which == cut and (cut == "logged-out" or idval != "42")
        return (status, body, True) if hide else (status, body)

    result, _ = run(respond, victim_text=PHRASE)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "size limit" in result.reason


@pytest.mark.parametrize(
    "kw, text",
    [
        ({"victim_text": "ben"}, "too short"),
        ({"victim_text": PHRASE, "payload": PHRASE}, "in the request itself"),
        ({"payload": ""}, "no payload"),
    ],
)
def test_unusable_input_is_an_error_before_any_request(kw, text):
    result, engine = run(leaky, **kw)
    assert result.verdict is Verdict.ERROR
    assert text in result.reason
    assert engine.methods == []


def test_logged_out_request_drops_logins_but_keeps_the_record_id():
    def respond(idval, headers):
        if "Cookie" not in headers:
            return 403, "no"
        return (200, PHRASE) if "key=42" in engine.sent[-1][0] else (404, "no")

    engine = FakeEngine(respond)
    headers = {"Cookie": "a=1", "X-My-Session": "s", "Accept": "text/html"}
    url = "https://e.com/invoice?key=42&token=abc"
    f = finding(
        parameter="key",
        request=Request("GET", url, headers),
        victim_text=PHRASE,
    )
    result = Idor().check(f, Context(engine))
    assert result.verdict is Verdict.CONFIRMED
    last_url, last_headers = engine.sent[-1]
    assert last_url == "https://e.com/invoice?key=42"
    assert last_headers == {"Accept": "text/html"}


def test_head_request_is_sent_as_get():
    req = Request("HEAD", "https://e.com/invoice?id=42", dict(ADA))
    result, engine = run(leaky, request=req, victim_text=PHRASE)
    assert engine.methods == ["GET"] * 3
    assert result.verdict is Verdict.CONFIRMED


def test_no_parameter_and_payload_not_in_url_raises_baseline_error():
    engine = FakeEngine(leaky)
    f = finding(parameter="", request=Request("GET", "https://e.com/x"))
    with pytest.raises(BaselineError):
        Idor().check(f, Context(engine))


def test_victim_text_is_read_from_the_findings_file():
    raw = {"id": "a", "class": "idor", "target": "https://e.com/"}
    raw["victim_text"] = PHRASE
    loaded = parse_document({"schema_version": 1, "findings": [raw]})
    assert loaded.findings[0].victim_text == PHRASE


class Shop(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        idval = parse_qs(urlsplit(self.path).query).get("id", [""])[0]
        status, body = leaky(idval, self.headers)
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body.encode())


@pytest.mark.parametrize(
    "options, verdict, code",
    [([], "INCONCLUSIVE", 0), (["--victim-text", PHRASE], "CONFIRMED", 2)],
)
def test_command_line_option(tmp_path, capsys, options, verdict, code):
    server = ThreadingHTTPServer(("127.0.0.1", 0), Shop)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_address[1]}/invoice"
    item = {
        "id": "a",
        "class": "idor",
        "target": url,
        "parameter": "id",
        "payload": "42",
        "request": {"url": f"{url}?id=42", "headers": ADA},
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
