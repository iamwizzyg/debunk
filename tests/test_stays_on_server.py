"""A test request must never leave the server the finding names.

It carries the finding's headers, which may hold a real login.
"""

import pytest

from debunk.baseline import BaselineError, ProbeRequest, control_request
from debunk.checkers.base import Context
from debunk.engine import BlockedError
from debunk.runner import run_finding
from debunk.schema import Finding, Request

LOGIN = {"Authorization": "Bearer SECRET"}


def finding(url, payload, vuln_class="idor"):
    return Finding(
        id="f1",
        vuln_class=vuln_class,
        target=url,
        payload=payload,
        request=Request("GET", url, LOGIN),
    )


@pytest.mark.parametrize(
    ("url", "payload", "expected"),
    [
        (
            "http://127.0.0.1:3000/rest/basket/7",
            "7",
            "http://127.0.0.1:3000/rest/basket/NEW",
        ),
        ("https://api.shop.com/u/shop", "shop", "https://api.shop.com/u/NEW"),
        ("https://e.com:8443/user/4", "4", "https://e.com:8443/user/NEW"),
        ("https://e.com/v1/users/1", "1", "https://e.com/v1/users/NEW"),
        ("https://e.com/u/7/v17", "7", "https://e.com/u/NEW/v17"),
        ("https://e.com/doc?n=12&v=1", "12", "https://e.com/doc?n=NEW&v=1"),
        ("https://e.com/file-42", "42", "https://e.com/file-NEW"),
    ],
)
def test_only_the_part_after_the_server_changes(url, payload, expected):
    assert control_request(finding(url, payload), "NEW").url == expected


@pytest.mark.parametrize(
    ("url", "payload"),
    [
        ("https://api.shop.com/", "shop"),
        ("https://shop.com", "shop.com"),
        ("https://e.com:8443/", "8443"),
    ],
)
def test_payload_only_in_the_server_name_sends_nothing(url, payload):
    with pytest.raises(BaselineError):
        control_request(finding(url, payload))


class RecordingEngine:
    def __init__(self):
        self.sent = []

    def request(self, method, url, headers=None, follow=None):
        self.sent.append(url)
        raise AssertionError("nothing should be sent")


@pytest.mark.parametrize(
    "url",
    [
        "https://api.dbnkctl7391.com/u",
        "http://e.com/u",
        "https://e.com:8443/u",
        "https://e.com.evil.net/u",
    ],
)
def test_second_guard_refuses_another_server(url):
    engine = RecordingEngine()
    ctx = Context(engine, token_url="https://e.com/u")
    with pytest.raises(BlockedError):
        ctx.send(ProbeRequest("GET", url, LOGIN))
    assert engine.sent == []


def test_a_finding_that_cannot_be_tested_safely_is_an_error():
    engine = RecordingEngine()
    result = run_finding(finding("https://api.shop.com/", "shop"), engine)
    assert result.verdict.value == "ERROR"
    assert engine.sent == []
