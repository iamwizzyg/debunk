"""An IPv6 address with no port must not be re-read by http.client, which
would take its last group for a port and connect to another machine."""

import http.client

import pytest

from debunk.engine import Engine, HttpConfig, HttpError


@pytest.mark.parametrize(
    ("url", "host", "port"),
    [
        ("http://[::ffff:7f00:1:80]/x", "::ffff:7f00:1:80", 80),
        ("http://[::1:8080]/", "::1:8080", 80),
        ("https://[2001:db8::1:443]/", "2001:db8::1:443", 443),
        ("http://[::1]:3000/", "::1", 3000),
        ("http://127.0.0.1/", "127.0.0.1", 80),
    ],
)
def test_connects_to_the_host_and_port_the_url_names(monkeypatch, url, host, port):
    seen = []

    def fake(self, *args, **kwargs):
        seen.append((self.host, self.port))
        raise OSError("stop here")

    monkeypatch.setattr(http.client.HTTPConnection, "connect", fake)
    monkeypatch.setattr(http.client.HTTPSConnection, "connect", fake)
    with pytest.raises(HttpError):
        Engine(HttpConfig(delay=0, retries=0)).request("GET", url)
    assert seen
    assert seen[0] == (host, port)
