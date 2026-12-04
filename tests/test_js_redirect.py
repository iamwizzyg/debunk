"""Script redirects: never CONFIRMED, and not UNCONFIRMED when plainly there."""

import pytest

from debunk.checkers.base import Verdict
from debunk.js_redirect import script_redirect
from tests.test_redirect import ATTACKER, resp, run

EVIL = f"{ATTACKER}/"


def found(page):
    return script_redirect(page, lambda url: url.startswith(ATTACKER))


@pytest.mark.parametrize(
    "page",
    [
        f'<script>location.href="{EVIL}"</script>',
        f"<script>window.location = '{EVIL}';</script>",
        f'<script>window.location.replace("{EVIL}")</script>',
        f'<script>document.location.assign("{EVIL}");</script>',
        r'<script>location.href="https:\/\/evil.example\/"</script>',
        f'<script>var next = "{EVIL}"; location.href = next;</script>',
        f'<script>setTimeout(function(){{location="{EVIL}"}}, 10)</script>',
        f'<script>location.href = "{EVIL}" + path</script>',
        f'<script>var q=/"/; location.href="{EVIL}"</script>',
        f'<script>var q=/\\/*/; location="{EVIL}"; /* x */</script>',
        f'<script>window["location"]="{EVIL}"</script>',
        f"<body onload=\"location.href='{EVIL}'\">",
    ],
)
def test_navigation_is_found(page):
    assert found(page)


@pytest.mark.parametrize(
    "page",
    [
        f'<script>var back = "{EVIL}";</script>',
        f'<script>// location.href="{EVIL}"\n</script>',
        f'<script>/* location.href="{EVIL}" */</script>',
        f"<script>var help = 'use location.href=\"{EVIL}\"';</script>",
        f'<script>user.location = "{EVIL}"</script>',
        f'<script>if (location.href == "{EVIL}") {{}}</script>',
        f'<script>var n="{EVIL}"; location.href="/home"</script>',
        f'<script>var n="{EVIL}"; location.href="/go?x=" + id</script>',
        f'<script type="application/json">location="{EVIL}"</script>',
        f'<template><script>location="{EVIL}"</script></template>',
        f'<textarea><script>location="{EVIL}"</script></textarea>',
        f'<!-- <script>location="{EVIL}"</script> -->',
        f"<a onclick=\"location.href='{EVIL}'\">leave</a>",
        f'<p>location.href="{EVIL}"</p>',
    ],
)
def test_harmless_page_is_not_found(page):
    assert found(page) is None


def check(body):
    def respond(value, url):
        return resp(url, body=body if value == EVIL else "<p>ok</p>")

    result, _ = run(respond)
    return result


def test_script_redirect_is_inconclusive_never_confirmed():
    result = check(f'<script>location.href="{EVIL}"</script>')
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "does not run JavaScript" in result.reason


def test_script_to_another_host_is_unconfirmed():
    result = check('<script>location.href="https://other.example/"</script>')
    assert result.verdict is Verdict.UNCONFIRMED
