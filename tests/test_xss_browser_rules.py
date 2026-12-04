"""XSS cases where the verdict depends on what a browser really does.

Each rule here was checked by hand against headless Chromium.
"""

import pytest

from debunk.checkers.base import Verdict
from tests.test_xss import HTML, SCRIPT, run


@pytest.mark.parametrize(
    "template",
    [
        "<template>{q}</template>",
        "<noscript>{q}</noscript>",
        "<template><template></template>{q}</template>",
        "<template/>{q}",
        "<iframe/>{q}",
    ],
)
def test_script_in_a_part_that_never_runs_is_unconfirmed(template):
    result, _ = run(lambda q: template.format(q=q), SCRIPT)
    assert result.verdict is Verdict.UNCONFIRMED


@pytest.mark.parametrize(
    "template",
    [
        "<template></template>{q}",
        "<textarea><template></textarea>{q}",
        "<svg><title>{q}</title></svg>",
        "<svg/><textarea></textarea>{q}",
        '<div><template shadowrootmode="open">{q}</template></div>',
    ],
)
def test_live_markup_near_a_template_is_still_confirmed(template):
    result, _ = run(lambda q: template.format(q=q), SCRIPT)
    assert result.verdict is Verdict.CONFIRMED


@pytest.mark.parametrize(
    "payload",
    [
        '<script type="text/plain">alert(1)</script>',
        '<script src="javascript:alert(1)"></script>',
    ],
)
def test_script_that_browsers_do_not_run_is_unconfirmed(payload):
    result, _ = run(lambda q: f"<p>{q}</p>", payload)
    assert result.verdict is Verdict.UNCONFIRMED


def test_page_sent_as_a_download_is_unconfirmed():
    headers = HTML + (("Content-Disposition", "attachment; filename=a.html"),)
    result, _ = run(lambda q: f"<p>{q}</p>", SCRIPT, headers=headers)
    assert result.verdict is Verdict.UNCONFIRMED
    assert "download" in result.reason


@pytest.mark.parametrize(
    "template",
    [
        '<img src="{q}">',
        '<script src="{q}"></script>',
        '<embed src="{q}">',
        '<object data="{q}"></object>',
        '<div href="{q}">x</div>',
    ],
)
def test_javascript_url_where_browsers_ignore_it_is_unconfirmed(template):
    result, _ = run(lambda q: template.format(q=q), "javascript:alert(1)")
    assert result.verdict is Verdict.UNCONFIRMED


@pytest.mark.parametrize(
    "template",
    [
        '<iframe src="{q}"></iframe>',
        '<form action="{q}"></form>',
        '<button formaction="{q}">x</button>',
        '<svg><a xlink:href="{q}">x</a></svg>',
    ],
)
def test_javascript_url_where_browsers_run_it_is_confirmed(template):
    result, _ = run(lambda q: template.format(q=q), "javascript:alert(1)")
    assert result.verdict is Verdict.CONFIRMED


@pytest.mark.parametrize(
    "policy",
    [
        "script-src 'nonce-abc' 'unsafe-inline'",
        "script-src 'strict-dynamic' 'unsafe-inline'",
        "default-src 'unsafe-inline'; script-src 'self'",
        "sandbox",
        "script-src 'unsafe-inline', script-src 'self'",
    ],
)
def test_policy_that_may_block_is_inconclusive(policy):
    headers = HTML + (("Content-Security-Policy", policy),)
    result, _ = run(lambda q: f"<p>{q}</p>", SCRIPT, headers=headers)
    assert result.verdict is Verdict.INCONCLUSIVE


def test_meta_policy_is_inconclusive():
    meta = '<meta http-equiv="Content-Security-Policy" content="script-src \'none\'">'
    result, _ = run(lambda q: f"{meta}<p>{q}</p>", SCRIPT)
    assert result.verdict is Verdict.INCONCLUSIVE


def test_policy_that_does_not_cover_scripts_stays_confirmed():
    headers = HTML + (("Content-Security-Policy", "frame-ancestors 'none'"),)
    result, _ = run(lambda q: f"<p>{q}</p>", SCRIPT, headers=headers)
    assert result.verdict is Verdict.CONFIRMED


def test_second_policy_header_is_not_ignored():
    name = "Content-Security-Policy"
    headers = HTML + ((name, "script-src 'unsafe-inline'"), (name, "sandbox"))
    result, _ = run(lambda q: f"<p>{q}</p>", SCRIPT, headers=headers)
    assert result.verdict is Verdict.INCONCLUSIVE
