"""Test a script-only XSS claim in a real browser (see browser.py).

Two harmless addresses are opened first: a plain value, and the attack with
every letter shifted by one (same characters, but it cannot run). Then the
attack is opened twice. CONFIRMED needs a dialog box both times and none for
the harmless ones. A page that opens one anyway (a validator that warns on
"<", or one that only does it on its first visit) proves nothing, and one
that opens none may need a click: both are INCONCLUSIVE, never UNCONFIRMED.
"""

from __future__ import annotations

from debunk.baseline import CONTROL_VALUE
from debunk.browser import BrowserSession
from debunk.checkers.base import Result, confirmed, error, inconclusive
from debunk.fragment import attack_url
from debunk.redact import redact_url
from debunk.schema import Finding


def _defanged(text: str) -> str:
    """Same length and punctuation, but letters shifted so nothing runs."""
    out = []
    for ch in text:
        if ch.isascii() and ch.isalpha():
            base = ord("a") if ch.islower() else ord("A")
            ch = chr(base + (ord(ch) - base + 1) % 26)
        out.append(ch)
    return "".join(out)


def check_in_browser(finding: Finding, session: BrowserSession) -> Result:
    if not finding.payload:
        return error("finding has no payload to replay")
    attack = attack_url(finding)
    harmless = attack_url(finding, CONTROL_VALUE)
    shifted = attack_url(finding, _defanged(finding.payload))
    if attack is None or harmless is None or shifted is None:
        return error(
            "cannot build a harmless comparison address from this finding; "
            "name the parameter or put the payload in the address"
        )
    for url in (attack, harmless, shifted):
        if not session.allowed(url):
            return error("the address is outside the --scope file; not opened")
    headers = dict(finding.request.headers) if finding.request else {}
    controls = [session.visit(harmless, headers), session.visit(shifted, headers)]
    replay = session.visit(attack, headers)
    again = session.visit(attack, headers)
    shown = f"address: {redact_url(attack)}"
    control = next((c for c in controls if c.dialogs), None)
    if control is not None:
        return inconclusive(
            "the page opens a dialog box even for a harmless value, so the "
            "attack proves nothing; check it by hand",
            shown,
            *control.dialogs[:2],
        )
    if replay.dialogs and again.dialogs:
        return confirmed(
            "a script ran in a real browser and opened a dialog box both times "
            "for the attack address, and not for harmless values",
            shown,
            *replay.dialogs[:2],
        )
    if replay.dialogs:
        return inconclusive(
            "a dialog box appeared once but not the second time; check it by hand",
            shown,
        )
    return inconclusive(
        "no dialog box appeared in the browser. The payload may not open "
        "one, or may need a click; check it by hand",
        shown,
    )
