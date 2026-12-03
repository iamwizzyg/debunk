"""Insecure Direct Object Reference (IDOR) checker.

One login cannot show who owns a record: your own invoice and someone
else's look the same. So CONFIRMED needs `victim_text`: a unique phrase the
tester has put in a record belonging to a second test account (the victim).
The finding must carry the first account's login and point at the victim's
record. CONFIRMED needs all three:

  - the replay (first account) shows the phrase,
  - the same request for a made-up id does not show it,
  - the same request with the login removed does not show it.

Without victim_text the checker never says CONFIRMED. A refused request is
UNCONFIRMED; anything else is INCONCLUSIVE. The phrase is never written to
the output.
"""

from __future__ import annotations

import html
import re
from dataclasses import replace
from urllib.parse import unquote_plus, urlsplit, urlunsplit

from debunk.baseline import (
    CONTROL_VALUE,
    ProbeRequest,
    control_request,
    replay_request,
)
from debunk.checkers.base import (
    Checker,
    Context,
    Result,
    confirmed,
    error,
    inconclusive,
    register,
    unconfirmed,
)
from debunk.differ import compare, same_page
from debunk.engine import Response
from debunk.redact import SENSITIVE_HEADERS, SENSITIVE_PARAMS
from debunk.schema import Finding

MIN_VICTIM_TEXT = 8
_REFUSED_STATUSES = frozenset({403, 404})
_DENIAL_TEXT = re.compile(
    r"access denied|not authoriz|unauthoriz|forbidden|permission denied|"
    r"please (log|sign) in|you (do not|don't) have permission|"
    r"insufficient permission",
    re.I,
)
# Header names that look like a login, beyond the well-known ones.
_LOGIN_HEADER = re.compile(r"auth|token|session|cookie|secret|api[-_]?key", re.I)
_TRUNCATED = "a response was cut at the size limit before comparison was possible"


def _shows(resp: Response, text: str) -> bool:
    return text in resp.text or text in html.unescape(resp.text)


def _in_request(probe: ProbeRequest, finding: Finding, text: str) -> bool:
    sent = (probe.url, finding.target, finding.payload, *probe.headers.values())
    return any(text in value or text in unquote_plus(value) for value in sent)


def _logged_out(probe: ProbeRequest, keep: str) -> ProbeRequest:
    """The same request with every login removed. `keep` is the parameter
    that carries the record id, which must stay even if it is named like a
    secret (such as "key" or "sid")."""
    headers = {
        name: value
        for name, value in probe.headers.items()
        if name.lower() not in SENSITIVE_HEADERS and not _LOGIN_HEADER.search(name)
    }
    parts = urlsplit(probe.url)
    kept = []
    for piece in parts.query.split("&"):
        name = unquote_plus(piece.partition("=")[0])
        if name == keep or name.lower() not in SENSITIVE_PARAMS:
            kept.append(piece)
    url = urlunsplit(parts._replace(query="&".join(kept)))
    return replace(probe, url=url, headers=headers)


def _server_problem(label: str, resp: Response) -> Result | None:
    if resp.status == 429 or resp.status >= 500:
        return inconclusive(
            f"{label} request got HTTP {resp.status}: "
            "server unavailable or rate limiting"
        )
    return None


@register
class Idor(Checker):
    vuln_class = "idor"

    def check(self, finding: Finding, ctx: Context) -> Result:
        if not finding.payload:
            return error("finding has no payload (the other user's id) to replay")
        baseline_probe = replace(control_request(finding), method="GET")
        replay_probe = replace(replay_request(finding), method="GET")
        victim = finding.victim_text.strip()
        if victim:
            if len(victim) < MIN_VICTIM_TEXT:
                return error(
                    f"victim_text is too short: use a unique phrase of at "
                    f"least {MIN_VICTIM_TEXT} characters"
                )
            if _in_request(replay_probe, finding, victim):
                return error(
                    "victim_text appears in the request itself, so seeing it "
                    "in the response would prove nothing"
                )
        baseline = ctx.send(baseline_probe)
        replay = ctx.send(replay_probe)

        problem = _server_problem("baseline", baseline)
        problem = problem or _server_problem("replay", replay)
        if problem is not None:
            return problem
        if replay.status == 401:
            return inconclusive(
                "the replay got HTTP 401: the login in the finding may be "
                "missing or expired"
            )
        if victim and replay.status < 300 and _shows(replay, victim):
            return self._prove(finding, ctx, victim, baseline, replay_probe)
        if baseline.truncated or replay.truncated:
            return inconclusive(_TRUNCATED)
        return self._without_proof(finding, victim, baseline, replay)

    def _prove(
        self,
        finding: Finding,
        ctx: Context,
        victim: str,
        baseline: Response,
        replay_probe: ProbeRequest,
    ) -> Result:
        if _shows(baseline, victim):
            return inconclusive(
                "a made-up id also shows victim_text, so it is not tied to "
                "this record; check the finding is not using the victim's "
                "own login"
            )
        if baseline.truncated:
            return inconclusive(_TRUNCATED)
        anonymous = ctx.send(_logged_out(replay_probe, finding.parameter))
        problem = _server_problem("logged-out", anonymous)
        if problem is not None:
            return problem
        if _shows(anonymous, victim):
            return inconclusive(
                "a visitor with no login also sees victim_text: the record "
                "is public, or open to anyone; check it by hand"
            )
        if anonymous.truncated:
            return inconclusive(_TRUNCATED)
        return confirmed(
            "this login can read the victim's private text, which a made-up "
            "id and a logged-out visitor cannot",
            f"made-up id status {baseline.status}, logged-out status "
            f"{anonymous.status}",
        )

    def _without_proof(
        self,
        finding: Finding,
        victim: str,
        baseline: Response,
        replay: Response,
    ) -> Result:
        if replay.status in _REFUSED_STATUSES:
            return unconfirmed(
                f"the payload id was refused (HTTP {replay.status}); no sign "
                "this parameter exposes another user's data"
            )
        diff = compare(baseline, replay, CONTROL_VALUE, finding.payload)
        if _DENIAL_TEXT.search(replay.text) and same_page(diff):
            return unconfirmed(
                "the payload id got the same refusal page as a made-up id",
                diff.summary(),
            )
        if victim:
            return inconclusive(
                "the response does not show victim_text; check that the id "
                "points at the victim's record and the text is on that page",
                diff.summary(),
            )
        return inconclusive(
            "the request was not clearly refused, but debunk cannot tell who "
            "owns this record; to test it, set victim_text (see the README)",
            diff.summary(),
        )
