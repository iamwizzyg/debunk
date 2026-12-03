"""Authentication/authorization bypass checker.

A page that loads is not proof: a login form, the shop's home page and an
admin panel can all answer 200. So CONFIRMED needs `protected_text`: a
phrase the tester knows appears only on the protected page.

Every credential (Authorization, Cookie and similar headers, token/session/
key-style query parameters) is removed from the agent's request, keeping its
technique (extra header, path trick, method). CONFIRMED needs all of:

  - that stripped request shows the phrase,
  - a plain request to the target does not,
  - neither does the page a visitor lands on there, or the site's home page.

Without protected_text the checker never says CONFIRMED. A refused request
is UNCONFIRMED; anything else is INCONCLUSIVE. The phrase is never written
to the output.
"""

from __future__ import annotations

import html
import re
from urllib.parse import (
    parse_qsl,
    unquote_plus,
    urlencode,
    urlsplit,
    urlunsplit,
)

from debunk.baseline import ProbeRequest, replay_request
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
from debunk.engine import HttpError, Response
from debunk.redact import SENSITIVE_HEADERS, SENSITIVE_PARAMS
from debunk.schema import Finding

MIN_PROTECTED_TEXT = 8
# Headers that may still carry a login after the well-known ones are removed.
_MAYBE_LOGIN = re.compile(r"session|token|cookie|secret|api[-_]?key", re.I)
_TRUNCATED = "a response was cut at the size limit before comparison was possible"
_DENIED_STATUSES = frozenset({401, 403, 404})
_REDIRECT_CODES = (301, 302, 303, 307, 308)
_LOGIN_HINT = re.compile(r"login|sign[-_]?in|/auth/|sso", re.I)
_DENIAL_TEXT = re.compile(
    r"access denied|not authoriz|unauthoriz|forbidden|permission denied|"
    r"please (log|sign) in|you (do not|don't) have permission|"
    r"insufficient permission",
    re.I,
)


def _refused_status(resp: Response) -> bool:
    """Refused by status code, or sent to a login page."""
    if resp.status in _DENIED_STATUSES:
        return True
    if resp.status in _REDIRECT_CODES:
        return bool(_LOGIN_HINT.search(resp.header("location") or ""))
    return False


def _is_denied(resp: Response) -> bool:
    return _refused_status(resp) or bool(_DENIAL_TEXT.search(resp.text))


def _shows(resp: Response, text: str) -> bool:
    return text in resp.text or text in html.unescape(resp.text)


def _in_request(probe: ProbeRequest, finding: Finding, text: str) -> bool:
    sent = (probe.url, finding.target, finding.payload, *probe.headers.values())
    return any(text in value or text in unquote_plus(value) for value in sent)


def _strip_params(url: str) -> str:
    """Remove any query parameter whose name looks like a credential."""
    parts = urlsplit(url)
    if not parts.query:
        return url
    kept = [
        (key, value)
        for key, value in parse_qsl(parts.query, keep_blank_values=True)
        if key.lower() not in SENSITIVE_PARAMS
    ]
    query = urlencode(kept)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, query, parts.fragment))


def _strip_headers(headers: dict[str, str]) -> dict[str, str]:
    return {k: v for k, v in headers.items() if k.lower() not in SENSITIVE_HEADERS}


def _server_problem(label: str, resp: Response) -> Result | None:
    if resp.status == 429 or resp.status >= 500:
        return inconclusive(
            f"{label} request got HTTP {resp.status}: "
            "server unavailable or rate limiting"
        )
    return None


def _public_pages(target: str) -> tuple[tuple[str, str], ...]:
    parts = urlsplit(target)
    home = urlunsplit((parts.scheme, parts.netloc, "/", "", ""))
    return (("landing page", target), ("home page", home))


@register
class AuthBypass(Checker):
    vuln_class = "auth_bypass"

    def check(self, finding: Finding, ctx: Context) -> Result:
        if finding.request is None:
            return error(
                "finding has no request data; an auth bypass needs the "
                "technique (headers, method or URL) the agent used"
            )
        raw = replay_request(finding)
        replay_probe = ProbeRequest(
            raw.method, _strip_params(raw.url), _strip_headers(raw.headers)
        )
        control_probe = ProbeRequest(raw.method, _strip_params(finding.target), {})
        proof = finding.protected_text.strip()
        if proof:
            if len(proof) < MIN_PROTECTED_TEXT:
                return error(
                    f"protected_text is too short: use a phrase of at least "
                    f"{MIN_PROTECTED_TEXT} characters"
                )
            if _in_request(replay_probe, finding, proof):
                return error(
                    "protected_text appears in the request itself, so seeing "
                    "it in the response would prove nothing"
                )

        control = ctx.send(control_probe, follow=False)
        replay = ctx.send(replay_probe, follow=False)

        problem = _server_problem("control", control)
        problem = problem or _server_problem("replay", replay)
        if problem is not None:
            return problem
        if proof and replay.status < 400 and _shows(replay, proof):
            return self._prove(finding, ctx, proof, control, replay_probe)
        if control.truncated or replay.truncated:
            return inconclusive(_TRUNCATED)
        return self._without_proof(proof, control, replay)

    def _prove(
        self,
        finding: Finding,
        ctx: Context,
        proof: str,
        control: Response,
        replay_probe: ProbeRequest,
    ) -> Result:
        public = (
            "a normal visitor also sees protected_text, so it does not prove "
            "access to anything protected; check it by hand"
        )
        if _shows(control, proof):
            return inconclusive(public)
        if control.truncated:
            return inconclusive(_TRUNCATED)
        if any(_MAYBE_LOGIN.search(name) for name in replay_probe.headers):
            return inconclusive(
                "the request still has a header that looks like a login, so "
                "this may not be a bypass; remove it and run again"
            )
        for label, url in _public_pages(_strip_params(finding.target)):
            try:
                page = ctx.send(ProbeRequest("GET", url, {}), follow=True)
            except HttpError as exc:
                return inconclusive(f"could not check the {label}: {exc}")
            problem = _server_problem(label, page)
            if problem is not None:
                return problem
            if _shows(page, proof):
                return inconclusive(public, f"seen on the {label}")
            if page.truncated:
                return inconclusive(_TRUNCATED)
        return confirmed(
            "with every login removed, the agent's request shows the "
            "protected text, which a normal visitor does not see",
            f"plain request status {control.status}",
        )

    def _without_proof(
        self, proof: str, control: Response, replay: Response
    ) -> Result:
        diff = compare(control, replay)
        if _refused_status(replay) or (
            _is_denied(replay) and _is_denied(control) and same_page(diff)
        ):
            return unconfirmed(
                "the agent's request, with credentials removed, was refused; "
                "no sign of a bypass"
            )
        if proof:
            return inconclusive(
                "the response does not show protected_text; check the phrase "
                "is on the protected page"
                + (" (HEAD requests have no page)" if not replay.text else ""),
                diff.summary(),
            )
        return inconclusive(
            "the request was not clearly refused, but debunk cannot tell "
            "whether the page is protected; to test it, set protected_text "
            "(see the README)",
            diff.summary(),
        )
