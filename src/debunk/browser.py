"""A real browser, locked down, for attacks that only a script can test.

Optional: install with `pip install "debunk[browser]"` and then run
`playwright install chromium`. Nothing here is imported unless --browser is
used.

The page being tested is not trusted, so the browser is held to the same
rules as the rest of debunk:

* only GET and HEAD requests leave it (a script's POST is dropped);
* only the target's own server is reachable, and only addresses the scope
  file allows, so the finding's login headers never go anywhere else;
* a redirect is checked at every hop, so it cannot carry the headers to
  another server;
* no service workers, downloads, permissions, WebSockets or WebRTC.
"""

from __future__ import annotations

import signal
import threading
from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import urljoin, urlsplit

from debunk.engine import HttpError
from debunk.origin import keeps_credentials
from debunk.redact import redact_url
from debunk.schema import ALLOWED_METHODS

INSTALL_HINT = (
    "--browser needs the browser add-on. Run these two commands, then try "
    'again:  pip install "debunk[browser]"   and   playwright install chromium'
)
_MAX_DIALOG_TEXT = 80


class BrowserUnavailable(Exception):
    """The browser add-on is not installed, or Chromium would not start."""


class BrowserError(HttpError):
    """The page could not be loaded in the browser."""


@dataclass(frozen=True)
class PageVisit:
    dialogs: tuple[str, ...] = ()  # alert/confirm/prompt boxes a script opened
    blocked: tuple[str, ...] = ()  # requests the lock refused


def _cookies(value: str, url: str) -> list[dict[str, str]]:
    """ "a=1; b=2" as cookies for the target's host, on every path."""
    parts = urlsplit(url)
    found = []
    for piece in value.split(";"):
        name, mark, text = piece.strip().partition("=")
        if mark and name:
            found.append(
                {
                    "name": name,
                    "value": text,
                    "domain": parts.hostname or "",
                    "path": "/",
                    "secure": parts.scheme == "https",
                }
            )
    return found


def _merged(browser_headers: dict[str, str], ours: dict[str, str]) -> dict[str, str]:
    merged = {k.lower(): v for k, v in browser_headers.items()}
    for name, value in ours.items():
        merged[name.lower()] = value
    return merged


def _stop_now(signum, frame) -> None:
    raise SystemExit(128 + signum)


# No page script may open a WebRTC connection: it sends UDP to any address.
_NO_WEBRTC = (
    "for (const n of ['RTCPeerConnection','webkitRTCPeerConnection',"
    "'RTCDataChannel']) { try { delete window[n]; } catch (e) {} }"
)


class BrowserSession:
    """One headless Chromium, started on entry and closed on exit."""

    def __init__(
        self,
        guard: Callable[[str], bool] | None = None,
        insecure: bool = False,
        timeout: float = 20.0,
        settle: float = 4.0,
    ) -> None:
        self._guard = guard
        self._insecure = insecure
        self._timeout = timeout
        self._settle = settle
        self._playwright = None
        self._browser = None
        self._old_sigterm = None

    def __enter__(self) -> BrowserSession:
        try:
            from playwright.sync_api import sync_playwright
        except ImportError as exc:
            raise BrowserUnavailable(INSTALL_HINT) from exc
        self._playwright = sync_playwright().start()
        try:
            self._browser = self._playwright.chromium.launch(
                args=["--force-webrtc-ip-handling-policy=disable_non_proxied_udp"]
            )
        except Exception as exc:
            self._playwright.stop()
            raise BrowserUnavailable(INSTALL_HINT) from exc
        if threading.current_thread() is threading.main_thread():
            # Closing the terminal must not leave Chromium or its temp files.
            self._old_sigterm = signal.signal(signal.SIGTERM, _stop_now)
        return self

    def __exit__(self, *exc_info) -> None:
        if self._old_sigterm is not None:
            signal.signal(signal.SIGTERM, self._old_sigterm)
        try:
            if self._browser is not None:
                self._browser.close()
        finally:
            if self._playwright is not None:
                self._playwright.stop()

    def allowed(self, url: str) -> bool:
        return self._guard is None or self._guard(url)

    def visit(self, url: str, headers: dict[str, str]) -> PageVisit:
        """Open `url`, let its scripts run, and report what they did."""
        if self._browser is None:
            raise BrowserUnavailable(INSTALL_HINT)
        dialogs: list[str] = []
        blocked: list[str] = []

        def gate(route) -> None:
            request = route.request
            if request.method not in ALLOWED_METHODS:
                blocked.append(f"{request.method} {redact_url(request.url)}")
                route.abort()
            elif not keeps_credentials(url, request.url) or not self.allowed(
                request.url
            ):
                blocked.append(f"{request.method} {redact_url(request.url)}")
                route.abort()
            else:
                follow(route)

        def follow(route) -> None:
            # The browser must not follow a redirect itself: it would carry
            # the headers along. Fetch one hop, check where it points, and
            # hand the answer back; the next hop comes through here again.
            request = route.request
            try:
                response = route.fetch(
                    headers=_merged(request.headers, headers), max_redirects=0
                )
            except Exception:
                blocked.append(f"{request.method} {redact_url(request.url)}")
                route.abort()
                return
            where = response.headers.get("location")
            if 300 <= response.status < 400 and where:
                target = urljoin(request.url, where)
                if not keeps_credentials(url, target) or not self.allowed(target):
                    blocked.append(f"redirect to {redact_url(target)}")
                    route.abort()
                    return
            route.fulfill(response=response)

        def on_dialog(dialog) -> None:
            text = dialog.message[:_MAX_DIALOG_TEXT]
            dialogs.append(f"{dialog.type}: {text}")
            dialog.dismiss()

        # A Cookie header cannot be set on an intercepted request, so it is
        # given to the browser as cookies for the target's own address.
        cookies = []
        sent = {}
        for name, value in headers.items():
            if name.lower() == "cookie":
                cookies += _cookies(value, url)
            else:
                sent[name] = value
        headers = sent
        context = self._browser.new_context(
            service_workers="block",
            accept_downloads=False,
            ignore_https_errors=self._insecure,
            permissions=[],
        )
        try:
            if cookies:
                context.add_cookies(cookies)
            context.add_init_script(_NO_WEBRTC)
            context.route("**/*", gate)
            if hasattr(context, "route_web_socket"):
                # Never connected to a server: the page only talks to itself.
                context.route_web_socket("**/*", lambda socket: None)
            context.on("page", lambda page: page.on("dialog", on_dialog))
            page = context.new_page()
            try:
                page.goto(url, wait_until="load", timeout=int(self._timeout * 1000))
                page.wait_for_timeout(int(self._settle * 1000))
            except Exception as exc:
                reason = str(exc).splitlines()[0][:160] if str(exc) else "failed"
                raise BrowserError(
                    f"the browser could not load {redact_url(url)}: {reason}"
                ) from exc
        finally:
            context.close()
        return PageVisit(tuple(dialogs), tuple(blocked))
