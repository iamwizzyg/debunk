"""Tell an open redirect from a destination that is allowed on purpose.

A site may rightly redirect to a few addresses it has chosen. Seeing it send
the browser to the one the finding names proves nothing by itself, so debunk
also asks for made-up addresses that nobody could have chosen.
"""

from __future__ import annotations

from urllib.parse import urlsplit

# .example is reserved, so the name belongs to nobody. debunk never visits it.
_MADE_UP = "dbnk7391"


def _with_host(payload: str, host: str) -> str | None:
    """The payload with its destination host replaced, all else unchanged."""
    slashed = payload.replace("\\", "/")  # same length, so positions match
    netloc = urlsplit(slashed.strip()).netloc
    if not netloc:
        return None
    start = slashed.find(netloc)
    after_login = netloc.rfind("@") + 1
    old = urlsplit("//" + netloc).hostname or ""
    at = netloc.lower().find(old, after_login)
    if start < 0 or not old or at < 0:
        return None
    begin = start + at
    return payload[:begin] + host + payload[begin + len(old) :]


def made_up_variants(payload: str, host: str) -> list[tuple[str, str]]:
    """(new payload, host it names) pairs. A site that obeys any one of them
    lets an outsider choose the destination."""
    hosts = [f"{_MADE_UP}.example", f"{host}.{_MADE_UP}.example"]
    # Catches "ends with trusted.com" checks. Only for two-part names: on a
    # longer one the result could still belong to the trusted owner.
    if host.count(".") == 1:
        hosts.append(f"{_MADE_UP}-{host}")
    variants = []
    for new_host in hosts:
        changed = _with_host(payload, new_host)
        if changed is not None:
            variants.append((changed, new_host))
    return variants
