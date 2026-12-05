"""The --draft command: write a draft findings file and say what is left."""

from __future__ import annotations

import json

from debunk.adapters.base import AdapterError
from debunk.adapters.strix import TODO, Draft
from debunk.redact import redact_text, redact_url


def _clean(text: str) -> str:
    """Report text is untrusted: no control characters reach the terminal."""
    return "".join(c for c in text if c.isprintable())


def write_draft(draft: Draft, out_path: str) -> str:
    """Write the draft (never over an existing file); return the summary."""
    lines = []
    if draft.added:
        try:
            with open(out_path, "x", encoding="utf-8") as handle:
                json.dump(draft.document, handle, indent=2)
                handle.write("\n")
        except FileExistsError as exc:
            raise AdapterError(
                f"{out_path} already exists; choose another name"
            ) from exc
        except OSError as exc:
            raise AdapterError(f"cannot write {out_path}: {exc.strerror}") from exc
        lines.append(
            f"Draft written to {out_path}. Nothing was sent and nothing is "
            "tested yet."
        )
        lines.append("Check you are allowed to test each address, then:")
        for finding_id, vuln_class, url in draft.added:
            lines.append(f"  {finding_id}  {vuln_class}  {_clean(redact_url(url))}")
            lines.append(f"      {TODO[vuln_class]}")
    else:
        lines.append("No draft written: no report could be converted.")
    if draft.skipped:
        lines.append(f"Not converted ({len(draft.skipped)}):")
        for finding_id, reason in draft.skipped:
            lines.append(f"  {finding_id}  {_clean(redact_text(reason))}")
    if draft.added:
        lines.append(f"After editing, run: debunk {out_path}")
    return "\n".join(lines)
