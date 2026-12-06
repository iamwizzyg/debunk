"""Command-line entry point for debunk."""

from __future__ import annotations

import argparse
import sys
from dataclasses import replace

import debunk.adapters  # noqa: F401  (registers adapters on import)
import debunk.checkers  # noqa: F401  (registers checkers on import)
import debunk.reporters  # noqa: F401  (registers reporters on import)
from debunk import __version__
from debunk.adapters.base import AdapterError
from debunk.adapters.base import registry as adapter_registry
from debunk.banner import render as render_banner
from debunk.browser import BrowserSession, BrowserUnavailable
from debunk.classifier import Report, classify_run
from debunk.draft import write_draft
from debunk.engine import Engine, HttpConfig
from debunk.reporters.base import registry as reporter_registry
from debunk.runner import DEFAULT_REPEATS
from debunk.schema import Finding, SchemaError
from debunk.scope import ScopeError, load_scope, make_guard

_D = HttpConfig()  # default values, shown in --help


def _positive_int(raw: str) -> int:
    value = int(raw)
    if value < 1:
        raise argparse.ArgumentTypeError(
            f"must be at least 1, got {value} "
            "(0 would make every request wait forever)"
        )
    return value


class _Parser(argparse.ArgumentParser):
    def print_help(self, file=None) -> None:
        stream = file or sys.stdout
        banner = render_banner(stream)
        if banner:
            stream.write(banner)
        super().print_help(file)


def build_parser() -> argparse.ArgumentParser:
    parser = _Parser(
        prog="debunk",
        description="Re-test AI pentest agent findings before you trust them.",
    )
    parser.add_argument(
        "path",
        nargs="?",
        default=None,
        help=(
            "findings file (--format generic) or run directory "
            "(--format strix)"
        ),
    )
    parser.add_argument(
        "--format",
        choices=sorted(adapter_registry.names()),
        default="generic",
        help="input format (default: generic)",
    )
    parser.add_argument(
        "--draft",
        metavar="FILE",
        help=(
            "with --format strix: write a draft findings file to FILE and "
            "send nothing"
        ),
    )
    parser.add_argument(
        "--scope",
        metavar="FILE",
        help="only contact hosts listed in FILE (one glob pattern per line)",
    )
    parser.add_argument(
        "--victim-text",
        default="",
        metavar="TEXT",
        help=(
            "for idor findings: a unique phrase from a second test account's "
            "record; used when a finding has no victim_text of its own"
        ),
    )
    parser.add_argument(
        "--protected-text",
        default="",
        metavar="TEXT",
        help=(
            "for auth_bypass findings: a phrase found only on the protected "
            "page; used when a finding has no protected_text of its own"
        ),
    )
    parser.add_argument(
        "--browser",
        action="store_true",
        help=(
            "test attacks that sit after # in the address in a real, locked "
            "browser (needs the browser add-on; see README)"
        ),
    )
    parser.add_argument(
        "--insecure",
        action="store_true",
        help="skip TLS certificate checks (self-signed targets)",
    )
    parser.add_argument(
        "--concurrency",
        type=_positive_int,
        default=_D.per_host,
        metavar="N",
        help=f"max simultaneous requests per host (default: {_D.per_host})",
    )
    parser.add_argument(
        "--delay",
        type=float,
        default=_D.delay,
        metavar="SECONDS",
        help=f"delay between requests to one host (default: {_D.delay})",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=_D.timeout,
        metavar="SECONDS",
        help=f"per-request timeout (default: {_D.timeout})",
    )
    parser.add_argument(
        "--retries",
        type=int,
        default=_D.retries,
        metavar="N",
        help=f"extra attempts on 429/5xx/network errors (default: {_D.retries})",
    )
    parser.add_argument(
        "--repeats",
        type=int,
        default=DEFAULT_REPEATS,
        metavar="N",
        help=f"times to re-run each finding (default: {DEFAULT_REPEATS})",
    )
    output = parser.add_mutually_exclusive_group()
    output.add_argument(
        "--json", action="store_true", help="output JSON instead of the table"
    )
    output.add_argument(
        "--sarif", action="store_true", help="output SARIF instead of the table"
    )
    parser.add_argument(
        "--fail-on",
        choices=["unconfirmed"],
        default=None,
        help="also exit 1 when only UNCONFIRMED findings are present",
    )
    parser.add_argument(
        "-q", "--quiet", action="store_true", help="print only the summary line"
    )
    parser.add_argument(
        "--show-secrets",
        action="store_true",
        help="(not implemented yet) output is always redacted in this version",
    )
    parser.add_argument(
        "--version", action="version", version=f"debunk {__version__}"
    )
    return parser


def _select_reporter(args: argparse.Namespace):
    if args.sarif:
        return reporter_registry.get("sarif")
    if args.json:
        return reporter_registry.get("json")
    return reporter_registry.get("table")


def _with_proof(finding: Finding, args: argparse.Namespace) -> Finding:
    """Fill in the command-line proof phrase where a finding has none."""
    if finding.vuln_class == "idor" and not finding.victim_text:
        return replace(finding, victim_text=args.victim_text)
    if finding.vuln_class == "auth_bypass" and not finding.protected_text:
        return replace(finding, protected_text=args.protected_text)
    return finding


def _run(args: argparse.Namespace) -> Report:
    guard = make_guard(load_scope(args.scope)) if args.scope else None
    adapter = adapter_registry.get(args.format)
    load_result = adapter.load(args.path)
    config = HttpConfig(
        timeout=args.timeout,
        delay=args.delay,
        per_host=args.concurrency,
        retries=args.retries,
        insecure=args.insecure,
    )
    engine = Engine(config, guard=guard)
    findings = [_with_proof(f, args) for f in load_result.findings]
    if args.browser:
        with BrowserSession(guard, args.insecure, args.timeout) as session:
            return classify_run(
                findings, engine, load_result.errors, args.repeats, browser=session
            )
    return classify_run(findings, engine, load_result.errors, repeats=args.repeats)


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.path is None:
        # Not 0: in a pipeline an unset variable must not look like success.
        parser.print_help(sys.stderr)
        print("debunk: no findings file given; nothing was tested", file=sys.stderr)
        return 3
    if args.show_secrets:
        print(
            "debunk: --show-secrets is not implemented yet; output is "
            "always redacted in this version.",
            file=sys.stderr,
        )
    try:
        if args.draft:
            if args.format != "strix":
                raise AdapterError("--draft only works with --format strix")
            draft = adapter_registry.get("strix").draft(args.path)
            print(write_draft(draft, args.draft))
            return 0 if draft.added else 3
        report = replace(_run(args), fail_on=args.fail_on)
    except (SchemaError, AdapterError, ScopeError, BrowserUnavailable) as exc:
        print(f"debunk: {exc}", file=sys.stderr)
        return 3
    except Exception as exc:  # last resort: never crash with a traceback
        kind = type(exc).__name__
        print(f"debunk: unexpected error: {kind}: {exc}", file=sys.stderr)
        return 3
    reporter = _select_reporter(args)
    output = reporter.render(report, quiet=args.quiet)
    print(output, end="")
    return report.process_exit_code
