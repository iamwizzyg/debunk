# Changelog

All notable changes to this project are documented here.
Format follows Keep a Changelog (https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [0.2.0] - 2026-12-06

### Added
- `--browser` (optional add-on, `pip install "debunk[browser]"`) tests
  cross-site scripting that sits after "#" in a locked real browser.
- A name banner above the help text, in a terminal only. It is never in
  piped output or reports.
- `--draft` writes a draft findings file from a Strix 1.7.1 run. It replaces
  the old strix input, which looked for files Strix does not write.
- `victim_text` field and `--victim-text` option to prove IDOR findings.
- `protected_text` field and `--protected-text` option to prove login
  bypass findings.

### Security
- An IPv6 address with no port, such as http://[::1:8080]/, could be sent
  to another host or port. Fixed.
- Without a parameter, debunk could swap the payload text inside the
  server name and send the finding's headers to another server. 0.1.1 has
  this flaw.
- A finding whose request.url is on a different server (host, port, or https
  changed to http) than its target, or whose Host header names another host,
  is now ERROR and nothing is sent. Before, login headers could go there.
- Redirects to a different server drop all of the finding's headers.

### Changed
- Running debunk with no findings file now exits 3. Before, it exited 0.
- The JSON report's exit_code is now the code the command exits with.
- Publishing to PyPI now runs the tests first.
- A run with an INCONCLUSIVE or ERROR finding and nothing CONFIRMED now
  exits 4. Before, it exited 0, or 1 with --fail-on unconfirmed.
- IDOR is only CONFIRMED with victim_text. Findings that were CONFIRMED
  before are now INCONCLUSIVE until you provide it.
- SQL injection asks a second true question before CONFIRMED.
- Login bypass is only CONFIRMED with protected_text; otherwise a page that
  was not refused is INCONCLUSIVE.

### Fixed
- An attack placed after "#" in the address is INCONCLUSIVE and nothing
  is sent. Before, a real browser-side XSS was UNCONFIRMED.
- A file debunk does not recognise is INCONCLUSIVE if it really downloads.
  Before, exposed documents and logs were UNCONFIRMED.
- Open redirect is only CONFIRMED if a made-up address is obeyed too, so
  an address a site allows on purpose is no longer CONFIRMED.
- File exposure now finds secrets in JSON config files and a detached
  .git/HEAD.
- XSS no longer confirms markup inside a template, non-JavaScript scripts,
  downloads, javascript: URLs that browsers ignore, or pages whose
  Content-Security-Policy overrides 'unsafe-inline'.
- File exposure no longer confirms pages that only mention a secret.
- Open redirect ignores refresh tags in parts of a page that never run.
- Open redirect no longer reports UNCONFIRMED when a script in the page
  appears to send the browser off-site; it is now INCONCLUSIVE.
- SQL injection no longer reports UNCONFIRMED when only a small part of a
  large page changes; it is now INCONCLUSIVE.

## [0.1.1] - 2026-12-02

### Fixed
- --concurrency now rejects values below 1 (0 used to hang forever).

### Changed
- README example is now a real captured run.
- First release published to PyPI.

### Added
- Finding schema (schema_version: 1) with a strict validator: unknown
  fields rejected, one bad finding reported without blocking the rest.
- Read-only HTTP engine: timeouts, retries with fixed backoff, per-host
  concurrency and delay limits, redirect handling, gzip/deflate decoding.
- Secret redaction applied to every checker result before it is shown.
- Baseline/control request builder and a response differ used across checkers.
- CSRF/nonce token refresh before replaying a request that carries one.
- Six vulnerability checkers: reflected XSS, boolean-based SQL injection,
  open redirect, IDOR, authentication/authorization bypass, and sensitive
  file exposure.
- Repeat-and-compare runner: a finding is checked multiple times, and any
  disagreement between runs becomes INCONCLUSIVE rather than CONFIRMED.
- Cloudflare challenge-page detection, so a JS interstitial is never
  mistaken for the real target response.
- Generic JSON input adapter and a provisional Strix run-directory adapter.
- Table (default), JSON, and SARIF 2.1.0 output reporters.
- Full CLI: --format, --scope, --insecure, --concurrency, --delay,
  --timeout, --retries, --repeats, --json, --sarif,
  --fail-on unconfirmed, -q.
- Scope enforcement via --scope FILE (one glob pattern per line).
- A local fixture app covering all six vulnerability classes, used in tests.
- GitHub Actions CI: lint (ruff) and test (pytest) on every push and PR.

### Known limits
See the "Known limits" section of PROGRESS.md for the full, current list.
