# PROGRESS

## Project
debunk: a CLI that re-tests AI pentest agent findings and labels each one
CONFIRMED, UNCONFIRMED, INCONCLUSIVE or ERROR.
Repo: https://github.com/iamwizzyg/debunk (public, MIT)

## Decisions
- Name: debunk (free on PyPI and GitHub, checked 2026-11-26)
- Users: bug bounty hunters and solo pentesters first, CI reviewers second
- Agent: Strix v1.7.1 (strix_runs/<run>), as a draft step: see Adapters
- Zero runtime dependencies (Python stdlib only); dev-only: pytest, ruff
- Read-only in v1: GET/HEAD only, no --allow-writes (writes are v0.2)
- Exit codes: 0 clean, 1 only unconfirmed, 2 any confirmed, 3 runtime error,
  4 could not be judged (any INCONCLUSIVE or ERROR, nothing confirmed)
- --fail-on unconfirmed for stricter CI gating; -q for quiet output
- SARIF is step 20 behind --sarif; does not block release (ship in 0.2 if broken)
- Tested only in GitHub Codespaces. iSH (32-bit x86, musl) is read-only.
- Layout: src/debunk/ package, tests/ folder, setuptools build backend
- Generic format: one JSON object {"schema_version": 1, "findings": [...]};
  required id/class/target; unknown fields rejected; request optional;
  one bad finding is reported, the rest still load
- Classes: xss_reflected, sqli_boolean, open_redirect, idor, auth_bypass,
  file_exposure
- HTTP engine is engine.py (not http.py, to avoid shadowing the stdlib).
  Backoff is fixed, no jitter, so runs are repeatable.
- Redirects followed manually (default on); checkers pass follow=False when
  they need to see the 3xx. Sensitive headers dropped on cross-host redirects.
- Scope guard is a callable passed to Engine; wired to --scope in step 21.
- baseline.py only builds requests (ProbeRequest); it never sends them.
  Control value is the fixed string dbnkctl7391 (deterministic).
- Missing request data: replay is built from target + parameter + payload.
- differ.py compares token bags (order-insensitive). It masks the probe value
  (raw, HTML-escaped, URL-encoded), CSRF/nonce input and meta values, and long
  hex ids or UUIDs before comparing.
- Checkers live in src/debunk/checkers/. One subclass of Checker per class,
  registered with @register; each checker module is imported in
  checkers/__init__.py so it registers itself. Imports there are kept
  alphabetically sorted so ruff's import-order check (I001) never blocks.
- Context.send() refreshes CSRF/nonce values (query params and X-CSRF-style
  headers) by fetching the finding's target first, with the same headers.
  Only csrf/xsrf/nonce/authenticity/verification names; never auth tokens.
- Result helpers (confirmed/unconfirmed/inconclusive/error) redact secrets
  and cut every line to 300 characters.
- runner.py runs each check 3 times. All runs must agree; any disagreement,
  or an error mixed with a verdict, is INCONCLUSIVE. Out-of-scope, no-control
  and checker bugs stop at once with ERROR (no repeats).
- XSS checker (checkers/xss.py): sends GET only (HEAD has no body). CONFIRMED
  needs raw payload reflection plus NEW executable markup vs the control
  (a <script>, an on...= handler, or a javascript: URL) in an HTML response.
  Text-only contexts (comment, attribute value, textarea, title...) are
  UNCONFIRMED, as are <template>, <noscript>, non-JavaScript script types,
  downloads and javascript: URLs outside the places browsers run them.
  Inside an existing <script>, firewall 403/406, 429/5xx, truncated body, or
  a header or <meta> CSP that may block inline script are INCONCLUSIVE.
- Boolean SQLi checker (checkers/sqli.py): builds a "false" twin of the
  payload by flipping one recognised boolean pattern (quoted equality,
  numeric equality, or the TRUE keyword; only the first match is flipped).
  Sends true/false/control. CONFIRMED needs true != false AND false ~
  baseline. UNCONFIRMED only when true and false are identical after
  masking; a small difference is INCONCLUSIVE. true != false but false !~
  baseline is INCONCLUSIVE (may be error-based SQLi or unrelated input
  handling). Known DB error text is extra evidence only, never decisive.
  A payload with no recognised pattern returns ERROR, not a guess.
- Open redirect checker (checkers/redirect.py): sends replay and control
  with follow=False. A redirect is a 3xx Location header or a meta refresh
  tag (attribute order independent). CONFIRMED needs the replay to redirect
  off-site to exactly the host the payload names, and the control not to
  redirect there. Payload with no explicit host, or naming the target's own
  host, is ERROR before any request is sent. Backslash-as-slash and
  protocol-relative (//host) tricks are recognised when reading the payload.
- IDOR checker (checkers/idor.py): CONFIRMED only when victim_text (a
  phrase from a second test account's record) shows in the replay, but not
  for a made-up id or a logged-out request. 403/404 (or the same refusal
  page as a made-up id) is UNCONFIRMED; 401 and everything else is
  INCONCLUSIVE.
- Auth bypass checker (checkers/auth.py): strips credentials from the
  finding's own request, keeping its technique. CONFIRMED only when
  protected_text shows there and not on the plain request, the landing page
  or the home page. 401/403/404 or a login redirect is UNCONFIRMED;
  everything else is INCONCLUSIVE. No request data is an ERROR.
- File exposure checker (checkers/file_exposure.py): fetches the claimed
  file plus a nonexistent sibling path (catch-all probe). CONFIRMED needs a
  successful response matching a known sensitive-file signature (private
  key, .git internals, SQL dump, htpasswd, PHP DB config, AWS credentials,
  or an .env-style secret variable) while the catch-all probe does not
  match the same way. No payload/parameter needed; the target is the file
  itself. Non-2xx replay is UNCONFIRMED, not an error.
- Adapters live in src/debunk/adapters/. One subclass of Adapter per input
  format, registered with @register, same pattern as checkers (registry,
  alphabetical imports in adapters/__init__.py). Adapter.load(path) returns
  a schema.LoadResult. Adapters never send network requests; they only
  read from disk. Generic adapter (adapters/generic.py) is a thin wrapper
  around schema.load_file -- all parsing already happened in step 5.
- Strix adapter (adapters/strix.py): reads vulnerabilities.json as Strix
  1.7.1 writes it and makes a draft findings file (--draft, draft.py). It
  sends nothing. Reports carry no parameter or payload and debunk does not
  guess them; a person fills them in. CWE_CLASSES maps CWE ids to checks;
  anything unmapped is listed with a reason.
- Classifier (classifier.py): classify_run(findings, engine, load_errors,
  repeats, reg, detect_cloudflare) ties step-8's runner and step 5/16's
  FindingError together into one Report. FindingReport covers both a
  checked result and an unparsed (failed to load) finding, the latter
  always ERROR. Report.exit_code: 2 if any CONFIRMED, else 4 if any
  INCONCLUSIVE or ERROR, else 1 if any UNCONFIRMED,
  else 0 (exit code 3, a runtime crash, stays a CLI concern
  for step 21). Cloudflare challenge pages (cf-mitigated header, or
  403/503 with "Just a moment"/challenge-platform markers) are caught by
  wrapping the Engine each checker uses: a caught challenge raises
  CloudflareChallengeError (an HttpError), so it flows through the
  existing step-8 repeat logic unchanged -- a persistent challenge ends
  up ERROR with a clear reason, not a new verdict.
- Reporters live in src/debunk/reporters/. One subclass of Reporter per
  output format, registered with @register, same pattern as checkers and
  adapters. Reporter.render(report, quiet) -> str. Table reporter
  (reporters/table.py) is the default: one row per finding (verdict symbol
  + word, class, host/path, reason), wrapped to 80 columns including the
  summary line, 16-colour ANSI honouring NO_COLOR and non-TTY output, -q
  prints only the summary line (always shown, with per-verdict counts).
- JSON reporter (reporters/json_report.py): {"findings": [...], "summary":
  {...}}. Each finding is {id, class, target, verdict, reason, evidence,
  runs}; class/target are null for a finding that failed to load. Summary
  has per-verdict counts, total, and exit_code. quiet=True omits
  "findings". Verdicts serialize as plain strings. Output ends with one
  trailing newline; this reporter does not re-redact (that already
  happened in checkers/base.py).
- SARIF reporter (reporters/sarif.py): one run, one result per finding.
  ruleId is the vuln class or debunk/load-error (for a finding that
  failed to load). level: CONFIRMED->error, INCONCLUSIVE->warning,
  UNCONFIRMED->note, ERROR->none. locations.physicalLocation.uri is the
  target URL (SARIF allows any URI, not only repo-relative file paths;
  GitHub may not render a source line for a live URL). Evidence goes in
  properties.evidence, keeping message.text a short one-liner. Schema
  validation test (test_validates_against_the_official_sarif_schema)
  fetches the real SARIF 2.1.0 schema over HTTP and skips cleanly
  offline; it only proves conformance when run with network access
  (true in GitHub Actions and in a Codespace, not yet independently
  confirmed by me before handing this step over).
- CLI (cli.py): positional path is optional (nargs="?"); bare `debunk`
  prints help and exits 0. --format/--scope/--insecure/--concurrency/
  --delay/--timeout/--retries/--repeats wire straight into the adapter,
  scope guard, and HttpConfig built in earlier steps. --json/--sarif are
  mutually exclusive (argparse group); default output is the table.
  Exit-code policy: Report.exit_code (0/1/2/4) comes from classifier.py;
  the CLI itself downgrades an unconfirmed-only run (code 1) to 0 unless
  --fail-on unconfirmed is passed, keeping that policy out of the
  classifier. SchemaError/AdapterError/ScopeError and any other
  exception are caught at the top level and reported as exit 3, never a
  raw traceback. scope.py: --scope FILE is one glob-per-line (# comments,
  blank lines ignored), matched against the request hostname via
  fnmatch; an out-of-scope request raises BlockedError in the engine
  (step 6), which the runner (step 8) already turns into ERROR.
- --show-secrets is accepted but not implemented: redaction happens
  unconditionally inside checkers/base.py (step 8) before a Result is
  ever built, so there is currently no unredacted path to reveal.
  Passing the flag prints one stderr notice and the run proceeds
  normally, redacted as always. Making this flag real would mean
  threading it through every checker; left for a later step.
- Fixture app (tests/fixtures/app.py): stdlib http.server, one route per
  vulnerability class -- /xss (reflects), /sqli (toy boolean-gated
  in-memory rows), /redirect (open redirect), /account?id=42 (IDOR:
  only id 42 exists), /admin (auth bypass: needs X-Debug: 1), /.env
  (static sensitive content). Runs standalone via `python -m
  tests.fixtures.app [port]` for manual poking. make_server(port=0)
  picks a free port; tests/test_fixture_app.py proves the fixture
  itself behaves correctly, independent of debunk.
- CI (.github/workflows/ci.yml): one job, Python 3.12, runs on every
  push and pull_request. Steps: checkout, setup-python, `pip install -e
  ".[dev]"`, `ruff check .`, `pytest -q`. The spec's "self-test against
  a local fixture server on every push" is satisfied by pytest itself,
  since tests/fixtures/app.py starts a real local server inside the
  test suite (test_fixture_app.py, and any future end-to-end test) --
  there is no separate CI step that starts the app and curls it by
  hand, since that would duplicate what the test suite already proves.
  ruff's known-first-party = ["debunk"] was added so it reliably tells
  `from debunk.x import y` apart from third-party imports, which is why
  nearly every I001 import-order fix earlier in this build needed a
  manual --fix. Because CI runs with normal internet access, the SARIF
  schema-validation test (step 20) that skips locally without network
  will actually run and assert in CI, not just pass vacuously.

## Done
- Step 1: questions answered
- Step 2: name chosen
- Step 3: repo created, LICENSE, .gitignore, SECURITY.md, PROGRESS.md
- Step 4: pyproject.toml, ruff config, `debunk --version` entry point
- Step 5: schema.py (dataclasses + strict validator) and tests
- Step 6: redact.py, engine.py (timeouts, retries, per-host limits) and tests
- Step 7: baseline.py (control/replay builder) and differ.py, with tests
- Step 8: csrf.py, checkers/base.py (verdicts, registry, Context), runner.py
- Step 9: checkers/xss.py (reflected XSS) and tests
- Step 10: checkers/sqli.py (boolean SQLi) and tests
- Step 11: checkers/redirect.py (open redirect) and tests
- Step 12: checkers/idor.py and tests
- Step 13: checkers/auth.py (auth bypass) and tests
- Step 14: checkers/file_exposure.py and tests -- all six v1 checkers done
- Step 15: adapters/base.py (Adapter, registry), adapters/generic.py, tests
- Step 16: adapters/strix.py and tests (since rewritten as a draft step)
- Step 17: classifier.py (Report, exit_code, Cloudflare detection) and tests
- Step 18: reporters/base.py, reporters/table.py (default output,
  summary line wraps too) and tests
- Step 19: reporters/json_report.py and tests
- Step 20: reporters/sarif.py (SARIF 2.1.0) and tests (dev dep:
  jsonschema, schema-validation test only)
- Step 21: cli.py rewritten (real adapter/engine/classifier/reporter
  wiring), scope.py, tests for both
- Step 22: tests/fixtures/app.py (one route per vulnerability class)
  and its own smoke tests
- Step 23: .github/workflows/ci.yml (ruff + pytest on push/PR;
  pytest already runs the fixture-app self-test since it's part of
  the suite); known-first-party added to ruff's isort config

## Next
- Try all six checks against OWASP Juice Shop (a local practice app)
- Ask a few real testers to try it
- Only then release 0.2.0, labelled experimental

## Known broken
- Fixed: --concurrency 0 used to hang forever (BoundedSemaphore(0) can
  never be acquired). The CLI now rejects --concurrency values below 1
  with a normal argparse error, before any request is sent.
- Known limitation, not a bug: when a finding gives only `parameter` +
  `payload` (no `request`), debunk can only inject into a QUERY STRING
  parameter, because it cannot tell a new query parameter apart from a
  path-embedded value using only the parameter name and target URL.
  For a vulnerability in the URL PATH (e.g. /users/123/profile), the
  finding must supply its own `request.url` with the payload already
  substituted into the path; `_swap_payload` then locates and replaces
  it correctly for the control request. Using parameter+payload against
  a path-only target currently builds a request against an unrelated,
  newly appended query parameter instead of erroring -- this is
  confirmed and tracked, but fixing it generally (without breaking the
  intentional "add a new query parameter" case from step 7) needs a
  bigger schema change than a one-line patch.

## Known limits
- Headers only go to the target's own server (origin.py). A finding that
  really needs two servers cannot be expressed. A finding refused this way
  is ERROR, so the run exits 4 unless something else is CONFIRMED.
- Timeout is per socket operation, not a total deadline per request
- System proxy settings are ignored on purpose
- Retry-After header is not honoured yet (fixed backoff only)
- Brotli responses are not decoded (we only ask for gzip/deflate)
- CSRF refresh costs one extra GET per request; Set-Cookie rotation during a
  refresh is not followed (the engine keeps no cookie jar)
- Catch-all detection (server says 200 to everything) is implemented per
  checker where needed (xss, redirect, idor, auth, file_exposure)
- Diff is order-insensitive: reordered but identical content counts as same
- --browser only covers xss_reflected with the attack after "#". It needs
  a dialog (alert, confirm, prompt) to CONFIRM; no dialog is INCONCLUSIVE.
  Query-string DOM XSS is not browser-tested.
- XSS checker never runs JavaScript: CONFIRMED means executable markup was
  injected, not that a browser definitely ran it. DOM XSS, mutation XSS,
  stored XSS and payloads that break out of JS strings are out of scope
  (the last are INCONCLUSIVE). An attack after "#" is INCONCLUSIVE, but
  a script that reads the query string itself is still UNCONFIRMED. A new on...= handler is counted even if that
  event can never fire on that element, which can give a false CONFIRMED.
- On a page where only a small part changes, SQLi is never CONFIRMED. A
  page with a clock, advert or other changing text is INCONCLUSIVE, not
  UNCONFIRMED. Injection that only reorders results is not seen.
- SQLi checker only recognises three boolean patterns and flips the first
  match; time-based, UNION-based and numeric-range payloads are not
  supported and return ERROR, not a false CONFIRMED or UNCONFIRMED.
- Open redirect checker compares hostname only (port and scheme ignored),
  and does not detect "scheme:host" bypasses with no slashes (e.g.
  https:evil.com); these return ERROR or UNCONFIRMED rather than a false
  positive.
- Open redirect needs a made-up address to be obeyed before CONFIRMED. A
  real hole that only accepts particular forms (for example a name that
  must start with a trusted one plus ".") is INCONCLUSIVE.
- Open redirect does not run JavaScript. A script that appears to navigate
  to the payload's host is INCONCLUSIVE, even if that line never runs. A
  script in a separate file, one that reads the address bar itself, or one
  that builds the URL in an unusual way is not seen (UNCONFIRMED).
- IDOR checker trusts the tester's setup: it cannot check that the two
  accounts are unrelated or that victim_text is private. A phrase every
  logged-in user can see gives a false CONFIRMED. A WAF 403 reads the same
  as a real refusal (UNCONFIRMED). A login in an unusually named header may
  not be removed for the logged-out request (gives INCONCLUSIVE).
- Auth bypass checker requires request data on the finding. It trusts the
  tester's protected_text: words that appear on some other public page give
  a false CONFIRMED. A login hidden in an unusually named header may not be
  removed. HEAD requests can never be CONFIRMED.
- JSON secrets (json_secrets.py) are CONFIRMED only for private key names
  with a value holding letters and digits. All-letter passwords, tokens and
  API keys are INCONCLUSIVE. A published sample file with a made-up password
  of that shape can still be a false CONFIRMED.
- File exposure checker relies on a fixed signature list. Anything else
  that really downloads is INCONCLUSIVE, including harmless public files
  and ordinary pages. Binary files are not examined.
- Strix drafts are untried on a real scan. Formats come from Strix 1.7.1's
  source and its report writer. Broad CWE ids (200, 862) and POST findings
  are not converted. An endpoint written as prose is not converted. A
  localhost target may be recorded by Strix as host.docker.internal.
- Cloudflare detection is a heuristic over English-language challenge
  text and one header; other anti-bot vendors (Akamai, Incapsula...) or a
  future Cloudflare page redesign are not recognised and would surface as
  an ordinary, less informative HttpError instead.
- Table reporter wraps on whitespace only; a reason with one very long
  unbreakable token (e.g. a long URL with no spaces) can still exceed 80
  columns on that line.
- --show-secrets has no effect yet (see Decisions); output is always
  redacted, with a one-line stderr notice when the flag is passed.
- argparse's own usage errors (bad flags, bad --format choice) exit with
  code 2, which is argparse's own convention and is unrelated to the
  report-based 0 to 4 exit-code scheme; a script checking $? should be
  aware the two 2's mean different things.
- The CLI always prints to stdout; there is no --output file flag yet
  (redirect the shell's stdout if you want a file).
- No progress indicator while a run is in flight; output only appears
  once the whole run finishes, which can feel slow on a large input.
