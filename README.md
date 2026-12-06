# debunk

Re-test AI pentest agent findings before you trust them.

AI pentest agents hallucinate findings. debunk takes their output, independently
replays each claimed vulnerability against the real target, and classifies it
CONFIRMED, UNCONFIRMED, INCONCLUSIVE, or ERROR -- so you know which findings
are worth your time before you submit, fix, or ignore them.

> **Early release.** debunk is a first-pass filter. It tells you which
> findings to look at first, not which ones to believe.
>
> In testing it never called a safe page CONFIRMED (32 safe test pages).
> When it cannot tell, it says INCONCLUSIVE, which means check by hand.
>
> It gives a firm CONFIRMED on fewer than half of real holes: 6 of 14 on
> tricky local cases, and 6 of 13 on OWASP Juice Shop 20.5.0 (with
> --browser). The rest are INCONCLUSIVE, except one Juice Shop hole that
> came back UNCONFIRMED because the payload did not work on that app.
>
> Tested on practice apps, not yet on a real scan. Please report anything
> odd. The local cases are in `tests/test_trust.py`.

> Version 0.1.1 can send your login headers to a different server. Do not use
> it; install 0.2.0 or later.

## Writing a findings file

debunk reads a JSON file listing what to re-test. Save this as
`findings.json`, replace the address with a site you are allowed to test,
and run `debunk findings.json`:

    {
      "schema_version": 1,
      "findings": [
        {
          "id": "f1",
          "class": "xss_reflected",
          "target": "https://example.com/search",
          "parameter": "q",
          "payload": "<script>alert(1)</script>"
        }
      ]
    }

Every finding needs `id` (unique), `class` and `target`. A misspelled or
unknown field is an error.

| Field | What it is |
|-------|------------|
| `class` | One of the six names in the table below |
| `target` | The `http` or `https` address |
| `parameter` | The name in the query string (`?q=...`) that was attacked |
| `payload` | The value that was sent there |
| `request` | Optional: `method` (GET or HEAD), `url`, `headers` (a login) |
| `title`, `evidence` | Optional notes; they do not affect the verdict |
| `victim_text` | `idor` proof, explained below |
| `protected_text` | `auth_bypass` proof, explained below |

| `class` | Give it | Example payload |
|---------|---------|-----------------|
| `xss_reflected` | `parameter`, `payload` | `<script>alert(1)</script>` |
| `sqli_boolean` | `parameter`, a condition that is true | `x' OR '1'='1` |
| `open_redirect` | `parameter`, an outside address | `https://evil.example/` |
| `idor` | `parameter`, the other record's id, `victim_text` | `1002` |
| `auth_bypass` | `request` that got in, `protected_text` | none |
| `file_exposure` | the file's address as `target` | none |

Three things that catch people out:

- When you give a `request`, debunk sends its `url` as written. Put the
  payload in that URL as well as in `payload`.
- `parameter` means a query string parameter. If the attack is in the path
  (`/users/1002`), give a `request` whose `url` already contains it, and
  leave `parameter` out.
- For `sqli_boolean`, start the payload with a value that matches no record
  (the `x` above), so that the false version finds nothing.

## From a Strix run (experimental)

    debunk strix_runs/<run> --format strix --draft findings.json

This sends nothing. It reads `vulnerabilities.json` as written by Strix 1.7.1
and drafts one entry per report it understands. Strix does not record which
parameter was attacked or what was sent, so fill those in (the command lists
what each entry needs), then run `debunk findings.json`. Reports it cannot
convert are listed with the reason. If you add a `request` block, for example
to send a login, put the payload in its `url` too: debunk sends that block as
it stands. Addresses are copied from the report, so check them first.

Not yet tried on the output of a real scan.

## Install

    pipx install debunk

or, inside a virtual environment:

    pip install debunk

### Optional: test "#" attacks in a real browser

Some cross-site scripting (XSS) holes only exist in the browser: the
attack sits after "#" in the address, which never reaches the server.
Without a browser debunk reports these as INCONCLUSIVE. To test them:

    pip install "debunk[browser]"
    playwright install chromium

    debunk findings.json --browser

The download is a few hundred MB. The browser is locked: it only does GET
and HEAD, only talks to the target's own server, and gets your finding's
headers only there. Limits:
- Only xss_reflected findings with the attack after "#" go to the browser.
- CONFIRMED needs the page to open a dialog (alert, confirm or prompt),
  so the payload must call one. If no dialog opens the result is
  INCONCLUSIVE, not UNCONFIRMED.
- A script that reads the query string (after "?") is not browser-tested.
- Without the add-on, `--browser` exits 3 and says how to install it.

## Example

    $ debunk /tmp/f.json
    [-] UNCONFIRMED xss_reflected  example.com/search   payload is not reflected in the response

    1 finding(s) -- [+] CONFIRMED: 0, [-] UNCONFIRMED: 1, [?] INCONCLUSIVE: 0, [!] ERROR: 0

## Usage

    debunk PATH [options]

      PATH                   findings file (--format generic) or run
                              directory (--format strix)

      --draft FILE           strix only: write a draft findings file
      --format {generic,strix}   input format (default: generic)
      --scope FILE           only contact hosts listed in FILE
      --victim-text TEXT     idor only: phrase that proves whose record it is
      --protected-text TEXT  auth_bypass only: phrase found only on that page
      --insecure             skip TLS certificate checks (self-signed targets)
      --concurrency N        max simultaneous requests per host (default: 4)
      --delay SECONDS        delay between requests to one host (default: 0.25)
      --timeout SECONDS      per-request timeout (default: 15)
      --retries N            extra attempts on 429/5xx/network errors (default: 2)
      --repeats N            times to re-run each finding (default: 3)
      --json                 output JSON instead of the table
      --sarif                output SARIF 2.1.0 instead of the table
      --fail-on unconfirmed  also exit 1 when only UNCONFIRMED findings are present
      -q, --quiet            print only the summary line

### When debunk says "check by hand"

debunk does not run a browser, and says INCONCLUSIVE rather than guess:

- The attack is after `#` in the address. Open it in a browser.
- A file downloads that debunk does not recognise. Open it and look.
- A redirect goes to the named address but not to a made-up one. The site
  may allow that address on purpose.

UNCONFIRMED means this request did not show the problem. It does not mean
the site is safe.

### Testing IDOR findings

One login cannot show who owns a record, so debunk only says CONFIRMED for
an `idor` finding when you give it proof:

1. Make two test accounts that share nothing, say Ada and Ben.
2. In a private record of Ben's, type a unique phrase of 8 or more
   characters, such as `purple-giraffe-42`.
3. Use Ada's login in the finding, and Ben's record id as the payload.

Save this as `findings.json`:

    {
      "schema_version": 1,
      "findings": [
        {
          "id": "f1",
          "class": "idor",
          "target": "https://example.com/invoice",
          "parameter": "id",
          "payload": "1002",
          "victim_text": "purple-giraffe-42",
          "request": {
            "url": "https://example.com/invoice?id=1002",
            "headers": {"Cookie": "session=ADA_SESSION"}
          }
        }
      ]
    }

CONFIRMED means Ada sees the phrase, while a made-up id and a logged-out
visitor do not. Use a place only Ben should see: a phrase that every
logged-in user can see would give a false CONFIRMED. Without a phrase the
result is INCONCLUSIVE or UNCONFIRMED. INCONCLUSIVE exits 4, so a pipeline
will not pass it by accident.

### Testing login bypass findings

A page that loads proves nothing: a login form and an admin panel can both
answer 200. debunk only says CONFIRMED for an `auth_bypass` finding when you
give it a phrase of 8 or more characters that appears only on the protected
page, such as `Admin control room`. Add `"protected_text"` to the finding,
or run:

    debunk findings.json --protected-text "Admin control room"

CONFIRMED means the agent's request, with every login removed, shows the
phrase, while a plain visit to the target, the page it lands on, and the
home page do not. Do not use words that appear on public pages: debunk
only checks those three. Without a phrase the result is INCONCLUSIVE or
UNCONFIRMED.

### Exit codes

| Code | Meaning |
|------|---------|
| 0    | Clean, or only UNCONFIRMED findings (unless --fail-on unconfirmed) |
| 1    | Only UNCONFIRMED findings, with --fail-on unconfirmed |
| 2    | At least one CONFIRMED finding |
| 3    | debunk itself failed to run (bad input, scope file, etc.)  |
| 4    | Nothing CONFIRMED, but some finding is INCONCLUSIVE or ERROR: a human must look |

Running `debunk` with no path exits 3.

A mistyped option also exits 2 (the argument parser's own convention).

### Vulnerability classes checked in v1

xss_reflected - sqli_boolean - open_redirect - idor - auth_bypass - file_exposure

`request.url` must be on the same server as `target`: same host and port,
and not `http` when the target is `https`. Otherwise the finding is ERROR
and nothing is sent, so a login header cannot reach the wrong server. A
`Host` header, if given, must name the target's host.

v1 is read-only: every request is GET or HEAD. See SECURITY.md for safe-use
guidance and how to report a security issue in debunk itself.

## License

MIT -- see LICENSE.
