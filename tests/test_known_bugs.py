"""Diagnostic tests for two bugs reported by external feedback, not yet
confirmed as real. Each test proves or disproves one specific claim.
Not yet wired into the main suite's expectations -- run standalone first.
"""

import threading

from debunk.baseline import control_request, replay_request
from debunk.engine import Engine, HttpConfig
from debunk.schema import Finding


def test_concurrency_zero_claim():
    """Claim: --concurrency 0 deadlocks.

    threading.BoundedSemaphore(0) blocks forever on acquire() since no
    permit is ever available. If per_host=0 builds that semaphore, any
    request should hang. We give it 5 seconds on a daemon thread; if the
    thread is still alive after that, the hang is real.
    """
    engine = Engine(HttpConfig(per_host=0, timeout=2, retries=0, delay=0))
    result = {}

    def attempt():
        try:
            engine.request("GET", "http://127.0.0.1:1/")
        except Exception as exc:  # noqa: BLE001
            result["error"] = exc
        else:
            result["ok"] = True

    thread = threading.Thread(target=attempt, daemon=True)
    thread.start()
    thread.join(timeout=5)

    if thread.is_alive():
        print("CONFIRMED: --concurrency 0 hangs (thread still blocked after 5s)")
    elif "error" in result:
        kind = type(result["error"]).__name__
        print(f"NOT CONFIRMED: raised {kind}: {result['error']}")
    else:
        print("NOT CONFIRMED: request returned normally")

    assert True  # this test is diagnostic only, see printed output above


def test_path_parameter_claim():
    """Claim: path parameters corrupt the control request.

    If the vulnerable parameter lives in the URL path rather than the
    query string, and no request.url with the payload embedded is given,
    swap_param() has no query parameter to replace, so it appends a new
    one instead of touching the real injection point in the path.
    """
    finding = Finding(
        id="f1",
        vuln_class="sqli_boolean",
        target="https://e.com/users/123/profile",
        parameter="id",
        payload="' OR '1'='1",
    )

    replay = replay_request(finding)
    control = control_request(finding)

    print(f"target:  {finding.target}")
    print(f"replay:  {replay.url}")
    print(f"control: {control.url}")

    path_segment_untouched = "123" in replay.url
    if path_segment_untouched:
        print("CONFIRMED: the real path segment '123' is still present; "
              "the payload was appended as an unrelated query parameter instead")
    else:
        print("NOT CONFIRMED: the path segment was actually replaced")

    assert True  # this test is diagnostic only, see printed output above
