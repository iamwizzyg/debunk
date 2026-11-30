"""Regression test for the --concurrency 0 deadlock (confirmed real in
tests/test_known_bugs.py). --concurrency must reject values below 1 at
the argument-parsing stage, before an Engine is ever built."""

import pytest

from debunk.cli import main


def test_concurrency_zero_is_rejected_before_any_request_is_sent():
    with pytest.raises(SystemExit) as exc:
        main(["somefile.json", "--concurrency", "0"])
    assert exc.value.code == 2


def test_concurrency_negative_is_rejected():
    with pytest.raises(SystemExit) as exc:
        main(["somefile.json", "--concurrency", "-1"])
    assert exc.value.code == 2


def test_concurrency_one_is_accepted_by_the_parser():
    from debunk.cli import build_parser

    args = build_parser().parse_args(["somefile.json", "--concurrency", "1"])
    assert args.concurrency == 1
