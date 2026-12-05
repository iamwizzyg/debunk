import io

import pytest

import debunk.banner
from debunk.banner import render
from debunk.cli import main


class Terminal(io.StringIO):
    def isatty(self):
        return True


@pytest.fixture(autouse=True)
def colour_allowed(monkeypatch):
    monkeypatch.delenv("NO_COLOR", raising=False)


def test_nothing_when_not_a_terminal():
    assert render(io.StringIO()) == ""
    assert render(None) == ""


def test_full_banner_in_a_terminal():
    out = render(Terminal())
    assert "Re-test AI findings\nbefore you trust them" in out
    assert "\033[32m" in out


def test_no_color_is_honoured(monkeypatch):
    monkeypatch.setenv("NO_COLOR", "1")
    out = render(Terminal())
    assert "\033" not in out
    assert max(len(line) for line in out.splitlines()) <= 33


def test_a_phone_width_terminal_gets_the_full_banner(monkeypatch):
    monkeypatch.setattr(debunk.banner, "_columns", lambda stream: 34)
    assert "before you trust them" in render(Terminal())


def test_narrow_screen_gets_one_line(monkeypatch):
    monkeypatch.setenv("NO_COLOR", "1")
    monkeypatch.setattr(debunk.banner, "_columns", lambda stream: 30)
    assert render(Terminal()) == ">_ debunk\n\n"


def test_help_in_a_terminal_shows_it(monkeypatch):
    out = Terminal()
    monkeypatch.setattr("sys.stdout", out)
    with pytest.raises(SystemExit) as exit_info:
        main(["--help"])
    assert exit_info.value.code == 0
    assert "Re-test AI findings" in out.getvalue()


def test_bare_command_in_a_terminal_shows_it(monkeypatch):
    err = Terminal()
    monkeypatch.setattr("sys.stderr", err)
    assert main([]) == 3
    assert "Re-test AI findings" in err.getvalue()
    assert "nothing was tested" in err.getvalue()


@pytest.mark.parametrize("argv", [["--help"], []])
def test_piped_help_has_no_banner(argv, capsys):
    try:
        main(argv)
    except SystemExit:
        pass
    captured = capsys.readouterr()
    assert "Re-test AI findings" not in captured.out + captured.err


@pytest.mark.parametrize("flag", ["--json", "--sarif", "--quiet"])
def test_a_report_never_has_it(flag, tmp_path, monkeypatch):
    findings = tmp_path / "findings.json"
    findings.write_text('{"schema_version": 1, "findings": []}')
    out, err = Terminal(), Terminal()
    monkeypatch.setattr("sys.stdout", out)
    monkeypatch.setattr("sys.stderr", err)
    main([str(findings), flag])
    assert "Re-test AI findings" not in out.getvalue() + err.getvalue()
