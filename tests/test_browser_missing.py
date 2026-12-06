"""--browser without the add-on must stop before anything is tested."""

import builtins

import pytest

from debunk.browser import BrowserSession, BrowserUnavailable
from debunk.cli import main


def hide_playwright(monkeypatch):
    real = builtins.__import__

    def fake(name, *args, **kwargs):
        if name.startswith("playwright"):
            raise ImportError(name)
        return real(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", fake)


def test_install_hint_names_both_commands(monkeypatch):
    hide_playwright(monkeypatch)
    with pytest.raises(BrowserUnavailable) as info:
        BrowserSession().__enter__()
    assert 'pip install "debunk[browser]"' in str(info.value)
    assert "playwright install chromium" in str(info.value)


def test_cli_stops_with_exit_3(monkeypatch, tmp_path, capsys):
    hide_playwright(monkeypatch)
    findings = tmp_path / "findings.json"
    findings.write_text(
        '{"schema_version": 1, "findings": [{"id": "f1", "class": "file_exposure",'
        ' "target": "http://127.0.0.1:9/x"}]}'
    )
    assert main([str(findings), "--browser"]) == 3
    captured = capsys.readouterr()
    assert "playwright install chromium" in captured.err
    assert captured.out == ""


def test_without_the_flag_playwright_is_never_loaded(monkeypatch, tmp_path):
    hide_playwright(monkeypatch)
    findings = tmp_path / "findings.json"
    findings.write_text('{"schema_version": 1, "findings": []}')
    assert main([str(findings)]) == 0
