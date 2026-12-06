"""config.json and detached .git HEAD cases for the file exposure checker."""

import json

import pytest

from debunk.checkers.base import Verdict
from tests.test_file_exposure import resp, run

COMMIT = "4f2a9c1d8e7b6a5f4e3d2c1b0a9f8e7d6c5b4a39"
KEY = "-----BEGIN PRIVATE KEY-----\n" + "MIIEowIBAAKCAQEA" * 4 + "\n"


def serve(path, body, status_of_other=404):
    def respond(url):
        if url.split("?")[0].endswith(path):
            return resp(url, 200, body)
        return resp(url, status_of_other, "not found")

    result, _ = run(respond, target=f"https://e.com{path}")
    return result.verdict


@pytest.mark.parametrize(
    "document",
    [
        {"db_password": "Xk29fjQ"},
        {"database": {"host": "db", "password": "s3cr3t-Pw"}},
        {"servers": [{"clientSecret": "9fj2kdLq0"}]},
        {"DATABASE_URL": "postgres://app:Xk29fjQ@db:5432/shop"},
        {"type": "service_account", "private_key": KEY},
    ],
)
def test_config_with_a_real_looking_secret_is_confirmed(document):
    assert serve("/config.json", json.dumps(document)) is Verdict.CONFIRMED


@pytest.mark.parametrize(
    "document",
    [
        {"password": "Password"},
        {"password": "required|min:8"},
        {"password": "min:8,max:64"},
        {"password": "#password-field-2"},
        {"password": "Mot-de-passe", "forgot_password": "Forgot password?"},
        {"password": "Contraseña"},
        {"password": "changeme"},
        {"password": "${DB_PASSWORD}"},
        {"reset_password": "/account/reset2"},
        {"password": 8, "password_min_length": 12},
        {"apiKey": "AIzaSyPublic123", "projectId": "shop"},
        {"next_page_token": "abc123def456"},
        {"openapi": "3.0.0", "x": {"password": "abc123XYZ"}},
        {"properties": {"password": "abc123XYZ"}},
        {"login": {"example": {"password": "abc123XYZ"}}},
        {"DATABASE_URL": "postgres://app:password@db/shop"},
        {"name": "shop", "theme": "dark"},
    ],
)
def test_public_json_is_never_confirmed(document):
    assert serve("/config.json", json.dumps(document)) is not Verdict.CONFIRMED


@pytest.mark.parametrize(
    "body",
    ['{"password": "correcthorse"}', '{"api_token": "9fj2kdLq0zz"}'],
)
def test_possible_secret_in_json_is_inconclusive(body):
    assert serve("/config.json", body) is Verdict.INCONCLUSIVE


def test_json_with_no_secret_is_inconclusive():
    assert serve("/config.json", '{"theme": "dark"}') is Verdict.INCONCLUSIVE


def test_very_deep_json_does_not_crash():
    body = '{"a":' * 100_000 + "1" + "}" * 100_000
    assert serve("/config.json", body) is Verdict.INCONCLUSIVE


@pytest.mark.parametrize("commit", [COMMIT, "ab" * 32])
def test_detached_git_head_is_confirmed(commit):
    assert serve("/.git/HEAD", commit + "\n") is Verdict.CONFIRMED


def test_commit_id_anywhere_else_is_inconclusive():
    assert serve("/build/HEAD", COMMIT + "\n") is Verdict.INCONCLUSIVE


def test_server_answering_every_path_with_a_commit_id_is_inconclusive():
    verdict = serve("/.git/HEAD", COMMIT, status_of_other=404)
    assert verdict is Verdict.CONFIRMED
    result, _ = run(lambda u: resp(u, 200, COMMIT), "https://e.com/.git/HEAD")
    assert result.verdict is Verdict.INCONCLUSIVE
