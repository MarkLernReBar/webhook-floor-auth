"""Behavioral tests for the webhook-floor-auth CLI and offline demo script."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from webhook_floor_auth.cli import main
from webhook_floor_auth.schemes import sign_hubspot_v3

SECRET = "cli-test-secret"
NOW = 1_760_000_000.0
URL = "https://hooks.example.com/crm"
BODY = '{"event":"contact.created"}'


def test_cli_list_providers_text_and_json(capsys: pytest.CaptureFixture[str]) -> None:
    rc_text = main(["list-providers"])
    out_text = capsys.readouterr().out
    assert rc_text == 0
    for name in ("hubspot", "slack", "stripe", "mailgun", "github", "generic"):
        assert name in out_text

    rc_json = main(["list-providers", "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert rc_json == 0
    assert {entry["name"] for entry in payload} >= {
        "hubspot",
        "slack",
        "stripe",
        "mailgun",
        "github",
        "generic",
    }


def test_cli_verify_accepts_valid_hubspot_v3(capsys: pytest.CaptureFixture[str]) -> None:
    headers = sign_hubspot_v3(
        SECRET, method="POST", url=URL, body=BODY.encode("utf-8"), timestamp_ms=int(NOW * 1000)
    )
    rc = main(
        [
            "verify",
            "--provider",
            "hubspot",
            "--secret",
            SECRET,
            "--method",
            "POST",
            "--url",
            URL,
            "--header",
            f"X-HubSpot-Signature-v3: {headers['X-HubSpot-Signature-v3']}",
            "--header",
            f"X-HubSpot-Request-Timestamp: {headers['X-HubSpot-Request-Timestamp']}",
            "--body",
            BODY,
            "--now",
            str(NOW),
            "--json",
        ]
    )
    payload = json.loads(capsys.readouterr().out)

    assert rc == 0
    assert payload["ok"] is True
    assert payload["reason"] == "ok"
    assert payload["scheme"] == "v3"
    assert payload["replay_protected"] is True


def test_cli_verify_rejects_strip_and_downgrade_with_exit_code_1(
    capsys: pytest.CaptureFixture[str],
) -> None:
    v1_sig = hashlib.sha256(SECRET.encode() + BODY.encode()).hexdigest()
    rc = main(
        [
            "verify",
            "--provider",
            "hubspot",
            "--secret",
            SECRET,
            "--url",
            URL,
            "--header",
            f"X-HubSpot-Signature: {v1_sig}",
            "--body",
            BODY,
            "--now",
            str(NOW),
            "--json",
        ]
    )
    payload = json.loads(capsys.readouterr().out)

    assert rc == 1
    assert payload["ok"] is False
    assert payload["reason"] == "below_scheme_floor"
    assert payload["scheme"] == "v1"
    assert payload["floor"] == "v3"


def test_cli_verify_floor_downgrade_raise_exits_2_and_clamp_exits_1(
    capsys: pytest.CaptureFixture[str],
) -> None:
    v1_sig = hashlib.sha256(SECRET.encode() + BODY.encode()).hexdigest()

    rc_raise = main(
        [
            "verify",
            "--provider",
            "hubspot",
            "--secret",
            SECRET,
            "--header",
            f"X-HubSpot-Signature: {v1_sig}",
            "--body",
            BODY,
            "--min-scheme",
            "v1",
            "--now",
            str(NOW),
        ]
    )
    err = capsys.readouterr().err
    assert rc_raise == 2
    assert "cannot lower floor" in err

    rc_clamp = main(
        [
            "verify",
            "--provider",
            "hubspot",
            "--secret",
            SECRET,
            "--header",
            f"X-HubSpot-Signature: {v1_sig}",
            "--body",
            BODY,
            "--min-scheme",
            "v1",
            "--on-floor-downgrade",
            "clamp",
            "--now",
            str(NOW),
            "--json",
        ]
    )
    payload = json.loads(capsys.readouterr().out)
    assert rc_clamp == 1
    assert payload["reason"] == "below_scheme_floor"
    assert payload["floor"] == "v3"


def test_cli_verify_supports_secret_env_and_body_file_without_echoing_secret(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    body_path = tmp_path / "payload.json"
    body_bytes = BODY.encode("utf-8")
    body_path.write_bytes(body_bytes)
    monkeypatch.setenv("WFA_TEST_SECRET", SECRET)

    headers = sign_hubspot_v3(
        SECRET, method="POST", url=URL, body=body_bytes, timestamp_ms=int(NOW * 1000)
    )
    rc = main(
        [
            "verify",
            "--provider",
            "hubspot",
            "--secret-env",
            "WFA_TEST_SECRET",
            "--url",
            URL,
            "--header",
            f"X-HubSpot-Signature-v3: {headers['X-HubSpot-Signature-v3']}",
            "--header",
            f"X-HubSpot-Request-Timestamp: {headers['X-HubSpot-Request-Timestamp']}",
            "--body-file",
            str(body_path),
            "--now",
            str(NOW),
        ]
    )
    captured = capsys.readouterr()

    assert rc == 0
    assert "ALLOW" in captured.out
    assert SECRET not in captured.out
    assert SECRET not in captured.err


def test_cli_verify_malformed_header_exits_2(capsys: pytest.CaptureFixture[str]) -> None:
    rc = main(["verify", "--provider", "hubspot", "--header", "NoColonHere"])
    assert rc == 2
    assert "Name: Value" in capsys.readouterr().err


def test_cli_demo_json_and_text_pass_under_100ms(capsys: pytest.CaptureFixture[str]) -> None:
    rc_json = main(["demo", "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert rc_json == 0
    assert payload["elapsed_ms"] < 100.0
    assert len(payload["scenarios"]) == 5

    rc_text = main(["demo"])
    out = capsys.readouterr().out
    assert rc_text == 0
    assert "valid_hubspot_v3" in out
    assert "strip_and_downgrade_blocked" in out


def test_examples_demo_script_runs_offline() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    demo_path = repo_root / "examples" / "demo.py"
    env = dict(os.environ)
    env["PYTHONPATH"] = str(repo_root / "src")

    proc = subprocess.run(
        [sys.executable, str(demo_path)],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )

    assert proc.returncode == 0, proc.stderr
    assert "ALL 6 OFFLINE SECURITY CHECKS PASSED" in proc.stdout
