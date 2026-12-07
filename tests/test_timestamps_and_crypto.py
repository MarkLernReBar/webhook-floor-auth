"""Behavioral tests for timestamp bounds, unit checks, key rotation, and constant-time crypto."""

from __future__ import annotations

import base64
import hashlib
import hmac

import pytest

from webhook_floor_auth import (
    Digest,
    FloorPolicy,
    Presented,
    ProviderSpec,
    Reason,
    SchemeSpec,
    WebhookFloorVerifier,
    WebhookRequest,
)
from webhook_floor_auth import verifier as verifier_mod

SECRET_A = "primary-secret-key"
SECRET_B = "previous-rotated-key"
SECRET_OLD = "retired-key"
NOW = 1_760_000_000.0
URL = "https://hooks.example.com/ingest"
BODY = b'{"type":"invoice.paid","amount":1200}'


def _hubspot_v3_sig(secret: str, ts_ms: str) -> str:
    canonical = f"POST{URL}".encode() + BODY + ts_ms.encode("utf-8")
    return base64.b64encode(hmac.new(secret.encode(), canonical, hashlib.sha256).digest()).decode()


def _slack_v0_sig(secret: str, ts_s: str) -> str:
    canonical = b"v0:" + ts_s.encode("utf-8") + b":" + BODY
    return "v0=" + hmac.new(secret.encode(), canonical, hashlib.sha256).hexdigest()


@pytest.mark.parametrize(("offset_s", "expected_ok"), [(299, True), (300, True), (301, False)])
def test_replay_window_boundary_is_inclusive_for_milliseconds(
    offset_s: int,
    expected_ok: bool,
) -> None:
    verifier = WebhookFloorVerifier()
    ts_ms = str(int((NOW - offset_s) * 1000))
    req = WebhookRequest(
        method="POST",
        url=URL,
        headers={
            "X-HubSpot-Signature-v3": _hubspot_v3_sig(SECRET_A, ts_ms),
            "X-HubSpot-Request-Timestamp": ts_ms,
        },
        body=BODY,
    )

    decision = verifier.verify("hubspot", req, SECRET_A, now=NOW)
    assert decision.ok is expected_ok
    if not expected_ok:
        assert decision.reason is Reason.STALE_TIMESTAMP


def test_future_timestamp_beyond_skew_is_rejected() -> None:
    verifier = WebhookFloorVerifier()
    ts_ms = str(int((NOW + 600) * 1000))
    req = WebhookRequest(
        method="POST",
        url=URL,
        headers={
            "X-HubSpot-Signature-v3": _hubspot_v3_sig(SECRET_A, ts_ms),
            "X-HubSpot-Request-Timestamp": ts_ms,
        },
        body=BODY,
    )

    decision = verifier.verify("hubspot", req, SECRET_A, now=NOW)

    assert decision.ok is False
    assert decision.reason is Reason.FUTURE_TIMESTAMP


def test_asymmetric_future_skew_policy_tightens_future_tolerance_only() -> None:
    verifier = WebhookFloorVerifier()
    policy = FloorPolicy(replay_window_seconds=300, future_skew_seconds=30)

    past_ts = str(int(NOW - 120))
    future_ts = str(int(NOW + 45))

    past_req = WebhookRequest(
        headers={
            "X-Slack-Signature": _slack_v0_sig(SECRET_A, past_ts),
            "X-Slack-Request-Timestamp": past_ts,
        },
        body=BODY,
    )
    future_req = WebhookRequest(
        headers={
            "X-Slack-Signature": _slack_v0_sig(SECRET_A, future_ts),
            "X-Slack-Request-Timestamp": future_ts,
        },
        body=BODY,
    )

    assert verifier.verify("slack", past_req, SECRET_A, policy=policy, now=NOW).ok is True
    future_decision = verifier.verify("slack", future_req, SECRET_A, policy=policy, now=NOW)
    assert future_decision.ok is False
    assert future_decision.reason is Reason.FUTURE_TIMESTAMP


def test_seconds_sent_to_millisecond_scheme_reports_timestamp_unit_mismatch() -> None:
    verifier = WebhookFloorVerifier()
    seconds_ts = str(int(NOW))
    req = WebhookRequest(
        method="POST",
        url=URL,
        headers={
            "X-HubSpot-Signature-v3": _hubspot_v3_sig(SECRET_A, seconds_ts),
            "X-HubSpot-Request-Timestamp": seconds_ts,
        },
        body=BODY,
    )

    decision = verifier.verify("hubspot", req, SECRET_A, now=NOW)

    assert decision.ok is False
    assert decision.reason is Reason.TIMESTAMP_UNIT_MISMATCH


def test_milliseconds_sent_to_seconds_scheme_reports_timestamp_unit_mismatch() -> None:
    verifier = WebhookFloorVerifier()
    ms_ts = str(int(NOW * 1000))
    req = WebhookRequest(
        headers={
            "X-Slack-Signature": _slack_v0_sig(SECRET_A, ms_ts),
            "X-Slack-Request-Timestamp": ms_ts,
        },
        body=BODY,
    )

    decision = verifier.verify("slack", req, SECRET_A, now=NOW)

    assert decision.ok is False
    assert decision.reason is Reason.TIMESTAMP_UNIT_MISMATCH


def test_explicit_presented_unit_disagreement_reports_timestamp_unit_mismatch() -> None:
    spec = ProviderSpec(
        name="unit-mismatch",
        schemes=(
            SchemeSpec(
                "v1",
                10,
                Digest.HMAC_SHA256_HEX,
                lambda r: Presented(
                    signature="0" * 64,
                    canonical=r.body,
                    timestamp=str(int(NOW)),
                    timestamp_unit="s",
                ),
                timestamp_unit="ms",
            ),
        ),
        default_floor="v1",
    )
    verifier = WebhookFloorVerifier(include_builtins=False, providers=[spec])

    decision = verifier.verify("unit-mismatch", WebhookRequest(body=BODY), SECRET_A, now=NOW)

    assert decision.ok is False
    assert decision.reason is Reason.TIMESTAMP_UNIT_MISMATCH


@pytest.mark.parametrize("bad_timestamp", ["not-a-number", "nan", "NaN", "inf", "-inf"])
def test_non_numeric_and_non_finite_timestamps_are_rejected(bad_timestamp: str) -> None:
    verifier = WebhookFloorVerifier()
    req = WebhookRequest(
        headers={
            "X-Slack-Signature": _slack_v0_sig(SECRET_A, bad_timestamp),
            "X-Slack-Request-Timestamp": bad_timestamp,
        },
        body=BODY,
    )

    decision = verifier.verify("slack", req, SECRET_A, now=NOW)

    assert decision.ok is False
    assert decision.reason is Reason.INVALID_TIMESTAMP


def test_scheme_specific_replay_window_overrides_provider_default() -> None:
    def _build(req: WebhookRequest) -> Presented | None:
        sig = req.header("X-Sig")
        if sig is None:
            return None
        ts = req.header("X-Ts")
        return Presented(signature=sig, canonical=req.body, timestamp=ts, timestamp_unit="s")

    spec = ProviderSpec(
        name="tight-scheme",
        schemes=(
            SchemeSpec(
                "v1",
                10,
                Digest.HMAC_SHA256_HEX,
                _build,
                timestamp_unit="s",
                replay_window_seconds=60,
            ),
        ),
        default_floor="v1",
        replay_window_seconds=300,
    )
    verifier = WebhookFloorVerifier(include_builtins=False, providers=[spec])
    sig = hmac.new(SECRET_A.encode(), BODY, hashlib.sha256).hexdigest()
    req = WebhookRequest(
        headers={"X-Sig": sig, "X-Ts": str(int(NOW - 90))},
        body=BODY,
    )

    decision = verifier.verify("tight-scheme", req, SECRET_A, now=NOW)
    assert decision.ok is False
    assert decision.reason is Reason.STALE_TIMESTAMP


def test_multi_secret_rotation_accepts_primary_and_previous_and_rejects_retired() -> None:
    verifier = WebhookFloorVerifier()
    ts_s = str(int(NOW))
    rotated_secrets = [SECRET_A, SECRET_B]

    req_primary = WebhookRequest(
        headers={
            "X-Slack-Signature": _slack_v0_sig(SECRET_A, ts_s),
            "X-Slack-Request-Timestamp": ts_s,
        },
        body=BODY,
    )
    req_previous = WebhookRequest(
        headers={
            "X-Slack-Signature": _slack_v0_sig(SECRET_B, ts_s),
            "X-Slack-Request-Timestamp": ts_s,
        },
        body=BODY,
    )
    req_retired = WebhookRequest(
        headers={
            "X-Slack-Signature": _slack_v0_sig(SECRET_OLD, ts_s),
            "X-Slack-Request-Timestamp": ts_s,
        },
        body=BODY,
    )

    d0 = verifier.verify("slack", req_primary, rotated_secrets, now=NOW)
    d1 = verifier.verify("slack", req_previous, rotated_secrets, now=NOW)
    d2 = verifier.verify("slack", req_retired, rotated_secrets, now=NOW)

    assert d0.ok is True and d0.matched_secret_index == 0
    assert d1.ok is True and d1.matched_secret_index == 1
    assert d2.ok is False and d2.reason is Reason.SIGNATURE_MISMATCH
    assert d2.matched_secret_index is None


def test_empty_or_whitespace_secrets_reject_as_missing_secret() -> None:
    verifier = WebhookFloorVerifier()
    ts_s = str(int(NOW))
    req = WebhookRequest(
        headers={
            "X-Slack-Signature": _slack_v0_sig(SECRET_A, ts_s),
            "X-Slack-Request-Timestamp": ts_s,
        },
        body=BODY,
    )

    for empty_secrets in ("", "   ", [], ["", "  "]):
        decision = verifier.verify("slack", req, empty_secrets, now=NOW)
        assert decision.ok is False
        assert decision.reason is Reason.MISSING_SECRET


def test_non_ascii_signature_is_rejected_without_raising() -> None:
    verifier = WebhookFloorVerifier()
    ts_s = str(int(NOW))
    req = WebhookRequest(
        headers={"X-Slack-Signature": "v0=sígnature", "X-Slack-Request-Timestamp": ts_s},
        body=BODY,
    )

    decision = verifier.verify("slack", req, SECRET_A, now=NOW)

    assert decision.ok is False
    assert decision.reason is Reason.NON_ASCII_SIGNATURE


def test_hex_digest_comparison_is_case_sensitive() -> None:
    verifier = WebhookFloorVerifier()
    ts_s = str(int(NOW))
    upper_sig = "v0=" + _slack_v0_sig(SECRET_A, ts_s)[3:].upper()
    req = WebhookRequest(
        headers={"X-Slack-Signature": upper_sig, "X-Slack-Request-Timestamp": ts_s},
        body=BODY,
    )

    decision = verifier.verify("slack", req, SECRET_A, now=NOW)
    assert decision.ok is False
    assert decision.reason is Reason.SIGNATURE_MISMATCH


def test_verification_uses_hmac_compare_digest_for_every_secret(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    verifier = WebhookFloorVerifier()
    calls: list[tuple[bytes, bytes]] = []
    real_compare = hmac.compare_digest

    def _spy(a: bytes, b: bytes) -> bool:
        calls.append((a, b))
        return real_compare(a, b)

    monkeypatch.setattr(verifier_mod.hmac, "compare_digest", _spy)
    ts_s = str(int(NOW))
    req = WebhookRequest(
        headers={
            "X-Slack-Signature": _slack_v0_sig(SECRET_A, ts_s),
            "X-Slack-Request-Timestamp": ts_s,
        },
        body=BODY,
    )

    decision = verifier.verify("slack", req, [SECRET_A, SECRET_B], now=NOW)

    assert decision.ok is True
    assert len(calls) == 2


def test_shared_secret_digest_and_sha256_hex_known_answer() -> None:
    def _build(req: WebhookRequest) -> Presented | None:
        sig = req.header("X-Token")
        return Presented(signature=sig, canonical=req.body) if sig is not None else None

    shared_spec = ProviderSpec(
        name="shared",
        schemes=(SchemeSpec("bearer", 1, Digest.SHARED_SECRET, _build),),
        default_floor="bearer",
    )
    plain_spec = ProviderSpec(
        name="plain",
        schemes=(SchemeSpec("sha256", 1, Digest.SHA256_HEX, _build),),
        default_floor="sha256",
    )
    verifier = WebhookFloorVerifier(include_builtins=False, providers=[shared_spec, plain_spec])

    d_shared = verifier.verify(
        "shared",
        WebhookRequest(headers={"X-Token": SECRET_A}, body=BODY),
        SECRET_A,
    )
    d_plain = verifier.verify(
        "plain",
        WebhookRequest(
            headers={"X-Token": hashlib.sha256(SECRET_A.encode() + BODY).hexdigest()},
            body=BODY,
        ),
        SECRET_A,
    )

    assert d_shared.ok is True and d_shared.replay_protected is False
    assert d_plain.ok is True and d_plain.replay_protected is False
