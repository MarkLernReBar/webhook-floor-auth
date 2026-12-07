"""Behavioral tests for downgrade prevention, scheme floors, and monotonic policies."""

from __future__ import annotations

import base64
import hashlib
import hmac

import pytest

from webhook_floor_auth import (
    Digest,
    FloorDowngradeError,
    FloorPolicy,
    Presented,
    ProviderSpec,
    Reason,
    SchemeSpec,
    WebhookConfigError,
    WebhookFloorVerifier,
    WebhookRequest,
)

SECRET = "test-webhook-signing-secret"
NOW = 1_760_000_000.0
URL = "https://hooks.example.com/v1/events"
BODY = b'{"event":"deal.updated","id":42}'


def _sha256_plain(secret: str, canonical: bytes) -> str:
    return hashlib.sha256(secret.encode("utf-8") + canonical).hexdigest()


def _hmac_hex(secret: str, canonical: bytes) -> str:
    return hmac.new(secret.encode("utf-8"), canonical, hashlib.sha256).hexdigest()


def _hmac_b64(secret: str, canonical: bytes) -> str:
    digest = hmac.new(secret.encode("utf-8"), canonical, hashlib.sha256).digest()
    return base64.b64encode(digest).decode("ascii")


def _custom_three_scheme_provider(*, default_floor: str = "v2") -> ProviderSpec:
    def _build_v1(req: WebhookRequest) -> Presented | None:
        sig = req.header("X-Sig-V1")
        return Presented(signature=sig, canonical=req.body) if sig is not None else None

    def _build_v2(req: WebhookRequest) -> Presented | None:
        sig = req.header("X-Sig-V2")
        if sig is None:
            return None
        ts = req.header("X-Ts")
        canonical = (ts.encode("utf-8") + b"." if ts else b"") + req.body
        return Presented(signature=sig, canonical=canonical, timestamp=ts, timestamp_unit="s")

    def _build_v3(req: WebhookRequest) -> Presented | None:
        sig = req.header("X-Sig-V3")
        if sig is None:
            return None
        ts = req.header("X-Ts-Ms")
        canonical = f"{req.method.upper()}{req.url}".encode() + req.body + (
            ts.encode("utf-8") if ts else b""
        )
        return Presented(signature=sig, canonical=canonical, timestamp=ts, timestamp_unit="ms")

    return ProviderSpec(
        name="synthetic",
        schemes=(
            SchemeSpec("v1", 10, Digest.SHA256_HEX, _build_v1),
            SchemeSpec("v2", 20, Digest.HMAC_SHA256_HEX, _build_v2, timestamp_unit="s"),
            SchemeSpec(
                "v3",
                30,
                Digest.HMAC_SHA256_BASE64,
                _build_v3,
                timestamp_unit="ms",
                binds_method_and_uri=True,
            ),
        ),
        default_floor=default_floor,
    )


def test_strip_and_downgrade_rejects_cryptographically_valid_hubspot_v1() -> None:
    verifier = WebhookFloorVerifier()
    valid_v1 = _sha256_plain(SECRET, BODY)
    req = WebhookRequest(
        method="POST",
        url=URL,
        headers={"X-HubSpot-Signature": valid_v1, "X-HubSpot-Signature-Version": "v1"},
        body=BODY,
    )

    decision = verifier.verify("hubspot", req, SECRET, now=NOW)

    assert decision.ok is False
    assert not decision
    assert decision.reason is Reason.BELOW_SCHEME_FLOOR
    assert decision.scheme == "v1"
    assert decision.scheme_rank == 10
    assert decision.floor == "v3"
    assert decision.floor_rank == 30


def test_strip_and_downgrade_rejects_cryptographically_valid_hubspot_v2() -> None:
    verifier = WebhookFloorVerifier()
    valid_v2 = _sha256_plain(SECRET, f"POST{URL}".encode() + BODY)
    req = WebhookRequest(
        method="POST",
        url=URL,
        headers={"X-HubSpot-Signature": valid_v2, "X-HubSpot-Signature-Version": "v2"},
        body=BODY,
    )

    decision = verifier.verify("hubspot", req, SECRET, now=NOW)

    assert decision.ok is False
    assert decision.reason is Reason.BELOW_SCHEME_FLOOR
    assert decision.scheme == "v2"
    assert decision.floor == "v3"


def test_below_floor_refusal_precedes_secret_lookup_and_comparison() -> None:
    verifier = WebhookFloorVerifier()
    req = WebhookRequest(
        method="POST",
        url=URL,
        headers={"X-HubSpot-Signature": "not-even-valid-hex"},
        body=BODY,
    )

    decision = verifier.verify("hubspot", req, secrets="", now=NOW)

    assert decision.ok is False
    assert decision.reason is Reason.BELOW_SCHEME_FLOOR
    assert decision.scheme == "v1"


def test_add_noise_to_downgrade_never_falls_through_even_when_floor_allows_v1() -> None:
    provider = _custom_three_scheme_provider(default_floor="v1")
    verifier = WebhookFloorVerifier(include_builtins=False, providers=[provider])
    valid_v1 = _sha256_plain(SECRET, BODY)
    req = WebhookRequest(
        method="POST",
        url=URL,
        headers={
            "X-Sig-V1": valid_v1,
            "X-Sig-V3": "bogus-v3-noise",
            "X-Ts-Ms": str(int(NOW * 1000)),
        },
        body=BODY,
    )

    decision = verifier.verify("synthetic", req, SECRET, now=NOW)

    assert decision.ok is False
    assert decision.reason is Reason.SIGNATURE_MISMATCH
    assert decision.scheme == "v3"


def test_add_noise_with_missing_timestamp_never_falls_through_to_valid_weak_scheme() -> None:
    provider = _custom_three_scheme_provider(default_floor="v1")
    verifier = WebhookFloorVerifier(include_builtins=False, providers=[provider])
    valid_v1 = _sha256_plain(SECRET, BODY)
    req = WebhookRequest(
        method="POST",
        url=URL,
        headers={
            "X-Sig-V1": valid_v1,
            "X-Sig-V3": "present-without-timestamp",
        },
        body=BODY,
    )

    decision = verifier.verify("synthetic", req, SECRET, now=NOW)

    assert decision.ok is False
    assert decision.reason is Reason.MISSING_TIMESTAMP
    assert decision.scheme == "v3"


def test_builder_exception_on_strong_scheme_never_falls_through_to_valid_weak_scheme() -> None:
    def _crashing_v3(req: WebhookRequest) -> Presented | None:
        if req.header("X-Sig-V3") is None:
            return None
        raise ValueError("malformed v3 envelope")

    def _valid_v1(req: WebhookRequest) -> Presented | None:
        sig = req.header("X-Sig-V1")
        return Presented(signature=sig, canonical=req.body) if sig is not None else None

    provider = ProviderSpec(
        name="crash-guard",
        schemes=(
            SchemeSpec("v1", 10, Digest.SHA256_HEX, _valid_v1),
            SchemeSpec("v3", 30, Digest.HMAC_SHA256_BASE64, _crashing_v3, timestamp_unit="ms"),
        ),
        default_floor="v1",
    )
    verifier = WebhookFloorVerifier(include_builtins=False, providers=[provider])
    req = WebhookRequest(
        method="POST",
        url=URL,
        headers={"X-Sig-V1": _sha256_plain(SECRET, BODY), "X-Sig-V3": "malformed"},
        body=BODY,
    )

    decision = verifier.verify("crash-guard", req, SECRET, now=NOW)

    assert decision.ok is False
    assert decision.reason is Reason.CANONICAL_BUILD_FAILED
    assert decision.scheme == "v3"


def test_policy_can_raise_min_scheme_above_default_floor() -> None:
    provider = _custom_three_scheme_provider(default_floor="v2")
    verifier = WebhookFloorVerifier(include_builtins=False, providers=[provider])
    ts = str(int(NOW))
    v2_req = WebhookRequest(
        headers={"X-Sig-V2": _hmac_hex(SECRET, ts.encode() + b"." + BODY), "X-Ts": ts},
        body=BODY,
    )

    assert verifier.verify("synthetic", v2_req, SECRET, now=NOW).ok is True

    raised = verifier.verify(
        "synthetic",
        v2_req,
        SECRET,
        policy=FloorPolicy(min_scheme="v3"),
        now=NOW,
    )
    assert raised.ok is False
    assert raised.reason is Reason.BELOW_SCHEME_FLOOR
    assert raised.scheme == "v2"
    assert raised.floor == "v3"
    assert raised.floor_rank == 30


def test_policy_can_raise_min_rank_between_scheme_ranks() -> None:
    provider = _custom_three_scheme_provider(default_floor="v2")
    verifier = WebhookFloorVerifier(include_builtins=False, providers=[provider])
    ts_s = str(int(NOW))
    ts_ms = str(int(NOW * 1000))
    policy = FloorPolicy(min_rank=25)

    v2_req = WebhookRequest(
        headers={"X-Sig-V2": _hmac_hex(SECRET, ts_s.encode() + b"." + BODY), "X-Ts": ts_s},
        body=BODY,
    )
    v3_req = WebhookRequest(
        method="POST",
        url=URL,
        headers={
            "X-Sig-V3": _hmac_b64(SECRET, f"POST{URL}".encode() + BODY + ts_ms.encode()),
            "X-Ts-Ms": ts_ms,
        },
        body=BODY,
    )

    assert verifier.verify("synthetic", v2_req, SECRET, policy=policy, now=NOW).reason is (
        Reason.BELOW_SCHEME_FLOOR
    )
    assert verifier.verify("synthetic", v3_req, SECRET, policy=policy, now=NOW).ok is True


def test_policy_lowering_min_scheme_below_default_floor_raises() -> None:
    verifier = WebhookFloorVerifier()
    req = WebhookRequest(headers={"X-HubSpot-Signature": _sha256_plain(SECRET, BODY)}, body=BODY)

    with pytest.raises(FloorDowngradeError):
        verifier.verify("hubspot", req, SECRET, policy=FloorPolicy(min_scheme="v1"), now=NOW)

    with pytest.raises(FloorDowngradeError):
        verifier.set_policy("hubspot", FloorPolicy(min_scheme="v2"))


def test_policy_lowering_min_rank_below_default_floor_raises() -> None:
    verifier = WebhookFloorVerifier()
    req = WebhookRequest(headers={"X-HubSpot-Signature": _sha256_plain(SECRET, BODY)}, body=BODY)

    with pytest.raises(FloorDowngradeError):
        verifier.verify("hubspot", req, SECRET, policy=FloorPolicy(min_rank=10), now=NOW)


def test_policy_clamp_mode_refuses_downgrade_fail_closed() -> None:
    verifier = WebhookFloorVerifier()
    req = WebhookRequest(headers={"X-HubSpot-Signature": _sha256_plain(SECRET, BODY)}, body=BODY)

    decision_scheme = verifier.verify(
        "hubspot",
        req,
        SECRET,
        policy=FloorPolicy(min_scheme="v1", on_floor_downgrade="clamp"),
        now=NOW,
    )
    decision_rank = verifier.verify(
        "hubspot",
        req,
        SECRET,
        policy=FloorPolicy(min_rank=5, on_floor_downgrade="clamp"),
        now=NOW,
    )

    for decision in (decision_scheme, decision_rank):
        assert decision.ok is False
        assert decision.reason is Reason.BELOW_SCHEME_FLOOR
        assert decision.floor == "v3"
        assert decision.floor_rank == 30
        assert "clamped" in decision.detail


def test_policy_cannot_disable_replay_protection_when_provider_requires_it() -> None:
    verifier = WebhookFloorVerifier()
    req = WebhookRequest(body=BODY)

    with pytest.raises(FloorDowngradeError):
        verifier.verify(
            "slack",
            req,
            SECRET,
            policy=FloorPolicy(require_replay_protection=False),
            now=NOW,
        )

    clamped = verifier.verify(
        "slack",
        req,
        SECRET,
        policy=FloorPolicy(require_replay_protection=False, on_floor_downgrade="clamp"),
        now=NOW,
    )
    assert clamped.ok is False
    assert clamped.reason is Reason.NO_SIGNATURE_PRESENTED


def test_policy_can_toggle_require_replay_protection_on_timestampless_provider() -> None:
    verifier = WebhookFloorVerifier()
    sig = _hmac_hex(SECRET, BODY)
    req = WebhookRequest(headers={"X-Hub-Signature-256": f"sha256={sig}"}, body=BODY)

    default_decision = verifier.verify("github", req, SECRET, now=NOW)
    assert default_decision.ok is True
    assert default_decision.replay_protected is False

    strict_decision = verifier.verify(
        "github",
        req,
        SECRET,
        policy=FloorPolicy(require_replay_protection=True),
        now=NOW,
    )
    assert strict_decision.ok is False
    assert strict_decision.reason is Reason.NO_REPLAY_PROTECTION


def test_unknown_min_scheme_raises_or_clamps_fail_closed() -> None:
    verifier = WebhookFloorVerifier()
    req = WebhookRequest(headers={"X-HubSpot-Signature": _sha256_plain(SECRET, BODY)}, body=BODY)

    with pytest.raises(WebhookConfigError):
        verifier.verify("hubspot", req, SECRET, policy=FloorPolicy(min_scheme="v99"), now=NOW)

    clamped = verifier.verify(
        "hubspot",
        req,
        SECRET,
        policy=FloorPolicy(min_scheme="v99", on_floor_downgrade="clamp"),
        now=NOW,
    )
    assert clamped.ok is False
    assert clamped.reason is Reason.BELOW_SCHEME_FLOOR
    assert clamped.floor == "v3"


def test_instance_policy_and_call_policy_compose_monotonically() -> None:
    provider = _custom_three_scheme_provider(default_floor="v1")
    verifier = WebhookFloorVerifier(
        include_builtins=False,
        providers=[provider],
        policies={"synthetic": FloorPolicy(min_scheme="v3")},
    )
    ts_s = str(int(NOW))
    v2_req = WebhookRequest(
        headers={"X-Sig-V2": _hmac_hex(SECRET, ts_s.encode() + b"." + BODY), "X-Ts": ts_s},
        body=BODY,
    )

    with pytest.raises(FloorDowngradeError):
        verifier.verify("synthetic", v2_req, SECRET, policy=FloorPolicy(min_scheme="v2"), now=NOW)

    still_v3 = verifier.verify(
        "synthetic",
        v2_req,
        SECRET,
        policy=FloorPolicy(replay_window_seconds=60),
        now=NOW,
    )
    assert still_v3.ok is False
    assert still_v3.reason is Reason.BELOW_SCHEME_FLOOR
    assert still_v3.floor == "v3"


@pytest.mark.parametrize(
    ("schemes", "floor", "expected_msg"),
    [
        ((), "v1", "at least one scheme"),
        (
            (
                SchemeSpec("a", 10, Digest.HMAC_SHA256_HEX, lambda _r: None),
                SchemeSpec("a", 20, Digest.HMAC_SHA256_HEX, lambda _r: None),
            ),
            "a",
            "names must be unique",
        ),
        (
            (
                SchemeSpec("a", 10, Digest.HMAC_SHA256_HEX, lambda _r: None),
                SchemeSpec("b", 10, Digest.HMAC_SHA256_HEX, lambda _r: None),
            ),
            "a",
            "ranks must be unique",
        ),
        (
            (SchemeSpec("a", 10, Digest.HMAC_SHA256_HEX, lambda _r: None),),
            "missing",
            "default_floor",
        ),
    ],
)
def test_provider_spec_rejects_inconsistent_configuration(
    schemes: tuple[SchemeSpec, ...],
    floor: str,
    expected_msg: str,
) -> None:
    with pytest.raises(WebhookConfigError, match=expected_msg):
        ProviderSpec(name="invalid", schemes=schemes, default_floor=floor)


def test_scheme_and_policy_reject_invalid_bounds() -> None:
    with pytest.raises(WebhookConfigError):
        SchemeSpec("", 1, Digest.HMAC_SHA256_HEX, lambda _r: None)
    with pytest.raises(WebhookConfigError):
        SchemeSpec("v1", -1, Digest.HMAC_SHA256_HEX, lambda _r: None)
    with pytest.raises(WebhookConfigError):
        SchemeSpec("v1", 1, Digest.HMAC_SHA256_HEX, lambda _r: None, replay_window_seconds=0)
    with pytest.raises(WebhookConfigError):
        FloorPolicy(replay_window_seconds=0)
    with pytest.raises(WebhookConfigError):
        FloorPolicy(future_skew_seconds=-5)


def test_secret_material_is_never_echoed_in_decision_fields() -> None:
    verifier = WebhookFloorVerifier()
    secret = "super-sensitive-webhook-key-9911"
    ts_ms = str(int(NOW * 1000))
    req = WebhookRequest(
        method="POST",
        url=URL,
        headers={
            "X-HubSpot-Signature-v3": "wrong-signature",
            "X-HubSpot-Request-Timestamp": ts_ms,
        },
        body=BODY,
    )

    decision = verifier.verify("hubspot", req, secret, now=NOW)
    serialized = str(decision.to_dict())

    assert decision.ok is False
    assert secret not in serialized
    assert secret not in repr(decision)
