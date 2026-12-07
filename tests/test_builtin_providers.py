"""Behavioral tests for every built-in provider scheme and canonical format."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from urllib.parse import urlencode

import pytest

from webhook_floor_auth import (
    Reason,
    WebhookFloorVerifier,
    WebhookRequest,
    decode_hubspot_v3_uri,
    make_hmac_sha256_provider,
)

SECRET = "provider-wire-test-secret"
NOW = 1_760_000_000.0


def test_hubspot_v3_valid_with_url_decoding_and_case_insensitive_headers() -> None:
    verifier = WebhookFloorVerifier()
    raw_url = "https://hooks.example.com/events?email=a%40b.com&next=https%3A%2F%2Fx.io%2Fp%3Fa%3D1%2c2"
    decoded = "https://hooks.example.com/events?email=a@b.com&next=https://x.io/p?a%3D1,2"
    assert decode_hubspot_v3_uri(raw_url) == decoded

    body = b'[{"subscriptionType":"contact.propertyChange"}]'
    ts_ms = str(int(NOW * 1000))
    canonical = f"POST{decoded}".encode() + body + ts_ms.encode("utf-8")
    sig = base64.b64encode(hmac.new(SECRET.encode(), canonical, hashlib.sha256).digest()).decode()

    req = WebhookRequest(
        method="post",
        url=raw_url,
        headers={
            "x-hubspot-signature-v3": sig,
            "x-hubspot-request-timestamp": ts_ms,
        },
        body=body,
    )
    decision = verifier.verify("hubspot", req, SECRET, now=NOW)

    assert decision.ok is True
    assert decision.reason is Reason.OK
    assert decision.scheme == "v3"
    assert decision.replay_protected is True


def test_hubspot_v3_rejects_tampered_method_or_url() -> None:
    verifier = WebhookFloorVerifier()
    url = "https://hooks.example.com/crm"
    body = b"{}"
    ts_ms = str(int(NOW * 1000))
    canonical = f"POST{url}".encode() + body + ts_ms.encode("utf-8")
    sig = base64.b64encode(hmac.new(SECRET.encode(), canonical, hashlib.sha256).digest()).decode()

    wrong_method = WebhookRequest(
        method="PUT",
        url=url,
        headers={"X-HubSpot-Signature-v3": sig, "X-HubSpot-Request-Timestamp": ts_ms},
        body=body,
    )
    wrong_url = WebhookRequest(
        method="POST",
        url="https://hooks.example.com/other",
        headers={"X-HubSpot-Signature-v3": sig, "X-HubSpot-Request-Timestamp": ts_ms},
        body=body,
    )

    assert verifier.verify("hubspot", wrong_method, SECRET, now=NOW).reason is (
        Reason.SIGNATURE_MISMATCH
    )
    assert verifier.verify("hubspot", wrong_url, SECRET, now=NOW).reason is (
        Reason.SIGNATURE_MISMATCH
    )


def test_slack_v0_valid_and_tampered_payload() -> None:
    verifier = WebhookFloorVerifier()
    body = b'{"type":"event_callback","event":{"type":"app_mention"}}'
    ts = str(int(NOW))
    digest = hmac.new(
        SECRET.encode(),
        b"v0:" + ts.encode() + b":" + body,
        hashlib.sha256,
    ).hexdigest()

    valid = WebhookRequest(
        headers={"X-Slack-Signature": f"v0={digest}", "X-Slack-Request-Timestamp": ts},
        body=body,
    )
    tampered = WebhookRequest(
        headers={"X-Slack-Signature": f"v0={digest}", "X-Slack-Request-Timestamp": ts},
        body=body + b" ",
    )

    d_ok = verifier.verify("slack", valid, SECRET, now=NOW)
    d_bad = verifier.verify("slack", tampered, SECRET, now=NOW)

    assert d_ok.ok is True and d_ok.scheme == "v0" and d_ok.replay_protected is True
    assert d_bad.ok is False and d_bad.reason is Reason.SIGNATURE_MISMATCH


def test_slack_v0_missing_timestamp_and_malformed_prefix() -> None:
    verifier = WebhookFloorVerifier()
    body = b"{}"
    ts = str(int(NOW))

    no_ts = WebhookRequest(headers={"X-Slack-Signature": "v0=deadbeef"}, body=body)
    bad_prefix = WebhookRequest(
        headers={"X-Slack-Signature": "badprefix", "X-Slack-Request-Timestamp": ts},
        body=body,
    )

    assert verifier.verify("slack", no_ts, SECRET, now=NOW).reason is Reason.MISSING_TIMESTAMP
    assert verifier.verify("slack", bad_prefix, SECRET, now=NOW).reason is Reason.SIGNATURE_MISMATCH


def test_stripe_v1_valid_and_multi_v1_rolling_rotation() -> None:
    verifier = WebhookFloorVerifier()
    body = b'{"id":"evt_123","type":"payment_intent.succeeded"}'
    ts = str(int(NOW))
    good_v1 = hmac.new(SECRET.encode(), ts.encode() + b"." + body, hashlib.sha256).hexdigest()
    other_v1 = hmac.new(b"other-key", ts.encode() + b"." + body, hashlib.sha256).hexdigest()

    req = WebhookRequest(
        headers={"Stripe-Signature": f"t={ts},v1={other_v1},v1={good_v1}"},
        body=body,
    )

    decision = verifier.verify("stripe", req, SECRET, now=NOW)

    assert decision.ok is True
    assert decision.scheme == "v1"
    assert decision.replay_protected is True


def test_stripe_blocks_v0_downgrade_and_noise_fallthrough() -> None:
    verifier = WebhookFloorVerifier()
    body = b'{"id":"evt_999"}'
    ts = str(int(NOW))
    valid_v0 = hmac.new(SECRET.encode(), ts.encode() + b"." + body, hashlib.sha256).hexdigest()

    v0_only = WebhookRequest(headers={"Stripe-Signature": f"t={ts},v0={valid_v0}"}, body=body)
    v1_noise_plus_v0 = WebhookRequest(
        headers={"Stripe-Signature": f"t={ts},v0={valid_v0},v1=deadbeef"},
        body=body,
    )

    d_strip = verifier.verify("stripe", v0_only, SECRET, now=NOW)
    d_noise = verifier.verify("stripe", v1_noise_plus_v0, SECRET, now=NOW)

    assert d_strip.ok is False and d_strip.reason is Reason.BELOW_SCHEME_FLOOR
    assert d_strip.scheme == "v0" and d_strip.floor == "v1"
    assert d_noise.ok is False and d_noise.reason is Reason.SIGNATURE_MISMATCH
    assert d_noise.scheme == "v1"


@pytest.mark.parametrize(
    ("header_val", "expected_reason"),
    [
        ("v1=deadbeef", Reason.MISSING_TIMESTAMP),
        ("t=1,t=2,v1=deadbeef", Reason.CANONICAL_BUILD_FAILED),
        ("malformed-no-equals", Reason.CANONICAL_BUILD_FAILED),
        ("t=1760000000", Reason.CANONICAL_BUILD_FAILED),
    ],
)
def test_stripe_rejects_malformed_and_timestampless_headers(
    header_val: str,
    expected_reason: Reason,
) -> None:
    verifier = WebhookFloorVerifier()
    req = WebhookRequest(headers={"Stripe-Signature": header_val}, body=b"{}")

    decision = verifier.verify("stripe", req, SECRET, now=NOW)

    assert decision.ok is False
    assert decision.reason is expected_reason


def test_mailgun_json_body_form_body_parsed_body_and_headers() -> None:
    verifier = WebhookFloorVerifier()
    ts = str(int(NOW))
    token = "random-mailgun-token-50chars"
    sig = hmac.new(SECRET.encode(), f"{ts}{token}".encode(), hashlib.sha256).hexdigest()

    json_payload = {
        "signature": {"timestamp": ts, "token": token, "signature": sig},
        "event-data": {},
    }
    req_json = WebhookRequest(body=json.dumps(json_payload).encode("utf-8"))
    req_parsed = WebhookRequest(parsed_body=json_payload)
    req_form = WebhookRequest(
        body=urlencode({"timestamp": ts, "token": token, "signature": sig}).encode("utf-8")
    )
    req_headers = WebhookRequest(
        headers={
            "X-Mailgun-Timestamp": ts,
            "X-Mailgun-Token": token,
            "X-Mailgun-Signature": sig,
        }
    )

    for req in (req_json, req_parsed, req_form, req_headers):
        decision = verifier.verify("mailgun", req, SECRET, now=NOW)
        assert decision.ok is True
        assert decision.scheme == "hmac-sha256"
        assert decision.replay_protected is True


def test_mailgun_missing_token_or_timestamp_and_tampered_token() -> None:
    verifier = WebhookFloorVerifier()
    ts = str(int(NOW))
    token = "tok-1"
    sig = hmac.new(SECRET.encode(), f"{ts}{token}".encode(), hashlib.sha256).hexdigest()

    no_token = WebhookRequest(
        body=json.dumps({"signature": {"timestamp": ts, "signature": sig}}).encode()
    )
    no_ts = WebhookRequest(
        body=json.dumps({"signature": {"token": token, "signature": sig}}).encode()
    )
    bad_token = WebhookRequest(
        body=json.dumps(
            {"signature": {"timestamp": ts, "token": "tok-2", "signature": sig}}
        ).encode()
    )

    assert verifier.verify("mailgun", no_token, SECRET, now=NOW).reason is (
        Reason.CANONICAL_BUILD_FAILED
    )
    assert verifier.verify("mailgun", no_ts, SECRET, now=NOW).reason is Reason.MISSING_TIMESTAMP
    assert verifier.verify("mailgun", bad_token, SECRET, now=NOW).reason is (
        Reason.SIGNATURE_MISMATCH
    )


def test_github_sha256_accepts_and_blocks_sha1_downgrade_and_noise() -> None:
    verifier = WebhookFloorVerifier()
    body = b'{"action":"opened","pull_request":{"number":7}}'
    sig256 = hmac.new(SECRET.encode(), body, hashlib.sha256).hexdigest()
    sig1 = hmac.new(SECRET.encode(), body, hashlib.sha1).hexdigest()

    valid = WebhookRequest(headers={"X-Hub-Signature-256": f"sha256={sig256}"}, body=body)
    sha1_only = WebhookRequest(headers={"X-Hub-Signature": f"sha1={sig1}"}, body=body)
    noise = WebhookRequest(
        headers={
            "X-Hub-Signature-256": "sha256=bad",
            "X-Hub-Signature": f"sha1={sig1}",
        },
        body=body,
    )

    d_ok = verifier.verify("github", valid, SECRET, now=NOW)
    d_strip = verifier.verify("github", sha1_only, SECRET, now=NOW)
    d_noise = verifier.verify("github", noise, SECRET, now=NOW)

    assert d_ok.ok is True and d_ok.scheme == "sha256" and d_ok.replay_protected is False
    assert d_strip.ok is False and d_strip.reason is Reason.BELOW_SCHEME_FLOOR
    assert d_strip.scheme == "sha1" and d_strip.floor == "sha256"
    assert d_noise.ok is False and d_noise.reason is Reason.SIGNATURE_MISMATCH
    assert d_noise.scheme == "sha256"


def test_generic_provider_separate_headers_and_combined_header_and_binding() -> None:
    verifier = WebhookFloorVerifier()
    url = "https://api.example.com/webhooks/orders"
    body = b'{"order_id":"ord_1"}'
    ts = str(int(NOW))
    canonical = f"{ts}.POST.{url}.".encode() + body
    sig = hmac.new(SECRET.encode(), canonical, hashlib.sha256).hexdigest()

    req_separate = WebhookRequest(
        method="POST",
        url=url,
        headers={"X-Webhook-Signature": f"v1={sig}", "X-Webhook-Timestamp": ts},
        body=body,
    )
    req_combined = WebhookRequest(
        method="POST",
        url=url,
        headers={"X-Webhook-Signature": f"t={ts},v1={sig}"},
        body=body,
    )
    req_wrong_url = WebhookRequest(
        method="POST",
        url="https://api.example.com/webhooks/refunds",
        headers={"X-Webhook-Signature": f"t={ts},v1={sig}"},
        body=body,
    )

    assert verifier.verify("generic", req_separate, SECRET, now=NOW).ok is True
    assert verifier.verify("generic", req_combined, SECRET, now=NOW).ok is True
    assert verifier.verify("generic", req_wrong_url, SECRET, now=NOW).reason is (
        Reason.SIGNATURE_MISMATCH
    )


def test_make_hmac_sha256_provider_custom_millisecond_scheme() -> None:
    custom = make_hmac_sha256_provider(
        "acme-ms",
        signature_header="X-Acme-Sig",
        timestamp_header="X-Acme-Ts",
        timestamp_unit="ms",
        binds_method_and_uri=False,
        replay_window_seconds=120,
    )
    verifier = WebhookFloorVerifier(include_builtins=False, providers=[custom])
    body = b'{"ok":true}'
    ts_ms = str(int(NOW * 1000))
    sig = hmac.new(SECRET.encode(), f"{ts_ms}.".encode() + body, hashlib.sha256).hexdigest()

    req = WebhookRequest(
        headers={"X-Acme-Sig": sig, "X-Acme-Ts": ts_ms},
        body=body,
    )
    decision = verifier.verify("acme-ms", req, SECRET, now=NOW)
    assert decision.ok is True and decision.replay_protected is True


def test_unknown_provider_no_signature_and_verify_spec_isolation() -> None:
    verifier = WebhookFloorVerifier()
    before = tuple(p.name for p in verifier.list_providers())

    assert verifier.verify("nonexistent", WebhookRequest(), SECRET).reason is (
        Reason.UNKNOWN_PROVIDER
    )
    assert verifier.verify("hubspot", WebhookRequest(), SECRET).reason is (
        Reason.NO_SIGNATURE_PRESENTED
    )

    ephemeral = make_hmac_sha256_provider("ephemeral")
    ephemeral_decision = verifier.verify_spec(ephemeral, WebhookRequest(), SECRET)
    assert ephemeral_decision.reason is Reason.NO_SIGNATURE_PRESENTED
    assert tuple(p.name for p in verifier.list_providers()) == before
    assert verifier.get_provider("ephemeral") is None
