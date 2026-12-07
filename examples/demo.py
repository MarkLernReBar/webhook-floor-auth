"""Fast offline security proof for webhook-floor-auth.

Proves in under 100ms with zero network calls and zero runtime dependencies:
1. Valid HubSpot v3 signature passes with replay protection enabled.
2. Strip-and-downgrade attack (v3 dropped, valid v1 kept) is refused below floor.
3. Add-noise-to-downgrade attack (valid v1 + bogus v3) never falls through to v1.
4. Monotonic floor enforcement rejects lowering below default_floor (raise and clamp).
5. Expired timestamp replay and ms/s unit mismatch are refused deterministically.
6. Multi-secret key rotation accepts the previous secret during rotation grace windows.
"""

from __future__ import annotations

import hashlib
import time

from webhook_floor_auth import (
    FloorDowngradeError,
    FloorPolicy,
    Reason,
    WebhookFloorVerifier,
    WebhookRequest,
    sign_hubspot_v3,
    sign_slack_v0,
    sign_stripe_v1,
)


def main() -> int:
    started = time.perf_counter()
    verifier = WebhookFloorVerifier()
    primary_secret = "demo-primary-secret"
    previous_secret = "demo-previous-secret"
    url = "https://hooks.example.com/webhooks/events"
    body = b'[{"eventId":4041,"subscriptionType":"contact.creation"}]'
    now = 1_760_000_000.0
    valid_v1 = hashlib.sha256(primary_secret.encode("utf-8") + body).hexdigest()

    v3_headers = sign_hubspot_v3(
        primary_secret,
        method="POST",
        url=url,
        body=body,
        timestamp_ms=int(now * 1000),
    )
    d_valid = verifier.verify(
        "hubspot",
        WebhookRequest(method="POST", url=url, headers=v3_headers, body=body),
        primary_secret,
        now=now,
    )
    if not (d_valid.ok and d_valid.reason is Reason.OK and d_valid.replay_protected):
        raise SystemExit(f"expected valid v3 allow, got {d_valid}")

    d_strip = verifier.verify(
        "hubspot",
        WebhookRequest(
            method="POST",
            url=url,
            headers={"X-HubSpot-Signature": valid_v1, "X-HubSpot-Signature-Version": "v1"},
            body=body,
        ),
        primary_secret,
        now=now,
    )
    if not (not d_strip.ok and d_strip.reason is Reason.BELOW_SCHEME_FLOOR):
        raise SystemExit(f"expected strip-and-downgrade block, got {d_strip}")

    d_noise = verifier.verify(
        "hubspot",
        WebhookRequest(
            method="POST",
            url=url,
            headers={
                "X-HubSpot-Signature": valid_v1,
                "X-HubSpot-Signature-v3": "forged-v3-noise",
                "X-HubSpot-Request-Timestamp": str(int(now * 1000)),
            },
            body=body,
        ),
        primary_secret,
        now=now,
    )
    if not (
        not d_noise.ok and d_noise.scheme == "v3" and d_noise.reason is Reason.SIGNATURE_MISMATCH
    ):
        raise SystemExit(f"expected add-noise-to-downgrade block on v3, got {d_noise}")

    raised_downgrade = False
    v1_req = WebhookRequest(
        method="POST",
        url=url,
        headers={"X-HubSpot-Signature": valid_v1},
        body=body,
    )
    try:
        verifier.verify(
            "hubspot",
            v1_req,
            primary_secret,
            policy=FloorPolicy(min_scheme="v1"),
            now=now,
        )
    except FloorDowngradeError:
        raised_downgrade = True

    d_clamped = verifier.verify(
        "hubspot",
        v1_req,
        primary_secret,
        policy=FloorPolicy(min_scheme="v1", on_floor_downgrade="clamp"),
        now=now,
    )
    if not (raised_downgrade and not d_clamped.ok and d_clamped.floor == "v3"):
        raise SystemExit("expected monotonic floor rejection")

    stale_headers = sign_hubspot_v3(
        primary_secret,
        method="POST",
        url=url,
        body=body,
        timestamp_ms=int((now - 600) * 1000),
    )
    d_stale = verifier.verify(
        "hubspot",
        WebhookRequest(method="POST", url=url, headers=stale_headers, body=body),
        primary_secret,
        now=now,
    )
    wrong_unit_headers = sign_hubspot_v3(
        primary_secret,
        method="POST",
        url=url,
        body=body,
        timestamp_ms=int(now),
    )
    d_unit = verifier.verify(
        "hubspot",
        WebhookRequest(method="POST", url=url, headers=wrong_unit_headers, body=body),
        primary_secret,
        now=now,
    )
    if not (
        d_stale.reason is Reason.STALE_TIMESTAMP and d_unit.reason is Reason.TIMESTAMP_UNIT_MISMATCH
    ):
        raise SystemExit(f"expected replay/unit refusal, got stale={d_stale} unit={d_unit}")

    slack_prev = sign_slack_v0(previous_secret, body=body, timestamp_s=int(now))
    d_rot = verifier.verify(
        "slack",
        WebhookRequest(headers=slack_prev, body=body),
        [primary_secret, previous_secret],
        now=now,
    )
    stripe_headers = sign_stripe_v1(primary_secret, body=body, timestamp_s=int(now))
    stripe_ok = verifier.verify(
        "stripe",
        WebhookRequest(headers=stripe_headers, body=body),
        primary_secret,
        now=now,
    )
    if not (d_rot.ok and d_rot.matched_secret_index == 1 and stripe_ok.ok):
        raise SystemExit(f"expected rotation/stripe pass, got rot={d_rot} stripe={stripe_ok}")

    elapsed_ms = (time.perf_counter() - started) * 1000.0
    print(f"webhook-floor-auth offline proof ({elapsed_ms:.2f} ms)")
    print(
        f"1. [ALLOW ] HubSpot v3 valid                     "
        f"reason={d_valid.reason.value} scheme={d_valid.scheme} "
        f"replay_protected={d_valid.replay_protected}"
    )
    print(
        f"2. [REJECT] Strip-and-downgrade (v1 only)        "
        f"reason={d_strip.reason.value} scheme={d_strip.scheme} floor={d_strip.floor}"
    )
    print(
        f"3. [REJECT] Add-noise-to-downgrade (v1 + bad v3) "
        f"reason={d_noise.reason.value} scheme={d_noise.scheme} floor={d_noise.floor}"
    )
    print(
        f"4. [REJECT] Monotonic floor lowering (v3->v1)    "
        f"raise_blocked={raised_downgrade} clamp_reason={d_clamped.reason.value} "
        f"floor={d_clamped.floor}"
    )
    print(
        f"5. [REJECT] Replay and unit guards               "
        f"expired={d_stale.reason.value} wrong_unit={d_unit.reason.value}"
    )
    print(
        f"6. [ALLOW ] Key rotation and Stripe v1           "
        f"slack_secret_idx={d_rot.matched_secret_index} stripe_scheme={stripe_ok.scheme}"
    )
    print("ALL 6 OFFLINE SECURITY CHECKS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
