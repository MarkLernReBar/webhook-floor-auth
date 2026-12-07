"""Command-line interface for webhook-floor-auth."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from webhook_floor_auth.models import (
    FloorDowngradeMode,
    FloorPolicy,
    Reason,
    WebhookAuthError,
    WebhookRequest,
)
from webhook_floor_auth.schemes import sign_hubspot_v3
from webhook_floor_auth.verifier import WebhookFloorVerifier


def _parse_headers(raw_headers: Sequence[str]) -> dict[str, str]:
    headers: dict[str, str] = {}
    for entry in raw_headers:
        if ":" not in entry:
            raise ValueError(f"header must use 'Name: Value' syntax, got {entry!r}")
        name, value = entry.split(":", 1)
        key = name.strip()
        if not key:
            raise ValueError(f"header name cannot be empty in {entry!r}")
        headers[key] = value.strip()
    return headers


def _cmd_list_providers(as_json: bool) -> int:
    verifier = WebhookFloorVerifier()
    providers = verifier.list_providers()
    if as_json:
        payload = [
            {
                "name": spec.name,
                "default_floor": spec.default_floor,
                "replay_window_seconds": spec.replay_window_seconds,
                "require_replay_protection": spec.require_replay_protection,
                "schemes": [
                    {
                        "name": scheme.name,
                        "rank": scheme.rank,
                        "digest": scheme.digest.value,
                        "timestamp_unit": scheme.timestamp_unit,
                        "binds_method_and_uri": scheme.binds_method_and_uri,
                    }
                    for scheme in spec.ranked_schemes
                ],
            }
            for spec in providers
        ]
        print(json.dumps(payload, indent=2))
        return 0

    for spec in providers:
        schemes_desc = ", ".join(
            f"{s.name}(rank={s.rank},unit={s.timestamp_unit or 'none'})"
            for s in spec.ranked_schemes
        )
        print(
            f"{spec.name:<10} floor={spec.default_floor:<12} "
            f"replay_required={str(spec.require_replay_protection):<5} "
            f"window={spec.replay_window_seconds}s  schemes=[{schemes_desc}]"
        )
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    try:
        headers = _parse_headers(args.header)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.body_file is not None:
        body = Path(args.body_file).read_bytes()
    else:
        body = (args.body or "").encode("utf-8")

    secrets: list[str] = list(args.secret)
    for env_name in args.secret_env:
        env_val = os.environ.get(env_name, "")
        if env_val:
            secrets.append(env_val)

    downgrade_mode: FloorDowngradeMode = args.on_floor_downgrade
    policy: FloorPolicy | None = None
    if any(
        value is not None
        for value in (
            args.min_scheme,
            args.min_rank,
            args.replay_window,
            args.future_skew,
        )
    ) or args.require_replay_protection or downgrade_mode != "raise":
        try:
            policy = FloorPolicy(
                min_scheme=args.min_scheme,
                min_rank=args.min_rank,
                require_replay_protection=True if args.require_replay_protection else None,
                replay_window_seconds=args.replay_window,
                future_skew_seconds=args.future_skew,
                on_floor_downgrade=downgrade_mode,
            )
        except WebhookAuthError as exc:
            print(f"policy error: {exc}", file=sys.stderr)
            return 2

    verifier = WebhookFloorVerifier()
    request = WebhookRequest(
        method=args.method,
        url=args.url,
        headers=headers,
        body=body,
    )

    try:
        decision = verifier.verify(
            args.provider,
            request,
            secrets,
            policy=policy,
            now=args.now,
        )
    except WebhookAuthError as exc:
        print(f"policy error: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(decision.to_dict(), indent=2))
    else:
        status = "ALLOW" if decision.ok else "REJECT"
        print(
            f"{status} provider={decision.provider} reason={decision.reason.value} "
            f"scheme={decision.scheme or 'none'} floor={decision.floor or 'none'} "
            f"replay_protected={decision.replay_protected}"
        )
        if decision.detail:
            print(f"detail: {decision.detail}")

    return 0 if decision.ok else 1


def run_demo_scenarios() -> tuple[list[dict[str, Any]], float]:
    """Run deterministic offline security scenarios and return (records, elapsed_ms)."""
    started = time.perf_counter()
    verifier = WebhookFloorVerifier()
    secret = "demo-webhook-secret-rotated-v2"
    url = "https://hooks.example.com/webhooks/crm"
    body = b'[{"eventId":101,"subscriptionType":"contact.creation"}]'
    now = 1_760_000_000.0
    v1_sig = hashlib.sha256(secret.encode("utf-8") + body).hexdigest()

    records: list[dict[str, Any]] = []

    valid_headers = sign_hubspot_v3(
        secret, method="POST", url=url, body=body, timestamp_ms=int(now * 1000)
    )
    d_valid = verifier.verify(
        "hubspot",
        WebhookRequest(method="POST", url=url, headers=valid_headers, body=body),
        secret,
        now=now,
    )
    records.append({"scenario": "valid_hubspot_v3", **d_valid.to_dict()})

    d_strip = verifier.verify(
        "hubspot",
        WebhookRequest(
            method="POST",
            url=url,
            headers={"X-HubSpot-Signature": v1_sig, "X-HubSpot-Signature-Version": "v1"},
            body=body,
        ),
        secret,
        now=now,
    )
    records.append({"scenario": "strip_and_downgrade_blocked", **d_strip.to_dict()})

    d_noise = verifier.verify(
        "hubspot",
        WebhookRequest(
            method="POST",
            url=url,
            headers={
                "X-HubSpot-Signature": v1_sig,
                "X-HubSpot-Signature-v3": "bogus-v3-signature",
                "X-HubSpot-Request-Timestamp": str(int(now * 1000)),
            },
            body=body,
        ),
        secret,
        now=now,
    )
    records.append({"scenario": "add_noise_to_downgrade_blocked", **d_noise.to_dict()})

    floor_blocked = False
    try:
        verifier.verify(
            "hubspot",
            WebhookRequest(
                method="POST",
                url=url,
                headers={"X-HubSpot-Signature": v1_sig},
                body=body,
            ),
            secret,
            policy=FloorPolicy(min_scheme="v1"),
            now=now,
        )
    except WebhookAuthError:
        floor_blocked = True

    d_clamped = verifier.verify(
        "hubspot",
        WebhookRequest(
            method="POST",
            url=url,
            headers={"X-HubSpot-Signature": v1_sig},
            body=body,
        ),
        secret,
        policy=FloorPolicy(min_scheme="v1", on_floor_downgrade="clamp"),
        now=now,
    )
    records.append(
        {
            "scenario": "monotonic_floor_enforced",
            "raise_mode_blocked": floor_blocked,
            **d_clamped.to_dict(),
        }
    )

    expired_headers = sign_hubspot_v3(
        secret, method="POST", url=url, body=body, timestamp_ms=int((now - 600) * 1000)
    )
    d_expired = verifier.verify(
        "hubspot",
        WebhookRequest(method="POST", url=url, headers=expired_headers, body=body),
        secret,
        now=now,
    )
    records.append({"scenario": "expired_timestamp_replay_blocked", **d_expired.to_dict()})

    elapsed_ms = (time.perf_counter() - started) * 1000.0
    expected_checks = (
        d_valid.ok is True and d_valid.reason is Reason.OK,
        d_strip.ok is False and d_strip.reason is Reason.BELOW_SCHEME_FLOOR,
        d_noise.ok is False and d_noise.reason is Reason.SIGNATURE_MISMATCH,
        floor_blocked is True and d_clamped.reason is Reason.BELOW_SCHEME_FLOOR,
        d_expired.ok is False and d_expired.reason is Reason.STALE_TIMESTAMP,
    )
    if not all(expected_checks):
        raise RuntimeError("offline demo verification invariant failed")
    return records, elapsed_ms


def _cmd_demo(as_json: bool) -> int:
    records, elapsed_ms = run_demo_scenarios()
    if as_json:
        print(json.dumps({"elapsed_ms": round(elapsed_ms, 3), "scenarios": records}, indent=2))
        return 0

    print(f"webhook-floor-auth offline security proof ({elapsed_ms:.2f} ms)")
    for idx, rec in enumerate(records, start=1):
        status = "ALLOW " if rec["ok"] else "REJECT"
        print(
            f"  {idx}. [{status}] {rec['scenario']:<34} "
            f"reason={rec['reason']:<22} scheme={str(rec['scheme']):<6} floor={rec['floor']}"
        )
    return 0


def build_parser() -> argparse.ArgumentParser:
    """Build the top-level CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="webhook-floor-auth",
        description="Downgrade-proof multi-scheme webhook signature verifier.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    list_parser = subparsers.add_parser("list-providers", help="List built-in webhook providers.")
    list_parser.add_argument("--json", action="store_true", help="Emit JSON output.")

    verify_parser = subparsers.add_parser("verify", help="Verify one webhook request.")
    verify_parser.add_argument("--provider", required=True, help="Registered provider name.")
    verify_parser.add_argument(
        "--secret",
        action="append",
        default=[],
        help="Verification secret (repeatable for key rotation).",
    )
    verify_parser.add_argument(
        "--secret-env",
        action="append",
        default=[],
        help="Environment variable name holding a verification secret (repeatable).",
    )
    verify_parser.add_argument("--method", default="POST", help="HTTP method (default: POST).")
    verify_parser.add_argument("--url", default="", help="Full request URL.")
    verify_parser.add_argument(
        "--header",
        action="append",
        default=[],
        help="HTTP header in 'Name: Value' format (repeatable).",
    )
    body_group = verify_parser.add_mutually_exclusive_group()
    body_group.add_argument("--body", default="", help="Raw UTF-8 request body string.")
    body_group.add_argument("--body-file", default=None, help="Path to raw request body bytes.")
    verify_parser.add_argument("--min-scheme", default=None, help="Raise minimum scheme floor.")
    verify_parser.add_argument("--min-rank", type=int, default=None, help="Raise minimum rank.")
    verify_parser.add_argument(
        "--require-replay-protection",
        action="store_true",
        help="Reject schemes that do not bind a timestamp.",
    )
    verify_parser.add_argument(
        "--replay-window",
        type=int,
        default=None,
        help="Override replay window in seconds.",
    )
    verify_parser.add_argument(
        "--future-skew",
        type=int,
        default=None,
        help="Override future skew tolerance in seconds.",
    )
    verify_parser.add_argument(
        "--on-floor-downgrade",
        choices=("raise", "clamp"),
        default="raise",
        help="Behavior when runtime policy tries to weaken the default floor.",
    )
    verify_parser.add_argument(
        "--now",
        type=float,
        default=None,
        help="Explicit Unix timestamp in seconds for deterministic checks.",
    )
    verify_parser.add_argument("--json", action="store_true", help="Emit JSON output.")

    demo_parser = subparsers.add_parser("demo", help="Run the offline security proof.")
    demo_parser.add_argument("--json", action="store_true", help="Emit JSON output.")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint returning standard exit codes (0=ok, 1=rejected, 2=config error)."""
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    if args.command == "list-providers":
        return _cmd_list_providers(args.json)
    if args.command == "verify":
        return _cmd_verify(args)
    if args.command == "demo":
        return _cmd_demo(args.json)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
