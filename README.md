# webhook-floor-auth

**Fall-through webhook signature verifiers let an attacker strip modern headers or inject bogus ones to replay captured payloads forever against legacy schemes.**
`webhook-floor-auth` evaluates only the highest-ranked presented scheme per provider, enforces monotonic security floors that runtime config can raise but never lower, and runs on Python 3.11+ with zero runtime dependencies.

[![CI](https://github.com/MarkLernReBar/webhook-floor-auth/actions/workflows/ci.yml/badge.svg)](https://github.com/MarkLernReBar/webhook-floor-auth/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)
![Tests: 65 passed](https://img.shields.io/badge/tests-65%20passed-brightgreen.svg)
![Dependencies: stdlib only](https://img.shields.io/badge/dependencies-stdlib%20only-brightgreen.svg)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

## Why standard approaches break

Webhook receivers often loop through signature versions in order until one matches. That loop breaks security invariants across real multi-version providers such as HubSpot (`v3`, `v2`, `v1`), Stripe (`v1`, `v0`), and GitHub (`sha256`, `sha1`).

| Failure mode | What naive setups do | What webhook-floor-auth guarantees mechanically |
| --- | --- | --- |
| Strip-and-downgrade replay | Drop the `v3` header and fall back to a captured `v1` signature (`sha256(secret + body)`) with no timestamp, method, or URI binding. | `WebhookFloorVerifier` rejects any presented scheme ranked below `ProviderSpec.default_floor` with `Reason.BELOW_SCHEME_FLOOR` before reading secrets or computing digests. |
| Add-noise-to-downgrade fall-through | Try `v3`, fail on a forged or malformed `v3` header, and fall through to accept a valid `v1` signature in the same request. | `WebhookFloorVerifier` selects only the highest-ranked presented scheme and stops immediately on mismatch, missing timestamp, or builder failure. Lower schemes are never evaluated. |
| Config-driven floor downgrade | Expose an environment flag that lets ops or misconfiguration lower the minimum accepted scheme back to `v1` or turn off replay checks. | `FloorPolicy` is monotonic. Lowering `min_scheme`, lowering `min_rank`, or disabling `require_replay_protection` raises `FloorDowngradeError` by default or clamps fail-closed to the active floor. |
| Silent timestamp unit and skew bugs | Read a millisecond timestamp as seconds, accept future-dated captures, or pass `float("nan")` past a `>` window comparison. | `SchemeSpec.timestamp_unit` (`"s"`, `"ms"`, or `None`) is enforced per scheme. Finite-number checks block `NaN` and `Inf`, symmetric or asymmetric skew bounds block stale and future replays, and 1000x magnitude mismatches return `Reason.TIMESTAMP_UNIT_MISMATCH`. |
| Timing leaks and brittle secret rotation | Compare digests with `==`, accept only one active key during rotation, or echo secret values in error strings. | Every candidate digest compares ASCII bytes with `hmac.compare_digest` across all rotated secrets without short-circuiting, returning `matched_secret_index` while never writing secrets into `AuthDecision`. |

## Verify in 30 seconds

Install in editable mode with dev tools, run all 65 behavioral tests, and run the offline security proof with zero API keys:

```sh
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"

pytest -q
PYTHONPATH=src python3 examples/demo.py
webhook-floor-auth list-providers
webhook-floor-auth demo
```

Or install directly from GitHub:

```sh
pip install "git+https://github.com/MarkLernReBar/webhook-floor-auth.git"
webhook-floor-auth verify --provider hubspot --secret-env HUBSPOT_SECRET --url https://hooks.example.com/crm --header "X-HubSpot-Signature-v3: ..." --header "X-HubSpot-Request-Timestamp: ..." --body-file payload.json
```

Excerpt from running `PYTHONPATH=src python3 examples/demo.py`:

```text
webhook-floor-auth offline proof (0.50 ms)
1. [ALLOW ] HubSpot v3 valid                     reason=ok scheme=v3 replay_protected=True
2. [REJECT] Strip-and-downgrade (v1 only)        reason=below_scheme_floor scheme=v1 floor=v3
3. [REJECT] Add-noise-to-downgrade (v1 + bad v3) reason=signature_mismatch scheme=v3 floor=v3
4. [REJECT] Monotonic floor lowering (v3->v1)    raise_blocked=True clamp_reason=below_scheme_floor floor=v3
5. [REJECT] Replay and unit guards               expired=stale_timestamp wrong_unit=timestamp_unit_mismatch
6. [ALLOW ] Key rotation and Stripe v1           slack_secret_idx=1 stripe_scheme=v1
ALL 6 OFFLINE SECURITY CHECKS PASSED
```

## Architecture and core mechanics

`WebhookFloorVerifier.verify` runs six ordered gates on every `WebhookRequest`. Each gate either proves its security condition or terminates immediately with a typed `Reason`.

```mermaid
flowchart TD
    REQ["WebhookRequest<br/>method, url, headers, body bytes"]
    POL["Resolve FloorPolicy<br/>monotonic against ProviderSpec.default_floor"]
    SELECT["Select Highest-Ranked Scheme<br/>descending rank, stop on first match or error"]
    FLOOR["Floor and Replay Gate<br/>rank >= floor_rank, timestamp requirement"]
    TIME["Timestamp Gate<br/>finite float, unit match, replay and future skew"]
    CRYPTO["Constant-Time Multi-Secret Verify<br/>ASCII check, hmac.compare_digest across all keys"]
    OUT["AuthDecision<br/>ok, reason, scheme, floor, replay_protected, matched_secret_index"]

    REQ --> POL
    POL --> SELECT
    SELECT --> FLOOR
    FLOOR --> TIME
    TIME --> CRYPTO
    CRYPTO --> OUT
```

### Built-in providers

All six providers ship registered by default on `WebhookFloorVerifier()`. You can inspect them at any time with `webhook-floor-auth list-providers --json`.

| Provider | Ranked schemes (high to low) | Default floor | Timestamp unit | Default window | Replay required |
| --- | --- | --- | --- | --- | --- |
| `hubspot` | `v3` (30), `v2` (20), `v1` (10) | `v3` | `ms` on `v3` | 300s | Yes |
| `slack` | `v0` (10) | `v0` | `s` | 300s | Yes |
| `stripe` | `v1` (20), `v0` (10) | `v1` | `s` | 300s | Yes |
| `mailgun` | `hmac-sha256` (10) | `hmac-sha256` | `s` | 300s | Yes |
| `github` | `sha256` (20), `sha1` (10) | `sha256` | `None` | 300s | No (opt-in via `FloorPolicy`) |
| `generic` | `v1` (10) | `v1` | `s` | 300s | Yes |

### Python API example

```python
from webhook_floor_auth import (
	FloorPolicy,
	WebhookFloorVerifier,
	WebhookRequest,
	sign_hubspot_v3,
)

verifier = WebhookFloorVerifier()
secrets = ["current-secret", "previous-secret"]
url = "https://hooks.example.com/webhooks/crm"
body = b'[{"eventId": 101}]'
headers = sign_hubspot_v3(
	secrets[1],
	method="POST",
	url=url,
	body=body,
	timestamp_ms=1760000000000,
)

decision = verifier.verify(
	"hubspot",
	WebhookRequest(method="POST", url=url, headers=headers, body=body),
	secrets,
	now=1760000000.0,
)
assert decision.ok is True
assert decision.matched_secret_index == 1

strict_github = verifier.verify(
	"github",
	WebhookRequest(headers={"X-Hub-Signature-256": "sha256=..."}, body=body),
	secrets,
	policy=FloorPolicy(require_replay_protection=True),
)
assert strict_github.reason == "no_replay_protection"
```

### CLI exit codes

The `webhook-floor-auth` CLI exposes `list-providers`, `verify`, and `demo`:

- `0`: Provider listing succeeded, demo passed, or `verify` returned `ok=True`.
- `1`: `verify` rejected the request (`BELOW_SCHEME_FLOOR`, `SIGNATURE_MISMATCH`, `STALE_TIMESTAMP`, or another `Reason`).
- `2`: Invalid CLI syntax, malformed header, unknown scheme policy, or `FloorDowngradeError` in `raise` mode.

### Project layout

```text
src/webhook_floor_auth/
  models.py      frozen dataclasses, StrEnum types, and FloorDowngradeError
  schemes.py     built-in HubSpot, Slack, Stripe, Mailgun, GitHub, and generic specs
  verifier.py    WebhookFloorVerifier with monotonic floor resolution and constant-time compare
  cli.py         webhook-floor-auth verify, list-providers, and demo subcommands
  py.typed       PEP 561 type marker
examples/
  demo.py        6-check offline security proof running in under 1 ms
tests/
  test_floor_and_downgrade.py   downgrade attacks, monotonic policy, spec validation
  test_timestamps_and_crypto.py skew bounds, ms/s unit guards, rotation, compare_digest
  test_builtin_providers.py     wire-format tests for all 6 built-in providers
  test_cli_and_demo.py          CLI subcommands, exit codes, and subprocess demo check
```

## Development

```sh
ruff check src tests examples
mypy src --strict
PYTHONPATH=src pytest -v
PYTHONPATH=src python3 examples/demo.py
pip wheel --no-deps --no-build-isolation -w dist .
```

<!-- PORTFOLIO_STACK_START -->
## Part of the Proof-Carrying Agents stack

This repository belongs to **Layer 2. Zero-secret security, streams, and verified actions** in Mark Lerner's open-source [Proof-Carrying Agents portfolio](https://github.com/MarkLernReBar). Every repository replaces prompt guesswork with a mechanical check you can verify offline.

| Repository | Mechanical guarantee |
| --- | --- |
| [outbound-claim-guard](https://github.com/MarkLernReBar/outbound-claim-guard) | Zero-LLM fail-closed prompt-leak and span-based numeric claim-grounding firewall for AI outbound copy |
| [crm-effect-dag](https://github.com/MarkLernReBar/crm-effect-dag) | Compile-approve-execute DAG planner for multi-object CRM mutations with leases, schema-tolerant batching, and zero-PII readbacks |
| [agent-mandate-gateway](https://github.com/MarkLernReBar/agent-mandate-gateway) | Bounded autonomous-agent pilot mandates, unforgeable capability gateway, cursor-pinned discovery, and two-phase usage accounting |
| **webhook-floor-auth** (this repo) | Zero-dependency downgrade-proof multi-scheme webhook signature verifier with monotonic security floors |
| [federated-tenant-auth-edge](https://github.com/MarkLernReBar/federated-tenant-auth-edge) | Unicode-proven federated SSO domain admission, host-tenant anti-loop pinning, and pure custom-auth MFA state machine |
| [mcp-grant-proxy](https://github.com/MarkLernReBar/mcp-grant-proxy) | Zero-secret multi-tenant stdio MCP proxy with single-use HMAC grants and 3D pre-flight cost reservation |
| [tool-refusal-boundary](https://github.com/MarkLernReBar/tool-refusal-boundary) | Zero-echo structural tool validation refusals and Unicode 15.1 secret admission |
| [agui-replay-ledger](https://github.com/MarkLernReBar/agui-replay-ledger) | HMAC-signed resume cursors and hash-chained SQLite AG-UI stream ledger |
| [django-tenant-outbox](https://github.com/MarkLernReBar/django-tenant-outbox) | Multi-tenant Django outbox with pre-effect authority, two-phase idempotency, DLQ reconciliation, cadence algebra, and RLS reaping |
| [verified-agent-actions](https://github.com/MarkLernReBar/verified-agent-actions) | SHA-256 pinned approved copy and closed-loop destination readback verification |
| [slack-agent-surface](https://github.com/MarkLernReBar/slack-agent-surface) | Zero-dep TypeScript Slack Block Kit validator, double-tap firewall, and session streaming |
| [scene-cue-video](https://github.com/MarkLernReBar/scene-cue-video) | Contract-bound narrated video scene prop resolver, TTS cue alignment, and TypeScript offscreen measurement runtime |

Explore all 6 layers and the complete 50-repository architecture map on the [MarkLernReBar profile](https://github.com/MarkLernReBar).
<!-- PORTFOLIO_STACK_END -->

## License

MIT License. Copyright (c) 2026 Mark Lerner. See [LICENSE](LICENSE).
