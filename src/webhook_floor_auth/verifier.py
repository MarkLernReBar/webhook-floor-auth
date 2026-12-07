"""Downgrade-proof webhook signature verifier with monotonic security floors."""

from __future__ import annotations

import base64
import hashlib
import hmac
import math
import time
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass

from webhook_floor_auth.models import (
    AuthDecision,
    Digest,
    FloorDowngradeError,
    FloorPolicy,
    Presented,
    ProviderSpec,
    Reason,
    SchemeSpec,
    WebhookConfigError,
    WebhookRequest,
)
from webhook_floor_auth.schemes import BUILTIN_PROVIDERS

_MIN_REAL_EPOCH_SECONDS = 100_000_000.0
_UNIT_MISMATCH_HORIZON_SECONDS = 86_400.0 * 365.0


@dataclass(frozen=True)
class _ResolvedPolicy:
    floor_name: str
    floor_rank: int
    require_replay_protection: bool
    replay_window_seconds: int | None
    future_skew_seconds: int | None
    clamped_notes: tuple[str, ...] = ()


def _compute_digest(digest: Digest, secret: str, canonical: bytes) -> str:
    key = secret.encode("utf-8")
    if digest is Digest.HMAC_SHA256_HEX:
        return hmac.new(key, canonical, hashlib.sha256).hexdigest()
    if digest is Digest.HMAC_SHA256_BASE64:
        return base64.b64encode(hmac.new(key, canonical, hashlib.sha256).digest()).decode("ascii")
    if digest is Digest.HMAC_SHA1_HEX:
        return hmac.new(key, canonical, hashlib.sha1).hexdigest()
    if digest is Digest.SHA256_HEX:
        return hashlib.sha256(key + canonical).hexdigest()
    if digest is Digest.SHARED_SECRET:
        return secret
    raise WebhookConfigError(f"unsupported digest: {digest!r}")


def _resolve_policy(
    spec: ProviderSpec,
    policy: FloorPolicy | None,
    *,
    baseline: _ResolvedPolicy | None = None,
) -> _ResolvedPolicy:
    if baseline is None:
        default_floor = spec.default_floor_spec
        base_rank = default_floor.rank
        base_name = default_floor.name
        base_require_replay = spec.require_replay_protection
        base_replay_window: int | None = None
        base_future_skew: int | None = None
        notes: list[str] = []
    else:
        base_rank = baseline.floor_rank
        base_name = baseline.floor_name
        base_require_replay = baseline.require_replay_protection
        base_replay_window = baseline.replay_window_seconds
        base_future_skew = baseline.future_skew_seconds
        notes = list(baseline.clamped_notes)

    floor_rank = base_rank
    floor_name = base_name
    require_replay = base_require_replay

    if policy is None:
        return _ResolvedPolicy(
            floor_name=floor_name,
            floor_rank=floor_rank,
            require_replay_protection=require_replay,
            replay_window_seconds=base_replay_window,
            future_skew_seconds=base_future_skew,
            clamped_notes=tuple(notes),
        )

    if policy.min_scheme is not None:
        override = spec.scheme_by_name(policy.min_scheme)
        if override is None:
            if policy.on_floor_downgrade == "raise":
                raise WebhookConfigError(
                    f"{spec.name}: policy min_scheme {policy.min_scheme!r} is not a known scheme"
                )
            notes.append(f"unknown min_scheme {policy.min_scheme!r} clamped to {base_name!r}")
        elif override.rank < base_rank:
            if policy.on_floor_downgrade == "raise":
                raise FloorDowngradeError(
                    f"{spec.name}: cannot lower floor from {base_name!r} "
                    f"(rank {base_rank}) to {override.name!r} (rank {override.rank})"
                )
            notes.append(
                f"min_scheme {override.name!r} below active floor clamped to {base_name!r}"
            )
        elif override.rank > floor_rank:
            floor_rank = override.rank
            floor_name = override.name

    if policy.min_rank is not None:
        if policy.min_rank < base_rank:
            if policy.on_floor_downgrade == "raise":
                raise FloorDowngradeError(
                    f"{spec.name}: cannot lower min_rank to {policy.min_rank} below "
                    f"active floor {base_name!r} (rank {base_rank})"
                )
            notes.append(
                f"min_rank {policy.min_rank} below active floor clamped to rank {base_rank}"
            )
        elif policy.min_rank > floor_rank:
            floor_rank = policy.min_rank
            matched_scheme = next((s.name for s in spec.schemes if s.rank == floor_rank), None)
            floor_name = matched_scheme if matched_scheme is not None else f"rank>={floor_rank}"

    if policy.require_replay_protection is False and base_require_replay:
        if policy.on_floor_downgrade == "raise":
            raise FloorDowngradeError(
                f"{spec.name}: cannot disable require_replay_protection "
                "on a replay-protected provider"
            )
        notes.append("require_replay_protection=False clamped to True")
    elif policy.require_replay_protection is True:
        require_replay = True

    replay_window = (
        policy.replay_window_seconds
        if policy.replay_window_seconds is not None
        else base_replay_window
    )
    future_skew = (
        policy.future_skew_seconds
        if policy.future_skew_seconds is not None
        else base_future_skew
    )

    return _ResolvedPolicy(
        floor_name=floor_name,
        floor_rank=floor_rank,
        require_replay_protection=require_replay,
        replay_window_seconds=replay_window,
        future_skew_seconds=future_skew,
        clamped_notes=tuple(notes),
    )


def _normalize_secrets(secrets: str | Sequence[str]) -> tuple[str, ...]:
    if isinstance(secrets, str):
        raw_items: Sequence[str] = (secrets,)
    else:
        raw_items = secrets
    return tuple(item for item in raw_items if isinstance(item, str) and item.strip() != "")


def _validate_timestamp(
    spec: ProviderSpec,
    scheme: SchemeSpec,
    presented: Presented,
    resolved: _ResolvedPolicy,
    now: float,
) -> tuple[Reason, str] | None:
    if not scheme.binds_timestamp:
        return None
    if not presented.timestamp:
        return Reason.MISSING_TIMESTAMP, "required timestamp is missing"

    if presented.timestamp_unit is not None and presented.timestamp_unit != scheme.timestamp_unit:
        return (
            Reason.TIMESTAMP_UNIT_MISMATCH,
            f"presented timestamp unit {presented.timestamp_unit!r} does not match "
            f"scheme unit {scheme.timestamp_unit!r}",
        )

    try:
        raw_value = float(presented.timestamp)
    except (TypeError, ValueError):
        return Reason.INVALID_TIMESTAMP, "timestamp is not a valid finite number"

    if not math.isfinite(raw_value):
        return Reason.INVALID_TIMESTAMP, "timestamp must be finite"

    seconds = raw_value / 1000.0 if scheme.timestamp_unit == "ms" else raw_value
    replay_window = (
        resolved.replay_window_seconds
        if resolved.replay_window_seconds is not None
        else (
            scheme.replay_window_seconds
            if scheme.replay_window_seconds is not None
            else spec.replay_window_seconds
        )
    )
    future_skew = (
        resolved.future_skew_seconds
        if resolved.future_skew_seconds is not None
        else (
            spec.future_skew_seconds if spec.future_skew_seconds is not None else replay_window
        )
    )

    age_seconds = now - seconds
    if age_seconds > replay_window or -age_seconds > future_skew:
        if now >= _MIN_REAL_EPOCH_SECONDS and raw_value > 0:
            swapped_seconds = raw_value if scheme.timestamp_unit == "ms" else raw_value / 1000.0
            if abs(now - swapped_seconds) <= _UNIT_MISMATCH_HORIZON_SECONDS:
                expected_unit = scheme.timestamp_unit
                actual_unit = "s" if expected_unit == "ms" else "ms"
                return (
                    Reason.TIMESTAMP_UNIT_MISMATCH,
                    f"timestamp magnitude matches {actual_unit!r}, expected {expected_unit!r}",
                )
        if age_seconds > replay_window:
            return Reason.STALE_TIMESTAMP, f"timestamp exceeds replay window of {replay_window}s"
        return Reason.FUTURE_TIMESTAMP, f"timestamp exceeds future skew limit of {future_skew}s"

    return None


class WebhookFloorVerifier:
    """Multi-scheme webhook verifier enforcing highest-ranked evaluation and monotonic floors."""

    def __init__(
        self,
        *,
        include_builtins: bool = True,
        providers: Iterable[ProviderSpec] = (),
        policies: Mapping[str, FloorPolicy] | None = None,
    ) -> None:
        self._providers: dict[str, ProviderSpec] = {}
        self._policies: dict[str, FloorPolicy] = {}

        if include_builtins:
            for spec in BUILTIN_PROVIDERS.values():
                self._providers[spec.name] = spec

        for spec in providers:
            self.register_provider(spec)

        if policies is not None:
            for provider_name, policy in policies.items():
                self.set_policy(provider_name, policy)

    def register_provider(self, spec: ProviderSpec) -> None:
        """Register or replace a provider specification on this verifier instance."""
        self._providers[spec.name] = spec
        existing_policy = self._policies.get(spec.name)
        if existing_policy is not None:
            _resolve_policy(spec, existing_policy)

    def set_policy(self, provider: str, policy: FloorPolicy) -> None:
        """Attach a monotonically validated runtime policy for a registered provider."""
        spec = self._providers.get(provider)
        if spec is None:
            raise WebhookConfigError(f"unknown provider: {provider!r}")
        _resolve_policy(spec, policy)
        self._policies[provider] = policy

    def get_provider(self, provider: str) -> ProviderSpec | None:
        """Return the registered ProviderSpec for provider, or None."""
        return self._providers.get(provider)

    def list_providers(self) -> tuple[ProviderSpec, ...]:
        """Return all registered ProviderSpecs sorted by name."""
        return tuple(self._providers[name] for name in sorted(self._providers))

    def verify(
        self,
        provider: str,
        request: WebhookRequest,
        secrets: str | Sequence[str],
        *,
        policy: FloorPolicy | None = None,
        now: float | None = None,
    ) -> AuthDecision:
        """Verify request for provider using only its highest-ranked presented scheme."""
        spec = self._providers.get(provider)
        if spec is None:
            return AuthDecision(
                ok=False,
                reason=Reason.UNKNOWN_PROVIDER,
                provider=provider,
                detail=f"provider {provider!r} is not registered",
            )
        base_policy = self._policies.get(provider)
        if base_policy is not None and policy is not None:
            resolved_base = _resolve_policy(spec, base_policy)
            resolved = _resolve_policy(spec, policy, baseline=resolved_base)
            return self._verify_resolved(spec, request, secrets, resolved=resolved, now=now)
        effective_policy = policy if policy is not None else base_policy
        return self.verify_spec(spec, request, secrets, policy=effective_policy, now=now)

    def verify_spec(
        self,
        spec: ProviderSpec,
        request: WebhookRequest,
        secrets: str | Sequence[str],
        *,
        policy: FloorPolicy | None = None,
        now: float | None = None,
    ) -> AuthDecision:
        """Verify request directly against spec without touching verifier registrations."""
        resolved = _resolve_policy(spec, policy)
        return self._verify_resolved(spec, request, secrets, resolved=resolved, now=now)

    def _verify_resolved(
        self,
        spec: ProviderSpec,
        request: WebhookRequest,
        secrets: str | Sequence[str],
        *,
        resolved: _ResolvedPolicy,
        now: float | None = None,
    ) -> AuthDecision:
        current_time = time.time() if now is None else float(now)

        selected_scheme: SchemeSpec | None = None
        presented: Presented | None = None

        for scheme in spec.ranked_schemes:
            try:
                candidate = scheme.build(request)
            except Exception as exc:
                return AuthDecision(
                    ok=False,
                    reason=Reason.CANONICAL_BUILD_FAILED,
                    provider=spec.name,
                    scheme=scheme.name,
                    scheme_rank=scheme.rank,
                    floor=resolved.floor_name,
                    floor_rank=resolved.floor_rank,
                    detail=f"scheme {scheme.name!r} canonical build failed: {type(exc).__name__}",
                )
            if candidate is not None:
                selected_scheme = scheme
                presented = candidate
                break

        if selected_scheme is None or presented is None:
            return AuthDecision(
                ok=False,
                reason=Reason.NO_SIGNATURE_PRESENTED,
                provider=spec.name,
                floor=resolved.floor_name,
                floor_rank=resolved.floor_rank,
                detail="no recognized signature scheme presented on request",
            )

        if selected_scheme.rank < resolved.floor_rank:
            detail = (
                f"scheme {selected_scheme.name!r} (rank {selected_scheme.rank}) is below "
                f"floor {resolved.floor_name!r} (rank {resolved.floor_rank})"
            )
            if resolved.clamped_notes:
                detail = f"{detail}; {'; '.join(resolved.clamped_notes)}"
            return AuthDecision(
                ok=False,
                reason=Reason.BELOW_SCHEME_FLOOR,
                provider=spec.name,
                scheme=selected_scheme.name,
                scheme_rank=selected_scheme.rank,
                floor=resolved.floor_name,
                floor_rank=resolved.floor_rank,
                detail=detail,
            )

        if not selected_scheme.binds_timestamp and resolved.require_replay_protection:
            return AuthDecision(
                ok=False,
                reason=Reason.NO_REPLAY_PROTECTION,
                provider=spec.name,
                scheme=selected_scheme.name,
                scheme_rank=selected_scheme.rank,
                floor=resolved.floor_name,
                floor_rank=resolved.floor_rank,
                detail=(
                    f"scheme {selected_scheme.name!r} binds no timestamp while "
                    "require_replay_protection is enabled"
                ),
            )

        valid_secrets = _normalize_secrets(secrets)
        if not valid_secrets:
            return AuthDecision(
                ok=False,
                reason=Reason.MISSING_SECRET,
                provider=spec.name,
                scheme=selected_scheme.name,
                scheme_rank=selected_scheme.rank,
                floor=resolved.floor_name,
                floor_rank=resolved.floor_rank,
                detail="no non-empty verification secret configured",
            )

        ts_error = _validate_timestamp(spec, selected_scheme, presented, resolved, current_time)
        if ts_error is not None:
            reason, detail = ts_error
            return AuthDecision(
                ok=False,
                reason=reason,
                provider=spec.name,
                scheme=selected_scheme.name,
                scheme_rank=selected_scheme.rank,
                floor=resolved.floor_name,
                floor_rank=resolved.floor_rank,
                detail=detail,
            )

        encoded_candidates: list[bytes] = []
        for raw_candidate in presented.candidate_signatures:
            try:
                encoded_candidates.append(raw_candidate.encode("ascii"))
            except UnicodeEncodeError:
                return AuthDecision(
                    ok=False,
                    reason=Reason.NON_ASCII_SIGNATURE,
                    provider=spec.name,
                    scheme=selected_scheme.name,
                    scheme_rank=selected_scheme.rank,
                    floor=resolved.floor_name,
                    floor_rank=resolved.floor_rank,
                    detail="presented signature contains non-ASCII characters",
                )

        matched_secret_index: int | None = None
        for secret_idx, secret in enumerate(valid_secrets):
            expected_str = _compute_digest(selected_scheme.digest, secret, presented.canonical)
            try:
                expected_bytes = expected_str.encode("ascii")
            except UnicodeEncodeError:
                expected_bytes = expected_str.encode("utf-8")
            for candidate_bytes in encoded_candidates:
                if hmac.compare_digest(expected_bytes, candidate_bytes):
                    if matched_secret_index is None:
                        matched_secret_index = secret_idx

        if matched_secret_index is None:
            return AuthDecision(
                ok=False,
                reason=Reason.SIGNATURE_MISMATCH,
                provider=spec.name,
                scheme=selected_scheme.name,
                scheme_rank=selected_scheme.rank,
                floor=resolved.floor_name,
                floor_rank=resolved.floor_rank,
                detail=f"signature mismatch for scheme {selected_scheme.name!r}",
            )

        return AuthDecision(
            ok=True,
            reason=Reason.OK,
            provider=spec.name,
            scheme=selected_scheme.name,
            scheme_rank=selected_scheme.rank,
            floor=resolved.floor_name,
            floor_rank=resolved.floor_rank,
            replay_protected=selected_scheme.binds_timestamp,
            matched_secret_index=matched_secret_index,
        )
