"""Domain models, enumerations, and exceptions for webhook-floor-auth."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Literal

DEFAULT_REPLAY_WINDOW_SECONDS = 300

TimestampUnit = Literal["s", "ms"]
FloorDowngradeMode = Literal["raise", "clamp"]


class WebhookAuthError(Exception):
    """Base error for webhook-floor-auth configuration and policy failures."""


class WebhookConfigError(WebhookAuthError, ValueError):
    """Raised when a provider, scheme, or policy specification is invalid."""


class FloorDowngradeError(WebhookAuthError, ValueError):
    """Raised when runtime policy attempts to weaken a provider security floor."""


class Digest(StrEnum):
    """Cryptographic construction turning (secret, canonical) into a wire signature."""

    HMAC_SHA256_HEX = "hmac_sha256_hex"
    HMAC_SHA256_BASE64 = "hmac_sha256_base64"
    HMAC_SHA1_HEX = "hmac_sha1_hex"
    SHA256_HEX = "sha256_hex"
    SHARED_SECRET = "shared_secret"


class Reason(StrEnum):
    """Structured diagnostic reason for an authentication decision."""

    OK = "ok"
    UNKNOWN_PROVIDER = "unknown_provider"
    NO_SIGNATURE_PRESENTED = "no_signature_presented"
    BELOW_SCHEME_FLOOR = "below_scheme_floor"
    MISSING_SECRET = "missing_secret"
    MISSING_TIMESTAMP = "missing_timestamp"
    INVALID_TIMESTAMP = "invalid_timestamp"
    TIMESTAMP_UNIT_MISMATCH = "timestamp_unit_mismatch"
    STALE_TIMESTAMP = "stale_timestamp"
    FUTURE_TIMESTAMP = "future_timestamp"
    NO_REPLAY_PROTECTION = "no_replay_protection"
    CANONICAL_BUILD_FAILED = "canonical_build_failed"
    NON_ASCII_SIGNATURE = "non_ascii_signature"
    SIGNATURE_MISMATCH = "signature_mismatch"


@dataclass(frozen=True)
class WebhookRequest:
    """Framework-agnostic representation of an incoming HTTP webhook request."""

    method: str = "POST"
    url: str = ""
    headers: Mapping[str, str] = field(default_factory=dict)
    body: bytes = b""
    parsed_body: Mapping[str, Any] | None = None
    _lower_headers: dict[str, str] = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        if not isinstance(self.body, bytes):
            raise TypeError("WebhookRequest.body must be bytes")
        normalized_headers = {str(k).lower(): str(v) for k, v in self.headers.items()}
        object.__setattr__(self, "_lower_headers", normalized_headers)

    def header(self, name: str) -> str | None:
        """Return a header value using case-insensitive lookup."""
        return self._lower_headers.get(name.lower())

    @classmethod
    def from_text(
        cls,
        body: str,
        *,
        method: str = "POST",
        url: str = "",
        headers: Mapping[str, str] | None = None,
        parsed_body: Mapping[str, Any] | None = None,
    ) -> WebhookRequest:
        """Build a WebhookRequest by UTF-8 encoding text body input."""
        return cls(
            method=method,
            url=url,
            headers=dict(headers) if headers is not None else {},
            body=body.encode("utf-8"),
            parsed_body=parsed_body,
        )


@dataclass(frozen=True)
class Presented:
    """Signature material extracted from a request for one scheme."""

    signature: str
    canonical: bytes
    timestamp: str | None = None
    timestamp_unit: TimestampUnit | None = None
    additional_signatures: tuple[str, ...] = ()

    @property
    def candidate_signatures(self) -> tuple[str, ...]:
        """All wire signatures carried by this single scheme (primary first)."""
        return (self.signature, *self.additional_signatures)


CanonicalBuilder = Callable[[WebhookRequest], Presented | None]


@dataclass(frozen=True)
class SchemeSpec:
    """One ranked signature scheme belonging to a webhook provider."""

    name: str
    rank: int
    digest: Digest
    build: CanonicalBuilder
    timestamp_unit: TimestampUnit | None = None
    replay_window_seconds: int | None = None
    binds_method_and_uri: bool = False

    def __post_init__(self) -> None:
        if not self.name or not self.name.strip():
            raise WebhookConfigError("SchemeSpec.name must be non-empty")
        if self.rank < 0:
            raise WebhookConfigError(f"SchemeSpec {self.name!r}: rank must be >= 0")
        if self.timestamp_unit not in (None, "s", "ms"):
            raise WebhookConfigError(
                f"SchemeSpec {self.name!r}: timestamp_unit must be 's', 'ms', or None"
            )
        if self.replay_window_seconds is not None and self.replay_window_seconds <= 0:
            raise WebhookConfigError(
                f"SchemeSpec {self.name!r}: replay_window_seconds must be positive"
            )

    @property
    def binds_timestamp(self) -> bool:
        """True when this scheme cryptographically binds a timestamp."""
        return self.timestamp_unit is not None


@dataclass(frozen=True)
class ProviderSpec:
    """Immutable multi-scheme specification and security floor for one provider."""

    name: str
    schemes: tuple[SchemeSpec, ...]
    default_floor: str
    replay_window_seconds: int = DEFAULT_REPLAY_WINDOW_SECONDS
    future_skew_seconds: int | None = None
    require_replay_protection: bool = False

    def __post_init__(self) -> None:
        if not self.name or not self.name.strip():
            raise WebhookConfigError("ProviderSpec.name must be non-empty")
        if not self.schemes:
            raise WebhookConfigError(f"{self.name}: at least one scheme is required")
        names = [scheme.name for scheme in self.schemes]
        if len(set(names)) != len(names):
            raise WebhookConfigError(f"{self.name}: scheme names must be unique")
        ranks = [scheme.rank for scheme in self.schemes]
        if len(set(ranks)) != len(ranks):
            raise WebhookConfigError(f"{self.name}: scheme ranks must be unique")
        if self.default_floor not in names:
            raise WebhookConfigError(
                f"{self.name}: default_floor {self.default_floor!r} is not in {sorted(names)}"
            )
        if self.replay_window_seconds <= 0:
            raise WebhookConfigError(f"{self.name}: replay_window_seconds must be positive")
        if self.future_skew_seconds is not None and self.future_skew_seconds < 0:
            raise WebhookConfigError(f"{self.name}: future_skew_seconds must be >= 0")

    @property
    def default_floor_spec(self) -> SchemeSpec:
        """SchemeSpec designated as the immutable minimum security floor."""
        for scheme in self.schemes:
            if scheme.name == self.default_floor:
                return scheme
        raise WebhookConfigError(f"{self.name}: unknown default_floor {self.default_floor!r}")

    @property
    def ranked_schemes(self) -> tuple[SchemeSpec, ...]:
        """Schemes ordered strictly from strongest (highest rank) to weakest."""
        return tuple(sorted(self.schemes, key=lambda item: -item.rank))

    def scheme_by_name(self, name: str) -> SchemeSpec | None:
        """Return the SchemeSpec matching name, or None."""
        for scheme in self.schemes:
            if scheme.name == name:
                return scheme
        return None


@dataclass(frozen=True)
class FloorPolicy:
    """Monotonic runtime policy that may tighten, never weaken, a provider floor."""

    min_scheme: str | None = None
    min_rank: int | None = None
    require_replay_protection: bool | None = None
    replay_window_seconds: int | None = None
    future_skew_seconds: int | None = None
    on_floor_downgrade: FloorDowngradeMode = "raise"

    def __post_init__(self) -> None:
        if self.on_floor_downgrade not in ("raise", "clamp"):
            raise WebhookConfigError("FloorPolicy.on_floor_downgrade must be 'raise' or 'clamp'")
        if self.replay_window_seconds is not None and self.replay_window_seconds <= 0:
            raise WebhookConfigError("FloorPolicy.replay_window_seconds must be positive")
        if self.future_skew_seconds is not None and self.future_skew_seconds < 0:
            raise WebhookConfigError("FloorPolicy.future_skew_seconds must be >= 0")


@dataclass(frozen=True)
class AuthDecision:
    """Structured result of verifying a webhook request. Never holds secrets."""

    ok: bool
    reason: Reason
    provider: str
    scheme: str | None = None
    scheme_rank: int | None = None
    floor: str | None = None
    floor_rank: int | None = None
    replay_protected: bool = False
    matched_secret_index: int | None = None
    detail: str = ""

    def __bool__(self) -> bool:
        return self.ok

    def to_dict(self) -> dict[str, Any]:
        """Serialize the decision to JSON-safe primitive fields."""
        return {
            "ok": self.ok,
            "reason": self.reason.value,
            "provider": self.provider,
            "scheme": self.scheme,
            "scheme_rank": self.scheme_rank,
            "floor": self.floor,
            "floor_rank": self.floor_rank,
            "replay_protected": self.replay_protected,
            "matched_secret_index": self.matched_secret_index,
            "detail": self.detail,
        }
