"""Built-in webhook provider specifications, canonical builders, and signing helpers."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
from collections.abc import Mapping
from typing import Any
from urllib.parse import parse_qs

from webhook_floor_auth.models import (
    DEFAULT_REPLAY_WINDOW_SECONDS,
    CanonicalBuilder,
    Digest,
    Presented,
    ProviderSpec,
    SchemeSpec,
    TimestampUnit,
    WebhookRequest,
)

_HUBSPOT_URI_DECODE_MAP: dict[str, str] = {
    "%3A": ":",
    "%2F": "/",
    "%3F": "?",
    "%40": "@",
    "%21": "!",
    "%24": "$",
    "%27": "'",
    "%28": "(",
    "%29": ")",
    "%2A": "*",
    "%2C": ",",
    "%3B": ";",
}

_HUBSPOT_URI_DECODE_RE = re.compile(
    r"%(?:3A|2F|3F|40|21|24|27|28|29|2A|2C|3B)",
    flags=re.IGNORECASE,
)


def decode_hubspot_v3_uri(url: str) -> str:
    """Decode the URL characters specified by HubSpot v3 signature rules."""
    return _HUBSPOT_URI_DECODE_RE.sub(
        lambda match: _HUBSPOT_URI_DECODE_MAP[match.group(0).upper()],
        url,
    )


def _strip_optional(value: str | None) -> str | None:
    if value is None:
        return None
    stripped = value.strip()
    return stripped or None


def _build_hubspot_v3(request: WebhookRequest) -> Presented | None:
    signature = request.header("X-HubSpot-Signature-v3")
    if signature is None:
        return None
    timestamp = _strip_optional(request.header("X-HubSpot-Request-Timestamp"))
    decoded_url = decode_hubspot_v3_uri(request.url)
    ts_bytes = timestamp.encode("utf-8") if timestamp is not None else b""
    canonical = f"{request.method.upper()}{decoded_url}".encode() + request.body + ts_bytes
    return Presented(
        signature=signature.strip(),
        canonical=canonical,
        timestamp=timestamp,
        timestamp_unit="ms",
    )


def _build_hubspot_v2(request: WebhookRequest) -> Presented | None:
    explicit_v2 = request.header("X-HubSpot-Signature-v2")
    version = (_strip_optional(request.header("X-HubSpot-Signature-Version")) or "").lower()
    if explicit_v2 is not None:
        signature = explicit_v2.strip()
    elif version == "v2":
        raw_sig = request.header("X-HubSpot-Signature")
        if raw_sig is None:
            return None
        signature = raw_sig.strip()
    else:
        return None
    canonical = f"{request.method.upper()}{request.url}".encode() + request.body
    return Presented(signature=signature, canonical=canonical)


def _build_hubspot_v1(request: WebhookRequest) -> Presented | None:
    version = (_strip_optional(request.header("X-HubSpot-Signature-Version")) or "").lower()
    if version and version != "v1":
        return None
    raw_sig = request.header("X-HubSpot-Signature")
    if raw_sig is None:
        return None
    return Presented(signature=raw_sig.strip(), canonical=request.body)


def _build_slack_v0(request: WebhookRequest) -> Presented | None:
    raw_sig = request.header("X-Slack-Signature")
    if raw_sig is None:
        return None
    sig_text = raw_sig.strip()
    signature = sig_text[3:] if sig_text.startswith("v0=") else sig_text
    timestamp = _strip_optional(request.header("X-Slack-Request-Timestamp"))
    ts_bytes = timestamp.encode("utf-8") if timestamp is not None else b""
    canonical = b"v0:" + ts_bytes + b":" + request.body
    return Presented(
        signature=signature,
        canonical=canonical,
        timestamp=timestamp,
        timestamp_unit="s",
    )


def _parse_stripe_signature_header(raw: str) -> tuple[str | None, list[str], list[str]]:
    timestamp: str | None = None
    v1_sigs: list[str] = []
    v0_sigs: list[str] = []
    parsed_any = False

    for part in raw.split(","):
        item = part.strip()
        if not item:
            continue
        if "=" not in item:
            raise ValueError("malformed Stripe-Signature component without '='")
        key, value = item.split("=", 1)
        key = key.strip()
        value = value.strip()
        if not key:
            raise ValueError("malformed Stripe-Signature component with empty key")
        parsed_any = True
        if key == "t":
            if timestamp is not None and timestamp != value:
                raise ValueError("conflicting timestamps in Stripe-Signature header")
            timestamp = value or None
        elif key == "v1":
            v1_sigs.append(value)
        elif key == "v0":
            v0_sigs.append(value)

    if not parsed_any:
        raise ValueError("empty Stripe-Signature header")
    return timestamp, v1_sigs, v0_sigs


def _build_stripe_v1(request: WebhookRequest) -> Presented | None:
    raw_header = request.header("Stripe-Signature")
    if raw_header is None:
        return None
    timestamp, v1_sigs, v0_sigs = _parse_stripe_signature_header(raw_header)
    if v1_sigs:
        canonical = (
            timestamp.encode("utf-8") + b"." + request.body if timestamp is not None else b""
        )
        return Presented(
            signature=v1_sigs[0],
            additional_signatures=tuple(v1_sigs[1:]),
            canonical=canonical,
            timestamp=timestamp,
            timestamp_unit="s",
        )
    if v0_sigs:
        return None
    raise ValueError("Stripe-Signature header contains no v1 or v0 signature")


def _build_stripe_v0(request: WebhookRequest) -> Presented | None:
    raw_header = request.header("Stripe-Signature")
    if raw_header is None:
        return None
    timestamp, v1_sigs, v0_sigs = _parse_stripe_signature_header(raw_header)
    if v1_sigs or not v0_sigs:
        return None
    canonical = timestamp.encode("utf-8") + b"." + request.body if timestamp is not None else b""
    return Presented(
        signature=v0_sigs[0],
        additional_signatures=tuple(v0_sigs[1:]),
        canonical=canonical,
        timestamp=timestamp,
        timestamp_unit="s",
    )


def _extract_mailgun_fields(
    request: WebhookRequest,
) -> tuple[str | None, str | None, str | None]:
    payload: Mapping[str, Any] | None = request.parsed_body
    if payload is None and request.body:
        stripped = request.body.lstrip()
        if stripped.startswith(b"{"):
            try:
                loaded = json.loads(request.body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                loaded = None
            if isinstance(loaded, Mapping):
                payload = loaded

    if payload is not None:
        sig_block = payload.get("signature")
        if isinstance(sig_block, Mapping):
            return (
                _coerce_scalar_str(sig_block.get("timestamp")),
                _coerce_scalar_str(sig_block.get("token")),
                _coerce_scalar_str(sig_block.get("signature")),
            )
        if "signature" in payload:
            return (
                _coerce_scalar_str(payload.get("timestamp")),
                _coerce_scalar_str(payload.get("token")),
                _coerce_scalar_str(payload.get("signature")),
            )

    if request.body and b"signature=" in request.body:
        try:
            form = parse_qs(request.body.decode("utf-8"), keep_blank_values=True)
        except UnicodeDecodeError:
            form = {}
        if "signature" in form:
            return (
                _strip_optional(form.get("timestamp", [None])[0]),
                _strip_optional(form.get("token", [None])[0]),
                _strip_optional(form.get("signature", [None])[0]),
            )

    header_sig = request.header("X-Mailgun-Signature")
    if header_sig is not None:
        return (
            _strip_optional(request.header("X-Mailgun-Timestamp")),
            _strip_optional(request.header("X-Mailgun-Token")),
            _strip_optional(header_sig),
        )

    return None, None, None


def _coerce_scalar_str(value: Any) -> str | None:
    if value is None or isinstance(value, (bool, Mapping, list, tuple)):
        return None
    return _strip_optional(str(value))


def _build_mailgun_hmac_sha256(request: WebhookRequest) -> Presented | None:
    timestamp, token, signature = _extract_mailgun_fields(request)
    if signature is None:
        return None
    if timestamp is None:
        return Presented(
            signature=signature,
            canonical=b"",
            timestamp=None,
            timestamp_unit="s",
        )
    if token is None:
        raise ValueError("Mailgun webhook signature requires a non-empty token")
    return Presented(
        signature=signature,
        canonical=f"{timestamp}{token}".encode(),
        timestamp=timestamp,
        timestamp_unit="s",
    )


def _build_github_sha256(request: WebhookRequest) -> Presented | None:
    raw_sig = request.header("X-Hub-Signature-256")
    if raw_sig is None:
        return None
    sig_text = raw_sig.strip()
    signature = sig_text[7:] if sig_text.startswith("sha256=") else sig_text
    return Presented(signature=signature, canonical=request.body)


def _build_github_sha1(request: WebhookRequest) -> Presented | None:
    raw_sig = request.header("X-Hub-Signature")
    if raw_sig is None:
        return None
    sig_text = raw_sig.strip()
    signature = sig_text[5:] if sig_text.startswith("sha1=") else sig_text
    return Presented(signature=signature, canonical=request.body)


def _make_generic_builder(
    *,
    signature_header: str,
    timestamp_header: str,
    timestamp_unit: TimestampUnit,
    binds_method_and_uri: bool,
) -> CanonicalBuilder:
    def _build(request: WebhookRequest) -> Presented | None:
        raw_sig = request.header(signature_header)
        if raw_sig is None:
            return None
        sig_text = raw_sig.strip()
        timestamp = _strip_optional(request.header(timestamp_header))
        sigs: list[str] = []

        if "," in sig_text and "=" in sig_text:
            for part in sig_text.split(","):
                item = part.strip()
                if not item:
                    continue
                if "=" not in item:
                    raise ValueError(f"malformed {signature_header} component without '='")
                key, value = item.split("=", 1)
                key = key.strip()
                value = value.strip()
                if key == "t":
                    if timestamp is not None and timestamp != value:
                        raise ValueError("conflicting timestamps between header and signature")
                    timestamp = value or None
                elif key == "v1":
                    sigs.append(value)
            if not sigs:
                raise ValueError(f"{signature_header} contains no v1 signature")
        else:
            sigs.append(sig_text[3:] if sig_text.startswith("v1=") else sig_text)

        if timestamp is None:
            canonical = b""
        elif binds_method_and_uri:
            prefix = f"{timestamp}.{request.method.upper()}.{request.url}.".encode()
            canonical = prefix + request.body
        else:
            canonical = f"{timestamp}.".encode() + request.body

        return Presented(
            signature=sigs[0],
            additional_signatures=tuple(sigs[1:]),
            canonical=canonical,
            timestamp=timestamp,
            timestamp_unit=timestamp_unit,
        )

    return _build


def make_hmac_sha256_provider(
    name: str,
    *,
    signature_header: str = "X-Webhook-Signature",
    timestamp_header: str = "X-Webhook-Timestamp",
    timestamp_unit: TimestampUnit = "s",
    replay_window_seconds: int = DEFAULT_REPLAY_WINDOW_SECONDS,
    future_skew_seconds: int | None = None,
    binds_method_and_uri: bool = True,
    scheme_name: str = "v1",
) -> ProviderSpec:
    """Create a timestamp-bound HMAC-SHA256 provider with replay protection enabled."""
    builder = _make_generic_builder(
        signature_header=signature_header,
        timestamp_header=timestamp_header,
        timestamp_unit=timestamp_unit,
        binds_method_and_uri=binds_method_and_uri,
    )
    return ProviderSpec(
        name=name,
        schemes=(
            SchemeSpec(
                name=scheme_name,
                rank=10,
                digest=Digest.HMAC_SHA256_HEX,
                build=builder,
                timestamp_unit=timestamp_unit,
                binds_method_and_uri=binds_method_and_uri,
            ),
        ),
        default_floor=scheme_name,
        replay_window_seconds=replay_window_seconds,
        future_skew_seconds=future_skew_seconds,
        require_replay_protection=True,
    )


HUBSPOT_PROVIDER = ProviderSpec(
    name="hubspot",
    schemes=(
        SchemeSpec(
            name="v1",
            rank=10,
            digest=Digest.SHA256_HEX,
            build=_build_hubspot_v1,
            timestamp_unit=None,
            binds_method_and_uri=False,
        ),
        SchemeSpec(
            name="v2",
            rank=20,
            digest=Digest.SHA256_HEX,
            build=_build_hubspot_v2,
            timestamp_unit=None,
            binds_method_and_uri=True,
        ),
        SchemeSpec(
            name="v3",
            rank=30,
            digest=Digest.HMAC_SHA256_BASE64,
            build=_build_hubspot_v3,
            timestamp_unit="ms",
            binds_method_and_uri=True,
        ),
    ),
    default_floor="v3",
    replay_window_seconds=DEFAULT_REPLAY_WINDOW_SECONDS,
    require_replay_protection=True,
)

SLACK_PROVIDER = ProviderSpec(
    name="slack",
    schemes=(
        SchemeSpec(
            name="v0",
            rank=10,
            digest=Digest.HMAC_SHA256_HEX,
            build=_build_slack_v0,
            timestamp_unit="s",
            binds_method_and_uri=False,
        ),
    ),
    default_floor="v0",
    replay_window_seconds=DEFAULT_REPLAY_WINDOW_SECONDS,
    require_replay_protection=True,
)

STRIPE_PROVIDER = ProviderSpec(
    name="stripe",
    schemes=(
        SchemeSpec(
            name="v0",
            rank=10,
            digest=Digest.HMAC_SHA256_HEX,
            build=_build_stripe_v0,
            timestamp_unit="s",
            binds_method_and_uri=False,
        ),
        SchemeSpec(
            name="v1",
            rank=20,
            digest=Digest.HMAC_SHA256_HEX,
            build=_build_stripe_v1,
            timestamp_unit="s",
            binds_method_and_uri=False,
        ),
    ),
    default_floor="v1",
    replay_window_seconds=DEFAULT_REPLAY_WINDOW_SECONDS,
    require_replay_protection=True,
)

MAILGUN_PROVIDER = ProviderSpec(
    name="mailgun",
    schemes=(
        SchemeSpec(
            name="hmac-sha256",
            rank=10,
            digest=Digest.HMAC_SHA256_HEX,
            build=_build_mailgun_hmac_sha256,
            timestamp_unit="s",
            binds_method_and_uri=False,
        ),
    ),
    default_floor="hmac-sha256",
    replay_window_seconds=DEFAULT_REPLAY_WINDOW_SECONDS,
    require_replay_protection=True,
)

GITHUB_PROVIDER = ProviderSpec(
    name="github",
    schemes=(
        SchemeSpec(
            name="sha1",
            rank=10,
            digest=Digest.HMAC_SHA1_HEX,
            build=_build_github_sha1,
            timestamp_unit=None,
            binds_method_and_uri=False,
        ),
        SchemeSpec(
            name="sha256",
            rank=20,
            digest=Digest.HMAC_SHA256_HEX,
            build=_build_github_sha256,
            timestamp_unit=None,
            binds_method_and_uri=False,
        ),
    ),
    default_floor="sha256",
    replay_window_seconds=DEFAULT_REPLAY_WINDOW_SECONDS,
    require_replay_protection=False,
)

GENERIC_PROVIDER = make_hmac_sha256_provider("generic")

BUILTIN_PROVIDERS: dict[str, ProviderSpec] = {
    provider.name: provider
    for provider in (
        HUBSPOT_PROVIDER,
        SLACK_PROVIDER,
        STRIPE_PROVIDER,
        MAILGUN_PROVIDER,
        GITHUB_PROVIDER,
        GENERIC_PROVIDER,
    )
}


def sign_hubspot_v3(
    secret: str,
    *,
    method: str,
    url: str,
    body: bytes,
    timestamp_ms: int | str,
) -> dict[str, str]:
    """Compute HubSpot v3 signature headers for an outbound request or test fixture."""
    ts = str(timestamp_ms)
    canonical = (
        f"{method.upper()}{decode_hubspot_v3_uri(url)}".encode() + body + ts.encode("utf-8")
    )
    digest = base64.b64encode(hmac.new(secret.encode("utf-8"), canonical, hashlib.sha256).digest())
    return {
        "X-HubSpot-Signature-v3": digest.decode("ascii"),
        "X-HubSpot-Request-Timestamp": ts,
    }


def sign_slack_v0(secret: str, *, body: bytes, timestamp_s: int | str) -> dict[str, str]:
    """Compute Slack v0 signature headers."""
    ts = str(timestamp_s)
    canonical = b"v0:" + ts.encode("utf-8") + b":" + body
    digest = hmac.new(secret.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
    return {
        "X-Slack-Signature": f"v0={digest}",
        "X-Slack-Request-Timestamp": ts,
    }


def sign_stripe_v1(secret: str, *, body: bytes, timestamp_s: int | str) -> dict[str, str]:
    """Compute a Stripe-Signature v1 header."""
    ts = str(timestamp_s)
    canonical = ts.encode("utf-8") + b"." + body
    digest = hmac.new(secret.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
    return {"Stripe-Signature": f"t={ts},v1={digest}"}


def sign_mailgun(secret: str, *, timestamp_s: int | str, token: str) -> dict[str, str]:
    """Compute a Mailgun JSON signature object."""
    ts = str(timestamp_s)
    digest = hmac.new(secret.encode("utf-8"), f"{ts}{token}".encode(), hashlib.sha256).hexdigest()
    return {"timestamp": ts, "token": token, "signature": digest}


def sign_github_sha256(secret: str, *, body: bytes) -> dict[str, str]:
    """Compute a GitHub X-Hub-Signature-256 header."""
    digest = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    return {"X-Hub-Signature-256": f"sha256={digest}"}


def sign_generic(
    secret: str,
    *,
    method: str,
    url: str,
    body: bytes,
    timestamp_s: int | str,
    binds_method_and_uri: bool = True,
) -> dict[str, str]:
    """Compute generic timestamp-bound HMAC-SHA256 webhook headers."""
    ts = str(timestamp_s)
    if binds_method_and_uri:
        canonical = f"{ts}.{method.upper()}.{url}.".encode() + body
    else:
        canonical = f"{ts}.".encode() + body
    digest = hmac.new(secret.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
    return {
        "X-Webhook-Signature": f"v1={digest}",
        "X-Webhook-Timestamp": ts,
    }
