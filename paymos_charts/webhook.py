"""Constant-time Paymos ``X-Webhook-Signature`` verification, RFC 9110 header validation, and deduplication.

Features:
- Strictly accepts ONLY ``X-Webhook-Signature: t={unix},v1={64-lower-hex}[,v1=...]``
- Enforces RFC 9110 header name syntax, rejects duplicate signature headers, and
  rejects legacy/aliased signature header names
- Verifies HMAC-SHA256 over ``{t}.{raw_utf8_body}`` in constant time across ALL
  ``(secret, v1)`` pairs with ZERO early exit
- Supports dual-secret rotation (primary ``secret`` + optional ``previous_secret``)
  and configurable replay tolerance (``0..86400s``) with ``1 MiB`` body cap
- Strict UTF-8 decoding, depth-bounded JSON parsing (``<= 32``), duplicate-key
  rejection, and envelope validation
- Thread-safe bounded LRU+TTL ``event_id`` deduplication store
"""

from __future__ import annotations

import email.message
import hashlib
import hmac
import json
import math
import re
import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, NoReturn, Protocol, Union

from .catalog import (
    DEFAULT_MAX_WEBHOOK_BODY_BYTES,
    DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    MAX_UNIX_TIMESTAMP,
    MAX_WEBHOOK_TOLERANCE_SECONDS,
    MIN_WEBHOOK_TOLERANCE_SECONDS,
    WEBHOOK_SIGNATURE_HEADER,
    is_webhook_event,
)
from .redactor import (
    contains_control_char,
    contains_lone_surrogate,
    redact_secrets,
    validate_webhook_secret,
)

__all__ = (
    "MAX_WEBHOOK_HEADER_LENGTH",
    "MAX_WEBHOOK_JSON_DEPTH",
    "MAX_WEBHOOK_SECRETS",
    "MAX_WEBHOOK_SIGNATURES",
    "EventDeduplicator",
    "HeaderInput",
    "ParsedWebhookHeader",
    "RawBodyInput",
    "SecretInput",
    "WebhookDeduplicationStore",
    "WebhookPayloadError",
    "WebhookVerificationError",
    "WebhookVerificationResult",
    "build_webhook_signature_header",
    "extract_webhook_signature_header",
    "is_valid_rfc9110_header_name",
    "parse_webhook_event",
    "parse_webhook_signature_header",
    "sign_webhook_payload",
    "strict_json_loads",
    "validate_webhook_envelope",
    "verify_webhook_headers",
    "verify_webhook_signature",
    "verify_webhook_signature_detailed",
)

RawBodyInput = Union[bytes, bytearray, memoryview, str]
SecretInput = Union[str, Sequence[str]]
HeaderInput = Union[Mapping[str, Any], Sequence[tuple[str, str]]]

MAX_WEBHOOK_HEADER_LENGTH = 8192
MAX_WEBHOOK_SIGNATURES = 16
MAX_WEBHOOK_SECRETS = 8
MAX_WEBHOOK_JSON_DEPTH = 32
# Fixed non-secret constant used purely for constant-time dummy HMAC work when
# no valid signing secret is configured, eliminating secret-presence/timing oracles.
_DUMMY_WEBHOOK_SECRET = b"whsec_00000000000000000000000000000000"

_NON_VISIBLE_ASCII_RE = re.compile(r"[^\x21-\x7e]")
_CANONICAL_POSITIVE_INT_RE = re.compile(r"^[1-9][0-9]*\Z", re.ASCII)
_LOWER_HEX_64_RE = re.compile(r"^[0-9a-f]{64}\Z", re.ASCII)
_RFC9110_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+\-.^_`|~]+\Z", re.ASCII)
_HEADER_VALUE_FORBIDDEN_RE = re.compile(r"[\x00-\x08\x0a-\x1f\x7f-\x9f]")

_CANONICAL_HEADER_LOWER = WEBHOOK_SIGNATURE_HEADER.lower()
_ALIAS_VENDOR = "paymos"
_FORBIDDEN_SIGNATURE_ALIASES: frozenset[str] = frozenset(
    {
        f"x-{_ALIAS_VENDOR}-signature",
        f"x-{_ALIAS_VENDOR}-webhook",
        f"x-{_ALIAS_VENDOR}-webhook-signature",
        f"{_ALIAS_VENDOR}-signature",
        "x-signature",
        "x-hub-signature",
        "x-hub-signature-256",
    }
)


class WebhookVerificationError(ValueError):
    """Raised when ``X-Webhook-Signature`` cryptographic, header, or replay verification fails."""

    def __init__(self, message: str, *, reason: str = "invalid_signature") -> None:
        super().__init__(redact_secrets(message))
        self.reason = reason


class WebhookPayloadError(ValueError):
    """Raised when a verified webhook payload fails UTF-8, JSON, or envelope validation."""

    def __init__(self, message: str, *, reason: str = "invalid_payload") -> None:
        super().__init__(redact_secrets(message))
        self.reason = reason


@dataclass(frozen=True)
class ParsedWebhookHeader:
    """Parsed Paymos ``X-Webhook-Signature`` header."""

    timestamp: int
    timestamp_str: str
    signatures: tuple[str, ...]


@dataclass(frozen=True)
class WebhookVerificationResult:
    """Structured fail-closed webhook signature verification result."""

    valid: bool
    reason: str | None = None
    message: str = ""
    timestamp: int | None = None
    matched_index: int | None = None
    matched_secret_index: int | None = None
    signature_count: int = 0
    skew_seconds: int | None = None


def is_valid_rfc9110_header_name(name: Any) -> bool:
    """Return ``True`` iff ``name`` is a valid RFC 9110 HTTP field-name token."""
    return isinstance(name, str) and bool(name) and bool(_RFC9110_HEADER_NAME_RE.fullmatch(name))


def _iter_header_pairs(headers: HeaderInput) -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    if isinstance(headers, email.message.Message):
        for raw_name, raw_val in headers.items():
            if not isinstance(raw_name, str):
                raise WebhookVerificationError(
                    "HTTP header name must be a string.",
                    reason="invalid_header_name",
                )
            if not isinstance(raw_val, str):
                raise WebhookVerificationError(
                    "HTTP header value must be a string.",
                    reason="invalid_header_value",
                )
            pairs.append((raw_name, raw_val))
        return pairs

    if isinstance(headers, Mapping):
        get_all = getattr(headers, "get_all", None) or getattr(headers, "getlist", None)
        if callable(get_all):
            seen_exact_names: set[str] = set()
            for raw_name in headers.keys():
                if not isinstance(raw_name, str):
                    raise WebhookVerificationError(
                        "HTTP header name must be a string.",
                        reason="invalid_header_name",
                    )
                if raw_name in seen_exact_names:
                    continue
                seen_exact_names.add(raw_name)
                values = get_all(raw_name)
                if values is None:
                    continue
                for val in values:
                    if not isinstance(val, str):
                        raise WebhookVerificationError(
                            "HTTP header value must be a string.",
                            reason="invalid_header_value",
                        )
                    pairs.append((raw_name, val))
            return pairs

        for raw_name, raw_val in headers.items():
            if not isinstance(raw_name, str):
                raise WebhookVerificationError(
                    "HTTP header name must be a string.",
                    reason="invalid_header_name",
                )
            if isinstance(raw_val, str):
                pairs.append((raw_name, raw_val))
            elif isinstance(raw_val, Sequence) and not isinstance(raw_val, (bytes, bytearray)):
                for item in raw_val:
                    if not isinstance(item, str):
                        raise WebhookVerificationError(
                            "HTTP header value must be a string.",
                            reason="invalid_header_value",
                        )
                    pairs.append((raw_name, item))
            else:
                raise WebhookVerificationError(
                    "HTTP header value must be a string.",
                    reason="invalid_header_value",
                )
        return pairs

    if isinstance(headers, Sequence) and not isinstance(headers, (str, bytes, bytearray)):
        for entry in headers:
            if (
                not isinstance(entry, tuple)
                or len(entry) != 2
                or not isinstance(entry[0], str)
                or not isinstance(entry[1], str)
            ):
                raise WebhookVerificationError(
                    "HTTP header pairs must be (name, value) string tuples.",
                    reason="invalid_header_name",
                )
            pairs.append((entry[0], entry[1]))
        return pairs

    raise WebhookVerificationError(
        "HTTP headers must be a mapping or sequence of (name, value) tuples.",
        reason="invalid_header_name",
    )


def extract_webhook_signature_header(headers: HeaderInput) -> str:
    """Strictly extract the single ``X-Webhook-Signature`` header with RFC 9110 validation.

    Rejects:
    - Any header name violating RFC 9110 token syntax
    - Control characters or lone surrogates in header values
    - Any aliased/legacy signature header
    - Missing or duplicate ``X-Webhook-Signature`` headers
    """
    pairs = _iter_header_pairs(headers)
    matched_values: list[str] = []

    for name, value in pairs:
        if not is_valid_rfc9110_header_name(name):
            raise WebhookVerificationError(
                "HTTP header name violates RFC 9110 token syntax.",
                reason="invalid_header_name",
            )
        if _HEADER_VALUE_FORBIDDEN_RE.search(value) or contains_lone_surrogate(value):
            raise WebhookVerificationError(
                "HTTP header value contains disallowed control characters.",
                reason="invalid_header_value",
            )
        lower_name = name.lower()
        if lower_name in _FORBIDDEN_SIGNATURE_ALIASES:
            raise WebhookVerificationError(
                f"Rejected non-canonical signature header alias; use {WEBHOOK_SIGNATURE_HEADER} only.",
                reason="forbidden_header_alias",
            )
        if lower_name == _CANONICAL_HEADER_LOWER:
            matched_values.append(value)

    if not matched_values:
        raise WebhookVerificationError(
            f"Missing {WEBHOOK_SIGNATURE_HEADER} header.",
            reason="missing_signature",
        )
    if len(matched_values) > 1:
        raise WebhookVerificationError(
            f"Duplicate {WEBHOOK_SIGNATURE_HEADER} headers are not allowed.",
            reason="duplicate_signature_header",
        )
    return matched_values[0]


def _to_required_bytes(body: Any) -> bytes | None:
    if isinstance(body, (bytes, bytearray, memoryview)):
        return bytes(body)
    if isinstance(body, str):
        if contains_lone_surrogate(body):
            return None
        try:
            return body.encode("utf-8")
        except UnicodeEncodeError:
            return None
    return None


def _normalize_webhook_secrets(
    secret: SecretInput | None,
    previous_secret: str | None = None,
) -> list[bytes] | None:
    candidates: list[Any] = []
    if secret is None:
        return None
    if isinstance(secret, str):
        candidates.append(secret)
    elif isinstance(secret, Sequence) and not isinstance(secret, (bytes, bytearray, memoryview)):
        candidates.extend(secret)
    else:
        return None

    if previous_secret is not None:
        if not isinstance(previous_secret, str):
            return None
        if previous_secret != "":
            candidates.append(previous_secret)

    if not candidates or len(candidates) > MAX_WEBHOOK_SECRETS:
        return None

    encoded: list[bytes] = []
    seen: set[bytes] = set()
    for item in candidates:
        try:
            clean = validate_webhook_secret(item)
        except ValueError:
            return None
        key_bytes = clean.encode("utf-8")
        if key_bytes not in seen:
            seen.add(key_bytes)
            encoded.append(key_bytes)
    return encoded if encoded else None


def parse_webhook_signature_header(header: str | None) -> ParsedWebhookHeader | None:
    """Strictly parse ``X-Webhook-Signature: t={unix},v1={64-lower-hex}[,v1=...]``."""
    if (
        not isinstance(header, str)
        or not header
        or len(header) > MAX_WEBHOOK_HEADER_LENGTH
        or _NON_VISIBLE_ASCII_RE.search(header)
    ):
        return None

    timestamp: int | None = None
    timestamp_str = ""
    timestamp_count = 0
    signatures: list[str] = []

    for part in header.split(","):
        if not part:
            return None
        key, sep, value = part.partition("=")
        if not sep or not key or not value or "=" in value:
            return None

        if key == "t":
            timestamp_count += 1
            if timestamp_count > 1 or not _CANONICAL_POSITIVE_INT_RE.fullmatch(value):
                return None
            if len(value) > 12:
                return None
            parsed_ts = int(value)
            if parsed_ts <= 0 or parsed_ts > MAX_UNIX_TIMESTAMP:
                return None
            timestamp = parsed_ts
            timestamp_str = value
        elif key == "v1":
            if not _LOWER_HEX_64_RE.fullmatch(value) or len(signatures) >= MAX_WEBHOOK_SIGNATURES:
                return None
            signatures.append(value)
        else:
            return None

    if timestamp is None or timestamp_count != 1 or not signatures:
        return None

    return ParsedWebhookHeader(
        timestamp=timestamp,
        timestamp_str=timestamp_str,
        signatures=tuple(signatures),
    )


def sign_webhook_payload(secret: str, timestamp: int, raw_body: RawBodyInput) -> str:
    """Compute lowercase 64-char hex HMAC-SHA256 webhook signature over ``{t}.{raw_body}``."""
    clean_secret = validate_webhook_secret(secret)
    if (
        isinstance(timestamp, bool)
        or not isinstance(timestamp, int)
        or timestamp <= 0
        or timestamp > MAX_UNIX_TIMESTAMP
    ):
        raise ValueError(f"Webhook timestamp must be an integer between 1 and {MAX_UNIX_TIMESTAMP}.")
    raw_bytes = _to_required_bytes(raw_body)
    if raw_bytes is None:
        raise ValueError("Webhook raw_body must be bytes or valid UTF-8 string.")
    payload = f"{timestamp}.".encode("ascii") + raw_bytes
    return hmac.new(clean_secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()


def build_webhook_signature_header(
    secret: str,
    timestamp: int,
    raw_body: RawBodyInput,
    *,
    secondary_secret: str | None = None,
) -> str:
    """Build a canonical ``X-Webhook-Signature`` header with optional dual-``v1`` rotation."""
    primary = sign_webhook_payload(secret, timestamp, raw_body)
    parts = [f"t={timestamp}", f"v1={primary}"]
    if secondary_secret is not None and secondary_secret != "":
        secondary = sign_webhook_payload(secondary_secret, timestamp, raw_body)
        parts.append(f"v1={secondary}")
    return ",".join(parts)


def verify_webhook_signature_detailed(
    raw_body: RawBodyInput,
    signature_header: str | None,
    secret: SecretInput | None,
    *,
    previous_secret: str | None = None,
    tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    now_seconds: int | None = None,
    max_body_bytes: int = DEFAULT_MAX_WEBHOOK_BODY_BYTES,
) -> WebhookVerificationResult:
    """Verify ``X-Webhook-Signature`` in constant time across ALL ``(secret, v1)`` pairs."""
    if isinstance(max_body_bytes, bool) or not isinstance(max_body_bytes, int) or max_body_bytes < 1:
        return WebhookVerificationResult(
            valid=False,
            reason="invalid_max_body_bytes",
            message="max_body_bytes must be a positive integer.",
        )

    raw_bytes = _to_required_bytes(raw_body)
    if raw_bytes is None:
        return WebhookVerificationResult(
            valid=False,
            reason="invalid_body",
            message="Webhook body must be bytes or valid UTF-8 string.",
        )
    if len(raw_bytes) > max_body_bytes:
        return WebhookVerificationResult(
            valid=False,
            reason="payload_too_large",
            message=f"Webhook payload exceeds maximum allowed size of {max_body_bytes} bytes.",
        )

    if (
        isinstance(tolerance_seconds, bool)
        or not isinstance(tolerance_seconds, int)
        or tolerance_seconds < MIN_WEBHOOK_TOLERANCE_SECONDS
        or tolerance_seconds > MAX_WEBHOOK_TOLERANCE_SECONDS
    ):
        return WebhookVerificationResult(
            valid=False,
            reason="invalid_tolerance",
            message=(
                f"Webhook tolerance must be an integer between "
                f"{MIN_WEBHOOK_TOLERANCE_SECONDS} and {MAX_WEBHOOK_TOLERANCE_SECONDS} seconds."
            ),
        )

    if now_seconds is None:
        current = int(time.time())
    else:
        if (
            isinstance(now_seconds, bool)
            or not isinstance(now_seconds, int)
            or now_seconds <= 0
            or now_seconds > MAX_UNIX_TIMESTAMP
        ):
            return WebhookVerificationResult(
                valid=False,
                reason="invalid_timestamp",
                message="Reference Unix timestamp must be a positive integer.",
            )
        current = now_seconds

    if not isinstance(signature_header, str) or not signature_header:
        return WebhookVerificationResult(
            valid=False,
            reason="missing_signature",
            message=f"Missing {WEBHOOK_SIGNATURE_HEADER} header.",
        )

    parsed = parse_webhook_signature_header(signature_header)
    if parsed is None:
        return WebhookVerificationResult(
            valid=False,
            reason="malformed_header",
            message=f"Malformed {WEBHOOK_SIGNATURE_HEADER} header.",
        )

    skew = abs(current - parsed.timestamp)
    if skew > tolerance_seconds:
        return WebhookVerificationResult(
            valid=False,
            reason="timestamp_skew",
            message="Webhook timestamp is outside the allowed replay tolerance window.",
            timestamp=parsed.timestamp,
            signature_count=len(parsed.signatures),
            skew_seconds=skew,
        )

    secret_bytes_list = _normalize_webhook_secrets(secret, previous_secret=previous_secret)
    has_valid_secrets = secret_bytes_list is not None
    eval_secrets = secret_bytes_list if has_valid_secrets else [_DUMMY_WEBHOOK_SECRET]

    signed_payload = parsed.timestamp_str.encode("ascii") + b"." + raw_bytes
    expected_digests = [
        hmac.new(key_bytes, signed_payload, hashlib.sha256).digest()
        for key_bytes in eval_secrets
    ]
    candidate_digests = [bytes.fromhex(sig_hex) for sig_hex in parsed.signatures]

    # Constant-time comparison across ALL (secret, v1) pairs with zero early exit
    # (runs identical dummy HMAC + compare_digest work when secrets are missing/invalid).
    matched = 0
    matched_index: int | None = None
    matched_secret_index: int | None = None
    for secret_idx, expected_digest in enumerate(expected_digests):
        for sig_idx, candidate_digest in enumerate(candidate_digests):
            if hmac.compare_digest(candidate_digest, expected_digest):
                matched |= 1
                if matched_index is None:
                    matched_index = sig_idx
                    matched_secret_index = secret_idx

    if has_valid_secrets and matched == 1 and matched_index is not None:
        return WebhookVerificationResult(
            valid=True,
            timestamp=parsed.timestamp,
            matched_index=matched_index,
            matched_secret_index=matched_secret_index,
            signature_count=len(parsed.signatures),
            skew_seconds=skew,
        )

    return WebhookVerificationResult(
        valid=False,
        reason="signature_mismatch",
        message="Webhook signature did not match payload.",
        timestamp=parsed.timestamp,
        signature_count=len(parsed.signatures),
        skew_seconds=skew,
    )


def verify_webhook_headers(
    raw_body: RawBodyInput,
    headers: HeaderInput,
    secret: SecretInput | None,
    *,
    previous_secret: str | None = None,
    tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    now_seconds: int | None = None,
    max_body_bytes: int = DEFAULT_MAX_WEBHOOK_BODY_BYTES,
) -> WebhookVerificationResult:
    """Validate RFC 9110 webhook headers (rejecting aliases/duplicates), then verify signature."""
    try:
        sig_header = extract_webhook_signature_header(headers)
    except WebhookVerificationError as exc:
        return WebhookVerificationResult(
            valid=False,
            reason=exc.reason,
            message=str(exc),
        )
    return verify_webhook_signature_detailed(
        raw_body,
        sig_header,
        secret,
        previous_secret=previous_secret,
        tolerance_seconds=tolerance_seconds,
        now_seconds=now_seconds,
        max_body_bytes=max_body_bytes,
    )


def verify_webhook_signature(
    raw_body: RawBodyInput,
    signature_header: str | None,
    secret: SecretInput | None,
    *,
    previous_secret: str | None = None,
    tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    now_seconds: int | None = None,
    max_body_bytes: int = DEFAULT_MAX_WEBHOOK_BODY_BYTES,
) -> bool:
    """Return ``True`` iff ``X-Webhook-Signature`` verifies in constant time."""
    return verify_webhook_signature_detailed(
        raw_body,
        signature_header,
        secret,
        previous_secret=previous_secret,
        tolerance_seconds=tolerance_seconds,
        now_seconds=now_seconds,
        max_body_bytes=max_body_bytes,
    ).valid


def _reject_json_constant(token: str) -> NoReturn:
    raise ValueError(f"Non-standard JSON constant not allowed: {token}")


def _check_json_depth(text: str, max_depth: int) -> None:
    depth = 0
    in_string = False
    escaped = False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
        else:
            if ch == '"':
                in_string = True
            elif ch in ("{", "["):
                depth += 1
                if depth > max_depth:
                    raise ValueError("JSON nesting depth exceeded.")
            elif ch in ("}", "]"):
                if depth > 0:
                    depth -= 1


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, val in pairs:
        if key in obj:
            raise ValueError("Duplicate JSON object key.")
        obj[key] = val
    return obj


def strict_json_loads(text: str, *, max_depth: int = MAX_WEBHOOK_JSON_DEPTH) -> Any:
    """Parse strict RFC 8259 JSON rejecting duplicate keys, NaN/Infinity, surrogates, and excess depth."""
    if not isinstance(text, str) or contains_lone_surrogate(text):
        raise ValueError("Invalid JSON text.")
    _check_json_depth(text, max_depth)
    parsed = json.loads(
        text,
        object_pairs_hook=_reject_duplicate_json_keys,
        parse_constant=_reject_json_constant,
    )
    stack: list[tuple[Any, int]] = [(parsed, 0)]
    while stack:
        node, depth = stack.pop()
        if isinstance(node, str):
            if contains_lone_surrogate(node):
                raise ValueError("Lone UTF-16 surrogate in JSON string.")
        elif isinstance(node, dict):
            next_depth = depth + 1
            if next_depth > max_depth:
                raise ValueError("JSON nesting depth exceeded.")
            for k, v in node.items():
                if isinstance(k, str) and contains_lone_surrogate(k):
                    raise ValueError("Lone UTF-16 surrogate in JSON key.")
                stack.append((v, next_depth))
        elif isinstance(node, list):
            next_depth = depth + 1
            if next_depth > max_depth:
                raise ValueError("JSON nesting depth exceeded.")
            for item in node:
                stack.append((item, next_depth))
    return parsed


def validate_webhook_envelope(
    parsed: Any,
    *,
    require_known_event_type: bool = False,
) -> dict[str, Any]:
    """Validate canonical Paymos webhook event envelope fields."""
    if not isinstance(parsed, dict):
        raise WebhookPayloadError("Webhook payload must be a JSON object.", reason="invalid_payload")

    event_id = parsed.get("event_id")
    event_type = parsed.get("event_type")
    version = parsed.get("version")
    occurred_at = parsed.get("occurred_at")
    data = parsed.get("data")

    if (
        not isinstance(event_id, str)
        or not event_id.strip()
        or len(event_id) > 256
        or contains_control_char(event_id)
    ):
        raise WebhookPayloadError("Webhook event_id must be a non-empty string without controls.")
    if (
        not isinstance(event_type, str)
        or not event_type.strip()
        or len(event_type) > 128
        or contains_control_char(event_type)
    ):
        raise WebhookPayloadError("Webhook event_type must be a non-empty string without controls.")
    if require_known_event_type and not is_webhook_event(event_type):
        raise WebhookPayloadError("Unsupported Paymos webhook event_type.")
    if isinstance(version, bool) or not isinstance(version, int) or version < 1:
        raise WebhookPayloadError("Webhook version must be a positive integer.")
    if (
        isinstance(occurred_at, bool)
        or not isinstance(occurred_at, int)
        or occurred_at <= 0
        or occurred_at > MAX_UNIX_TIMESTAMP
    ):
        raise WebhookPayloadError("Webhook occurred_at must be a positive Unix timestamp.")
    if not isinstance(data, dict):
        raise WebhookPayloadError("Webhook data must be a JSON object.")

    return parsed


def parse_webhook_event(
    raw_body: RawBodyInput,
    signature_header: str | None,
    secret: SecretInput | None,
    *,
    previous_secret: str | None = None,
    tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    now_seconds: int | None = None,
    require_known_event_type: bool = False,
    max_body_bytes: int = DEFAULT_MAX_WEBHOOK_BODY_BYTES,
) -> dict[str, Any]:
    """Verify ``X-Webhook-Signature`` over exact raw bytes, then decode and validate event JSON."""
    result = verify_webhook_signature_detailed(
        raw_body,
        signature_header,
        secret,
        previous_secret=previous_secret,
        tolerance_seconds=tolerance_seconds,
        now_seconds=now_seconds,
        max_body_bytes=max_body_bytes,
    )
    if not result.valid:
        raise WebhookVerificationError(
            result.message or "Webhook signature verification failed.",
            reason=result.reason or "invalid_signature",
        )

    raw_bytes = _to_required_bytes(raw_body)
    if raw_bytes is None:
        raise WebhookPayloadError("Webhook body must be valid UTF-8.", reason="invalid_utf8")

    try:
        body_text = raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise WebhookPayloadError("Webhook body is not valid UTF-8.", reason="invalid_utf8") from exc

    json_text = body_text[1:] if body_text.startswith("\ufeff") else body_text
    try:
        parsed = strict_json_loads(json_text, max_depth=MAX_WEBHOOK_JSON_DEPTH)
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise WebhookPayloadError("Webhook body is not valid JSON.", reason="invalid_json") from exc

    return validate_webhook_envelope(parsed, require_known_event_type=require_known_event_type)


class WebhookDeduplicationStore(Protocol):
    """Protocol for ``event_id`` deduplication backends."""

    def seen(self, event_id: str) -> bool: ...

    def mark(self, event_id: str) -> None: ...

    def unmark(self, event_id: str) -> None: ...


class EventDeduplicator:
    """Thread-safe bounded LRU+TTL ``event_id`` deduplication store."""

    def __init__(
        self,
        *,
        max_entries: int = 10_000,
        ttl_seconds: float = 86_400.0,
        clock: Callable[[], float] | None = None,
    ) -> None:
        if isinstance(max_entries, bool) or not isinstance(max_entries, int) or max_entries < 1:
            raise ValueError("max_entries must be a positive integer.")
        if (
            isinstance(ttl_seconds, bool)
            or not isinstance(ttl_seconds, (int, float))
            or not math.isfinite(ttl_seconds)
            or ttl_seconds <= 0
        ):
            raise ValueError("ttl_seconds must be a positive finite number.")
        self._max_entries = max_entries
        self._ttl_seconds = float(ttl_seconds)
        self._clock: Callable[[], float] = clock if clock is not None else time.monotonic
        self._entries: OrderedDict[str, float] = OrderedDict()
        self._lock = threading.Lock()

    def _evict_expired_locked(self, now: float) -> None:
        cutoff = now - self._ttl_seconds
        while self._entries:
            oldest_key, oldest_ts = next(iter(self._entries.items()))
            if oldest_ts <= cutoff:
                self._entries.pop(oldest_key, None)
            else:
                break

    def seen(self, event_id: str) -> bool:
        now = self._clock()
        with self._lock:
            self._evict_expired_locked(now)
            ts = self._entries.get(event_id)
            if ts is None:
                return False
            if now - ts > self._ttl_seconds:
                self._entries.pop(event_id, None)
                return False
            self._entries.move_to_end(event_id)
            return True

    def mark(self, event_id: str) -> None:
        now = self._clock()
        with self._lock:
            self._evict_expired_locked(now)
            self._entries[event_id] = now
            self._entries.move_to_end(event_id)
            while len(self._entries) > self._max_entries:
                self._entries.popitem(last=False)

    def unmark(self, event_id: str) -> None:
        with self._lock:
            self._entries.pop(event_id, None)

    def try_acquire(self, event_id: str) -> bool:
        """Atomically record ``event_id`` if unseen; return ``True`` if newly acquired."""
        now = self._clock()
        with self._lock:
            self._evict_expired_locked(now)
            ts = self._entries.get(event_id)
            if ts is not None and (now - ts) <= self._ttl_seconds:
                self._entries.move_to_end(event_id)
                return False
            self._entries[event_id] = now
            self._entries.move_to_end(event_id)
            while len(self._entries) > self._max_entries:
                self._entries.popitem(last=False)
            return True
