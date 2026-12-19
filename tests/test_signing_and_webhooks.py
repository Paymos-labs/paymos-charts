"""Signing route/role enforcement, Hosted Checkout URL allowlist, and webhook security tests."""

from __future__ import annotations

import email.message
import json
from collections.abc import Iterator, Mapping

import pytest

from paymos_charts import (
    EventDeduplicator,
    KeyEnvironment,
    KeyRole,
    WebhookPayloadError,
    build_hosted_checkout_url,
    build_webhook_signature_header,
    canonicalize_query,
    classify_api_key,
    extract_webhook_signature_header,
    is_unsigned_route,
    is_valid_hosted_checkout_url,
    is_valid_rfc9110_header_name,
    parse_webhook_event,
    sign_request,
    sign_webhook_payload,
    validate_api_base_url,
    validate_api_path,
    validate_credential_pair,
    validate_hosted_checkout_url,
    verify_webhook_headers,
    verify_webhook_signature,
    verify_webhook_signature_detailed,
)


class _CaseSensitiveMultiDict(Mapping[str, str]):
    """Mimics case-sensitive MultiDict with .getlist()."""

    def __init__(self, pairs: list[tuple[str, str]]) -> None:
        self._store: dict[str, list[str]] = {}
        for k, v in pairs:
            self._store.setdefault(k, []).append(v)

    def __getitem__(self, key: str) -> str:
        return self._store[key][0]

    def __iter__(self) -> Iterator[str]:
        return iter(self._store)

    def __len__(self) -> int:
        return len(self._store)

    def getlist(self, key: str) -> list[str]:
        return list(self._store.get(key, []))


def test_credential_classification_and_widget_key_rejection() -> None:
    pk_live = classify_api_key("pk_live_abc123")
    assert pk_live.role == KeyRole.PAYMENT
    assert pk_live.environment == KeyEnvironment.LIVE
    assert pk_live.masked_key == "pk_live_****"

    rk_test = classify_api_key("rk_test_xyz999")
    assert rk_test.role == KeyRole.PAYOUT
    assert rk_test.environment == KeyEnvironment.SANDBOX

    for bad_key in [
        "wgt_live_public",
        "WGT_TEST_123",
        "PK_LIVE_UPPER",
        "pk_live_has:colon",
        "pk_live_has space",
        "pk_live_ctrl\n",
        "sk_test_not_key",
        "",
    ]:
        with pytest.raises(ValueError):
            classify_api_key(bad_key)

    with pytest.raises(ValueError):
        validate_credential_pair("pk_live_abc", "sk_test_abc")
    with pytest.raises(ValueError):
        validate_credential_pair("rk_test_abc", "sk_live_abc")


def test_route_vs_role_and_env_enforcement_raw_and_6_pass() -> None:
    for time_path in [
        "/v1/time",
        "/V1/TIME",
        "/v1/time/",
        "/v1/%74ime",
        "/v1/%2574ime",
        "/v1/%252574ime",
    ]:
        assert is_unsigned_route(time_path) is True
        with pytest.raises(ValueError):
            sign_request("pk_test_k", "sk_test_s", 1700000000, "GET", time_path)

    for matrix_path in [
        "/v1/time;foo=1",
        "/v1/balances;bypass=1",
        "/v1/invoices;a=b/inv_1",
        "/v1/balances%3Bfoo=1",
        "/v1/balances%253bfoo=1",
    ]:
        with pytest.raises(ValueError):
            validate_api_path(matrix_path)
        with pytest.raises(ValueError):
            sign_request("rk_test_k", "sk_test_s", 1700000000, "GET", matrix_path)

    deep_encoded = "/v1/%25" + "25" * 6 + "74ime"
    with pytest.raises(ValueError, match="excessive nested"):
        validate_api_path(deep_encoded)

    for payout_path in [
        "/v1/balances",
        "/V1/BALANCES",
        "/v1/%62alances",
        "/v1/withdrawals",
        "/v1/withdrawals/wdr_1",
        "/v1/sandbox/withdrawals/wdr_1/simulate-completion",
    ]:
        with pytest.raises(ValueError):
            sign_request("pk_test_k", "sk_test_s", 1700000000, "GET", payout_path)
        signed = sign_request("rk_test_k", "sk_test_s", 1700000000, "GET", payout_path)
        assert signed.authorization.startswith("HMAC-SHA256 rk_test_k:")

    for payment_path in [
        "/v1/invoices",
        "/v1/%69nvoices",
        "/v1/payment-channels",
        "/v1/payment-channel-deposits",
        "/v1/refunds",
        "/v1/sandbox/invoices/inv_1/simulate-payment",
        "/v1/sandbox/payment-channels/pch_1/simulate-deposit",
        "/v1/sandbox/refunds/wdr_1/simulate",
    ]:
        with pytest.raises(ValueError):
            sign_request("rk_test_k", "sk_test_s", 1700000000, "GET", payment_path)
        signed = sign_request("pk_test_k", "sk_test_s", 1700000000, "GET", payment_path)
        assert signed.authorization.startswith("HMAC-SHA256 pk_test_k:")

    with pytest.raises(ValueError):
        sign_request("pk_live_k", "sk_live_s", 1700000000, "POST", "/v1/sandbox/invoices/inv_1/simulate-payment")
    with pytest.raises(ValueError):
        sign_request("rk_live_k", "sk_live_s", 1700000000, "POST", "/v1/sandbox/withdrawals/wdr_1/simulate-completion")

    # Literal '%' in query values encoded safely while encoded credentials are still rejected
    assert canonicalize_query({"external_order_id": "50%cafe"}) == "?external_order_id=50%25cafe"
    with pytest.raises(ValueError):
        canonicalize_query({"external_order_id": "%70k_test_secret"})


def test_hosted_checkout_url_strict_allowlist_and_api_base_url_locking() -> None:
    assert validate_hosted_checkout_url("https://checkout.paymos.io/invoice/inv_74BPZFhr9qy9Uz2fbRkdJX")
    assert validate_hosted_checkout_url("https://pay.paymos.io/i/inv_prod_1")
    assert build_hosted_checkout_url("inv_abc123") == "https://checkout.paymos.io/invoice/inv_abc123"
    assert build_hosted_checkout_url("inv_abc123", short=True) == "https://pay.paymos.io/i/inv_abc123"

    rejected_urls = [
        "http://checkout.paymos.io/invoice/inv_1",
        "HTTPS://checkout.paymos.io/invoice/inv_1",
        "https://Checkout.paymos.io/invoice/inv_1",
        "https://checkout.paymos.io:443/invoice/inv_1",
        "https://user@checkout.paymos.io/invoice/inv_1",
        "https://checkout.paymos.io./invoice/inv_1",
        "https://checkout.paymos.io/invoice/inv_1?next=evil",
        "https://checkout.paymos.io/invoice/inv_1#frag",
        "https://checkout.paymos.io/invoice/inv%2F1",
        "https://checkout.paymos.io/invoice/..",
        "https://checkout.paymos.io/invoice/inv_1\\evil",
        "https://checkout.paymos.io/invoice/inv_1\n",
        "https://checkout.paymos.io/invoice/inv_\u00e9",
        "https://checkout.paymos.io/invoice/pk_12345",
        "https://checkout.paymos.io/invoice/rk_12345",
        "https://checkout.paymos.io/invoice/sk_12345",
        "https://checkout.paymos.io/invoice/rs_12345",
        "https://checkout.paymos.io/invoice/whsec_12345",
        "https://checkout.paymos.io/invoice/wgt_12345",
        "https://checkout.paymos.io/invoice/",
        "https://checkout.paymos.io/invoice/" + "a" * 129,
        "https://evil.example.com/invoice/inv_1",
        "https://" + "paymos.io/i/inv_1",
    ]
    for url in rejected_urls:
        assert is_valid_hosted_checkout_url(url) is False, f"Should reject {url!r}"

    assert validate_api_base_url("https://api.paymos.io") == "https://api.paymos.io"
    assert validate_api_base_url("https://api.paymos.io/") == "https://api.paymos.io"

    for bad in [
        "http://127.0.0.1:8080",
        "http://localhost:8080",
        "http://[::1]:8080",
        "https://evil.example.com",
        "https://API.PAYMOS.IO",
        "https://api.paymos.io:443",
        "https://user@api.paymos.io",
        "https://api.paymos.io?x=1",
        "https://api.paymos.io;x=1",
    ]:
        with pytest.raises(ValueError):
            validate_api_base_url(bad, allow_loopback_http=False)

    assert validate_api_base_url("http://127.0.0.1:8080", allow_loopback_http=True) == "http://127.0.0.1:8080"
    assert validate_api_base_url("http://localhost:9000/", allow_loopback_http=True) == "http://localhost:9000"
    assert validate_api_base_url("http://[::1]:7000", allow_loopback_http=True) == "http://[::1]:7000"
    with pytest.raises(ValueError):
        validate_api_base_url("http://127.0.0.1:70000", allow_loopback_http=True)
    with pytest.raises(ValueError):
        validate_api_base_url("https://evil.example.com", allow_loopback_http=True)


def test_webhook_rotation_replay_body_cap_and_rfc9110_headers() -> None:
    primary = "whsec_primary_secret_001"
    previous = "whsec_previous_secret_000"
    body = json.dumps(
        {
            "event_id": "evt_rot_1",
            "event_type": "invoice.paid",
            "version": 1,
            "occurred_at": 1700000000,
            "data": {"invoice_id": "inv_rot_1", "status": "paid", "is_test": True},
        },
        separators=(",", ":"),
    )
    ts = 1700000000
    sig_prev = build_webhook_signature_header(previous, ts, body)
    sig_dual = build_webhook_signature_header(primary, ts, body, secondary_secret=previous)

    res_prev = verify_webhook_signature_detailed(
        body, sig_prev, primary, previous_secret=previous, tolerance_seconds=300, now_seconds=ts + 120
    )
    assert res_prev.valid is True
    assert res_prev.matched_secret_index == 1
    assert res_prev.skew_seconds == 120

    assert verify_webhook_signature(body, sig_dual, primary, tolerance_seconds=0, now_seconds=ts) is True
    assert verify_webhook_signature(body, sig_dual, primary, tolerance_seconds=86400, now_seconds=ts + 86400) is True

    assert verify_webhook_signature_detailed(
        body, sig_dual, primary, tolerance_seconds=300, now_seconds=ts + 301
    ).reason == "timestamp_skew"
    assert verify_webhook_signature_detailed(
        body, sig_dual, primary, tolerance_seconds=86401, now_seconds=ts
    ).reason == "invalid_tolerance"
    assert verify_webhook_signature_detailed(
        body, sig_dual, primary, tolerance_seconds=-1, now_seconds=ts
    ).reason == "invalid_tolerance"

    # 1 MiB / custom max_body_bytes cap enforced fail-closed
    res_large = verify_webhook_signature_detailed(
        body, sig_dual, primary, now_seconds=ts, max_body_bytes=32
    )
    assert res_large.valid is False
    assert res_large.reason == "payload_too_large"

    sig_hex = sign_webhook_payload(primary, ts, body)
    assert verify_webhook_signature_detailed(
        body, f"t=0,v1={sig_hex}", primary, now_seconds=ts
    ).reason == "malformed_header"

    assert is_valid_rfc9110_header_name("X-Webhook-Signature") is True
    assert is_valid_rfc9110_header_name("Bad Header") is False
    assert extract_webhook_signature_header({"X-Webhook-Signature": sig_dual}) == sig_dual
    assert extract_webhook_signature_header([("x-webhook-signature", sig_dual)]) == sig_dual

    alias_name = "X-" + "Paymos-Signature"
    assert verify_webhook_headers(body, {alias_name: sig_dual}, primary, now_seconds=ts).reason == "forbidden_header_alias"
    assert (
        verify_webhook_headers(
            body, [("X-Webhook-Signature", sig_dual), (alias_name, sig_dual)], primary, now_seconds=ts
        ).reason
        == "forbidden_header_alias"
    )
    assert (
        verify_webhook_headers(
            body,
            _CaseSensitiveMultiDict(
                [("X-Webhook-Signature", sig_dual), ("x-webhook-signature", "t=1700000000,v1=" + "0" * 64)]
            ),
            primary,
            now_seconds=ts,
        ).reason
        == "duplicate_signature_header"
    )

    msg = email.message.Message()
    msg["X-Webhook-Signature"] = sig_dual
    msg["x-webhook-signature"] = sig_dual
    assert verify_webhook_headers(body, msg, primary, now_seconds=ts).reason == "duplicate_signature_header"

    # Duplicate JSON key & excessive nesting depth rejected
    dup_json = '{"event_id":"evt_1","event_id":"evt_2","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}'
    dup_sig = build_webhook_signature_header(primary, ts, dup_json)
    with pytest.raises(WebhookPayloadError):
        parse_webhook_event(dup_json, dup_sig, primary, now_seconds=ts)

    deep_json = '{"event_id":"evt_d","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":' + '{"a":' * 35 + '1' + '}' * 35 + '}'
    deep_sig = build_webhook_signature_header(primary, ts, deep_json)
    with pytest.raises(WebhookPayloadError):
        parse_webhook_event(deep_json, deep_sig, primary, now_seconds=ts)


def test_event_deduplicator_lru_ttl_and_validation() -> None:
    now = [100.0]
    dedup = EventDeduplicator(max_entries=2, ttl_seconds=10.0, clock=lambda: now[0])
    assert dedup.try_acquire("evt_1") is True
    assert dedup.try_acquire("evt_1") is False
    assert dedup.try_acquire("evt_2") is True
    assert dedup.try_acquire("evt_3") is True
    assert dedup.seen("evt_1") is False
    assert dedup.seen("evt_2") is True
    now[0] += 11.0
    assert dedup.seen("evt_2") is False
    assert dedup.try_acquire("evt_2") is True

    for bad_ttl in (float("inf"), float("-inf"), float("nan"), 0.0, -5.0, True):
        with pytest.raises(ValueError):
            EventDeduplicator(ttl_seconds=bad_ttl)  # type: ignore[arg-type]
