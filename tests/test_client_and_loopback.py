"""Real IPv4 and IPv6 [::1] loopback HTTP server security, transport, and wire-contract tests."""

from __future__ import annotations

import http.client
import json
import socket
import threading
import time
from collections.abc import Iterator
from decimal import Decimal
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest

from paymos_charts import (
    PaymosApiError,
    PaymosClient,
    PaymosConfigurationError,
    PaymosError,
    PaymosRedirectError,
    PaymosResponseTooLargeError,
    PaymosTimeoutError,
    build_payment_channel_payload,
    build_withdrawal_payload,
    format_amount_for_currency,
    validate_balances_response,
)


class _LoopbackState:
    def __init__(self) -> None:
        self.requests: list[dict[str, Any]] = []
        self.redirect_target_hit = False
        self.retry_counter = 0


def _make_handler(state: _LoopbackState) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _record(self, body: bytes) -> None:
            state.requests.append(
                {
                    "method": self.command,
                    "path": self.path,
                    "headers": {k.lower(): v for k, v in self.headers.items()},
                    "body": body.decode("utf-8", errors="replace"),
                }
            )

        def _send_json(self, status: int, payload: Any, extra_headers: dict[str, str] | None = None) -> None:
            raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:  # noqa: N802
            self._record(b"")
            if self.path == "/v1/time":
                self._send_json(200, {"server_time": 1700000123})
                return
            if self.path == "/v1/invoices/inv_redirect_302":
                self.send_response(302)
                self.send_header("Location", "/v1/invoices/inv_redirect_target")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if self.path == "/v1/invoices/inv_redirect_target":
                state.redirect_target_hit = True
                self._send_json(200, {"invoice_id": "inv_should_never_be_reached"})
                return
            if self.path == "/v1/invoices/inv_stall_stream":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Transfer-Encoding", "chunked")
                self.end_headers()
                try:
                    for _ in range(30):
                        chunk = b" "
                        self.wfile.write(f"{len(chunk):x}\r\n".encode("ascii") + chunk + b"\r\n")
                        self.wfile.flush()
                        time.sleep(0.08)
                    self.wfile.write(b"0\r\n\r\n")
                except OSError:
                    pass
                return
            if self.path == "/v1/invoices/inv_oversized_cl":
                big = b"{" + b" " * 4096 + b"}"
                try:
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(big)))
                    self.end_headers()
                    self.wfile.write(big)
                except OSError:
                    pass
                return
            if self.path == "/v1/invoices/inv_oversized_chunked":
                chunk = b"a" * 512
                try:
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Transfer-Encoding", "chunked")
                    self.end_headers()
                    for _ in range(10):
                        self.wfile.write(f"{len(chunk):x}\r\n".encode("ascii") + chunk + b"\r\n")
                        self.wfile.flush()
                    self.wfile.write(b"0\r\n\r\n")
                except OSError:
                    pass
                return
            if self.path == "/v1/invoices/inv_retry_429":
                state.retry_counter += 1
                if state.retry_counter == 1:
                    self._send_json(
                        429,
                        {
                            "type": "about:blank",
                            "title": "Too Many Requests",
                            "status": 429,
                            "detail": "Rate limit exceeded.",
                            "code": "rate_limit",
                        },
                        extra_headers={"Retry-After": "0"},
                    )
                    return
                self._send_json(
                    200,
                    {
                        "invoice_id": "inv_retry_ok",
                        "status": "paid",
                        "payment_url": "https://checkout.paymos.io/invoice/inv_retry_ok",
                    },
                )
                return
            if self.path == "/v1/balances":
                self._send_json(
                    200,
                    [
                        {"currency": "USDT", "available": "1024.50"},
                        {"currency": "XAUT", "available": "0.123456"},
                    ],
                )
                return
            if self.path == "/v1/invoices/inv_bad_checkout_url":
                self._send_json(
                    200,
                    {
                        "invoice_id": "inv_bad_url",
                        "payment_url": "https://evil.example.com/invoice/inv_bad_url",
                    },
                )
                return
            if self.path.startswith("/v1/invoices?"):
                if "cursor=cur_loop" in self.path:
                    self._send_json(
                        200,
                        {"items": [{"invoice_id": "inv_2"}], "next_cursor": "cur_loop"},
                    )
                    return
                if "cursor=page2" in self.path:
                    self._send_json(
                        200,
                        {"items": [{"invoice_id": "inv_p2"}], "next_cursor": "page3"},
                    )
                    return
                self._send_json(
                    200,
                    {"items": [{"invoice_id": "inv_p1"}], "next_cursor": "page2"},
                )
                return
            self._send_json(
                404,
                {
                    "type": "about:blank",
                    "title": "Not Found",
                    "status": 404,
                    "detail": "Not found.",
                    "code": "not_found",
                },
            )

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            raw_body = self.rfile.read(length) if length > 0 else b""
            self._record(raw_body)
            parsed = json.loads(raw_body.decode("utf-8")) if raw_body else {}

            if self.path == "/v1/invoices":
                self._send_json(
                    201,
                    {
                        "invoice_id": "inv_created_1",
                        "project_id": parsed["project_id"],
                        "status": "awaiting_client",
                        "is_final": False,
                        "is_test": True,
                        "payment_url": "https://pay.paymos.io/i/inv_created_1",
                        "order": {
                            "external_id": parsed["external_order_id"],
                            "amount": parsed["amount"],
                            "currency": parsed["currency"],
                        },
                        "created_at": 1700000000,
                        "updated_at": 1700000000,
                    },
                )
                return
            if self.path == "/v1/invoices/inv_created_1/cancel":
                self._send_json(
                    200,
                    {"invoice_id": "inv_created_1", "status": "cancelled", "reason": parsed.get("reason")},
                )
                return
            if self.path == "/v1/payment-channels":
                self._send_json(
                    201,
                    {
                        "id": "pch_1",
                        "project_id": parsed["project_id"],
                        "external_id": parsed["external_id"],
                        "status": "active",
                        "is_accepting_payments": True,
                        "is_fully_provisioned": True,
                        "is_test": True,
                        "applied_fee_percent": 1.0,
                        "customer_fee_percent": 0,
                        "networks": [],
                        "created_at": 1700000000,
                        "updated_at": 1700000000,
                    },
                )
                return
            if self.path == "/v1/withdrawals":
                self._send_json(
                    201,
                    {
                        "withdrawal_id": "wdr_1",
                        "external_order_id": parsed["external_order_id"],
                        "status": "created",
                        "is_final": False,
                        "is_test": True,
                        "amount": parsed["amount"],
                        "currency": parsed["currency"],
                        "network": parsed["network"],
                        "destination_address": parsed["destination_address"],
                        "created_at": 1700000000,
                    },
                )
                return
            self._send_json(404, {"title": "Not Found", "status": 404, "detail": "Not found."})

    return Handler


class _IPv6ThreadingHTTPServer(ThreadingHTTPServer):
    address_family = socket.AF_INET6


@pytest.fixture()
def loopback_server() -> Iterator[tuple[str, _LoopbackState]]:
    state = _LoopbackState()
    server = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(state))
    host, port = server.server_address
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://{host}:{port}", state
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


@pytest.fixture()
def ipv6_loopback_server() -> Iterator[tuple[str, _LoopbackState]]:
    if not socket.has_ipv6:
        pytest.skip("IPv6 not available in host kernel")
    state = _LoopbackState()
    try:
        server = _IPv6ThreadingHTTPServer(("::1", 0), _make_handler(state))
    except OSError:
        pytest.skip("IPv6 loopback binding unavailable in environment")
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://[::1]:{port}", state
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


def test_loopback_blocks_302_redirect_without_following(loopback_server: tuple[str, _LoopbackState]) -> None:
    base_url, state = loopback_server
    client = PaymosClient(
        "pk_test_k",
        "sk_test_s",
        base_url=base_url,
        allow_loopback_http=True,
        max_retries=0,
    )
    with pytest.raises(PaymosRedirectError) as exc_info:
        client.get_invoice("inv_redirect_302")
    assert exc_info.value.status == 302
    assert state.redirect_target_hit is False


def test_loopback_stalled_streaming_body_hits_monotonic_deadline(
    loopback_server: tuple[str, _LoopbackState],
) -> None:
    base_url, _ = loopback_server
    client = PaymosClient(
        "pk_test_k",
        "sk_test_s",
        base_url=base_url,
        allow_loopback_http=True,
        timeout_seconds=0.35,
        max_retries=0,
    )
    started = time.monotonic()
    with pytest.raises(PaymosTimeoutError):
        client.get_invoice("inv_stall_stream")
    elapsed = time.monotonic() - started
    assert elapsed < 1.5


def test_loopback_oversized_body_aborts_on_content_length_and_chunked(
    loopback_server: tuple[str, _LoopbackState],
) -> None:
    base_url, _ = loopback_server
    client = PaymosClient(
        "pk_test_k",
        "sk_test_s",
        base_url=base_url,
        allow_loopback_http=True,
        max_response_bytes=1024,
        max_retries=0,
    )
    with pytest.raises(PaymosResponseTooLargeError):
        client.get_invoice("inv_oversized_cl")
    with pytest.raises(PaymosResponseTooLargeError):
        client.get_invoice("inv_oversized_chunked")


def test_loopback_ipv4_unsigned_time_balances_retry_and_wire_contracts(
    loopback_server: tuple[str, _LoopbackState],
) -> None:
    base_url, state = loopback_server

    with pytest.raises(PaymosConfigurationError):
        PaymosClient("pk_test_k", "sk_test_s", base_url=base_url, allow_loopback_http=False)

    ts = PaymosClient.fetch_server_time(base_url=base_url, allow_loopback_http=True)
    assert ts == 1700000123
    last_time_req = state.requests[-1]
    assert "authorization" not in last_time_req["headers"]
    assert "x-request-timestamp" not in last_time_req["headers"]

    payment_client = PaymosClient(
        "pk_test_k",
        "sk_test_s",
        project_id="prj_1",
        base_url=base_url,
        allow_loopback_http=True,
        base_delay_seconds=0.01,
    )
    payout_client = PaymosClient(
        "rk_test_k",
        "sk_test_s",
        base_url=base_url,
        allow_loopback_http=True,
    )

    retried = payment_client.get_invoice("inv_retry_429")
    assert retried["invoice_id"] == "inv_retry_ok"
    assert state.retry_counter == 2

    with pytest.raises(PaymosError):
        payment_client.get_invoice("inv_bad_checkout_url")

    created = payment_client.create_invoice(amount="47.00", currency="USD", external_order_id="ord-1")
    assert created["payment_url"] == "https://pay.paymos.io/i/inv_created_1"

    cancelled = payment_client.cancel_invoice("inv_created_1", "Customer requested cancellation")
    assert cancelled["status"] == "cancelled"
    assert cancelled["reason"] == "Customer requested cancellation"

    with pytest.raises(PaymosConfigurationError):
        payment_client.cancel_invoice("inv_created_1", "   ")
    with pytest.raises(PaymosConfigurationError):
        payment_client.cancel_invoice("inv_created_1", "x" * 501)

    channel = payment_client.create_payment_channel(external_id="cust-42")
    assert channel["id"] == "pch_1"
    last_ch_body = json.loads(state.requests[-1]["body"])
    assert last_ch_body == {"project_id": "prj_1", "external_id": "cust-42"}
    assert "network" not in last_ch_body
    with pytest.raises(PaymosConfigurationError):
        build_payment_channel_payload(project_id="prj_1", external_id="cust-42", network="TRC20")

    with pytest.raises(PaymosConfigurationError):
        payment_client.get_balances()
    balances = payout_client.get_balances()
    assert balances == [
        {"currency": "USDT", "available": "1024.50"},
        {"currency": "XAUT", "available": "0.123456"},
    ]

    wdr = payout_client.create_withdrawal(
        destination_address="0x1111111111111111111111111111111111111111",
        network="ERC20",
        currency="XAUT",
        amount="0.123456",
        external_order_id="payout-1",
    )
    assert wdr["amount"] == "0.123456"

    wdr_high_dp = build_withdrawal_payload(
        destination_address="0x1111111111111111111111111111111111111111",
        network="POLYGON",
        currency="USDT",
        amount="12.123456789012345678",
        external_order_id="payout-2",
    )
    assert wdr_high_dp["amount"] == "12.123456789012345678"

    for dep_only in ("NEAR", "SUI"):
        with pytest.raises(PaymosConfigurationError):
            payout_client.create_withdrawal(
                destination_address="some-address",
                network=dep_only,
                currency="USDT",
                amount="10.00",
                external_order_id="payout-bad",
            )

    capped = list(payment_client.iter_invoices(limit=1, max_pages=2))
    assert [row["invoice_id"] for row in capped] == ["inv_p1", "inv_p2"]

    with pytest.raises(PaymosError):
        list(payment_client.iter_invoices(limit=1, cursor="cur_loop", max_pages=5))

    with pytest.raises(PaymosApiError) as api_exc:
        payment_client.get_invoice("inv_missing_id")
    assert api_exc.value.status == 404
    assert api_exc.value.code == "not_found"


def test_loopback_ipv6_live_roundtrip(ipv6_loopback_server: tuple[str, _LoopbackState]) -> None:
    base_url, state = ipv6_loopback_server
    assert base_url.startswith("http://[::1]:")

    # Refused without allow_loopback_http=True
    with pytest.raises(PaymosConfigurationError):
        PaymosClient("rk_test_k", "sk_test_s", base_url=base_url, allow_loopback_http=False)

    # Unsigned GET /v1/time over IPv6 [::1]
    server_time = PaymosClient.fetch_server_time(base_url=base_url, allow_loopback_http=True)
    assert server_time == 1700000123
    assert "authorization" not in state.requests[-1]["headers"]

    # Signed GET /v1/balances over IPv6 [::1]
    payout_client = PaymosClient(
        "rk_test_k",
        "sk_test_s",
        base_url=base_url,
        allow_loopback_http=True,
    )
    balances = payout_client.get_balances()
    assert balances == [
        {"currency": "USDT", "available": "1024.50"},
        {"currency": "XAUT", "available": "0.123456"},
    ]
    assert state.requests[-1]["headers"]["authorization"].startswith("HMAC-SHA256 rk_test_k:")

    # Signed POST /v1/invoices over IPv6 [::1]
    payment_client = PaymosClient(
        "pk_test_k",
        "sk_test_s",
        project_id="prj_v6",
        base_url=base_url,
        allow_loopback_http=True,
    )
    inv = payment_client.create_invoice(amount="10.00", currency="USD", external_order_id="v6-ord-1")
    assert inv["invoice_id"] == "inv_created_1"
    assert inv["payment_url"] == "https://pay.paymos.io/i/inv_created_1"


def test_inv_prefix_extreme_decimals_and_fetch_server_time_guards() -> None:
    client = PaymosClient("pk_test_k", "sk_test_s")
    for non_prefixed in ("12345", "wdr_1", "order_1", "inv_"):
        with pytest.raises(PaymosConfigurationError):
            client.get_invoice(non_prefixed)
        with pytest.raises(PaymosConfigurationError):
            client.cancel_invoice(non_prefixed, "Cancelled by merchant")
        with pytest.raises(PaymosConfigurationError):
            client.confirm_payment(non_prefixed, "USDT", "TRC20")

    for bad_dec in (
        Decimal("1e1000000000"),
        Decimal("1e-1000000000"),
        Decimal("NaN"),
        Decimal("Infinity"),
        "1e1000000000",
        "1_000.00",
        " 10.00",
        True,
        10**30,
    ):
        with pytest.raises(PaymosConfigurationError):
            format_amount_for_currency(bad_dec, "USD")  # type: ignore[arg-type]

    for bad_timeout in (0, -1.0, float("nan"), float("inf"), True):
        with pytest.raises(PaymosConfigurationError):
            PaymosClient.fetch_server_time(timeout_seconds=bad_timeout)  # type: ignore[arg-type]
    for bad_cap in (0, 63, True):
        with pytest.raises(PaymosConfigurationError):
            PaymosClient.fetch_server_time(max_response_bytes=bad_cap)  # type: ignore[arg-type]

    def failing_os_transport(*_args: Any) -> Any:
        raise OSError("connection reset")

    with pytest.raises(PaymosError, match="OSError"):
        PaymosClient.fetch_server_time(transport=failing_os_transport)

    def failing_http_transport(*_args: Any) -> Any:
        raise http.client.RemoteDisconnected("closed")

    with pytest.raises(PaymosError, match="RemoteDisconnected"):
        PaymosClient.fetch_server_time(transport=failing_http_transport)


def test_validate_balances_response_fail_closed() -> None:
    assert validate_balances_response([{"currency": "USDT", "available": "0"}]) == [
        {"currency": "USDT", "available": "0"}
    ]
    for malformed in [
        {"balances": [{"currency": "USDT", "available": "10.00"}]},
        {"items": []},
        "not-a-list",
        ["not-a-dict"],
        [{"currency": "USDT", "available": 10.5}],
        [{"currency": "USDT", "available": "-1.00"}],
        [{"currency": "USDT", "available": "NaN"}],
        [{"currency": "usdt", "available": "10.00"}],
        [{"currency": "", "available": "10.00"}],
    ]:
        with pytest.raises(PaymosError):
            validate_balances_response(malformed)
