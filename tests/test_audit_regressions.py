"""Dedicated regression tests covering all 15 Round-1 hostile audit findings (F-01 through F-15)."""

from __future__ import annotations

import hmac
import io
import json
import os
import stat
import time
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from pathlib import Path
from typing import Any

import matplotlib.pyplot as plt
import pytest

from paymos_charts import (
    REDACTED,
    PaymosApiError,
    PaymosClient,
    PaymosConfigurationError,
    WebhookVerificationError,
    build_webhook_signature_header,
    export_figure,
    extract_webhook_signature_header,
    parse_problem_details,
    parse_problem_details_or_fallback,
    parse_webhook_event,
    plot_balances,
    plot_invoice_status_funnel,
    plot_network_volume,
    plot_settlement_timeseries,
    redact_and_truncate,
    redact_secrets,
    sanitize_for_display,
    scrub_control_chars,
    validate_api_base_url,
    validate_api_path,
    validate_hosted_checkout_url,
    validate_invoice_id,
    verify_webhook_headers,
    verify_webhook_signature_detailed,
)
from paymos_charts import webhook as webhook_mod

REPO_ROOT = Path(__file__).resolve().parent.parent


# ---------------------------------------------------------------------------
# F-01: Single-'=' Base64 creds matching CHALLENGE_PARAM_NAMES in JSON/quotes
# ---------------------------------------------------------------------------


def test_f01_single_eq_challenge_param_collision_redacted_and_json_challenge_preserved() -> None:
    # All single-'=' credentials terminated by outer quotes or EOF MUST be redacted.
    auth_hdr = "Auth" + "orization"
    bearer = "Bear" + "er"
    must_redact = [
        (f'{{"{auth_hdr}":"Basic charset="}}', f'{{"{auth_hdr}":"Basic [REDACTED]"}}', "charset="),
        (f'{{"{auth_hdr}":"Basic realm="}}', f'{{"{auth_hdr}":"Basic [REDACTED]"}}', "realm="),
        (f'{{"{auth_hdr}":"Basic scope="}}', f'{{"{auth_hdr}":"Basic [REDACTED]"}}', "scope="),
        (f'{{"{auth_hdr}":"{bearer} error="}}', f'{{"{auth_hdr}":"{bearer} [REDACTED]"}}', "error="),
        ('header="Basic scope=" next', 'header="Basic [REDACTED]" next', "scope="),
        ("Basic charset='", f"Basic {REDACTED}'", "charset="),
        ('{"a":"Basic realm=","b":"Paymos"}', f'{{"a":"Basic {REDACTED}","b":"Paymos"}}', "realm="),
        (f'{{"{auth_hdr}":"Basic realm=\\"unclosed"}}', None, "realm="),
    ]
    for raw, expected, needle in must_redact:
        out = redact_secrets(raw)
        assert needle not in out, f"Leaked {needle!r} in {raw!r} -> {out!r}"
        assert REDACTED in out
        if expected is not None:
            assert out == expected, f"Expected {expected!r}, got {out!r}"
        assert redact_secrets(out) == out  # idempotent

    # Legitimate RFC 9110 challenges (plain AND JSON-escaped) MUST be preserved.
    must_preserve = [
        'Basic realm="Paymos"',
        'Basic realm="Paymos", charset="UTF-8"',
        'Bearer error="invalid_token"',
        '{"h":"Basic realm=\\"Paymos\\""}',
        '{"h":"Basic realm=\\"Paymos\\", charset=\\"UTF-8\\""}',
        "{\"h\":\"Basic realm='Paymos'\"}",
    ]
    for challenge in must_preserve:
        assert redact_secrets(challenge) == challenge

    # Real secret following a preserved JSON-escaped challenge MUST still be redacted.
    mixed_json = '{"h":"Basic realm=\\"Paymos\\" Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig"}'
    mixed_out = redact_secrets(mixed_json)
    assert 'realm=\\"Paymos\\"' in mixed_out
    assert "eyJhbGci" not in mixed_out
    assert REDACTED in mixed_out

    # Strictly O(N) on adversarial quoted challenge spam.
    adv = ('Basic realm="' * 5_000) + "x"
    t0 = time.perf_counter()
    _ = redact_secrets(adv)
    assert time.perf_counter() - t0 < 1.5


# ---------------------------------------------------------------------------
# F-02: Trailing '..' / '...' ellipsis after Basic creds & prefixed secrets
# ---------------------------------------------------------------------------


def test_f02_basic_and_prefixed_credentials_with_ellipsis_redacted() -> None:
    b64 = "dXNlcjpwYXNz"
    cases = [
        (f"Auth failed: Basic {b64}...", f"Auth failed: Basic {REDACTED}..."),
        (f"Auth failed: Basic {b64}..", f"Auth failed: Basic {REDACTED}.."),
        (f"Auth failed: Basic {b64}... retry", f"Auth failed: Basic {REDACTED}... retry"),
        (f'{{"msg":"Basic {b64}..."}}', f'{{"msg":"Basic {REDACTED}..."}}'),
        ("Error with sk_test_abc123...", f"Error with {REDACTED}..."),
        ("Error with sk_test_abc123.. next", f"Error with {REDACTED}.. next"),
    ]
    for raw, expected in cases:
        out = redact_secrets(raw)
        assert b64 not in out
        assert "abc123" not in out
        assert out == expected
        assert redact_secrets(out) == expected


# ---------------------------------------------------------------------------
# F-03: Webhook secret-presence & timing oracle elimination
# ---------------------------------------------------------------------------


def test_f03_webhook_no_secret_presence_or_timing_oracle(monkeypatch: pytest.MonkeyPatch) -> None:
    ts = 1700000000
    body = '{"event_id":"evt_f03","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1"}}'
    good_secret = "whsec_real_secret_001"
    valid_sig = build_webhook_signature_header(good_secret, ts, body)
    # Even a signature computed with the dummy constant MUST fail with uniform signature_mismatch!
    dummy_secret_str = webhook_mod._DUMMY_WEBHOOK_SECRET.decode("utf-8")
    dummy_sig = build_webhook_signature_header(dummy_secret_str, ts, body)

    # Validation order: body cap, header syntax, and replay skew run BEFORE secret evaluation.
    for bad_secret in (None, "", "not_a_whsec_secret"):
        assert (
            verify_webhook_signature_detailed(
                body, valid_sig, bad_secret, now_seconds=ts, max_body_bytes=16
            ).reason
            == "payload_too_large"
        )
        assert (
            verify_webhook_signature_detailed(body, None, bad_secret, now_seconds=ts).reason
            == "missing_signature"
        )
        assert (
            verify_webhook_signature_detailed(body, "malformed", bad_secret, now_seconds=ts).reason
            == "malformed_header"
        )
        assert (
            verify_webhook_signature_detailed(
                body, valid_sig, bad_secret, tolerance_seconds=60, now_seconds=ts + 120
            ).reason
            == "timestamp_skew"
        )

    # Spy on hmac.compare_digest to prove dummy HMAC + compare_digest STILL executes when secret is missing/invalid.
    compare_calls: list[int] = []
    real_compare = hmac.compare_digest

    def tracking_compare(a: Any, b: Any) -> bool:
        compare_calls.append(1)
        return real_compare(a, b)

    monkeypatch.setattr(webhook_mod.hmac, "compare_digest", tracking_compare)

    for bad_secret in (None, "", "invalid_secret"):
        for sig in (valid_sig, dummy_sig):
            compare_calls.clear()
            res = verify_webhook_signature_detailed(body, sig, bad_secret, now_seconds=ts)
            assert res.valid is False
            assert res.reason == "signature_mismatch"
            assert res.message == "Webhook signature did not match payload."
            assert len(compare_calls) >= 1, "Dummy constant-time comparison must still run"

            res_hdr = verify_webhook_headers(
                body, {"X-Webhook-Signature": sig}, bad_secret, now_seconds=ts
            )
            assert res_hdr.valid is False
            assert res_hdr.reason == "signature_mismatch"

            with pytest.raises(WebhookVerificationError) as exc_info:
                parse_webhook_event(body, sig, bad_secret, now_seconds=ts)
            assert exc_info.value.reason == "signature_mismatch"


# ---------------------------------------------------------------------------
# F-04 & F-10: Lone UTF-16 surrogates in ProblemDetails & redactor
# ---------------------------------------------------------------------------


def test_f04_f10_lone_surrogates_in_json_problem_details_and_redactor() -> None:
    # F-10: scrub_control_chars, sanitize_for_display, and redact_and_truncate always produce valid UTF-8.
    raw_surrogate = "bad\ud800mid\udfffend"
    scrubbed = scrub_control_chars(raw_surrogate)
    assert scrubbed == "badmidend"
    assert scrubbed.encode("utf-8") == b"badmidend"

    disp = sanitize_for_display("secret sk_test_abc123 \ud800 tail")
    disp.encode("utf-8")
    assert "abc123" not in disp
    assert REDACTED in disp

    trunc = redact_and_truncate("hello \ud800 world long text", 12, ellipsis=".\ud800.")
    trunc.encode("utf-8")
    assert len(trunc) <= 12

    # F-04: JSON \ud800 escape must NEVER crash parse_problem_details, fallback, or PaymosApiError.
    surrogate_json = (
        '{"type":"about:blank","title":"Bad\\ud800Request","status":400,'
        '"detail":"Invalid\\ud800input","code":"validation_failed",'
        '"errors":[{"code":"bad_val","field":"f\\ud800","message":"oops\\udfff"}]}'
    )
    assert parse_problem_details(surrogate_json, expected_status=400) is None

    fb = parse_problem_details_or_fallback(400, surrogate_json)
    assert fb.status == 400
    fb.to_json().encode("utf-8")
    fb.to_safe_summary().encode("utf-8")

    # Direct Python surrogate string inside raw_body also handled without crashing!
    api_err = PaymosApiError(400, "raw \ud800 body")
    assert api_err.status == 400
    str(api_err).encode("utf-8")

    api_err_json = PaymosApiError(400, surrogate_json)
    assert api_err_json.status == 400
    str(api_err_json).encode("utf-8")


# ---------------------------------------------------------------------------
# F-05 & F-06: export_figure pixel-bomb bounds, .. traversal, symlinks, FIFOs
# ---------------------------------------------------------------------------


def test_f05_export_figure_pixel_bomb_and_figsize_bounds(tmp_path: Path) -> None:
    # Huge pixel bomb: figsize=(100, 100), dpi=1200 -> 120,000 x 120,000 px rejected before savefig!
    fig_bomb = plt.figure(figsize=(100, 100))
    num = fig_bomb.number
    with pytest.raises(PaymosConfigurationError, match="pixel dimensions"):
        export_figure(fig_bomb, tmp_path / "bomb.png", dpi=1200, close=True)
    assert plt.fignum_exists(num) is False
    assert not (tmp_path / "bomb.png").exists()

    # Oversized inches (>100 in) rejected
    fig_wide = plt.figure(figsize=(101, 2))
    with pytest.raises(PaymosConfigurationError, match="inches"):
        export_figure(fig_wide, io.BytesIO(), dpi=50, fmt="png", close=True)

    # Side under 16,384 but total pixels > 64,000,000 (e.g. 9000 x 9000 = 81M px) rejected
    fig_area = plt.figure(figsize=(90, 90))
    with pytest.raises(PaymosConfigurationError, match="pixel dimensions"):
        export_figure(fig_area, io.BytesIO(), dpi=100, fmt="png", close=True)


def test_f06_export_figure_traversal_premature_mkdir_symlinks_and_fifo(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. '..' traversal rejected before creating directories
    fig1, _ = plot_balances([{"currency": "USDT", "available": "10.00"}])
    traversal_path = tmp_path / "never_created" / ".." / "escape.png"
    with pytest.raises(PaymosConfigurationError, match=r"\.\."):
        export_figure(fig1, traversal_path, close=True)
    assert not (tmp_path / "never_created").exists()
    assert not (tmp_path / "escape.png").exists()

    # 2. Failed savefig never creates parent directory prematurely
    fig2, _ = plot_balances([{"currency": "USDT", "available": "10.00"}])
    nested_fail = tmp_path / "no_dir_on_fail" / "out.png"
    with pytest.raises(PaymosConfigurationError):
        export_figure(fig2, nested_fail, dpi=1201, close=True)
    assert not (tmp_path / "no_dir_on_fail").exists()

    # 3. Parent symlink rejected (create real symlink when OS allows, else verify via lstat mock)
    real_dir = tmp_path / "real_dir"
    real_dir.mkdir()
    sym_dir = tmp_path / "sym_dir"
    created_real_symlink = False
    try:
        os.symlink(real_dir, sym_dir, target_is_directory=True)
        created_real_symlink = True
    except (OSError, NotImplementedError):
        created_real_symlink = False

    if created_real_symlink:
        fig3, _ = plot_balances([{"currency": "USDT", "available": "10.00"}])
        with pytest.raises(PaymosConfigurationError, match="symbolic link|reparse"):
            export_figure(fig3, sym_dir / "nested" / "out.png", close=True)
        assert not (real_dir / "nested").exists()
    else:
        # Simulate parent symlink via os.lstat so the ancestor walker is verified on restricted Windows hosts too.
        fake_parent = tmp_path / "fake_sym_parent"
        fake_parent.mkdir()
        real_lstat = os.lstat

        class _FakeLinkStat:
            st_mode = stat.S_IFLNK | 0o777
            st_file_attributes = 0

        def fake_lstat(p: Any) -> Any:
            if Path(p) == fake_parent:
                return _FakeLinkStat()
            return real_lstat(p)

        monkeypatch.setattr(os, "lstat", fake_lstat)
        fig3, _ = plot_balances([{"currency": "USDT", "available": "10.00"}])
        with pytest.raises(PaymosConfigurationError, match="symbolic link"):
            export_figure(fig3, fake_parent / "child" / "out.png", close=True)
        assert not (fake_parent / "child").exists()
        monkeypatch.setattr(os, "lstat", real_lstat)

    # 4. Non-regular file (FIFO) rejected via fstat check before writing bytes
    fifo_target = tmp_path / "fifo_sim.png"
    real_fstat = os.fstat

    class _FakeFifoStat:
        st_mode = stat.S_IFIFO | 0o600

    monkeypatch.setattr(os, "fstat", lambda _fd: _FakeFifoStat())
    fig4, _ = plot_balances([{"currency": "USDT", "available": "10.00"}])
    with pytest.raises(PaymosConfigurationError, match="regular file"):
        export_figure(fig4, fifo_target, close=True)
    monkeypatch.setattr(os, "fstat", real_fstat)


# ---------------------------------------------------------------------------
# F-07: plot_settlement_timeseries boundary timestamps & overflow protection
# ---------------------------------------------------------------------------


def test_f07_timeseries_boundary_timestamps_never_overflow() -> None:
    bad_timestamps: list[Any] = [
        "0001-01-01T00:00:00+05:00",
        "9999-12-31T23:00:00-05:00",
        "0001-01-01T00:00:00Z",
        "9999-12-31T23:59:59Z",
        253_402_300_799,
        -1,
        datetime(1, 1, 1, 0, 0, tzinfo=timezone(timedelta(hours=5))),
        datetime(9999, 12, 31, 23, 0, tzinfo=timezone(timedelta(hours=-5))),
        datetime(2101, 1, 1, 0, 0, tzinfo=timezone.utc),
    ]
    for bad_ts in bad_timestamps:
        with pytest.raises(PaymosConfigurationError):
            plot_settlement_timeseries(
                [{"status": "paid", "currency": "USDT", "amount": "10.00", "completed_at": bad_ts}]
            )

    # Wide valid operational range (1970..2100) renders cleanly without OverflowError
    fig, ax = plot_settlement_timeseries(
        [
            {"status": "paid", "currency": "USDT", "amount": "10.00", "completed_at": 0},
            {"status": "paid", "currency": "USDT", "amount": "20.00", "completed_at": 4_102_444_800},
        ],
        bucket="month",
    )
    try:
        buf = io.BytesIO()
        export_figure(fig, buf, fmt="png", close=False)
        assert buf.getvalue().startswith(b"\x89PNG\r\n\x1a\n")
    finally:
        plt.close(fig)


# ---------------------------------------------------------------------------
# F-08: Zero Figure leaks on validation errors across all plotting functions
# ---------------------------------------------------------------------------


def test_f08_no_figure_leaks_on_validation_error() -> None:
    plt.close("all")
    before = set(plt.get_fignums())

    # plot_settlement_timeseries mixed-currency failure MUST NOT leak an open figure
    with pytest.raises(PaymosConfigurationError):
        plot_settlement_timeseries(
            [
                {"status": "paid", "currency": "USDT", "amount": "10.00", "completed_at": 1700000000},
                {"status": "paid", "currency": "XAUT", "amount": "0.100000", "completed_at": 1700000000},
            ]
        )
    assert set(plt.get_fignums()) == before

    with pytest.raises(PaymosConfigurationError):
        plot_balances([{"currency": "BTC", "available": "1.0"}])
    with pytest.raises(PaymosConfigurationError):
        plot_invoice_status_funnel([{"status": "bad_status"}])
    with pytest.raises(PaymosConfigurationError):
        plot_network_volume([{"network": "UNKNOWN", "amount": "1.00"}])
    assert set(plt.get_fignums()) == before


# ---------------------------------------------------------------------------
# F-09: Mixed tagged+untagged currencies & same-level (amount, currency) pairing
# ---------------------------------------------------------------------------


def test_f09_mixed_tagged_untagged_rejected_and_same_level_pairing_enforced() -> None:
    # Mixing currency-tagged with untagged records in volume mode MUST fail closed.
    with pytest.raises(PaymosConfigurationError, match="untagged"):
        plot_network_volume(
            [
                {"network": "ERC20", "currency": "XAUT", "amount": "1.000000"},
                {"network": "ERC20", "amount": "100.00"},
            ],
            metric="volume",
        )

    with pytest.raises(PaymosConfigurationError, match="untagged"):
        plot_settlement_timeseries(
            [
                {"status": "paid", "currency": "EUR", "amount": "10.00", "completed_at": 1700000000},
                {"status": "paid", "amount": "20.00", "completed_at": 1700003600},
            ]
        )

    # Cross-level mismatch prevented: payment has NO paid/expected amount, order has EUR amount.
    # Must pair order.amount with order.currency ('EUR'), NEVER payment.currency ('USDT').
    cross_level_records = [
        {
            "network": "TRC20",
            "status": "paid",
            "completed_at": 1700000000,
            "payment": {"network": "TRC20", "currency": "USDT"},
            "order": {"currency": "EUR", "amount": "50.00"},
        },
        {
            "network": "TRC20",
            "status": "paid",
            "completed_at": 1700000000,
            "payment": {"network": "TRC20", "currency": "USDT", "paid": "50.00"},
            "order": {"currency": "EUR", "amount": "50.00"},
        },
    ]
    # Record 1 resolves to (50.00, EUR); Record 2 resolves to (50.00, USDT) -> heterogeneous -> MUST reject!
    with pytest.raises(PaymosConfigurationError, match="heterogeneous"):
        plot_network_volume(cross_level_records, metric="volume")
    with pytest.raises(PaymosConfigurationError, match="heterogeneous"):
        plot_settlement_timeseries(cross_level_records)


# ---------------------------------------------------------------------------
# F-11, F-12, F-13, F-14, F-15: Low-severity hardening regressions
# ---------------------------------------------------------------------------


def test_f11_allow_loopback_http_requires_strict_bool() -> None:
    for bad_flag in ("false", "true", 1, 0, None):
        with pytest.raises(ValueError, match="boolean"):
            validate_api_base_url("http://127.0.0.1:8080", allow_loopback_http=bad_flag)  # type: ignore[arg-type]
        with pytest.raises(PaymosConfigurationError):
            PaymosClient(
                "pk_test_k",
                "sk_test_s",
                base_url="http://127.0.0.1:8080",
                allow_loopback_http=bad_flag,  # type: ignore[arg-type]
            )


def test_f12_readme_webhook_example_uses_rotation_and_case_insensitive_extraction() -> None:
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert "extract_webhook_signature_header(request_headers)" in readme
    assert "previous_secret=previous_secret" in readme
    assert 'request_headers["X-Webhook-Signature"]' not in readme

    # Verify the documented dual-secret lowercase-header flow works end-to-end.
    primary = "whsec_doc_primary_1"
    previous = "whsec_doc_previous_0"
    ts = 1700000000
    body = '{"event_id":"evt_doc_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1"}}'
    headers = {"x-webhook-signature": build_webhook_signature_header(previous, ts, body)}
    res = verify_webhook_headers(body, headers, secret=primary, previous_secret=previous, now_seconds=ts)
    assert res.valid is True
    sig = extract_webhook_signature_header(headers)
    ev = parse_webhook_event(
        body,
        sig,
        primary,
        previous_secret=previous,
        now_seconds=ts,
        require_known_event_type=True,
    )
    assert ev["event_id"] == "evt_doc_1"


def test_f13_single_currency_minor_units_for_zero_dp_and_three_dp_fiats() -> None:
    # JPY (0 decimals) must format as "1,500", not "1,500.00"
    fig_jpy, ax_jpy = plot_network_volume(
        [{"network": "TRC20", "currency": "JPY", "amount": "1500"}],
        metric="volume",
    )
    try:
        texts = [t.get_text() for t in ax_jpy.texts]
        assert "1,500" in texts
        assert "1,500.00" not in texts
    finally:
        plt.close(fig_jpy)

    # KWD (3 decimals) must format as "12.500", not "12.50"
    fig_kwd, ax_kwd = plot_settlement_timeseries(
        [{"status": "paid", "currency": "KWD", "amount": "12.500", "completed_at": 1700000000}],
        bucket="day",
    )
    try:
        all_text = " ".join(t.get_text() for t in ax_kwd.texts)
        assert "12.500" in all_text
    finally:
        plt.close(fig_kwd)


def test_f14_untrusted_values_in_chart_errors_redacted_and_truncated() -> None:
    secret_tok = "sk_test_LeakMe99!@#$" + ("X" * 200)
    for call in (
        lambda: plot_balances([{"currency": secret_tok, "available": "1.00"}]),
        lambda: plot_invoice_status_funnel([{"status": secret_tok}]),
        lambda: plot_network_volume([{"network": secret_tok, "amount": "1.00"}]),
        lambda: plot_network_volume([], currency=secret_tok),
        lambda: plot_settlement_timeseries([], bucket=secret_tok),
        lambda: plot_settlement_timeseries([{"status": secret_tok, "amount": "1.00", "completed_at": 1700000000}]),
    ):
        with pytest.raises(PaymosConfigurationError) as exc_info:
            call()
        msg = str(exc_info.value)
        assert "LeakMe99" not in msg
        assert "X" * 80 not in msg


def test_f15_publish_workflow_triggers_strictly_on_v_tags_only() -> None:
    wf = (REPO_ROOT / ".github" / "workflows" / "publish.yml").read_text(encoding="utf-8")
    assert "workflow_dispatch:" in wf
    assert "branches:" not in wf
    assert "release:" not in wf
    assert "published" not in wf


# ---------------------------------------------------------------------------
# Round-2 Cross-Package Probe Regressions: R2-01, R2-02, R2-03, R2-04
# ---------------------------------------------------------------------------


def test_r2_01_python_8_hex_unicode_escape_redacted() -> None:
    single = r"err: \U00000073k_test_py8_secret ok"
    double = r"err: \\U00000073k_test_py8_secret2 ok"
    out1 = redact_secrets(single)
    out2 = redact_secrets(double)
    assert "py8_secret" not in out1
    assert out1 == f"err: {REDACTED} ok"
    assert "py8_secret2" not in out2
    assert out2 == f"err: {REDACTED} ok"

    # Invalid/surrogate 8-hex \U escape emits replacement char cleanly without crashing
    out_oob = redact_secrets(r"\U00110000 \U0000D800 safe")
    out_oob.encode("utf-8")
    assert "safe" in out_oob


def test_r2_02_colon_separator_for_all_auth_schemes_with_prose_and_json_key_safety() -> None:
    bearer = "Bear" + "er"
    jwt = "eyJhbGciOiJIUzI1NiJ9.payload.sig99"
    b64 = "dXNlcjpwYXNzMTIz"
    tok = "secretToken9988"

    for raw, needle, expected in [
        (f"{bearer}: {jwt}", jwt, f"{bearer}: {REDACTED}"),
        (f"{bearer}:{jwt}", jwt, f"{bearer}:{REDACTED}"),
        (f"Basic: {b64}", b64, f"Basic: {REDACTED}"),
        (f"Basic:{b64}", b64, f"Basic:{REDACTED}"),
        (f"Token: {tok}", tok, f"Token: {REDACTED}"),
        (f"Token:{tok}", tok, f"Token:{REDACTED}"),
        (f"Basic:Basic:{b64}", b64, f"Basic:Basic:{REDACTED}"),
    ]:
        out = redact_secrets(raw)
        assert needle not in out
        assert out == expected
        assert redact_secrets(out) == expected

    # Prose stopwords, RFC 9110 challenge params, and JSON "token" keys MUST be preserved.
    for preserved in [
        "Token: expired",
        "Basic: authentication",
        'Basic: realm="Paymos"',
        '{"token": "USDT"}',
        '{"token":"my_non_secret_symbol"}',
    ]:
        assert redact_secrets(preserved) == preserved


def test_r2_03_v1_64_hex_redacted_even_without_right_boundary() -> None:
    hex64 = "a" * 64
    out_z = redact_secrets(f"v1={hex64}z")
    assert hex64 not in out_z
    assert out_z == f"v1={REDACTED}z"

    out_next = redact_secrets(f"t=1700000000,v1={hex64}next")
    assert hex64 not in out_next
    assert out_next == f"t=1700000000,v1={REDACTED}next"

    # Short 16-hex followed by alnum still avoided to prevent false positives
    short_alnum = "v1=0123456789abcdefz"
    assert redact_secrets(short_alnum) == short_alnum


def test_r2_04_validate_api_path_rejects_anchored_secrets_and_allows_english_word_ids() -> None:
    live_seg = "sk_live_" + "leaked_other"
    pct_live_seg = "%73k_live_" + "leaked_other"
    for bad_path in (
        f"/v1/invoices/{live_seg}",
        "/v1/invoices/whsec_leaked_secret_99",
        f"/v1/invoices/{pct_live_seg}",
        "/v1/invoices/inv_foo_sk_test_other",
        "/v1/invoices/pk_test_12345",
        "/v1/invoices/wgt_public_1",
    ):
        with pytest.raises(ValueError, match="credentials"):
            validate_api_path(bad_path)

    # Valid English-word IDs containing embedded letters before live_/test_ MUST be accepted!
    for valid_id in ("inv_orders_live_1", "inv_kiosk_test_1"):
        path = f"/v1/invoices/{valid_id}"
        assert validate_api_path(path) == path
        assert validate_invoice_id(valid_id) == valid_id
        url = f"https://checkout.paymos.io/invoice/{valid_id}"
        assert validate_hosted_checkout_url(url) == url

