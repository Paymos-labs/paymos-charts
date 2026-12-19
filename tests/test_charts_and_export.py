"""Headless Matplotlib (Agg) rendering, PNG/SVG export, and exact Decimal chart verification tests."""

from __future__ import annotations

import io
import math
import struct
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from pathlib import Path
from typing import Any

import matplotlib as mpl
import matplotlib.pyplot as plt
import pytest

from paymos_charts import (
    DEPOSIT_NETWORKS,
    INVOICE_STATUSES,
    REDACTED,
    PaymosConfigurationError,
    export_figure,
    plot_balances,
    plot_invoice_status_funnel,
    plot_network_volume,
    plot_settlement_timeseries,
)

PNG_MAGIC = b"\x89PNG\r\n\x1a\n"


def _parse_png_dimensions(data: bytes) -> tuple[int, int]:
    assert data[:8] == PNG_MAGIC
    assert data[12:16] == b"IHDR"
    width, height = struct.unpack(">II", data[16:24])
    return width, height


def test_charts_never_mutate_global_rcparams() -> None:
    snapshot = dict(mpl.rcParams)
    fig1, _ = plot_balances([{"currency": "USDT", "available": "100.00"}])
    fig2, _ = plot_invoice_status_funnel([{"status": "paid"}])
    fig3, _ = plot_network_volume([{"network": "TRC20", "amount": "50.00", "currency": "USDT"}])
    fig4, _ = plot_settlement_timeseries(
        [{"status": "paid", "amount": "50.00", "currency": "USDT", "completed_at": 1700000000}]
    )
    try:
        assert dict(mpl.rcParams) == snapshot
    finally:
        for fig in (fig1, fig2, fig3, fig4):
            plt.close(fig)


def test_plot_balances_exact_decimal_and_xaut_separation(tmp_path: Path) -> None:
    # Exact Decimal aggregation: 0.10 + 0.20 == 0.30 (no float 0.30000000000000004 drift)
    balances = [
        {"currency": "USDT", "available": "0.10"},
        {"currency": "USDT", "available": "0.20"},
        {"currency": "USDC", "available": "250.75"},
        {"currency": "USD1", "available": "10.00"},
        {"currency": "DAI", "available": "0.00"},
        {"currency": "XAUT", "available": "0.123456"},
    ]
    fig, ax = plot_balances(balances, title="Treasury Balances")
    try:
        bars = ax.patches
        assert len(bars) == 4  # USDT, USDC, USD1, XAUT (DAI is 0 with include_zero=False)
        widths = [bar.get_width() for bar in bars]
        assert math.isclose(widths[0], float(Decimal("0.30")), rel_tol=0.0, abs_tol=1e-12)
        assert math.isclose(widths[1], float(Decimal("250.75")), rel_tol=0.0, abs_tol=1e-12)
        assert math.isclose(widths[2], float(Decimal("10.00")), rel_tol=0.0, abs_tol=1e-12)
        assert math.isclose(widths[3], float(Decimal("0.123456")), rel_tol=0.0, abs_tol=1e-12)

        # XAUT bar has distinct hatch & gold-backed label; stablecoins total excludes XAUT
        assert bars[3].get_hatch() == "//"
        yticklabels = [t.get_text() for t in ax.get_yticklabels()]
        assert yticklabels == ["USDT", "USDC", "USD1", "XAUT (gold-backed, oz)"]

        all_texts = " ".join(t.get_text() for t in ax.texts)
        assert "0.30 USDT" in all_texts
        assert "0.123456 oz (gold-backed)" in all_texts
        # Exact stablecoin sum = 0.30 + 250.75 + 10.00 = 261.05 (NEVER 261.173456!)
        assert "261.05" in all_texts
        assert "261.17" not in all_texts
        assert "not summed with stablecoins" in all_texts

        # Real headless PNG rendering & byte verification
        out_png = tmp_path / "balances.png"
        returned = export_figure(fig, out_png, dpi=150, close=False)
        assert returned == out_png
        raw_png = out_png.read_bytes()
        width, height = _parse_png_dimensions(raw_png)
        assert width > 200 and height > 100
    finally:
        plt.close(fig)

    # include_zero=True renders all 5 canonical assets
    fig_all, ax_all = plot_balances([{"currency": "USDT", "available": "1.00"}], include_zero=True)
    try:
        assert len(ax_all.patches) == 5
        assert [t.get_text() for t in ax_all.get_yticklabels()] == [
            "USDT",
            "USDC",
            "USD1",
            "DAI",
            "XAUT (gold-backed, oz)",
        ]
    finally:
        plt.close(fig_all)

    # Empty balances render gracefully
    fig_empty, ax_empty = plot_balances([])
    try:
        assert len(ax_empty.patches) == 0
        assert any("No non-zero" in t.get_text() for t in ax_empty.texts)
    finally:
        plt.close(fig_empty)

    # XAUT-only balance renders cleanly with gold-backed label and negative-zero Decimal normalized
    fig_gold, ax_gold = plot_balances(
        [
            {"currency": "XAUT", "available": "0.250000"},
            {"currency": "USDT", "available": Decimal("-0.00")},
        ]
    )
    try:
        assert len(ax_gold.patches) == 1
        assert [t.get_text() for t in ax_gold.get_yticklabels()] == ["XAUT (gold-backed, oz)"]
        assert math.isclose(ax_gold.patches[0].get_width(), 0.25, rel_tol=0.0, abs_tol=1e-12)
    finally:
        plt.close(fig_gold)


def test_plot_invoice_status_funnel_canonical_9_statuses() -> None:
    invoices = [
        {"invoice_id": "inv_1", "status": "awaiting_client"},
        {"invoice_id": "inv_2", "status": "awaiting_payment"},
        {"invoice_id": "inv_3", "status": "confirming"},
        {"invoice_id": "inv_4", "status": "underpaid_waiting"},
        {"invoice_id": "inv_5", "status": "paid"},
        {"invoice_id": "inv_6", "status": "paid"},
        {"invoice_id": "inv_7", "status": "paid_over"},
        {"invoice_id": "inv_8", "status": "underpaid"},
        {"invoice_id": "inv_9", "status": "expired"},
        {"invoice_id": "inv_10", "status": "cancelled"},
    ]
    fig, ax = plot_invoice_status_funnel(invoices)
    try:
        assert len(ax.patches) == 9
        labels = [t.get_text() for t in ax.get_yticklabels()]
        assert tuple(labels) == INVOICE_STATUSES
        expected_counts = [1, 1, 1, 1, 2, 1, 1, 1, 1]
        assert [int(round(p.get_width())) for p in ax.patches] == expected_counts
        all_texts = " ".join(t.get_text() for t in ax.texts)
        assert "Total invoices: 10" in all_texts
        assert "Settled (paid + paid_over): 3 (30.0%)" in all_texts
    finally:
        plt.close(fig)

    # show_zero_statuses=False keeps only non-zero statuses
    fig_nz, ax_nz = plot_invoice_status_funnel([{"status": "paid"}, {"status": "expired"}], show_zero_statuses=False)
    try:
        assert [t.get_text() for t in ax_nz.get_yticklabels()] == ["paid", "expired"]
        assert [int(round(p.get_width())) for p in ax_nz.patches] == [1, 1]
    finally:
        plt.close(fig_nz)

    # Unknown status fails closed
    with pytest.raises(PaymosConfigurationError, match="InvoiceStatus"):
        plot_invoice_status_funnel([{"status": "unknown_status"}])


def test_plot_network_volume_13_networks_deposit_only_flags_and_unit_safety() -> None:
    records = [
        {"network": "TRC20", "currency": "USDT", "amount": "100.10"},
        {"payment": {"network": "TRC20", "currency": "USDT", "paid": "50.20"}},
        {"network": "NEAR", "currency": "USDT", "amount": "75.00"},
        {"network": "SUI", "currency": "USDC", "amount": "25.00"},
        {"order": {"network": "TON", "currency": "USDT", "amount": "10.00"}},
    ]
    fig, ax = plot_network_volume(records, metric="volume")
    try:
        labels = [t.get_text() for t in ax.get_yticklabels()]
        assert labels == ["TRC20", "NEAR (deposit-only)", "SUI (deposit-only)", "TON"]
        widths = [bar.get_width() for bar in ax.patches]
        # TRC20 exact Decimal sum = 150.30
        assert math.isclose(widths[0], float(Decimal("150.30")), rel_tol=0.0, abs_tol=1e-12)
        assert math.isclose(widths[1], float(Decimal("75.00")), rel_tol=0.0, abs_tol=1e-12)
        assert math.isclose(widths[2], float(Decimal("25.00")), rel_tol=0.0, abs_tol=1e-12)
        assert math.isclose(widths[3], float(Decimal("10.00")), rel_tol=0.0, abs_tol=1e-12)
        # NEAR and SUI carry distinct hatch
        assert ax.patches[1].get_hatch() == "//"
        assert ax.patches[2].get_hatch() == "//"
    finally:
        plt.close(fig)

    # include_zero_networks=True renders all 13 Paymos mainnet deposit networks
    fig13, ax13 = plot_network_volume([], metric="count", include_zero_networks=True)
    try:
        assert len(ax13.patches) == len(DEPOSIT_NETWORKS) == 13
        labels13 = [t.get_text() for t in ax13.get_yticklabels()]
        assert "NEAR (deposit-only)" in labels13
        assert "SUI (deposit-only)" in labels13
    finally:
        plt.close(fig13)

    # Unknown network strictly rejected
    with pytest.raises(PaymosConfigurationError, match="Unsupported Paymos network"):
        plot_network_volume([{"network": "DOGECOIN", "amount": "10.00"}])

    # Mixing gold-backed XAUT troy ounces alongside USD-pegged stablecoins MUST fail closed unless filtered or metric='count'
    mixed = [
        {"network": "ERC20", "currency": "USDT", "amount": "100.00"},
        {"network": "ERC20", "currency": "XAUT", "amount": "0.500000"},
    ]
    with pytest.raises(PaymosConfigurationError, match="XAUT"):
        plot_network_volume(mixed, metric="volume")

    # Filtering by currency='XAUT' works cleanly with 6-decimal formatting
    fig_xaut, ax_xaut = plot_network_volume(mixed, metric="volume", currency="XAUT")
    try:
        assert len(ax_xaut.patches) == 1
        assert math.isclose(ax_xaut.patches[0].get_width(), 0.5, rel_tol=0.0, abs_tol=1e-12)
        assert any("0.500000" in t.get_text() for t in ax_xaut.texts)
    finally:
        plt.close(fig_xaut)

    # metric='count' allows mixed currencies safely
    fig_cnt, ax_cnt = plot_network_volume(mixed, metric="count")
    try:
        assert int(round(ax_cnt.patches[0].get_width())) == 2
    finally:
        plt.close(fig_cnt)

    # Heterogeneous fiat currencies in volume mode also fail closed without currency filter
    with pytest.raises(PaymosConfigurationError, match="heterogeneous currencies"):
        plot_network_volume(
            [
                {"network": "ERC20", "currency": "EUR", "amount": "10.00"},
                {"network": "TON", "currency": "JPY", "amount": "1500"},
            ],
            metric="volume",
        )


def test_plot_settlement_timeseries_utc_buckets_and_exact_decimal() -> None:
    # Day 1: 2026-06-01 UTC -> 10.10 + 20.20 = 30.30 (expired record excluded!)
    # Day 2: 2026-06-02 UTC -> 5.05 (RFC 3339 with +02:00 offset that falls on 2026-06-01T23:30Z? Test explicit UTC!)
    t_day1_a = int(datetime(2026, 6, 1, 1, 0, tzinfo=timezone.utc).timestamp())
    t_day1_b = datetime(2026, 6, 1, 22, 30, tzinfo=timezone(timedelta(hours=2)))  # 20:30 UTC (still June 1)
    t_day2 = "2026-06-02T04:15:00.123456Z"
    t_expired = int(datetime(2026, 6, 2, 12, 0, tzinfo=timezone.utc).timestamp())

    records = [
        {"status": "paid", "currency": "USDT", "amount": "10.10", "completed_at": t_day1_a},
        {"status": "paid_over", "currency": "USDT", "amount": "20.20", "completed_at": t_day1_b},
        {"status": "confirmed", "currency": "USDT", "gross": "5.05", "confirmed_at": t_day2},
        {"status": "expired", "currency": "USDT", "amount": "999.00", "created_at": t_expired},
    ]

    fig, ax = plot_settlement_timeseries(records, bucket="day")
    try:
        lines = ax.get_lines()
        assert len(lines) == 1
        ydata = list(lines[0].get_ydata())
        assert len(ydata) == 2
        assert math.isclose(ydata[0], float(Decimal("30.30")), rel_tol=0.0, abs_tol=1e-12)
        assert math.isclose(ydata[1], float(Decimal("5.05")), rel_tol=0.0, abs_tol=1e-12)
        all_texts = " ".join(t.get_text() for t in ax.texts)
        assert "35.35" in all_texts
    finally:
        plt.close(fig)

    # All 4 bucket granularities work cleanly, including 1-point single bucket with zero warnings
    for bucket_name in ("hour", "day", "week", "month"):
        fig_b, _ = plot_settlement_timeseries(
            [{"status": "paid", "currency": "USDC", "amount": "12.50", "completed_at": t_day1_a}],
            bucket=bucket_name,
        )
        plt.close(fig_b)

    # Rejects naive datetime, naive ISO string, invalid bucket, and mixed gold-backed XAUT troy ounces alongside USD stablecoins
    with pytest.raises(PaymosConfigurationError):
        plot_settlement_timeseries(
            [{"amount": "10.00", "completed_at": datetime(2026, 6, 1, 12, 0)}]
        )
    with pytest.raises(PaymosConfigurationError):
        plot_settlement_timeseries(
            [{"amount": "10.00", "completed_at": "2026-06-01T12:00:00"}]
        )
    with pytest.raises(PaymosConfigurationError):
        plot_settlement_timeseries([], bucket="quarter")
    with pytest.raises(PaymosConfigurationError, match="XAUT"):
        plot_settlement_timeseries(
            [
                {"status": "paid", "currency": "USDT", "amount": "10.00", "completed_at": t_day1_a},
                {"status": "paid", "currency": "XAUT", "amount": "0.100000", "completed_at": t_day1_a},
            ]
        )


def test_composable_axes_secret_redaction_mathtext_safety_and_export(tmp_path: Path) -> None:
    leaked = "sk_test_ChartSecret99!@#"
    fig, axes = plt.subplots(2, 2, figsize=(14, 9))

    f1, a1 = plot_balances(
        [{"currency": "USDT", "available": "42.00"}],
        ax=axes[0, 0],
        title=f"Balances $100 vs $200 {leaked}\x1b[31m",
    )
    f2, a2 = plot_invoice_status_funnel([{"status": "paid"}], ax=axes[0, 1])
    f3, a3 = plot_network_volume([{"network": "TON", "amount": "42.00"}], ax=axes[1, 0])
    f4, a4 = plot_settlement_timeseries(
        [{"status": "paid", "amount": "42.00", "completed_at": 1700000000}],
        ax=axes[1, 1],
    )
    assert f1 is fig and f2 is fig and f3 is fig and f4 is fig
    assert a1 is axes[0, 0] and a2 is axes[0, 1] and a3 is axes[1, 0] and a4 is axes[1, 1]
    assert leaked not in a1.get_title()
    assert REDACTED in a1.get_title()
    assert "\x1b" not in a1.get_title()

    # Export to SVG stream (keeps figure open with close=False)
    svg_buf = io.BytesIO()
    assert export_figure(fig, svg_buf, fmt="svg", close=False) is None
    svg_text = svg_buf.getvalue().decode("utf-8")
    assert "<svg" in svg_text
    assert leaked not in svg_text
    assert plt.fignum_exists(fig.number) is True

    # Export to PNG BytesIO & verify magic + dimensions
    png_buf = io.BytesIO()
    assert export_figure(fig, png_buf, dpi=100, fmt="png", close=False) is None
    w, h = _parse_png_dimensions(png_buf.getvalue())
    assert w > 300 and h > 200

    # Export to filesystem SVG with close=True closes figure cleanly
    svg_path = tmp_path / "dashboard.svg"
    assert export_figure(fig, svg_path, dpi=120, close=True) == svg_path
    assert svg_path.exists()
    assert "<svg" in svg_path.read_text(encoding="utf-8")
    assert plt.fignum_exists(fig.number) is False


def test_chart_and_export_security_rejections(tmp_path: Path) -> None:
    # Rejects bare dict/str, floats, bools, extreme Decimal exponents, and max_records overflow
    with pytest.raises(PaymosConfigurationError):
        plot_balances({"currency": "USDT", "available": "1.00"})  # type: ignore[arg-type]
    with pytest.raises(PaymosConfigurationError):
        plot_balances("USDT")  # type: ignore[arg-type]
    with pytest.raises(PaymosConfigurationError):
        plot_balances([{"currency": "USDT", "available": 10.5}])
    with pytest.raises(PaymosConfigurationError):
        plot_balances([{"currency": "USDT", "available": True}])
    with pytest.raises(PaymosConfigurationError):
        plot_balances([{"currency": "USDT", "available": Decimal("1e1000000000")}])
    with pytest.raises(PaymosConfigurationError, match="max_records"):
        plot_balances([{"currency": "USDT", "available": "1.00"}] * 3, max_records=2)

    # export_figure validation & guaranteed figure cleanup on error
    for bad_kwargs in (
        {"path": tmp_path / "out.pdf"},
        {"path": tmp_path / "out.png", "fmt": "svg"},
        {"path": tmp_path / "out.png", "dpi": 0},
        {"path": tmp_path / "out.png", "dpi": 1201},
        {"path": tmp_path / "out.png", "dpi": float("nan")},
        {"path": tmp_path / "out.png", "dpi": True},
        {"path": tmp_path},  # directory
        {"path": str(tmp_path / "bad\x00name.png")},
        {"path": io.StringIO()},  # text stream rejected
    ):
        fig, _ = plot_balances([{"currency": "USDT", "available": "1.00"}])
        fig_num = fig.number
        with pytest.raises(PaymosConfigurationError):
            export_figure(fig, close=True, **bad_kwargs)  # type: ignore[arg-type]
        assert plt.fignum_exists(fig_num) is False

    with pytest.raises(PaymosConfigurationError):
        export_figure("not-a-figure", tmp_path / "x.png")  # type: ignore[arg-type]
