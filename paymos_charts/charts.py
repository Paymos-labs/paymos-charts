"""Headless-safe Matplotlib visualizations for Paymos balances, invoices, networks, and settlements.

Design guarantees:
- Headless ``Agg``-safe: never calls ``matplotlib.use(...)`` and never mutates
  global ``matplotlib.rcParams``.
- Composable: every plotting function accepts an optional ``ax=None`` and returns
  ``(fig, ax)`` so charts drop cleanly into custom figures or subplot grids.
- Exact ``Decimal`` math: every balance, network volume, and time-series bucket
  is validated and aggregated with bounded ``Decimal`` arithmetic (``prec=50``)
  before converting final coordinates to ``float`` for Matplotlib rendering.
- Strict asset separation: the 4 USD-pegged stablecoins (``USDT``, ``USDC``,
  ``USD1``, ``DAI``) are NEVER summed with gold-backed ``XAUT`` (troy ounces).
- Strict input validation & secret redaction: titles and annotations pass through
  :func:`paymos_charts.redactor.sanitize_for_display` with ``parse_math=False`` so
  leaked credentials, ANSI controls, or ``$`` characters cannot corrupt outputs.
"""

from __future__ import annotations

import io
import math
import os
import re
import stat
from collections.abc import Iterable, Iterator, Mapping
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation, localcontext
from pathlib import Path
from typing import Any, BinaryIO

import matplotlib.dates as mdates
import matplotlib.pyplot as plt
from matplotlib.axes import Axes
from matplotlib.figure import Figure
from matplotlib.patches import Patch

from .catalog import (
    CRYPTO_CURRENCIES,
    DEPOSIT_NETWORKS,
    DEPOSIT_ONLY_NETWORKS,
    INVOICE_STATUS_CATEGORIES,
    INVOICE_STATUSES,
    PAYMENT_CHANNEL_DEPOSIT_STATUSES,
    STABLECOINS,
    USER_AGENT,
    WITHDRAWAL_STATUSES,
    currency_minor_units,
    is_crypto_currency,
    is_deposit_network,
    is_gold_backed_asset,
    is_invoice_status,
    is_stablecoin,
    is_supported_currency,
)
from .client import (
    PaymosConfigurationError,
    is_valid_non_negative_decimal_amount,
)
from .redactor import (
    contains_control_char,
    contains_lone_surrogate,
    redact_and_truncate,
)

__all__ = (
    "DEFAULT_MAX_RECORDS",
    "MAX_EXPORT_DIMENSION_PX",
    "MAX_EXPORT_DPI",
    "MAX_EXPORT_PIXELS",
    "MAX_FIGURE_INCHES",
    "PALETTE",
    "SUPPORTED_EXPORT_FORMATS",
    "SUPPORTED_TIME_BUCKETS",
    "export_figure",
    "plot_balances",
    "plot_invoice_status_funnel",
    "plot_network_volume",
    "plot_settlement_timeseries",
)

DEFAULT_MAX_RECORDS = 100_000
MAX_EXPORT_DPI = 1200
MAX_FIGURE_INCHES = 100.0
MAX_EXPORT_DIMENSION_PX = 16_384
MAX_EXPORT_PIXELS = 64_000_000
SUPPORTED_EXPORT_FORMATS: frozenset[str] = frozenset({"png", "svg"})
SUPPORTED_TIME_BUCKETS: tuple[str, ...] = ("hour", "day", "week", "month")

_EPOCH_UTC = datetime(1970, 1, 1, tzinfo=timezone.utc)
_MIN_UTC_DATETIME = _EPOCH_UTC
_MAX_UTC_DATETIME = datetime(2100, 12, 31, 23, 59, 59, tzinfo=timezone.utc)
_MAX_UTC_UNIX_SECONDS = int((_MAX_UTC_DATETIME - _EPOCH_UTC).total_seconds())  # 4_133_980_799
_DEPOSIT_ONLY_SET = frozenset(DEPOSIT_ONLY_NETWORKS)
_SETTLED_STATUSES = frozenset({"paid", "paid_over", "confirmed", "completed"})
_ALL_KNOWN_RECORD_STATUSES = frozenset(
    INVOICE_STATUSES + PAYMENT_CHANNEL_DEPOSIT_STATUSES + WITHDRAWAL_STATUSES
)
_ISO_TZ_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})\Z",
    re.ASCII,
)

# Accessible colorblind-friendly palette (restrained fintech aesthetic).
PALETTE: dict[str, str] = {
    "stablecoin": "#0F766E",
    "gold_backed": "#C59B27",
    "status_open": "#2563EB",
    "status_settled": "#0D9488",
    "status_failed": "#DC2626",
    "network_full": "#1D4ED8",
    "network_deposit_only": "#D97706",
    "timeseries_line": "#0F766E",
    "spine": "#CBD5E1",
    "grid": "#E2E8F0",
    "text": "#0F172A",
    "muted_text": "#475569",
    "divider": "#94A3B8",
}

_STATUS_LABELS: dict[str, str] = {
    "awaiting_client": "awaiting_client",
    "awaiting_payment": "awaiting_payment",
    "confirming": "confirming",
    "underpaid_waiting": "underpaid_waiting",
    "paid": "paid",
    "paid_over": "paid_over",
    "underpaid": "underpaid",
    "expired": "expired",
    "cancelled": "cancelled",
}


def _validate_max_records(max_records: int) -> int:
    if isinstance(max_records, bool) or not isinstance(max_records, int) or max_records < 1:
        raise PaymosConfigurationError("max_records must be a positive integer.")
    return max_records


def _iter_bounded_records(
    records: Iterable[Mapping[str, Any]],
    *,
    name: str,
    max_records: int,
) -> Iterator[Mapping[str, Any]]:
    cap = _validate_max_records(max_records)
    if isinstance(records, (str, bytes, bytearray, memoryview, Mapping)):
        raise PaymosConfigurationError(
            f"{name} must be an iterable of record mappings (not a string, bytes, or single mapping)."
        )
    try:
        iterator = iter(records)
    except TypeError as exc:
        raise PaymosConfigurationError(f"{name} must be an iterable of record mappings.") from exc

    count = 0
    for item in iterator:
        count += 1
        if count > cap:
            raise PaymosConfigurationError(f"{name} exceeded max_records limit ({cap}).")
        if not isinstance(item, Mapping):
            raise PaymosConfigurationError(f"Each element in {name} must be a mapping.")
        yield item


def _parse_exact_non_negative_decimal(value: Any, *, field_name: str) -> Decimal:
    """Strictly parse a bounded non-negative ``Decimal`` (rejects ``float``, ``bool``, extreme exponents)."""
    if isinstance(value, bool):
        raise PaymosConfigurationError(
            f"{field_name} must be a decimal string, Decimal, or int (not bool)."
        )
    if isinstance(value, str):
        if not is_valid_non_negative_decimal_amount(value):
            raise PaymosConfigurationError(
                f"{field_name} must be a canonical non-negative decimal string without whitespace."
            )
        try:
            dec = Decimal(value)
        except InvalidOperation as exc:
            raise PaymosConfigurationError(f"{field_name} is not a valid decimal number.") from exc
    elif isinstance(value, Decimal):
        dec = value
    elif isinstance(value, int):
        if value < 0 or value >= 10**20:
            raise PaymosConfigurationError(
                f"{field_name} must be a non-negative integer within supported magnitude bounds."
            )
        dec = Decimal(value)
    else:
        raise PaymosConfigurationError(
            f"{field_name} must be a decimal string, Decimal, or int (not float) to preserve exact precision."
        )

    if not dec.is_finite():
        raise PaymosConfigurationError(f"{field_name} must be a finite decimal number.")
    if dec < 0:
        raise PaymosConfigurationError(f"{field_name} must be non-negative.")

    tup = dec.as_tuple()
    exp = tup.exponent
    if (
        not isinstance(exp, int)
        or exp < -18
        or exp > 20
        or len(tup.digits) > 38
        or (dec != 0 and dec.adjusted() > 20)
    ):
        raise PaymosConfigurationError(
            f"{field_name} exceeds supported decimal precision or magnitude bounds."
        )
    return Decimal("0") if dec == 0 else dec


def _format_decimal_label(value: Decimal, *, min_decimals: int = 2) -> str:
    """Format an exact ``Decimal`` with thousands separators and preserved precision."""
    with localcontext() as ctx:
        ctx.prec = 50
        plain = f"{value:f}"
    if "." in plain:
        int_part, frac_part = plain.split(".", 1)
        trimmed = frac_part.rstrip("0")
        if len(trimmed) < min_decimals:
            trimmed = trimmed.ljust(min_decimals, "0")
    else:
        int_part = plain
        trimmed = "0" * min_decimals if min_decimals > 0 else ""

    int_formatted = f"{int(int_part):,}"
    if trimmed:
        return f"{int_formatted}.{trimmed}"
    return int_formatted


def _sanitize_chart_text(text: str | None, *, fallback: str = "", max_len: int = 160) -> str:
    if text is None:
        return fallback
    if not isinstance(text, str):
        raise PaymosConfigurationError("Chart text labels and titles must be strings.")
    if contains_lone_surrogate(text):
        raise PaymosConfigurationError("Chart text labels must be valid UTF-8.")
    cleaned = redact_and_truncate(text, max_len)
    return cleaned or fallback


def _resolve_axes(ax: Axes | None, *, figsize: tuple[float, float]) -> tuple[Figure, Axes]:
    if ax is None:
        fig, resolved_ax = plt.subplots(figsize=figsize)
        return fig, resolved_ax
    if not isinstance(ax, Axes):
        raise PaymosConfigurationError("ax must be a matplotlib.axes.Axes instance or None.")
    parent_fig = ax.figure
    if hasattr(parent_fig, "figure") and isinstance(parent_fig.figure, Figure):
        return parent_fig.figure, ax
    if not isinstance(parent_fig, Figure):
        raise PaymosConfigurationError("Provided Axes is not attached to a matplotlib Figure.")
    return parent_fig, ax


def _style_axes(
    ax: Axes,
    *,
    title: str,
    xlabel: str = "",
    ylabel: str = "",
    grid_axis: str = "x",
) -> None:
    ax.set_title(
        title,
        fontsize=12,
        fontweight="semibold",
        color=PALETTE["text"],
        pad=16,
        parse_math=False,
    )
    if xlabel:
        ax.set_xlabel(xlabel, fontsize=10, color=PALETTE["muted_text"], labelpad=8, parse_math=False)
    if ylabel:
        ax.set_ylabel(ylabel, fontsize=10, color=PALETTE["muted_text"], labelpad=8, parse_math=False)

    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.spines["left"].set_color(PALETTE["spine"])
    ax.spines["bottom"].set_color(PALETTE["spine"])
    ax.tick_params(colors=PALETTE["muted_text"], labelsize=9)
    ax.set_axisbelow(True)
    if grid_axis in ("x", "y", "both"):
        ax.grid(axis=grid_axis, linestyle="--", linewidth=0.6, color=PALETTE["grid"], alpha=0.9)


def _render_empty_state(ax: Axes, message: str, *, title: str) -> None:
    _style_axes(ax, title=title, grid_axis="")
    ax.set_xticks([])
    ax.set_yticks([])
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    ax.text(
        0.5,
        0.5,
        message,
        ha="center",
        va="center",
        fontsize=10,
        color=PALETTE["muted_text"],
        transform=ax.transAxes,
        parse_math=False,
    )


def _safe_err_val(value: Any) -> str:
    return redact_and_truncate(str(value), 64)


def _validate_currency_code(raw: Any, *, field_name: str = "currency") -> str:
    if not isinstance(raw, str) or not raw.strip():
        raise PaymosConfigurationError(f"Record {field_name} must be a non-empty string.")
    code = raw.strip().upper()
    if not is_supported_currency(code):
        raise PaymosConfigurationError(
            f"Unsupported Paymos currency {_safe_err_val(code)!r}: expected one of the 45 fiats, "
            "4 stablecoins (USDT, USDC, USD1, DAI), or gold-backed XAUT."
        )
    return code


def _extract_currency_from_record(rec: Mapping[str, Any]) -> str | None:
    candidates: list[Any] = [rec.get("currency")]
    payment = rec.get("payment")
    if isinstance(payment, Mapping):
        candidates.append(payment.get("currency"))
    order = rec.get("order")
    if isinstance(order, Mapping):
        candidates.append(order.get("currency"))

    for raw in candidates:
        if raw is None:
            continue
        return _validate_currency_code(raw)
    return None


def _extract_network_from_record(rec: Mapping[str, Any]) -> str:
    candidates: list[Any] = [rec.get("network")]
    payment = rec.get("payment")
    if isinstance(payment, Mapping):
        candidates.append(payment.get("network"))
    order = rec.get("order")
    if isinstance(order, Mapping):
        candidates.append(order.get("network"))

    for raw in candidates:
        if raw is None:
            continue
        if not isinstance(raw, str) or not raw.strip():
            raise PaymosConfigurationError("Record network must be a non-empty string.")
        net = raw.strip().upper()
        if not is_deposit_network(net):
            raise PaymosConfigurationError(
                f"Unsupported Paymos network {_safe_err_val(net)!r}: expected one of the 13 mainnet deposit networks."
            )
        return net
    raise PaymosConfigurationError("Record is missing a Paymos network field.")


def _extract_amount_and_currency_from_record(rec: Mapping[str, Any]) -> tuple[Decimal, str | None]:
    """Extract ``(amount, currency)`` from the SAME sub-object level to prevent cross-level mismatch.

    Precedence:
    1. Top-level ``amount`` or ``gross`` paired with top-level ``currency``
    2. ``payment.paid`` or ``payment.expected`` paired with ``payment.currency``
    3. ``order.amount`` paired with ``order.currency``
    """
    for field in ("amount", "gross"):
        raw = rec.get(field)
        if raw is not None:
            amt = _parse_exact_non_negative_decimal(raw, field_name=field)
            raw_cur = rec.get("currency")
            cur = _validate_currency_code(raw_cur) if raw_cur is not None else None
            return amt, cur

    payment = rec.get("payment")
    if isinstance(payment, Mapping):
        for field in ("paid", "expected"):
            raw = payment.get(field)
            if raw is not None:
                amt = _parse_exact_non_negative_decimal(raw, field_name=f"payment.{field}")
                raw_cur = payment.get("currency")
                cur = _validate_currency_code(raw_cur, field_name="payment.currency") if raw_cur is not None else None
                return amt, cur

    order = rec.get("order")
    if isinstance(order, Mapping):
        raw = order.get("amount")
        if raw is not None:
            amt = _parse_exact_non_negative_decimal(raw, field_name="order.amount")
            raw_cur = order.get("currency")
            cur = _validate_currency_code(raw_cur, field_name="order.currency") if raw_cur is not None else None
            return amt, cur

    raise PaymosConfigurationError(
        "Record is missing a monetary amount field ('amount', 'gross', 'payment.paid', "
        "'payment.expected', or 'order.amount')."
    )


def _min_decimals_for_currencies(currencies: set[str]) -> int:
    if len(currencies) == 1:
        only = next(iter(currencies))
        minor = currency_minor_units(only)
        if minor is not None:
            return minor
    return 2


def _validate_homogeneous_volume_currencies(
    currencies: set[str],
    *,
    saw_missing_currency: bool = False,
) -> str:
    """Enforce strict asset-class separation before summing monetary volumes.

    NEVER allows summing gold-backed ``XAUT`` (troy ounces) with USD stablecoins
    or fiat currencies, NEVER allows summing currency-tagged records together with
    untagged records, and NEVER allows summing distinct non-USD fiat currencies.
    Returns a clean axis unit label.
    """
    if currencies and saw_missing_currency:
        joined = ", ".join(sorted(currencies))
        raise PaymosConfigurationError(
            f"Cannot sum currency-tagged records ({joined}) together with untagged records "
            "lacking a currency field; ensure every record declares its currency or use metric='count'."
        )
    if not currencies:
        return "Volume"
    if len(currencies) == 1:
        only = next(iter(currencies))
        if is_gold_backed_asset(only):
            return "XAUT (troy oz, gold-backed)"
        return only

    has_gold = any(is_gold_backed_asset(c) for c in currencies)
    if has_gold:
        raise PaymosConfigurationError(
            "Cannot sum gold-backed XAUT (troy ounces) with stablecoins or fiat currencies; "
            "filter with currency='XAUT' or a specific currency, or use metric='count'."
        )

    usd_like = frozenset(STABLECOINS) | {"USD"}
    if currencies.issubset(usd_like):
        if currencies.issubset(frozenset(STABLECOINS)):
            return "USD-pegged stablecoins (USDT/USDC/USD1/DAI)"
        return "USD / USD-pegged stablecoins"

    joined = ", ".join(sorted(currencies))
    raise PaymosConfigurationError(
        f"Cannot sum heterogeneous currencies ({joined}) without filtering; "
        "pass currency='<CODE>' or use metric='count'."
    )


def _parse_utc_timestamp(value: Any, *, field_name: str) -> datetime:
    """Parse a Unix int, aware ``datetime``, or timezone-aware RFC 3339 string within safe UTC bounds (1970..2100)."""
    if isinstance(value, bool):
        raise PaymosConfigurationError(f"{field_name} must be a Unix int, aware datetime, or RFC 3339 string.")
    if isinstance(value, int):
        if value < 0 or value > _MAX_UTC_UNIX_SECONDS:
            raise PaymosConfigurationError(
                f"{field_name} Unix timestamp must be between 0 and {_MAX_UTC_UNIX_SECONDS} "
                "(1970-01-01T00:00:00Z to 2100-12-31T23:59:59Z)."
            )
        return _EPOCH_UTC + timedelta(seconds=value)
    if isinstance(value, datetime):
        if value.tzinfo is None or value.utcoffset() is None:
            raise PaymosConfigurationError(
                f"{field_name} datetime must be timezone-aware (UTC recommended)."
            )
        try:
            dt_utc = value.astimezone(timezone.utc)
        except OverflowError as exc:
            raise PaymosConfigurationError(
                f"{field_name} datetime overflows UTC conversion bounds."
            ) from exc
        if dt_utc < _MIN_UTC_DATETIME or dt_utc > _MAX_UTC_DATETIME:
            raise PaymosConfigurationError(
                f"{field_name} must be between 1970-01-01T00:00:00Z and 2100-12-31T23:59:59Z."
            )
        return dt_utc
    if isinstance(value, str):
        stripped = value.strip()
        if not stripped or not _ISO_TZ_RE.fullmatch(stripped):
            raise PaymosConfigurationError(
                f"{field_name} string must be an RFC 3339 UTC/offset timestamp (e.g. '2026-12-19T12:00:00Z')."
            )
        normalized = stripped[:-1] + "+00:00" if stripped.endswith("Z") else stripped
        # Python 3.10 fromisoformat supports up to 6 fractional digits (microseconds).
        if "." in normalized:
            head, tail = normalized.split(".", 1)
            tz_pos = max(tail.rfind("+"), tail.rfind("-"))
            frac = tail[:tz_pos]
            tz_part = tail[tz_pos:]
            frac_padded = frac[:6].ljust(6, "0")
            normalized = f"{head}.{frac_padded}{tz_part}"
        try:
            dt = datetime.fromisoformat(normalized)
        except ValueError as exc:
            raise PaymosConfigurationError(f"{field_name} is not a valid RFC 3339 timestamp.") from exc
        if dt.tzinfo is None or dt.utcoffset() is None:
            raise PaymosConfigurationError(f"{field_name} must include a timezone offset or 'Z'.")
        try:
            dt_utc = dt.astimezone(timezone.utc)
        except OverflowError as exc:
            raise PaymosConfigurationError(
                f"{field_name} timestamp overflows UTC conversion bounds."
            ) from exc
        if dt_utc < _MIN_UTC_DATETIME or dt_utc > _MAX_UTC_DATETIME:
            raise PaymosConfigurationError(
                f"{field_name} must be between 1970-01-01T00:00:00Z and 2100-12-31T23:59:59Z."
            )
        return dt_utc
    raise PaymosConfigurationError(
        f"{field_name} must be a Unix integer timestamp, timezone-aware datetime, or RFC 3339 string."
    )


def _extract_timestamp_from_record(rec: Mapping[str, Any]) -> datetime:
    for key in ("completed_at", "settled_at", "confirmed_at", "created_at", "occurred_at", "timestamp"):
        raw = rec.get(key)
        if raw is not None:
            return _parse_utc_timestamp(raw, field_name=key)
    raise PaymosConfigurationError(
        "Record is missing a timestamp field ('completed_at', 'settled_at', 'confirmed_at', "
        "'created_at', 'occurred_at', or 'timestamp')."
    )


def _truncate_utc_bucket(dt: datetime, bucket: str) -> datetime:
    utc_dt = dt.astimezone(timezone.utc)
    if bucket == "hour":
        return utc_dt.replace(minute=0, second=0, microsecond=0)
    if bucket == "day":
        return utc_dt.replace(hour=0, minute=0, second=0, microsecond=0)
    if bucket == "week":
        monday = utc_dt - timedelta(days=utc_dt.weekday())
        return monday.replace(hour=0, minute=0, second=0, microsecond=0)
    if bucket == "month":
        return utc_dt.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    raise PaymosConfigurationError(
        f"Unsupported bucket {_safe_err_val(bucket)!r}: expected one of {', '.join(SUPPORTED_TIME_BUCKETS)}."
    )


def plot_balances(
    balances: Iterable[Mapping[str, Any]],
    *,
    ax: Axes | None = None,
    title: str = "Paymos Merchant Available Balances",
    include_zero: bool = False,
    show_values: bool = True,
    max_records: int = DEFAULT_MAX_RECORDS,
) -> tuple[Figure, Axes]:
    """Plot a horizontal bar chart of Paymos merchant available balances.

    Clearly separates the 4 USD-pegged stablecoins (``USDT``, ``USDC``, ``USD1``,
    ``DAI``) from gold-backed ``XAUT`` (troy ounces) and NEVER sums ``XAUT``
    with stablecoins. Aggregates exact ``Decimal`` balances before converting
    bar widths to ``float``.
    """
    if not isinstance(include_zero, bool):
        raise PaymosConfigurationError("include_zero must be a bool.")
    if not isinstance(show_values, bool):
        raise PaymosConfigurationError("show_values must be a bool.")
    clean_title = _sanitize_chart_text(title, fallback="Paymos Merchant Available Balances")

    totals: dict[str, Decimal] = {asset: Decimal("0") for asset in CRYPTO_CURRENCIES}
    seen_assets: set[str] = set()

    with localcontext() as ctx:
        ctx.prec = 50
        for row in _iter_bounded_records(balances, name="balances", max_records=max_records):
            raw_currency = row.get("currency")
            if not isinstance(raw_currency, str) or not raw_currency.strip():
                raise PaymosConfigurationError("Each balance entry must include a string 'currency'.")
            currency = raw_currency.strip().upper()
            if not is_crypto_currency(currency):
                raise PaymosConfigurationError(
                    f"Unsupported balance currency {_safe_err_val(currency)!r}: expected one of the 4 stablecoins "
                    "(USDT, USDC, USD1, DAI) or gold-backed XAUT."
                )
            amount = _parse_exact_non_negative_decimal(row.get("available"), field_name="available")
            totals[currency] = totals[currency] + amount
            seen_assets.add(currency)

    ordered_assets: list[str] = []
    for asset in CRYPTO_CURRENCIES:
        if include_zero:
            ordered_assets.append(asset)
        elif asset in seen_assets and totals[asset] > 0:
            ordered_assets.append(asset)

    created_fig = ax is None
    fig, target_ax = _resolve_axes(ax, figsize=(8.5, max(3.6, 1.4 + 0.65 * max(len(ordered_assets), 1))))
    try:
        if not ordered_assets:
            _render_empty_state(target_ax, "No non-zero merchant balances to display.", title=clean_title)
            return fig, target_ax

        y_positions = list(range(len(ordered_assets)))
        bar_values = [float(totals[asset]) for asset in ordered_assets]
        bar_labels = [
            f"{asset} (gold-backed, oz)" if is_gold_backed_asset(asset) else asset
            for asset in ordered_assets
        ]
        bar_colors = [
            PALETTE["gold_backed"] if is_gold_backed_asset(asset) else PALETTE["stablecoin"]
            for asset in ordered_assets
        ]

        bars = target_ax.barh(
            y_positions,
            bar_values,
            color=bar_colors,
            height=0.58,
            edgecolor="#FFFFFF",
            linewidth=0.8,
        )

        has_stable = any(is_stablecoin(a) for a in ordered_assets)
        has_gold = any(is_gold_backed_asset(a) for a in ordered_assets)
        for asset, bar in zip(ordered_assets, bars):
            if is_gold_backed_asset(asset):
                bar.set_hatch("//")
                bar.set_edgecolor("#785C12")

        if has_stable and has_gold:
            gold_idx = next(idx for idx, a in enumerate(ordered_assets) if is_gold_backed_asset(a))
            target_ax.axhline(
                gold_idx - 0.5,
                color=PALETTE["divider"],
                linestyle=":",
                linewidth=1.0,
            )

        target_ax.set_yticks(y_positions)
        target_ax.set_yticklabels(bar_labels)
        target_ax.invert_yaxis()

        max_val = max(bar_values) if bar_values else 0.0
        if max_val > 0.0:
            target_ax.set_xlim(0.0, max_val * 1.28)
        else:
            target_ax.set_xlim(0.0, 1.0)

        if show_values:
            pad = max_val * 0.02 if max_val > 0.0 else 0.02
            for asset, bar, y in zip(ordered_assets, bars, y_positions):
                dec_val = totals[asset]
                if is_gold_backed_asset(asset):
                    val_text = f"{_format_decimal_label(dec_val, min_decimals=6)} oz (gold-backed)"
                else:
                    val_text = f"{_format_decimal_label(dec_val, min_decimals=2)} {asset}"
                target_ax.text(
                    bar.get_width() + pad,
                    y,
                    val_text,
                    va="center",
                    ha="left",
                    fontsize=9,
                    color=PALETTE["text"],
                    parse_math=False,
                )

        with localcontext() as ctx:
            ctx.prec = 50
            stable_total = sum((totals[c] for c in STABLECOINS), Decimal("0"))
            xaut_total = totals["XAUT"]

        summary_parts: list[str] = []
        if has_stable:
            summary_parts.append(
                f"Stablecoins total (USDT/USDC/USD1/DAI): {_format_decimal_label(stable_total, min_decimals=2)}"
            )
        if has_gold:
            summary_parts.append(
                f"Gold-backed XAUT: {_format_decimal_label(xaut_total, min_decimals=6)} oz "
                "(separate unit, not summed with stablecoins)"
            )

        xlabel = (
            "Available Balance (native asset units — XAUT in troy oz, separate from USD stablecoins)"
            if has_gold
            else "Available Balance (USD-pegged stablecoin units)"
        )
        _style_axes(target_ax, title=clean_title, xlabel=xlabel, grid_axis="x")

        if summary_parts:
            target_ax.text(
                0.0,
                1.01,
                "  |  ".join(summary_parts),
                transform=target_ax.transAxes,
                ha="left",
                va="bottom",
                fontsize=8.5,
                color=PALETTE["muted_text"],
                parse_math=False,
            )

        legend_handles: list[Patch] = []
        if has_stable:
            legend_handles.append(
                Patch(facecolor=PALETTE["stablecoin"], label="Stablecoins (USDT, USDC, USD1, DAI)")
            )
        if has_gold:
            legend_handles.append(
                Patch(
                    facecolor=PALETTE["gold_backed"],
                    edgecolor="#785C12",
                    hatch="//",
                    label="Gold-backed XAUT (troy oz, separate unit)",
                )
            )
        if legend_handles:
            target_ax.legend(handles=legend_handles, frameon=False, loc="lower right", fontsize=8.5)

        return fig, target_ax
    except BaseException:
        if created_fig:
            plt.close(fig)
        raise


def plot_invoice_status_funnel(
    invoices: Iterable[Mapping[str, Any]],
    *,
    ax: Axes | None = None,
    title: str = "Paymos Invoice Status Breakdown",
    show_zero_statuses: bool = True,
    show_values: bool = True,
    max_records: int = DEFAULT_MAX_RECORDS,
) -> tuple[Figure, Axes]:
    """Plot canonical 9-status Paymos ``InvoiceStatus`` breakdown chart.

    Counts invoices across Paymos's exact 9 canonical statuses
    (``awaiting_client``, ``awaiting_payment``, ``confirming``,
    ``underpaid_waiting``, ``paid``, ``paid_over``, ``underpaid``, ``expired``,
    ``cancelled``) color-coded by lifecycle category (``open``, ``settled``,
    ``failed``).
    """
    if not isinstance(show_zero_statuses, bool):
        raise PaymosConfigurationError("show_zero_statuses must be a bool.")
    if not isinstance(show_values, bool):
        raise PaymosConfigurationError("show_values must be a bool.")
    clean_title = _sanitize_chart_text(title, fallback="Paymos Invoice Status Breakdown")

    counts: dict[str, int] = {status: 0 for status in INVOICE_STATUSES}
    total = 0

    for row in _iter_bounded_records(invoices, name="invoices", max_records=max_records):
        raw_status = row.get("status")
        if not isinstance(raw_status, str) or not raw_status.strip():
            raise PaymosConfigurationError("Each invoice record must include a string 'status'.")
        status = raw_status.strip()
        if not is_invoice_status(status):
            raise PaymosConfigurationError(
                f"Unsupported Paymos InvoiceStatus {_safe_err_val(status)!r}: expected one of "
                f"{', '.join(INVOICE_STATUSES)}."
            )
        counts[status] += 1
        total += 1

    statuses_to_plot = [
        status for status in INVOICE_STATUSES if show_zero_statuses or counts[status] > 0
    ]

    created_fig = ax is None
    fig, target_ax = _resolve_axes(
        ax,
        figsize=(9.0, max(4.2, 1.5 + 0.48 * max(len(statuses_to_plot), 1))),
    )
    try:
        if not statuses_to_plot:
            _render_empty_state(target_ax, "No invoices to display.", title=clean_title)
            return fig, target_ax

        y_positions = list(range(len(statuses_to_plot)))
        bar_counts = [counts[s] for s in statuses_to_plot]
        category_color = {
            "open": PALETTE["status_open"],
            "settled": PALETTE["status_settled"],
            "failed": PALETTE["status_failed"],
        }
        bar_colors = [category_color[INVOICE_STATUS_CATEGORIES[s]] for s in statuses_to_plot]

        bars = target_ax.barh(
            y_positions,
            bar_counts,
            color=bar_colors,
            height=0.62,
            edgecolor="#FFFFFF",
            linewidth=0.8,
        )
        target_ax.set_yticks(y_positions)
        target_ax.set_yticklabels([_STATUS_LABELS[s] for s in statuses_to_plot])
        target_ax.invert_yaxis()

        max_count = max(bar_counts) if bar_counts else 0
        target_ax.set_xlim(0, max(max_count * 1.24, 1.0))

        if show_values:
            pad = max(max_count * 0.02, 0.03)
            with localcontext() as ctx:
                ctx.prec = 28
                for bar, y, count in zip(bars, y_positions, bar_counts):
                    if total > 0:
                        pct = (Decimal(count) * Decimal(100)) / Decimal(total)
                        label = f"{count:,} ({pct:.1f}%)"
                    else:
                        label = "0 (0.0%)"
                    target_ax.text(
                        bar.get_width() + pad,
                        y,
                        label,
                        va="center",
                        ha="left",
                        fontsize=9,
                        color=PALETTE["text"],
                        parse_math=False,
                    )

        _style_axes(target_ax, title=clean_title, xlabel="Invoice Count", grid_axis="x")

        settled_count = counts["paid"] + counts["paid_over"]
        if total > 0:
            with localcontext() as ctx:
                ctx.prec = 28
                settled_pct = (Decimal(settled_count) * Decimal(100)) / Decimal(total)
            subtitle = f"Total invoices: {total:,}  |  Settled (paid + paid_over): {settled_count:,} ({settled_pct:.1f}%)"
        else:
            subtitle = "Total invoices: 0"
        target_ax.text(
            0.0,
            1.01,
            subtitle,
            transform=target_ax.transAxes,
            ha="left",
            va="bottom",
            fontsize=8.5,
            color=PALETTE["muted_text"],
            parse_math=False,
        )

        legend_handles = [
            Patch(facecolor=PALETTE["status_open"], label="Open"),
            Patch(facecolor=PALETTE["status_settled"], label="Settled"),
            Patch(facecolor=PALETTE["status_failed"], label="Terminal / Failed"),
        ]
        target_ax.legend(handles=legend_handles, frameon=False, loc="lower right", fontsize=8.5)
        return fig, target_ax
    except BaseException:
        if created_fig:
            plt.close(fig)
        raise


def plot_network_volume(
    records: Iterable[Mapping[str, Any]],
    *,
    metric: str = "volume",
    currency: str | None = None,
    ax: Axes | None = None,
    title: str | None = None,
    include_zero_networks: bool = False,
    show_values: bool = True,
    max_records: int = DEFAULT_MAX_RECORDS,
) -> tuple[Figure, Axes]:
    """Plot volume or count distribution across Paymos's 13 supported mainnet deposit networks.

    Strictly rejects unknown networks, enforces exact ``Decimal`` volume aggregation,
    refuses to sum gold-backed ``XAUT`` troy ounces together with USD-pegged stablecoins
    or conflicting fiats, and clearly flags ``NEAR`` and ``SUI`` as deposit-only networks
    (no withdrawals).
    """
    if metric not in ("volume", "count"):
        raise PaymosConfigurationError("metric must be 'volume' or 'count'.")
    if not isinstance(include_zero_networks, bool):
        raise PaymosConfigurationError("include_zero_networks must be a bool.")
    if not isinstance(show_values, bool):
        raise PaymosConfigurationError("show_values must be a bool.")

    currency_filter: str | None = None
    if currency is not None:
        if not isinstance(currency, str) or not currency.strip():
            raise PaymosConfigurationError("currency filter must be a non-empty currency code or None.")
        candidate = currency.strip().upper()
        if not is_supported_currency(candidate):
            raise PaymosConfigurationError(
                f"Unsupported Paymos currency filter: {_safe_err_val(candidate)!r}."
            )
        currency_filter = candidate

    default_title = (
        "Paymos Volume by Mainnet Network" if metric == "volume" else "Paymos Transaction Count by Mainnet Network"
    )
    if currency_filter is not None:
        default_title = f"{default_title} ({currency_filter})"
    clean_title = _sanitize_chart_text(title, fallback=default_title)

    volumes: dict[str, Decimal] = {net: Decimal("0") for net in DEPOSIT_NETWORKS}
    counts: dict[str, int] = {net: 0 for net in DEPOSIT_NETWORKS}
    observed_currencies: set[str] = set()
    saw_missing_currency = False
    included_records = 0

    with localcontext() as ctx:
        ctx.prec = 50
        for row in _iter_bounded_records(records, name="records", max_records=max_records):
            net = _extract_network_from_record(row)
            if metric == "volume":
                amt, rec_currency = _extract_amount_and_currency_from_record(row)
            else:
                amt = Decimal("0")
                rec_currency = _extract_currency_from_record(row)

            if currency_filter is not None:
                if rec_currency is None:
                    raise PaymosConfigurationError(
                        "Cannot apply currency filter to a record without a currency field."
                    )
                if rec_currency != currency_filter:
                    continue

            if rec_currency is not None:
                observed_currencies.add(rec_currency)
            elif metric == "volume":
                saw_missing_currency = True

            if metric == "volume":
                volumes[net] = volumes[net] + amt
            counts[net] += 1
            included_records += 1

    unit_label = "Transaction Count"
    if metric == "volume" and included_records > 0:
        unit_label = _validate_homogeneous_volume_currencies(
            observed_currencies,
            saw_missing_currency=saw_missing_currency,
        )

    network_rank = {net: idx for idx, net in enumerate(DEPOSIT_NETWORKS)}
    if metric == "volume":
        selected = [
            net for net in DEPOSIT_NETWORKS if include_zero_networks or volumes[net] > 0
        ]
        selected.sort(key=lambda n: (-volumes[n], network_rank[n]))
    else:
        selected = [
            net for net in DEPOSIT_NETWORKS if include_zero_networks or counts[net] > 0
        ]
        selected.sort(key=lambda n: (-counts[n], network_rank[n]))

    created_fig = ax is None
    fig, target_ax = _resolve_axes(
        ax,
        figsize=(9.2, max(4.0, 1.5 + 0.45 * max(len(selected), 1))),
    )
    try:
        if not selected:
            _render_empty_state(target_ax, "No network records to display.", title=clean_title)
            return fig, target_ax

        y_positions = list(range(len(selected)))
        values_float = [
            float(volumes[net]) if metric == "volume" else float(counts[net]) for net in selected
        ]
        labels = [
            f"{net} (deposit-only)" if net in _DEPOSIT_ONLY_SET else net for net in selected
        ]
        colors = [
            PALETTE["network_deposit_only"] if net in _DEPOSIT_ONLY_SET else PALETTE["network_full"]
            for net in selected
        ]

        bars = target_ax.barh(
            y_positions,
            values_float,
            color=colors,
            height=0.60,
            edgecolor="#FFFFFF",
            linewidth=0.8,
        )

        has_deposit_only = any(net in _DEPOSIT_ONLY_SET for net in selected)
        has_full = any(net not in _DEPOSIT_ONLY_SET for net in selected)
        for net, bar in zip(selected, bars):
            if net in _DEPOSIT_ONLY_SET:
                bar.set_hatch("//")
                bar.set_edgecolor("#92400E")

        target_ax.set_yticks(y_positions)
        target_ax.set_yticklabels(labels)
        target_ax.invert_yaxis()

        max_val = max(values_float) if values_float else 0.0
        target_ax.set_xlim(0.0, max_val * 1.24 if max_val > 0.0 else 1.0)

        if show_values:
            pad = max_val * 0.02 if max_val > 0.0 else 0.02
            min_dp = _min_decimals_for_currencies(observed_currencies)
            for net, bar, y in zip(selected, bars, y_positions):
                if metric == "volume":
                    val_text = _format_decimal_label(volumes[net], min_decimals=min_dp)
                else:
                    val_text = f"{counts[net]:,}"
                target_ax.text(
                    bar.get_width() + pad,
                    y,
                    val_text,
                    va="center",
                    ha="left",
                    fontsize=9,
                    color=PALETTE["text"],
                    parse_math=False,
                )

        xlabel = f"Settled Volume ({unit_label})" if metric == "volume" else "Transaction Count"
        _style_axes(target_ax, title=clean_title, xlabel=xlabel, grid_axis="x")

        legend_handles: list[Patch] = []
        if has_full:
            legend_handles.append(
                Patch(facecolor=PALETTE["network_full"], label="Deposit & withdrawal network (11 supported)")
            )
        if has_deposit_only:
            legend_handles.append(
                Patch(
                    facecolor=PALETTE["network_deposit_only"],
                    edgecolor="#92400E",
                    hatch="//",
                    label="Deposit-only network (no withdrawals): NEAR, SUI",
                )
            )
        if legend_handles:
            target_ax.legend(handles=legend_handles, frameon=False, loc="lower right", fontsize=8.5)

        return fig, target_ax
    except BaseException:
        if created_fig:
            plt.close(fig)
        raise


def plot_settlement_timeseries(
    records: Iterable[Mapping[str, Any]],
    *,
    bucket: str = "day",
    currency: str | None = None,
    settled_only: bool = True,
    ax: Axes | None = None,
    title: str | None = None,
    max_records: int = DEFAULT_MAX_RECORDS,
) -> tuple[Figure, Axes]:
    """Plot a UTC time-series chart of settled Paymos invoice/deposit volume.

    Buckets records into exact UTC ``hour``, ``day``, ``week``, or ``month`` windows
    using exact ``Decimal`` summation before plotting. Refuses to sum gold-backed
    ``XAUT`` troy ounces together with USD-pegged stablecoins or conflicting fiat currencies.
    """
    if bucket not in SUPPORTED_TIME_BUCKETS:
        raise PaymosConfigurationError(
            f"Unsupported bucket {_safe_err_val(bucket)!r}: expected one of {', '.join(SUPPORTED_TIME_BUCKETS)}."
        )
    if not isinstance(settled_only, bool):
        raise PaymosConfigurationError("settled_only must be a bool.")

    currency_filter: str | None = None
    if currency is not None:
        if not isinstance(currency, str) or not currency.strip():
            raise PaymosConfigurationError("currency filter must be a non-empty currency code or None.")
        candidate = currency.strip().upper()
        if not is_supported_currency(candidate):
            raise PaymosConfigurationError(
                f"Unsupported Paymos currency filter: {_safe_err_val(candidate)!r}."
            )
        currency_filter = candidate

    default_title = f"Paymos Settled Volume ({bucket.capitalize()} UTC)"
    if currency_filter is not None:
        default_title = f"{default_title} — {currency_filter}"
    clean_title = _sanitize_chart_text(title, fallback=default_title)

    buckets: dict[datetime, Decimal] = {}
    observed_currencies: set[str] = set()
    saw_missing_currency = False

    with localcontext() as ctx:
        ctx.prec = 50
        for row in _iter_bounded_records(records, name="records", max_records=max_records):
            raw_status = row.get("status")
            if raw_status is not None:
                if not isinstance(raw_status, str) or raw_status.strip() not in _ALL_KNOWN_RECORD_STATUSES:
                    raise PaymosConfigurationError(
                        f"Unsupported record status: {_safe_err_val(raw_status)!r}."
                    )
                if settled_only and raw_status.strip() not in _SETTLED_STATUSES:
                    continue

            amt, rec_currency = _extract_amount_and_currency_from_record(row)
            if currency_filter is not None:
                if rec_currency is None:
                    raise PaymosConfigurationError(
                        "Cannot apply currency filter to a record without a currency field."
                    )
                if rec_currency != currency_filter:
                    continue

            dt_utc = _extract_timestamp_from_record(row)
            if rec_currency is not None:
                observed_currencies.add(rec_currency)
            else:
                saw_missing_currency = True

            bucket_dt = _truncate_utc_bucket(dt_utc, bucket)
            buckets[bucket_dt] = buckets.get(bucket_dt, Decimal("0")) + amt

    # Validate currency homogeneity BEFORE creating a Figure so validation errors never leak figures.
    unit_label = (
        _validate_homogeneous_volume_currencies(
            observed_currencies,
            saw_missing_currency=saw_missing_currency,
        )
        if buckets
        else "Volume"
    )

    created_fig = ax is None
    fig, target_ax = _resolve_axes(ax, figsize=(9.5, 4.4))
    try:
        if not buckets:
            _render_empty_state(target_ax, "No settled volume records to display.", title=clean_title)
            return fig, target_ax

        sorted_keys = sorted(buckets.keys())
        y_decimals = [buckets[k] for k in sorted_keys]
        y_floats = [float(v) for v in y_decimals]
        min_dp = _min_decimals_for_currencies(observed_currencies)

        if len(sorted_keys) == 1:
            dt0 = sorted_keys[0]
            target_ax.plot(
                [dt0],
                y_floats,
                marker="o",
                markersize=7,
                color=PALETTE["timeseries_line"],
                linestyle="-",
                linewidth=2.0,
            )
            span = timedelta(hours=12) if bucket == "hour" else timedelta(days=1)
            target_ax.set_xlim(dt0 - span, dt0 + span)
            target_ax.annotate(
                _format_decimal_label(y_decimals[0], min_decimals=min_dp),
                xy=(dt0, y_floats[0]),
                xytext=(0, 8),
                textcoords="offset points",
                ha="center",
                fontsize=9,
                color=PALETTE["text"],
                parse_math=False,
            )
        else:
            target_ax.plot(
                sorted_keys,
                y_floats,
                marker="o",
                markersize=5,
                color=PALETTE["timeseries_line"],
                linewidth=2.0,
            )
            target_ax.fill_between(
                sorted_keys,
                0.0,
                y_floats,
                color=PALETTE["timeseries_line"],
                alpha=0.14,
            )

        max_y = max(y_floats) if y_floats else 0.0
        target_ax.set_ylim(0.0, max_y * 1.18 if max_y > 0.0 else 1.0)

        locator = mdates.AutoDateLocator(tz=timezone.utc, maxticks=8)
        formatter = mdates.ConciseDateFormatter(locator, tz=timezone.utc)
        target_ax.xaxis.set_major_locator(locator)
        target_ax.xaxis.set_major_formatter(formatter)

        _style_axes(
            target_ax,
            title=clean_title,
            xlabel=f"Settlement Window ({bucket}, UTC)",
            ylabel=f"Settled Volume ({unit_label})",
            grid_axis="y",
        )

        with localcontext() as ctx:
            ctx.prec = 50
            grand_total = sum(y_decimals, Decimal("0"))
        target_ax.text(
            0.0,
            1.01,
            f"Buckets: {len(sorted_keys):,}  |  Total settled: {_format_decimal_label(grand_total, min_decimals=min_dp)}",
            transform=target_ax.transAxes,
            ha="left",
            va="bottom",
            fontsize=8.5,
            color=PALETTE["muted_text"],
            parse_math=False,
        )

        return fig, target_ax
    except BaseException:
        if created_fig:
            plt.close(fig)
        raise


def _resolve_export_format(path: Path | None, fmt: str | None) -> str:
    if fmt is not None:
        if not isinstance(fmt, str) or not fmt.strip():
            raise PaymosConfigurationError("fmt must be 'png' or 'svg'.")
        clean_fmt = fmt.strip().lower().lstrip(".")
        if clean_fmt not in SUPPORTED_EXPORT_FORMATS:
            raise PaymosConfigurationError(
                f"Unsupported export format {_safe_err_val(fmt)!r}: only 'png' and 'svg' are supported."
            )
        if path is not None and path.suffix:
            ext = path.suffix.lower().lstrip(".")
            if ext != clean_fmt:
                raise PaymosConfigurationError(
                    f"Export path suffix '.{_safe_err_val(ext)}' does not match requested format '{clean_fmt}'."
                )
        return clean_fmt

    if path is None:
        return "png"
    ext = path.suffix.lower().lstrip(".")
    if ext not in SUPPORTED_EXPORT_FORMATS:
        raise PaymosConfigurationError(
            "Export path must end with '.png' or '.svg' (or pass fmt='png'/'svg')."
        )
    return ext


def _validate_figure_export_dimensions(fig: Figure, dpi: int | float) -> None:
    size = fig.get_size_inches()
    if len(size) != 2:
        raise PaymosConfigurationError("Figure must have 2D (width, height) dimensions.")
    w_in, h_in = float(size[0]), float(size[1])
    if (
        not math.isfinite(w_in)
        or not math.isfinite(h_in)
        or w_in <= 0.0
        or h_in <= 0.0
        or w_in > MAX_FIGURE_INCHES
        or h_in > MAX_FIGURE_INCHES
    ):
        raise PaymosConfigurationError(
            f"Figure dimensions must be finite and within (0, {MAX_FIGURE_INCHES:g}] inches."
        )
    w_px = w_in * float(dpi)
    h_px = h_in * float(dpi)
    if (
        w_px > MAX_EXPORT_DIMENSION_PX
        or h_px > MAX_EXPORT_DIMENSION_PX
        or (w_px * h_px) > MAX_EXPORT_PIXELS
    ):
        raise PaymosConfigurationError(
            f"Export pixel dimensions ({int(w_px)}x{int(h_px)}) exceed maximum allowed bounds "
            f"(max {MAX_EXPORT_DIMENSION_PX}px per side, {MAX_EXPORT_PIXELS:,} total pixels)."
        )


def _reject_symlink_ancestors_and_non_regular_leaf(target: Path) -> None:
    if target.is_absolute():
        candidates = [p for p in reversed(target.parents) if p != p.parent] + [target]
    else:
        candidates = []
        acc: Path | None = None
        for part in target.parts:
            acc = Path(part) if acc is None else acc / part
            candidates.append(acc)

    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    for node in candidates:
        try:
            st = os.lstat(node)
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise PaymosConfigurationError("Export path could not be inspected safely.") from exc
        if stat.S_ISLNK(st.st_mode) or node.is_symlink():
            raise PaymosConfigurationError(
                "Refusing to write chart export through or onto a symbolic link."
            )
        file_attrs = getattr(st, "st_file_attributes", 0)
        if reparse_flag and (file_attrs & reparse_flag):
            raise PaymosConfigurationError(
                "Refusing to write chart export through or onto a reparse point or junction."
            )
        if node == target:
            if stat.S_ISDIR(st.st_mode):
                raise PaymosConfigurationError("Export path points to a directory, not a file.")
            if not stat.S_ISREG(st.st_mode):
                raise PaymosConfigurationError("Export path must point to a regular file.")
        elif not stat.S_ISDIR(st.st_mode):
            raise PaymosConfigurationError("Export path parent component is not a directory.")


def export_figure(
    fig: Figure,
    path: str | os.PathLike[str] | BinaryIO,
    *,
    dpi: int | float = 150,
    fmt: str | None = None,
    close: bool = True,
) -> Path | None:
    """Safely export a Matplotlib ``Figure`` to PNG or SVG and clean up figure resources.

    Enforces:
    - Safe format allowlist (``png`` and ``svg`` only)
    - Bounded DPI (``1..1200``), finite figure size (``<= 100 in``), and bounded
      raster dimensions (``<= 16,384 px`` per side, ``<= 64,000,000`` total pixels)
    - Rejection of ``..`` traversal, symlink/reparse ancestors, FIFOs/devices/directories,
      control characters, and NUL bytes
    - In-memory rendering before directory creation or atomic ``O_NOFOLLOW`` file write
    - Deterministic cleanup via ``plt.close(fig)`` inside ``finally`` when ``close=True``
    """
    if not isinstance(fig, Figure):
        raise PaymosConfigurationError("fig must be a matplotlib.figure.Figure instance.")
    if not isinstance(close, bool):
        raise PaymosConfigurationError("close must be a bool.")

    try:
        if (
            isinstance(dpi, bool)
            or not isinstance(dpi, (int, float))
            or not math.isfinite(dpi)
            or dpi < 1
            or dpi > MAX_EXPORT_DPI
        ):
            raise PaymosConfigurationError(
                f"dpi must be a finite number between 1 and {MAX_EXPORT_DPI}."
            )
        _validate_figure_export_dimensions(fig, dpi)

        if isinstance(path, (str, os.PathLike)):
            raw_path = os.fspath(path)
            if (
                not isinstance(raw_path, str)
                or not raw_path.strip()
                or "\x00" in raw_path
                or contains_control_char(raw_path)
                or contains_lone_surrogate(raw_path)
            ):
                raise PaymosConfigurationError("Export path must be a non-empty valid UTF-8 path.")
            target = Path(raw_path)
            if ".." in target.parts:
                raise PaymosConfigurationError(
                    "Export path must not contain '..' parent-directory traversal segments."
                )
            resolved_fmt = _resolve_export_format(target, fmt)
            _reject_symlink_ancestors_and_non_regular_leaf(target)

            buf = io.BytesIO()
            metadata = {"Software": USER_AGENT} if resolved_fmt == "png" else {"Creator": USER_AGENT}
            fig.savefig(
                buf,
                format=resolved_fmt,
                dpi=dpi,
                bbox_inches="tight",
                metadata=metadata,
            )
            rendered_bytes = buf.getvalue()

            target.parent.mkdir(parents=True, exist_ok=True)
            _reject_symlink_ancestors_and_non_regular_leaf(target)

            flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
            if hasattr(os, "O_BINARY"):
                flags |= os.O_BINARY
            if hasattr(os, "O_NONBLOCK"):
                flags |= os.O_NONBLOCK

            try:
                fd = os.open(os.fspath(target), flags, 0o600)
            except OSError as exc:
                raise PaymosConfigurationError(
                    "Export path could not be opened safely (symlink, FIFO, directory, or permission error)."
                ) from exc
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    raise PaymosConfigurationError("Export path must resolve to a regular file.")
                with os.fdopen(fd, "wb") as handle:
                    fd = -1
                    handle.write(rendered_bytes)
            finally:
                if fd >= 0:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
            return target

        if isinstance(path, io.TextIOBase):
            raise PaymosConfigurationError("Stream export target must be a binary writable stream.")
        write_fn = getattr(path, "write", None)
        if not callable(write_fn):
            raise PaymosConfigurationError(
                "path must be a filesystem path (str / PathLike) or a binary writable stream."
            )
        resolved_fmt = _resolve_export_format(None, fmt)
        buf = io.BytesIO()
        metadata = {"Software": USER_AGENT} if resolved_fmt == "png" else {"Creator": USER_AGENT}
        fig.savefig(
            buf,
            format=resolved_fmt,
            dpi=dpi,
            bbox_inches="tight",
            metadata=metadata,
        )
        write_fn(buf.getvalue())
        return None
    finally:
        if close:
            plt.close(fig)
