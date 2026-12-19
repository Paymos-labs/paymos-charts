"""Catalog invariant tests and Python 3.10-safe pyproject.toml metadata checks."""

from __future__ import annotations

from pathlib import Path

from paymos_charts import (
    CRYPTO_CURRENCIES,
    CRYPTO_MINOR_UNITS,
    DEPOSIT_NETWORKS,
    DEPOSIT_ONLY_NETWORKS,
    FIAT_CURRENCIES,
    FIAT_MINOR_UNITS,
    GOLD_BACKED_ASSETS,
    INVOICE_STATUSES,
    PAYMENT_CHANNEL_NETWORKS,
    STABLECOINS,
    SUPPORTED_CURRENCIES,
    USER_AGENT,
    WEBHOOK_EVENTS,
    WITHDRAWAL_NETWORKS,
    __version__,
    asset_kind,
    currency_minor_units,
    invoice_status_category,
    is_crypto_currency,
    is_deposit_network,
    is_fiat_currency,
    is_gold_backed_asset,
    is_invoice_status,
    is_payment_channel_network,
    is_stablecoin,
    is_supported_currency,
    is_webhook_event,
    is_withdrawal_network,
)

PYPROJECT_PATH = Path(__file__).resolve().parent.parent / "pyproject.toml"


def test_assets_catalog_strictly_separates_stablecoins_and_xaut() -> None:
    assert STABLECOINS == ("USDT", "USDC", "USD1", "DAI")
    assert GOLD_BACKED_ASSETS == ("XAUT",)
    assert len(CRYPTO_CURRENCIES) == 5
    assert "XAUT" not in STABLECOINS
    for coin in STABLECOINS:
        assert is_stablecoin(coin) is True
        assert is_gold_backed_asset(coin) is False
        assert is_crypto_currency(coin) is True
        assert asset_kind(coin) == "stablecoin"
        assert CRYPTO_MINOR_UNITS[coin] == 2
        assert currency_minor_units(coin) == 2

    gold = GOLD_BACKED_ASSETS[0]
    assert is_stablecoin(gold) is False
    assert is_gold_backed_asset(gold) is True
    assert is_crypto_currency(gold) is True
    assert asset_kind(gold) == "gold_backed"
    assert CRYPTO_MINOR_UNITS[gold] == 6
    assert currency_minor_units(gold) == 6


def test_networks_catalog_13_deposit_vs_11_withdrawal_and_channels() -> None:
    assert len(DEPOSIT_NETWORKS) == 13
    assert len(WITHDRAWAL_NETWORKS) == 11
    assert PAYMENT_CHANNEL_NETWORKS == WITHDRAWAL_NETWORKS
    assert DEPOSIT_ONLY_NETWORKS == ("NEAR", "SUI")
    for net in DEPOSIT_NETWORKS:
        assert is_deposit_network(net) is True
    for net in WITHDRAWAL_NETWORKS:
        assert is_withdrawal_network(net) is True
        assert is_payment_channel_network(net) is True
    for dep_only in DEPOSIT_ONLY_NETWORKS:
        assert is_deposit_network(dep_only) is True
        assert is_withdrawal_network(dep_only) is False
        assert is_payment_channel_network(dep_only) is False


def test_fiats_catalog_45_currencies_exact_minor_units() -> None:
    assert len(FIAT_CURRENCIES) == 45
    assert len(FIAT_MINOR_UNITS) == 45
    assert len(SUPPORTED_CURRENCIES) == 50

    zero_dp = {code for code, dp in FIAT_MINOR_UNITS.items() if dp == 0}
    three_dp = {code for code, dp in FIAT_MINOR_UNITS.items() if dp == 3}
    two_dp = {code for code, dp in FIAT_MINOR_UNITS.items() if dp == 2}
    assert zero_dp == {"JPY", "KRW", "VND", "CLP"}
    assert three_dp == {"BHD", "KWD"}
    assert len(two_dp) == 39
    assert is_fiat_currency("USD") is True
    assert is_fiat_currency("USDT") is False
    assert is_supported_currency("JPY") is True
    assert is_supported_currency("BTC") is False


def test_statuses_and_18_webhook_events() -> None:
    assert INVOICE_STATUSES == (
        "awaiting_client",
        "awaiting_payment",
        "confirming",
        "underpaid_waiting",
        "paid",
        "paid_over",
        "underpaid",
        "expired",
        "cancelled",
    )
    assert len(INVOICE_STATUSES) == 9
    assert all(is_invoice_status(s) for s in INVOICE_STATUSES)
    assert invoice_status_category("paid") == "settled"
    assert invoice_status_category("paid_over") == "settled"
    assert invoice_status_category("confirming") == "open"
    assert invoice_status_category("cancelled") == "failed"

    assert len(WEBHOOK_EVENTS) == 18
    assert all(is_webhook_event(ev) for ev in WEBHOOK_EVENTS)
    assert sum(1 for ev in WEBHOOK_EVENTS if ev.startswith("invoice.")) == 9
    assert sum(1 for ev in WEBHOOK_EVENTS if ev.startswith("payment_channel.")) == 3
    assert sum(1 for ev in WEBHOOK_EVENTS if ev.startswith("withdrawal.")) == 6


def test_pyproject_metadata_compatible_with_python_310_and_mpl_third_party() -> None:
    # Plain-text verification works identically on Python 3.10 through 3.13.
    text = PYPROJECT_PATH.read_text(encoding="utf-8")
    assert 'name = "paymos-charts"' in text
    assert f'version = "{__version__}"' in text
    assert USER_AGENT == f"paymos-charts/{__version__}"
    assert 'requires-python = ">=3.10"' in text
    assert '"Framework :: Matplotlib"' in text
    assert '"matplotlib>=3.8"' in text
    assert 'license = "MIT"' in text
    assert "Paymos-labs/paymos-charts" in text
    assert "alex@paymos.io" in text
    assert "support@paymos.io" in text
