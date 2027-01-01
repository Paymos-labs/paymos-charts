# Changelog

All notable changes to `paymos-charts` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.2] - 2027-01-01

- fix(plugins): add missing CIs, restore 4 PyPI auto-triggers, harden 21 lockfile-less JS/TS workflows

## [1.0.1] - 2026-12-31

- fix(ecosystem): align version and workflow_dispatch assertions in django-cotton-paymos and matplotlib-paymos

## [1.0.0] - 2026-12-19

### Added
- Headless-safe Matplotlib chart functions in `paymos_charts.charts` returning `(fig, ax)` without mutating global `rcParams`:
  - `plot_balances()`: Horizontal bar chart across Paymos's 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`) and gold-backed `XAUT` (strictly separated in unit and annotations).
  - `plot_invoice_status_funnel()`: Canonical 9-status `InvoiceStatus` breakdown grouped by `open`, `settled`, and `failed`.
  - `plot_network_volume()`: Settled volume and transaction count distribution across all 13 mainnet deposit networks, flagging `NEAR` and `SUI` as deposit-only.
  - `plot_settlement_timeseries()`: UTC time-series volume aggregation (`hour`, `day`, `week`, `month`) with exact `Decimal` bucketing.
  - `export_figure()`: Safe PNG/SVG exporter with bounded DPI (`1..1200`), symlink protection, and automatic `plt.close(fig)` cleanup.
- Full Paymos Merchant API v1 client (`paymos_charts.client`), HMAC-SHA256 request signer (`paymos_charts.auth`), URL/path validator (`paymos_charts.validation`), constant-time `X-Webhook-Signature` verifier (`paymos_charts.webhook`), RFC 9457 `ProblemDetails` (`paymos_charts.problem_details`), and linear-time `O(N)` fail-closed secret redactor (`paymos_charts.redactor`).
- Self-contained 20/20 Paymos SDK conformance vector suite, IPv4 + IPv6 `[::1]` loopback HTTP server tests, and headless Matplotlib (`Agg`) rendering and PNG/SVG export tests.
