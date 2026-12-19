# paymos-charts

Headless-safe [Matplotlib](https://matplotlib.org/) financial charts, exact-`Decimal` settlement analytics, and full Merchant API v1 conformance for [Paymos](https://paymos.io).

`paymos-charts` depends **only on `matplotlib>=3.8`** and the Python standard library (`http.client`, `ssl`, `decimal`, `hmac`, `hashlib`, `json`) — zero extra runtime dependencies, zero global `rcParams` mutations, composable `(fig, ax)` APIs, exact `Decimal` aggregation before float plotting, and strict Paymos HMAC-SHA256 signing and webhook verification.

## Key Capabilities

- **Available Balance Breakdown (`plot_balances`):** Horizontal bar chart of merchant balances across the 4 USD-pegged stablecoins (`USDT`, `USDC`, `USD1`, `DAI`) and gold-backed `XAUT` — keeping `XAUT` (troy ounces, 6 invoice decimals) visually and mathematically separate from stablecoins and never summing ounces with USD stablecoins.
- **Invoice Status Funnel (`plot_invoice_status_funnel`):** Breakdown across Paymos's canonical 9 `InvoiceStatus` lifecycle states (`awaiting_client`, `awaiting_payment`, `confirming`, `underpaid_waiting`, `paid`, `paid_over`, `underpaid`, `expired`, `cancelled`) grouped by `open`, `settled`, and `failed`.
- **Mainnet Network Distribution (`plot_network_volume`):** Settled volume or transaction count across Paymos's 13 supported mainnet deposit networks, strictly rejecting unknown networks, preventing mixed-unit sums of gold-backed `XAUT` troy ounces alongside USD-pegged stablecoins, and clearly flagging `NEAR` and `SUI` as deposit-only networks (no withdrawals).
- **UTC Settlement Time-Series (`plot_settlement_timeseries`):** Exact `Decimal` bucketing (`hour`, `day`, `week`, `month`) over UTC timestamps for settled invoices and Payment Channel deposits.
- **Safe PNG/SVG Export (`export_figure`):** Exports validated PNG or SVG outputs with bounded DPI (`1..1200`), symlink protection, and deterministic `plt.close(fig)` cleanup.
- **Full Paymos Merchant API v1 Client & Webhook Verifier:** Single locked origin (`https://api.paymos.io` for both Production and Sandbox), TLS 1.2+ hostname verification, zero HTTP redirects, monotonic wall-clock deadlines, `1 MiB` response cap, strict Hosted Checkout URL allowlist (`https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}`), constant-time `X-Webhook-Signature` verification with dual-secret rotation (`0..86400s`), RFC 9457 `ProblemDetails`, and linear-time `O(N)` fail-closed secret redaction.

## Paymos Platform Summary

- **Model:** Custodial crypto payment processor with unified double-entry merchant balances per asset (kept separately in the Paymos ledger).
- **Supported assets:** 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`; 2 invoice decimals) and gold-backed `XAUT` (6 invoice decimals).
- **Supported networks:** 13 mainnet deposit networks (`TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `SUI`, `PLASMA`); 11 withdrawal and Payment Channel networks (`NEAR` and `SUI` are deposit-only).
- **Fiat invoicing:** 45 ISO 4217 currencies (`JPY`, `KRW`, `VND`, `CLP` with 0 decimals; `BHD`, `KWD` with 3 decimals; 39 currencies with 2 decimals).
- **Fees:** Standard 1.0% incoming processing fee (high-volume merchants may qualify for a reduced rate of 0.3% on request) and 0% Paymos withdrawal commission (disclosed subsidised network fee only). See [Paymos Pricing](https://paymos.io/pricing).
- **Onboarding:** Self-serve onboarding with no KYC/KYB gating Sandbox or Production at sign-up.

## Installation

```bash
pip install paymos-charts
```

Requires Python 3.10+ and `matplotlib>=3.8`.

## Quick Start

### 1. Plot Unified Merchant Balances (Payout Key `rk_*`)

```python
import os
from paymos_charts import PaymosClient, export_figure, plot_balances

payouts = PaymosClient(
    api_key=os.environ["PAYMOS_PAYOUT_KEY"],        # rk_live_... or rk_test_...
    api_secret=os.environ["PAYMOS_PAYOUT_SECRET"],  # sk_live_... or sk_test_...
)

balances = payouts.get_balances()
fig, ax = plot_balances(balances, title="Merchant Treasury Balances")
export_figure(fig, "balances.png", dpi=150)
```

### 2. Compose Invoice Funnel, Network Volume & Settlement Time-Series

```python
import os
import matplotlib.pyplot as plt
from paymos_charts import (
    PaymosClient,
    export_figure,
    plot_invoice_status_funnel,
    plot_network_volume,
    plot_settlement_timeseries,
)

payments = PaymosClient(
    api_key=os.environ["PAYMOS_PAYMENT_KEY"],       # pk_live_... or pk_test_...
    api_secret=os.environ["PAYMOS_PAYMENT_SECRET"], # sk_live_... or sk_test_...
)

invoices = list(payments.iter_invoices(limit=100, max_pages=10))

fig, axes = plt.subplots(1, 3, figsize=(18, 5))
plot_invoice_status_funnel(invoices, ax=axes[0])
plot_network_volume(invoices, metric="count", ax=axes[1])
plot_settlement_timeseries(invoices, bucket="day", currency="USDT", ax=axes[2])
export_figure(fig, "paymos_dashboard.svg")
```

### 3. Verify `X-Webhook-Signature` in Constant Time

```python
import os
from paymos_charts import (
    extract_webhook_signature_header,
    parse_webhook_event,
    verify_webhook_headers,
)

primary_secret = os.environ["PAYMOS_WEBHOOK_SECRET"]
previous_secret = os.environ.get("PAYMOS_WEBHOOK_SECRET_PREVIOUS")

result = verify_webhook_headers(
    raw_body,
    request_headers,
    secret=primary_secret,
    previous_secret=previous_secret,
    tolerance_seconds=300,
)
if result.valid:
    sig_header = extract_webhook_signature_header(request_headers)
    event = parse_webhook_event(
        raw_body,
        sig_header,
        primary_secret,
        previous_secret=previous_secret,
        tolerance_seconds=300,
        require_known_event_type=True,
    )
```

## Documentation & Links

- [Paymos Overview](https://paymos.io/docs/overview)
- [Server SDKs & API Guide](https://paymos.io/docs/server-sdks)
- [Webhooks Guide](https://paymos.io/docs/webhooks) & [Signature Verification](https://paymos.io/docs/webhooks/verify)
- [Supported Currencies & Networks](https://paymos.io/docs/supported-currencies)
- [Sandbox Testing](https://paymos.io/docs/testing)
- [Error Codes (RFC 9457)](https://paymos.io/docs/errors/codes)
- [Pricing](https://paymos.io/pricing) | [Terms](https://paymos.io/terms) | [Privacy](https://paymos.io/privacy)

## License

MIT — see [LICENSE](LICENSE). Maintained by **Paymos Labs** (`support@paymos.io`).
