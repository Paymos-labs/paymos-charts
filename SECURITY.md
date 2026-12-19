# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 1.0.x   | Yes       |

## Reporting a Vulnerability

Please report security issues privately to **security@paymos.io** instead of opening a public GitHub issue.

Include:
- Package version (`paymos_charts.__version__`) and Python / Matplotlib versions
- Minimal reproduction steps (with all API keys, secrets, and webhook secrets redacted)
- Expected vs. observed behavior

We acknowledge reports promptly and coordinate fixes before public disclosure.

## Built-in Security Controls

- **Single locked API origin:** Production and Sandbox requests are strictly locked to `https://api.paymos.io` (TLS 1.2+ with hostname verification). Loopback HTTP (`127.0.0.1`, `localhost`, `[::1]`) requires an explicit `allow_loopback_http=True` test opt-in.
- **No HTTP redirects:** `3xx` responses fail closed immediately so signed `Authorization` headers never leave `https://api.paymos.io`.
- **Bounded network I/O:** Monotonic wall-clock deadlines cover connection, headers, chunked `read1()` streaming reads, and retry/backoff waits; response bodies are capped at `1 MiB` by default.
- **Strict route-vs-role/environment signing:** Payment (`pk_*`) and Payout (`rk_*`) keys, Live (`*_live_*`) vs. Sandbox (`*_test_*`) environments, and unsigned `GET /v1/time` are enforced across raw and 6-pass percent-decoded lowercase paths while rejecting `;` matrix parameters and widget keys (`wgt_*`).
- **Constant-time webhook verification:** `X-Webhook-Signature` (`t={unix},v1={64-lower-hex}`) is verified with non-short-circuiting `hmac.compare_digest` across all `(secret, v1)` pairs with dual-secret rotation (`0..86400s` replay tolerance), `1 MiB` body cap, and RFC 9110 header validation rejecting duplicate or aliased signature headers.
- **Fail-closed secret redaction:** Linear-time `O(N)` redactor strips credentials, auth tokens, and `v1=` signatures from error messages, RFC 9457 `ProblemDetails`, and chart titles/annotations.
- **Safe chart rendering & export:** Exact bounded `Decimal` parsing prevents scientific-notation OOM attacks; `parse_math=False` disables Matplotlib mathtext injection on untrusted strings; `export_figure` restricts output to PNG/SVG, caps DPI (`<= 1200`), rejects symlinks, and closes figures deterministically.
