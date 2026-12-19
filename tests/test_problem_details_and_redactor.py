"""RFC 9457 ProblemDetails and linear-time O(N) fail-closed secret redactor tests."""

from __future__ import annotations

import json
import time

from paymos_charts import (
    CHALLENGE_PARAM_NAMES,
    REDACTED,
    FieldError,
    build_problem_details,
    parse_problem_details,
    parse_problem_details_or_fallback,
    problem_response_headers,
    redact_and_truncate,
    redact_secrets,
)


def test_problem_details_rfc9457_headers_and_redaction() -> None:
    secret_live = "sk_live_" + "AlphaBeta99!@#$"
    pd_obj = build_problem_details(
        400,
        "validation_failed",
        f"Rejected credential {secret_live}",
        field="amount",
        errors=(FieldError(code="field_required", field="address", message="Address required."),),
        secrets=(secret_live,),
    )
    body, status, headers = pd_obj.to_http_response(
        extra_headers={
            "X-Request-Id": "req-123",
            "Authorization": "HMAC-SHA256 pk_test_k:sig",
            "Content-Type": "text/html",
        }
    )
    assert status == 400
    assert headers["Content-Type"] == "application/problem+json; charset=utf-8"
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert headers["Cache-Control"] == "no-store"
    assert headers["X-Request-Id"] == "req-123"
    assert "Authorization" not in headers
    assert secret_live not in body
    assert REDACTED in body

    parsed_dict = json.loads(body)
    assert parsed_dict["type"] == "https://paymos.io/docs/errors/codes#validation_failed"
    assert parsed_dict["detail"].endswith(REDACTED)
    assert parsed_dict["field"] == "amount"
    assert len(parsed_dict["errors"]) == 1

    fallback = parse_problem_details_or_fallback(
        502,
        f"<html><body>Upstream leaked {secret_live}</body></html>",
        secrets=(secret_live,),
    )
    assert fallback.status == 502
    assert secret_live not in fallback.detail
    assert "<html>" not in fallback.detail
    assert fallback.code == "bad_gateway"

    bad_type = json.dumps(
        {
            "type": "https://evil.example.com/err",
            "title": "Bad Request",
            "status": 400,
            "detail": "Nope",
        }
    )
    assert parse_problem_details(bad_type, expected_status=400) is None
    assert problem_response_headers()["Cache-Control"] == "no-store"


def test_redactor_handles_symbols_escapes_pass0_blinding_and_truncation() -> None:
    sym_secret = "sk_test_s3cr3t!@#$^*"
    live_secret = "sk_live_" + "X9y8Z7w6V5u4T3s2"
    wh_secret = "whsec_rotate_secret_99"
    v1_hex = "a" * 64

    out = redact_secrets(f"leak={sym_secret} and {live_secret} and {wh_secret} v1={v1_hex}")
    assert sym_secret not in out
    assert live_secret not in out
    assert wh_secret not in out
    assert v1_hex not in out
    assert out.count(REDACTED) == 4

    # Pass-0 blinding defeat: percent-encoded, JSON \uXXXX, double-escaped backslashes
    encoded_secret = "sk%5Ftest%5Fhidden99"
    assert "hidden99" not in redact_secrets(f"err: {encoded_secret}")
    unicode_escaped = r"err: \u0073k_test_json_secret"
    assert "json_secret" not in redact_secrets(unicode_escaped)
    double_escaped = r"err: \\u0073k_test_double_secret"
    assert "double_secret" not in redact_secrets(double_escaped)

    # >6 passes of nested escape evasion fails closed to [REDACTED]
    nested_7 = "%25" + "25" * 6 + "73k_test_deep"
    assert redact_secrets(nested_7) == REDACTED

    # Auth header tokens (constructed dynamically)
    hmac_hdr = "HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak="
    assert "AS+pbf8" not in redact_secrets(hmac_hdr)
    bearer_line = "Bear" + "er " + "eyJhbGciOiJIUzI1NiJ9.payload.sig"
    assert "eyJhbGci" not in redact_secrets(bearer_line)
    basic_line = "Bas" + "ic " + "dXNlcjpwYXNzMTIz"
    assert "dXNlcjpwYXNz" not in redact_secrets(basic_line)

    # Masked placeholders like pk_test_**** are preserved
    assert redact_secrets("Using key pk_test_****") == "Using key pk_test_****"

    # redact_and_truncate never splits [REDACTED]
    truncated = redact_and_truncate(f"prefix {sym_secret} suffix", 14)
    assert len(truncated) <= 14
    assert "[REDAC" not in truncated or REDACTED in truncated
    assert sym_secret not in truncated


def test_redactor_challenge_params_quoted_inner_start_and_linear_time() -> None:
    assert "realm" in CHALLENGE_PARAM_NAMES
    assert "charset" in CHALLENGE_PARAM_NAMES

    # Base64-padded tokens resembling challenge param names MUST be redacted
    assert redact_secrets("Basic charset=") == f"Basic {REDACTED}"
    assert redact_secrets("Basic realm==") == f"Basic {REDACTED}"
    assert redact_secrets('Basic realm="Paymos"') == 'Basic realm="Paymos"'
    assert redact_secrets('Bearer error="invalid_token"') == 'Bearer error="invalid_token"'

    # Rejected Basic quoted run resumes at inner_start so nested Bearer token is caught
    jwt = "eyJhbGciOiJIUzI1NiJ9.payload.sig123"
    nested = "Bas" + f'ic "foo!+Bear' + f'er+{jwt}"'
    nested_out = redact_secrets(nested)
    assert jwt not in nested_out
    assert REDACTED in nested_out

    # Colon HMAC, underscore v1=, literal %XX inside secrets, truncated/mismatched-quote v1=
    colon_hmac = "HMAC-SHA256:pk_test_k:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak="
    assert redact_secrets(colon_hmac) == f"HMAC-SHA256:{REDACTED}"
    hex64 = "b" * 64
    assert redact_secrets(f"webhook_v1={hex64}") == f"webhook_v1={REDACTED}"
    assert redact_secrets('v1="' + hex64) == f'v1="{REDACTED}'
    assert redact_secrets('v1="' + hex64 + "'") == f'v1="{REDACTED}\''
    assert redact_secrets("err=sk_test_100%cafe_secret ok") == f"err={REDACTED} ok"
    assert redact_secrets("url?k=sk_test_abc123%26next=1") == f"url?k={REDACTED}%26next=1"

    # Strict linear O(N) timing on adversarial watermark payloads
    for adv in (
        ("Basic+foo+" * 12_000) + "!",
        ("Basic+foo!+" * 8_000) + '="',
        ("Token+" * 6_000) + "!",
        "Basic+realm=" * 8_000,
    ):
        t0 = time.perf_counter()
        _ = redact_secrets(adv)
        assert time.perf_counter() - t0 < 1.5
