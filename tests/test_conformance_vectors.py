"""Self-contained 20/20 Paymos SDK conformance vector verification suite."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from paymos_charts import (
    API_BASE_URL,
    build_invoice_payload,
    parse_problem_details,
    parse_webhook_event,
    sha256_body_hash,
    sign_request,
    verify_webhook_signature,
    verify_webhook_signature_detailed,
)

FIXTURE_PATH = Path(__file__).parent / "fixtures" / "contract.json"


@pytest.fixture(scope="module")
def contract() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _resolve_path(obj: dict[str, Any], path: list[str]) -> Any:
    current: Any = obj
    for segment in path:
        assert isinstance(current, dict), f"Expected dict at {segment!r}, got {type(current).__name__}"
        assert segment in current, f"Missing key {segment!r} in {list(current.keys())}"
        current = current[segment]
    return current


def test_contract_base_url_and_vector_count(contract: dict[str, Any]) -> None:
    assert contract["base_url"] == API_BASE_URL == "https://api.paymos.io"
    vectors = contract["vectors"]
    ton_vectors = vectors["ton_webhooks"]["vectors"]
    # 3 request signing + 1 primary webhook + 16 TON webhook vectors = 20 canonical vectors
    assert len(ton_vectors) == 16


def test_vector_01_post_signing(contract: dict[str, Any]) -> None:
    vec = contract["vectors"]["post_signing"]
    assert sha256_body_hash(vec["body"]) == vec["body_sha256"]
    signed = sign_request(
        api_key=vec["api_key"],
        api_secret=vec["api_secret"],
        timestamp=vec["timestamp"],
        method=vec["method"],
        path=vec["path"],
        query=vec["query"],
        body=vec["body"],
    )
    assert signed.body_hash == vec["body_sha256"]
    assert signed.signature == vec["signature"]
    assert signed.signature == "AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak="
    assert signed.authorization == vec["authorization"]
    assert signed.headers["Authorization"] == vec["authorization"]
    assert signed.headers["X-Request-Timestamp"] == vec["timestamp"]


def test_vector_02_post_empty_body_signing(contract: dict[str, Any]) -> None:
    vec = contract["vectors"]["post_empty_body_signing"]
    assert sha256_body_hash(vec["body"]) == ""
    signed = sign_request(
        api_key=vec["api_key"],
        api_secret=vec["api_secret"],
        timestamp=vec["timestamp"],
        method=vec["method"],
        path=vec["path"],
        query=vec["query"],
        body=vec["body"],
    )
    assert signed.body_hash == ""
    assert signed.signature == vec["signature"]
    assert signed.signature == "3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8="
    assert signed.authorization == vec["authorization"]
    assert signed.string_to_sign.endswith("\n")


def test_vector_03_get_query_signing(contract: dict[str, Any]) -> None:
    vec = contract["vectors"]["get_query_signing"]
    signed = sign_request(
        api_key=vec["api_key"],
        api_secret=vec["api_secret"],
        timestamp=vec["timestamp"],
        method=vec["method"],
        path=vec["path"],
        query=vec["query"],
        body=vec["body"],
    )
    assert signed.body_hash == ""
    assert signed.signature == vec["signature"]
    assert signed.signature == "O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0="

    signed_from_dict = sign_request(
        api_key=vec["api_key"],
        api_secret=vec["api_secret"],
        timestamp=vec["timestamp"],
        method=vec["method"],
        path=vec["path"],
        query={
            "status": ["paid_over", "paid"],
            "project_id": "prj/a",
            "limit": 50,
        },
        body="",
    )
    assert signed_from_dict.signature == vec["signature"]


def test_vector_04_webhook_multi_v1(contract: dict[str, Any]) -> None:
    vec = contract["vectors"]["webhook"]
    assert vec["signature"] == "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b"
    assert verify_webhook_signature(
        vec["raw_body"],
        vec["header"],
        vec["secret"],
        tolerance_seconds=vec["tolerance_seconds"],
        now_seconds=vec["now"],
    )
    detail = verify_webhook_signature_detailed(
        vec["raw_body"],
        vec["header"],
        vec["secret"],
        tolerance_seconds=vec["tolerance_seconds"],
        now_seconds=vec["now"],
    )
    assert detail.valid is True
    assert detail.matched_index == 1
    assert detail.matched_secret_index == 0
    assert detail.signature_count == 2
    assert detail.skew_seconds == 0

    event = parse_webhook_event(
        vec["raw_body"],
        vec["header"],
        vec["secret"],
        tolerance_seconds=vec["tolerance_seconds"],
        now_seconds=vec["now"],
        require_known_event_type=True,
    )
    assert event["event_id"] == "evt_123"
    assert event["event_type"] == "invoice.paid"


def test_vectors_05_to_20_ton_webhooks(contract: dict[str, Any]) -> None:
    ton = contract["vectors"]["ton_webhooks"]
    secret = ton["secret"]
    now = ton["now"]

    for vec in ton["vectors"]:
        assert verify_webhook_signature(
            vec["raw_body"],
            vec["header"],
            secret,
            tolerance_seconds=300,
            now_seconds=now,
        ), f"TON vector failed signature check: {vec['name']}"

        event = parse_webhook_event(
            vec["raw_body"],
            vec["header"],
            secret,
            tolerance_seconds=300,
            now_seconds=now,
            require_known_event_type=True,
        )
        assert event["event_id"] == vec["event_id"]
        assert event["event_type"] == vec["event_type"]
        assert event["version"] == vec["version"]
        for assertion in vec["expect"]:
            assert _resolve_path(event["data"], assertion["path"]) == assertion["value"]


def test_contract_problem_details_and_invoice_products(contract: dict[str, Any]) -> None:
    pd_vectors = contract["vectors"]["problem_details"]

    flat = parse_problem_details(json.dumps(pd_vectors["flat"]), expected_status=409)
    assert flat is not None
    assert flat.status == 409
    assert flat.title == "Conflict"
    assert flat.detail == "Conflict."
    assert flat.code == "conflict"
    assert flat.field == "client_request_id"
    assert flat.errors == ()

    multi = parse_problem_details(json.dumps(pd_vectors["multi"]), expected_status=400)
    assert multi is not None
    assert multi.status == 400
    assert multi.title == "Bad Request"
    assert multi.detail == "Validation failed."
    assert multi.code == "validation_failed"
    assert multi.field is None
    assert len(multi.errors) == 1
    first_err = next(iter(multi.errors))
    assert first_err.code == "field_required"
    assert first_err.field == "address"
    assert first_err.message == "Required."

    inv_vecs = contract["vectors"]["invoices"]
    for key in ("create_single_product", "create_multi_product", "legacy_without_products"):
        body = inv_vecs[key]["body"]
        built = build_invoice_payload(
            project_id=body["project_id"],
            amount=body["amount"],
            currency=body["currency"],
            external_order_id=body["external_order_id"],
            products=body.get("products"),
        )
        assert built == body
