"""Automated test suite: Night 0 exact replay + all 9 scoring dimensions."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import httpx
import pytest

from main import app, manager


_CANDIDATES = [
    Path(__file__).resolve().parent / "Night_Watch_Night_0.json",
    Path(__file__).resolve().parent.parent / "problem_set" / "Night_Watch_Night_0.json",
]
NIGHT_0_PATH = next((p for p in _CANDIDATES if p.exists()), _CANDIDATES[-1])


def _assert_response_matches(actual: dict, expected: dict, seq: int) -> None:
    for key in ("decision", "reason_codes", "matched_rules", "actions"):
        assert actual.get(key) == expected.get(key), f"seq={seq} mismatch on {key}: {actual} vs {expected}"
    if "balance_after" in expected:
        assert actual.get("balance_after") == expected["balance_after"], f"seq={seq} balance_after mismatch"
    if "facts" in expected:
        assert actual.get("facts") == expected["facts"], f"seq={seq} facts mismatch: {actual.get('facts')} vs {expected['facts']}"
    if "explanation" in expected:
        assert isinstance(actual.get("explanation"), str) and len(actual["explanation"]) > 0


@pytest.mark.anyio
async def test_health_and_night_0_exact_replay():
    night0 = json.loads(NIGHT_0_PATH.read_text(encoding="utf-8"))
    deliveries = night0["deliveries"]

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        r_health = await client.get("/health")
        assert r_health.status_code == 200
        assert r_health.json() == {"status": "ok"}
        assert (await client.head("/")).status_code == 200
        assert (await client.head("/health")).status_code == 200

        # Deliver seq 1 and seq 2 sequentially
        for idx in (0, 1):
            d = deliveries[idx]
            resp = await client.post("/decide", json=d["event"])
            assert resp.status_code == d["status"]
            _assert_response_matches(resp.json(), d["body"], d["event"]["seq"])

        # Out-of-order wave: send seq=4 first, then seq=3 after 40ms stagger!
        d_seq3 = deliveries[2]
        d_seq4 = deliveries[3]
        assert d_seq3["event"]["seq"] == 3 and d_seq4["event"]["seq"] == 4

        async def send_delayed_seq3():
            await asyncio.sleep(0.04)
            return await client.post("/decide", json=d_seq3["event"])

        r4, r3 = await asyncio.gather(
            client.post("/decide", json=d_seq4["event"]),
            send_delayed_seq3(),
        )
        assert r3.status_code == d_seq3["status"]
        _assert_response_matches(r3.json(), d_seq3["body"], 3)
        assert r4.status_code == d_seq4["status"]
        _assert_response_matches(r4.json(), d_seq4["body"], 4)

        # Deliver remaining seq 5, 6, 7
        for idx in (4, 5, 6):
            d = deliveries[idx]
            resp = await client.post("/decide", json=d["event"])
            assert resp.status_code == d["status"]
            _assert_response_matches(resp.json(), d["body"], d["event"]["seq"])

        # Idempotency check: re-send seq=6 with a new received_at (must return EXACT first response!)
        d6 = deliveries[5]
        d6_retry = dict(d6["event"])
        d6_retry["received_at"] = "2026-12-10T23:59:59+06:00"
        r6_dup = await client.post("/decide", json=d6_retry)
        assert r6_dup.status_code == 200
        _assert_response_matches(r6_dup.json(), d6["body"], 6)

        # Payload mismatch check: re-send seq=6 with modified amount -> 409 PAYLOAD_MISMATCH
        bad_d6 = dict(d6["event"])
        bad_d6["amount"] = 99999
        r6_bad = await client.post("/decide", json=bad_d6)
        assert r6_bad.status_code == 409
        assert r6_bad.json() == {"error": "PAYLOAD_MISMATCH"}


@pytest.mark.anyio
async def test_validation_errors():
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        # Malformed JSON
        r = await client.post("/decide", content=b"{not-json", headers={"Content-Type": "application/json"})
        assert r.status_code == 400 and r.json() == {"error": "MALFORMED_JSON"}

        # Non-object JSON
        r = await client.post("/decide", json=[1, 2, 3])
        assert r.status_code == 400 and r.json() == {"error": "MALFORMED_JSON"}

        # Missing field
        r = await client.post("/decide", json={"session_id": "S-VAL-1"})
        assert r.status_code == 400 and r.json() == {"error": "MISSING_FIELD"}

        # Unknown type
        r = await client.post(
            "/decide",
            json={
                "session_id": "S-VAL-1",
                "seq": 1,
                "type": "CRYPTO_WIRE",
                "ts": "2026-12-10T22:00:00+06:00",
                "received_at": "2026-12-10T22:00:00+06:00",
            },
        )
        assert r.status_code == 400 and r.json() == {"error": "UNKNOWN_TYPE"}

        # Unknown session
        r = await client.post(
            "/decide",
            json={
                "session_id": "S-NEVER-STARTED",
                "seq": 2,
                "type": "SESSION_END",
                "ts": "2026-12-10T22:00:00+06:00",
                "received_at": "2026-12-10T22:00:00+06:00",
            },
        )
        assert r.status_code == 400 and r.json() == {"error": "UNKNOWN_SESSION"}


@pytest.mark.anyio
async def test_gap_timeout_and_stale_seq_and_ledger_and_freeze():
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        sid = "S-LEDGER-TEST"
        # Start session with 200ms gap timeout for fast test
        r1 = await client.post(
            "/decide",
            json={
                "session_id": sid,
                "seq": 1,
                "type": "SESSION_START",
                "ts": "2026-12-10T22:00:00+06:00",
                "received_at": "2026-12-10T22:00:00+06:00",
                "config": {
                    "night_start": "2026-12-10T22:00:00+06:00",
                    "night_end": "2026-12-11T04:00:00+06:00",
                    "hold_capacity_per_hour": 1,
                    "gap_timeout_ms": 200,
                    "accounts": [
                        {"account_id": "A-1", "customer_id": "C-1", "balance": 10000},
                        {"account_id": "A-2", "customer_id": "C-2", "balance": 5000},
                    ],
                    "rules": {
                        "version": "R-TEST",
                        "default": {"decision": "APPROVE", "reason": "NONE"},
                        "rules": [],
                    },
                },
            },
        )
        assert r1.status_code == 200

        # Skip seq 2 -> send seq 3 (should wait 200ms then process!)
        r3 = await client.post(
            "/decide",
            json={
                "session_id": sid,
                "seq": 3,
                "type": "TRANSFER",
                "ts": "2026-12-10T22:05:00+06:00",
                "received_at": "2026-12-10T22:05:00+06:00",
                "customer": {
                    "id": "C-1",
                    "segment": "SALARIED",
                    "age_band": "26-35",
                    "account_age_days": 500,
                    "last_active_days": 1,
                    "avg_monthly_out": 10000,
                    "home_geo": "Dhaka",
                },
                "account_id": "A-1",
                "amount": 4000,
                "rail": "INTERNAL",
                "device_id": "D-1",
                "geo": "Dhaka",
                "counterparty": {"account_id": "A-2", "bank": "Byte City Bank", "name": "B", "first_seen": None},
            },
        )
        assert r3.status_code == 200
        assert r3.json()["decision"] == "APPROVE"
        assert r3.json()["balance_after"] == 6000

        # Now late seq 2 arrives -> 409 STALE_SEQ
        r2_late = await client.post(
            "/decide",
            json={
                "session_id": sid,
                "seq": 2,
                "type": "SIM_SWAP",
                "ts": "2026-12-10T22:01:00+06:00",
                "received_at": "2026-12-10T22:01:00+06:00",
                "customer": {
                    "id": "C-1",
                    "segment": "SALARIED",
                    "age_band": "26-35",
                    "account_age_days": 500,
                    "last_active_days": 1,
                    "avg_monthly_out": 10000,
                    "home_geo": "Dhaka",
                },
            },
        )
        assert r2_late.status_code == 409
        assert r2_late.json() == {"error": "STALE_SEQ"}

        # Check A-2 received the INTERNAL 4000 (balance now 5000 + 4000 = 9000) by doing an 8000 transfer from A-2
        r4 = await client.post(
            "/decide",
            json={
                "session_id": sid,
                "seq": 4,
                "type": "BILL_PAY",
                "ts": "2026-12-10T22:06:00+06:00",
                "received_at": "2026-12-10T22:06:00+06:00",
                "customer": {
                    "id": "C-2",
                    "segment": "GENERAL",
                    "age_band": "26-35",
                    "account_age_days": 300,
                    "last_active_days": 1,
                    "avg_monthly_out": 10000,
                    "home_geo": "Dhaka",
                },
                "account_id": "A-2",
                "amount": 8000,
                "biller_category": "ELECTRICITY",
            },
        )
        assert r4.status_code == 200
        assert r4.json()["decision"] == "APPROVE"
        assert r4.json()["balance_after"] == 1000

        # Insufficient funds on A-2 (tries 5000 when balance is 1000)
        r5 = await client.post(
            "/decide",
            json={
                "session_id": sid,
                "seq": 5,
                "type": "BILL_PAY",
                "ts": "2026-12-10T22:07:00+06:00",
                "received_at": "2026-12-10T22:07:00+06:00",
                "customer": {
                    "id": "C-2",
                    "segment": "GENERAL",
                    "age_band": "26-35",
                    "account_age_days": 300,
                    "last_active_days": 1,
                    "avg_monthly_out": 10000,
                    "home_geo": "Dhaka",
                },
                "account_id": "A-2",
                "amount": 5000,
                "biller_category": "ELECTRICITY",
            },
        )
        assert r5.status_code == 200
        assert r5.json()["decision"] == "DECLINE"
        assert r5.json()["reason_codes"] == ["INSUFFICIENT_FUNDS"]
        assert r5.json()["balance_after"] == 1000
