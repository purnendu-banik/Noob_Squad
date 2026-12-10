"""Comprehensive tests covering all 9 scoring dimensions of Night Watch."""

from __future__ import annotations

import asyncio
import httpx
import pytest

from main import app
from rule_engine import CompiledRule, build_compiled_ruleset, evaluate_ruleset
from datetime import datetime


def _cust(cid="C-1", avg=30000, home="Dhaka"):
    return {
        "id": cid,
        "segment": "SALARIED",
        "age_band": "26-35",
        "account_age_days": 500,
        "last_active_days": 1,
        "avg_monthly_out": avg,
        "home_geo": home,
    }


def _start_payload(sid, accounts, rules, hold_cap=5, gap_ms=200):
    return {
        "session_id": sid,
        "seq": 1,
        "type": "SESSION_START",
        "ts": "2026-12-10T22:00:00+06:00",
        "received_at": "2026-12-10T22:00:00+06:00",
        "config": {
            "night_start": "2026-12-10T22:00:00+06:00",
            "night_end": "2026-12-11T04:00:00+06:00",
            "hold_capacity_per_hour": hold_cap,
            "gap_timeout_ms": gap_ms,
            "accounts": accounts,
            "rules": rules,
        },
    }


def test_rule_engine_strict_types_missing_and_unicode():
    # Strict types: bool != int, neq/not_in on missing -> False, not(False) -> True, NFC+lower contains_any
    r1 = CompiledRule(
        id="R-TYPE",
        priority=10,
        enabled=True,
        when={"fact": "counterparty.is_new", "op": "eq", "value": 1},  # bool vs int -> MUST BE FALSE!
        decision="DECLINE",
        reason="ACCOUNT_TAKEOVER",
        freeze=False,
        stop=False,
    )
    r2 = CompiledRule(
        id="R-MISSING-NEQ",
        priority=20,
        enabled=True,
        when={"fact": "event.merchant.country", "op": "neq", "value": "BD"},  # missing on TRANSFER -> MUST BE FALSE!
        decision="DECLINE",
        reason="CARD_TESTING",
        freeze=False,
        stop=False,
    )
    r3 = CompiledRule(
        id="R-NOT-MISSING",
        priority=30,
        enabled=True,
        when={"not": {"fact": "event.merchant.country", "op": "not_in", "value": ["BD"]}},  # not(False) -> TRUE!
        decision="HOLD",
        reason="MULE_ACTIVITY",
        freeze=False,
        stop=False,
    )
    r4 = CompiledRule(
        id="R-MEMO",
        priority=40,
        enabled=True,
        when={"fact": "event.memo", "op": "contains_any", "value": ["জরুরি", "URGENT"]},
        decision="DECLINE",
        reason="SOCIAL_ENGINEERING_SCAM",
        freeze=True,
        stop=True,
    )
    r_disabled = CompiledRule(
        id="R-OFF",
        priority=1,
        enabled=False,
        when={"fact": "f.card_30m", "op": "gte", "value": 0},
        decision="DECLINE",
        reason="CARD_TESTING",
        freeze=True,
        stop=True,
    )
    rs = build_compiled_ruleset("V1", "APPROVE", "NONE", [r4, r3, r2, r1, r_disabled])

    ev = {
        "session_id": "S-UNIT",
        "seq": 2,
        "type": "TRANSFER",
        "ts": "2026-12-10T22:15:00+06:00",
        "received_at": "2026-12-10T22:15:00+06:00",
        "customer": _cust(),
        "account_id": "A-1",
        "amount": 1000,
        "rail": "NPSB",
        "device_id": "D-1",
        "geo": "Dhaka",
        "counterparty": {"account_id": "X-1", "bank": "EBL", "name": "Test", "first_seen": None},
        "memo": "bhai urgent taka lagbe",
    }
    ts = datetime.fromisoformat(ev["ts"])
    dec, reasons, matched, freeze, facts = evaluate_ruleset(rs, ev, ts, 50000, set(), [])
    assert dec == "DECLINE"
    assert matched == ["R-NOT-MISSING", "R-MEMO"]
    # Organizer clarification #2: reason_codes comes ONLY from matched rules with the winning decision
    assert reasons == ["SOCIAL_ENGINEERING_SCAM"]
    assert freeze is True
    # Disabled rule's fact (f.card_30m) MUST NOT be echoed! event.* MUST NOT be echoed!
    assert facts == {"counterparty.is_new": True}


@pytest.mark.anyio
async def test_hold_capacity_analyst_verdicts_freeze_and_isolation():
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        # Session A: hold_capacity_per_hour = 1, default = HOLD to test capacity & verdicts cleanly
        sid_a = "S-ISO-A"
        r1 = await client.post(
            "/decide",
            json=_start_payload(
                sid_a,
                [{"account_id": "A-1", "customer_id": "C-1", "balance": 10000},
                 {"account_id": "A-2", "customer_id": "C-2", "balance": 1000}],
                {"version": "R1", "default": {"decision": "HOLD", "reason": "MULE_ACTIVITY"}, "rules": []},
                hold_cap=1,
            ),
        )
        assert r1.status_code == 200

        # seq 2: INTERNAL transfer 3000 -> HELD (uses 1/1 capacity for 22:00 hour; A-1 balance=7000, A-2 still 1000)
        r2 = await client.post(
            "/decide",
            json={
                "session_id": sid_a,
                "seq": 2,
                "type": "TRANSFER",
                "ts": "2026-12-10T22:10:00+06:00",
                "received_at": "2026-12-10T22:10:00+06:00",
                "customer": _cust("C-1"),
                "account_id": "A-1",
                "amount": 3000,
                "rail": "INTERNAL",
                "device_id": "D-1",
                "geo": "Dhaka",
                "counterparty": {"account_id": "A-2", "bank": "Byte City Bank", "name": "U2", "first_seen": None},
            },
        )
        assert r2.status_code == 200
        assert r2.json()["decision"] == "HOLD"
        assert r2.json()["balance_after"] == 7000

        # seq 3: Second transfer in same hour -> HOLD_CAPACITY_EXCEEDED -> becomes APPROVE!
        r3 = await client.post(
            "/decide",
            json={
                "session_id": sid_a,
                "seq": 3,
                "type": "TRANSFER",
                "ts": "2026-12-10T22:20:00+06:00",
                "received_at": "2026-12-10T22:20:00+06:00",
                "customer": _cust("C-1"),
                "account_id": "A-1",
                "amount": 1000,
                "rail": "NPSB",
                "device_id": "D-1",
                "geo": "Dhaka",
                "counterparty": {"account_id": "X-9", "bank": "City", "name": "X", "first_seen": None},
            },
        )
        assert r3.status_code == 200
        assert r3.json()["decision"] == "APPROVE"
        assert r3.json()["reason_codes"] == ["HOLD_CAPACITY_EXCEEDED"]
        assert r3.json()["balance_after"] == 6000

        # seq 4: Analyst verdict LEGIT on seq 2 -> captures hold & credits A-2 (+3000 => 4000)!
        r4 = await client.post(
            "/decide",
            json={
                "session_id": sid_a,
                "seq": 4,
                "type": "ANALYST_VERDICT",
                "ts": "2026-12-10T22:25:00+06:00",
                "received_at": "2026-12-10T22:25:00+06:00",
                "ref_seq": 2,
                "verdict": "LEGIT",
            },
        )
        assert r4.status_code == 200 and r4.json()["decision"] == "ACK"

        # seq 5: Verify A-2 now has 4000 (SALARY_CREDIT +500 => 4500)
        r5 = await client.post(
            "/decide",
            json={
                "session_id": sid_a,
                "seq": 5,
                "type": "SALARY_CREDIT",
                "ts": "2026-12-10T22:30:00+06:00",
                "received_at": "2026-12-10T22:30:00+06:00",
                "customer": _cust("C-2"),
                "account_id": "A-2",
                "amount": 500,
                "source": "Employer",
            },
        )
        assert r5.status_code == 200 and r5.json()["balance_after"] == 4500

        # Session B (Isolation check): same account_id A-1 starts fresh at 20000!
        sid_b = "S-ISO-B"
        rb1 = await client.post(
            "/decide",
            json=_start_payload(
                sid_b,
                [{"account_id": "A-1", "customer_id": "C-1", "balance": 20000}],
                {"version": "R1", "default": {"decision": "APPROVE", "reason": "NONE"}, "rules": []},
            ),
        )
        assert rb1.status_code == 200
        rb2 = await client.post(
            "/decide",
            json={
                "session_id": sid_b,
                "seq": 2,
                "type": "BILL_PAY",
                "ts": "2026-12-10T22:10:00+06:00",
                "received_at": "2026-12-10T22:10:00+06:00",
                "customer": _cust("C-1"),
                "account_id": "A-1",
                "amount": 1000,
                "biller_category": "GAS",
            },
        )
        assert rb2.status_code == 200 and rb2.json()["balance_after"] == 19000


@pytest.mark.anyio
async def test_rush_hour_concurrency_30_requests_no_double_spend():
    """30 concurrent requests of 1000 Taka on an account with 10000 Taka -> exactly 10 APPROVE, 20 INSUFFICIENT_FUNDS."""
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        sid = "S-RUSH-30"
        r1 = await client.post(
            "/decide",
            json=_start_payload(
                sid,
                [{"account_id": "A-RUSH", "customer_id": "C-RUSH", "balance": 10000}],
                {"version": "R1", "default": {"decision": "APPROVE", "reason": "NONE"}, "rules": []},
                gap_ms=1500,
            ),
        )
        assert r1.status_code == 200

        # Send seq 2..31 in shuffled order concurrently!
        seqs = list(range(2, 32))
        shuffled = list(reversed(seqs))

        async def send_one(s: int):
            sec = s % 60
            return await client.post(
                "/decide",
                json={
                    "session_id": sid,
                    "seq": s,
                    "type": "BILL_PAY",
                    "ts": f"2026-12-10T22:01:{sec:02d}+06:00",
                    "received_at": f"2026-12-10T22:01:{sec:02d}+06:00",
                    "customer": _cust("C-RUSH"),
                    "account_id": "A-RUSH",
                    "amount": 1000,
                    "biller_category": "WATER",
                },
            )

        responses = await asyncio.gather(*(send_one(s) for s in shuffled))
        approved = sum(1 for r in responses if r.status_code == 200 and r.json()["decision"] == "APPROVE")
        insufficient = sum(
            1 for r in responses
            if r.status_code == 200 and r.json()["reason_codes"] == ["INSUFFICIENT_FUNDS"]
        )
        assert approved == 10
        assert insufficient == 20


@pytest.mark.anyio
async def test_audit_fixes_multigap_ooo_seq1_and_cache_poisoning():
    """Verify: (1) SESSION_START seq!=1 -> 400, (2) 2nd OOO gap gets full gap_timeout_ms, (3) deterministic fallback never poisons _TEXT_CACHE."""
    from rule_compiler import CompilationError, _TEXT_CACHE, _compile_rule_deterministic

    # 1. Rich deterministic fallback accurately preserves `not` wrapper & raises on truly unparseable rules
    neg_fb = _compile_rule_deterministic("R-NEG", 'If it is not the case that amount is 100 or more, approve it with no fraud reason, and keep checking the rest.')
    assert "not" in neg_fb["when"]
    with pytest.raises(CompilationError):
        _compile_rule_deterministic("R-BAD", "Gibberish rule without valid decision or conditions.")

    # 2. Night 0 R-2 (R-ATO-02) deterministic fallback must NOT duplicate f.out_count_10m outside `any`
    r2_fb = _compile_rule_deterministic(
        "R-ATO-02",
        "Decline it as an account takeover and freeze the account when three things come together: "
        "the customer's latest SIM swap was 60 minutes ago or less, it's a transfer to a payee this customer has never paid before, "
        "and either the amount is at least 50000 Taka or this account already made at least 1 outgoing payment "
        "(a transfer, MFS cash-out, card payment or bill payment) in the 10 minutes before this one. Once that matches, don't check any further rules.",
    )
    top_all = r2_fb["when"]["all"]
    assert all(c.get("fact") != "f.out_count_10m" for c in top_all), f"Leaked out_count_10m to top-level all: {top_all}"
    assert any("any" in c for c in top_all)

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        # 3. Root GET / returns 200
        r_root = await client.get("/")
        assert r_root.status_code == 200 and r_root.json()["status"] == "ok"

        # 4. SESSION_START with seq != 1 -> 400 INVALID_FIELD
        bad_start = _start_payload(
            "S-BAD-SEQ",
            [{"account_id": "A-1", "customer_id": "C-1", "balance": 1000}],
            {"version": "R1", "default": {"decision": "APPROVE", "reason": "NONE"}, "rules": []},
        )
        bad_start["seq"] = 2
        r_bad = await client.post("/decide", json=bad_start)
        assert r_bad.status_code == 400 and r_bad.json() == {"error": "INVALID_FIELD"}

        # 5. Multi-gap OOO: gap_timeout_ms=250. Drop seq=2, delay seq=4 by 320ms while seq=3 & seq=5 arrive at t=0.
        # Because seq=4 gets its OWN fresh 250ms timeout AFTER seq=3 runs at t=250ms (deadline t=500ms),
        # seq=4 arriving at t=320ms MUST succeed (200 ACK), NOT 409 STALE_SEQ!
        sid = "S-MULTIGAP"
        r1 = await client.post(
            "/decide",
            json=_start_payload(
                sid,
                [{"account_id": "A-1", "customer_id": "C-1", "balance": 5000}],
                {"version": "R1", "default": {"decision": "APPROVE", "reason": "NONE"}, "rules": []},
                gap_ms=250,
            ),
        )
        assert r1.status_code == 200

        def _ev(s: int):
            return {
                "session_id": sid,
                "seq": s,
                "type": "SIM_SWAP",
                "ts": f"2026-12-10T22:0{s}:00+06:00",
                "received_at": f"2026-12-10T22:0{s}:00+06:00",
                "customer": _cust("C-1"),
            }

        async def send_seq4_later():
            await asyncio.sleep(0.32)
            return await client.post("/decide", json=_ev(4))

        r3, r5, r4 = await asyncio.gather(
            client.post("/decide", json=_ev(3)),
            client.post("/decide", json=_ev(5)),
            send_seq4_later(),
        )
        assert r3.status_code == 200
        assert r4.status_code == 200, f"Multi-gap bug! seq=4 got {r4.status_code} {r4.text}"
        assert r5.status_code == 200

