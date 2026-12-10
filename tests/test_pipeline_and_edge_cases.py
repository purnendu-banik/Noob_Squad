"""Pipeline and edge-case tests covering all 9 Night Watch scoring dimensions."""

from __future__ import annotations

import asyncio
import json

import httpx
import pytest

import night_watch.session as session_mod
from night_watch.app import app
from night_watch.compiler import RuleCompilationError


def _customer(cid: str = "C-1", avg: int = 10000, home_geo: str = "Dhaka") -> dict:
    return {
        "id": cid,
        "segment": "SALARIED",
        "age_band": "26-35",
        "account_age_days": 500,
        "last_active_days": 2,
        "avg_monthly_out": avg,
        "home_geo": home_geo,
    }


def _session_start(
    session_id: str,
    accounts: list[dict],
    rules: list[dict],
    *,
    seq: int = 1,
    hold_capacity_per_hour: int = 5,
    gap_timeout_ms: int = 1500,
    default_decision: str = "APPROVE",
    default_reason: str = "NONE",
) -> dict:
    return {
        "session_id": session_id,
        "seq": seq,
        "ts": "2026-12-10T22:00:00+06:00",
        "received_at": "2026-12-10T22:00:00+06:00",
        "type": "SESSION_START",
        "config": {
            "night_start": "2026-12-10T22:00:00+06:00",
            "night_end": "2026-12-11T04:00:00+06:00",
            "hold_capacity_per_hour": hold_capacity_per_hour,
            "gap_timeout_ms": gap_timeout_ms,
            "accounts": accounts,
            "rules": {
                "version": "R-1",
                "default": {"decision": default_decision, "reason": default_reason},
                "rules": rules,
            },
        },
    }


def _transfer(
    session_id: str,
    seq: int,
    ts: str,
    *,
    account_id: str = "A-1",
    customer_id: str = "C-1",
    amount: int = 1000,
    rail: str = "NPSB",
    cp_id: str = "X-1",
    first_seen: str | None = None,
    memo: str | None = "test",
    include_memo: bool = True,
    geo: str = "Dhaka",
) -> dict:
    ev = {
        "session_id": session_id,
        "seq": seq,
        "ts": ts,
        "received_at": ts,
        "type": "TRANSFER",
        "customer": _customer(customer_id),
        "account_id": account_id,
        "amount": amount,
        "rail": rail,
        "device_id": "D-1",
        "geo": geo,
        "counterparty": {
            "account_id": cp_id,
            "bank": "City Bank",
            "name": "Payee",
            "first_seen": first_seen,
        },
    }
    if include_memo:
        ev["memo"] = memo
    return ev


def _login(session_id: str, seq: int, ts: str, *, customer_id: str = "C-1", success: bool = False) -> dict:
    return {
        "session_id": session_id,
        "seq": seq,
        "ts": ts,
        "received_at": ts,
        "type": "LOGIN",
        "customer": _customer(customer_id),
        "device_id": "D-1",
        "geo": "Dhaka",
        "success": success,
    }


def _client() -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test")


def test_dim1_facts_and_features_filtering_and_history_across_updates() -> None:
    async def _run() -> None:
        sid = "S-DIM1"
        async with _client() as c:
            r1 = await c.post(
                "/decide",
                json=_session_start(
                    sid,
                    [{"account_id": "A-1", "customer_id": "C-1", "balance": 50000}],
                    [
                        {
                            "id": "R-DISABLED",
                            "priority": 1,
                            "enabled": False,
                            "text": "If the customer has failed to log in 1 or more times in the 60 minutes before this event, then decline it as an account takeover, and don't check any further rules.",
                        },
                        {
                            "id": "R-EVENT-ONLY",
                            "priority": 2,
                            "enabled": True,
                            "text": "If the transaction amount is 500 or more, then hold it for the analysts as card testing, and keep checking the rest.",
                        },
                        {
                            "id": "R-ACTIVE-FACT",
                            "priority": 3,
                            "enabled": True,
                            "text": "If the account's available balance before this event is 10000 or more, then approve it with no fraud reason, and keep checking the rest.",
                        },
                    ],
                ),
            )
            assert r1.status_code == 200

            # Login before RULES_UPDATE
            r2 = await c.post("/decide", json=_login(sid, 2, "2026-12-10T22:05:00+06:00", success=False))
            assert r2.status_code == 200

            # Transfer: facts MUST contain ONLY account.balance (no event.amount, no disabled rule's f.failed_logins_60m, no unreferenced facts)
            r3 = await c.post("/decide", json=_transfer(sid, 3, "2026-12-10T22:10:00+06:00", amount=1000))
            assert r3.status_code == 200
            b3 = r3.json()
            assert b3["facts"] == {"account.balance": 50000}
            assert "event.amount" not in b3["facts"]
            assert "f.failed_logins_60m" not in b3["facts"]

            # RULES_UPDATE enabling a rule reading f.failed_logins_45m and f.out_count_10m
            r4 = await c.post(
                "/decide",
                json={
                    "session_id": sid,
                    "seq": 4,
                    "ts": "2026-12-10T22:12:00+06:00",
                    "received_at": "2026-12-10T22:12:00+06:00",
                    "type": "RULES_UPDATE",
                    "rules": {
                        "version": "R-2",
                        "default": {"decision": "APPROVE", "reason": "NONE"},
                        "rules": [
                            {
                                "id": "R-NEW",
                                "priority": 5,
                                "enabled": True,
                                "text": "If both the customer has failed to log in 1 or more times in the 45 minutes before this event and the account has made 1 or more outgoing payments (transfers, MFS cash-outs, card payments or bill payments) in the 10 minutes before this event, then decline it as an account takeover, and don't check any further rules.",
                            }
                        ],
                    },
                },
            )
            assert r4.status_code == 200

            r5 = await c.post("/decide", json=_transfer(sid, 5, "2026-12-10T22:15:00+06:00", amount=1000))
            assert r5.status_code == 200
            b5 = r5.json()
            assert b5["decision"] == "DECLINE"
            assert b5["facts"] == {"f.failed_logins_45m": 1, "f.out_count_10m": 1}

    asyncio.run(_run())


def test_dim2_rule_engine_priority_tiebreak_stop_aggregation_and_422(monkeypatch: pytest.MonkeyPatch) -> None:
    async def _run() -> None:
        sid = "S-DIM2"
        async with _client() as c:
            # Tie-breaking on priority=10: ASCII order "R-A" < "R-B" < "R-a"
            # R-A: HOLD ACCOUNT_TAKEOVER stop=false
            # R-B: DECLINE MULE_ACTIVITY stop=true
            # R-a: DECLINE CARD_TESTING freeze=true (MUST NOT run because R-B stopped!)
            r1 = await c.post(
                "/decide",
                json=_session_start(
                    sid,
                    [{"account_id": "A-1", "customer_id": "C-1", "balance": 50000}],
                    [
                        {
                            "id": "R-a",
                            "priority": 10,
                            "enabled": True,
                            "text": "If the transaction amount is 100 or more, then decline it as card testing, freeze the account, and don't check any further rules.",
                        },
                        {
                            "id": "R-B",
                            "priority": 10,
                            "enabled": True,
                            "text": "If the transaction amount is 100 or more, then decline it as mule activity, and don't check any further rules.",
                        },
                        {
                            "id": "R-A",
                            "priority": 10,
                            "enabled": True,
                            "text": "If the transaction amount is 100 or more, then hold it for the analysts as an account takeover, and keep checking the rest.",
                        },
                        {
                            "id": "R-LOW-PRIO",
                            "priority": 5,
                            "enabled": True,
                            "text": "If the transaction amount is 100 or more, then approve it with no fraud reason, and keep checking the rest.",
                        },
                    ],
                ),
            )
            assert r1.status_code == 200

            r2 = await c.post("/decide", json=_transfer(sid, 2, "2026-12-10T22:05:00+06:00", amount=500))
            assert r2.status_code == 200
            b2 = r2.json()
            assert b2["matched_rules"] == ["R-LOW-PRIO", "R-A", "R-B"]
            assert b2["decision"] == "DECLINE"
            # Clarification #2: only reasons from rules matching the winning decision (DECLINE)
            assert b2["reason_codes"] == ["MULE_ACTIVITY"]
            assert b2["actions"] == []  # R-a with freeze did not run because R-B had stop=true

            # Simulate 422 on RULES_UPDATE: takes seq=3, duplicate returns 422, previous ruleset stays in force
            orig_compile = session_mod.compile_ruleset

            async def _fail_compile(ruleset: dict) -> dict:
                raise RuleCompilationError("forced failure")

            monkeypatch.setattr(session_mod, "compile_ruleset", _fail_compile)
            r3 = await c.post(
                "/decide",
                json={
                    "session_id": sid,
                    "seq": 3,
                    "ts": "2026-12-10T22:06:00+06:00",
                    "received_at": "2026-12-10T22:06:00+06:00",
                    "type": "RULES_UPDATE",
                    "rules": {
                        "version": "R-BAD",
                        "default": {"decision": "APPROVE", "reason": "NONE"},
                        "rules": [],
                    },
                },
            )
            assert r3.status_code == 422
            assert r3.json() == {"error": "COMPILATION_FAILED"}

            # Duplicate of seq=3 also returns 422
            r3_dup = await c.post(
                "/decide",
                json={
                    "session_id": sid,
                    "seq": 3,
                    "ts": "2026-12-10T22:06:00+06:00",
                    "received_at": "2026-12-10T22:06:00+06:00",
                    "type": "RULES_UPDATE",
                    "rules": {
                        "version": "R-BAD",
                        "default": {"decision": "APPROVE", "reason": "NONE"},
                        "rules": [],
                    },
                },
            )
            assert r3_dup.status_code == 422
            assert r3_dup.json() == {"error": "COMPILATION_FAILED"}

            monkeypatch.setattr(session_mod, "compile_ruleset", orig_compile)
            # Seq=4 still uses previous R-1 ruleset
            r4 = await c.post("/decide", json=_transfer(sid, 4, "2026-12-10T22:07:00+06:00", amount=500))
            assert r4.status_code == 200
            assert r4.json()["matched_rules"] == ["R-LOW-PRIO", "R-A", "R-B"]

            # Multiple matching DECLINE rules preserve all unique DECLINE reasons while ignoring HOLD reasons
            r5 = await c.post(
                "/decide",
                json={
                    "session_id": sid,
                    "seq": 5,
                    "ts": "2026-12-10T22:08:00+06:00",
                    "received_at": "2026-12-10T22:08:00+06:00",
                    "type": "RULES_UPDATE",
                    "rules": {
                        "version": "R-MULTI-DEC",
                        "default": {"decision": "APPROVE", "reason": "NONE"},
                        "rules": [
                            {
                                "id": "R-HOLD-SCAM",
                                "priority": 5,
                                "enabled": True,
                                "text": "If the transaction amount is 100 or more, then hold it for the analysts as a social engineering scam, and keep checking the rest.",
                            },
                            {
                                "id": "R-DEC-CARD",
                                "priority": 10,
                                "enabled": True,
                                "text": "If the transaction amount is 100 or more, then decline it as card testing, and keep checking the rest.",
                            },
                            {
                                "id": "R-DEC-MULE",
                                "priority": 20,
                                "enabled": True,
                                "text": "If the transaction amount is 100 or more, then decline it as mule activity, and don't check any further rules.",
                            },
                        ],
                    },
                },
            )
            assert r5.status_code == 200
            r6 = await c.post("/decide", json=_transfer(sid, 6, "2026-12-10T22:09:00+06:00", amount=500))
            assert r6.status_code == 200
            b6 = r6.json()
            assert b6["matched_rules"] == ["R-HOLD-SCAM", "R-DEC-CARD", "R-DEC-MULE"]
            assert b6["decision"] == "DECLINE"
            assert b6["reason_codes"] == ["CARD_TESTING", "MULE_ACTIVITY"]

            # Also verify SESSION_START 422 creates session with config/accounts and uses default
            sid_422 = "S-DIM2-START422"
            monkeypatch.setattr(session_mod, "compile_ruleset", _fail_compile)
            rs1 = await c.post(
                "/decide",
                json=_session_start(
                    sid_422,
                    [{"account_id": "A-1", "customer_id": "C-1", "balance": 10000}],
                    [],
                    default_decision="HOLD",
                    default_reason="MULE_ACTIVITY",
                ),
            )
            assert rs1.status_code == 422
            assert rs1.json() == {"error": "COMPILATION_FAILED"}
            monkeypatch.setattr(session_mod, "compile_ruleset", orig_compile)

            rs2 = await c.post("/decide", json=_transfer(sid_422, 2, "2026-12-10T22:08:00+06:00", amount=500))
            assert rs2.status_code == 200
            assert rs2.json()["decision"] == "HOLD"
            assert rs2.json()["reason_codes"] == ["MULE_ACTIVITY"]
            assert rs2.json()["balance_after"] == 9500

    asyncio.run(_run())


def test_dim3_concurrency_30_withdrawals_zero_overdraw() -> None:
    async def _run() -> None:
        sid = "S-DIM3-RUSH"
        async with _client() as c:
            r1 = await c.post(
                "/decide",
                json=_session_start(
                    sid,
                    [{"account_id": "A-1", "customer_id": "C-1", "balance": 10000}],
                    [],
                ),
            )
            assert r1.status_code == 200

            events = [
                _transfer(
                    sid,
                    seq,
                    f"2026-12-10T22:01:{seq:02d}+06:00",
                    amount=1000,
                )
                for seq in range(2, 32)
            ]
            # Fire all 30 requests concurrently
            responses = await asyncio.gather(*(c.post("/decide", json=ev) for ev in events))
            assert all(r.status_code == 200 for r in responses)

            bodies = [r.json() for r in responses]
            approvals = [b for b in bodies if b["decision"] == "APPROVE"]
            declines = [b for b in bodies if b["decision"] == "DECLINE"]
            assert len(approvals) == 10
            assert len(declines) == 20
            assert all(b["reason_codes"] == ["INSUFFICIENT_FUNDS"] for b in declines)
            assert all(b["balance_after"] >= 0 for b in bodies)
            assert sorted(b["balance_after"] for b in approvals) == [0, 1000, 2000, 3000, 4000, 5000, 6000, 7000, 8000, 9000]
            assert all(b["balance_after"] == 0 for b in declines)

    asyncio.run(_run())


def test_dim4_ooo_staggered_gap_timeout_and_stale_seq() -> None:
    async def _run() -> None:
        sid = "S-DIM4-OOO"
        async with _client() as c:
            r1 = await c.post(
                "/decide",
                json=_session_start(
                    sid,
                    [{"account_id": "A-1", "customer_id": "C-1", "balance": 10000}],
                    [],
                    gap_timeout_ms=250,
                ),
            )
            assert r1.status_code == 200

            # Staggered wave [5, 3, 4, 2]
            async def _send_delayed(seq_num: int, amount: int, delay: float) -> httpx.Response:
                await asyncio.sleep(delay)
                return await c.post(
                    "/decide",
                    json=_transfer(sid, seq_num, f"2026-12-10T22:00:{seq_num:02d}+06:00", amount=amount),
                )

            resps = await asyncio.gather(
                _send_delayed(5, 400, 0.00),
                _send_delayed(3, 200, 0.02),
                _send_delayed(4, 300, 0.04),
                _send_delayed(2, 100, 0.06),
            )
            by_seq = {s: r.json() for s, r in zip((5, 3, 4, 2), resps)}
            assert by_seq[2]["balance_after"] == 9900
            assert by_seq[3]["balance_after"] == 9700
            assert by_seq[4]["balance_after"] == 9400
            assert by_seq[5]["balance_after"] == 9000

            # Drop seq 6, send seq 7 -> waits ~250ms then processes
            r7 = await c.post("/decide", json=_transfer(sid, 7, "2026-12-10T22:01:07+06:00", amount=500))
            assert r7.status_code == 200
            assert r7.json()["balance_after"] == 8500

            # Late arrival of dropped seq 6 -> 409 STALE_SEQ
            r6_late = await c.post("/decide", json=_transfer(sid, 6, "2026-12-10T22:01:06+06:00", amount=500))
            assert r6_late.status_code == 409
            assert r6_late.json() == {"error": "STALE_SEQ"}

            # Buffered duplicate + mismatch while waiting for seq 8
            ev9 = _transfer(sid, 9, "2026-12-10T22:02:09+06:00", amount=100)
            ev9_diff = _transfer(sid, 9, "2026-12-10T22:02:09+06:00", amount=200)

            async def _send_ev(ev: dict, delay: float) -> httpx.Response:
                await asyncio.sleep(delay)
                return await c.post("/decide", json=ev)

            r9a, r9b, r9_mismatch, r8 = await asyncio.gather(
                _send_ev(ev9, 0.00),
                _send_ev(ev9, 0.02),
                _send_ev(ev9_diff, 0.04),
                _send_ev(_transfer(sid, 8, "2026-12-10T22:02:08+06:00", amount=100), 0.06),
            )
            assert r8.status_code == 200
            assert r9a.status_code == 200
            assert r9b.status_code == 200
            assert r9a.json() == r9b.json()
            assert r9_mismatch.status_code == 409
            assert r9_mismatch.json() == {"error": "PAYLOAD_MISMATCH"}

    asyncio.run(_run())


def test_multi_gap_non_adjacent_ooo_wave_waits_for_second_gap() -> None:
    async def _run() -> None:
        sid = "S-DIM4-MULTIGAP"
        async with _client() as c:
            r1 = await c.post(
                "/decide",
                json=_session_start(
                    sid,
                    [{"account_id": "A-1", "customer_id": "C-1", "balance": 10000}],
                    [],
                    gap_timeout_ms=400,
                ),
            )
            assert r1.status_code == 200

            # Drop seq=2; seq=3 and seq=5 arrive together at t=0
            ev3 = _transfer(sid, 3, "2026-12-10T22:00:03+06:00", amount=1000)
            ev4 = _transfer(sid, 4, "2026-12-10T22:00:04+06:00", amount=2000)
            ev5 = _transfer(sid, 5, "2026-12-10T22:00:05+06:00", amount=3000)

            t3 = asyncio.create_task(c.post("/decide", json=ev3))
            t5 = asyncio.create_task(c.post("/decide", json=ev5))

            r3 = await t3
            assert r3.status_code == 200
            assert r3.json()["balance_after"] == 9000

            # seq=4 arrives ~100ms after seq=3 finishes (well within fresh 400ms gap window for seq=4)
            await asyncio.sleep(0.1)
            r4, r5 = await asyncio.gather(c.post("/decide", json=ev4), t5)

            assert r4.status_code == 200
            assert r4.json()["balance_after"] == 7000
            assert r5.status_code == 200
            assert r5.json()["balance_after"] == 4000

    asyncio.run(_run())


def test_dim5_consequences_analyst_verdict_fraud_sets_confirmed_fraud() -> None:
    async def _run() -> None:
        sid = "S-DIM5"
        async with _client() as c:
            r1 = await c.post(
                "/decide",
                json=_session_start(
                    sid,
                    [{"account_id": "A-1", "customer_id": "C-1", "balance": 100000}],
                    [
                        {
                            "id": "R-FRAUD-PAYEE",
                            "priority": 10,
                            "enabled": True,
                            "text": "If the bank's analysts have confirmed this payee as a fraudster, then decline it as mule activity, and don't check any further rules.",
                        },
                        {
                            "id": "R-DECLINE-BIG",
                            "priority": 20,
                            "enabled": True,
                            "text": "If the transaction amount is 50000 or more, then decline it as an account takeover, and don't check any further rules.",
                        },
                    ],
                ),
            )
            assert r1.status_code == 200

            # seq 2: APPROVED transfer to X-MULE-1
            r2 = await c.post("/decide", json=_transfer(sid, 2, "2026-12-10T22:01:00+06:00", amount=1000, cp_id="X-MULE-1"))
            assert r2.status_code == 200
            assert r2.json()["decision"] == "APPROVE"
            assert r2.json()["facts"]["counterparty.confirmed_fraud"] is False

            # seq 3: DECLINED transfer to X-MULE-2
            r3 = await c.post("/decide", json=_transfer(sid, 3, "2026-12-10T22:02:00+06:00", amount=60000, cp_id="X-MULE-2"))
            assert r3.status_code == 200
            assert r3.json()["decision"] == "DECLINE"

            # seq 4 & 5: ANALYST_VERDICT FRAUD on both APPROVED seq 2 and DECLINED seq 3
            for seq_num, ref_seq in ((4, 2), (5, 3)):
                rv = await c.post(
                    "/decide",
                    json={
                        "session_id": sid,
                        "seq": seq_num,
                        "ts": f"2026-12-10T22:0{seq_num}:00+06:00",
                        "received_at": f"2026-12-10T22:0{seq_num}:00+06:00",
                        "type": "ANALYST_VERDICT",
                        "ref_seq": ref_seq,
                        "verdict": "FRAUD",
                    },
                )
                assert rv.status_code == 200
                assert rv.json() == {"decision": "ACK", "reason_codes": ["NONE"], "matched_rules": [], "actions": []}

            # seq 6: Transfer to X-MULE-1 -> confirmed_fraud is True!
            r6 = await c.post("/decide", json=_transfer(sid, 6, "2026-12-10T22:06:00+06:00", amount=500, cp_id="X-MULE-1"))
            assert r6.status_code == 200
            assert r6.json()["decision"] == "DECLINE"
            assert r6.json()["facts"]["counterparty.confirmed_fraud"] is True
            assert r6.json()["balance_after"] == 99000  # seq 2 debit was NOT reversed because seq 2 was APPROVE, not HOLD

            # seq 7: Transfer to X-MULE-2 -> confirmed_fraud is True!
            r7 = await c.post("/decide", json=_transfer(sid, 7, "2026-12-10T22:07:00+06:00", amount=500, cp_id="X-MULE-2"))
            assert r7.status_code == 200
            assert r7.json()["decision"] == "DECLINE"
            assert r7.json()["facts"]["counterparty.confirmed_fraud"] is True

    asyncio.run(_run())


def test_dim6_ledger_internal_transfers_freeze_money_in_and_hold_capacity() -> None:
    async def _run() -> None:
        sid = "S-DIM6"
        async with _client() as c:
            r1 = await c.post(
                "/decide",
                json=_session_start(
                    sid,
                    [
                        {"account_id": "A-1", "customer_id": "C-1", "balance": 50000},
                        {"account_id": "A-2", "customer_id": "C-2", "balance": 1000},
                    ],
                    [
                        {
                            "id": "R-HOLD-1K",
                            "priority": 10,
                            "enabled": True,
                            "text": 'If the transaction amount is 2000 and the transfer memo is equal to "holdme", then hold it for the analysts as mule activity, and don\'t check any further rules.',
                        },
                        {
                            "id": "R-FREEZE-9K",
                            "priority": 20,
                            "enabled": True,
                            "text": "If the transaction amount is 9000, then decline it as an account takeover, freeze the account, and don't check any further rules.",
                        },
                    ],
                    hold_capacity_per_hour=2,
                ),
            )
            assert r1.status_code == 200

            # seq 2: INTERNAL APPROVE (amount 1500) -> immediate debit A-1 (48500), immediate credit A-2 (2500)
            r2 = await c.post(
                "/decide",
                json=_transfer(sid, 2, "2026-12-10T22:01:00+06:00", account_id="A-1", customer_id="C-1", amount=1500, rail="INTERNAL", cp_id="A-2", memo="ok"),
            )
            assert r2.status_code == 200
            assert r2.json()["decision"] == "APPROVE"
            assert r2.json()["balance_after"] == 48500

            # seq 3: INTERNAL HOLD (amount 2000, hour 22 #1) -> A-1 reserved (46500), A-2 NOT credited yet (still 2500)
            r3 = await c.post(
                "/decide",
                json=_transfer(sid, 3, "2026-12-10T22:02:00+06:00", account_id="A-1", customer_id="C-1", amount=2000, rail="INTERNAL", cp_id="A-2", memo="holdme"),
            )
            assert r3.status_code == 200
            assert r3.json()["decision"] == "HOLD"
            assert r3.json()["balance_after"] == 46500

            # Verify A-2 balance is 2500 via small outgoing transfer of 500 -> balance_after 2000
            r4 = await c.post(
                "/decide",
                json=_transfer(sid, 4, "2026-12-10T22:03:00+06:00", account_id="A-2", customer_id="C-2", amount=500, rail="NPSB", cp_id="X-9", memo="ok"),
            )
            assert r4.status_code == 200
            assert r4.json()["balance_after"] == 2000

            # seq 5: INTERNAL HOLD (amount 2000, hour 22 #2) -> capacity now 2/2
            r5 = await c.post(
                "/decide",
                json=_transfer(sid, 5, "2026-12-10T22:04:00+06:00", account_id="A-1", customer_id="C-1", amount=2000, rail="INTERNAL", cp_id="A-2", memo="holdme"),
            )
            assert r5.status_code == 200
            assert r5.json()["decision"] == "HOLD"
            assert r5.json()["balance_after"] == 44500

            # seq 6: LEGIT verdict on seq 3 -> credits A-2 by 2000 (A-2 becomes 4000); does NOT replenish hour 22 capacity!
            r6 = await c.post(
                "/decide",
                json={
                    "session_id": sid,
                    "seq": 6,
                    "ts": "2026-12-10T22:05:00+06:00",
                    "received_at": "2026-12-10T22:05:00+06:00",
                    "type": "ANALYST_VERDICT",
                    "ref_seq": 3,
                    "verdict": "LEGIT",
                },
            )
            assert r6.status_code == 200

            # seq 7: FRAUD verdict on seq 5 -> releases A-1's 2000 (A-1 becomes 46500); does NOT replenish capacity!
            r7 = await c.post(
                "/decide",
                json={
                    "session_id": sid,
                    "seq": 7,
                    "ts": "2026-12-10T22:06:00+06:00",
                    "received_at": "2026-12-10T22:06:00+06:00",
                    "type": "ANALYST_VERDICT",
                    "ref_seq": 5,
                    "verdict": "FRAUD",
                },
            )
            assert r7.status_code == 200

            # seq 8: 3rd HOLD trigger in hour 22 -> HOLD_CAPACITY_EXCEEDED -> APPROVE, matched_rules preserved!
            r8 = await c.post(
                "/decide",
                json=_transfer(sid, 8, "2026-12-10T22:07:00+06:00", account_id="A-1", customer_id="C-1", amount=2000, rail="NPSB", cp_id="X-1", memo="holdme"),
            )
            assert r8.status_code == 200
            b8 = r8.json()
            assert b8["decision"] == "APPROVE"
            assert b8["reason_codes"] == ["HOLD_CAPACITY_EXCEEDED"]
            assert b8["matched_rules"] == ["R-HOLD-1K"]
            assert b8["balance_after"] == 44500

            # seq 9: HOLD in hour 23 (new Dhaka hour) -> succeeds as HOLD!
            r9 = await c.post(
                "/decide",
                json=_transfer(sid, 9, "2026-12-10T23:00:00+06:00", account_id="A-1", customer_id="C-1", amount=2000, rail="NPSB", cp_id="X-1", memo="holdme"),
            )
            assert r9.status_code == 200
            assert r9.json()["decision"] == "HOLD"
            assert r9.json()["balance_after"] == 42500

            # seq 10: Freeze A-2 via amount 9000 -> DECLINE + FREEZE action (note: A-2 has 4000 < 9000, so use A-1? No, freeze A-1!)
            r10 = await c.post(
                "/decide",
                json=_transfer(sid, 10, "2026-12-10T23:01:00+06:00", account_id="A-1", customer_id="C-1", amount=9000, rail="NPSB", cp_id="X-1", memo="ok"),
            )
            assert r10.status_code == 200
            b10 = r10.json()
            assert b10["decision"] == "DECLINE"
            assert b10["actions"] == [{"type": "FREEZE", "account_id": "A-1"}]
            assert b10["balance_after"] == 42500

            # seq 11: Money-out on frozen A-1 -> Step 2 ACCOUNT_FROZEN
            r11 = await c.post(
                "/decide",
                json=_transfer(sid, 11, "2026-12-10T23:02:00+06:00", account_id="A-1", customer_id="C-1", amount=100, rail="NPSB", cp_id="X-1", memo="ok"),
            )
            assert r11.status_code == 200
            b11 = r11.json()
            assert b11["decision"] == "DECLINE"
            assert b11["reason_codes"] == ["ACCOUNT_FROZEN"]
            assert b11["matched_rules"] == []
            assert b11["actions"] == []
            assert b11["balance_after"] == 42500

            # seq 12: Money-in (SALARY_CREDIT) to frozen A-1 -> APPROVE & credited!
            r12 = await c.post(
                "/decide",
                json={
                    "session_id": sid,
                    "seq": 12,
                    "ts": "2026-12-10T23:03:00+06:00",
                    "received_at": "2026-12-10T23:03:00+06:00",
                    "type": "SALARY_CREDIT",
                    "customer": _customer("C-1"),
                    "account_id": "A-1",
                    "amount": 5000,
                    "source": "ACME Corp",
                },
            )
            assert r12.status_code == 200
            b12 = r12.json()
            assert b12["decision"] == "APPROVE"
            assert b12["reason_codes"] == ["NONE"]
            assert b12["balance_after"] == 47500

            # seq 13: Verify A-2 received seq 3's 2000 credit (4000 -> 3900 after 100 transfer)
            r13 = await c.post(
                "/decide",
                json=_transfer(sid, 13, "2026-12-10T23:04:00+06:00", account_id="A-2", customer_id="C-2", amount=100, rail="NPSB", cp_id="X-9", memo="ok"),
            )
            assert r13.status_code == 200
            assert r13.json()["balance_after"] == 3900

            # seq 14: INTERNAL APPROVE transfer into frozen A-1 -> credits frozen A-1 (47500 -> 48500)
            r14 = await c.post(
                "/decide",
                json=_transfer(sid, 14, "2026-12-10T23:05:00+06:00", account_id="A-2", customer_id="C-2", amount=1000, rail="INTERNAL", cp_id="A-1", memo="ok"),
            )
            assert r14.status_code == 200
            assert r14.json()["decision"] == "APPROVE"
            assert r14.json()["balance_after"] == 2900

            # seq 15: Verify frozen A-1 still declines money-out at Step 2 with updated balance 48500
            r15 = await c.post(
                "/decide",
                json=_transfer(sid, 15, "2026-12-10T23:06:00+06:00", account_id="A-1", customer_id="C-1", amount=100, rail="NPSB", cp_id="X-9", memo="ok"),
            )
            assert r15.status_code == 200
            assert r15.json()["decision"] == "DECLINE"
            assert r15.json()["reason_codes"] == ["ACCOUNT_FROZEN"]
            assert r15.json()["balance_after"] == 48500

    asyncio.run(_run())


def test_dim7_idempotency_after_rules_update_and_bool_vs_int() -> None:
    async def _run() -> None:
        sid = "S-DIM7"
        async with _client() as c:
            r1 = await c.post(
                "/decide",
                json=_session_start(
                    sid,
                    [{"account_id": "A-1", "customer_id": "C-1", "balance": 10000}],
                    [],
                ),
            )
            assert r1.status_code == 200

            login_ev = _login(sid, 2, "2026-12-10T22:01:00+06:00", success=True)
            r2 = await c.post("/decide", json=login_ev)
            assert r2.status_code == 200

            tr_ev = _transfer(sid, 3, "2026-12-10T22:02:00+06:00", amount=1000)
            r3 = await c.post("/decide", json=tr_ev)
            assert r3.status_code == 200
            orig_b3 = r3.json()
            assert orig_b3["decision"] == "APPROVE"
            assert orig_b3["balance_after"] == 9000

            # RULES_UPDATE that would decline tr_ev if re-evaluated
            r4 = await c.post(
                "/decide",
                json={
                    "session_id": sid,
                    "seq": 4,
                    "ts": "2026-12-10T22:03:00+06:00",
                    "received_at": "2026-12-10T22:03:00+06:00",
                    "type": "RULES_UPDATE",
                    "rules": {
                        "version": "R-2",
                        "default": {"decision": "DECLINE", "reason": "ACCOUNT_TAKEOVER"},
                        "rules": [],
                    },
                },
            )
            assert r4.status_code == 200

            # Exact duplicate of seq 3 MUST return exact original APPROVE response
            r3_dup = await c.post("/decide", json=tr_ev)
            assert r3_dup.status_code == 200
            assert r3_dup.json() == orig_b3

            # Clarification #3: retry of seq 3 with updated received_at MUST return 200 (not 409)
            tr_retry_new_recv = {**tr_ev, "received_at": "2026-12-10T22:02:15+06:00"}
            r3_retry = await c.post("/decide", json=tr_retry_new_recv)
            assert r3_retry.status_code == 200
            assert r3_retry.json() == orig_b3

            # PAYLOAD_MISMATCH with True vs 1 on login_ev (success: 1 instead of True) -> Wait: validation runs first!
            # Wait: validation rejects success=1 as INVALID_FIELD (400), whereas on an unlisted extra field (ignored by validation,
            # stored in canonical JSON) True vs 1 MUST trigger 409 PAYLOAD_MISMATCH!
            tr_with_extra_bool = {**tr_ev, "seq": 5, "ts": "2026-12-10T22:04:00+06:00", "received_at": "2026-12-10T22:04:00+06:00", "extra_flag": True}
            r5 = await c.post("/decide", json=tr_with_extra_bool)
            assert r5.status_code == 200

            tr_with_extra_one = {**tr_with_extra_bool, "extra_flag": 1}
            r5_mismatch = await c.post("/decide", json=tr_with_extra_one)
            assert r5_mismatch.status_code == 409
            assert r5_mismatch.json() == {"error": "PAYLOAD_MISMATCH"}

            # Valid-but-different payload on same seq -> 409 PAYLOAD_MISMATCH
            tr_diff_amt = {**tr_ev, "amount": 2000}
            r3_mismatch = await c.post("/decide", json=tr_diff_amt)
            assert r3_mismatch.status_code == 409
            assert r3_mismatch.json() == {"error": "PAYLOAD_MISMATCH"}

            # ANALYST_VERDICT FRAUD on a held non-TRANSFER (CARD_TXN) releases balance cleanly without counterparty error
            r6 = await c.post(
                "/decide",
                json={
                    "session_id": sid,
                    "seq": 6,
                    "ts": "2026-12-10T22:05:00+06:00",
                    "received_at": "2026-12-10T22:05:00+06:00",
                    "type": "RULES_UPDATE",
                    "rules": {
                        "version": "R-3",
                        "default": {"decision": "HOLD", "reason": "CARD_TESTING"},
                        "rules": [],
                    },
                },
            )
            assert r6.status_code == 200

            r7 = await c.post(
                "/decide",
                json={
                    "session_id": sid,
                    "seq": 7,
                    "ts": "2026-12-10T22:06:00+06:00",
                    "received_at": "2026-12-10T22:06:00+06:00",
                    "type": "CARD_TXN",
                    "customer": _customer("C-1"),
                    "account_id": "A-1",
                    "amount": 1500,
                    "card_id": "CARD-1",
                    "merchant": {"id": "M-1", "category": "GROCERY", "country": "BD"},
                    "entry_mode": "POS",
                },
            )
            assert r7.status_code == 200
            assert r7.json()["decision"] == "HOLD"
            assert r7.json()["balance_after"] == 7500

            r8 = await c.post(
                "/decide",
                json={
                    "session_id": sid,
                    "seq": 8,
                    "ts": "2026-12-10T22:07:00+06:00",
                    "received_at": "2026-12-10T22:07:00+06:00",
                    "type": "ANALYST_VERDICT",
                    "ref_seq": 7,
                    "verdict": "FRAUD",
                },
            )
            assert r8.status_code == 200

            # REMITTANCE_IN restores/credits balance
            r9 = await c.post(
                "/decide",
                json={
                    "session_id": sid,
                    "seq": 9,
                    "ts": "2026-12-10T22:08:00+06:00",
                    "received_at": "2026-12-10T22:08:00+06:00",
                    "type": "REMITTANCE_IN",
                    "customer": _customer("C-1"),
                    "account_id": "A-1",
                    "amount": 1000,
                    "source_country": "AE",
                },
            )
            assert r9.status_code == 200
            assert r9.json()["decision"] == "APPROVE"
            assert r9.json()["balance_after"] == 10000

    asyncio.run(_run())


def test_dim8_validation_all_six_400_codes_and_seq_preservation() -> None:
    async def _run() -> None:
        sid = "S-DIM8"
        async with _client() as c:
            # UNKNOWN_SESSION before SESSION_START
            r_nosess = await c.post("/decide", json=_login(sid, 2, "2026-12-10T22:01:00+06:00"))
            assert r_nosess.status_code == 400
            assert r_nosess.json() == {"error": "UNKNOWN_SESSION"}

            # MALFORMED_JSON: invalid syntax, non-object JSON, NaN
            for raw in (b"{bad", b"[1, 2, 3]", b'{"amount": NaN}'):
                r_bad = await c.post("/decide", content=raw, headers={"Content-Type": "application/json"})
                assert r_bad.status_code == 400
                assert r_bad.json() == {"error": "MALFORMED_JSON"}

            # INVALID_FIELD: SESSION_START with seq != 1
            r_bad_start = await c.post(
                "/decide",
                json=_session_start(sid, [{"account_id": "A-1", "customer_id": "C-1", "balance": 10000}], [], seq=2),
            )
            assert r_bad_start.status_code == 400
            assert r_bad_start.json() == {"error": "INVALID_FIELD"}

            # Valid SESSION_START
            r1 = await c.post(
                "/decide",
                json=_session_start(sid, [{"account_id": "A-1", "customer_id": "C-1", "balance": 10000}], []),
            )
            assert r1.status_code == 200

            # UNKNOWN_TYPE
            bad_type = _login(sid, 2, "2026-12-10T22:01:00+06:00")
            bad_type["type"] = "WIRE_TRANSFER"
            r_ut = await c.post("/decide", json=bad_type)
            assert r_ut.status_code == 400
            assert r_ut.json() == {"error": "UNKNOWN_TYPE"}

            # MISSING_FIELD: missing key, null value, missing counterparty.first_seen key
            missing_key = _transfer(sid, 2, "2026-12-10T22:01:00+06:00")
            del missing_key["rail"]
            assert (await c.post("/decide", json=missing_key)).json() == {"error": "MISSING_FIELD"}

            null_val = _transfer(sid, 2, "2026-12-10T22:01:00+06:00")
            null_val["amount"] = None
            assert (await c.post("/decide", json=null_val)).json() == {"error": "MISSING_FIELD"}

            missing_fs = _transfer(sid, 2, "2026-12-10T22:01:00+06:00")
            del missing_fs["counterparty"]["first_seen"]
            assert (await c.post("/decide", json=missing_fs)).json() == {"error": "MISSING_FIELD"}

            # INVALID_FIELD: bool as int, amount=0, received_at < ts, bad rail
            bool_amt = _transfer(sid, 2, "2026-12-10T22:01:00+06:00")
            bool_amt["amount"] = True
            assert (await c.post("/decide", json=bool_amt)).json() == {"error": "INVALID_FIELD"}

            zero_amt = _transfer(sid, 2, "2026-12-10T22:01:00+06:00", amount=0)
            assert (await c.post("/decide", json=zero_amt)).json() == {"error": "INVALID_FIELD"}

            bad_ts = _transfer(sid, 2, "2026-12-10T22:05:00+06:00")
            bad_ts["received_at"] = "2026-12-10T22:04:59+06:00"
            assert (await c.post("/decide", json=bad_ts)).json() == {"error": "INVALID_FIELD"}

            bad_rail = _transfer(sid, 2, "2026-12-10T22:01:00+06:00", rail="SWIFT")
            assert (await c.post("/decide", json=bad_rail)).json() == {"error": "INVALID_FIELD"}

            # UNKNOWN_ACCOUNT: unknown account_id, and INTERNAL with unknown counterparty.account_id
            unk_acc = _transfer(sid, 2, "2026-12-10T22:01:00+06:00", account_id="A-999")
            r_ua1 = await c.post("/decide", json=unk_acc)
            assert r_ua1.status_code == 400
            assert r_ua1.json() == {"error": "UNKNOWN_ACCOUNT"}

            unk_int = _transfer(sid, 2, "2026-12-10T22:01:00+06:00", rail="INTERNAL", cp_id="A-999")
            r_ua2 = await c.post("/decide", json=unk_int)
            assert r_ua2.status_code == 400
            assert r_ua2.json() == {"error": "UNKNOWN_ACCOUNT"}

            # Valid seq=2 with extra unlisted fields, first_seen=null, and memo omitted MUST succeed (400s did NOT consume seq 2!)
            valid_seq2 = _transfer(sid, 2, "2026-12-10T22:01:00+06:00", first_seen=None, include_memo=False)
            valid_seq2["unlisted_extra"] = {"foo": [1, 2, 3]}
            r2 = await c.post("/decide", json=valid_seq2)
            assert r2.status_code == 200
            assert r2.json()["balance_after"] == 9000

            # MFS_CASHOUT with memo=None succeeds
            r3 = await c.post(
                "/decide",
                json={
                    "session_id": sid,
                    "seq": 3,
                    "ts": "2026-12-10T22:02:00+06:00",
                    "received_at": "2026-12-10T22:02:00+06:00",
                    "type": "MFS_CASHOUT",
                    "customer": _customer("C-1"),
                    "account_id": "A-1",
                    "amount": 500,
                    "agent_id": "AG-1",
                    "geo": "Dhaka",
                    "memo": None,
                },
            )
            assert r3.status_code == 200
            assert r3.json()["balance_after"] == 8500

    asyncio.run(_run())


def test_dim9_session_isolation_concurrent_nights() -> None:
    async def _run_night(c: httpx.AsyncClient, sid: str, opening_balance: int, freeze_threshold: int) -> list[dict]:
        r1 = await c.post(
            "/decide",
            json=_session_start(
                sid,
                [{"account_id": "A-1", "customer_id": "C-1", "balance": opening_balance}],
                [
                    {
                        "id": "R-ISO",
                        "priority": 10,
                        "enabled": True,
                        "text": f"If the transaction amount is {freeze_threshold} or more, then decline it as an account takeover, freeze the account, and don't check any further rules.",
                    }
                ],
            ),
        )
        assert r1.status_code == 200

        r2 = await c.post("/decide", json=_transfer(sid, 2, "2026-12-10T22:01:00+06:00", amount=2000))
        r3 = await c.post("/decide", json=_transfer(sid, 3, "2026-12-10T22:02:00+06:00", amount=1000))
        assert r2.status_code == 200 and r3.status_code == 200
        return [r2.json(), r3.json()]

    async def _run() -> None:
        async with _client() as c:
            res_a, res_b = await asyncio.gather(
                _run_night(c, "S-ISO-A", 10000, 1500),  # freezes on seq 2 (2000 >= 1500) -> seq 3 ACCOUNT_FROZEN
                _run_night(c, "S-ISO-B", 20000, 5000),  # approves seq 2 (2000 < 5000) -> seq 3 APPROVE
            )
            assert res_a[0]["decision"] == "DECLINE"
            assert res_a[0]["actions"] == [{"type": "FREEZE", "account_id": "A-1"}]
            assert res_a[0]["balance_after"] == 10000
            assert res_a[1]["decision"] == "DECLINE"
            assert res_a[1]["reason_codes"] == ["ACCOUNT_FROZEN"]

            assert res_b[0]["decision"] == "APPROVE"
            assert res_b[0]["balance_after"] == 18000
            assert res_b[1]["decision"] == "APPROVE"
            assert res_b[1]["balance_after"] == 17000

    asyncio.run(_run())
