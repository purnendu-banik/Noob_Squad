"""20-Rule Live Spoken-English (§1.7) Torture Test against configured LLM compiler (.env)."""

from __future__ import annotations

import os
import time
from datetime import datetime

import pytest
from dotenv import load_dotenv

from rule_compiler import _TEXT_CACHE, compile_ruleset
from rule_engine import evaluate_ruleset

load_dotenv(encoding="utf-8-sig", override=False)


def _find_facts(cond: dict, out: set[str]) -> None:
    if "fact" in cond:
        out.add(cond["fact"])
    for key in ("all", "any"):
        for c in cond.get(key, []):
            _find_facts(c, out)
    if "not" in cond:
        _find_facts(cond["not"], out)


TORTURE_RULES = [
    {
        "id": "T-01",
        "priority": 10,
        "enabled": True,
        "text": "If the number of different source accounts among earlier transfers to the same payee account in the 60 minutes before this event (the current event does not count) is 3 or more, hold it for the analysts as mule activity, and keep checking the rest.",
    },
    {
        "id": "T-02",
        "priority": 20,
        "enabled": True,
        "text": "If the number of different source accounts among transfers to the same payee account in the 60 minutes before this event (the current event also counts) is 4 or more, decline it as mule activity and freeze the account, and don't check any further rules.",
    },
    {
        "id": "T-03",
        "priority": 30,
        "enabled": True,
        "text": "If the number of earlier card payments of the same card in the 5 minutes before this event is 2 or more, and the number of earlier card payments of the same card with amount 100 or less in the 10 minutes before this event is at least 1, and the largest amount among card payments of the same card in the 120 minutes before this event (current event also counts) is more than 5000, decline it as card testing, and don't check any further rules.",
    },
    {
        "id": "T-04",
        "priority": 40,
        "enabled": True,
        "text": "If the number of earlier outgoing payments (transfers, MFS cash-outs, card payments or bill payments) from the same account in the 60 minutes before this one is 5 or more, and the total amount of outgoing payments from the same account in the 30 minutes before this event (including the current event) is 25000 Taka or more, and the total amount of earlier outgoing payments from the same account in the 30 minutes before this event (not including the current event) is less than 20000 Taka, hold it for the analysts as account takeover, and keep checking the rest.",
    },
    {
        "id": "T-05",
        "priority": 50,
        "enabled": True,
        "text": "If the customer failed to log in 2 or more times in the 25 minutes before this event, or failed to log in 3 or more times in the 45 minutes before this event, or the same device failed to log in 4 or more times in the 30 minutes before this event, hold it for the analysts as account takeover, and keep checking the rest.",
    },
    {
        "id": "T-06",
        "priority": 60,
        "enabled": True,
        "text": "If the number of different MFS agents used in cash-outs of the same account in the 90 minutes before this event (current event also counts) is 2 or more, and the customer made 3 or more MFS cash-outs in the 60 minutes before this event, and the account made 1 or more MFS cash-outs in the 10 minutes before this event, decline it as mule activity, and don't check any further rules.",
    },
    {
        "id": "T-07",
        "priority": 70,
        "enabled": True,
        "text": 'If the memo of the latest earlier transfer from the same account contains any of these, ignoring case: "জরুরি", "Cash", or the memo of the latest earlier transfer or MFS cash-out from the same account contains any of these, ignoring case: "urgent", hold it for the analysts as social engineering scam, and keep checking the rest.',
    },
    {
        "id": "T-08",
        "priority": 80,
        "enabled": True,
        "text": "If the analysts have confirmed this payee as a fraudster equals true, and the customer added this payee as a beneficiary 15 minutes ago or less, and the customer first paid this payee 0 days ago or less, decline it as social engineering scam and freeze the account, and don't check any further rules.",
    },
    {
        "id": "T-09",
        "priority": 90,
        "enabled": True,
        "text": "If the account's available balance just before this event is at least 10000 Taka, and the Dhaka hour of the event is 2 or more, and whether the event city equals the customer's home city is false, and the transaction amount as a percentage of the customer's monthly outgoing average is 200 or more, hold it for the analysts as dormant reactivation, and keep checking the rest.",
    },
    {
        "id": "T-10",
        "priority": 100,
        "enabled": True,
        "text": "If it is for elderly customers and the customer is aged 60 or more and it is a card payment at a point of sale or it is a transfer sent by RTGS, hold it for the analysts as social engineering scam, and keep checking the rest.",
    },
    {
        "id": "T-11",
        "priority": 110,
        "enabled": True,
        "text": 'If the merchant\'s country is none of these: "BD", and the event city is something other than "Dhaka", hold it for the analysts as card testing, and keep checking the rest.',
    },
    {
        "id": "T-12",
        "priority": 120,
        "enabled": True,
        "text": "If whether the payee is new equals the number 1, decline it as account takeover, and don't check any further rules.",
    },
    {
        "id": "T-13",
        "priority": 130,
        "enabled": True,
        "text": 'If it is not the case that the merchant\'s country is not equal to "BD", approve it with no fraud reason, and keep checking the rest.',
    },
    {
        "id": "T-14",
        "priority": 140,
        "enabled": True,
        "text": "If the customer's latest password reset method is missing or null, approve it with no fraud reason, and keep checking the rest.",
    },
    {
        "id": "T-15",
        "priority": 150,
        "enabled": True,
        "text": "If the event's rail is one of an empty list of values, which is never true, or all of an empty list of conditions are met, which is always true, approve it with no fraud reason, and keep checking the rest.",
    },
    {
        "id": "T-16",
        "priority": 160,
        "enabled": True,
        "text": "If the customer failed to log in 3 or more times in the 10 minutes before this event, decline it as account takeover, and don't check any further rules.",
    },
    {
        "id": "T-17",
        "priority": 170,
        "enabled": True,
        "text": "If the customer's risk score is 80 or more, decline it as account takeover, and don't check any further rules.",
    },
    {
        "id": "T-18",
        "priority": 180,
        "enabled": True,
        "text": "Decline it as mule activity and freeze the account when both the transfer amount is at least 40000 Taka and either the customer's account age in days is less than 30 or the customer's days since last activity is 180 or more. Once that matches, don't check any further rules.",
    },
    {
        "id": "T-19",
        "priority": 190,
        "enabled": True,
        "text": 'If the customer\'s latest password reset method equals "CALL_CENTER" and the customer\'s latest password reset was 30 minutes ago or less and the customer\'s latest device change was 60 minutes ago or less and the customer\'s new device after device change is not equal to "D-safe", hold it for the analysts as account takeover, and keep checking the rest.',
    },
    {
        "id": "T-20",
        "priority": 200,
        "enabled": True,
        "text": "If the transfer amount is 500 Taka or less, approve it with no fraud reason, and keep checking the rest.",
    },
]


@pytest.mark.anyio
async def test_20_rule_torture_compiler_live():
    if not (os.getenv("GROQ_API_KEY") or os.getenv("GEMINI_API_KEY") or os.getenv("OPENAI_API_KEY")):
        pytest.skip("No LLM API key configured in .env")

    _TEXT_CACHE.clear()
    # Realistic 5-rule single chunk latency check (< 4.5s)
    t_chunk = time.perf_counter()
    await compile_ruleset(
        {
            "version": "CHUNK-5",
            "default": {"decision": "APPROVE", "reason": "NONE"},
            "rules": TORTURE_RULES[:5],
        }
    )
    chunk_elapsed = time.perf_counter() - t_chunk
    assert chunk_elapsed < 4.5, f"5-rule single chunk compile too slow: {chunk_elapsed:.2f}s"

    t0 = time.perf_counter()
    ruleset = await compile_ruleset(
        {
            "version": "TORTURE-20",
            "default": {"decision": "APPROVE", "reason": "NONE"},
            "rules": TORTURE_RULES,
        }
    )
    elapsed = time.perf_counter() - t0
    assert elapsed < 15.0, f"20-rule batch compile too slow: {elapsed:.2f}s"
    assert len(ruleset.rules) == 20

    by_id = {r.id: r for r in ruleset.rules}

    # Check exact look-alike disambiguation
    f1: set[str] = set()
    _find_facts(by_id["T-01"].when, f1)
    assert "f.payers_60m" in f1

    f2: set[str] = set()
    _find_facts(by_id["T-02"].when, f2)
    assert "f.senders_to_cp_60m" in f2
    assert by_id["T-02"].freeze is True and by_id["T-02"].stop is True

    f3: set[str] = set()
    _find_facts(by_id["T-03"].when, f3)
    assert {"f.card_cnt_5m", "f.small_card_10m", "f.card_max_120m"}.issubset(f3)

    f4: set[str] = set()
    _find_facts(by_id["T-04"].when, f4)
    assert {"f.out_cnt_60m", "f.out_sum_30m_inc", "f.out_sum_30m"}.issubset(f4)

    f5: set[str] = set()
    _find_facts(by_id["T-05"].when, f5)
    assert {"f.failed_25m", "f.failed_logins_45m", "f.dev_fail_30m"}.issubset(f5)

    f6: set[str] = set()
    _find_facts(by_id["T-06"].when, f6)
    assert {"f.agents_90m", "f.cash_count_60m", "f.cashouts_10m"}.issubset(f6)

    f7: set[str] = set()
    _find_facts(by_id["T-07"].when, f7)
    assert {"f.last_memo", "f.last_out_memo"}.issubset(f7)

    f8: set[str] = set()
    _find_facts(by_id["T-08"].when, f8)
    assert {"counterparty.confirmed_fraud", "counterparty.mins_since_beneficiary_add", "counterparty.first_seen_days"}.issubset(f8)

    f9: set[str] = set()
    _find_facts(by_id["T-09"].when, f9)
    assert {"account.balance", "txn.hour", "txn.geo_is_home", "txn.amount_pct_of_monthly_avg"}.issubset(f9)

    assert by_id["T-11"].when.get("all") or "fact" in by_id["T-11"].when
    # Verify T-12 mismatched type: "counterparty.is_new" == 1 (int, NOT bool) -> must NEVER match new payee!
    # Verify T-16 (10m failed logins) and T-17 (risk score) DO NOT pollute enabled_graded_facts!
    assert "f.failed_logins_10m" not in ruleset.enabled_graded_facts
    assert "unknown.risk_score" not in ruleset.enabled_graded_facts

    # Evaluate T-12, T-13, T-14, T-15, T-16, T-17, T-20 on a simple small TRANSFER
    mini_rs = await compile_ruleset(
        {
            "version": "MINI-CHECK",
            "default": {"decision": "DECLINE", "reason": "NONE"},
            "rules": [TORTURE_RULES[11], TORTURE_RULES[12], TORTURE_RULES[14], TORTURE_RULES[15], TORTURE_RULES[16], TORTURE_RULES[19]],
        }
    )
    ev = {
        "session_id": "S-TORTURE",
        "seq": 2,
        "type": "TRANSFER",
        "ts": "2026-12-10T23:00:00+06:00",
        "received_at": "2026-12-10T23:00:00+06:00",
        "customer": {
            "id": "C-1",
            "segment": "ELDERLY",
            "age_band": "60+",
            "account_age_days": 500,
            "last_active_days": 1,
            "avg_monthly_out": 10000,
            "home_geo": "Dhaka",
        },
        "account_id": "A-1",
        "amount": 300,
        "rail": "NPSB",
        "device_id": "D-1",
        "geo": "Dhaka",
        "counterparty": {"account_id": "X-1", "bank": "EBL", "name": "Payee", "first_seen": None},
    }
    ts = datetime.fromisoformat(ev["ts"])
    dec, reasons, matched, freeze, facts = evaluate_ruleset(mini_rs, ev, ts, 50000, set(), [])
    # T-12 (type mismatch == 1): FALSE even though counterparty.is_new is True!
    # T-13 (not(merchant.country != "BD")): TRUE!
    # T-15 (empty in OR empty all): TRUE!
    # T-16 (undefined 10m failed logins) & T-17 (risk score): FALSE!
    # T-20 (amount <= 500): TRUE!
    assert "T-12" not in matched
    assert "T-16" not in matched
    assert "T-17" not in matched
    assert set(matched) == {"T-13", "T-15", "T-20"}
    assert dec == "APPROVE"
    assert reasons == ["NONE"]
