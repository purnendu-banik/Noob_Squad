"""Exhaustive unit & integration tests for all 8 built-in facts and every f.* feature."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from features import compute_builtin_fact, compute_facts_for_event, compute_feature
from keywords import ALL_GRADED_FACT_NAMES, BUILTIN_FACTS, FEATURE_SPECS
from main import app

DHAKA = timezone(timedelta(hours=6))


def _dt(minute_offset: int = 0, second_offset: int = 0, hour: int = 12) -> datetime:
    base = datetime(2026, 12, 10, hour, 0, 0, tzinfo=DHAKA)
    return base + timedelta(minutes=minute_offset, seconds=second_offset)


def test_builtin_facts_exhaustive():
    base_ts = datetime(2026, 12, 11, 1, 15, 0, tzinfo=DHAKA)  # 2026-12-10 19:15 UTC!
    history = [
        (
            {
                "type": "BENEFICIARY_ADD",
                "customer": {"id": "C1"},
                "beneficiary": {"account_id": "CP1"},
            },
            base_ts - timedelta(seconds=119),  # floor(119 / 60) == 1
        ),
        (
            {
                "type": "BENEFICIARY_ADD",
                "customer": {"id": "C1"},
                "beneficiary": {"account_id": "CP2"},
            },
            base_ts - timedelta(seconds=59),  # floor(59 / 60) == 0
        ),
    ]

    transfer_ev = {
        "type": "TRANSFER",
        "account_id": "A1",
        "amount": 2500,
        "geo": "Sylhet",
        "customer": {"id": "C1", "home_geo": "Dhaka", "avg_monthly_out": 0},
        "counterparty": {"account_id": "CP1", "first_seen": "2026-12-10"},
    }
    facts = compute_facts_for_event(
        sorted(BUILTIN_FACTS),
        transfer_ev,
        base_ts,
        available_balance=42000,
        confirmed_fraud_payees={"CP1"},
        history=history,
    )
    assert set(facts.keys()) == BUILTIN_FACTS
    assert facts["account.balance"] == 42000
    assert facts["txn.hour"] == 1
    assert facts["txn.geo_is_home"] is False
    # avg_monthly_out == 0 uses max(1, 0) == 1 -> floor(2500 * 100 / 1) = 250000
    assert facts["txn.amount_pct_of_monthly_avg"] == 250000
    assert facts["counterparty.is_new"] is False
    # Dhaka date 2026-12-11 minus 2026-12-10 == 1 day (even though UTC is still 2026-12-10!)
    assert facts["counterparty.first_seen_days"] == 1
    assert facts["counterparty.confirmed_fraud"] is True
    assert facts["counterparty.mins_since_beneficiary_add"] == 1

    # Boundary 59s -> 0 min; new counterparty without first_seen
    transfer_cp2 = {
        "type": "TRANSFER",
        "account_id": "A1",
        "amount": 505,
        "geo": "Dhaka",
        "customer": {"id": "C1", "home_geo": "Dhaka", "avg_monthly_out": 1000},
        "counterparty": {"account_id": "CP2", "first_seen": None},
    }
    facts2 = compute_facts_for_event(sorted(BUILTIN_FACTS), transfer_cp2, base_ts, 1000, set(), history)
    assert facts2["txn.geo_is_home"] is True
    assert facts2["txn.amount_pct_of_monthly_avg"] == 50  # floor(505*100/1000) == 50
    assert facts2["counterparty.is_new"] is True
    assert facts2["counterparty.first_seen_days"] is None
    assert facts2["counterparty.confirmed_fraud"] is False
    assert facts2["counterparty.mins_since_beneficiary_add"] == 0

    # Non-money-out event (LOGIN) must return None for every built-in fact
    login_ev = {"type": "LOGIN", "customer": {"id": "C1"}}
    login_facts = compute_facts_for_event(sorted(BUILTIN_FACTS), login_ev, base_ts, 1000, {"CP1"}, history)
    assert all(login_facts[k] is None for k in BUILTIN_FACTS)

    # Non-TRANSFER money-out (CARD_TXN) has txn facts populated, counterparty facts None
    card_ev = {
        "type": "CARD_TXN",
        "account_id": "A1",
        "amount": 100,
        "customer": {"id": "C1", "home_geo": "Dhaka", "avg_monthly_out": 500},
    }
    card_facts = compute_facts_for_event(sorted(BUILTIN_FACTS), card_ev, base_ts, 900, {"CP1"}, history)
    assert card_facts["account.balance"] == 900
    assert card_facts["txn.hour"] == 1
    assert card_facts["txn.geo_is_home"] is None  # missing geo
    assert card_facts["txn.amount_pct_of_monthly_avg"] == 20
    assert card_facts["counterparty.is_new"] is None
    assert card_facts["counterparty.first_seen_days"] is None
    assert card_facts["counterparty.confirmed_fraud"] is None
    assert card_facts["counterparty.mins_since_beneficiary_add"] is None


def test_all_features_covered_and_exact():
    """Verify every single f.* feature in FEATURE_SPECS for matching, boundaries, inclusion, and filters."""
    now = _dt(minute_offset=120)

    def ts_ago(mins: int = 0, secs: int = 0) -> datetime:
        return now - timedelta(minutes=mins, seconds=secs)

    def ev_for(spec_name: str, key_val=None) -> dict:
        spec = FEATURE_SPECS[spec_name]
        # Pick a valid event type from spec.event_types (for multi-type, pick TRANSFER / LOGIN / MFS_CASHOUT cleanly)
        ev_type = sorted(spec.event_types)[0]
        if "TRANSFER" in spec.event_types:
            ev_type = "TRANSFER"
        ev: dict = {"type": ev_type, "amount": 15000, "customer": {"id": "C1"}, "account_id": "A1"}
        if spec.key_path == "card_id":
            ev["card_id"] = key_val or "CARD1"
        elif spec.key_path == "device_id":
            ev["device_id"] = key_val or "DEV1"
        elif spec.key_path == "counterparty.account_id":
            ev["counterparty"] = {"account_id": key_val or "CP1"}
        elif spec.key_path == "account_id":
            ev["account_id"] = key_val or "A1"
        elif spec.key_path == "customer.id":
            ev["customer"] = {"id": key_val or "C1"}

        if spec_name in ("f.agents_90m",):
            ev["agent_id"] = "AG_CUR"
        if "cp_senders" in spec_name or "senders_" in spec_name or "payers_" in spec_name:
            ev["account_id"] = "A_CUR"
        return ev

    tested_specs: set[str] = set()

    for name, spec in sorted(FEATURE_SPECS.items()):
        tested_specs.add(name)

        # 1. Missing entity key on current event ALWAYS returns None (not 0!)
        missing_ev = {"type": "SESSION_START"}
        assert compute_feature(spec, missing_ev, now, []) is None, f"{name} should return None on missing key"

        # 2. Empty history -> empty_value (or 1 if include_current and current satisfies match+value)
        cur_ev = ev_for(name)
        if spec.include_current:
            val_empty = compute_feature(spec, cur_ev, now, [])
            if spec.kind in ("distinct", "count"):
                assert val_empty == 1, f"{name} include_current empty history mismatch"
            elif spec.kind in ("sum", "max"):
                assert val_empty == cur_ev["amount"], f"{name} include_current amount mismatch"
        else:
            assert compute_feature(spec, cur_ev, now, []) == spec.empty_value, f"{name} empty_value mismatch"

        # 3. Exact [t-W, t] boundary + filtering + mins_since rounding + latest_field ordering
        if spec.kind == "mins_since":
            ev_type = sorted(spec.event_types)[0]
            h_old = _make_matching_hist_ev(spec, ev_type, ts_ago(10, 0), seq_tag="old", amount=500)
            h_new = _make_matching_hist_ev(spec, ev_type, ts_ago(1, 59), seq_tag="new", amount=500)
            # 1m 59s == 119s -> floor(119/60) == 1
            assert compute_feature(spec, cur_ev, now, [h_old, h_new]) == 1, f"{name} mins_since floor mismatch"
            # Wrong key must not match
            h_other = _make_matching_hist_ev(spec, ev_type, ts_ago(0, 10), other_key=True)
            assert compute_feature(spec, cur_ev, now, [h_old, h_other]) == 10, f"{name} key isolation failed"

        elif spec.kind == "latest_field":
            ev_type = sorted(spec.event_types)[0]
            h_old = _make_matching_hist_ev(spec, ev_type, ts_ago(10, 0), seq_tag="old_val")
            h_new = _make_matching_hist_ev(spec, ev_type, ts_ago(2, 0), seq_tag="latest_val")
            assert compute_feature(spec, cur_ev, now, [h_old, h_new]) == "latest_val", f"{name} latest_field mismatch"

        elif spec.window_mins is not None:
            w = spec.window_mins
            ev_type = sorted(spec.event_types)[0]
            # At exact lower boundary (t - W) -> INCLUDED; 1s before (t - W - 1s) -> EXCLUDED
            in_b = _make_matching_hist_ev(spec, ev_type, ts_ago(w, 0), seq_tag="v1", amount=100)
            out_b = _make_matching_hist_ev(spec, ev_type, ts_ago(w, 1), seq_tag="v_old", amount=99999)
            in_mid = _make_matching_hist_ev(spec, ev_type, ts_ago(max(1, w // 2), 0), seq_tag="v2", amount=250)

            # Respect special value filters on in_b / in_mid when spec uses filter_fn
            if name == "f.dev_big_60m":
                in_b[0]["amount"] = 10000
                in_mid[0]["amount"] = 9999  # filtered out!
                assert compute_feature(spec, cur_ev, now, [out_b, in_b, in_mid]) == 1
            elif name == "f.small_card_10m":
                in_b[0]["amount"] = 100
                in_mid[0]["amount"] = 101  # filtered out!
                assert compute_feature(spec, cur_ev, now, [out_b, in_b, in_mid]) == 1
            elif name == "f.out_new_sum_90m":
                in_b[0]["amount"] = 400
                in_b[0]["counterparty"] = {"account_id": "CPX", "first_seen": None}
                in_mid[0]["amount"] = 900
                in_mid[0]["counterparty"] = {"account_id": "CPY", "first_seen": "2026-01-01"}  # has first_seen -> excluded
                assert compute_feature(spec, cur_ev, now, [out_b, in_b, in_mid]) == 400
            elif spec.kind == "count":
                assert compute_feature(spec, cur_ev, now, [out_b, in_b, in_mid]) == 2, f"{name} count boundary mismatch"
            elif spec.kind == "sum":
                expected = 350 + (cur_ev["amount"] if spec.include_current else 0)
                assert compute_feature(spec, cur_ev, now, [out_b, in_b, in_mid]) == expected, f"{name} sum boundary mismatch"
            elif spec.kind == "max":
                # out_b has amount 99999 just outside window -> MUST be ignored!
                expected = max(250, cur_ev["amount"]) if spec.include_current else 250
                assert compute_feature(spec, cur_ev, now, [out_b, in_b, in_mid]) == expected, f"{name} max boundary mismatch"
            elif spec.kind == "distinct":
                # in_b has v1, in_mid has v2, plus cur_ev if include_current -> 3 else 2
                expected = 3 if spec.include_current else 2
                assert compute_feature(spec, cur_ev, now, [out_b, in_b, in_mid]) == expected, f"{name} distinct boundary mismatch"

    assert tested_specs == set(FEATURE_SPECS.keys())
    assert len(ALL_GRADED_FACT_NAMES) == len(BUILTIN_FACTS) + len(FEATURE_SPECS)


def _make_matching_hist_ev(
    spec,
    ev_type: str,
    ts: datetime,
    seq_tag: str = "x",
    amount: int = 100,
    other_key: bool = False,
) -> tuple[dict, datetime]:
    ev: dict = {"type": ev_type, "amount": amount, "customer": {"id": "C1"}, "account_id": "A1"}
    if spec.key_path == "card_id":
        ev["card_id"] = "OTHER_CARD" if other_key else "CARD1"
    elif spec.key_path == "device_id":
        ev["device_id"] = "OTHER_DEV" if other_key else "DEV1"
    elif spec.key_path == "counterparty.account_id":
        ev["counterparty"] = {"account_id": "OTHER_CP" if other_key else "CP1"}
    elif spec.key_path == "account_id":
        ev["account_id"] = "OTHER_A" if other_key else "A1"
    elif spec.key_path == "customer.id":
        ev["customer"] = {"id": "OTHER_C" if other_key else "C1"}

    if spec.value_path == "agent_id":
        ev["agent_id"] = f"AG_{seq_tag}"
    elif spec.value_path == "device_id":
        ev["device_id"] = f"DV_{seq_tag}"
    elif spec.value_path == "customer.id":
        ev["customer"] = {"id": f"CU_{seq_tag}"}
    elif spec.value_path == "account_id":
        ev["account_id"] = f"AC_{seq_tag}"
    elif spec.value_path in ("memo", "method", "new_device_id"):
        ev[spec.value_path] = seq_tag

    if spec.filter_fn is not None:
        if "fail" in spec.name:
            ev["success"] = False
        elif "login" in spec.name:
            ev["success"] = True

    return ev, ts


def test_history_inclusion_and_exclusion_live_session():
    """Declined events stay in history; 400 invalid events & duplicates are excluded."""
    client = TestClient(app)
    sid = "S-HIST-EXH-1"

    cust = {
        "id": "C1",
        "segment": "GENERAL",
        "age_band": "26-35",
        "account_age_days": 365,
        "last_active_days": 1,
        "avg_monthly_out": 20000,
        "home_geo": "Dhaka",
    }
    cp = {"account_id": "CP1", "bank": "DBBL", "name": "Receiver", "first_seen": None}

    r1 = client.post("/decide", json={
        "session_id": sid,
        "seq": 1,
        "type": "SESSION_START",
        "ts": "2026-12-10T10:00:00+06:00",
        "received_at": "2026-12-10T10:00:00+06:00",
        "config": {
            "night_start": "2026-12-10T00:00:00+06:00",
            "night_end": "2026-12-10T23:59:59+06:00",
            "hold_capacity_per_hour": 5,
            "gap_timeout_ms": 200,
            "accounts": [{"account_id": "A1", "customer_id": "C1", "balance": 50000}],
            "rules": {
                "version": "1",
                "default": {"decision": "APPROVE", "reason": "NONE"},
                "rules": [
                    {
                        "id": "R-DEC",
                        "priority": 1,
                        "enabled": True,
                        "text": "If amount is 1000 or more, decline with reason ACCOUNT_TAKEOVER and don't check any further rules.",
                    },
                    {
                        "id": "R-CNT",
                        "priority": 2,
                        "enabled": True,
                        "text": "If outbound count in 60 minutes is 1 or more, hold with reason MULE_ACTIVITY and keep checking the rest.",
                    },
                ],
            },
        },
    })
    assert r1.status_code == 200

    # seq 2: DECLINE (5000 >= 1000) -> still MUST enter history!
    ev2 = {
        "session_id": sid,
        "seq": 2,
        "type": "TRANSFER",
        "ts": "2026-12-10T10:05:00+06:00",
        "received_at": "2026-12-10T10:05:00+06:00",
        "account_id": "A1",
        "amount": 5000,
        "rail": "NPSB",
        "device_id": "DEV1",
        "geo": "Dhaka",
        "customer": cust,
        "counterparty": cp,
    }
    r2 = client.post("/decide", json=ev2)
    assert r2.status_code == 200
    assert r2.json()["decision"] == "DECLINE"

    # Duplicate seq 2 -> must NOT double-count in history
    r2_dup = client.post("/decide", json=ev2)
    assert r2_dup.status_code == 200

    # Bad 400 request (missing account_id) -> must NOT enter history
    r_bad = client.post("/decide", json={
        "session_id": sid,
        "seq": 3,
        "type": "TRANSFER",
        "ts": "2026-12-10T10:06:00+06:00",
        "received_at": "2026-12-10T10:06:00+06:00",
        "amount": 100,
        "rail": "NPSB",
        "device_id": "DEV1",
        "geo": "Dhaka",
        "customer": cust,
        "counterparty": cp,
    })
    assert r_bad.status_code == 400

    # Valid seq 3 (amount 100 < 1000, so R-DEC misses and R-CNT runs!) -> f.out_cnt_60m MUST be exactly 1
    r3 = client.post("/decide", json={
        "session_id": sid,
        "seq": 3,
        "type": "TRANSFER",
        "ts": "2026-12-10T10:10:00+06:00",
        "received_at": "2026-12-10T10:10:00+06:00",
        "account_id": "A1",
        "amount": 100,
        "rail": "NPSB",
        "device_id": "DEV1",
        "geo": "Dhaka",
        "customer": cust,
        "counterparty": cp,
    })
    assert r3.status_code == 200
    body3 = r3.json()
    assert "facts" in body3, f"Missing 'facts' in seq 3 response: r2={r2.json()}, r3={body3}"
    assert body3["facts"]["f.out_cnt_60m"] == 1
    assert body3["decision"] == "HOLD"


def test_multi_rule_combination_and_empty_ruleset():
    """Verify priority+id sort order, APPROVE/HOLD/DECLINE precedence, reason dedup, and empty ruleset."""
    from rule_engine import CompiledRule, build_compiled_ruleset, evaluate_ruleset

    now = _dt(minute_offset=10)
    ev = {"type": "TRANSFER", "account_id": "A1", "amount": 5000, "customer": {"id": "C1"}}

    # Empty ruleset returns default without error
    empty_rs = build_compiled_ruleset("1", "APPROVE", "NONE", [])
    dec, reasons, matched, freeze, facts = evaluate_ruleset(empty_rs, ev, now, 10000, set(), [])
    assert (dec, reasons, matched, freeze, facts) == ("APPROVE", ["NONE"], [], False, {})

    # Same priority -> id ascending order ("R-1" before "R-2"); winning decision is DECLINE so only DECLINE reasons keep
    rules = [
        CompiledRule("R-4", priority=3, enabled=True, when={"fact": "event.amount", "op": "gte", "value": 1000}, decision="DECLINE", reason="DORMANT_REACTIVATION", freeze=False, stop=False),
        CompiledRule("R-3", priority=2, enabled=True, when={"fact": "event.amount", "op": "gte", "value": 1000}, decision="DECLINE", reason="ACCOUNT_TAKEOVER", freeze=True, stop=False),
        CompiledRule("R-2", priority=1, enabled=True, when={"fact": "event.amount", "op": "gte", "value": 1000}, decision="HOLD", reason="MULE_ACTIVITY", freeze=False, stop=False),
        CompiledRule("R-1", priority=1, enabled=True, when={"fact": "event.amount", "op": "gte", "value": 1000}, decision="APPROVE", reason="NONE", freeze=False, stop=False),
        CompiledRule("R-3B", priority=2, enabled=True, when={"fact": "event.amount", "op": "gte", "value": 1000}, decision="DECLINE", reason="ACCOUNT_TAKEOVER", freeze=False, stop=False),
    ]
    rs = build_compiled_ruleset("1", "APPROVE", "NONE", rules)
    dec, reasons, matched, freeze, _ = evaluate_ruleset(rs, ev, now, 10000, set(), [])
    assert dec == "DECLINE"
    assert matched == ["R-1", "R-2", "R-3", "R-3B", "R-4"]
    # Lower-severity HOLD reason excluded; only winning DECLINE reasons preserved deduplicated in match order
    assert reasons == ["ACCOUNT_TAKEOVER", "DORMANT_REACTIVATION"]
    assert freeze is True


def test_concurrent_inflight_compile_deduplication():
    """Concurrent compile_ruleset calls with identical uncached text must coalesce to 1 LLM call."""
    import asyncio
    from unittest.mock import patch
    import rule_compiler

    unique_text = "If amount is 7777 or more, hold with reason MULE_ACTIVITY and keep checking the rest."
    rule_compiler._TEXT_CACHE.pop(unique_text, None)
    call_count = 0

    async def fake_llm(rules):
        nonlocal call_count
        call_count += 1
        await asyncio.sleep(0.05)
        return {
            r["id"]: {
                "when": {"fact": "event.amount", "op": "gte", "value": 7777},
                "then": {"decision": "HOLD", "reason": "MULE_ACTIVITY", "freeze": False},
                "stop": False,
            }
            for r in rules
        }

    async def runner():
        payload = {
            "version": "1",
            "default": {"decision": "APPROVE", "reason": "NONE"},
            "rules": [{"id": "R-DEDUP", "priority": 1, "enabled": True, "text": unique_text}],
        }
        with patch.object(rule_compiler, "_call_llm_compile", side_effect=fake_llm):
            results = await asyncio.gather(*[rule_compiler.compile_ruleset(payload) for _ in range(5)])
        return results

    try:
        results = asyncio.run(runner())
        assert call_count == 1
        assert all(len(res.rules) == 1 and res.rules[0].when["value"] == 7777 for res in results)
    finally:
        rule_compiler._TEXT_CACHE.pop(unique_text, None)


def test_freeze_guard_rejects_implicit_llm_freeze():
    """LLM hallucinating freeze=True on a plain DECLINE without 'freeze' in rule text must be clamped to False."""
    import asyncio
    from unittest.mock import patch
    import rule_compiler

    plain_decline = "If amount is 8888 or more, decline with reason ACCOUNT_TAKEOVER and don't check any further rules."
    rule_compiler._TEXT_CACHE.pop(plain_decline, None)

    async def hallucinating_llm(rules):
        return {
            r["id"]: {
                "when": {"fact": "event.amount", "op": "gte", "value": 8888},
                "then": {"decision": "DECLINE", "reason": "ACCOUNT_TAKEOVER", "freeze": True},
                "stop": True,
            }
            for r in rules
        }

    try:
        with patch.object(rule_compiler, "_call_llm_compile", side_effect=hallucinating_llm):
            cs = asyncio.run(rule_compiler.compile_ruleset({
                "version": "1",
                "default": {"decision": "APPROVE", "reason": "NONE"},
                "rules": [{"id": "R-NOFRZ", "priority": 1, "enabled": True, "text": plain_decline}],
            }))
        assert cs.rules[0].decision == "DECLINE"
        assert cs.rules[0].freeze is False
    finally:
        rule_compiler._TEXT_CACHE.pop(plain_decline, None)


def test_offline_rich_fallback_without_any_llm_key():
    """Even when all LLM APIs fail/429, rich deterministic fallback compiles not/in/not_in/neq/is_missing/contains_any in < 5ms."""
    import asyncio
    from unittest.mock import patch
    import rule_compiler

    rules = [
        {"id": "FB-1", "priority": 1, "enabled": True, "text": 'If it is not the case that merchant country is not equal to "BD", hold it for the analysts as card testing, and keep checking the rest.'},
        {"id": "FB-2", "priority": 2, "enabled": True, "text": 'If reset method is missing or null, decline it as account takeover, and don\'t check any further rules.'},
        {"id": "FB-3", "priority": 3, "enabled": True, "text": 'If merchant country is none of "BD", and city is not equal to "Dhaka", decline it as account takeover, and don\'t check any further rules.'},
        {"id": "FB-4", "priority": 4, "enabled": True, "text": 'If memo on the last transfer contains any of these, ignoring case: "জরুরি", "Cash", hold it for the analysts as social engineering scam, and keep checking the rest.'},
    ]
    for r in rules:
        rule_compiler._TEXT_CACHE.pop(r["text"], None)

    async def no_llm(_):
        return None

    with patch.object(rule_compiler, "_call_llm_compile", side_effect=no_llm):
        cs = asyncio.run(rule_compiler.compile_ruleset({"version": "OFFLINE", "default": {"decision": "APPROVE", "reason": "NONE"}, "rules": rules}))

    by_id = {r.id: r for r in cs.rules}
    assert by_id["FB-1"].when == {"not": {"fact": "event.merchant.country", "op": "neq", "value": "BD"}}
    assert by_id["FB-2"].when == {"fact": "event.method", "op": "is_missing", "value": None}
    assert by_id["FB-3"].when["all"][0]["op"] == "not_in"
    assert by_id["FB-4"].when == {"fact": "f.last_memo", "op": "contains_any", "value": ["জরুরি", "Cash"]}
    # Fallback ASTs must NEVER be cached into _TEXT_CACHE
    assert all(r["text"] not in rule_compiler._TEXT_CACHE for r in rules)

