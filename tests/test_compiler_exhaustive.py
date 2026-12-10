"""Exhaustive tests for rule compilation, keyword mapping, operators, built-in facts, and all 49 features."""

from __future__ import annotations

import asyncio
import unicodedata

from night_watch.compiler import compile_ruleset
from night_watch.evaluator import evaluate_compiled_ruleset
from night_watch.features import compute_fact
from night_watch.keywords import (
    BUILTIN_FACT_KEYWORDS,
    EVENT_FIELD_KEYWORDS,
    FEATURE_KEYWORDS,
    GRADED_FACT_KEYWORDS,
)

BASE_CUSTOMER = {
    "id": "C-100",
    "segment": "SALARIED",
    "age_band": "26-35",
    "account_age_days": 365,
    "last_active_days": 2,
    "avg_monthly_out": 20000,
    "home_geo": "Dhaka",
}


def _compile(rules: list[dict], default_decision: str = "APPROVE", default_reason: str = "NONE") -> dict:
    return asyncio.run(
        compile_ruleset(
            {
                "version": "TEST-V1",
                "default": {"decision": default_decision, "reason": default_reason},
                "rules": rules,
            }
        )
    )


def _transfer(
    seq: int,
    ts: str,
    *,
    account_id: str = "A-100",
    customer: dict | None = None,
    amount: int = 1000,
    rail: str = "NPSB",
    device_id: str = "D-1",
    geo: str = "Dhaka",
    cp_id: str = "X-1",
    cp_bank: str = "City Bank",
    cp_name: str = "Vendor",
    first_seen: str | None = None,
    memo: str | None = "salary",
    include_memo: bool = True,
) -> dict:
    ev = {
        "session_id": "S-TEST",
        "seq": seq,
        "ts": ts,
        "received_at": ts,
        "type": "TRANSFER",
        "customer": customer or dict(BASE_CUSTOMER),
        "account_id": account_id,
        "amount": amount,
        "rail": rail,
        "device_id": device_id,
        "geo": geo,
        "counterparty": {
            "account_id": cp_id,
            "bank": cp_bank,
            "name": cp_name,
            "first_seen": first_seen,
        },
    }
    if include_memo:
        ev["memo"] = memo
    return ev


def _login(
    seq: int,
    ts: str,
    *,
    customer: dict | None = None,
    device_id: str = "D-1",
    geo: str = "Dhaka",
    success: bool = True,
) -> dict:
    return {
        "session_id": "S-TEST",
        "seq": seq,
        "ts": ts,
        "received_at": ts,
        "type": "LOGIN",
        "customer": customer or dict(BASE_CUSTOMER),
        "device_id": device_id,
        "geo": geo,
        "success": success,
    }


def _mfs(
    seq: int,
    ts: str,
    *,
    account_id: str = "A-100",
    customer: dict | None = None,
    amount: int = 500,
    agent_id: object = "AG-1",
    geo: str = "Dhaka",
    memo: str | None = "cash",
    include_memo: bool = True,
) -> dict:
    ev = {
        "session_id": "S-TEST",
        "seq": seq,
        "ts": ts,
        "received_at": ts,
        "type": "MFS_CASHOUT",
        "customer": customer or dict(BASE_CUSTOMER),
        "account_id": account_id,
        "amount": amount,
        "agent_id": agent_id,
        "geo": geo,
    }
    if include_memo:
        ev["memo"] = memo
    return ev


def _card(
    seq: int,
    ts: str,
    *,
    account_id: str = "A-100",
    customer: dict | None = None,
    amount: int = 100,
    card_id: str = "CARD-1",
    merchant_id: str = "M-1",
    category: str = "GROCERY",
    country: str = "BD",
    entry_mode: str = "POS",
) -> dict:
    return {
        "session_id": "S-TEST",
        "seq": seq,
        "ts": ts,
        "received_at": ts,
        "type": "CARD_TXN",
        "customer": customer or dict(BASE_CUSTOMER),
        "account_id": account_id,
        "amount": amount,
        "card_id": card_id,
        "merchant": {"id": merchant_id, "category": category, "country": country},
        "entry_mode": entry_mode,
    }


def _bill(
    seq: int,
    ts: str,
    *,
    account_id: str = "A-100",
    customer: dict | None = None,
    amount: int = 300,
    biller_category: str = "ELECTRICITY",
) -> dict:
    return {
        "session_id": "S-TEST",
        "seq": seq,
        "ts": ts,
        "received_at": ts,
        "type": "BILL_PAY",
        "customer": customer or dict(BASE_CUSTOMER),
        "account_id": account_id,
        "amount": amount,
        "biller_category": biller_category,
    }


def test_keyword_inventory_counts() -> None:
    assert len(BUILTIN_FACT_KEYWORDS) == 8
    assert len(FEATURE_KEYWORDS) == 49
    assert len(EVENT_FIELD_KEYWORDS) == 36
    assert GRADED_FACT_KEYWORDS == BUILTIN_FACT_KEYWORDS | FEATURE_KEYWORDS


def test_all_8_builtin_facts_compiled_and_evaluated() -> None:
    rules = [
        {
            "id": "B-1",
            "priority": 10,
            "enabled": True,
            "text": "If the account's available balance before this event is at least 10000, then hold it for the analysts as an account takeover, and keep checking the rest.",
        },
        {
            "id": "B-2",
            "priority": 20,
            "enabled": True,
            "text": "If the hour in Dhaka when this event happened is 23, then hold it for the analysts as an account takeover, and keep checking the rest.",
        },
        {
            "id": "B-3",
            "priority": 30,
            "enabled": True,
            "text": "If whether the event's location is the customer's home city equals false, then hold it for the analysts as an account takeover, and keep checking the rest.",
        },
        {
            "id": "B-4",
            "priority": 40,
            "enabled": True,
            "text": "If the transaction amount as a percentage of the customer's average monthly outgoing amount is 50 or more, then hold it for the analysts as mule activity, and keep checking the rest.",
        },
        {
            "id": "B-5",
            "priority": 50,
            "enabled": True,
            "text": "If it's a transfer to a payee this customer has never paid before, then hold it for the analysts as mule activity, and keep checking the rest.",
        },
        {
            "id": "B-6",
            "priority": 60,
            "enabled": True,
            "text": "If how many days ago, counted on a calendar in Dhaka, the customer first paid this payee is at least 5, then hold it for the analysts as mule activity, and keep checking the rest.",
        },
        {
            "id": "B-7",
            "priority": 70,
            "enabled": True,
            "text": "If the bank's analysts have confirmed this payee as a fraudster, then decline it as a social engineering scam, freeze the account, and don't check any further rules.",
        },
        {
            "id": "B-8",
            "priority": 80,
            "enabled": True,
            "text": "If full minutes since this customer last added this payee as a beneficiary is 10 or less, then hold it for the analysts as card testing, and keep checking the rest.",
        },
    ]
    compiled = _compile(rules)
    assert set(compiled["enabled_fact_keywords"]) == BUILTIN_FACT_KEYWORDS

    ben_add = {
        "session_id": "S-TEST",
        "seq": 1,
        "ts": "2026-12-10T23:00:00+06:00",
        "received_at": "2026-12-10T23:00:00+06:00",
        "type": "BENEFICIARY_ADD",
        "customer": dict(BASE_CUSTOMER),
        "beneficiary": {"account_id": "X-FRAUD", "bank": "EBL", "name": "Bad"},
    }
    tr = _transfer(
        2,
        "2026-12-10T23:05:59+06:00",
        amount=10000,
        geo="Chattogram",
        cp_id="X-FRAUD",
        first_seen="2026-12-05",
    )
    res = evaluate_compiled_ruleset(compiled, tr, [ben_add], 50000, {"X-FRAUD"})
    assert res["facts"] == {
        "account.balance": 50000,
        "txn.hour": 23,
        "txn.geo_is_home": False,
        "txn.amount_pct_of_monthly_avg": 50,
        "counterparty.is_new": False,
        "counterparty.first_seen_days": 5,
        "counterparty.confirmed_fraud": True,
        "counterparty.mins_since_beneficiary_add": 5,
    }
    assert res["decision"] == "DECLINE"
    assert res["any_decline_freeze"] is True
    assert res["matched_rules"] == ["B-1", "B-2", "B-3", "B-4", "B-6", "B-7"]

    # CARD_TXN & BILL_PAY -> txn.geo_is_home is None, counterparty.* are None; avg_monthly_out=0 -> max(1, 0)
    zero_avg_cust = {**BASE_CUSTOMER, "avg_monthly_out": 0}
    card_ev = _card(3, "2026-12-10T23:10:00+06:00", customer=zero_avg_cust, amount=250)
    res_card = evaluate_compiled_ruleset(compiled, card_ev, [], 15000, set())
    assert res_card["facts"]["txn.geo_is_home"] is None
    assert res_card["facts"]["txn.amount_pct_of_monthly_avg"] == 25000
    assert res_card["facts"]["counterparty.is_new"] is None
    assert res_card["facts"]["counterparty.first_seen_days"] is None
    assert res_card["facts"]["counterparty.confirmed_fraud"] is None
    assert res_card["facts"]["counterparty.mins_since_beneficiary_add"] is None

    bill_ev = _bill(4, "2026-12-10T23:11:00+06:00", customer=zero_avg_cust, amount=100)
    res_bill = evaluate_compiled_ruleset(compiled, bill_ev, [], 15000, set())
    assert res_bill["facts"]["txn.geo_is_home"] is None
    assert res_bill["facts"]["txn.amount_pct_of_monthly_avg"] == 10000


def test_all_49_features_compiled_and_evaluated() -> None:
    feature_texts = {
        "f.agents_90m": "the number of different MFS agents among earlier MFS cash-outs of the same account in the 90 minutes before this event, including the current event, is 1 or more",
        "f.bills_20m": "the number of earlier bill payments of the same account in the 20 minutes before this event is 1 or more",
        "f.card_30m": "the number of earlier card payments of the same card in the 30 minutes before this event is 1 or more",
        "f.card_cnt_5m": "the number of earlier card payments of the same card in the 5 minutes before this event is 1 or more",
        "f.card_count_10m": "the number of earlier card payments of the same card in the 10 minutes before this event is 1 or more",
        "f.card_max_120m": "the largest amount among earlier card payments of the same card in the 120 minutes before this event, including the current event, is 100 or more",
        "f.card_max_30m": "the largest amount among earlier card payments of the same card in the 30 minutes before this event, excluding the current event, is 100 or more",
        "f.card_txn_15m": "the number of earlier card payments of the same card in the 15 minutes before this event is 1 or more",
        "f.cash_count_60m": "the number of earlier MFS cash-outs of the same customer in the 60 minutes before this event is 1 or more",
        "f.cash_max_45m": "the largest amount among earlier MFS cash-outs of the same account in the 45 minutes before this event is 100 or more",
        "f.cashouts_10m": "the number of earlier MFS cash-outs of the same account in the 10 minutes before this event is 1 or more",
        "f.cp_senders_30m": "the number of different sender accounts among earlier transfers of the same payee account in the 30 minutes before this event, including the current event, is 1 or more",
        "f.cust_amt_60m": "the sum of amount over earlier transfers or logins of the same customer in the 60 minutes before this event is 100 or more",
        "f.dev_big_60m": "the number of earlier transfers or MFS cash-outs of the same device whose amount is at least 10000 in the 60 minutes before this event is 1 or more",
        "f.dev_fail_30m": "the number of earlier failed logins of the same device in the 30 minutes before this event is 1 or more",
        "f.dev_people_60m": "the number of different customers among earlier logins or transfers of the same device in the 60 minutes before this event is 1 or more",
        "f.devices_60m": "the number of different devices among earlier logins of the same customer in the 60 minutes before this event is 1 or more",
        "f.failed_25m": "the number of earlier failed logins of the same customer in the 25 minutes before this event is 1 or more",
        "f.failed_logins_20m": "the number of earlier failed logins of the same customer in the 20 minutes before this event is 1 or more",
        "f.failed_logins_30m": "the number of earlier failed logins of the same customer in the 30 minutes before this event is 1 or more",
        "f.failed_logins_45m": "the number of earlier failed logins of the same customer in the 45 minutes before this event is 1 or more",
        "f.failed_logins_60m": "the number of earlier failed logins of the same customer in the 60 minutes before this event is 1 or more",
        "f.last_memo": "the memo of the latest earlier transfer of the same account is equal to \"hello\"",
        "f.last_out_memo": "the memo of the latest earlier transfer or MFS cash-out of the same account is equal to \"hello\"",
        "f.last_reset_method": "the method of the latest earlier password reset of the same customer is equal to \"SMS_OTP\"",
        "f.mins_since_device_change": "whole minutes since the latest earlier device change of the same customer is 10 or less",
        "f.mins_since_fail": "whole minutes since the latest earlier failed login of the same customer is 10 or less",
        "f.mins_since_login": "whole minutes since the latest earlier successful login of the same customer is 10 or less",
        "f.mins_since_out": "whole minutes since the latest earlier outgoing payment (transfer, MFS cash-out, card payment or bill payment) of the same account is 10 or less",
        "f.mins_since_reset": "whole minutes since the latest earlier password reset of the same customer is 10 or less",
        "f.mins_since_sim_swap": "whole minutes since the latest earlier SIM swap of the same customer is 10 or less",
        "f.new_device": "the new device of the latest earlier device change of the same customer is equal to \"D-NEW\"",
        "f.out_cnt_60m": "the number of earlier outgoing payments (transfers, MFS cash-outs, card payments or bill payments) of the same account in the 60 minutes before this event is 1 or more",
        "f.out_count_10m": "the number of earlier outgoing payments (transfers, MFS cash-outs, card payments or bill payments) of the same account in the 10 minutes before this event is 1 or more",
        "f.out_count_15m": "the number of earlier outgoing payments (transfers, MFS cash-outs, card payments or bill payments) of the same account in the 15 minutes before this event is 1 or more",
        "f.out_count_20m": "the number of earlier outgoing payments (transfers, MFS cash-outs, card payments or bill payments) of the same account in the 20 minutes before this event is 1 or more",
        "f.out_count_25m": "the number of earlier outgoing payments (transfers, MFS cash-outs, card payments or bill payments) of the same account in the 25 minutes before this event is 1 or more",
        "f.out_count_30m": "the number of earlier outgoing payments (transfers, MFS cash-outs, card payments or bill payments) of the same account in the 30 minutes before this event is 1 or more",
        "f.out_new_sum_90m": "the sum of amount over earlier transfers of the same account to a payee never paid before in the 90 minutes before this event is 100 or more",
        "f.out_sum_30m_inc": "the sum of amount over earlier outgoing payments (transfers, MFS cash-outs, card payments or bill payments) of the same account in the 30 minutes before this event, including the current event, is 100 or more",
        "f.out_sum_15m": "the sum of amount over earlier outgoing payments (transfers, MFS cash-outs, card payments or bill payments) of the same account in the 15 minutes before this event is 100 or more",
        "f.out_sum_30m": "the sum of amount over earlier outgoing payments (transfers, MFS cash-outs, card payments or bill payments) of the same account in the 30 minutes before this event, excluding the current event, is 100 or more",
        "f.out_sum_60m": "the sum of amount over earlier outgoing payments (transfers, MFS cash-outs, card payments or bill payments) of the same account in the 60 minutes before this event is 100 or more",
        "f.out_sum_90m": "the sum of amount over earlier outgoing payments (transfers, MFS cash-outs, card payments or bill payments) of the same account in the 90 minutes before this event is 100 or more",
        "f.payers_60m": "the number of different sender accounts among earlier transfers of the same payee account in the 60 minutes before this event, excluding the current event, is 1 or more",
        "f.senders_15m": "the number of different sender accounts among earlier transfers of the same payee account in the 15 minutes before this event, including the current event, is 1 or more",
        "f.senders_to_cp_60m": "the number of different sender accounts among earlier transfers of the same payee account in the 60 minutes before this event, including the current event, is 1 or more",
        "f.small_card_10m": "the number of earlier card payments of the same card whose amount is at most 100 in the 10 minutes before this event is 1 or more",
        "f.tr_max_60m": "the largest amount among earlier transfers of the same account in the 60 minutes before this event is 100 or more",
    }
    assert set(feature_texts.keys()) == FEATURE_KEYWORDS

    rules = [
        {
            "id": f"F-{idx:02d}-{kw}",
            "priority": idx,
            "enabled": True,
            "text": f"If {cond}, then hold it for the analysts as an account takeover, and keep checking the rest.",
        }
        for idx, (kw, cond) in enumerate(sorted(feature_texts.items()), start=1)
    ]
    compiled = _compile(rules)
    assert set(compiled["enabled_fact_keywords"]) == FEATURE_KEYWORDS

    # Also evaluate compiled ruleset on a rich history to verify runtime values for all 49 features
    rich_history = [
        _login(1, "2026-12-10T22:00:00+06:00", device_id="D-1", success=False),
        _login(2, "2026-12-10T22:02:00+06:00", device_id="D-2", success=True),
        {
            "session_id": "S-TEST",
            "seq": 3,
            "ts": "2026-12-10T22:03:00+06:00",
            "received_at": "2026-12-10T22:03:00+06:00",
            "type": "DEVICE_CHANGE",
            "customer": dict(BASE_CUSTOMER),
            "old_device_id": "D-1",
            "new_device_id": "D-NEW",
        },
        {
            "session_id": "S-TEST",
            "seq": 4,
            "ts": "2026-12-10T22:04:00+06:00",
            "received_at": "2026-12-10T22:04:00+06:00",
            "type": "PASSWORD_RESET",
            "customer": dict(BASE_CUSTOMER),
            "device_id": "D-NEW",
            "method": "SMS_OTP",
        },
        {
            "session_id": "S-TEST",
            "seq": 5,
            "ts": "2026-12-10T22:05:00+06:00",
            "received_at": "2026-12-10T22:05:00+06:00",
            "type": "SIM_SWAP",
            "customer": dict(BASE_CUSTOMER),
        },
        _transfer(6, "2026-12-10T22:06:00+06:00", amount=15000, device_id="D-NEW", cp_id="X-1", first_seen=None, memo="hello"),
        _mfs(7, "2026-12-10T22:07:00+06:00", amount=500, agent_id="AG-1", memo="hello"),
        _card(8, "2026-12-10T22:08:00+06:00", amount=100, card_id="CARD-1"),
        _bill(9, "2026-12-10T22:09:00+06:00", amount=200),
    ]
    tr_eval = evaluate_compiled_ruleset(
        compiled,
        _transfer(10, "2026-12-10T22:10:00+06:00", amount=250, device_id="D-NEW", cp_id="X-1", memo="hello"),
        rich_history,
        50000,
        set(),
    )
    assert set(tr_eval["facts"].keys()) == FEATURE_KEYWORDS
    assert tr_eval["facts"]["f.failed_25m"] == 1
    assert tr_eval["facts"]["f.failed_logins_20m"] == 1
    assert tr_eval["facts"]["f.out_cnt_60m"] == 4
    assert tr_eval["facts"]["f.out_count_10m"] == 4
    assert tr_eval["facts"]["f.out_sum_30m"] == 15800
    assert tr_eval["facts"]["f.out_sum_30m_inc"] == 16050
    assert tr_eval["facts"]["f.last_memo"] == "hello"
    assert tr_eval["facts"]["f.last_out_memo"] == "hello"
    assert tr_eval["facts"]["f.last_reset_method"] == "SMS_OTP"
    assert tr_eval["facts"]["f.new_device"] == "D-NEW"
    assert tr_eval["facts"]["f.tr_max_60m"] == 15000
    assert tr_eval["facts"]["f.bills_20m"] == 1
    assert tr_eval["facts"]["f.cashouts_10m"] == 1
    assert tr_eval["facts"]["f.cash_count_60m"] == 1
    assert tr_eval["facts"]["f.cash_max_45m"] == 500
    assert tr_eval["facts"]["f.dev_big_60m"] == 1
    assert tr_eval["facts"]["f.dev_people_60m"] == 1
    assert tr_eval["facts"]["f.devices_60m"] == 2
    assert tr_eval["facts"]["f.card_cnt_5m"] is None

    card_eval = evaluate_compiled_ruleset(
        compiled,
        _card(11, "2026-12-10T22:10:00+06:00", amount=200, card_id="CARD-1"),
        rich_history,
        50000,
        set(),
    )
    assert card_eval["facts"]["f.card_cnt_5m"] == 1
    assert card_eval["facts"]["f.card_count_10m"] == 1
    assert card_eval["facts"]["f.card_txn_15m"] == 1
    assert card_eval["facts"]["f.card_30m"] == 1
    assert card_eval["facts"]["f.small_card_10m"] == 1
    assert card_eval["facts"]["f.card_max_30m"] == 100
    assert card_eval["facts"]["f.card_max_120m"] == 200


def test_feature_computation_edge_cases() -> None:
    history = [
        _login(1, "2026-12-10T22:00:00+06:00", device_id="D-1", success=False),
        _login(2, "2026-12-10T22:02:00+06:00", device_id="D-2", success=True),
        {
            "session_id": "S-TEST",
            "seq": 3,
            "ts": "2026-12-10T22:03:00+06:00",
            "received_at": "2026-12-10T22:03:00+06:00",
            "type": "DEVICE_CHANGE",
            "customer": dict(BASE_CUSTOMER),
            "old_device_id": "D-1",
            "new_device_id": "D-NEW",
        },
        {
            "session_id": "S-TEST",
            "seq": 4,
            "ts": "2026-12-10T22:04:00+06:00",
            "received_at": "2026-12-10T22:04:00+06:00",
            "type": "PASSWORD_RESET",
            "customer": dict(BASE_CUSTOMER),
            "device_id": "D-NEW",
            "method": "CALL_CENTER",
        },
        {
            "session_id": "S-TEST",
            "seq": 5,
            "ts": "2026-12-10T22:05:00+06:00",
            "received_at": "2026-12-10T22:05:00+06:00",
            "type": "SIM_SWAP",
            "customer": dict(BASE_CUSTOMER),
        },
        _transfer(6, "2026-12-10T22:10:00+06:00", amount=12000, device_id="D-NEW", cp_id="X-CP", first_seen=None, memo="first"),
        # Latest transfer has null memo -> f.last_memo and f.last_out_memo MUST be None (not "first")
        _transfer(7, "2026-12-10T22:15:00+06:00", amount=500, device_id="D-NEW", cp_id="X-CP", first_seen="2026-12-01", memo=None),
        _mfs(8, "2026-12-10T22:16:00+06:00", amount=800, agent_id="AG-1", include_memo=False),
        _card(9, "2026-12-10T22:17:00+06:00", amount=80, card_id="CARD-1"),
        _bill(10, "2026-12-10T22:18:00+06:00", amount=400),
    ]

    cur_tr = _transfer(11, "2026-12-10T22:20:00+06:00", amount=1500, device_id="D-NEW", cp_id="X-CP", memo="now")
    assert compute_fact("f.last_memo", cur_tr, history, 50000, set()) is None
    assert compute_fact("f.last_out_memo", cur_tr, history, 50000, set()) is None
    assert compute_fact("f.last_reset_method", cur_tr, history, 50000, set()) == "CALL_CENTER"
    assert compute_fact("f.new_device", cur_tr, history, 50000, set()) == "D-NEW"

    # f.payers_60m excludes current -> 1 ("A-100"); f.senders_to_cp_60m & f.senders_15m & f.cp_senders_30m include current -> still 1 ("A-100"),
    # and with a new sender A-200 paying X-CP:
    cur_tr_other = _transfer(
        11,
        "2026-12-10T22:20:00+06:00",
        account_id="A-200",
        customer={**BASE_CUSTOMER, "id": "C-200"},
        amount=1500,
        device_id="D-NEW",
        cp_id="X-CP",
    )
    assert compute_fact("f.payers_60m", cur_tr_other, history, 50000, set()) == 1
    assert compute_fact("f.senders_to_cp_60m", cur_tr_other, history, 50000, set()) == 2
    assert compute_fact("f.senders_15m", cur_tr_other, history, 50000, set()) == 2
    assert compute_fact("f.cp_senders_30m", cur_tr_other, history, 50000, set()) == 2

    # f.out_sum_30m (excludes current) vs f.out_sum_30m_inc (includes current)
    assert compute_fact("f.out_sum_30m", cur_tr, history, 50000, set()) == 12000 + 500 + 800 + 80 + 400
    assert compute_fact("f.out_sum_30m_inc", cur_tr, history, 50000, set()) == 12000 + 500 + 800 + 80 + 400 + 1500

    # Shared-key missing -> None (card features on TRANSFER)
    assert compute_fact("f.card_cnt_5m", cur_tr, history, 50000, set()) is None
    assert compute_fact("f.card_max_120m", cur_tr, history, 50000, set()) is None

    # Card features on CARD_TXN (inclusive vs exclusive)
    cur_card = _card(12, "2026-12-10T22:22:00+06:00", amount=250, card_id="CARD-1")
    assert compute_fact("f.card_cnt_5m", cur_card, history, 50000, set()) == 1
    assert compute_fact("f.small_card_10m", cur_card, history, 50000, set()) == 1
    assert compute_fact("f.card_max_30m", cur_card, history, 50000, set()) == 80
    assert compute_fact("f.card_max_120m", cur_card, history, 50000, set()) == 250

    # Distinct value types: (type, val) -> int 1 vs str "1" vs bool True
    mfs_hist = [
        _mfs(1, "2026-12-10T22:00:00+06:00", agent_id=1),
        _mfs(2, "2026-12-10T22:01:00+06:00", agent_id="1"),
    ]
    cur_mfs = _mfs(3, "2026-12-10T22:02:00+06:00", agent_id=True)
    assert compute_fact("f.agents_90m", cur_mfs, mfs_hist, 50000, set()) == 3

    # Exact inclusive window boundary [t - W*60, t]
    boundary_hist = [
        _login(1, "2026-12-10T22:00:00+06:00", success=False),
        _login(2, "2026-12-10T21:59:59+06:00", success=False),
    ]
    cur_at_2225 = _transfer(3, "2026-12-10T22:25:00+06:00")
    assert compute_fact("f.failed_25m", cur_at_2225, boundary_hist, 50000, set()) == 1
    assert compute_fact("f.mins_since_fail", cur_at_2225, [_login(1, "2026-12-10T22:23:01+06:00", success=False)], 50000, set()) == 1

    # f.cust_amt_60m skips LOGIN without amount
    assert compute_fact("f.cust_amt_60m", cur_tr, history, 50000, set()) == 12500

    # f.last_memo vs f.last_out_memo when MFS_CASHOUT (no memo) happens after TRANSFER (has memo)
    memo_hist = [
        _transfer(1, "2026-12-10T22:00:00+06:00", memo="rent"),
        _mfs(2, "2026-12-10T22:05:00+06:00", include_memo=False),
    ]
    cur_after_mfs = _transfer(3, "2026-12-10T22:06:00+06:00", memo="later")
    assert compute_fact("f.last_memo", cur_after_mfs, memo_hist, 50000, set()) == "rent"
    assert compute_fact("f.last_out_memo", cur_after_mfs, memo_hist, 50000, set()) is None

    # f.out_new_sum_90m ignores MFS_CASHOUT and TRANSFER with non-null first_seen
    new_sum_hist = [
        _transfer(1, "2026-12-10T22:00:00+06:00", amount=4000, first_seen=None),
        _transfer(2, "2026-12-10T22:01:00+06:00", amount=9000, first_seen="2026-11-01"),
        _mfs(3, "2026-12-10T22:02:00+06:00", amount=7000),
    ]
    assert compute_fact("f.out_new_sum_90m", _transfer(4, "2026-12-10T22:10:00+06:00"), new_sum_hist, 50000, set()) == 4000

    # f.dev_big_60m boundary: 10000 counts, 9999 does not, CARD_TXN 20000 does not
    dev_big_hist = [
        _transfer(1, "2026-12-10T22:00:00+06:00", amount=10000, device_id="D-X"),
        _mfs(2, "2026-12-10T22:01:00+06:00", amount=9999, agent_id="AG-1") | {"device_id": "D-X"},
        _card(3, "2026-12-10T22:02:00+06:00", amount=20000) | {"device_id": "D-X"},
    ]
    assert compute_fact("f.dev_big_60m", _transfer(4, "2026-12-10T22:05:00+06:00", device_id="D-X"), dev_big_hist, 50000, set()) == 1

    # counterparty.first_seen_days Dhaka calendar boundary (00:05+06:00 vs yesterday)
    tr_midnight = _transfer(1, "2026-12-10T00:05:00+06:00", first_seen="2026-12-09")
    assert compute_fact("counterparty.first_seen_days", tr_midnight, [], 50000, set()) == 1

    # counterparty.mins_since_beneficiary_add uses latest BENEFICIARY_ADD
    ben_hist = [
        {
            "session_id": "S-TEST",
            "seq": 1,
            "ts": "2026-12-10T22:00:00+06:00",
            "received_at": "2026-12-10T22:00:00+06:00",
            "type": "BENEFICIARY_ADD",
            "customer": dict(BASE_CUSTOMER),
            "beneficiary": {"account_id": "X-1", "bank": "EBL", "name": "B"},
        },
        {
            "session_id": "S-TEST",
            "seq": 2,
            "ts": "2026-12-10T22:25:00+06:00",
            "received_at": "2026-12-10T22:25:00+06:00",
            "type": "BENEFICIARY_ADD",
            "customer": dict(BASE_CUSTOMER),
            "beneficiary": {"account_id": "X-1", "bank": "EBL", "name": "B"},
        },
    ]
    assert compute_fact("counterparty.mins_since_beneficiary_add", _transfer(3, "2026-12-10T22:30:00+06:00", cp_id="X-1"), ben_hist, 50000, set()) == 5


def test_varied_section_1_7_english_phrasings() -> None:
    rules = [
        {
            "id": "V-1",
            "priority": 10,
            "enabled": True,
            "text": 'Hold it as card testing and keep checking the rest when two things come together: the customer is aged 60 or more and the merchant\'s country is none of these: "BD".',
        },
        {
            "id": "V-2",
            "priority": 20,
            "enabled": True,
            "text": 'If the transfer is sent by RTGS and the transfer memo is something other than the string "7000", then decline it as a dormant reactivation, and don\'t check any further rules.',
        },
        {
            "id": "V-3",
            "priority": 30,
            "enabled": True,
            "text": "If the customer's average monthly outgoing amount is no more than 5000 and the transaction amount is less than 1000, then approve it with no fraud reason, and keep checking the rest.",
        },
    ]
    compiled = _compile(rules)

    elderly_card = _card(
        1,
        "2026-12-10T22:10:00+06:00",
        customer={**BASE_CUSTOMER, "age_band": "60+", "segment": "ELDERLY"},
        country="US",
    )
    res1 = evaluate_compiled_ruleset(compiled, elderly_card, [], 50000, set())
    assert res1["matched_rules"] == ["V-1"]
    assert res1["decision"] == "HOLD"

    rtgs_tr = _transfer(2, "2026-12-10T22:11:00+06:00", rail="RTGS", memo="7001")
    res2 = evaluate_compiled_ruleset(compiled, rtgs_tr, [], 50000, set())
    assert res2["matched_rules"] == ["V-2"]
    assert res2["decision"] == "DECLINE"
    assert res2["reason_codes"] == ["DORMANT_REACTIVATION"]

    small_tr = _transfer(
        3,
        "2026-12-10T22:12:00+06:00",
        customer={**BASE_CUSTOMER, "avg_monthly_out": 5000},
        amount=999,
    )
    res3 = evaluate_compiled_ruleset(compiled, small_tr, [], 50000, set())
    assert res3["matched_rules"] == ["V-3"]
    assert res3["decision"] == "APPROVE"


def test_filter_subclauses_and_outcome_boundary_phrasings() -> None:
    rules = [
        {
            "id": "H-SMALL-CARD",
            "priority": 10,
            "enabled": True,
            "text": "If the number of earlier card payments of the same card for 100 Taka or less in the 10 minutes before this event is 2 or more, then hold it for the analysts as card testing, and keep checking the rest.",
        },
        {
            "id": "H-DEV-BIG",
            "priority": 20,
            "enabled": True,
            "text": "If the number of earlier transfers or MFS cash-outs of the same device with an amount of 10000 or more in the 60 minutes before this event is 1 or more, then decline it as an account takeover, and keep checking the rest.",
        },
        {
            "id": "H-SENDERS-INC",
            "priority": 30,
            "enabled": True,
            "text": "If the number of different sending accounts among earlier transfers to the same payee account in the 60 minutes before this event where the current event is included is 2 or more, then hold it for the analysts as mule activity, and keep checking the rest.",
        },
        {
            "id": "H-SUM-INC",
            "priority": 40,
            "enabled": True,
            "text": "If the sum of amount over earlier outgoing payments (transfers, MFS cash-outs, card payments or bill payments) of the same account in the 30 minutes before this event where the current event counts is 5000 or more, then hold it for the analysts as an account takeover, and keep checking the rest.",
        },
        {
            "id": "H-OUTCOME-LAST-WORD",
            "priority": 50,
            "enabled": True,
            "text": 'If the transfer memo is equal to "decline hold approve", then approve it with no fraud reason, and keep checking the rest.',
        },
    ]
    compiled = _compile(rules)
    assert set(compiled["enabled_fact_keywords"]) == {
        "f.small_card_10m",
        "f.dev_big_60m",
        "f.senders_to_cp_60m",
        "f.out_sum_30m_inc",
    }

    hist = [
        _card(1, "2026-12-10T22:01:00+06:00", amount=50, card_id="CARD-9"),
        _card(2, "2026-12-10T22:02:00+06:00", amount=100, card_id="CARD-9"),
        _transfer(3, "2026-12-10T22:03:00+06:00", account_id="A-OTHER", customer={**BASE_CUSTOMER, "id": "C-OTHER"}, amount=10000, device_id="D-HOT", cp_id="X-MULE"),
    ]

    res_card = evaluate_compiled_ruleset(compiled, _card(4, "2026-12-10T22:05:00+06:00", amount=200, card_id="CARD-9"), hist, 50000, set())
    assert "H-SMALL-CARD" in res_card["matched_rules"]
    assert res_card["facts"]["f.small_card_10m"] == 2

    res_tr = evaluate_compiled_ruleset(
        compiled,
        _transfer(5, "2026-12-10T22:06:00+06:00", account_id="A-100", amount=5000, device_id="D-HOT", cp_id="X-MULE", memo="decline hold approve"),
        hist,
        50000,
        set(),
    )
    assert res_tr["facts"]["f.dev_big_60m"] == 1
    assert res_tr["facts"]["f.senders_to_cp_60m"] == 2
    assert res_tr["facts"]["f.out_sum_30m_inc"] == 5150
    assert {"H-DEV-BIG", "H-SENDERS-INC", "H-SUM-INC", "H-OUTCOME-LAST-WORD"}.issubset(set(res_tr["matched_rules"]))


def test_disabled_unparseable_rule_is_skipped_without_422() -> None:
    compiled = _compile(
        [
            {
                "id": "R-ENABLED",
                "priority": 10,
                "enabled": True,
                "text": "If the transaction amount is 500 or more, then hold it for the analysts as card testing, and keep checking the rest.",
            },
            {
                "id": "R-DISABLED-GIBBERISH",
                "priority": 5,
                "enabled": False,
                "text": "THIS IS NOT A VALID RULE TEXT AT ALL",
            },
        ]
    )
    assert compiled["enabled_fact_keywords"] == []
    assert [r["id"] for r in compiled["rules"]] == ["R-ENABLED"]

    res = evaluate_compiled_ruleset(
        compiled,
        _transfer(1, "2026-12-10T22:10:00+06:00", amount=600),
        [],
        50000,
        set(),
    )
    assert res["decision"] == "HOLD"
    assert res["matched_rules"] == ["R-ENABLED"]
    assert res["facts"] == {}


def test_all_36_event_fields_and_not_echoed_in_facts() -> None:
    rules = [
        {"id": "E-01", "priority": 1, "enabled": True, "text": "If the event type is equal to \"TRANSFER\", then hold it for the analysts as an account takeover, and keep checking the rest."},
        {"id": "E-02", "priority": 2, "enabled": True, "text": "If the transaction amount is 100 or more, then hold it for the analysts as an account takeover, and keep checking the rest."},
        {"id": "E-03", "priority": 3, "enabled": True, "text": "If the customer's account is equal to \"A-100\", then hold it for the analysts as an account takeover, and keep checking the rest."},
        {"id": "E-04", "priority": 4, "enabled": True, "text": "If the customer identifier is equal to \"C-100\", then hold it for the analysts as an account takeover, and keep checking the rest."},
        {"id": "E-05", "priority": 5, "enabled": True, "text": "If the customer is a salaried customer, then hold it for the analysts as an account takeover, and keep checking the rest."},
        {"id": "E-06", "priority": 6, "enabled": True, "text": "If the customer's age band is 26-35, then hold it for the analysts as an account takeover, and keep checking the rest."},
        {"id": "E-07", "priority": 7, "enabled": True, "text": "If the number of days since the account was opened is 100 or more, then hold it for the analysts as an account takeover, and keep checking the rest."},
        {"id": "E-08", "priority": 8, "enabled": True, "text": "If the number of days since the customer was last active before tonight is 1 or more, then hold it for the analysts as an account takeover, and keep checking the rest."},
        {"id": "E-09", "priority": 9, "enabled": True, "text": "If the customer's average monthly outgoing amount is 10000 or more, then hold it for the analysts as an account takeover, and keep checking the rest."},
        {"id": "E-10", "priority": 10, "enabled": True, "text": "If the customer's usual city is equal to \"Dhaka\", then hold it for the analysts as an account takeover, and keep checking the rest."},
        {"id": "E-11", "priority": 11, "enabled": True, "text": "If the city where this event was made is equal to \"Dhaka\", then hold it for the analysts as an account takeover, and keep checking the rest."},
        {"id": "E-12", "priority": 12, "enabled": True, "text": "If the device used is equal to \"D-1\", then hold it for the analysts as an account takeover, and keep checking the rest."},
        {"id": "E-13", "priority": 13, "enabled": True, "text": "If the transfer is sent by NPSB, then hold it for the analysts as an account takeover, and keep checking the rest."},
        {"id": "E-14", "priority": 14, "enabled": True, "text": "If the transfer memo contains any of these, ignoring case: \"bonus\", then hold it for the analysts as an account takeover, and keep checking the rest."},
        {"id": "E-15", "priority": 15, "enabled": True, "text": "If the payee's account is equal to \"X-1\", then hold it for the analysts as an account takeover, and keep checking the rest."},
        {"id": "E-16", "priority": 16, "enabled": True, "text": "If the payee's bank is equal to \"City Bank\", then hold it for the analysts as an account takeover, and keep checking the rest."},
        {"id": "E-17", "priority": 17, "enabled": True, "text": "If the payee's name is equal to \"Vendor\", then hold it for the analysts as an account takeover, and keep checking the rest."},
        {"id": "E-18", "priority": 18, "enabled": True, "text": "If the date this customer first paid this payee is equal to \"2026-12-01\", then hold it for the analysts as an account takeover, and keep checking the rest."},
        {"id": "E-19", "priority": 19, "enabled": True, "text": "If the MFS agent who paid the cash out is equal to \"AG-1\", then hold it for the analysts as card testing, and keep checking the rest."},
        {"id": "E-20", "priority": 20, "enabled": True, "text": "If the card used is equal to \"CARD-1\", then hold it for the analysts as card testing, and keep checking the rest."},
        {"id": "E-21", "priority": 21, "enabled": True, "text": "If the merchant identifier is equal to \"M-1\", then hold it for the analysts as card testing, and keep checking the rest."},
        {"id": "E-22", "priority": 22, "enabled": True, "text": "If the merchant's category is equal to \"GROCERY\", then hold it for the analysts as card testing, and keep checking the rest."},
        {"id": "E-23", "priority": 23, "enabled": True, "text": "If the merchant's country is equal to \"BD\", then hold it for the analysts as card testing, and keep checking the rest."},
        {"id": "E-24", "priority": 24, "enabled": True, "text": "If the card entry mode is POS, then hold it for the analysts as card testing, and keep checking the rest."},
        {"id": "E-25", "priority": 25, "enabled": True, "text": "If the biller category is equal to \"ELECTRICITY\", then hold it for the analysts as card testing, and keep checking the rest."},
        {"id": "E-26", "priority": 26, "enabled": True, "text": "If the salary source is equal to \"ACME\", then hold it for the analysts as card testing, and keep checking the rest."},
        {"id": "E-27", "priority": 27, "enabled": True, "text": "If the remittance source country is equal to \"AE\", then hold it for the analysts as card testing, and keep checking the rest."},
        {"id": "E-28", "priority": 28, "enabled": True, "text": "If whether the login worked equals true, then hold it for the analysts as card testing, and keep checking the rest."},
        {"id": "E-29", "priority": 29, "enabled": True, "text": "If the device before the device change is equal to \"D-OLD\", then hold it for the analysts as card testing, and keep checking the rest."},
        {"id": "E-30", "priority": 30, "enabled": True, "text": "If the device after the device change is equal to \"D-NEW\", then hold it for the analysts as card testing, and keep checking the rest."},
        {"id": "E-31", "priority": 31, "enabled": True, "text": "If the password reset method is equal to \"SMS_OTP\", then hold it for the analysts as card testing, and keep checking the rest."},
        {"id": "E-32", "priority": 32, "enabled": True, "text": "If the beneficiary account saved is equal to \"X-BEN\", then hold it for the analysts as card testing, and keep checking the rest."},
        {"id": "E-33", "priority": 33, "enabled": True, "text": "If the saved payee's bank is equal to \"BRAC Bank\", then hold it for the analysts as card testing, and keep checking the rest."},
        {"id": "E-34", "priority": 34, "enabled": True, "text": "If the saved payee's name is equal to \"Alice\", then hold it for the analysts as card testing, and keep checking the rest."},
        {"id": "E-35", "priority": 35, "enabled": True, "text": "If the earlier event seq the verdict is about is 5, then hold it for the analysts as card testing, and keep checking the rest."},
        {"id": "E-36", "priority": 36, "enabled": True, "text": "If the analyst verdict is FRAUD, then hold it for the analysts as card testing, and keep checking the rest."},
    ]
    compiled = _compile(rules)
    assert compiled["enabled_fact_keywords"] == []

    tr = _transfer(1, "2026-12-10T22:30:00+06:00", first_seen="2026-12-01", memo="Eid Bonus")
    res_tr = evaluate_compiled_ruleset(compiled, tr, [], 50000, set())
    assert res_tr["facts"] == {}
    assert set(res_tr["matched_rules"]) == {f"E-{i:02d}" for i in range(1, 19)}

    card = _card(2, "2026-12-10T22:31:00+06:00")
    res_card = evaluate_compiled_ruleset(compiled, card, [], 50000, set())
    assert {"E-20", "E-21", "E-22", "E-23", "E-24"}.issubset(set(res_card["matched_rules"]))

    mfs = _mfs(3, "2026-12-10T22:32:00+06:00")
    assert "E-19" in evaluate_compiled_ruleset(compiled, mfs, [], 50000, set())["matched_rules"]

    bill = _bill(4, "2026-12-10T22:33:00+06:00")
    assert "E-25" in evaluate_compiled_ruleset(compiled, bill, [], 50000, set())["matched_rules"]

    sal = {
        "session_id": "S-TEST",
        "seq": 5,
        "ts": "2026-12-10T22:34:00+06:00",
        "received_at": "2026-12-10T22:34:00+06:00",
        "type": "SALARY_CREDIT",
        "customer": dict(BASE_CUSTOMER),
        "account_id": "A-100",
        "amount": 1000,
        "source": "ACME",
    }
    assert "E-26" in evaluate_compiled_ruleset(compiled, sal, [], 50000, set())["matched_rules"]

    remit = {
        "session_id": "S-TEST",
        "seq": 6,
        "ts": "2026-12-10T22:35:00+06:00",
        "received_at": "2026-12-10T22:35:00+06:00",
        "type": "REMITTANCE_IN",
        "customer": dict(BASE_CUSTOMER),
        "account_id": "A-100",
        "amount": 1000,
        "source_country": "AE",
    }
    assert "E-27" in evaluate_compiled_ruleset(compiled, remit, [], 50000, set())["matched_rules"]

    login = _login(7, "2026-12-10T22:36:00+06:00", success=True)
    assert "E-28" in evaluate_compiled_ruleset(compiled, login, [], 50000, set())["matched_rules"]

    dev_chg = {
        "session_id": "S-TEST",
        "seq": 8,
        "ts": "2026-12-10T22:37:00+06:00",
        "received_at": "2026-12-10T22:37:00+06:00",
        "type": "DEVICE_CHANGE",
        "customer": dict(BASE_CUSTOMER),
        "old_device_id": "D-OLD",
        "new_device_id": "D-NEW",
    }
    assert {"E-29", "E-30"}.issubset(set(evaluate_compiled_ruleset(compiled, dev_chg, [], 50000, set())["matched_rules"]))

    pw_rst = {
        "session_id": "S-TEST",
        "seq": 9,
        "ts": "2026-12-10T22:38:00+06:00",
        "received_at": "2026-12-10T22:38:00+06:00",
        "type": "PASSWORD_RESET",
        "customer": dict(BASE_CUSTOMER),
        "device_id": "D-1",
        "method": "SMS_OTP",
    }
    assert "E-31" in evaluate_compiled_ruleset(compiled, pw_rst, [], 50000, set())["matched_rules"]

    ben_add = {
        "session_id": "S-TEST",
        "seq": 10,
        "ts": "2026-12-10T22:39:00+06:00",
        "received_at": "2026-12-10T22:39:00+06:00",
        "type": "BENEFICIARY_ADD",
        "customer": dict(BASE_CUSTOMER),
        "beneficiary": {"account_id": "X-BEN", "bank": "BRAC Bank", "name": "Alice"},
    }
    assert {"E-32", "E-33", "E-34"}.issubset(set(evaluate_compiled_ruleset(compiled, ben_add, [], 50000, set())["matched_rules"]))

    verdict = {
        "session_id": "S-TEST",
        "seq": 11,
        "ts": "2026-12-10T22:40:00+06:00",
        "received_at": "2026-12-10T22:40:00+06:00",
        "type": "ANALYST_VERDICT",
        "ref_seq": 5,
        "verdict": "FRAUD",
    }
    assert {"E-35", "E-36"}.issubset(set(evaluate_compiled_ruleset(compiled, verdict, [], 50000, set())["matched_rules"]))


def test_all_10_operators_types_unicode_nesting_empty_and_undefined() -> None:
    # 1. Bangla NFC + case folding + "" in contains_any; >32-bit int; negative int; type mismatch neq/not_in + not(...)
    nfc_word = unicodedata.normalize("NFC", "টাকা")
    nfd_memo = unicodedata.normalize("NFD", "জরুরি টাকা পাঠালাম")

    rules = [
        # Bangla NFC + case folding
        {
            "id": "OP-CONTAINS-BANGLA",
            "priority": 10,
            "enabled": True,
            "text": f'If the transfer memo contains any of these, ignoring case: "{nfc_word}", then hold it for the analysts as a social engineering scam, and keep checking the rest.',
        },
        # Empty string in contains_any matches any present string
        {
            "id": "OP-CONTAINS-EMPTY-STR",
            "priority": 20,
            "enabled": True,
            "text": 'If the transfer memo contains any of these, ignoring case: "", then hold it for the analysts as a social engineering scam, and keep checking the rest.',
        },
        # >32-bit integer comparison (gt, lte) and negative integer
        {
            "id": "OP-BIGINT-AND-NEG",
            "priority": 30,
            "enabled": True,
            "text": "If both the transaction amount is more than 5000000000 and the account's available balance before this event is -5 or more, then hold it for the analysts as mule activity, and keep checking the rest.",
        },
        # neq on missing field (merchant.country on TRANSFER) -> False, wrapped in not(...) -> True
        {
            "id": "OP-NEQ-MISSING-NOT",
            "priority": 40,
            "enabled": True,
            "text": 'If it is not the case that the merchant\'s country is not equal to "BD", then hold it for the analysts as card testing, and keep checking the rest.',
        },
        # neq on type-mismatched value -> False ("the number 1" vs boolean)
        {
            "id": "OP-NEQ-TYPEMISMATCH",
            "priority": 45,
            "enabled": True,
            "text": "If whether this is a transfer to a payee this customer has never paid before is not equal to the number 1, then hold it for the analysts as card testing, and keep checking the rest.",
        },
        # not_in on missing field -> False, wrapped in not(...) -> True
        {
            "id": "OP-NOT-IN-MISSING-NOT",
            "priority": 48,
            "enabled": True,
            "text": 'If it is not the case that the merchant\'s country is none of these: "BD", then hold it for the analysts as card testing, and keep checking the rest.',
        },
        # not_in with mismatched element type ("the number 1" vs boolean -> bool never equals int -> True)
        {
            "id": "OP-STRICT-TYPE-NOT-IN",
            "priority": 50,
            "enabled": True,
            "text": "If whether this is a transfer to a payee this customer has never paid before is none of these: the number 1, then hold it for the analysts as dormant reactivation, and keep checking the rest.",
        },
        # is_missing on missing/null memo
        {
            "id": "OP-IS-MISSING",
            "priority": 60,
            "enabled": True,
            "text": "If the transfer memo is missing or null, then hold it for the analysts as dormant reactivation, and keep checking the rest.",
        },
        # Empty all (True) and empty any/in/not_in/contains_any + outcome-first wording
        {
            "id": "OP-EMPTY-GROUPS",
            "priority": 70,
            "enabled": True,
            "text": 'Approve it with no fraud reason and keep checking the rest when all of these: all of an empty list of conditions are met, which is always true, it is not the case that any one of an empty list of conditions is met, which is always false, it is not the case that the transfer rail is one of an empty list of values, which is never true, the transfer rail is none of an empty list of values, which is always true, and it is not the case that the transfer memo contains any of an empty list of strings, which is never true.',
        },
        # 5-level nested all/any/not
        {
            "id": "OP-NESTED-5",
            "priority": 80,
            "enabled": True,
            "text": 'If all of these: either both it is not the case that the transaction amount is less than 100 and the transfer rail is one of "NPSB", "RTGS" or the customer is an elderly customer, and the transaction amount is 10000000000 or less, then hold it for the analysts as an account takeover, and keep checking the rest.',
        },
        # Intentional undefined fact / window -> must NOT raise 422, must NOT appear in facts
        {
            "id": "OP-UNDEFINED",
            "priority": 90,
            "enabled": True,
            "text": "If either the customer's external credit bureau score is more than 700 or the number of outgoing payments (transfers, MFS cash-outs, card payments or bill payments) of the same account in the 12 minutes before this event is 2 or more, then decline it as an account takeover, and don't check any further rules.",
        },
    ]

    compiled = _compile(rules)
    assert "__undefined__" not in " ".join(compiled["enabled_fact_keywords"])

    tr = _transfer(
        1,
        "2026-12-10T22:30:00+06:00",
        amount=6_000_000_000,
        rail="NPSB",
        memo=nfd_memo,
        first_seen=None,
    )
    res = evaluate_compiled_ruleset(compiled, tr, [], 7_000_000_000, set())

    assert "OP-CONTAINS-BANGLA" in res["matched_rules"]
    assert "OP-CONTAINS-EMPTY-STR" in res["matched_rules"]
    assert "OP-BIGINT-AND-NEG" in res["matched_rules"]
    assert "OP-NEQ-MISSING-NOT" in res["matched_rules"]
    assert "OP-NEQ-TYPEMISMATCH" not in res["matched_rules"]
    assert "OP-NOT-IN-MISSING-NOT" in res["matched_rules"]
    assert "OP-STRICT-TYPE-NOT-IN" in res["matched_rules"]  # bool != 1, so not_in [1] is True!
    assert "OP-IS-MISSING" not in res["matched_rules"]
    assert "OP-EMPTY-GROUPS" in res["matched_rules"]
    assert "OP-NESTED-5" in res["matched_rules"]
    assert "OP-UNDEFINED" not in res["matched_rules"]

    # Missing memo: OP-IS-MISSING matches, OP-CONTAINS-EMPTY-STR does NOT match
    tr_null_memo = _transfer(2, "2026-12-10T22:31:00+06:00", amount=500, memo=None)
    res2 = evaluate_compiled_ruleset(compiled, tr_null_memo, [], 5000, set())
    assert "OP-IS-MISSING" in res2["matched_rules"]
    assert "OP-CONTAINS-EMPTY-STR" not in res2["matched_rules"]
