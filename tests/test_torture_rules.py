"""Offline 20-rule §1.7 torture tests and Groq multi-model 404 fallback verification."""

from __future__ import annotations

import json
import pytest

from night_watch.compiler import _AST_CACHE, compile_ruleset
from night_watch.evaluator import evaluate_compiled_ruleset


def _find_facts(cond: dict, out: set[str]) -> None:
    if "fact" in cond:
        out.add(cond["fact"])
    for key in ("all", "any"):
        for child in cond.get(key, []):
            _find_facts(child, out)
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


async def test_20_torture_rules_compile_and_evaluate_offline(monkeypatch: pytest.MonkeyPatch) -> None:
    """All 20 torture rules must compile deterministically (0 API keys) with exact fact disambiguation."""
    for env_key in ("GROQ_API_KEY", "GEMINI_API_KEY", "GOOGLE_API_KEY", "OPENAI_API_KEY", "OPENROUTER_API_KEY"):
        monkeypatch.delenv(env_key, raising=False)
    _AST_CACHE.clear()

    ruleset = await compile_ruleset(
        {
            "version": "TORTURE-20",
            "default": {"decision": "APPROVE", "reason": "NONE"},
            "rules": TORTURE_RULES,
        }
    )
    assert len(ruleset["rules"]) == 20
    by_id = {r["id"]: r for r in ruleset["rules"]}

    expected_facts_by_rule = {
        "T-01": {"f.payers_60m"},
        "T-02": {"f.senders_to_cp_60m"},
        "T-03": {"f.card_cnt_5m", "f.small_card_10m", "f.card_max_120m"},
        "T-04": {"f.out_cnt_60m", "f.out_sum_30m_inc", "f.out_sum_30m"},
        "T-05": {"f.failed_25m", "f.failed_logins_45m", "f.dev_fail_30m"},
        "T-06": {"f.agents_90m", "f.cash_count_60m", "f.cashouts_10m"},
        "T-07": {"f.last_memo", "f.last_out_memo"},
        "T-08": {"counterparty.confirmed_fraud", "counterparty.mins_since_beneficiary_add", "counterparty.first_seen_days"},
        "T-09": {"account.balance", "txn.hour", "txn.geo_is_home", "txn.amount_pct_of_monthly_avg"},
        "T-14": {"f.last_reset_method"},
        "T-18": {"event.amount", "event.customer.account_age_days", "event.customer.last_active_days"},
        "T-19": {"f.last_reset_method", "f.mins_since_reset", "f.mins_since_device_change", "f.new_device"},
    }
    for rid, expected_set in expected_facts_by_rule.items():
        found: set[str] = set()
        _find_facts(by_id[rid]["when"], found)
        assert expected_set.issubset(found), f"{rid} expected {expected_set}, got {found}"

    assert by_id["T-02"]["then"]["freeze"] is True and by_id["T-02"]["stop"] is True
    assert by_id["T-08"]["then"]["freeze"] is True and by_id["T-08"]["stop"] is True
    assert by_id["T-18"]["then"]["freeze"] is True and by_id["T-18"]["stop"] is True

    # T-16 (10m failed logins) and T-17 (risk score) must NOT leak into enabled_fact_keywords
    assert "f.failed_logins_10m" not in ruleset["enabled_fact_keywords"]
    assert not any("risk_score" in k for k in ruleset["enabled_fact_keywords"])

    # Evaluate mini ruleset (T-12, T-13, T-15, T-16, T-17, T-20) on a small TRANSFER
    mini_rs = await compile_ruleset(
        {
            "version": "MINI-CHECK",
            "default": {"decision": "DECLINE", "reason": "NONE"},
            "rules": [
                TORTURE_RULES[11],  # T-12 (type mismatch == 1)
                TORTURE_RULES[12],  # T-13 (not(merchant.country != "BD"))
                TORTURE_RULES[14],  # T-15 (empty in OR empty all)
                TORTURE_RULES[15],  # T-16 (undefined 10m failed logins)
                TORTURE_RULES[16],  # T-17 (undefined risk score)
                TORTURE_RULES[19],  # T-20 (amount <= 500)
            ],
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
    res = evaluate_compiled_ruleset(mini_rs, ev, [], 50000, set())
    assert set(res["matched_rules"]) == {"T-13", "T-15", "T-20"}
    assert res["decision"] == "APPROVE"
    assert res["reason_codes"] == ["NONE"]


async def test_groq_fallback_model_chain_recovers_from_404(monkeypatch: pytest.MonkeyPatch) -> None:
    """If the primary Groq model returns 404, compiler falls back to the next Groq model in chain."""
    import httpx
    import night_watch.compiler as compiler_mod

    monkeypatch.setenv("GROQ_API_KEY", "gsk_test_dummy")
    monkeypatch.setenv("GROQ_MODEL", "bad-nonexistent-model")
    for k in ("GEMINI_API_KEY", "GOOGLE_API_KEY", "OPENAI_API_KEY", "OPENROUTER_API_KEY"):
        monkeypatch.delenv(k, raising=False)
    _AST_CACHE.clear()

    seen_models: list[str] = []

    def _force_fallback(text: str) -> dict:
        raise compiler_mod.RuleCompilationError("force llm fallback")

    monkeypatch.setattr(compiler_mod, "_compile_rule_deterministic", _force_fallback)

    class _FakeResp:
        def __init__(self, status_code: int, payload: dict, url: str) -> None:
            self.status_code = status_code
            self._payload = payload
            self.request = httpx.Request("POST", url)

        def raise_for_status(self) -> None:
            if self.status_code >= 400:
                raise httpx.HTTPStatusError(
                    f"HTTP {self.status_code}", request=self.request, response=self
                )

        def json(self) -> dict:
            return self._payload

    async def _fake_post(self, url: str, **kwargs):
        model = kwargs["json"]["model"]
        seen_models.append(model)
        if model == "bad-nonexistent-model":
            return _FakeResp(404, {"error": {"code": "model_not_found"}}, url)
        return _FakeResp(
            200,
            {
                "choices": [
                    {
                        "message": {
                            "content": json.dumps(
                                {
                                    "0": {
                                        "when": {"fact": "event.amount", "op": "gte", "value": 500},
                                        "then": {
                                            "decision": "HOLD",
                                            "reason": "ACCOUNT_TAKEOVER",
                                            "freeze": False,
                                        },
                                        "stop": False,
                                    }
                                }
                            )
                        }
                    }
                ]
            },
            url,
        )

    monkeypatch.setattr(httpx.AsyncClient, "post", _fake_post)

    compiled = await compile_ruleset(
        {
            "version": "GROQ-FALLBACK",
            "default": {"decision": "APPROVE", "reason": "NONE"},
            "rules": [
                {
                    "id": "R-LLM-1",
                    "priority": 10,
                    "enabled": True,
                    "text": "Fallback test rule text",
                }
            ],
        }
    )
    assert seen_models == ["bad-nonexistent-model", "qwen/qwen3.8-27b"]
    assert compiled["rules"][0]["when"] == {"fact": "event.amount", "op": "gte", "value": 500}
