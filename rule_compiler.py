"""Hybrid English-to-Rule AST Compiler (Rule Language §1.1 - §2).

Priority order:
1. Exact in-memory cache by rule text (0 ms for repeated rules across nights)
2. Fast LLM compiler (Gemini / Groq / OpenAI / OpenRouter — auto-detected from env)
3. Deterministic §1.7 fallback parser (zero-dependency safety net)
"""

from __future__ import annotations

import json
import os
import re
from typing import Any, Optional

import httpx

from keywords import DECISIONS, FRAUD_REASONS
from rule_engine import CompiledRule, CompiledRuleset, build_compiled_ruleset

VALID_OPS = {"eq", "neq", "gt", "gte", "lt", "lte", "in", "not_in", "contains_any", "is_missing"}

# Cache compiled (when, decision, reason, freeze, stop) by exact English rule text
_TEXT_CACHE: dict[str, dict[str, Any]] = {}

SYSTEM_PROMPT = """You are an exact compiler for Byte City Bank's Night Watch Rule Language.
Convert each natural English fraud rule into a STRICT JSON object matching this exact schema:
{
  "rules": [
    {
      "id": "<same id from input>",
      "when": <condition>,
      "then": { "decision": "APPROVE"|"HOLD"|"DECLINE", "reason": "<reason>", "freeze": true|false },
      "stop": true|false
    }
  ]
}

CONDITION GRAMMAR (recursive, max 5 levels):
- Leaf: { "fact": "<keyword>", "op": "<op>", "value": <json_value> }
- Group ALL: { "all": [ <condition>, ... ] }
- Group ANY: { "any": [ <condition>, ... ] }
- Negation: { "not": <condition> }

OPERATORS (ONLY these 10):
- "eq", "neq" (exact match; "is not equal to" / "is something other than" is neq)
- "gt" ("more than X"), "gte" ("X or more", "at least X"), "lt" ("less than X"), "lte" ("X or less", "no more than X")
- "in" ("is one of"), "not_in" ("is none of", even for 1 element!), value is JSON array
- "contains_any" ("contains any of these, ignoring case"), value is array of strings
- "is_missing" ("is missing or null"), set "value": null

REASONS (ONLY these 6):
ACCOUNT_TAKEOVER, MULE_ACTIVITY, SOCIAL_ENGINEERING_SCAM, CARD_TESTING, DORMANT_REACTIVATION, NONE

OUTCOME RULES:
- "approve" -> APPROVE, "hold" -> HOLD, "decline" -> DECLINE
- "freeze the account" -> freeze: true (only on DECLINE; otherwise freeze: false)
- "don't check any further rules" -> stop: true; "keep checking the rest" -> stop: false

TYPES ARE STRICT:
- Booleans are true/false, numbers are integers (e.g. 50000), strings in quotes.
- If text explicitly names a mismatched type like "the number 1" or "the string \"7000\"", emit that exact literal type!
- Empty list "one of an empty list of values" -> {"fact": ..., "op": "in", "value": []}.
- Empty group "all of an empty list of conditions" -> {"all": []}; "any of an empty list" -> {"any": []}.

COMPLETE KEYWORD TABLE (use ONLY these exact strings; if the rule mentions a concept NOT in this table, use "unknown.<slug>" so it evaluates as missing):

Event fields (event.<path>):
- event.type (LOGIN, DEVICE_CHANGE, SIM_SWAP, PASSWORD_RESET, BENEFICIARY_ADD, TRANSFER, MFS_CASHOUT, CARD_TXN, BILL_PAY, SALARY_CREDIT, REMITTANCE_IN, ANALYST_VERDICT)
- event.amount, event.account_id, event.customer.id
- event.customer.segment (STUDENT, SALARIED, BUSINESS, ELDERLY, EXPAT_FAMILY, GENERAL)
- event.customer.age_band (18-25, 26-35, 36-45, 46-59, 60+)
- event.customer.account_age_days, event.customer.last_active_days, event.customer.avg_monthly_out, event.customer.home_geo
- event.geo, event.device_id, event.rail (NPSB, BEFTN, RTGS, INTERNAL), event.memo
- event.counterparty.account_id, event.counterparty.bank, event.counterparty.name, event.counterparty.first_seen
- event.agent_id, event.card_id, event.merchant.id, event.merchant.category, event.merchant.country
- event.entry_mode (ONLINE, POS), event.biller_category, event.source, event.source_country
- event.success, event.old_device_id, event.new_device_id, event.method
- event.beneficiary.account_id, event.beneficiary.bank, event.beneficiary.name, event.ref_seq, event.verdict

Built-in facts:
- account.balance (available balance just before this event)
- txn.hour (Dhaka hour 0-23)
- txn.geo_is_home (geo equals customer.home_geo)
- txn.amount_pct_of_monthly_avg (floor(amount*100/max(1, avg_monthly_out)))
- counterparty.is_new (transfer to a payee never paid before / first_seen is null -> boolean true/false)
- counterparty.first_seen_days (days since customer first paid this payee)
- counterparty.confirmed_fraud (analysts confirmed this payee as fraudster -> boolean)
- counterparty.mins_since_beneficiary_add (minutes since customer last added this payee as beneficiary)

Features (f.<name>) — PAY STRICT ATTENTION TO WINDOW, ENTITY, AND INCLUDE_CURRENT:
- f.agents_90m: distinct event.agent_id in MFS_CASHOUT of same account in 90m (incl current)
- f.bills_20m: count BILL_PAY of same account in 20m (excl current)
- f.card_cnt_5m: count CARD_TXN of same card in 5m (excl)
- f.card_count_10m: count CARD_TXN of same card in 10m (excl)
- f.card_txn_15m: count CARD_TXN of same card in 15m (excl)
- f.card_30m: count CARD_TXN of same card in 30m (excl)
- f.card_max_30m: max amount CARD_TXN of same card in 30m (excl)
- f.card_max_120m: max amount CARD_TXN of same card in 120m (incl current)
- f.small_card_10m: count CARD_TXN of same card with amount <= 100 in 10m (excl)
- f.cashouts_10m: count MFS_CASHOUT of same account in 10m (excl)
- f.cash_max_45m: max amount MFS_CASHOUT of same account in 45m (excl)
- f.cash_count_60m: count MFS_CASHOUT of same customer in 60m (excl)
- f.cp_senders_30m: distinct account_id in TRANSFER of same payee in 30m (incl current)
- f.senders_15m: distinct account_id in TRANSFER of same payee in 15m (incl current)
- f.payers_60m: distinct account_id in TRANSFER of same payee in 60m (excl current)
- f.senders_to_cp_60m: distinct account_id in TRANSFER of same payee in 60m (incl current)
- f.cust_amt_60m: sum amount over TRANSFER/LOGIN of same customer in 60m (excl)
- f.dev_big_60m: count TRANSFER/MFS_CASHOUT of same device with amount >= 10000 in 60m (excl)
- f.dev_fail_30m: count failed LOGIN of same device in 30m (excl)
- f.dev_people_60m: distinct customer.id in LOGIN/TRANSFER of same device in 60m (excl)
- f.devices_60m: distinct device_id in LOGIN of same customer in 60m (excl)
- f.failed_25m: count failed LOGIN of same customer in 25m (excl)
- f.failed_logins_20m, f.failed_logins_30m, f.failed_logins_45m, f.failed_logins_60m: count failed LOGIN of same customer in N mins (excl)
- f.last_memo: memo of latest earlier TRANSFER of same account
- f.last_out_memo: memo of latest earlier TRANSFER/MFS_CASHOUT of same account
- f.last_reset_method: method of latest earlier PASSWORD_RESET of same customer
- f.new_device: new_device_id of latest earlier DEVICE_CHANGE of same customer
- f.mins_since_device_change: mins since latest DEVICE_CHANGE of same customer
- f.mins_since_fail: mins since latest failed LOGIN of same customer
- f.mins_since_login: mins since latest successful LOGIN of same customer
- f.mins_since_out: mins since latest outgoing payment (TRANSFER/MFS_CASHOUT/CARD_TXN/BILL_PAY) of same account
- f.mins_since_reset: mins since latest PASSWORD_RESET of same customer
- f.mins_since_sim_swap: mins since latest SIM_SWAP of same customer
- f.out_count_10m, f.out_count_15m, f.out_count_20m, f.out_count_25m, f.out_count_30m, f.out_cnt_60m: count outgoing payments of same account in N mins (excl)
- f.out_sum_15m, f.out_sum_30m, f.out_sum_60m, f.out_sum_90m: sum amount of outgoing payments of same account in N mins (excl)
- f.out_sum_30m_inc: sum amount of outgoing payments of same account in 30m (incl current)
- f.out_new_sum_90m: sum amount of TRANSFER to new payee (first_seen null) of same account in 90m (excl)
- f.tr_max_60m: max amount of TRANSFER of same account in 60m (excl)

Return ONLY valid JSON. No markdown fences, no commentary.
"""


class CompilationError(Exception):
    pass


def _validate_condition(cond: Any, depth: int = 0) -> bool:
    if depth > 8 or not isinstance(cond, dict):
        return False
    if "fact" in cond:
        return isinstance(cond["fact"], str) and cond.get("op") in VALID_OPS
    if "all" in cond:
        return isinstance(cond["all"], list) and all(_validate_condition(c, depth + 1) for c in cond["all"])
    if "any" in cond:
        return isinstance(cond["any"], list) and all(_validate_condition(c, depth + 1) for c in cond["any"])
    if "not" in cond:
        return _validate_condition(cond["not"], depth + 1)
    return False


def _validate_compiled_dict(obj: Any) -> bool:
    if not isinstance(obj, dict):
        return False
    if not _validate_condition(obj.get("when")):
        return False
    then = obj.get("then")
    if not isinstance(then, dict):
        return False
    if then.get("decision") not in DECISIONS:
        return False
    if then.get("reason") not in FRAUD_REASONS:
        return False
    if type(obj.get("stop")) is not bool:
        return False
    freeze = then.get("freeze", False)
    if type(freeze) is not bool:
        return False
    return True


def _strip_json_fences(raw: str) -> str:
    s = raw.strip()
    if s.startswith("```"):
        s = re.sub(r"^```(?:json)?\s*", "", s)
        s = re.sub(r"\s*```$", "", s)
    return s.strip()


async def _call_llm_compile(uncached_rules: list[dict]) -> Optional[dict[str, dict[str, Any]]]:
    """Call configured LLM provider to compile a batch of rules in one fast HTTP request."""
    timeout_sec = float(os.getenv("LLM_TIMEOUT_SEC", "5.5"))
    user_payload = json.dumps(
        [{"id": r["id"], "text": r["text"]} for r in uncached_rules],
        ensure_ascii=False,
    )

    gemini_key = os.getenv("GEMINI_API_KEY", "").strip()
    groq_key = os.getenv("GROQ_API_KEY", "").strip()
    openai_key = os.getenv("OPENAI_API_KEY", "").strip()
    openrouter_key = os.getenv("OPENROUTER_API_KEY", "").strip()

    raw_text: Optional[str] = None

    async with httpx.AsyncClient(timeout=timeout_sec) as client:
        if gemini_key:
            model = os.getenv("GEMINI_MODEL", "gemini-2.5-flash")
            url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={gemini_key}"
            body = {
                "system_instruction": {"parts": [{"text": SYSTEM_PROMPT}]},
                "contents": [{"role": "user", "parts": [{"text": user_payload}]}],
                "generationConfig": {
                    "temperature": 0.0,
                    "responseMimeType": "application/json",
                },
            }
            resp = await client.post(url, json=body)
            resp.raise_for_status()
            data = resp.json()
            raw_text = data["candidates"][0]["content"]["parts"][0]["text"]

        elif groq_key:
            model = os.getenv("GROQ_MODEL", "llama-3.3-70b-versatile")
            resp = await client.post(
                "https://api.groq.com/openai/v1/chat/completions",
                headers={"Authorization": f"Bearer {groq_key}"},
                json={
                    "model": model,
                    "temperature": 0.0,
                    "response_format": {"type": "json_object"},
                    "messages": [
                        {"role": "system", "content": SYSTEM_PROMPT},
                        {"role": "user", "content": user_payload},
                    ],
                },
            )
            resp.raise_for_status()
            raw_text = resp.json()["choices"][0]["message"]["content"]

        elif openai_key:
            model = os.getenv("OPENAI_MODEL", "gpt-4o-mini")
            resp = await client.post(
                "https://api.openai.com/v1/chat/completions",
                headers={"Authorization": f"Bearer {openai_key}"},
                json={
                    "model": model,
                    "temperature": 0.0,
                    "response_format": {"type": "json_object"},
                    "messages": [
                        {"role": "system", "content": SYSTEM_PROMPT},
                        {"role": "user", "content": user_payload},
                    ],
                },
            )
            resp.raise_for_status()
            raw_text = resp.json()["choices"][0]["message"]["content"]

        elif openrouter_key:
            model = os.getenv("OPENROUTER_MODEL", "google/gemini-2.5-flash")
            resp = await client.post(
                "https://openrouter.ai/api/v1/chat/completions",
                headers={"Authorization": f"Bearer {openrouter_key}"},
                json={
                    "model": model,
                    "temperature": 0.0,
                    "response_format": {"type": "json_object"},
                    "messages": [
                        {"role": "system", "content": SYSTEM_PROMPT},
                        {"role": "user", "content": user_payload},
                    ],
                },
            )
            resp.raise_for_status()
            raw_text = resp.json()["choices"][0]["message"]["content"]
        else:
            return None

    if not raw_text:
        return None
    parsed = json.loads(_strip_json_fences(raw_text))
    rules_out = parsed.get("rules") if isinstance(parsed, dict) else parsed
    if not isinstance(rules_out, list):
        return None
    by_id: dict[str, dict[str, Any]] = {}
    for item in rules_out:
        if isinstance(item, dict) and isinstance(item.get("id"), str) and _validate_compiled_dict(item):
            by_id[item["id"]] = item
    return by_id


def _parse_outcome_deterministic(text: str) -> tuple[str, str, bool, bool]:
    low = text.lower()
    if "decline" in low:
        decision = "DECLINE"
    elif "hold" in low:
        decision = "HOLD"
    elif "approve" in low:
        decision = "APPROVE"
    else:
        raise CompilationError("Cannot determine decision")

    reason = "NONE"
    for phrase, code in [
        ("account takeover", "ACCOUNT_TAKEOVER"),
        ("mule activity", "MULE_ACTIVITY"),
        ("social engineering scam", "SOCIAL_ENGINEERING_SCAM"),
        ("card testing", "CARD_TESTING"),
        ("dormant reactivation", "DORMANT_REACTIVATION"),
        ("no fraud reason", "NONE"),
    ]:
        if phrase in low:
            reason = code
            break

    freeze = decision == "DECLINE" and ("freeze the account" in low)
    stop = "don't check any further rules" in low or "do not check any further rules" in low
    return decision, reason, freeze, stop


def _extract_op_and_num(clause: str) -> Optional[tuple[str, int]]:
    patterns = [
        (r"(-?\d+)\s*(?:taka|minutes|days|times)?\s*or\s+more", "gte"),
        (r"at\s+least\s+(-?\d+)", "gte"),
        (r"(-?\d+)\s*(?:taka|minutes|days|times)?\s*ago\s+or\s+less", "lte"),
        (r"(-?\d+)\s*(?:taka|minutes|days|times)?\s*or\s+less", "lte"),
        (r"no\s+more\s+than\s+(-?\d+)", "lte"),
        (r"more\s+than\s+(-?\d+)", "gt"),
        (r"less\s+than\s+(-?\d+)", "lt"),
    ]
    low = clause.lower()
    for pat, op in patterns:
        m = re.search(pat, low)
        if m:
            return op, int(m.group(1))
    return None


def _compile_rule_deterministic(rule_id: str, text: str) -> dict[str, Any]:
    """Deterministic fallback parser covering §1.7 conventions & Night 0 patterns."""
    decision, reason, freeze, stop = _parse_outcome_deterministic(text)
    low = text.lower()

    leaves: list[dict] = []

    # SIM swap minutes
    m_sim = re.search(r"sim\s+(?:was\s+swapped|swap\s+was)\s+([^,.;]+)", low)
    if m_sim:
        op_num = _extract_op_and_num(m_sim.group(1))
        if op_num:
            leaves.append({"fact": "f.mins_since_sim_swap", "op": op_num[0], "value": op_num[1]})

    # New payee transfer
    if "transfer to a payee" in low and ("never paid before" in low or "has never paid" in low):
        leaves.append({"fact": "counterparty.is_new", "op": "eq", "value": True})

    # Failed logins in N minutes
    m_fail = re.search(r"failed\s+to\s+log\s+in\s+([^,.;]+?)\s+in\s+the\s+(\d+)\s+minutes", low)
    if m_fail:
        op_num = _extract_op_and_num(m_fail.group(1))
        win = int(m_fail.group(2))
        if op_num:
            fname = "f.failed_25m" if win == 25 else f"f.failed_logins_{win}m"
            leaves.append({"fact": fname, "op": op_num[0], "value": op_num[1]})

    # Either amount OR outgoing payments in N minutes
    m_either = re.search(r"either\s+(.+?)\s+or\s+(.+?)(?:,\s*then|\.)", low)
    if m_either:
        any_children: list[dict] = []
        part_a, part_b = m_either.group(1), m_either.group(2)
        for part in (part_a, part_b):
            if "amount" in part:
                op_num = _extract_op_and_num(part)
                if op_num:
                    any_children.append({"fact": "event.amount", "op": op_num[0], "value": op_num[1]})
            elif "outgoing payment" in part:
                op_num = _extract_op_and_num(part)
                m_win = re.search(r"in\s+the\s+(\d+)\s+minutes", part)
                if op_num and m_win:
                    w = int(m_win.group(1))
                    fname = "f.out_cnt_60m" if w == 60 else f"f.out_count_{w}m"
                    any_children.append({"fact": fname, "op": op_num[0], "value": op_num[1]})
        if any_children:
            leaves.append({"any": any_children})

    if not leaves:
        raise CompilationError(f"Deterministic fallback could not compile rule {rule_id}")

    when = leaves[0] if len(leaves) == 1 else {"all": leaves}
    return {
        "id": rule_id,
        "when": when,
        "then": {"decision": decision, "reason": reason, "freeze": freeze},
        "stop": stop,
    }


async def compile_ruleset(raw_ruleset: dict) -> CompiledRuleset:
    """Compile an entire ruleset JSON into a CompiledRuleset. Raises CompilationError on failure."""
    version = raw_ruleset.get("version", "unknown")
    default_obj = raw_ruleset.get("default", {})
    default_decision = default_obj.get("decision", "APPROVE")
    default_reason = default_obj.get("reason", "NONE")
    raw_rules = raw_ruleset.get("rules", [])

    # Only need to compile enabled rules (disabled rules are skipped completely, §1.2)
    uncached = [
        r for r in raw_rules
        if r.get("enabled", False) and r.get("text") not in _TEXT_CACHE
    ]

    if uncached:
        llm_results: Optional[dict[str, dict[str, Any]]] = None
        try:
            llm_results = await _call_llm_compile(uncached)
        except Exception:
            llm_results = None

        for r in uncached:
            rid = r["id"]
            text = r["text"]
            compiled_item = llm_results.get(rid) if llm_results else None
            if compiled_item is None:
                compiled_item = _compile_rule_deterministic(rid, text)
            if not _validate_compiled_dict(compiled_item):
                raise CompilationError(f"Invalid compiled AST for {rid}")
            _TEXT_CACHE[text] = compiled_item

    compiled_rules: list[CompiledRule] = []
    for r in raw_rules:
        if not r.get("enabled", False):
            compiled_rules.append(
                CompiledRule(
                    id=r["id"],
                    priority=r["priority"],
                    enabled=False,
                    when={"all": []},
                    decision="APPROVE",
                    reason="NONE",
                    freeze=False,
                    stop=False,
                )
            )
            continue
        item = _TEXT_CACHE[r["text"]]
        then = item["then"]
        compiled_rules.append(
            CompiledRule(
                id=r["id"],
                priority=r["priority"],
                enabled=True,
                when=item["when"],
                decision=then["decision"],
                reason=then["reason"],
                freeze=bool(then.get("freeze", False)),
                stop=bool(item["stop"]),
            )
        )

    return build_compiled_ruleset(version, default_decision, default_reason, compiled_rules)
