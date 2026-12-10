"""Hybrid English-to-Rule AST Compiler (Rule Language §1.1 - §2).

Priority order:
1. Exact in-memory cache by rule text (0 ms for repeated rules across nights)
2. Fast LLM compiler (Groq primary + instant fallback -> Gemini -> OpenAI -> OpenRouter)
3. Expanded deterministic §1.7 fallback parser (zero-dependency safety net)
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import time
from typing import Any, Optional
from weakref import WeakKeyDictionary

import httpx

from keywords import ALL_KEYWORDS, DECISIONS, FRAUD_REASONS, VALID_EVENT_FIELDS
from fallback_parser import RuleCompilationError as _FallbackParseError, parse_rule_deterministic
from rule_engine import CompiledRule, CompiledRuleset, build_compiled_ruleset

logger = logging.getLogger("night-watch.compiler")

VALID_OPS = {"eq", "neq", "gt", "gte", "lt", "lte", "in", "not_in", "contains_any", "is_missing"}

# Cache compiled (when, decision, reason, freeze, stop) by exact English rule text
_TEXT_CACHE: dict[str, dict[str, Any]] = {}
# Coalesce concurrent compilations of identical rule text on the same event loop
_INFLIGHT_BY_LOOP: WeakKeyDictionary[asyncio.AbstractEventLoop, dict[str, asyncio.Future]] = WeakKeyDictionary()

SYSTEM_PROMPT = """Compile Byte City Bank spoken-English fraud rules into STRICT JSON:
{"rules":[{"id":"<id>","when":<cond>,"then":{"decision":"APPROVE"|"HOLD"|"DECLINE","reason":"<reason>","freeze":true|false},"stop":true|false}]}

CONDITIONS (max 5 levels):
- {"fact":"<keyword>","op":"<op>","value":<val>} | {"all":[...]} | {"any":[...]} | {"not":<cond>}
- Operators: eq, neq ("is not equal to"/"is something other than"), gt ("more than"), gte ("X or more"/"at least X"), lt ("less than"), lte ("X or less"/"no more than X"/"X ago or less"), in ("is one of"), not_in ("is none of", ALWAYS array even for 1 item like ["BD"]), contains_any ("contains any of these, ignoring case", array of strings), is_missing ("is missing or null", value:null).
- Reasons: ACCOUNT_TAKEOVER, MULE_ACTIVITY, SOCIAL_ENGINEERING_SCAM, CARD_TESTING, DORMANT_REACTIVATION, NONE ("no fraud reason").
- Outcomes: approve->APPROVE, hold->HOLD, decline->DECLINE; default freeze:false (set freeze:true ONLY when text explicitly says "freeze the account", DECLINE only); "don't check any further rules"->stop:true, "keep checking the rest"->stop:false.
- STRICT RULES:
  * NEVER simplify "not"! "it is not the case that X" MUST be {"not": <X>} literally (do NOT turn not(neq) into eq!).
  * Strict JSON types: true/false, ints (50000), strings. If text names a mismatched type ("the number 1", 'the string "7000"'), emit that exact literal type.
  * Empty list: "one of an empty list of values" -> op:"in", value:[]. Empty group: "all of an empty list" -> {"all":[]}; "any of an empty list" -> {"any":[]}.
  * Enums: elderly->"ELDERLY", aged 60 or more->"60+", point of sale->"POS", online->"ONLINE", transfer->"TRANSFER", MFS cash-out->"MFS_CASHOUT", card payment->"CARD_TXN", bill payment->"BILL_PAY", incoming remittance->"REMITTANCE_IN".

EXACT KEYWORD TABLE (use ONLY these exact strings):
Event fields (MUST start with "event."):
event.type, event.amount, event.account_id, event.customer.id, event.customer.segment, event.customer.age_band, event.customer.account_age_days, event.customer.last_active_days, event.customer.avg_monthly_out, event.customer.home_geo, event.geo, event.device_id, event.rail, event.memo, event.counterparty.account_id, event.counterparty.bank, event.counterparty.name, event.counterparty.first_seen, event.agent_id, event.card_id, event.merchant.id, event.merchant.category, event.merchant.country, event.entry_mode, event.biller_category, event.source, event.source_country, event.success, event.old_device_id, event.new_device_id, event.method, event.beneficiary.account_id, event.beneficiary.bank, event.beneficiary.name, event.ref_seq, event.verdict.

Built-in facts (NO "event." prefix):
- account.balance (available balance before event)
- txn.hour (Dhaka hour 0-23)
- txn.geo_is_home (event geo equals home_geo, bool)
- txn.amount_pct_of_monthly_avg (amount % of monthly outgoing avg)
- counterparty.is_new (transfer to payee never paid before / first_seen is null, bool)
- counterparty.first_seen_days (days since customer first paid this payee)
- counterparty.confirmed_fraud (analysts confirmed payee as fraudster, bool)
- counterparty.mins_since_beneficiary_add (minutes since customer added this payee as beneficiary)

Time-since & latest-event features (NO fixed window — any "X minutes ago or less" uses these!):
- f.mins_since_sim_swap (minutes since customer's latest SIM swap)
- f.mins_since_device_change (minutes since customer's latest device change)
- f.mins_since_reset (minutes since customer's latest password reset)
- f.mins_since_fail (minutes since customer's latest failed login)
- f.mins_since_login (minutes since customer's latest successful login)
- f.mins_since_out (minutes since account's latest outgoing payment)
- f.last_memo (memo of latest earlier TRANSFER of same account)
- f.last_out_memo (memo of latest earlier TRANSFER or MFS_CASHOUT of same account)
- f.last_reset_method (method of latest earlier PASSWORD_RESET of same customer)
- f.new_device (new_device_id of latest earlier DEVICE_CHANGE of same customer)

Windowed features (MATCH WINDOW, ENTITY, AND INCL/EXCL CURRENT EXACTLY):
- Card (same card_id): f.card_cnt_5m (5m cnt), f.card_count_10m (10m all cnt), f.small_card_10m (10m cnt amount<=100), f.card_txn_15m (15m cnt), f.card_30m (30m cnt), f.card_max_30m (30m max excl), f.card_max_120m (120m max INCL current).
- MFS cash-out: f.cashouts_10m (10m MFS cash-out count same account), f.cash_max_45m (45m MFS cash-out max amount same account), f.cash_count_60m (60m MFS cash-out count same customer), f.agents_90m (90m distinct agent_id same account INCL current).
- Distinct senders to same payee (TRANSFER): f.senders_15m (15m INCL), f.cp_senders_30m (30m INCL), f.payers_60m (60m EXCL current), f.senders_to_cp_60m (60m INCL current).
- Failed logins: f.failed_logins_20m, f.failed_25m (25m!), f.failed_logins_30m, f.failed_logins_45m, f.failed_logins_60m (same customer); f.dev_fail_30m (30m same device).
- Outgoing payments (4 kinds, same account): count f.out_count_10m, f.out_count_15m, f.out_count_20m, f.out_count_25m, f.out_count_30m, f.out_cnt_60m (60m!); sum excl f.out_sum_15m, f.out_sum_30m, f.out_sum_60m, f.out_sum_90m; sum INCL f.out_sum_30m_inc; new-payee transfers sum f.out_new_sum_90m (90m); max transfer f.tr_max_60m (60m).
- Other: f.bills_20m (20m BILL_PAY cnt same account), f.cust_amt_60m (60m sum TRANSFER/LOGIN same customer), f.dev_big_60m (60m cnt TRANSFER/MFS_CASHOUT >=10000 same device), f.dev_people_60m (60m distinct customer.id LOGIN/TRANSFER same device), f.devices_60m (60m distinct device_id LOGIN same customer).
- ONLY if a concept or fixed window truly does NOT exist above (e.g. "risk score", "failed logins in 10 minutes"), emit "unknown.<slug>".

Return ONLY valid JSON."""


class CompilationError(Exception):
    pass


_FACT_ALIASES = {
    "f.card_count_5m": "f.card_cnt_5m",
    "f.card_cnt_10m": "f.card_count_10m",
    "f.card_count_15m": "f.card_txn_15m",
    "f.card_cnt_15m": "f.card_txn_15m",
    "f.card_count_30m": "f.card_30m",
    "f.card_cnt_30m": "f.card_30m",
    "f.failed_logins_25m": "f.failed_25m",
    "f.out_count_60m": "f.out_cnt_60m",
    "f.out_cnt_10m": "f.out_count_10m",
    "f.out_cnt_15m": "f.out_count_15m",
    "f.out_cnt_20m": "f.out_count_20m",
    "f.out_cnt_25m": "f.out_count_25m",
    "f.out_cnt_30m": "f.out_count_30m",
    "f.mins_since_beneficiary_add": "counterparty.mins_since_beneficiary_add",
    "f.is_new": "counterparty.is_new",
    "f.confirmed_fraud": "counterparty.confirmed_fraud",
    "f.first_seen_days": "counterparty.first_seen_days",
    "f.balance": "account.balance",
    "f.hour": "txn.hour",
    "f.geo_is_home": "txn.geo_is_home",
    "f.amount_pct_of_monthly_avg": "txn.amount_pct_of_monthly_avg",
    "f.senders_to_cp_60m_excl": "f.payers_60m",
    "unknown.senders_to_cp_60m_excl": "f.payers_60m",
    "f.senders_60m": "f.payers_60m",
    "unknown.senders_60m": "f.payers_60m",
    "f.cp_senders_60m_excl": "f.payers_60m",
    "f.cp_senders_60m": "f.senders_to_cp_60m",
    "f.cp_senders_15m": "f.senders_15m",
    "f.cashouts_60m": "f.cash_count_60m",
    "unknown.cashouts_60m": "f.cash_count_60m",
}


def _normalize_fact_name(fact: str) -> str:
    """Repair common LLM naming drift (aliases, missing event. prefix, spurious _excl)."""
    if fact in _FACT_ALIASES:
        return _FACT_ALIASES[fact]
    if fact in ALL_KEYWORDS:
        return fact
    if f"event.{fact}" in VALID_EVENT_FIELDS:
        return f"event.{fact}"
    candidates: list[str] = []
    if fact.startswith("unknown."):
        tail = fact[8:]
        candidates.extend([f"f.{tail}", tail])
        for suffix in ("_excl", "_earlier"):
            if tail.endswith(suffix):
                trimmed = tail[: -len(suffix)]
                candidates.extend([f"f.{trimmed}", trimmed])
    else:
        for suffix in ("_excl", "_earlier"):
            if fact.endswith(suffix):
                candidates.append(fact[: -len(suffix)])
    for cand in candidates:
        if cand in _FACT_ALIASES:
            return _FACT_ALIASES[cand]
        if cand in ALL_KEYWORDS:
            return cand
    return fact


def _validate_condition(cond: Any, depth: int = 0) -> bool:
    if depth > 8 or not isinstance(cond, dict):
        return False
    if "fact" in cond:
        fact = cond["fact"]
        if not isinstance(fact, str) or len(fact) == 0 or cond.get("op") not in VALID_OPS:
            return False
        cond["fact"] = _normalize_fact_name(fact)
        return True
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


def _parse_llm_rules_json(raw_text: Optional[str]) -> Optional[dict[str, dict[str, Any]]]:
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


async def _call_openai_compat(
    url: str,
    api_key: str,
    model: str,
    user_payload: str,
    timeout_sec: float,
    extra_body: Optional[dict[str, Any]] = None,
) -> Optional[dict[str, dict[str, Any]]]:
    body: dict[str, Any] = {
        "model": model,
        "temperature": 0.0,
        "response_format": {"type": "json_object"},
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user_payload},
        ],
    }
    if extra_body:
        body.update(extra_body)
    async with httpx.AsyncClient(timeout=timeout_sec) as client:
        resp = await client.post(
            url,
            headers={"Authorization": f"Bearer {api_key}"},
            json=body,
        )
        if resp.status_code == 401:
            logger.error("LLM provider %s returned 401 Unauthorized (check API key!)", url)
        resp.raise_for_status()
        raw_text = resp.json()["choices"][0]["message"]["content"]
        return _parse_llm_rules_json(raw_text)


async def _call_llm_compile_chunk(
    chunk_rules: list[dict],
    deadline: float,
) -> Optional[dict[str, dict[str, Any]]]:
    """Compile a single chunk (<= 6 rules) within the remaining overall request deadline."""
    user_payload = json.dumps(
        [{"id": r["id"], "text": r["text"]} for r in chunk_rules],
        ensure_ascii=False,
    )

    groq_key = os.getenv("GROQ_API_KEY", "").strip()
    gemini_key = os.getenv("GEMINI_API_KEY", "").strip()
    openai_key = os.getenv("OPENAI_API_KEY", "").strip()
    openrouter_key = os.getenv("OPENROUTER_API_KEY", "").strip()

    def _rem(cap: float) -> float:
        return min(cap, deadline - time.monotonic())

    # 1. Groq (3-model separate-bucket chain; qwen3.8-27b first for speed + exact AST fidelity)
    if groq_key:
        primary_model = os.getenv("GROQ_MODEL", "qwen/qwen3.8-27b")
        chain = [
            (primary_model, 3.8, {"reasoning_effort": "low"} if primary_model.startswith("openai/gpt-oss") else {}),
            ("openai/gpt-oss-120b", 3.5, {"reasoning_effort": "low"}),
            ("openai/gpt-oss-20b", 2.5, {"reasoning_effort": "low"}),
        ]
        for model, cap_sec, extra in chain:
            t_sec = _rem(cap_sec)
            if t_sec <= 0.4:
                return None
            try:
                res = await _call_openai_compat(
                    "https://api.groq.com/openai/v1/chat/completions",
                    groq_key,
                    model,
                    user_payload,
                    t_sec,
                    extra_body=extra,
                )
                if res:
                    return res
            except Exception as exc:
                logger.warning("Groq model %s failed (%s); trying next fallback", model, exc)

    # 2. Gemini
    if gemini_key:
        t_sec = _rem(float(os.getenv("LLM_TIMEOUT_SEC", "3.5")))
        if t_sec > 0.4:
            try:
                model = os.getenv("GEMINI_MODEL", "gemini-2.5-flash")
                url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={gemini_key}"
                async with httpx.AsyncClient(timeout=t_sec) as client:
                    resp = await client.post(
                        url,
                        json={
                            "system_instruction": {"parts": [{"text": SYSTEM_PROMPT}]},
                            "contents": [{"role": "user", "parts": [{"text": user_payload}]}],
                            "generationConfig": {"temperature": 0.0, "responseMimeType": "application/json"},
                        },
                    )
                    resp.raise_for_status()
                    raw_text = resp.json()["candidates"][0]["content"]["parts"][0]["text"]
                    res = _parse_llm_rules_json(raw_text)
                    if res:
                        return res
            except Exception as exc:
                logger.warning("Gemini compile failed: %s", exc)

    # 3. OpenAI
    if openai_key:
        t_sec = _rem(3.5)
        if t_sec > 0.4:
            try:
                res = await _call_openai_compat(
                    "https://api.openai.com/v1/chat/completions",
                    openai_key,
                    os.getenv("OPENAI_MODEL", "gpt-4o-mini"),
                    user_payload,
                    t_sec,
                )
                if res:
                    return res
            except Exception as exc:
                logger.warning("OpenAI compile failed: %s", exc)

    # 4. OpenRouter
    if openrouter_key:
        t_sec = _rem(3.5)
        if t_sec > 0.4:
            try:
                res = await _call_openai_compat(
                    "https://openrouter.ai/api/v1/chat/completions",
                    openrouter_key,
                    os.getenv("OPENROUTER_MODEL", "google/gemini-2.5-flash"),
                    user_payload,
                    t_sec,
                )
                if res:
                    return res
            except Exception as exc:
                logger.warning("OpenRouter compile failed: %s", exc)

    return None


async def _call_llm_compile(uncached_rules: list[dict]) -> Optional[dict[str, dict[str, Any]]]:
    """Run chunks (<= 6 rules each) in parallel under a strict 6.8s overall budget (inside 8s grader limit)."""
    overall_budget = float(os.getenv("COMPILE_BUDGET_SEC", "6.8"))
    deadline = time.monotonic() + overall_budget
    chunks = [uncached_rules[i : i + 6] for i in range(0, len(uncached_rules), 6)]
    if len(chunks) == 1:
        return await _call_llm_compile_chunk(chunks[0], deadline)

    results = await asyncio.gather(*(_call_llm_compile_chunk(ch, deadline) for ch in chunks), return_exceptions=True)
    combined_by_id: dict[str, dict[str, Any]] = {}
    for chunk_res in results:
        if isinstance(chunk_res, dict):
            combined_by_id.update(chunk_res)
    return combined_by_id or None


def _parse_outcome_deterministic(text: str) -> tuple[str, str, bool, bool]:
    # Strip double-quoted memo/string literals so words like "decline" inside quotes never false-match
    unquoted = re.sub(r'"[^"]*"', '""', text).lower()
    if re.search(r"\bdecline(?:\s+it|\s+with\b)?\b", unquoted):
        decision = "DECLINE"
    elif re.search(r"\bhold(?:\s+it|\s+with\b)?\b", unquoted):
        decision = "HOLD"
    elif re.search(r"\bapprove(?:\s+it|\s+with\b)?\b", unquoted):
        decision = "APPROVE"
    else:
        raise CompilationError("Cannot determine decision")

    reason = "NONE"
    for phrase, code in [
        ("account takeover", "ACCOUNT_TAKEOVER"),
        ("account_takeover", "ACCOUNT_TAKEOVER"),
        ("mule activity", "MULE_ACTIVITY"),
        ("mule_activity", "MULE_ACTIVITY"),
        ("social engineering scam", "SOCIAL_ENGINEERING_SCAM"),
        ("social_engineering_scam", "SOCIAL_ENGINEERING_SCAM"),
        ("card testing", "CARD_TESTING"),
        ("card_testing", "CARD_TESTING"),
        ("dormant reactivation", "DORMANT_REACTIVATION"),
        ("dormant_reactivation", "DORMANT_REACTIVATION"),
        ("no fraud reason", "NONE"),
    ]:
        if phrase in unquoted:
            reason = code
            break

    freeze = decision == "DECLINE" and ("freeze the account" in unquoted)
    stop = "don't check any further rules" in unquoted or "do not check any further rules" in unquoted
    return decision, reason, freeze, stop


def _extract_op_and_num(clause: str) -> Optional[tuple[str, int]]:
    patterns = [
        (r"(-?\d+)\s*(?:taka|minutes|days|times|percent|%)?\s*or\s+more", "gte"),
        (r"at\s+least\s+(-?\d+)", "gte"),
        (r"(-?\d+)\s*(?:taka|minutes|days|times|percent|%)?\s*ago\s+or\s+less", "lte"),
        (r"(-?\d+)\s*(?:taka|minutes|days|times|percent|%)?\s*or\s+less", "lte"),
        (r"no\s+more\s+than\s+(-?\d+)", "lte"),
        (r"more\s+than\s+(-?\d+)", "gt"),
        (r"less\s+than\s+(-?\d+)", "lt"),
        (r"equals?\s+(-?\d+)", "eq"),
    ]
    low = clause.lower()
    for pat, op in patterns:
        m = re.search(pat, low)
        if m:
            return op, int(m.group(1))
    return None


def _compile_rule_deterministic(rule_id: str, text: str) -> dict[str, Any]:
    """Rich §1.7 deterministic emergency fallback (never poisoned into _TEXT_CACHE)."""
    try:
        parsed = parse_rule_deterministic(rule_id, text)
        if _validate_compiled_dict(parsed):
            return parsed
    except _FallbackParseError:
        pass

    decision, reason, freeze, stop = _parse_outcome_deterministic(text)
    unquoted_low = re.sub(r'"[^"]*"', '""', text).lower()

    for forbidden in (
        "it is not the case that",
        "is one of",
        "is none of",
        "is missing or null",
        "is not equal to",
        "is something other than",
        "equals the number",
        "equals the string",
    ):
        if forbidden in unquoted_low:
            raise CompilationError(f"Unsupported construct '{forbidden}' in secondary fallback for {rule_id}")

    low = unquoted_low
    leaves: list[dict] = []

    if "all of an empty list of conditions" in low:
        return {
            "id": rule_id,
            "when": {"all": []},
            "then": {"decision": decision, "reason": reason, "freeze": freeze},
            "stop": stop,
        }

    m_sim = re.search(r"sim\s+(?:was\s+swapped|swap\s+was)\s+([^,.;]+)", low)
    if m_sim:
        op_num = _extract_op_and_num(m_sim.group(1))
        if op_num:
            leaves.append({"fact": "f.mins_since_sim_swap", "op": op_num[0], "value": op_num[1]})

    if "transfer to a payee" in low and ("never paid before" in low or "has never paid" in low):
        leaves.append({"fact": "counterparty.is_new", "op": "eq", "value": True})

    m_fail = re.search(r"failed\s+to\s+log\s+in\s+([^,.;]+?)\s+in\s+the\s+(\d+)\s+minutes", low)
    if m_fail:
        op_num = _extract_op_and_num(m_fail.group(1))
        win = int(m_fail.group(2))
        if op_num:
            if win == 25:
                fname = "f.failed_25m"
            elif win in (20, 30, 45, 60):
                fname = f"f.failed_logins_{win}m"
            else:
                fname = f"unknown.failed_logins_{win}m"
            leaves.append({"fact": fname, "op": op_num[0], "value": op_num[1]})

    # Either amount OR outgoing payments in N minutes (mutually exclusive with standalone m_oc / m_amt!)
    m_either = re.search(r"either\s+(.+?)\s+or\s+(.+?)(?:,\s*then|\.)", low)
    if m_either:
        any_children: list[dict] = []
        for part in (m_either.group(1), m_either.group(2)):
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
    else:
        m_oc = re.search(r"made\s+([^,.;]+?)\s+outgoing\s+payment.+?in\s+the\s+(\d+)\s+minutes", low)
        if m_oc:
            op_num = _extract_op_and_num(m_oc.group(1))
            w = int(m_oc.group(2))
            if op_num:
                fname = "f.out_cnt_60m" if w == 60 else (f"f.out_count_{w}m" if w in (10, 15, 20, 25, 30) else f"unknown.out_count_{w}m")
                leaves.append({"fact": fname, "op": op_num[0], "value": op_num[1]})

        m_oc2 = re.search(r"outbound\s+count\s+in\s+(?:the\s+)?(\d+)\s+minutes\s+(?:is\s+)?([^,.;]+)", low)
        if m_oc2:
            w = int(m_oc2.group(1))
            op_num = _extract_op_and_num(m_oc2.group(2))
            if op_num:
                fname = "f.out_cnt_60m" if w == 60 else (f"f.out_count_{w}m" if w in (10, 15, 20, 25, 30) else f"unknown.out_count_{w}m")
                leaves.append({"fact": fname, "op": op_num[0], "value": op_num[1]})

        m_amt = re.search(r"(?:the\s+)?amount\s+is\s+([^,.;]+)", low)
        if m_amt:
            op_num = _extract_op_and_num(m_amt.group(1))
            if op_num:
                leaves.append({"fact": "event.amount", "op": op_num[0], "value": op_num[1]})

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
    """Compile an entire ruleset JSON into a CompiledRuleset.

    Only validated LLM results are persisted in _TEXT_CACHE (fallback ASTs are never cached).
    Identical uncached rule texts arriving concurrently coalesce onto one in-flight compile.
    """
    version = raw_ruleset.get("version", "unknown")
    default_obj = raw_ruleset.get("default", {})
    default_decision = default_obj.get("decision", "APPROVE")
    default_reason = default_obj.get("reason", "NONE")
    raw_rules = raw_ruleset.get("rules", [])

    loop = asyncio.get_running_loop()
    inflight = _INFLIGHT_BY_LOOP.setdefault(loop, {})

    resolved_by_text: dict[str, dict[str, Any]] = {}
    wait_futures: dict[str, asyncio.Future] = {}
    owner_rules: list[dict] = []
    owner_futures: dict[str, asyncio.Future] = {}
    seen_texts: set[str] = set()

    for r in raw_rules:
        if not r.get("enabled", False):
            continue
        text = r.get("text", "")
        if text in _TEXT_CACHE or text in seen_texts:
            continue
        seen_texts.add(text)
        if text in inflight:
            wait_futures[text] = inflight[text]
        else:
            fut = loop.create_future()
            inflight[text] = fut
            owner_futures[text] = fut
            owner_rules.append(r)

    if owner_rules:
        try:
            llm_results = await _call_llm_compile(owner_rules)
            for r in owner_rules:
                rid = r["id"]
                text = r["text"]
                llm_item = llm_results.get(rid) if llm_results else None
                if llm_item is not None and _validate_compiled_dict(llm_item):
                    unquoted_low = re.sub(r'"[^"]*"', '""', text).lower()
                    if "freeze" not in unquoted_low or llm_item["then"]["decision"] != "DECLINE":
                        llm_item["then"]["freeze"] = False
                    _TEXT_CACHE[text] = llm_item
                    resolved_by_text[text] = llm_item
                    owner_futures[text].set_result((llm_item, None))
                else:
                    try:
                        fb_item = _compile_rule_deterministic(rid, text)
                        if not _validate_compiled_dict(fb_item):
                            raise CompilationError(f"Invalid compiled AST for {rid}")
                        # Do NOT store fallback AST into _TEXT_CACHE (prevents permanent cache poisoning!)
                        resolved_by_text[text] = fb_item
                        owner_futures[text].set_result((fb_item, None))
                    except BaseException as exc:
                        if not owner_futures[text].done():
                            owner_futures[text].set_result((None, exc))
                        raise
        except BaseException as exc:
            for text, fut in owner_futures.items():
                if not fut.done():
                    fut.set_result((None, exc))
            raise
        finally:
            for text in owner_futures:
                inflight.pop(text, None)

    for text, fut in wait_futures.items():
        item, err = await asyncio.shield(fut) if not fut.done() else fut.result()
        if err is not None:
            raise err
        resolved_by_text[text] = item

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
        item = _TEXT_CACHE.get(r["text"]) or resolved_by_text[r["text"]]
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
