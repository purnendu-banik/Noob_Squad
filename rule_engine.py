"""Exact Night Watch Rule Evaluator (Rule Language §1.2 - §1.5)."""

from __future__ import annotations

import unicodedata
from dataclasses import dataclass
from typing import Any

from features import compute_facts_for_event, get_event_field
from keywords import ALL_GRADED_FACT_NAMES


@dataclass
class CompiledRule:
    id: str
    priority: int
    enabled: bool
    when: dict
    decision: str
    reason: str
    freeze: bool
    stop: bool


@dataclass
class CompiledRuleset:
    version: str
    default_decision: str
    default_reason: str
    rules: list[CompiledRule]  # sorted by (priority, id) ascending
    enabled_graded_facts: list[str]  # ordered unique built-in facts & f.* read by enabled rules


_SEVERITY = {"APPROVE": 0, "HOLD": 1, "DECLINE": 2}


def collect_facts_in_condition(cond: dict, out: list[str], seen: set[str]) -> None:
    if not isinstance(cond, dict):
        return
    if "fact" in cond:
        f = cond["fact"]
        if isinstance(f, str) and f in ALL_GRADED_FACT_NAMES and f not in seen:
            seen.add(f)
            out.append(f)
    elif "all" in cond and isinstance(cond["all"], list):
        for child in cond["all"]:
            collect_facts_in_condition(child, out, seen)
    elif "any" in cond and isinstance(cond["any"], list):
        for child in cond["any"]:
            collect_facts_in_condition(child, out, seen)
    elif "not" in cond and isinstance(cond["not"], dict):
        collect_facts_in_condition(cond["not"], out, seen)


def build_compiled_ruleset(
    version: str,
    default_decision: str,
    default_reason: str,
    rules: list[CompiledRule],
) -> CompiledRuleset:
    sorted_rules = sorted(rules, key=lambda r: (r.priority, r.id))
    facts_list: list[str] = []
    seen: set[str] = set()
    for r in sorted_rules:
        if r.enabled:
            collect_facts_in_condition(r.when, facts_list, seen)
    return CompiledRuleset(
        version=version,
        default_decision=default_decision,
        default_reason=default_reason,
        rules=sorted_rules,
        enabled_graded_facts=facts_list,
    )


def _is_number(v: Any) -> bool:
    return type(v) in (int, float)


def _strict_equal(a: Any, b: Any) -> bool:
    """Strict JSON equality: booleans are NOT numbers."""
    if type(a) is bool or type(b) is bool:
        return type(a) is type(b) and a == b
    if _is_number(a) and _is_number(b):
        return a == b
    return type(a) is type(b) and a == b


def _eval_leaf(fact_name: str, op: str, value: Any, event: dict, computed_facts: dict[str, Any]) -> bool:
    if fact_name.startswith("event."):
        fact_val = get_event_field(event, fact_name)
    elif fact_name in computed_facts:
        fact_val = computed_facts[fact_name]
    else:
        fact_val = None

    if op == "is_missing":
        return fact_val is None

    # Every operator except is_missing is False when fact is missing/null
    if fact_val is None:
        return False

    if op == "eq":
        if type(fact_val) is bool or type(value) is bool:
            return type(fact_val) is type(value) and fact_val == value
        if _is_number(fact_val) and _is_number(value):
            return fact_val == value
        if type(fact_val) is not type(value):
            return False
        return fact_val == value

    if op == "neq":
        # Type mismatch -> False (Rule Language §1.4!)
        if type(fact_val) is bool or type(value) is bool:
            if type(fact_val) is not type(value):
                return False
            return fact_val != value
        if _is_number(fact_val) and _is_number(value):
            return fact_val != value
        if type(fact_val) is not type(value):
            return False
        return fact_val != value

    if op in ("gt", "gte", "lt", "lte"):
        if not _is_number(fact_val) or not _is_number(value):
            return False
        if op == "gt":
            return fact_val > value
        if op == "gte":
            return fact_val >= value
        if op == "lt":
            return fact_val < value
        return fact_val <= value

    if op == "in":
        if not isinstance(value, list):
            return False
        return any(_strict_equal(fact_val, elem) for elem in value)

    if op == "not_in":
        if not isinstance(value, list):
            return False
        return not any(_strict_equal(fact_val, elem) for elem in value)

    if op == "contains_any":
        if type(fact_val) is not str or not isinstance(value, list):
            return False
        norm_fact = unicodedata.normalize("NFC", fact_val).lower()
        for elem in value:
            if type(elem) is str:
                norm_elem = unicodedata.normalize("NFC", elem).lower()
                if norm_elem in norm_fact:
                    return True
        return False

    return False


def eval_condition(cond: dict, event: dict, computed_facts: dict[str, Any]) -> bool:
    if not isinstance(cond, dict):
        return False
    if "fact" in cond:
        return _eval_leaf(cond["fact"], cond.get("op", ""), cond.get("value"), event, computed_facts)
    if "all" in cond:
        children = cond["all"]
        return isinstance(children, list) and all(eval_condition(c, event, computed_facts) for c in children)
    if "any" in cond:
        children = cond["any"]
        return isinstance(children, list) and any(eval_condition(c, event, computed_facts) for c in children)
    if "not" in cond:
        child = cond["not"]
        return isinstance(child, dict) and (not eval_condition(child, event, computed_facts))
    return False


def evaluate_ruleset(
    ruleset: CompiledRuleset,
    event: dict,
    ts_dt,
    available_balance: int,
    confirmed_fraud_payees: set[str],
    history: list,
) -> tuple[str, list[str], list[str], bool, dict[str, Any]]:
    """
    Returns (decision, reason_codes, matched_rules, should_freeze, facts_dict).
    """
    computed_facts = compute_facts_for_event(
        ruleset.enabled_graded_facts,
        event,
        ts_dt,
        available_balance,
        confirmed_fraud_payees,
        history,
    )

    matched: list[CompiledRule] = []
    for rule in ruleset.rules:
        if not rule.enabled:
            continue
        if eval_condition(rule.when, event, computed_facts):
            matched.append(rule)
            if rule.stop:
                break

    if not matched:
        return (
            ruleset.default_decision,
            [ruleset.default_reason],
            [],
            False,
            computed_facts,
        )

    matched_ids = [r.id for r in matched]
    best_decision = max(matched, key=lambda r: _SEVERITY[r.decision]).decision

    reasons: list[str] = []
    for r in matched:
        if r.decision == best_decision and r.reason != "NONE" and r.reason not in reasons:
            reasons.append(r.reason)
    if not reasons:
        reasons = ["NONE"]

    should_freeze = (
        best_decision == "DECLINE"
        and any(r.decision == "DECLINE" and r.freeze for r in matched)
    )

    return best_decision, reasons, matched_ids, should_freeze, computed_facts
