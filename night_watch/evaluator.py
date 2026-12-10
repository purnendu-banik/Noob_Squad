"""Rule AST evaluator implementing Night Watch Rule Language §1.3–§1.4."""

from __future__ import annotations

import unicodedata
from typing import Any

from .features import compute_fact

_DECISION_RANK: dict[str, int] = {"APPROVE": 0, "HOLD": 1, "DECLINE": 2}


def _is_strict_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _same_json_type_eq(a: Any, b: Any) -> bool:
    """Strict JSON scalar equality where bool is never int and strings are exact."""
    if a is None or b is None:
        return False
    if isinstance(a, bool) or isinstance(b, bool):
        return isinstance(a, bool) and isinstance(b, bool) and a == b
    if isinstance(a, int) or isinstance(b, int):
        return _is_strict_int(a) and _is_strict_int(b) and a == b
    if isinstance(a, str) or isinstance(b, str):
        return isinstance(a, str) and isinstance(b, str) and a == b
    return False


def _same_json_type_neq(a: Any, b: Any) -> bool:
    """Strict JSON scalar inequality; type mismatch returns False per Rule Language §1.4."""
    if a is None or b is None:
        return False
    if isinstance(a, bool) or isinstance(b, bool):
        return isinstance(a, bool) and isinstance(b, bool) and a != b
    if isinstance(a, int) or isinstance(b, int):
        return _is_strict_int(a) and _is_strict_int(b) and a != b
    if isinstance(a, str) or isinstance(b, str):
        return isinstance(a, str) and isinstance(b, str) and a != b
    return False


def _nfc_lower(text: str) -> str:
    return unicodedata.normalize("NFC", text).lower()


def _eval_leaf(
    leaf: dict[str, Any],
    facts: dict[str, Any],
    extra_cache: dict[str, Any],
    event: dict[str, Any],
    history: list[dict[str, Any]],
    available_balance_before: int,
    confirmed_fraud_payees: set[str],
) -> bool:
    fact_name: str = leaf["fact"]
    op: str = leaf["op"]
    expected: Any = leaf.get("value")

    if fact_name in facts:
        fval = facts[fact_name]
    elif fact_name.startswith("__undefined__."):
        fval = None
    elif fact_name in extra_cache:
        fval = extra_cache[fact_name]
    else:
        fval = compute_fact(
            fact_name,
            event,
            history,
            available_balance_before,
            confirmed_fraud_payees,
        )
        extra_cache[fact_name] = fval

    if op == "is_missing":
        return fval is None

    # Every operator except is_missing evaluates to False when the fact is missing/null.
    if fval is None:
        return False

    if op == "eq":
        return _same_json_type_eq(fval, expected)

    if op == "neq":
        return _same_json_type_neq(fval, expected)

    if op in ("gt", "gte", "lt", "lte"):
        if not (_is_strict_int(fval) and _is_strict_int(expected)):
            return False
        if op == "gt":
            return fval > expected
        if op == "gte":
            return fval >= expected
        if op == "lt":
            return fval < expected
        return fval <= expected

    if op == "in":
        if not isinstance(expected, list):
            return False
        return any(_same_json_type_eq(fval, elem) for elem in expected)

    if op == "not_in":
        if not isinstance(expected, list):
            return False
        return not any(_same_json_type_eq(fval, elem) for elem in expected)

    if op == "contains_any":
        if not isinstance(fval, str) or not isinstance(expected, list):
            return False
        norm_fact = _nfc_lower(fval)
        for elem in expected:
            if isinstance(elem, str) and _nfc_lower(elem) in norm_fact:
                return True
        return False

    return False


def _eval_condition(
    node: dict[str, Any],
    facts: dict[str, Any],
    extra_cache: dict[str, Any],
    event: dict[str, Any],
    history: list[dict[str, Any]],
    available_balance_before: int,
    confirmed_fraud_payees: set[str],
) -> bool:
    if "all" in node:
        return all(
            _eval_condition(
                child,
                facts,
                extra_cache,
                event,
                history,
                available_balance_before,
                confirmed_fraud_payees,
            )
            for child in node["all"]
        )
    if "any" in node:
        return any(
            _eval_condition(
                child,
                facts,
                extra_cache,
                event,
                history,
                available_balance_before,
                confirmed_fraud_payees,
            )
            for child in node["any"]
        )
    if "not" in node:
        return not _eval_condition(
            node["not"],
            facts,
            extra_cache,
            event,
            history,
            available_balance_before,
            confirmed_fraud_payees,
        )
    return _eval_leaf(
        node,
        facts,
        extra_cache,
        event,
        history,
        available_balance_before,
        confirmed_fraud_payees,
    )


def evaluate_compiled_ruleset(
    compiled_ruleset: dict[str, Any],
    event: dict[str, Any],
    history: list[dict[str, Any]],
    available_balance_before: int,
    confirmed_fraud_payees: set[str],
) -> dict[str, Any]:
    """Evaluate a compiled ruleset against the current event and night state."""
    enabled_fact_keywords: list[str] = compiled_ruleset.get("enabled_fact_keywords", [])
    facts: dict[str, Any] = {
        kw: compute_fact(
            kw,
            event,
            history,
            available_balance_before,
            confirmed_fraud_payees,
        )
        for kw in enabled_fact_keywords
    }
    extra_cache: dict[str, Any] = {}

    matched: list[dict[str, Any]] = []
    for rule in compiled_ruleset.get("rules", []):
        if not rule.get("enabled", False):
            continue
        if _eval_condition(
            rule["when"],
            facts,
            extra_cache,
            event,
            history,
            available_balance_before,
            confirmed_fraud_payees,
        ):
            matched.append(rule)
            if rule.get("stop", False):
                break

    if not matched:
        default_cfg = compiled_ruleset.get("default", {"decision": "APPROVE", "reason": "NONE"})
        default_reason = default_cfg.get("reason", "NONE")
        return {
            "decision": default_cfg.get("decision", "APPROVE"),
            "reason_codes": [default_reason] if default_reason else ["NONE"],
            "matched_rules": [],
            "any_decline_freeze": False,
            "facts": facts,
        }

    decision = max(
        (r["then"]["decision"] for r in matched),
        key=lambda d: _DECISION_RANK.get(d, -1),
    )
    matched_rules = [r["id"] for r in matched]
    reasons: list[str] = []
    for r in matched:
        if r["then"]["decision"] == decision:
            reason = r["then"]["reason"]
            if reason != "NONE" and reason not in reasons:
                reasons.append(reason)
    reason_codes = reasons if reasons else ["NONE"]
    any_decline_freeze = any(
        bool(r["then"].get("freeze", False))
        for r in matched
        if r["then"]["decision"] == "DECLINE"
    )

    return {
        "decision": decision,
        "reason_codes": reason_codes,
        "matched_rules": matched_rules,
        "any_decline_freeze": any_decline_freeze,
        "facts": facts,
    }
