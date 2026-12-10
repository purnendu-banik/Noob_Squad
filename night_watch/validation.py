"""Strict JSON parsing and request schema validation for Night Watch events."""

from __future__ import annotations

import json
import re
from datetime import date, datetime
from typing import Any

MONEY_IN_TYPES: frozenset[str] = frozenset({"SALARY_CREDIT", "REMITTANCE_IN"})
MONEY_OUT_TYPES: frozenset[str] = frozenset(
    {"TRANSFER", "MFS_CASHOUT", "CARD_TXN", "BILL_PAY"}
)
MONEY_TYPES: frozenset[str] = MONEY_IN_TYPES | MONEY_OUT_TYPES

VALID_EVENT_TYPES: frozenset[str] = frozenset(
    {
        "SESSION_START",
        "SESSION_END",
        "RULES_UPDATE",
        "LOGIN",
        "DEVICE_CHANGE",
        "SIM_SWAP",
        "PASSWORD_RESET",
        "BENEFICIARY_ADD",
        "TRANSFER",
        "MFS_CASHOUT",
        "CARD_TXN",
        "BILL_PAY",
        "SALARY_CREDIT",
        "REMITTANCE_IN",
        "ANALYST_VERDICT",
    }
)

_RAILS: frozenset[str] = frozenset({"NPSB", "BEFTN", "RTGS", "INTERNAL"})
_ENTRY_MODES: frozenset[str] = frozenset({"ONLINE", "POS"})
_VERDICTS: frozenset[str] = frozenset({"FRAUD", "LEGIT"})
_SEGMENTS: frozenset[str] = frozenset(
    {"STUDENT", "SALARIED", "BUSINESS", "ELDERLY", "EXPAT_FAMILY", "GENERAL"}
)
_AGE_BANDS: frozenset[str] = frozenset({"18-25", "26-35", "36-45", "46-59", "60+"})
_RULE_DECISIONS: frozenset[str] = frozenset({"APPROVE", "HOLD", "DECLINE"})

_TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\+06:00$")
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

_CUSTOMER_EVENTS: frozenset[str] = frozenset(
    {
        "BENEFICIARY_ADD",
        "BILL_PAY",
        "CARD_TXN",
        "DEVICE_CHANGE",
        "LOGIN",
        "MFS_CASHOUT",
        "PASSWORD_RESET",
        "REMITTANCE_IN",
        "SALARY_CREDIT",
        "SIM_SWAP",
        "TRANSFER",
    }
)


def _reject_constant(value: str) -> Any:
    raise ValueError(f"Invalid JSON constant: {value}")


def parse_raw_json(raw_bytes: bytes) -> tuple[dict | None, str | None]:
    """Decode UTF-8 JSON object while rejecting NaN/Infinity and non-dict roots."""
    try:
        text = raw_bytes.decode("utf-8")
        obj = json.loads(text, parse_constant=_reject_constant)
    except (UnicodeDecodeError, ValueError, json.JSONDecodeError, RecursionError):
        return None, "MALFORMED_JSON"
    if not isinstance(obj, dict):
        return None, "MALFORMED_JSON"
    return obj, None


def _is_strict_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _parse_ts(val: Any) -> datetime | None:
    if not isinstance(val, str) or not _TS_RE.match(val):
        return None
    try:
        return datetime.fromisoformat(val)
    except ValueError:
        return None


def _is_valid_date(val: Any) -> bool:
    if not isinstance(val, str) or not _DATE_RE.match(val):
        return False
    try:
        date.fromisoformat(val)
        return True
    except ValueError:
        return False


def _check_required(obj: dict, keys: tuple[str, ...]) -> str | None:
    for key in keys:
        if key not in obj or obj[key] is None:
            return "MISSING_FIELD"
    return None


def _validate_customer(customer: Any) -> str | None:
    if not isinstance(customer, dict):
        return "INVALID_FIELD"
    err = _check_required(
        customer,
        (
            "id",
            "segment",
            "age_band",
            "account_age_days",
            "last_active_days",
            "avg_monthly_out",
            "home_geo",
        ),
    )
    if err:
        return err
    if not isinstance(customer["id"], str) or not isinstance(customer["home_geo"], str):
        return "INVALID_FIELD"
    if customer["segment"] not in _SEGMENTS:
        return "INVALID_FIELD"
    if customer["age_band"] not in _AGE_BANDS:
        return "INVALID_FIELD"
    for int_field in ("account_age_days", "last_active_days", "avg_monthly_out"):
        if not _is_strict_int(customer[int_field]) or customer[int_field] < 0:
            return "INVALID_FIELD"
    return None


def _validate_rules(rules: Any) -> str | None:
    if not isinstance(rules, dict):
        return "INVALID_FIELD"
    err = _check_required(rules, ("version", "default", "rules"))
    if err:
        return err
    if not isinstance(rules["version"], str):
        return "INVALID_FIELD"
    default = rules["default"]
    if not isinstance(default, dict):
        return "INVALID_FIELD"
    err = _check_required(default, ("decision", "reason"))
    if err:
        return err
    if default["decision"] not in _RULE_DECISIONS or not isinstance(
        default["reason"], str
    ):
        return "INVALID_FIELD"
    rule_list = rules["rules"]
    if not isinstance(rule_list, list):
        return "INVALID_FIELD"
    for item in rule_list:
        if not isinstance(item, dict):
            return "INVALID_FIELD"
        err = _check_required(item, ("id", "priority", "enabled", "text"))
        if err:
            return err
        if (
            not isinstance(item["id"], str)
            or not _is_strict_int(item["priority"])
            or not isinstance(item["enabled"], bool)
            or not isinstance(item["text"], str)
        ):
            return "INVALID_FIELD"
    return None


def _validate_config(config: Any) -> str | None:
    if not isinstance(config, dict):
        return "INVALID_FIELD"
    err = _check_required(
        config,
        (
            "night_start",
            "night_end",
            "hold_capacity_per_hour",
            "gap_timeout_ms",
            "accounts",
            "rules",
        ),
    )
    if err:
        return err
    if _parse_ts(config["night_start"]) is None or _parse_ts(config["night_end"]) is None:
        return "INVALID_FIELD"
    if (
        not _is_strict_int(config["hold_capacity_per_hour"])
        or config["hold_capacity_per_hour"] < 0
    ):
        return "INVALID_FIELD"
    if not _is_strict_int(config["gap_timeout_ms"]) or config["gap_timeout_ms"] < 0:
        return "INVALID_FIELD"
    accounts = config["accounts"]
    if not isinstance(accounts, list):
        return "INVALID_FIELD"
    for acct in accounts:
        if not isinstance(acct, dict):
            return "INVALID_FIELD"
        err = _check_required(acct, ("account_id", "customer_id", "balance"))
        if err:
            return err
        if (
            not isinstance(acct["account_id"], str)
            or not isinstance(acct["customer_id"], str)
            or not _is_strict_int(acct["balance"])
            or acct["balance"] < 0
        ):
            return "INVALID_FIELD"
    return _validate_rules(config["rules"])


def _validate_counterparty(cp: Any) -> str | None:
    if not isinstance(cp, dict):
        return "INVALID_FIELD"
    err = _check_required(cp, ("account_id", "bank", "name"))
    if err:
        return err
    if "first_seen" not in cp:
        return "MISSING_FIELD"
    if (
        not isinstance(cp["account_id"], str)
        or not isinstance(cp["bank"], str)
        or not isinstance(cp["name"], str)
    ):
        return "INVALID_FIELD"
    first_seen = cp["first_seen"]
    if first_seen is not None and not _is_valid_date(first_seen):
        return "INVALID_FIELD"
    return None


def _validate_merchant(merchant: Any) -> str | None:
    if not isinstance(merchant, dict):
        return "INVALID_FIELD"
    err = _check_required(merchant, ("id", "category", "country"))
    if err:
        return err
    if (
        not isinstance(merchant["id"], str)
        or not isinstance(merchant["category"], str)
        or not isinstance(merchant["country"], str)
    ):
        return "INVALID_FIELD"
    return None


def _validate_beneficiary(beneficiary: Any) -> str | None:
    if not isinstance(beneficiary, dict):
        return "INVALID_FIELD"
    err = _check_required(beneficiary, ("account_id", "bank", "name"))
    if err:
        return err
    if (
        not isinstance(beneficiary["account_id"], str)
        or not isinstance(beneficiary["bank"], str)
        or not isinstance(beneficiary["name"], str)
    ):
        return "INVALID_FIELD"
    return None


def _validate_type_fields(event: dict, event_type: str) -> str | None:
    if event_type == "SESSION_START":
        if "config" not in event or event["config"] is None:
            return "MISSING_FIELD"
        return _validate_config(event["config"])

    if event_type == "SESSION_END":
        return None

    if event_type == "RULES_UPDATE":
        if "rules" not in event or event["rules"] is None:
            return "MISSING_FIELD"
        return _validate_rules(event["rules"])

    if event_type == "ANALYST_VERDICT":
        err = _check_required(event, ("ref_seq", "verdict"))
        if err:
            return err
        if not _is_strict_int(event["ref_seq"]) or event["ref_seq"] < 1:
            return "INVALID_FIELD"
        if event["verdict"] not in _VERDICTS:
            return "INVALID_FIELD"
        return None

    if event_type in _CUSTOMER_EVENTS:
        if "customer" not in event or event["customer"] is None:
            return "MISSING_FIELD"
        err = _validate_customer(event["customer"])
        if err:
            return err

    if event_type in MONEY_TYPES:
        err = _check_required(event, ("account_id", "amount"))
        if err:
            return err
        if not isinstance(event["account_id"], str):
            return "INVALID_FIELD"
        if not _is_strict_int(event["amount"]) or event["amount"] <= 0:
            return "INVALID_FIELD"

    if event_type == "SIM_SWAP":
        return None

    if event_type == "LOGIN":
        err = _check_required(event, ("device_id", "geo", "success"))
        if err:
            return err
        if (
            not isinstance(event["device_id"], str)
            or not isinstance(event["geo"], str)
            or not isinstance(event["success"], bool)
        ):
            return "INVALID_FIELD"
        return None

    if event_type == "DEVICE_CHANGE":
        err = _check_required(event, ("old_device_id", "new_device_id"))
        if err:
            return err
        if not isinstance(event["old_device_id"], str) or not isinstance(
            event["new_device_id"], str
        ):
            return "INVALID_FIELD"
        return None

    if event_type == "PASSWORD_RESET":
        err = _check_required(event, ("device_id", "method"))
        if err:
            return err
        if not isinstance(event["device_id"], str) or not isinstance(
            event["method"], str
        ):
            return "INVALID_FIELD"
        return None

    if event_type == "BENEFICIARY_ADD":
        if "beneficiary" not in event or event["beneficiary"] is None:
            return "MISSING_FIELD"
        return _validate_beneficiary(event["beneficiary"])

    if event_type == "SALARY_CREDIT":
        if "source" not in event or event["source"] is None:
            return "MISSING_FIELD"
        if not isinstance(event["source"], str):
            return "INVALID_FIELD"
        return None

    if event_type == "REMITTANCE_IN":
        if "source_country" not in event or event["source_country"] is None:
            return "MISSING_FIELD"
        if not isinstance(event["source_country"], str):
            return "INVALID_FIELD"
        return None

    if event_type == "BILL_PAY":
        if "biller_category" not in event or event["biller_category"] is None:
            return "MISSING_FIELD"
        if not isinstance(event["biller_category"], str):
            return "INVALID_FIELD"
        return None

    if event_type == "CARD_TXN":
        err = _check_required(event, ("card_id", "merchant", "entry_mode"))
        if err:
            return err
        if not isinstance(event["card_id"], str):
            return "INVALID_FIELD"
        if event["entry_mode"] not in _ENTRY_MODES:
            return "INVALID_FIELD"
        return _validate_merchant(event["merchant"])

    if event_type == "MFS_CASHOUT":
        err = _check_required(event, ("agent_id", "geo"))
        if err:
            return err
        if not isinstance(event["agent_id"], str) or not isinstance(event["geo"], str):
            return "INVALID_FIELD"
        memo = event.get("memo")
        if memo is not None and not isinstance(memo, str):
            return "INVALID_FIELD"
        return None

    if event_type == "TRANSFER":
        err = _check_required(event, ("rail", "device_id", "geo", "counterparty"))
        if err:
            return err
        if event["rail"] not in _RAILS:
            return "INVALID_FIELD"
        if not isinstance(event["device_id"], str) or not isinstance(event["geo"], str):
            return "INVALID_FIELD"
        memo = event.get("memo")
        if memo is not None and not isinstance(memo, str):
            return "INVALID_FIELD"
        return _validate_counterparty(event["counterparty"])

    return "UNKNOWN_TYPE"


def validate_event(
    event: dict, session_exists: bool, session_accounts: set[str] | None
) -> str | None:
    """Validate an event dict against Night Watch request schema and session state."""
    if "type" not in event or event["type"] is None:
        return "MISSING_FIELD"
    event_type = event["type"]
    if not isinstance(event_type, str):
        return "INVALID_FIELD"

    err = _check_required(event, ("session_id", "seq", "ts", "received_at"))
    if err:
        return err

    if event_type not in VALID_EVENT_TYPES:
        return "UNKNOWN_TYPE"

    session_id = event["session_id"]
    if not isinstance(session_id, str) or len(session_id) == 0:
        return "INVALID_FIELD"

    seq = event["seq"]
    if not _is_strict_int(seq) or seq < 1:
        return "INVALID_FIELD"
    if event_type == "SESSION_START" and seq != 1:
        return "INVALID_FIELD"

    dt_ts = _parse_ts(event["ts"])
    dt_recv = _parse_ts(event["received_at"])
    if dt_ts is None or dt_recv is None or dt_recv < dt_ts:
        return "INVALID_FIELD"

    err = _validate_type_fields(event, event_type)
    if err:
        return err

    if event_type != "SESSION_START" and not session_exists:
        return "UNKNOWN_SESSION"

    if event_type in MONEY_TYPES and session_accounts is not None:
        if event["account_id"] not in session_accounts:
            return "UNKNOWN_ACCOUNT"
        if (
            event_type == "TRANSFER"
            and event["rail"] == "INTERNAL"
            and event["counterparty"]["account_id"] not in session_accounts
        ):
            return "UNKNOWN_ACCOUNT"

    return None
