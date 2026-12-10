"""Strict request validation matching Problem Statement §7 & §8.4."""

from __future__ import annotations

import re
from datetime import date, datetime
from typing import Any

from keywords import (
    AGE_BANDS,
    ENTRY_MODES,
    EVENT_TYPES,
    RAILS,
    SEGMENTS,
    VERDICTS,
)

TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\+06:00$")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


class ValidationError(Exception):
    def __init__(self, status: int, code: str) -> None:
        self.status = status
        self.code = code
        super().__init__(code)


def _is_int(v: Any) -> bool:
    return type(v) is int


def _is_bool(v: Any) -> bool:
    return type(v) is bool


def _is_str(v: Any) -> bool:
    return type(v) is str


def parse_ts(value: Any) -> datetime:
    if not _is_str(value) or not TS_RE.match(value):
        raise ValidationError(400, "INVALID_FIELD")
    try:
        return datetime.fromisoformat(value)
    except ValueError as exc:
        raise ValidationError(400, "INVALID_FIELD") from exc


def _require_key(obj: dict, key: str, allow_null: bool = False) -> Any:
    if key not in obj:
        raise ValidationError(400, "MISSING_FIELD")
    val = obj[key]
    if val is None and not allow_null:
        raise ValidationError(400, "MISSING_FIELD")
    return val


def _require_str(obj: dict, key: str) -> str:
    val = _require_key(obj, key)
    if not _is_str(val):
        raise ValidationError(400, "INVALID_FIELD")
    return val


def _require_pos_int(obj: dict, key: str) -> int:
    val = _require_key(obj, key)
    if not _is_int(val) or val <= 0:
        raise ValidationError(400, "INVALID_FIELD")
    return val


def _require_nonneg_int(obj: dict, key: str) -> int:
    val = _require_key(obj, key)
    if not _is_int(val) or val < 0:
        raise ValidationError(400, "INVALID_FIELD")
    return val


def _validate_customer(obj: dict) -> None:
    cust = _require_key(obj, "customer")
    if not isinstance(cust, dict):
        raise ValidationError(400, "INVALID_FIELD")
    _require_str(cust, "id")
    seg = _require_str(cust, "segment")
    if seg not in SEGMENTS:
        raise ValidationError(400, "INVALID_FIELD")
    age = _require_str(cust, "age_band")
    if age not in AGE_BANDS:
        raise ValidationError(400, "INVALID_FIELD")
    _require_nonneg_int(cust, "account_age_days")
    _require_nonneg_int(cust, "last_active_days")
    _require_nonneg_int(cust, "avg_monthly_out")
    _require_str(cust, "home_geo")


def _validate_memo(obj: dict) -> None:
    if "memo" in obj and obj["memo"] is not None and not _is_str(obj["memo"]):
        raise ValidationError(400, "INVALID_FIELD")


def _validate_counterparty(obj: dict) -> None:
    cp = _require_key(obj, "counterparty")
    if not isinstance(cp, dict):
        raise ValidationError(400, "INVALID_FIELD")
    _require_str(cp, "account_id")
    _require_str(cp, "bank")
    _require_str(cp, "name")
    fs = _require_key(cp, "first_seen", allow_null=True)
    if fs is not None:
        if not _is_str(fs) or not DATE_RE.match(fs):
            raise ValidationError(400, "INVALID_FIELD")
        try:
            date.fromisoformat(fs)
        except ValueError as exc:
            raise ValidationError(400, "INVALID_FIELD") from exc


def _validate_beneficiary(obj: dict) -> None:
    ben = _require_key(obj, "beneficiary")
    if not isinstance(ben, dict):
        raise ValidationError(400, "INVALID_FIELD")
    _require_str(ben, "account_id")
    _require_str(ben, "bank")
    _require_str(ben, "name")


def _validate_merchant(obj: dict) -> None:
    m = _require_key(obj, "merchant")
    if not isinstance(m, dict):
        raise ValidationError(400, "INVALID_FIELD")
    _require_str(m, "id")
    _require_str(m, "category")
    _require_str(m, "country")


def _validate_session_config(obj: dict) -> None:
    cfg = _require_key(obj, "config")
    if not isinstance(cfg, dict):
        raise ValidationError(400, "INVALID_FIELD")
    parse_ts(_require_key(cfg, "night_start"))
    parse_ts(_require_key(cfg, "night_end"))
    _require_nonneg_int(cfg, "hold_capacity_per_hour")
    _require_nonneg_int(cfg, "gap_timeout_ms")
    accounts = _require_key(cfg, "accounts")
    if not isinstance(accounts, list):
        raise ValidationError(400, "INVALID_FIELD")
    for acc in accounts:
        if not isinstance(acc, dict):
            raise ValidationError(400, "INVALID_FIELD")
        _require_str(acc, "account_id")
        _require_str(acc, "customer_id")
        bal = _require_key(acc, "balance")
        if not _is_int(bal):
            raise ValidationError(400, "INVALID_FIELD")
    rules = _require_key(cfg, "rules")
    if not isinstance(rules, dict):
        raise ValidationError(400, "INVALID_FIELD")


def validate_event(payload: Any) -> tuple[str, int, str, datetime]:
    """Validate envelope and type-specific fields. Returns (session_id, seq, ev_type, ts_dt)."""
    if not isinstance(payload, dict):
        raise ValidationError(400, "MALFORMED_JSON")

    session_id = _require_str(payload, "session_id")
    seq = _require_pos_int(payload, "seq")
    ev_type = _require_str(payload, "type")
    if ev_type not in EVENT_TYPES:
        raise ValidationError(400, "UNKNOWN_TYPE")

    ts_dt = parse_ts(_require_key(payload, "ts"))
    parse_ts(_require_key(payload, "received_at"))

    if ev_type == "SESSION_START":
        if seq != 1:
            raise ValidationError(400, "INVALID_FIELD")
        _validate_session_config(payload)
    elif ev_type == "SESSION_END":
        pass
    elif ev_type == "RULES_UPDATE":
        rules = _require_key(payload, "rules")
        if not isinstance(rules, dict):
            raise ValidationError(400, "INVALID_FIELD")
    elif ev_type == "ANALYST_VERDICT":
        _require_pos_int(payload, "ref_seq")
        verdict = _require_str(payload, "verdict")
        if verdict not in VERDICTS:
            raise ValidationError(400, "INVALID_FIELD")
    elif ev_type == "BENEFICIARY_ADD":
        _validate_customer(payload)
        _validate_beneficiary(payload)
    elif ev_type == "BILL_PAY":
        _validate_customer(payload)
        _require_str(payload, "account_id")
        _require_pos_int(payload, "amount")
        _require_str(payload, "biller_category")
    elif ev_type == "CARD_TXN":
        _validate_customer(payload)
        _require_str(payload, "account_id")
        _require_pos_int(payload, "amount")
        _require_str(payload, "card_id")
        _validate_merchant(payload)
        em = _require_str(payload, "entry_mode")
        if em not in ENTRY_MODES:
            raise ValidationError(400, "INVALID_FIELD")
    elif ev_type == "DEVICE_CHANGE":
        _validate_customer(payload)
        _require_str(payload, "old_device_id")
        _require_str(payload, "new_device_id")
    elif ev_type == "LOGIN":
        _validate_customer(payload)
        _require_str(payload, "device_id")
        _require_str(payload, "geo")
        suc = _require_key(payload, "success")
        if not _is_bool(suc):
            raise ValidationError(400, "INVALID_FIELD")
    elif ev_type == "MFS_CASHOUT":
        _validate_customer(payload)
        _require_str(payload, "account_id")
        _require_pos_int(payload, "amount")
        _require_str(payload, "agent_id")
        _require_str(payload, "geo")
        _validate_memo(payload)
    elif ev_type == "PASSWORD_RESET":
        _validate_customer(payload)
        _require_str(payload, "device_id")
        _require_str(payload, "method")
    elif ev_type == "REMITTANCE_IN":
        _validate_customer(payload)
        _require_str(payload, "account_id")
        _require_pos_int(payload, "amount")
        _require_str(payload, "source_country")
    elif ev_type == "SALARY_CREDIT":
        _validate_customer(payload)
        _require_str(payload, "account_id")
        _require_pos_int(payload, "amount")
        _require_str(payload, "source")
    elif ev_type == "SIM_SWAP":
        _validate_customer(payload)
    elif ev_type == "TRANSFER":
        _validate_customer(payload)
        _require_str(payload, "account_id")
        _require_pos_int(payload, "amount")
        rail = _require_str(payload, "rail")
        if rail not in RAILS:
            raise ValidationError(400, "INVALID_FIELD")
        _require_str(payload, "device_id")
        _require_str(payload, "geo")
        _validate_counterparty(payload)
        _validate_memo(payload)

    return session_id, seq, ev_type, ts_dt
