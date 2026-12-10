"""Exact computation of built-in facts and history features (Rule Language §1.5, §1.6, §2)."""

from __future__ import annotations

from datetime import date, datetime, timedelta
from typing import Any, Optional

from keywords import BUILTIN_FACTS, FEATURE_SPECS, FeatureSpec, MONEY_OUT_TYPES

_MISSING = object()


def get_nested(obj: dict, path: str) -> Any:
    """Resolve dotted path inside event dict (without leading 'event.'). Returns _MISSING if absent or None."""
    cur: Any = obj
    for part in path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return _MISSING
        cur = cur[part]
    if cur is None:
        return _MISSING
    return cur


def get_event_field(event: dict, keyword: str) -> Any:
    """Resolve 'event.<path>' keyword. Returns None if missing or null (empty string '' is present!)."""
    if not keyword.startswith("event."):
        return None
    val = get_nested(event, keyword[6:])
    return None if val is _MISSING else val


def _typed_key(val: Any) -> tuple[type, Any]:
    """Strict JSON type-tagged key so bool/int/str never collide in sets or equality checks."""
    return (type(val), val)


def compute_builtin_fact(
    name: str,
    event: dict,
    ts_dt: datetime,
    available_balance: Optional[int],
    confirmed_fraud_payees: set[str],
    history: list[tuple[dict, datetime]],
) -> Any:
    ev_type = event.get("type")
    is_money_out = ev_type in MONEY_OUT_TYPES

    if name == "account.balance":
        return available_balance if is_money_out else None

    if name == "txn.hour":
        return ts_dt.hour if is_money_out else None

    if name == "txn.geo_is_home":
        if not is_money_out:
            return None
        geo = event.get("geo")
        if geo is None:
            return None
        home_geo = get_nested(event, "customer.home_geo")
        if home_geo is _MISSING:
            return None
        return geo == home_geo

    if name == "txn.amount_pct_of_monthly_avg":
        if not is_money_out:
            return None
        amount = event.get("amount")
        avg = get_nested(event, "customer.avg_monthly_out")
        if type(amount) is not int or type(avg) is not int:
            return None
        return (amount * 100) // max(1, avg)

    if ev_type != "TRANSFER":
        return None

    cp = event.get("counterparty")
    if not isinstance(cp, dict):
        return None

    if name == "counterparty.is_new":
        return cp.get("first_seen") is None

    if name == "counterparty.first_seen_days":
        fs = cp.get("first_seen")
        if fs is None:
            return None
        fs_date = date.fromisoformat(fs)
        return (ts_dt.date() - fs_date).days

    if name == "counterparty.confirmed_fraud":
        cp_acc = cp.get("account_id")
        return cp_acc in confirmed_fraud_payees

    if name == "counterparty.mins_since_beneficiary_add":
        cust_id = get_nested(event, "customer.id")
        cp_acc = cp.get("account_id")
        if cust_id is _MISSING or not isinstance(cp_acc, str):
            return None
        for past_ev, past_ts in reversed(history):
            if past_ev.get("type") != "BENEFICIARY_ADD":
                continue
            if get_nested(past_ev, "customer.id") != cust_id:
                continue
            if get_nested(past_ev, "beneficiary.account_id") == cp_acc:
                diff_secs = int((ts_dt - past_ts).total_seconds())
                return diff_secs // 60
        return None

    return None


def compute_feature(
    spec: FeatureSpec,
    event: dict,
    ts_dt: datetime,
    history: list[tuple[dict, datetime]],
) -> Any:
    cur_key = get_nested(event, spec.key_path)
    if cur_key is _MISSING:
        return None
    cur_key_typed = _typed_key(cur_key)

    window_start: Optional[datetime] = None
    if spec.window_mins is not None:
        window_start = ts_dt - timedelta(minutes=spec.window_mins)

    def _matches(ev: dict, ev_ts: datetime) -> bool:
        if ev.get("type") not in spec.event_types:
            return False
        if window_start is not None and not (window_start <= ev_ts <= ts_dt):
            return False
        k = get_nested(ev, spec.key_path)
        if k is _MISSING or _typed_key(k) != cur_key_typed:
            return False
        if spec.filter_fn is not None and not spec.filter_fn(ev):
            return False
        return True

    if spec.kind == "latest_field":
        assert spec.value_path is not None
        for past_ev, past_ts in reversed(history):
            if _matches(past_ev, past_ts):
                val = get_nested(past_ev, spec.value_path)
                return None if val is _MISSING else val
        return None

    if spec.kind == "mins_since":
        for past_ev, past_ts in reversed(history):
            if _matches(past_ev, past_ts):
                diff_secs = int((ts_dt - past_ts).total_seconds())
                return diff_secs // 60
        return None

    # Candidates: history (+ current event if include_current)
    candidates: list[tuple[dict, datetime]] = [
        (ev, ev_ts) for ev, ev_ts in history if _matches(ev, ev_ts)
    ]
    if spec.include_current and _matches(event, ts_dt):
        candidates.append((event, ts_dt))

    if spec.kind == "count":
        return len(candidates)

    if spec.kind == "sum":
        assert spec.value_path is not None
        total = 0
        for ev, _ in candidates:
            val = get_nested(ev, spec.value_path)
            if type(val) is int:
                total += val
        return total

    if spec.kind == "max":
        assert spec.value_path is not None
        best: Optional[int] = None
        for ev, _ in candidates:
            val = get_nested(ev, spec.value_path)
            if type(val) is int:
                if best is None or val > best:
                    best = val
        return best

    if spec.kind == "distinct":
        assert spec.value_path is not None
        seen: set[tuple[type, Any]] = set()
        for ev, _ in candidates:
            val = get_nested(ev, spec.value_path)
            if val is not _MISSING:
                seen.add(_typed_key(val))
        return len(seen)

    return None


def compute_facts_for_event(
    fact_names: list[str],
    event: dict,
    ts_dt: datetime,
    available_balance: Optional[int],
    confirmed_fraud_payees: set[str],
    history: list[tuple[dict, datetime]],
) -> dict[str, Any]:
    """Compute all requested built-in facts and features for an event reaching step 4."""
    result: dict[str, Any] = {}
    for name in fact_names:
        if name in BUILTIN_FACTS:
            result[name] = compute_builtin_fact(
                name, event, ts_dt, available_balance, confirmed_fraud_payees, history
            )
        elif name in FEATURE_SPECS:
            result[name] = compute_feature(FEATURE_SPECS[name], event, ts_dt, history)
        # Names not in keyword table are omitted (Rule Language §8.2: leave them out or null)
    return result
