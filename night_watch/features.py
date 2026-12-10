"""Event field extraction, built-in fact calculation, and historical feature evaluation."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from functools import lru_cache
from typing import Any, Callable

from .validation import MONEY_OUT_TYPES, MONEY_TYPES

_DHAKA_TZ = timezone(timedelta(hours=6))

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

_GEO_EVENTS: frozenset[str] = frozenset({"TRANSFER", "MFS_CASHOUT", "LOGIN"})
_MONEY_OUT_GEO_EVENTS: frozenset[str] = frozenset({"TRANSFER", "MFS_CASHOUT"})
_DEVICE_EVENTS: frozenset[str] = frozenset({"TRANSFER", "LOGIN", "PASSWORD_RESET"})
_MEMO_EVENTS: frozenset[str] = frozenset({"TRANSFER", "MFS_CASHOUT"})


@lru_cache(maxsize=16384)
def parse_ts_epoch(ts: str) -> int:
    """Return integer UTC epoch seconds for an ISO-8601 timestamp."""
    return int(datetime.fromisoformat(ts).timestamp())


def _dhaka_dt(ts: str) -> datetime:
    return datetime.fromisoformat(ts).astimezone(_DHAKA_TZ)


def _is_strict_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _get_event_field(event: dict, field_path: str) -> Any:
    """Extract an event.<path> value strictly scoped to valid fields for event['type']."""
    etype = event.get("type")
    if field_path == "type":
        return etype
    if field_path == "amount":
        return event.get("amount") if etype in MONEY_TYPES else None
    if field_path == "account_id":
        return event.get("account_id") if etype in MONEY_TYPES else None
    if field_path.startswith("customer."):
        if etype not in _CUSTOMER_EVENTS:
            return None
        cust = event.get("customer")
        if not isinstance(cust, dict):
            return None
        sub = field_path[9:]
        if sub in (
            "id",
            "segment",
            "age_band",
            "account_age_days",
            "last_active_days",
            "avg_monthly_out",
            "home_geo",
        ):
            return cust.get(sub)
        return None
    if field_path == "geo":
        return event.get("geo") if etype in _GEO_EVENTS else None
    if field_path == "device_id":
        return event.get("device_id") if etype in _DEVICE_EVENTS else None
    if field_path == "rail":
        return event.get("rail") if etype == "TRANSFER" else None
    if field_path == "memo":
        return event.get("memo") if etype in _MEMO_EVENTS else None
    if field_path.startswith("counterparty."):
        if etype != "TRANSFER":
            return None
        cp = event.get("counterparty")
        if not isinstance(cp, dict):
            return None
        sub = field_path[13:]
        if sub in ("account_id", "bank", "name", "first_seen"):
            return cp.get(sub)
        return None
    if field_path == "agent_id":
        return event.get("agent_id") if etype == "MFS_CASHOUT" else None
    if field_path == "card_id":
        return event.get("card_id") if etype == "CARD_TXN" else None
    if field_path.startswith("merchant."):
        if etype != "CARD_TXN":
            return None
        merch = event.get("merchant")
        if not isinstance(merch, dict):
            return None
        sub = field_path[9:]
        if sub in ("id", "category", "country"):
            return merch.get(sub)
        return None
    if field_path == "entry_mode":
        return event.get("entry_mode") if etype == "CARD_TXN" else None
    if field_path == "biller_category":
        return event.get("biller_category") if etype == "BILL_PAY" else None
    if field_path == "source":
        return event.get("source") if etype == "SALARY_CREDIT" else None
    if field_path == "source_country":
        return event.get("source_country") if etype == "REMITTANCE_IN" else None
    if field_path == "success":
        return event.get("success") if etype == "LOGIN" else None
    if field_path == "old_device_id":
        return event.get("old_device_id") if etype == "DEVICE_CHANGE" else None
    if field_path == "new_device_id":
        return event.get("new_device_id") if etype == "DEVICE_CHANGE" else None
    if field_path == "method":
        return event.get("method") if etype == "PASSWORD_RESET" else None
    if field_path.startswith("beneficiary."):
        if etype != "BENEFICIARY_ADD":
            return None
        ben = event.get("beneficiary")
        if not isinstance(ben, dict):
            return None
        sub = field_path[12:]
        if sub in ("account_id", "bank", "name"):
            return ben.get(sub)
        return None
    if field_path == "ref_seq":
        return event.get("ref_seq") if etype == "ANALYST_VERDICT" else None
    if field_path == "verdict":
        return event.get("verdict") if etype == "ANALYST_VERDICT" else None
    return None


@dataclass(frozen=True)
class _FeatureSpec:
    event_types: frozenset[str]
    shared_key: str
    agg: str  # "count", "sum_amount", "max_amount", "distinct", "latest_field", "mins_since"
    window_mins: int | None = None
    include_current: bool = False
    target_field: str | None = None
    predicate: Callable[[dict], bool] | None = None


def _pred_amount_gte_10000(ev: dict) -> bool:
    amt = _get_event_field(ev, "amount")
    return _is_strict_int(amt) and amt >= 10000


def _pred_amount_lte_100(ev: dict) -> bool:
    amt = _get_event_field(ev, "amount")
    return _is_strict_int(amt) and amt <= 100


def _pred_login_fail(ev: dict) -> bool:
    return _get_event_field(ev, "success") is False


def _pred_login_success(ev: dict) -> bool:
    return _get_event_field(ev, "success") is True


def _pred_first_seen_missing(ev: dict) -> bool:
    return _get_event_field(ev, "counterparty.first_seen") is None


_FEATURE_SPECS: dict[str, _FeatureSpec] = {
    "f.agents_90m": _FeatureSpec(
        event_types=frozenset({"MFS_CASHOUT"}),
        shared_key="account_id",
        agg="distinct",
        window_mins=90,
        include_current=True,
        target_field="agent_id",
    ),
    "f.bills_20m": _FeatureSpec(
        event_types=frozenset({"BILL_PAY"}),
        shared_key="account_id",
        agg="count",
        window_mins=20,
    ),
    "f.card_30m": _FeatureSpec(
        event_types=frozenset({"CARD_TXN"}),
        shared_key="card_id",
        agg="count",
        window_mins=30,
    ),
    "f.card_cnt_5m": _FeatureSpec(
        event_types=frozenset({"CARD_TXN"}),
        shared_key="card_id",
        agg="count",
        window_mins=5,
    ),
    "f.card_count_10m": _FeatureSpec(
        event_types=frozenset({"CARD_TXN"}),
        shared_key="card_id",
        agg="count",
        window_mins=10,
    ),
    "f.card_max_120m": _FeatureSpec(
        event_types=frozenset({"CARD_TXN"}),
        shared_key="card_id",
        agg="max_amount",
        window_mins=120,
        include_current=True,
    ),
    "f.card_max_30m": _FeatureSpec(
        event_types=frozenset({"CARD_TXN"}),
        shared_key="card_id",
        agg="max_amount",
        window_mins=30,
    ),
    "f.card_txn_15m": _FeatureSpec(
        event_types=frozenset({"CARD_TXN"}),
        shared_key="card_id",
        agg="count",
        window_mins=15,
    ),
    "f.cash_count_60m": _FeatureSpec(
        event_types=frozenset({"MFS_CASHOUT"}),
        shared_key="customer.id",
        agg="count",
        window_mins=60,
    ),
    "f.cash_max_45m": _FeatureSpec(
        event_types=frozenset({"MFS_CASHOUT"}),
        shared_key="account_id",
        agg="max_amount",
        window_mins=45,
    ),
    "f.cashouts_10m": _FeatureSpec(
        event_types=frozenset({"MFS_CASHOUT"}),
        shared_key="account_id",
        agg="count",
        window_mins=10,
    ),
    "f.cp_senders_30m": _FeatureSpec(
        event_types=frozenset({"TRANSFER"}),
        shared_key="counterparty.account_id",
        agg="distinct",
        window_mins=30,
        include_current=True,
        target_field="account_id",
    ),
    "f.cust_amt_60m": _FeatureSpec(
        event_types=frozenset({"TRANSFER", "LOGIN"}),
        shared_key="customer.id",
        agg="sum_amount",
        window_mins=60,
    ),
    "f.dev_big_60m": _FeatureSpec(
        event_types=frozenset({"TRANSFER", "MFS_CASHOUT"}),
        shared_key="device_id",
        agg="count",
        window_mins=60,
        predicate=_pred_amount_gte_10000,
    ),
    "f.dev_fail_30m": _FeatureSpec(
        event_types=frozenset({"LOGIN"}),
        shared_key="device_id",
        agg="count",
        window_mins=30,
        predicate=_pred_login_fail,
    ),
    "f.dev_people_60m": _FeatureSpec(
        event_types=frozenset({"LOGIN", "TRANSFER"}),
        shared_key="device_id",
        agg="distinct",
        window_mins=60,
        target_field="customer.id",
    ),
    "f.devices_60m": _FeatureSpec(
        event_types=frozenset({"LOGIN"}),
        shared_key="customer.id",
        agg="distinct",
        window_mins=60,
        target_field="device_id",
    ),
    "f.failed_25m": _FeatureSpec(
        event_types=frozenset({"LOGIN"}),
        shared_key="customer.id",
        agg="count",
        window_mins=25,
        predicate=_pred_login_fail,
    ),
    "f.failed_logins_20m": _FeatureSpec(
        event_types=frozenset({"LOGIN"}),
        shared_key="customer.id",
        agg="count",
        window_mins=20,
        predicate=_pred_login_fail,
    ),
    "f.failed_logins_30m": _FeatureSpec(
        event_types=frozenset({"LOGIN"}),
        shared_key="customer.id",
        agg="count",
        window_mins=30,
        predicate=_pred_login_fail,
    ),
    "f.failed_logins_45m": _FeatureSpec(
        event_types=frozenset({"LOGIN"}),
        shared_key="customer.id",
        agg="count",
        window_mins=45,
        predicate=_pred_login_fail,
    ),
    "f.failed_logins_60m": _FeatureSpec(
        event_types=frozenset({"LOGIN"}),
        shared_key="customer.id",
        agg="count",
        window_mins=60,
        predicate=_pred_login_fail,
    ),
    "f.last_memo": _FeatureSpec(
        event_types=frozenset({"TRANSFER"}),
        shared_key="account_id",
        agg="latest_field",
        target_field="memo",
    ),
    "f.last_out_memo": _FeatureSpec(
        event_types=frozenset({"TRANSFER", "MFS_CASHOUT"}),
        shared_key="account_id",
        agg="latest_field",
        target_field="memo",
    ),
    "f.last_reset_method": _FeatureSpec(
        event_types=frozenset({"PASSWORD_RESET"}),
        shared_key="customer.id",
        agg="latest_field",
        target_field="method",
    ),
    "f.mins_since_device_change": _FeatureSpec(
        event_types=frozenset({"DEVICE_CHANGE"}),
        shared_key="customer.id",
        agg="mins_since",
    ),
    "f.mins_since_fail": _FeatureSpec(
        event_types=frozenset({"LOGIN"}),
        shared_key="customer.id",
        agg="mins_since",
        predicate=_pred_login_fail,
    ),
    "f.mins_since_login": _FeatureSpec(
        event_types=frozenset({"LOGIN"}),
        shared_key="customer.id",
        agg="mins_since",
        predicate=_pred_login_success,
    ),
    "f.mins_since_out": _FeatureSpec(
        event_types=MONEY_OUT_TYPES,
        shared_key="account_id",
        agg="mins_since",
    ),
    "f.mins_since_reset": _FeatureSpec(
        event_types=frozenset({"PASSWORD_RESET"}),
        shared_key="customer.id",
        agg="mins_since",
    ),
    "f.mins_since_sim_swap": _FeatureSpec(
        event_types=frozenset({"SIM_SWAP"}),
        shared_key="customer.id",
        agg="mins_since",
    ),
    "f.new_device": _FeatureSpec(
        event_types=frozenset({"DEVICE_CHANGE"}),
        shared_key="customer.id",
        agg="latest_field",
        target_field="new_device_id",
    ),
    "f.out_cnt_60m": _FeatureSpec(
        event_types=MONEY_OUT_TYPES,
        shared_key="account_id",
        agg="count",
        window_mins=60,
    ),
    "f.out_count_10m": _FeatureSpec(
        event_types=MONEY_OUT_TYPES,
        shared_key="account_id",
        agg="count",
        window_mins=10,
    ),
    "f.out_count_15m": _FeatureSpec(
        event_types=MONEY_OUT_TYPES,
        shared_key="account_id",
        agg="count",
        window_mins=15,
    ),
    "f.out_count_20m": _FeatureSpec(
        event_types=MONEY_OUT_TYPES,
        shared_key="account_id",
        agg="count",
        window_mins=20,
    ),
    "f.out_count_25m": _FeatureSpec(
        event_types=MONEY_OUT_TYPES,
        shared_key="account_id",
        agg="count",
        window_mins=25,
    ),
    "f.out_count_30m": _FeatureSpec(
        event_types=MONEY_OUT_TYPES,
        shared_key="account_id",
        agg="count",
        window_mins=30,
    ),
    "f.out_new_sum_90m": _FeatureSpec(
        event_types=frozenset({"TRANSFER"}),
        shared_key="account_id",
        agg="sum_amount",
        window_mins=90,
        predicate=_pred_first_seen_missing,
    ),
    "f.out_sum_30m_inc": _FeatureSpec(
        event_types=MONEY_OUT_TYPES,
        shared_key="account_id",
        agg="sum_amount",
        window_mins=30,
        include_current=True,
    ),
    "f.out_sum_15m": _FeatureSpec(
        event_types=MONEY_OUT_TYPES,
        shared_key="account_id",
        agg="sum_amount",
        window_mins=15,
    ),
    "f.out_sum_30m": _FeatureSpec(
        event_types=MONEY_OUT_TYPES,
        shared_key="account_id",
        agg="sum_amount",
        window_mins=30,
    ),
    "f.out_sum_60m": _FeatureSpec(
        event_types=MONEY_OUT_TYPES,
        shared_key="account_id",
        agg="sum_amount",
        window_mins=60,
    ),
    "f.out_sum_90m": _FeatureSpec(
        event_types=MONEY_OUT_TYPES,
        shared_key="account_id",
        agg="sum_amount",
        window_mins=90,
    ),
    "f.payers_60m": _FeatureSpec(
        event_types=frozenset({"TRANSFER"}),
        shared_key="counterparty.account_id",
        agg="distinct",
        window_mins=60,
        target_field="account_id",
    ),
    "f.senders_15m": _FeatureSpec(
        event_types=frozenset({"TRANSFER"}),
        shared_key="counterparty.account_id",
        agg="distinct",
        window_mins=15,
        include_current=True,
        target_field="account_id",
    ),
    "f.senders_to_cp_60m": _FeatureSpec(
        event_types=frozenset({"TRANSFER"}),
        shared_key="counterparty.account_id",
        agg="distinct",
        window_mins=60,
        include_current=True,
        target_field="account_id",
    ),
    "f.small_card_10m": _FeatureSpec(
        event_types=frozenset({"CARD_TXN"}),
        shared_key="card_id",
        agg="count",
        window_mins=10,
        predicate=_pred_amount_lte_100,
    ),
    "f.tr_max_60m": _FeatureSpec(
        event_types=frozenset({"TRANSFER"}),
        shared_key="account_id",
        agg="max_amount",
        window_mins=60,
    ),
}


def _compute_builtin_fact(
    keyword: str,
    event: dict,
    history: list[dict],
    available_balance_before: int,
    confirmed_fraud_payees: set[str],
) -> Any:
    etype = event.get("type")

    if keyword == "account.balance":
        return available_balance_before if etype in MONEY_OUT_TYPES else None

    if keyword == "txn.hour":
        if etype not in MONEY_OUT_TYPES:
            return None
        return _dhaka_dt(event["ts"]).hour

    if keyword == "txn.geo_is_home":
        if etype not in _MONEY_OUT_GEO_EVENTS:
            return None
        geo = _get_event_field(event, "geo")
        home_geo = _get_event_field(event, "customer.home_geo")
        if geo is None or home_geo is None:
            return None
        return geo == home_geo

    if keyword == "txn.amount_pct_of_monthly_avg":
        if etype not in MONEY_OUT_TYPES:
            return None
        amount = _get_event_field(event, "amount")
        avg = _get_event_field(event, "customer.avg_monthly_out")
        if not _is_strict_int(amount) or not _is_strict_int(avg):
            return None
        return (amount * 100) // max(1, avg)

    if keyword == "counterparty.is_new":
        if etype != "TRANSFER":
            return None
        cp = event.get("counterparty")
        if not isinstance(cp, dict) or "first_seen" not in cp:
            return None
        return cp["first_seen"] is None

    if keyword == "counterparty.first_seen_days":
        if etype != "TRANSFER":
            return None
        fs = _get_event_field(event, "counterparty.first_seen")
        if not isinstance(fs, str):
            return None
        cur_date = _dhaka_dt(event["ts"]).date()
        return (cur_date - date.fromisoformat(fs)).days

    if keyword == "counterparty.confirmed_fraud":
        if etype != "TRANSFER":
            return None
        payee = _get_event_field(event, "counterparty.account_id")
        if payee is None:
            return None
        return payee in confirmed_fraud_payees

    if keyword == "counterparty.mins_since_beneficiary_add":
        if etype != "TRANSFER":
            return None
        cust_id = _get_event_field(event, "customer.id")
        payee_id = _get_event_field(event, "counterparty.account_id")
        if cust_id is None or payee_id is None:
            return None
        cur_epoch = parse_ts_epoch(event["ts"])
        for ev in reversed(history):
            if ev.get("type") != "BENEFICIARY_ADD":
                continue
            ev_cust = _get_event_field(ev, "customer.id")
            ev_ben = _get_event_field(ev, "beneficiary.account_id")
            if (
                ev_cust is not None
                and ev_ben is not None
                and (type(ev_cust), ev_cust) == (type(cust_id), cust_id)
                and (type(ev_ben), ev_ben) == (type(payee_id), payee_id)
            ):
                ev_epoch = parse_ts_epoch(ev["ts"])
                if ev_epoch <= cur_epoch:
                    return (cur_epoch - ev_epoch) // 60
        return None

    return None


def _compute_feature(spec: _FeatureSpec, event: dict, history: list[dict]) -> Any:
    cur_key = _get_event_field(event, spec.shared_key)
    if cur_key is None:
        return None
    cur_key_typed = (type(cur_key), cur_key)
    cur_epoch = parse_ts_epoch(event["ts"])

    def _matches_event(ev: dict) -> bool:
        if ev.get("type") not in spec.event_types:
            return False
        ev_key = _get_event_field(ev, spec.shared_key)
        if ev_key is None or (type(ev_key), ev_key) != cur_key_typed:
            return False
        if spec.predicate is not None and not spec.predicate(ev):
            return False
        return True

    if spec.agg in ("latest_field", "mins_since"):
        for ev in reversed(history):
            if not _matches_event(ev):
                continue
            ev_epoch = parse_ts_epoch(ev["ts"])
            if ev_epoch > cur_epoch:
                continue
            if spec.agg == "latest_field":
                assert spec.target_field is not None
                return _get_event_field(ev, spec.target_field)
            return (cur_epoch - ev_epoch) // 60
        return None

    assert spec.window_mins is not None
    min_epoch = cur_epoch - spec.window_mins * 60

    candidates: list[dict] = []
    for ev in history:
        if not _matches_event(ev):
            continue
        ev_epoch = parse_ts_epoch(ev["ts"])
        if min_epoch <= ev_epoch <= cur_epoch:
            candidates.append(ev)
    if spec.include_current and _matches_event(event):
        candidates.append(event)

    if spec.agg == "count":
        return len(candidates)

    if spec.agg == "sum_amount":
        total = 0
        for ev in candidates:
            amt = _get_event_field(ev, "amount")
            if _is_strict_int(amt):
                total += amt
        return total

    if spec.agg == "max_amount":
        best: int | None = None
        for ev in candidates:
            amt = _get_event_field(ev, "amount")
            if _is_strict_int(amt):
                if best is None or amt > best:
                    best = amt
        return best

    if spec.agg == "distinct":
        assert spec.target_field is not None
        seen: set[tuple[type, Any]] = set()
        for ev in candidates:
            val = _get_event_field(ev, spec.target_field)
            if val is not None:
                seen.add((type(val), val))
        return len(seen)

    return None


def compute_fact(
    keyword: str,
    event: dict,
    history: list[dict],
    available_balance_before: int,
    confirmed_fraud_payees: set[str],
) -> Any:
    """Compute a single event field, built-in fact, or historical feature keyword."""
    if keyword.startswith("event."):
        return _get_event_field(event, keyword[6:])

    if keyword in _FEATURE_SPECS:
        return _compute_feature(_FEATURE_SPECS[keyword], event, history)

    return _compute_builtin_fact(
        keyword,
        event,
        history,
        available_balance_before,
        confirmed_fraud_payees,
    )


def compute_facts_dict(
    keywords: list[str] | tuple[str, ...] | set[str] | frozenset[str],
    event: dict,
    history: list[dict],
    available_balance_before: int,
    confirmed_fraud_payees: set[str],
) -> dict[str, Any]:
    """Compute a dictionary mapping each keyword to its fact value for this event."""
    return {
        kw: compute_fact(
            kw,
            event,
            history,
            available_balance_before,
            confirmed_fraud_payees,
        )
        for kw in keywords
    }
