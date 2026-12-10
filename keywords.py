"""Complete Night Watch Keyword Table (Rule Language Section 2)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Optional

EVENT_TYPES = {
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

MONEY_IN_TYPES = {"SALARY_CREDIT", "REMITTANCE_IN"}
MONEY_OUT_TYPES = {"TRANSFER", "MFS_CASHOUT", "CARD_TXN", "BILL_PAY"}
MONEY_TYPES = MONEY_IN_TYPES | MONEY_OUT_TYPES

RAILS = {"NPSB", "BEFTN", "RTGS", "INTERNAL"}
ENTRY_MODES = {"ONLINE", "POS"}
VERDICTS = {"FRAUD", "LEGIT"}
SEGMENTS = {"STUDENT", "SALARIED", "BUSINESS", "ELDERLY", "EXPAT_FAMILY", "GENERAL"}
AGE_BANDS = {"18-25", "26-35", "36-45", "46-59", "60+"}

DECISIONS = {"APPROVE", "HOLD", "DECLINE"}
FRAUD_REASONS = {
    "ACCOUNT_TAKEOVER",
    "MULE_ACTIVITY",
    "SOCIAL_ENGINEERING_SCAM",
    "CARD_TESTING",
    "DORMANT_REACTIVATION",
    "NONE",
}

VALID_EVENT_FIELDS = {
    "event.type",
    "event.amount",
    "event.account_id",
    "event.customer.id",
    "event.customer.segment",
    "event.customer.age_band",
    "event.customer.account_age_days",
    "event.customer.last_active_days",
    "event.customer.avg_monthly_out",
    "event.customer.home_geo",
    "event.geo",
    "event.device_id",
    "event.rail",
    "event.memo",
    "event.counterparty.account_id",
    "event.counterparty.bank",
    "event.counterparty.name",
    "event.counterparty.first_seen",
    "event.agent_id",
    "event.card_id",
    "event.merchant.id",
    "event.merchant.category",
    "event.merchant.country",
    "event.entry_mode",
    "event.biller_category",
    "event.source",
    "event.source_country",
    "event.success",
    "event.old_device_id",
    "event.new_device_id",
    "event.method",
    "event.beneficiary.account_id",
    "event.beneficiary.bank",
    "event.beneficiary.name",
    "event.ref_seq",
    "event.verdict",
}

BUILTIN_FACTS = {
    "account.balance",
    "txn.hour",
    "txn.geo_is_home",
    "txn.amount_pct_of_monthly_avg",
    "counterparty.is_new",
    "counterparty.first_seen_days",
    "counterparty.confirmed_fraud",
    "counterparty.mins_since_beneficiary_add",
}


@dataclass(frozen=True)
class FeatureSpec:
    name: str
    kind: str  # "count" | "sum" | "max" | "distinct" | "latest_field" | "mins_since"
    event_types: frozenset[str]
    key_path: str  # dotted path inside event dict (without "event.")
    window_mins: Optional[int] = None
    include_current: bool = False
    value_path: Optional[str] = None  # for sum, max, distinct, latest_field
    empty_value: Optional[int] = 0
    filter_fn: Optional[Callable[[dict], bool]] = None


def _is_failed_login(ev: dict) -> bool:
    return ev.get("success") is False


def _is_success_login(ev: dict) -> bool:
    return ev.get("success") is True


def _amount_gte_10000(ev: dict) -> bool:
    amt = ev.get("amount")
    return type(amt) is int and amt >= 10000


def _amount_lte_100(ev: dict) -> bool:
    amt = ev.get("amount")
    return type(amt) is int and amt <= 100


def _first_seen_missing(ev: dict) -> bool:
    cp = ev.get("counterparty")
    return not isinstance(cp, dict) or cp.get("first_seen") is None


OUT_TYPES = frozenset({"TRANSFER", "MFS_CASHOUT", "CARD_TXN", "BILL_PAY"})


def _build_feature_specs() -> dict[str, FeatureSpec]:
    specs: list[FeatureSpec] = [
        FeatureSpec("f.agents_90m", "distinct", frozenset({"MFS_CASHOUT"}), "account_id", 90, True, "agent_id", 0),
        FeatureSpec("f.bills_20m", "count", frozenset({"BILL_PAY"}), "account_id", 20, False, None, 0),
        FeatureSpec("f.card_30m", "count", frozenset({"CARD_TXN"}), "card_id", 30, False, None, 0),
        FeatureSpec("f.card_cnt_5m", "count", frozenset({"CARD_TXN"}), "card_id", 5, False, None, 0),
        FeatureSpec("f.card_count_10m", "count", frozenset({"CARD_TXN"}), "card_id", 10, False, None, 0),
        FeatureSpec("f.card_max_120m", "max", frozenset({"CARD_TXN"}), "card_id", 120, True, "amount", None),
        FeatureSpec("f.card_max_30m", "max", frozenset({"CARD_TXN"}), "card_id", 30, False, "amount", None),
        FeatureSpec("f.card_txn_15m", "count", frozenset({"CARD_TXN"}), "card_id", 15, False, None, 0),
        FeatureSpec("f.cash_count_60m", "count", frozenset({"MFS_CASHOUT"}), "customer.id", 60, False, None, 0),
        FeatureSpec("f.cash_max_45m", "max", frozenset({"MFS_CASHOUT"}), "account_id", 45, False, "amount", None),
        FeatureSpec("f.cashouts_10m", "count", frozenset({"MFS_CASHOUT"}), "account_id", 10, False, None, 0),
        FeatureSpec("f.cp_senders_30m", "distinct", frozenset({"TRANSFER"}), "counterparty.account_id", 30, True, "account_id", 0),
        FeatureSpec("f.cust_amt_60m", "sum", frozenset({"TRANSFER", "LOGIN"}), "customer.id", 60, False, "amount", 0),
        FeatureSpec("f.dev_big_60m", "count", frozenset({"TRANSFER", "MFS_CASHOUT"}), "device_id", 60, False, None, 0, _amount_gte_10000),
        FeatureSpec("f.dev_fail_30m", "count", frozenset({"LOGIN"}), "device_id", 30, False, None, 0, _is_failed_login),
        FeatureSpec("f.dev_people_60m", "distinct", frozenset({"LOGIN", "TRANSFER"}), "device_id", 60, False, "customer.id", 0),
        FeatureSpec("f.devices_60m", "distinct", frozenset({"LOGIN"}), "customer.id", 60, False, "device_id", 0),
        FeatureSpec("f.failed_25m", "count", frozenset({"LOGIN"}), "customer.id", 25, False, None, 0, _is_failed_login),
        FeatureSpec("f.last_memo", "latest_field", frozenset({"TRANSFER"}), "account_id", None, False, "memo", None),
        FeatureSpec("f.last_out_memo", "latest_field", frozenset({"TRANSFER", "MFS_CASHOUT"}), "account_id", None, False, "memo", None),
        FeatureSpec("f.last_reset_method", "latest_field", frozenset({"PASSWORD_RESET"}), "customer.id", None, False, "method", None),
        FeatureSpec("f.mins_since_device_change", "mins_since", frozenset({"DEVICE_CHANGE"}), "customer.id", None, False, None, None),
        FeatureSpec("f.mins_since_fail", "mins_since", frozenset({"LOGIN"}), "customer.id", None, False, None, None, _is_failed_login),
        FeatureSpec("f.mins_since_login", "mins_since", frozenset({"LOGIN"}), "customer.id", None, False, None, None, _is_success_login),
        FeatureSpec("f.mins_since_out", "mins_since", OUT_TYPES, "account_id", None, False, None, None),
        FeatureSpec("f.mins_since_reset", "mins_since", frozenset({"PASSWORD_RESET"}), "customer.id", None, False, None, None),
        FeatureSpec("f.mins_since_sim_swap", "mins_since", frozenset({"SIM_SWAP"}), "customer.id", None, False, None, None),
        FeatureSpec("f.new_device", "latest_field", frozenset({"DEVICE_CHANGE"}), "customer.id", None, False, "new_device_id", None),
        FeatureSpec("f.out_cnt_60m", "count", OUT_TYPES, "account_id", 60, False, None, 0),
        FeatureSpec("f.out_new_sum_90m", "sum", frozenset({"TRANSFER"}), "account_id", 90, False, "amount", 0, _first_seen_missing),
        FeatureSpec("f.out_sum_30m_inc", "sum", OUT_TYPES, "account_id", 30, True, "amount", 0),
        FeatureSpec("f.payers_60m", "distinct", frozenset({"TRANSFER"}), "counterparty.account_id", 60, False, "account_id", 0),
        FeatureSpec("f.senders_15m", "distinct", frozenset({"TRANSFER"}), "counterparty.account_id", 15, True, "account_id", 0),
        FeatureSpec("f.senders_to_cp_60m", "distinct", frozenset({"TRANSFER"}), "counterparty.account_id", 60, True, "account_id", 0),
        FeatureSpec("f.small_card_10m", "count", frozenset({"CARD_TXN"}), "card_id", 10, False, None, 0, _amount_lte_100),
        FeatureSpec("f.tr_max_60m", "max", frozenset({"TRANSFER"}), "account_id", 60, False, "amount", None),
    ]
    for n in (20, 30, 45, 60):
        specs.append(FeatureSpec(f"f.failed_logins_{n}m", "count", frozenset({"LOGIN"}), "customer.id", n, False, None, 0, _is_failed_login))
    for n in (10, 15, 20, 25, 30):
        specs.append(FeatureSpec(f"f.out_count_{n}m", "count", OUT_TYPES, "account_id", n, False, None, 0))
    for n in (15, 30, 60, 90):
        specs.append(FeatureSpec(f"f.out_sum_{n}m", "sum", OUT_TYPES, "account_id", n, False, "amount", 0))
    return {s.name: s for s in specs}


FEATURE_SPECS: dict[str, FeatureSpec] = _build_feature_specs()
ALL_GRADED_FACT_NAMES: set[str] = BUILTIN_FACTS | set(FEATURE_SPECS.keys())
ALL_KEYWORDS: set[str] = VALID_EVENT_FIELDS | ALL_GRADED_FACT_NAMES
