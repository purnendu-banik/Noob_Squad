"""Canonical keyword registry and metadata from Night Watch Rule Language §2."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class KeywordMeta:
    """Metadata describing a single keyword in the Rule Language Keyword Table."""

    keyword: str
    kind: str  # "event_field" | "builtin_fact" | "feature"
    value_type: str  # "str" | "int" | "bool" | "date"
    meaning: str


EVENT_TYPE_NAMES: dict[str, str] = {
    "LOGIN": "login",
    "DEVICE_CHANGE": "device change",
    "SIM_SWAP": "SIM swap",
    "PASSWORD_RESET": "password reset",
    "BENEFICIARY_ADD": "beneficiary add",
    "TRANSFER": "transfer",
    "MFS_CASHOUT": "MFS cash-out",
    "CARD_TXN": "card payment",
    "BILL_PAY": "bill payment",
    "SALARY_CREDIT": "salary credit",
    "REMITTANCE_IN": "incoming remittance",
    "ANALYST_VERDICT": "analyst verdict",
}

EVENT_FIELD_META: tuple[KeywordMeta, ...] = (
    KeywordMeta("event.type", "event_field", "str", "The event type, one of the 12 event types."),
    KeywordMeta("event.amount", "event_field", "int", "The amount in whole Taka (money events)."),
    KeywordMeta("event.account_id", "event_field", "str", "The customer's own account at the bank (money events)."),
    KeywordMeta("event.customer.id", "event_field", "str", "The customer identifier."),
    KeywordMeta(
        "event.customer.segment",
        "event_field",
        "str",
        "The customer's segment: STUDENT, SALARIED, BUSINESS, ELDERLY, EXPAT_FAMILY or GENERAL.",
    ),
    KeywordMeta(
        "event.customer.age_band",
        "event_field",
        "str",
        "The customer's age band: 18-25, 26-35, 36-45, 46-59 or 60+.",
    ),
    KeywordMeta(
        "event.customer.account_age_days",
        "event_field",
        "int",
        "Days since the customer's account was opened.",
    ),
    KeywordMeta(
        "event.customer.last_active_days",
        "event_field",
        "int",
        "Days since the customer was last active before tonight.",
    ),
    KeywordMeta(
        "event.customer.avg_monthly_out",
        "event_field",
        "int",
        "The customer's average monthly outgoing amount in Taka.",
    ),
    KeywordMeta(
        "event.customer.home_geo",
        "event_field",
        "str",
        "The customer's usual city or district.",
    ),
    KeywordMeta("event.geo", "event_field", "str", "Where this event was made (transfer, MFS cash-out, login)."),
    KeywordMeta("event.device_id", "event_field", "str", "The device used (transfer, login, password reset)."),
    KeywordMeta("event.rail", "event_field", "str", "The transfer rail: NPSB, BEFTN, RTGS or INTERNAL."),
    KeywordMeta(
        "event.memo",
        "event_field",
        "str",
        "Free text the customer wrote on a transfer or MFS cash-out; may be absent or null.",
    ),
    KeywordMeta("event.counterparty.account_id", "event_field", "str", "The payee's account (transfer)."),
    KeywordMeta("event.counterparty.bank", "event_field", "str", "The payee's bank (transfer)."),
    KeywordMeta("event.counterparty.name", "event_field", "str", "The payee's name (transfer)."),
    KeywordMeta(
        "event.counterparty.first_seen",
        "event_field",
        "str",
        "The date this customer first paid this payee, or null if never (transfer).",
    ),
    KeywordMeta("event.agent_id", "event_field", "str", "The MFS agent who paid the cash out."),
    KeywordMeta("event.card_id", "event_field", "str", "The card used (card payment)."),
    KeywordMeta("event.merchant.id", "event_field", "str", "The merchant (card payment)."),
    KeywordMeta(
        "event.merchant.category",
        "event_field",
        "str",
        "What the merchant sells, e.g. GROCERY (card payment).",
    ),
    KeywordMeta(
        "event.merchant.country",
        "event_field",
        "str",
        "The merchant's country, e.g. BD (card payment).",
    ),
    KeywordMeta("event.entry_mode", "event_field", "str", "How the card was used: ONLINE or POS."),
    KeywordMeta(
        "event.biller_category",
        "event_field",
        "str",
        "What kind of bill, e.g. ELECTRICITY (bill payment).",
    ),
    KeywordMeta("event.source", "event_field", "str", "Who paid the salary (salary credit)."),
    KeywordMeta(
        "event.source_country",
        "event_field",
        "str",
        "Where the remittance came from (incoming remittance).",
    ),
    KeywordMeta("event.success", "event_field", "bool", "Whether the login worked (login)."),
    KeywordMeta("event.old_device_id", "event_field", "str", "The device before the change (device change)."),
    KeywordMeta("event.new_device_id", "event_field", "str", "The device after the change (device change)."),
    KeywordMeta(
        "event.method",
        "event_field",
        "str",
        "How the password was reset, e.g. SMS_OTP or CALL_CENTER (password reset).",
    ),
    KeywordMeta(
        "event.beneficiary.account_id",
        "event_field",
        "str",
        "The account saved as a payee (beneficiary add).",
    ),
    KeywordMeta("event.beneficiary.bank", "event_field", "str", "The saved payee's bank (beneficiary add)."),
    KeywordMeta("event.beneficiary.name", "event_field", "str", "The saved payee's name (beneficiary add)."),
    KeywordMeta(
        "event.ref_seq",
        "event_field",
        "int",
        "The seq of the earlier event the verdict is about (analyst verdict).",
    ),
    KeywordMeta("event.verdict", "event_field", "str", "FRAUD or LEGIT (analyst verdict)."),
)

BUILTIN_FACT_META: tuple[KeywordMeta, ...] = (
    KeywordMeta(
        "account.balance",
        "builtin_fact",
        "int",
        "What the customer could still spend from account_id just before this event. Money-out events only.",
    ),
    KeywordMeta(
        "txn.hour",
        "builtin_fact",
        "int",
        "The hour a clock in Dhaka showed when the event happened, 0-23. Money-out events only.",
    ),
    KeywordMeta(
        "txn.geo_is_home",
        "builtin_fact",
        "bool",
        "Whether geo is exactly customer.home_geo. Money-out events that carry a geo; missing on the others.",
    ),
    KeywordMeta(
        "txn.amount_pct_of_monthly_avg",
        "builtin_fact",
        "int",
        "floor(amount * 100 / max(1, avg_monthly_out)). Money-out events only.",
    ),
    KeywordMeta(
        "counterparty.is_new",
        "builtin_fact",
        "bool",
        "Whether this is a transfer to a payee this customer has never paid before: first_seen is null. Transfers only.",
    ),
    KeywordMeta(
        "counterparty.first_seen_days",
        "builtin_fact",
        "int",
        "How many days ago, counted on a calendar in Dhaka, the customer first paid this payee. Missing if first_seen is null. Transfers only.",
    ),
    KeywordMeta(
        "counterparty.confirmed_fraud",
        "builtin_fact",
        "bool",
        "Whether the bank's analysts have confirmed this payee as a fraudster (a FRAUD verdict on an earlier transfer to it). Transfers only.",
    ),
    KeywordMeta(
        "counterparty.mins_since_beneficiary_add",
        "builtin_fact",
        "int",
        "Full minutes that had passed, when this event happened, since this customer last added this payee as a beneficiary. Missing if never. Transfers only.",
    ),
)

FEATURE_META: tuple[KeywordMeta, ...] = (
    KeywordMeta(
        "f.agents_90m",
        "feature",
        "int",
        "Distinct event.agent_id among earlier MFS cash-outs of same account_id in 90m (current counts). 0 if none.",
    ),
    KeywordMeta(
        "f.bills_20m",
        "feature",
        "int",
        "Count of earlier bill payments (BILL_PAY) of same account_id in 20m (current excluded). 0 if none.",
    ),
    KeywordMeta(
        "f.card_30m",
        "feature",
        "int",
        "Count of earlier card payments (CARD_TXN) of same card_id in 30m (current excluded). 0 if none.",
    ),
    KeywordMeta(
        "f.card_cnt_5m",
        "feature",
        "int",
        "Count of earlier card payments (CARD_TXN) of same card_id in 5m (current excluded). 0 if none.",
    ),
    KeywordMeta(
        "f.card_count_10m",
        "feature",
        "int",
        "Count of earlier card payments (CARD_TXN) of same card_id in 10m (current excluded). 0 if none.",
    ),
    KeywordMeta(
        "f.card_max_120m",
        "feature",
        "int",
        "Largest event.amount among earlier card payments (CARD_TXN) of same card_id in 120m (current counts). Missing if none.",
    ),
    KeywordMeta(
        "f.card_max_30m",
        "feature",
        "int",
        "Largest event.amount among earlier card payments (CARD_TXN) of same card_id in 30m (current excluded). Missing if none.",
    ),
    KeywordMeta(
        "f.card_txn_15m",
        "feature",
        "int",
        "Count of earlier card payments (CARD_TXN) of same card_id in 15m (current excluded). 0 if none.",
    ),
    KeywordMeta(
        "f.cash_count_60m",
        "feature",
        "int",
        "Count of earlier MFS cash-outs (MFS_CASHOUT) of same customer.id in 60m (current excluded). 0 if none.",
    ),
    KeywordMeta(
        "f.cash_max_45m",
        "feature",
        "int",
        "Largest event.amount among earlier MFS cash-outs of same account_id in 45m (current excluded). Missing if none.",
    ),
    KeywordMeta(
        "f.cashouts_10m",
        "feature",
        "int",
        "Count of earlier MFS cash-outs of same account_id in 10m (current excluded). 0 if none.",
    ),
    KeywordMeta(
        "f.cp_senders_30m",
        "feature",
        "int",
        "Distinct event.account_id among earlier transfers of same counterparty.account_id in 30m (current counts). 0 if none.",
    ),
    KeywordMeta(
        "f.cust_amt_60m",
        "feature",
        "int",
        "Sum of event.amount over earlier TRANSFER or LOGIN of same customer.id in 60m (current excluded). 0 if none.",
    ),
    KeywordMeta(
        "f.dev_big_60m",
        "feature",
        "int",
        "Count of earlier TRANSFER or MFS_CASHOUT of same device_id with amount >= 10000 in 60m (current excluded). 0 if none.",
    ),
    KeywordMeta(
        "f.dev_fail_30m",
        "feature",
        "int",
        "Count of earlier failed LOGIN of same device_id in 30m (current excluded). 0 if none.",
    ),
    KeywordMeta(
        "f.dev_people_60m",
        "feature",
        "int",
        "Distinct event.customer.id among earlier LOGIN or TRANSFER of same device_id in 60m (current excluded). 0 if none.",
    ),
    KeywordMeta(
        "f.devices_60m",
        "feature",
        "int",
        "Distinct event.device_id among earlier LOGIN of same customer.id in 60m (current excluded). 0 if none.",
    ),
    KeywordMeta(
        "f.failed_25m",
        "feature",
        "int",
        "Count of earlier failed LOGIN of same customer.id in 25m (current excluded). 0 if none.",
    ),
    KeywordMeta(
        "f.failed_logins_20m",
        "feature",
        "int",
        "Count of earlier failed LOGIN of same customer.id in 20m (current excluded). 0 if none.",
    ),
    KeywordMeta(
        "f.failed_logins_30m",
        "feature",
        "int",
        "Count of earlier failed LOGIN of same customer.id in 30m (current excluded). 0 if none.",
    ),
    KeywordMeta(
        "f.failed_logins_45m",
        "feature",
        "int",
        "Count of earlier failed LOGIN of same customer.id in 45m (current excluded). 0 if none.",
    ),
    KeywordMeta(
        "f.failed_logins_60m",
        "feature",
        "int",
        "Count of earlier failed LOGIN of same customer.id in 60m (current excluded). 0 if none.",
    ),
    KeywordMeta(
        "f.last_memo",
        "feature",
        "str",
        "event.memo of the latest earlier TRANSFER of same account_id. Missing if none or no memo.",
    ),
    KeywordMeta(
        "f.last_out_memo",
        "feature",
        "str",
        "event.memo of the latest earlier TRANSFER or MFS_CASHOUT of same account_id. Missing if none or no memo.",
    ),
    KeywordMeta(
        "f.last_reset_method",
        "feature",
        "str",
        "event.method of the latest earlier PASSWORD_RESET of same customer.id. Missing if none or no method.",
    ),
    KeywordMeta(
        "f.mins_since_device_change",
        "feature",
        "int",
        "Whole minutes from latest earlier DEVICE_CHANGE of same customer.id. Missing if none.",
    ),
    KeywordMeta(
        "f.mins_since_fail",
        "feature",
        "int",
        "Whole minutes from latest earlier failed LOGIN of same customer.id. Missing if none.",
    ),
    KeywordMeta(
        "f.mins_since_login",
        "feature",
        "int",
        "Whole minutes from latest earlier successful LOGIN of same customer.id. Missing if none.",
    ),
    KeywordMeta(
        "f.mins_since_out",
        "feature",
        "int",
        "Whole minutes from latest earlier outgoing payment (TRANSFER, MFS_CASHOUT, CARD_TXN, BILL_PAY) of same account_id. Missing if none.",
    ),
    KeywordMeta(
        "f.mins_since_reset",
        "feature",
        "int",
        "Whole minutes from latest earlier PASSWORD_RESET of same customer.id. Missing if none.",
    ),
    KeywordMeta(
        "f.mins_since_sim_swap",
        "feature",
        "int",
        "Whole minutes from latest earlier SIM_SWAP of same customer.id. Missing if none.",
    ),
    KeywordMeta(
        "f.new_device",
        "feature",
        "str",
        "event.new_device_id of the latest earlier DEVICE_CHANGE of same customer.id. Missing if none or no new_device_id.",
    ),
    KeywordMeta(
        "f.out_cnt_60m",
        "feature",
        "int",
        "Count of earlier outgoing payments (TRANSFER, MFS_CASHOUT, CARD_TXN, BILL_PAY) of same account_id in 60m (current excluded). 0 if none.",
    ),
    KeywordMeta(
        "f.out_count_10m",
        "feature",
        "int",
        "Count of earlier outgoing payments of same account_id in 10m (current excluded). 0 if none.",
    ),
    KeywordMeta(
        "f.out_count_15m",
        "feature",
        "int",
        "Count of earlier outgoing payments of same account_id in 15m (current excluded). 0 if none.",
    ),
    KeywordMeta(
        "f.out_count_20m",
        "feature",
        "int",
        "Count of earlier outgoing payments of same account_id in 20m (current excluded). 0 if none.",
    ),
    KeywordMeta(
        "f.out_count_25m",
        "feature",
        "int",
        "Count of earlier outgoing payments of same account_id in 25m (current excluded). 0 if none.",
    ),
    KeywordMeta(
        "f.out_count_30m",
        "feature",
        "int",
        "Count of earlier outgoing payments of same account_id in 30m (current excluded). 0 if none.",
    ),
    KeywordMeta(
        "f.out_new_sum_90m",
        "feature",
        "int",
        "Sum of event.amount over earlier TRANSFER of same account_id with first_seen missing/null in 90m (current excluded). 0 if none.",
    ),
    KeywordMeta(
        "f.out_sum_30m_inc",
        "feature",
        "int",
        "Sum of event.amount over earlier outgoing payments of same account_id in 30m (current counts). 0 if none.",
    ),
    KeywordMeta(
        "f.out_sum_15m",
        "feature",
        "int",
        "Sum of event.amount over earlier outgoing payments of same account_id in 15m (current excluded). 0 if none.",
    ),
    KeywordMeta(
        "f.out_sum_30m",
        "feature",
        "int",
        "Sum of event.amount over earlier outgoing payments of same account_id in 30m (current excluded). 0 if none.",
    ),
    KeywordMeta(
        "f.out_sum_60m",
        "feature",
        "int",
        "Sum of event.amount over earlier outgoing payments of same account_id in 60m (current excluded). 0 if none.",
    ),
    KeywordMeta(
        "f.out_sum_90m",
        "feature",
        "int",
        "Sum of event.amount over earlier outgoing payments of same account_id in 90m (current excluded). 0 if none.",
    ),
    KeywordMeta(
        "f.payers_60m",
        "feature",
        "int",
        "Distinct event.account_id among earlier TRANSFER of same counterparty.account_id in 60m (current excluded). 0 if none.",
    ),
    KeywordMeta(
        "f.senders_15m",
        "feature",
        "int",
        "Distinct event.account_id among earlier TRANSFER of same counterparty.account_id in 15m (current counts). 0 if none.",
    ),
    KeywordMeta(
        "f.senders_to_cp_60m",
        "feature",
        "int",
        "Distinct event.account_id among earlier TRANSFER of same counterparty.account_id in 60m (current counts). 0 if none.",
    ),
    KeywordMeta(
        "f.small_card_10m",
        "feature",
        "int",
        "Count of earlier CARD_TXN of same card_id with amount <= 100 in 10m (current excluded). 0 if none.",
    ),
    KeywordMeta(
        "f.tr_max_60m",
        "feature",
        "int",
        "Largest event.amount among earlier TRANSFER of same account_id in 60m (current excluded). Missing if none.",
    ),
)

EVENT_FIELD_KEYWORDS: frozenset[str] = frozenset(m.keyword for m in EVENT_FIELD_META)
BUILTIN_FACT_KEYWORDS: frozenset[str] = frozenset(m.keyword for m in BUILTIN_FACT_META)
FEATURE_KEYWORDS: frozenset[str] = frozenset(m.keyword for m in FEATURE_META)
GRADED_FACT_KEYWORDS: frozenset[str] = BUILTIN_FACT_KEYWORDS | FEATURE_KEYWORDS
ALL_KEYWORDS: frozenset[str] = EVENT_FIELD_KEYWORDS | GRADED_FACT_KEYWORDS

KEYWORD_METADATA: dict[str, KeywordMeta] = {
    m.keyword: m for m in (*EVENT_FIELD_META, *BUILTIN_FACT_META, *FEATURE_META)
}

VALID_OPERATORS: frozenset[str] = frozenset(
    {"eq", "neq", "gt", "gte", "lt", "lte", "in", "not_in", "contains_any", "is_missing"}
)
VALID_DECISIONS: frozenset[str] = frozenset({"APPROVE", "HOLD", "DECLINE"})
VALID_REASONS: frozenset[str] = frozenset(
    {
        "ACCOUNT_TAKEOVER",
        "MULE_ACTIVITY",
        "SOCIAL_ENGINEERING_SCAM",
        "CARD_TESTING",
        "DORMANT_REACTIVATION",
        "NONE",
    }
)

# Window maps for parameterized families so undefined windows never map to a valid feature.
FAILED_LOGINS_WINDOW_MAP: dict[int, str] = {
    20: "f.failed_logins_20m",
    25: "f.failed_25m",
    30: "f.failed_logins_30m",
    45: "f.failed_logins_45m",
    60: "f.failed_logins_60m",
}

OUT_COUNT_WINDOW_MAP: dict[int, str] = {
    10: "f.out_count_10m",
    15: "f.out_count_15m",
    20: "f.out_count_20m",
    25: "f.out_count_25m",
    30: "f.out_count_30m",
    60: "f.out_cnt_60m",
}

OUT_SUM_EXC_WINDOW_MAP: dict[int, str] = {
    15: "f.out_sum_15m",
    30: "f.out_sum_30m",
    60: "f.out_sum_60m",
    90: "f.out_sum_90m",
}

CARD_COUNT_WINDOW_MAP: dict[int, str] = {
    5: "f.card_cnt_5m",
    10: "f.card_count_10m",
    15: "f.card_txn_15m",
    30: "f.card_30m",
}
