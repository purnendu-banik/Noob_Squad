"""Emergency deterministic Section 1.7 parser fallback when all LLM providers fail or rate-limit."""

from __future__ import annotations

import re
from typing import Any

from keywords import DECISIONS as VALID_DECISIONS


class RuleCompilationError(Exception):
    pass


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

_WORD_NUMBERS: dict[str, int] = {
    "one": 1,
    "two": 2,
    "three": 3,
    "four": 4,
    "five": 5,
    "six": 6,
    "seven": 7,
    "eight": 8,
    "nine": 9,
    "ten": 10,
}

_PLAIN_EVENT_TYPES: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\bincoming\s+remittances?\b|\bremittances?\b", re.I), "REMITTANCE_IN"),
    (re.compile(r"\bsalary\s+credits?\b", re.I), "SALARY_CREDIT"),
    (re.compile(r"\banalyst\s+verdicts?\b", re.I), "ANALYST_VERDICT"),
    (re.compile(r"\bbeneficiary\s+adds?\b", re.I), "BENEFICIARY_ADD"),
    (re.compile(r"\bdevice\s+changes?\b", re.I), "DEVICE_CHANGE"),
    (re.compile(r"\bpassword\s+resets?\b", re.I), "PASSWORD_RESET"),
    (re.compile(r"\bsim\s+swaps?\b", re.I), "SIM_SWAP"),
    (re.compile(r"\bmfs\s+cash[- ]?outs?\b|\bcash[- ]?outs?\b", re.I), "MFS_CASHOUT"),
    (re.compile(r"\bcard\s+payments?\b|\bcard\s+transactions?\b", re.I), "CARD_TXN"),
    (re.compile(r"\bbill\s+payments?\b", re.I), "BILL_PAY"),
    (re.compile(r"\btransfers?\b", re.I), "TRANSFER"),
    (re.compile(r"\blogins?\b", re.I), "LOGIN"),
]

_ENUM_TOKENS: dict[str, str] = {
    "npsb": "NPSB",
    "beftn": "BEFTN",
    "rtgs": "RTGS",
    "internal": "INTERNAL",
    "online": "ONLINE",
    "pos": "POS",
    "fraud": "FRAUD",
    "fraudulent": "FRAUD",
    "legit": "LEGIT",
    "legitimate": "LEGIT",
    "student": "STUDENT",
    "students": "STUDENT",
    "salaried": "SALARIED",
    "business": "BUSINESS",
    "elderly": "ELDERLY",
    "expat_family": "EXPAT_FAMILY",
    "general": "GENERAL",
    "18-25": "18-25",
    "26-35": "26-35",
    "36-45": "36-45",
    "46-59": "46-59",
    "60+": "60+",
    "login": "LOGIN",
    "device_change": "DEVICE_CHANGE",
    "sim_swap": "SIM_SWAP",
    "password_reset": "PASSWORD_RESET",
    "beneficiary_add": "BENEFICIARY_ADD",
    "transfer": "TRANSFER",
    "mfs_cashout": "MFS_CASHOUT",
    "card_txn": "CARD_TXN",
    "bill_pay": "BILL_PAY",
    "salary_credit": "SALARY_CREDIT",
    "remittance_in": "REMITTANCE_IN",
    "analyst_verdict": "ANALYST_VERDICT",
}

_MULTIWORD_ENUMS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"^(?:aged\s+)?60\s*(?:\+|or\s+more|or\s+older|or\s+above)", re.I), "60+"),
    (re.compile(r"^(?:aged\s+)?18\s*(?:to|-)\s*25\b", re.I), "18-25"),
    (re.compile(r"^(?:aged\s+)?26\s*(?:to|-)\s*35\b", re.I), "26-35"),
    (re.compile(r"^(?:aged\s+)?36\s*(?:to|-)\s*45\b", re.I), "36-45"),
    (re.compile(r"^(?:aged\s+)?46\s*(?:to|-)\s*59\b", re.I), "46-59"),
    (re.compile(r"^expat(?:riate)?\s+family\b", re.I), "EXPAT_FAMILY"),
    (re.compile(r"^elderly\s+customers?\b", re.I), "ELDERLY"),
    (re.compile(r"^salaried\s+customers?\b", re.I), "SALARIED"),
    (re.compile(r"^student\s+customers?\b", re.I), "STUDENT"),
    (re.compile(r"^business\s+customers?\b", re.I), "BUSINESS"),
    (re.compile(r"^general\s+customers?\b", re.I), "GENERAL"),
    (re.compile(r"^point\s+of\s+sale\b", re.I), "POS"),
    (re.compile(r"^incoming\s+remittance\b", re.I), "REMITTANCE_IN"),
    (re.compile(r"^salary\s+credit\b", re.I), "SALARY_CREDIT"),
    (re.compile(r"^analyst\s+verdict\b", re.I), "ANALYST_VERDICT"),
    (re.compile(r"^beneficiary\s+add\b", re.I), "BENEFICIARY_ADD"),
    (re.compile(r"^device\s+change\b", re.I), "DEVICE_CHANGE"),
    (re.compile(r"^password\s+reset\b", re.I), "PASSWORD_RESET"),
    (re.compile(r"^sim\s+swap\b", re.I), "SIM_SWAP"),
    (re.compile(r"^mfs\s+cash[- ]?out\b", re.I), "MFS_CASHOUT"),
    (re.compile(r"^card\s+payment\b", re.I), "CARD_TXN"),
    (re.compile(r"^bill\s+payment\b", re.I), "BILL_PAY"),
]


def _mask_strings(text: str) -> tuple[str, list[str]]:
    strings: list[str] = []

    def _repl(m: re.Match[str]) -> str:
        raw = m.group(1)
        # Unescape backslash-escaped quotes/backslashes inside double-quoted literal.
        val = raw.replace('\\"', '"').replace("\\\\", "\\")
        idx = len(strings)
        strings.append(val)
        return f"__STR_{idx}__"

    masked = re.sub(r'"((?:[^"\\]|\\.)*)"', _repl, text)
    return masked, strings


def _mask_parens(text: str) -> tuple[str, list[str]]:
    parens: list[str] = []
    cur = text
    pattern = re.compile(r"\(([^()]*)\)")
    while True:
        m = pattern.search(cur)
        if not m:
            break
        idx = len(parens)
        parens.append(m.group(1))
        cur = cur[: m.start()] + f"__PAREN_{idx}__" + cur[m.end() :]
    return cur, parens


def _unmask_parens(text: str, parens: list[str]) -> str:
    cur = text
    pattern = re.compile(r"__PAREN_(\d+)__")
    while True:
        m = pattern.search(cur)
        if not m:
            break
        idx = int(m.group(1))
        cur = cur[: m.start()] + f"({parens[idx]})" + cur[m.end() :]
    return cur


def _parse_single_value_token(
    text: str, strings: list[str], allow_plain_enum: bool = True
) -> tuple[bool, Any, int]:
    """Try to parse one typed value at the start of text. Returns (ok, val, consumed_chars)."""
    s = text.lstrip()
    lead = len(text) - len(s)

    # Explicit type prefixes (§1.7): "the number 1", "the string __STR_0__", "the boolean true"
    m = re.match(r"^the\s+(?:number|integer)\s+(-?\d+)\b", s, re.I)
    if m:
        return True, int(m.group(1)), lead + m.end()

    m = re.match(r"^the\s+string\s+__STR_(\d+)__", s, re.I)
    if m:
        return True, strings[int(m.group(1))], lead + m.end()

    m = re.match(r"^the\s+boolean\s+(true|false)\b", s, re.I)
    if m:
        return True, m.group(1).lower() == "true", lead + m.end()

    m = re.match(r"^__STR_(\d+)__", s)
    if m:
        return True, strings[int(m.group(1))], lead + m.end()

    m = re.match(r"^(true|false)\b", s, re.I)
    if m:
        return True, m.group(1).lower() == "true", lead + m.end()

    m = re.match(r"^null\b", s, re.I)
    if m:
        return True, None, lead + m.end()

    if allow_plain_enum:
        for pat, enum_val in _MULTIWORD_ENUMS:
            m = pat.match(s)
            if m:
                return True, enum_val, lead + m.end()

    m = re.match(r"^(-?\d+)\b(?!(?:\s*(?:to|-)\s*\d+|\+))", s)
    if m:
        return True, int(m.group(1)), lead + m.end()

    if allow_plain_enum:
        m = re.match(r"^([A-Za-z0-9_+.-]+)", s)
        if m:
            tok = m.group(1)
            key = tok.lower()
            if key in _ENUM_TOKENS:
                return True, _ENUM_TOKENS[key], lead + m.end()
            # Also accept uppercase constant tokens like GROCERY, ELECTRICITY, SMS_OTP if unquoted.
            if tok.isupper() and len(tok) >= 2:
                return True, tok, lead + m.end()

    return False, None, 0


def _mask_value_lists(text: str, strings: list[str]) -> tuple[str, list[tuple[str, list[Any]]]]:
    """Replace `is one of ...`, `is none of ...`, `contains any of ...` value lists with __VLIST_k__."""
    vlists: list[tuple[str, list[Any]]] = []

    empty_patterns = [
        (
            re.compile(
                r"\bis\s+one\s+of\s+an?\s+empty\s+list\s+of\s+values(?:,\s*which\s+is\s+(?:never|always)\s+true)?",
                re.I,
            ),
            "in",
        ),
        (
            re.compile(
                r"\bis\s+none\s+of\s+an?\s+empty\s+list\s+of\s+values(?:,\s*which\s+is\s+(?:never|always)\s+true)?",
                re.I,
            ),
            "not_in",
        ),
        (
            re.compile(
                r"\bcontains\s+any\s+of\s+(?:an?\s+empty\s+list(?:\s+of\s+(?:values|strings))?(?:,\s*ignoring\s+case)?(?:,\s*which\s+is\s+(?:never|always)\s+(?:true|false))?|these,\s*ignoring\s+case:\s*an?\s+empty\s+list(?:\s+of\s+(?:values|strings))?(?:,\s*which\s+is\s+(?:never|always)\s+(?:true|false))?)",
                re.I,
            ),
            "contains_any",
        ),
    ]
    cur = text
    for pat, op in empty_patterns:
        while True:
            m = pat.search(cur)
            if not m:
                break
            idx = len(vlists)
            vlists.append((op, []))
            cur = cur[: m.start()] + f"__VLIST_{idx}__" + cur[m.end() :]

    trigger_pat = re.compile(
        r"\b(?:"
        r"(?P<contains>contains\s+any\s+of\s+(?:these|the\s+following)(?:,\s*ignoring\s+case|\s*\([^)]*\))?\s*:?)"
        r"|(?P<not_in>(?:is|was)\s+none\s+of(?:\s+(?:these|the\s+following))?\s*:?)"
        r"|(?P<in>(?:is|was)\s+one\s+of(?:\s+(?:these|the\s+following))?\s*:?)"
        r")\s*",
        re.I,
    )

    pos = 0
    while True:
        m = trigger_pat.search(cur, pos)
        if not m:
            break
        if m.group("contains"):
            op = "contains_any"
        elif m.group("not_in"):
            op = "not_in"
        else:
            op = "in"

        scan = m.end()
        items: list[Any] = []
        ok, first_val, consumed = _parse_single_value_token(cur[scan:], strings)
        if not ok:
            pos = m.end()
            continue
        items.append(first_val)
        scan += consumed

        sep_pat = re.compile(r"^(?:\s*,\s*(?:or|and)\b|\s*,\s*|\s+(?:or|and)\b)\s*", re.I)
        while True:
            sm = sep_pat.match(cur[scan:])
            if not sm:
                break
            next_start = scan + sm.end()
            ok2, next_val, consumed2 = _parse_single_value_token(cur[next_start:], strings)
            if not ok2:
                break
            items.append(next_val)
            scan = next_start + consumed2

        idx = len(vlists)
        vlists.append((op, items))
        replacement = f"__VLIST_{idx}__"
        cur = cur[: m.start()] + replacement + cur[scan:]
        pos = m.start() + len(replacement)

    return cur, vlists


def _extract_outcome_and_condition(masked_text: str) -> tuple[dict[str, Any], bool, str]:
    """Extract then={decision, reason, freeze}, stop=bool, and isolated condition text."""
    # 1. Extract stop flag
    stop_true_pat = re.compile(r"\b(?:don't|do\s+not)\s+check\s+(?:any\s+)?further\s+rules\b", re.I)
    stop_false_pat = re.compile(r"\bkeep\s+checking\s+(?:the\s+rest|(?:any\s+)?further\s+rules)\b", re.I)
    if stop_true_pat.search(masked_text):
        stop = True
    elif stop_false_pat.search(masked_text):
        stop = False
    else:
        raise RuleCompilationError("Missing stop convention phrase")

    # 2. Extract reason
    reason_map: list[tuple[re.Pattern[str], str]] = [
        (re.compile(r"\baccount(?:_|\s+)takeover\b", re.I), "ACCOUNT_TAKEOVER"),
        (re.compile(r"\bmule(?:_|\s+)activity\b", re.I), "MULE_ACTIVITY"),
        (re.compile(r"\bsocial(?:_|\s+)engineering(?:_|\s+)scam\b", re.I), "SOCIAL_ENGINEERING_SCAM"),
        (re.compile(r"\bcard(?:_|\s+)testing\b", re.I), "CARD_TESTING"),
        (re.compile(r"\bdormant(?:_|\s+)reactivation\b", re.I), "DORMANT_REACTIVATION"),
        (re.compile(r"\bno\s+fraud\s+reason\b", re.I), "NONE"),
    ]
    reason: str | None = None
    for rpat, rcode in reason_map:
        if rpat.search(masked_text):
            reason = rcode
            break
    if reason is None:
        raise RuleCompilationError("Missing fraud reason phrase")

    # 3. Extract freeze
    freeze = bool(re.search(r"\bfreeze\s+the\s+account\b", masked_text, re.I))

    # 4. Extract decision in outcome position
    outcome_verb_pat = re.compile(
        r"\b(?P<dec>approve|hold|decline)\b"
        r"(?=\s+(?:it|this|the\s+(?:transaction|payment|transfer|event)|for\s+(?:the\s+)?analysts|as\s+|with\s+))",
        re.I,
    )
    dm = outcome_verb_pat.search(masked_text)
    if not dm:
        # Fallback: standalone verb near reason/freeze
        dm = re.search(r"\b(?P<dec>approve|hold|decline)\b", masked_text, re.I)
    if not dm:
        raise RuleCompilationError("Missing outcome decision verb")
    decision = dm.group("dec").upper()
    if decision not in VALID_DECISIONS:
        raise RuleCompilationError(f"Invalid decision: {decision}")
    if freeze and decision != "DECLINE":
        freeze = False

    # 5. Strip trailing stop sentence/clause from working text before splitting condition vs outcome
    work = masked_text.strip()
    trailing_stop_pat = re.compile(
        r"(?:[.;,]\s*|\s+)"
        r"(?:(?:once|when|if)\s+(?:that|it|this)\s+(?:matches|happens|is\s+met),?\s*)?"
        r"(?:and\s+)?(?:(?:don't|do\s+not)\s+check\s+(?:any\s+)?further\s+rules|keep\s+checking\s+(?:the\s+rest|(?:any\s+)?further\s+rules))\.?\s*$",
        re.I,
    )
    work = trailing_stop_pat.sub("", work).strip()

    # 6. Isolate condition text
    outcome_first_pat = re.compile(r"^(?:then\s+)?(?:approve|hold|decline)\b", re.I)
    if outcome_first_pat.match(work):
        # Outcome-first: find first top-level when/if/whenever/provided that
        kw_pat = re.compile(r"\b(?:when|if|whenever|provided\s+that)\b", re.I)
        km = kw_pat.search(work)
        if not km:
            raise RuleCompilationError("Outcome-first rule missing condition clause")
        cond_text = work[km.end() :].strip()
    else:
        # Outcome-last (or outcome after condition sentence): take the LAST match so earlier condition words can't split
        matches2 = list(outcome_verb_pat.finditer(work))
        if matches2:
            dm2 = matches2[-1]
        else:
            fallback2 = list(re.finditer(r"\b(?P<dec>approve|hold|decline)\b", work, re.I))
            if not fallback2:
                raise RuleCompilationError("Cannot locate outcome boundary")
            dm2 = fallback2[-1]
        prefix = work[: dm2.start()]
        # Trim connecting boundary ("then", "if so,", "when that matches,", punctuation)
        prefix = re.sub(
            r"(?:[.;,]\s*(?:(?:if|when|once)\s+(?:so|that\s+matches|it\s+matches),?\s*)?(?:then\s+)?|,\s*then\s+|,\s*|;\s*|\.\s*)$",
            "",
            prefix,
            flags=re.I,
        ).strip()
        cond_text = re.sub(
            r"^(?:if|when|whenever|provided\s+that)\s+",
            "",
            prefix,
            flags=re.I,
        ).strip()

    cond_text = cond_text.rstrip(".;, ").strip()
    if not cond_text:
        raise RuleCompilationError("Empty condition text")

    then_obj = {"decision": decision, "reason": reason, "freeze": freeze}
    return then_obj, stop, cond_text


def _protected_intervals(text: str) -> list[tuple[int, int]]:
    """Return intervals where `and`, `or`, `,` are internal to a leaf phrase and must not split."""
    patterns = [
        # Numeric boundaries with "or more" / "or less" / "or fewer"
        re.compile(
            r"-?\d+(?:\s+(?:taka|minutes?|mins?|days?|times?|hours?))?(?:\s+ago)?\s+or\s+(?:more|less|fewer)\b",
            re.I,
        ),
        # "missing or null" / "null or missing" / "absent or null"
        re.compile(r"\b(?:missing|absent)\s+or\s+null\b|\bnull\s+or\s+missing\b", re.I),
        # "city or district"
        re.compile(r"\bcity\s+or\s+district\b", re.I),
        # "transfers or MFS cash-outs", "logins or transfers", "transfers or logins"
        re.compile(r"\btransfers?\s+or\s+mfs\s+cash[- ]?outs?\b|\bmfs\s+cash[- ]?outs?\s+or\s+transfers?\b", re.I),
        re.compile(r"\blogins?\s+or\s+transfers?\b|\btransfers?\s+or\s+logins?\b", re.I),
        # Four outgoing payment types without parens
        re.compile(
            r"\btransfers?,?\s+mfs\s+cash[- ]?outs?,?\s+card\s+payments?\s+or\s+bill\s+payments?\b",
            re.I,
        ),
        # "at this bank or another", "online or at a point of sale"
        re.compile(r"\bat\s+this\s+bank\s+or\s+another\b", re.I),
        re.compile(r"\bonline\s+or\s+(?:at\s+a\s+)?(?:point\s+of\s+sale|pos)\b", re.I),
        # Empty list descriptions
        re.compile(
            r"\b(?:all|every|any(?:\s+one)?)\s+of\s+an?\s+empty\s+list\s+of\s+conditions(?:\s+are\s+met|\s+is\s+met)?(?:,\s*which\s+is\s+(?:always|never)\s+(?:true|false))?",
            re.I,
        ),
    ]
    intervals: list[tuple[int, int]] = []
    for pat in patterns:
        for m in pat.finditer(text):
            intervals.append((m.start(), m.end()))
    return intervals


def _in_intervals(pos: int, intervals: list[tuple[int, int]]) -> bool:
    for s, e in intervals:
        if s <= pos < e:
            return True
    return False


_COLON_ALL_HEADER_RE = re.compile(
    r"^(?:all\s+of\s+(?:these|the\s+following)(?:\s+(?:are\s+true|hold|are\s+met))?"
    r"|these\s+(?:\d+|two|three|four|five|six|seven|eight|nine|ten)\s+(?:things|conditions)"
    r"|(?:\d+|two|three|four|five|six|seven|eight|nine|ten)\s+(?:things|conditions)(?:\s+(?:come\s+together|hold|are\s+met))?)\s*:\s*",
    re.I,
)
_COLON_ANY_HEADER_RE = re.compile(
    r"^(?:any\s+(?:one\s+)?of\s+(?:these|the\s+following)(?:\s+(?:is\s+true|holds|is\s+met))?"
    r"|at\s+least\s+one\s+of\s+(?:these|the\s+following)(?:\s+(?:is\s+true|holds|is\s+met))?"
    r"|one\s+or\s+more\s+of\s+(?:these|the\s+following)"
    r"|either\s+of\s+(?:these|the\s+following)(?:\s+(?:is\s+true|holds))?)\s*:\s*",
    re.I,
)


def _strip_transitions(text: str) -> str:
    s = text.strip()
    # Strip optional numbered list marker like "__PAREN_0__" if it's purely e.g. (1), (2) — handled at leaf/cond
    s = re.sub(
        r"^(?:(?:and|or)\s+)?on\s+top\s+of\s+(?:(?:both|all)\s+of\s+(?:those|these|them)|that),?\s*",
        "",
        s,
        flags=re.I,
    )
    s = re.sub(r"^(?:in\s+addition|furthermore|moreover),?\s*", "", s, flags=re.I)
    return s.strip()


def _tokenize_structure(text: str) -> list[tuple[str, int, int, str]]:
    """Find structural tokens (both, either, and, or, comma, semi, colon_all, colon_any) outside protected spans."""
    prot = _protected_intervals(text)
    tok_pat = re.compile(
        r"\bboth\b|\beither\b|\band\b|\bor\b|;|,",
        re.I,
    )
    tokens: list[tuple[str, int, int, str]] = []
    for m in tok_pat.finditer(text):
        if _in_intervals(m.start(), prot):
            continue
        raw = m.group(0)
        low = raw.lower()
        if low == "both":
            # Guard against "both of those"
            if re.match(r"\s+of\b", text[m.end() :], re.I):
                continue
            tokens.append(("BOTH", m.start(), m.end(), raw))
        elif low == "either":
            if re.match(r"\s+of\b", text[m.end() :], re.I):
                continue
            tokens.append(("EITHER", m.start(), m.end(), raw))
        elif low == "and":
            tokens.append(("AND", m.start(), m.end(), raw))
        elif low == "or":
            tokens.append(("OR", m.start(), m.end(), raw))
        elif low == ";":
            tokens.append(("SEMI", m.start(), m.end(), raw))
        elif low == ",":
            tokens.append(("COMMA", m.start(), m.end(), raw))
    return tokens


def _find_top_level_splits(text: str, list_mode: str | None = None) -> tuple[str | None, list[str]]:
    """
    Split text on top-level logical separators, respecting `both...and`, `either...or`,
    and nested colon headers (`all of these:`, `any one of these:`, `N things:`).
    Returns (group_op, parts) where group_op is "all", "any", or None (single unit).
    """
    tokens = _tokenize_structure(text)
    if not tokens:
        return None, [text]

    # Walk tokens with a stack of open brackets: ("BOTH"|"EITHER"|"COLON_ALL"|"COLON_ANY")
    # Also detect colon headers appearing inside text.
    colon_pat = re.compile(
        r"(?:^|(?<=[\s,;]))(?:"
        r"(?P<all>all\s+of\s+(?:these|the\s+following)(?:\s+(?:are\s+true|hold|are\s+met))?"
        r"|these\s+(?:\d+|two|three|four|five|six|seven|eight|nine|ten)\s+(?:things|conditions)"
        r"|(?:\d+|two|three|four|five|six|seven|eight|nine|ten)\s+(?:things|conditions)(?:\s+(?:come\s+together|hold|are\s+met))?)"
        r"|(?P<any>any\s+(?:one\s+)?of\s+(?:these|the\s+following)(?:\s+(?:is\s+true|holds|is\s+met))?"
        r"|at\s+least\s+one\s+of\s+(?:these|the\s+following)(?:\s+(?:is\s+true|holds|is\s+met))?"
        r"|one\s+or\s+more\s+of\s+(?:these|the\s+following)"
        r"|either\s+of\s+(?:these|the\s+following)(?:\s+(?:is\s+true|holds))?)"
        r")\s*:",
        re.I,
    )
    colon_events: list[tuple[str, int, int]] = []
    for cm in colon_pat.finditer(text):
        kind = "COLON_ALL" if cm.group("all") else "COLON_ANY"
        colon_events.append((kind, cm.start(), cm.end()))

    # Combine tokens and colon headers in position order.
    events: list[tuple[str, int, int, str]] = list(tokens)
    for kind, s, e in colon_events:
        events.append((kind, s, e, text[s:e]))
    events.sort(key=lambda x: (x[1], 0 if x[0].startswith("COLON") else 1))

    # Track stack and record top-level (depth==0) separator tokens.
    stack: list[str] = []
    top_seps: list[tuple[str, int, int]] = []

    i = 0
    while i < len(events):
        kind, s, e, _ = events[i]
        if kind == "BOTH":
            stack.append("BOTH")
        elif kind == "EITHER":
            stack.append("EITHER")
        elif kind in ("COLON_ALL", "COLON_ANY"):
            stack.append(kind)
        elif kind == "AND":
            if stack and stack[-1] == "BOTH":
                stack.pop()
            elif stack and stack[-1] == "COLON_ANY":
                # An AND terminates a nested COLON_ANY list if not preceded by OR?
                # Wait: in "all of these: A, any one of these: B, or C, and D", the AND closes COLON_ANY!
                stack.pop()
                if not stack:
                    top_seps.append((kind, s, e))
            elif not stack:
                top_seps.append((kind, s, e))
        elif kind == "OR":
            if stack and stack[-1] == "EITHER":
                stack.pop()
            elif stack and stack[-1] == "COLON_ALL":
                stack.pop()
                if not stack:
                    top_seps.append((kind, s, e))
            elif not stack:
                top_seps.append((kind, s, e))
        elif kind in ("SEMI", "COMMA"):
            if not stack:
                top_seps.append((kind, s, e))
        i += 1

    # Merge ", and" / ", or" / "; and" / "; or" into single separator spans
    merged_seps: list[tuple[str, int, int]] = []
    for kind, s, e in top_seps:
        if merged_seps and merged_seps[-1][0] in ("COMMA", "SEMI") and kind in ("AND", "OR"):
            prev_k, prev_s, prev_e = merged_seps[-1]
            if text[prev_e:s].strip() == "":
                merged_seps[-1] = (kind, prev_s, e)
                continue
        merged_seps.append((kind, s, e))

    if not merged_seps:
        return None, [text]

    has_and = any(k == "AND" for k, _, _ in merged_seps)
    has_or = any(k == "OR" for k, _, _ in merged_seps)
    has_semi = any(k == "SEMI" for k, _, _ in merged_seps)

    if list_mode == "all":
        group_op = "all"
    elif list_mode == "any":
        group_op = "any"
    elif has_and and not has_or:
        group_op = "all"
    elif has_or and not has_and:
        group_op = "any"
    elif has_and and has_or:
        # Should not happen per §1.7 ("Never a bare A and B or C"); prefer explicit SEMI/AND split if needed.
        group_op = "all"
    else:
        # Only commas or semicolons at top level (rare outside colon-header, e.g. inside colon header)
        if has_semi:
            group_op = "all"
        else:
            return None, [text]

    # Filter separators if `has_semi` and `list_mode is not None`:
    if has_semi:
        active_seps = [
            (k, s, e)
            for k, s, e in merged_seps
            if k in ("SEMI", "AND", "OR")
            and (k == "SEMI" or any(True for _ in [1]))
        ]
        # Only split on SEMI (and trailing `; and` / `; or` already merged into AND/OR at semi pos)
        semi_only = [
            (k, s, e)
            for k, s, e in merged_seps
            if text[s] == ";"
        ]
        if semi_only:
            active_seps = semi_only
    else:
        active_seps = merged_seps

    parts: list[str] = []
    last = 0
    for _, s, e in active_seps:
        chunk = text[last:s].strip()
        if chunk:
            parts.append(chunk)
        last = e
    tail = text[last:].strip()
    if tail:
        parts.append(tail)

    if len(parts) <= 1:
        return None, [text]

    # Strip leading "and " / "or " from parts after a semicolon split
    cleaned: list[str] = []
    for idx_p, p in enumerate(parts):
        if idx_p > 0:
            p = re.sub(r"^(?:and|or)\s+", "", p, flags=re.I).strip()
        cleaned.append(p)
    return group_op, cleaned


def _parse_condition(
    text: str,
    strings: list[str],
    parens: list[str],
    vlists: list[tuple[str, list[Any]]],
) -> dict[str, Any]:
    s = _strip_transitions(text)

    # 1. Check top-level splits first (depth-aware over both..and, either..or, colon headers)
    group_op, parts = _find_top_level_splits(s)
    if group_op is not None and len(parts) > 1:
        return {
            group_op: [_parse_condition(p, strings, parens, vlists) for p in parts]
        }

    # Empty condition list checks (§1.7) - anchored to full single unit
    if re.match(
        r"^(?:all|every)\s+of\s+an?\s+empty\s+list\s+of\s+conditions(?:\s+(?:are|is)\s+met)?(?:,\s*which\s+is\s+(?:always|never)\s+(?:true|false))?\.?$",
        s,
        re.I,
    ):
        return {"all": []}
    if re.match(
        r"^(?:any(?:\s+one)?)\s+of\s+an?\s+empty\s+list\s+of\s+conditions(?:\s+(?:are|is)\s+met)?(?:,\s*which\s+is\s+(?:always|never)\s+(?:true|false))?\.?$",
        s,
        re.I,
    ):
        return {"any": []}

    # 2. Check negation wrapper: "it is not the case that ..."
    not_m = re.match(r"^(?:it\s+is\s+)?not\s+the\s+case\s+that\s+(.+)$", s, re.I)
    if not_m:
        return {"not": _parse_condition(not_m.group(1), strings, parens, vlists)}

    # 3. Check `both <X> and <Y>`
    if re.match(r"^both\b", s, re.I) and not re.match(r"^both\s+of\b", s, re.I):
        rest = re.sub(r"^both\s+", "", s, count=1, flags=re.I)
        # Find the matching AND at depth 0 inside rest
        tokens = _tokenize_structure(rest)
        depth = 0
        split_span: tuple[int, int] | None = None
        for kind, ts, te, _ in tokens:
            if kind in ("BOTH", "EITHER"):
                depth += 1
            elif kind == "AND":
                if depth == 0:
                    split_span = (ts, te)
                    break
                depth -= 1
            elif kind == "OR" and depth > 0:
                depth -= 1
        if split_span is not None:
            left = rest[: split_span[0]].rstrip(", ").strip()
            right = rest[split_span[1] :].strip()
            return {
                "all": [
                    _parse_condition(left, strings, parens, vlists),
                    _parse_condition(right, strings, parens, vlists),
                ]
            }

    # 4. Check `either <X> or <Y>`
    if re.match(r"^either\b", s, re.I) and not re.match(r"^either\s+of\b", s, re.I):
        rest = re.sub(r"^either\s+", "", s, count=1, flags=re.I)
        tokens = _tokenize_structure(rest)
        depth = 0
        split_span = None
        for kind, ts, te, _ in tokens:
            if kind in ("BOTH", "EITHER"):
                depth += 1
            elif kind == "OR":
                if depth == 0:
                    split_span = (ts, te)
                    break
                depth -= 1
            elif kind == "AND" and depth > 0:
                depth -= 1
        if split_span is not None:
            left = rest[: split_span[0]].rstrip(", ").strip()
            right = rest[split_span[1] :].strip()
            return {
                "any": [
                    _parse_condition(left, strings, parens, vlists),
                    _parse_condition(right, strings, parens, vlists),
                ]
            }

    # 5. Check colon headers ("all of these: ...", "three things come together: ...", "any one of these: ...")
    cm_all = _COLON_ALL_HEADER_RE.match(s)
    if cm_all:
        body = s[cm_all.end() :].strip()
        _, cparts = _find_top_level_splits(body, list_mode="all")
        if len(cparts) == 1:
            return {"all": [_parse_condition(cparts[0], strings, parens, vlists)]}
        return {"all": [_parse_condition(p, strings, parens, vlists) for p in cparts]}

    cm_any = _COLON_ANY_HEADER_RE.match(s)
    if cm_any:
        body = s[cm_any.end() :].strip()
        _, cparts = _find_top_level_splits(body, list_mode="any")
        if len(cparts) == 1:
            return {"any": [_parse_condition(cparts[0], strings, parens, vlists)]}
        return {"any": [_parse_condition(p, strings, parens, vlists) for p in cparts]}

    # 6. Leaf condition
    return _parse_leaf(s, strings, parens, vlists)


def _slugify(phrase: str) -> str:
    cleaned = re.sub(r"__STR_\d+__|__VLIST_\d+__|__PAREN_\d+__", " ", phrase.lower())
    cleaned = re.sub(r"[^a-z0-9]+", "_", cleaned).strip("_")
    return cleaned[:48] or "unknown_fact"


def _resolve_fact_keyword(raw_phrase: str, full_leaf_unmasked: str) -> str:
    """Map a natural-English condition leaf phrase to an exact Keyword Table entry or unknown.<slug>."""
    p = full_leaf_unmasked.lower()
    lhs = raw_phrase.lower()

    # Check if there is a time-window clause like "in the 45 minutes before..." or "in the last 10 minutes"
    win_match = re.search(
        r"\bin\s+(?:the\s+)?(?:last\s+|past\s+|previous\s+)?(\d+)\s+minutes?(?:\s+before\s+(?:this|the)\s+\w+)?\b",
        p,
    )
    if not win_match:
        win_match = re.search(r"\b(?:over|within)\s+the\s+(?:last|past)\s+(\d+)\s+minutes?\b", p)

    if win_match:
        w = int(win_match.group(1))
        # 1) Failed logins (customer vs device)
        if re.search(r"\bfailed\b|\bfailed\s+to\s+log\s*in\b|\blogins?\b.*\bfailed\b|\bsuccess\s+equals\s+false\b", p):
            if re.search(r"\bsame\s+device\b|\bfrom\s+(?:the\s+)?same\s+device\b|\bthis\s+device\b", p):
                return "f.dev_fail_30m" if w == 30 else f"unknown.dev_fail_{w}m"
            return FAILED_LOGINS_WINDOW_MAP.get(w, f"unknown.failed_logins_{w}m")

        # 2) Device distinct customers ("different customers / people ... logins or transfers ... same device")
        if re.search(r"\b(?:different|distinct|unique)\s+(?:values\s+of\s+(?:event\.)?customer\.id|customers?|people|users?)\b", p) and re.search(
            r"\bdevice\b", p
        ):
            return "f.dev_people_60m" if w == 60 else f"unknown.dev_people_{w}m"

        # 3) Customer distinct devices ("different devices ... logins ... same customer")
        if re.search(r"\b(?:different|distinct|unique)\s+(?:values\s+of\s+(?:event\.)?device_id|devices?)\b", p):
            return "f.devices_60m" if w == 60 else f"unknown.devices_{w}m"

        # 4) Device big transfers/cashouts ("same device" + ("10000" or "transfers or mfs cash-outs"))
        if re.search(r"\bsame\s+device\b|\bfrom\s+this\s+device\b", p) and (
            "10000" in p or re.search(r"\btransfers?\s+or\s+mfs\s+cash[- ]?outs?\b", p)
        ):
            return "f.dev_big_60m" if w == 60 else f"unknown.dev_big_{w}m"

        # 5) Customer sum over transfers or logins
        if re.search(r"\btransfers?\s+or\s+logins?\b|\blogins?\s+or\s+transfers?\b", p) and re.search(
            r"\bsum\b|\btotal\b|\bamount\b", p
        ):
            return "f.cust_amt_60m" if w == 60 else f"unknown.cust_amt_{w}m"

        # 6) Distinct MFS agents
        if re.search(r"\b(?:different|distinct|unique)\s+(?:values\s+of\s+(?:event\.)?agent_id|(?:mfs\s+)?agents?)\b", p):
            return "f.agents_90m" if w == 90 else f"unknown.agents_{w}m"

        # 7) Distinct senders/payers to same payee
        if re.search(
            r"\b(?:different|distinct|unique)\s+(?:values\s+of\s+(?:event\.)?account_id|(?:\w+\s+){0,2}(?:senders?|payers?|accounts?))\b",
            p,
        ) and re.search(r"\bpayee\b|\bcounterparty\b|\bsame\s+recipient\b", p):
            if w == 15:
                return "f.senders_15m"
            if w == 30:
                return "f.cp_senders_30m"
            if w == 60:
                inc = bool(
                    re.search(
                        r"\b(?:(?:the\s+)?current\s+event\s+(?:(?:is\s+)?included|(?:also\s+)?counts)|including\s+(?:this|the\s+current)|plus\s+this|along\s+with\s+this|counting\s+this|with\s+this\s+\w+\s+included)\b",
                        p,
                    )
                )
                return "f.senders_to_cp_60m" if inc else "f.payers_60m"
            return f"unknown.payers_{w}m"

        # 8) Outgoing payments (sum vs count, including new-payee sum)
        is_outgoing = bool(
            re.search(
                r"\boutgoing\s+payments?\b|\boutbound\s+(?:count|transactions?|payments?)\b|\btransfers?,?\s+mfs\s+cash[- ]?outs?,?\s+card\s+payments?\s+or\s+bill\s+payments?\b",
                p,
            )
        )
        if is_outgoing:
            if re.search(r"\bsum\b|\btotal(?:\s+amount)?\b|\bspent\b|\bvolume\b", p):
                inc = bool(
                    re.search(
                        r"\b(?:(?:the\s+)?current\s+event\s+(?:(?:is\s+)?included|(?:also\s+)?counts)|including\s+(?:this|the\s+current)|together\s+with\s+this|plus\s+this|with\s+this\s+\w+\s+included)\b",
                        p,
                    )
                )
                if inc:
                    return "f.out_sum_30m_inc" if w == 30 else f"unknown.out_sum_{w}m_inc"
                return OUT_SUM_EXC_WINDOW_MAP.get(w, f"unknown.out_sum_{w}m")
            return OUT_COUNT_WINDOW_MAP.get(w, f"unknown.out_count_{w}m")

        # 9) Outgoing transfers to new payees sum (f.out_new_sum_90m)
        if re.search(r"\btransfers?\b", p) and re.search(
            r"\bsum\b|\btotal(?:\s+amount)?\b", p
        ) and re.search(r"\bnever\s+paid\s+before\b|\bfirst_seen\b|\bnew\s+payees?\b", p):
            return "f.out_new_sum_90m" if w == 90 else f"unknown.out_new_sum_{w}m"

        # 10) Card payment features
        if re.search(r"\bcard\s+payments?\b|\bsame\s+card\b|\bcard_id\b", p):
            if re.search(r"\blargest\b|\bmax(?:imum)?\b|\bbiggest\b|\bhighest\b", p):
                if w == 120:
                    return "f.card_max_120m"
                if w == 30:
                    return "f.card_max_30m"
                return f"unknown.card_max_{w}m"
            if re.search(r"\b100\b|\bsmall\s+card\b", p) and re.search(
                r"\bat\s+most\s+100\b|\bno\s+more\s+than\s+100\b|\b100\s+(?:taka\s+)?or\s+less\b|\bsmall\s+card\b",
                p,
            ):
                return "f.small_card_10m" if w == 10 else f"unknown.small_card_{w}m"
            return CARD_COUNT_WINDOW_MAP.get(w, f"unknown.card_count_{w}m")

        # 11) MFS cash-out features
        if re.search(r"\bmfs\s+cash[- ]?outs?\b|\bcash[- ]?outs?\b", p):
            if re.search(r"\blargest\b|\bmax(?:imum)?\b|\bbiggest\b|\bhighest\b", p):
                return "f.cash_max_45m" if w == 45 else f"unknown.cash_max_{w}m"
            if re.search(r"\bsame\s+customer\b", p):
                return "f.cash_count_60m" if w == 60 else f"unknown.cash_count_{w}m"
            return "f.cashouts_10m" if w == 10 else f"unknown.cashouts_{w}m"

        # 12) Bill payments
        if re.search(r"\bbill\s+payments?\b", p):
            return "f.bills_20m" if w == 20 else f"unknown.bills_{w}m"

        # 13) Transfers max
        if re.search(r"\btransfers?\b", p) and re.search(r"\blargest\b|\bmax(?:imum)?\b|\bbiggest\b|\bhighest\b", p):
            return "f.tr_max_60m" if w == 60 else f"unknown.tr_max_{w}m"

        return f"unknown.{_slugify(lhs)}_{w}m"

    # Non-windowed features: latest earlier ...
    if re.search(r"\bmemo\b|\bfree\s+text\b", lhs):
        if re.search(r"\blatest\s+earlier\b|\blast\s+earlier\b|\bprevious\b|\blast\s+(?:transfer|outgoing)\b", p):
            if re.search(r"\bmfs\s+cash[- ]?outs?\b|\boutgoing\b", p):
                return "f.last_out_memo"
            return "f.last_memo"
        return "event.memo"

    if re.search(r"\bmethod\b|\bhow\s+the\s+password\s+was\s+reset\b", lhs):
        if re.search(r"\blatest\s+earlier\b|\blast\s+password\s+reset\b|\bprevious\s+password\s+reset\b", p):
            return "f.last_reset_method"
        return "event.method"

    if re.search(r"\bnew\s+device\b|\bdevice\s+after\s+(?:the\s+)?(?:device\s+)?change\b", lhs):
        if re.search(r"\blatest\s+earlier\b|\blast\s+device\s+change\b|\bprevious\s+device\s+change\b", p):
            return "f.new_device"
        return "event.new_device_id"

    # Minutes since ...
    if re.search(r"\bminutes?\b|\bmins?\b|\bago\b|\bsince\b", p):
        if re.search(r"\bbeneficiary\b|\badded\s+(?:this\s+)?payee\b|\bsaved\s+(?:this\s+)?payee\b", p):
            return "counterparty.mins_since_beneficiary_add"
        if re.search(r"\bsim\b", p):
            return "f.mins_since_sim_swap"
        if re.search(r"\bdevice\s+change\b|\bmoved\s+the\s+account\b", p):
            return "f.mins_since_device_change"
        if re.search(r"\bpassword\b|\breset\b", p):
            return "f.mins_since_reset"
        if re.search(r"\boutgoing\s+payment\b|\btransfers?,?\s+mfs\s+cash[- ]?outs?,?\s+card\s+payments?\s+or\s+bill\s+payments?\b", p):
            return "f.mins_since_out"
        if re.search(r"\bfailed\b|\bfailed\s+log\s*in\b|\bsuccess\s+equals\s+false\b", p):
            return "f.mins_since_fail"
        if re.search(r"\blog\s*in\b|\blogged\s+in\b", p):
            return "f.mins_since_login"

    # Built-in facts
    if re.search(r"\bcould\s+still\s+spend\b|\bavailable\s+balance\b|\baccount\s+balance\b|\baccount's\s+balance\b", lhs):
        return "account.balance"

    if re.search(r"\bhour\b", lhs) and re.search(r"\bdhaka\b|\bclock\b|\bevent\s+happened\b|\btransaction\b|\bmoney-out\b", p):
        return "txn.hour"

    if re.search(r"\bpercentage\b|\bpercent\b|\bpct\b", lhs) and re.search(r"\bmonthly\b", lhs):
        return "txn.amount_pct_of_monthly_avg"

    if re.search(r"\baverage\s+monthly\s+outgoing\b|\bavg_monthly_out\b", lhs):
        return "event.customer.avg_monthly_out"

    if re.search(
        r"\bgeo\s+is\s+(?:the\s+)?(?:customer's\s+)?(?:usual\s+city|home)\b"
        r"|\bwhether\s+(?:the\s+)?(?:event(?:'s)?\s+)?(?:geo|location)\s+is\b"
        r"|\bfrom\s+(?:their|the\s+customer's)\s+(?:usual\s+city|home\s+geo|home\s+city)\b"
        r"|\baway\s+from\s+(?:their\s+usual|home)\b"
        r"|\boutside\s+(?:their|the\s+customer's)\s+usual\s+city\b"
        r"|\busual\s+city\s+or\s+district\s+matches\b",
        p,
    ):
        return "txn.geo_is_home"

    if re.search(r"\bconfirmed\b.*\bfraud", p):
        return "counterparty.confirmed_fraud"

    if re.search(r"\bdate\b.*\bfirst\s+paid\b|\bfirst\s+seen\s+date\b", lhs):
        return "event.counterparty.first_seen"

    if re.search(r"\bdays?\b.*\bfirst\s+paid\b|\bfirst\s+paid\b.*\bdays?\b", p):
        return "counterparty.first_seen_days"

    if re.search(r"\bnever\s+paid\s+before\b|\bpayee\s+(?:they|the\s+customer|this\s+customer)\s+has\s+never\s+paid\b|\bwhether\s+(?:the\s+)?payee\s+is\s+new\b|\bpayee\s+is\s+(?:not\s+)?new\b|\bexisting\s+payee\b", p):
        return "counterparty.is_new"

    # Event fields (36)
    if re.search(r"\baccount\s+was\s+opened\b|\baccount\s+age\b|\bsince\s+opening\b", lhs):
        return "event.customer.account_age_days"

    if re.search(r"\blast\s+active\b|\blast\s+activity\s+before\s+tonight\b", lhs):
        return "event.customer.last_active_days"

    if re.search(r"\busual\s+city\b|\bhome\s+(?:city|district|geo)\b", lhs):
        return "event.customer.home_geo"

    if re.search(r"\bwhere\s+(?:this|the)\s+event\s+was\s+made\b|\bevent(?:'s)?\s+(?:city|district|location|geo)\b|\bmade\s+in\b", lhs):
        return "event.geo"

    if re.search(r"\bcustomer(?:'s)?\s+segment\b|\bsegment\b|\belderly\b|\bsalaried\b|\bstudent\b|\bbusiness\b|\bexpat", p):
        return "event.customer.segment"

    if re.search(r"\bage\s+band\b|\baged\s+\d+", p):
        return "event.customer.age_band"

    if re.search(r"\bcustomer(?:'s)?\s+(?:id|identifier)\b|\bthe\s+customer\s+is\b", lhs):
        return "event.customer.id"

    if re.search(r"\bamount\b", lhs):
        return "event.amount"

    if re.search(r"\brail\b|\bsent\s+by\s+(?:npsb|beftn|rtgs|internal)\b|\bover\s+(?:npsb|beftn|rtgs|internal)\b|\binternal\s+transfer\b", p):
        return "event.rail"

    if re.search(r"\bsaved\s+(?:as\s+a\s+)?payee(?:'s)?\s+bank\b|\bbeneficiary(?:'s)?\s+bank\b", lhs):
        return "event.beneficiary.bank"

    if re.search(r"\bsaved\s+(?:as\s+a\s+)?payee(?:'s)?\s+name\b|\bbeneficiary(?:'s)?\s+name\b", lhs):
        return "event.beneficiary.name"

    if re.search(r"\baccount\s+saved\s+as\s+a\s+payee\b|\bbeneficiary(?:'s)?\s+account\b|\bsaved\s+payee(?:'s)?\s+account\b", lhs):
        return "event.beneficiary.account_id"

    if re.search(r"\bpayee(?:'s)?\s+bank\b|\bcounterparty(?:'s)?\s+bank\b", lhs):
        return "event.counterparty.bank"

    if re.search(r"\bpayee(?:'s)?\s+name\b|\bcounterparty(?:'s)?\s+name\b", lhs):
        return "event.counterparty.name"

    if re.search(r"\bpayee(?:'s)?\s+account\b|\bcounterparty(?:'s)?\s+account\b", lhs):
        return "event.counterparty.account_id"

    if re.search(r"\bcustomer(?:'s)?\s+(?:own\s+)?account\b|\baccount\s+id\b|\bsender(?:'s)?\s+account\b", lhs):
        return "event.account_id"

    if re.search(r"\bmerchant(?:'s)?\s+category\b|\bwhat\s+the\s+merchant\s+sells\b", lhs):
        return "event.merchant.category"

    if re.search(r"\bmerchant(?:'s)?\s+country\b", lhs):
        return "event.merchant.country"

    if re.search(r"\bmerchant\b", lhs):
        return "event.merchant.id"

    if re.search(r"\bhow\s+the\s+card\s+was\s+used\b|\bentry\s+mode\b|\bonline\b|\bpoint\s+of\s+sale\b|\bpos\b", p):
        return "event.entry_mode"

    if re.search(r"\bcard\s+used\b|\bcard\s+id\b", lhs):
        return "event.card_id"

    if re.search(r"\bmfs\s+agent\b|\bagent\s+who\s+paid\b|\bagent\s+id\b", lhs):
        return "event.agent_id"

    if re.search(r"\bkind\s+of\s+bill\b|\bbiller\s+category\b|\bbill\s+category\b", lhs):
        return "event.biller_category"

    if re.search(r"\bwhere\s+the\s+remittance\s+came\s+from\b|\bsource\s+country\b|\bremittance\s+country\b", lhs):
        return "event.source_country"

    if re.search(r"\bwho\s+paid\s+the\s+salary\b|\bsalary\s+source\b|\bthe\s+source\b", lhs):
        return "event.source"

    if re.search(r"\bwhether\s+the\s+login\s+worked\b|\blogin\s+(?:worked|succeeded|failed|success)\b|\bsuccess\b", p):
        return "event.success"

    if re.search(r"\bdevice\s+before\s+(?:the\s+)?(?:device\s+)?change\b|\bold\s+device\b", lhs):
        return "event.old_device_id"

    if re.search(r"\bdevice\s+used\b|\bdevice\s+id\b", lhs):
        return "event.device_id"

    if re.search(r"\bseq\s+of\s+the\s+earlier\s+event\b|\bearlier\s+event\s+seq\b|\bref(?:erenced)?\s+seq\b|\bseq\b.*\bverdict\b", lhs):
        return "event.ref_seq"

    if re.search(r"\b(?:the\s+)?verdict\b|\banalyst\s+verdict\s+is\b", lhs):
        return "event.verdict"

    if re.search(r"\bevent\s+type\b|\btype\s+of\s+event\b", lhs):
        return "event.type"

    if re.search(r"\b(?:it's|it\s+is|this\s+is|the\s+event\s+is)\s+an?\s+", p):
        for pat, _ in _PLAIN_EVENT_TYPES:
            if pat.search(p):
                return "event.type"

    # Unrecognized / intentionally undefined fact (e.g. external risk score)
    return f"unknown.{_slugify(lhs)}"


def _strip_feature_subclauses(text: str) -> str:
    """Remove inner filter/window descriptions before parsing the outer operator."""
    s = re.sub(
        r"\b(?:for|of|whose\s+(?:event\.)?amount\s+(?:is\s+)?|with\s+(?:an?\s+)?(?:event\.)?amount\s+(?:of\s+|is\s+)?)(?:at\s+most\s+100|100\s+(?:taka\s+)?or\s+less|no\s+more\s+than\s+100|at\s+least\s+10000|10000\s+(?:taka\s+)?or\s+more)\b",
        "__FILTER__",
        text,
        flags=re.I,
    )
    s = re.sub(
        r"\bwhose\s+(?:event\.)?(?:counterparty\.)?first_seen\s+is\s+(?:missing\s+or\s+null|null\s+or\s+missing|missing|null)\b",
        "__FILTER__",
        s,
        flags=re.I,
    )
    s = re.sub(
        r"\bwhose\s+(?:event\.)?success\s+(?:equals|is)\s+(?:false|true)\b",
        "__FILTER__",
        s,
        flags=re.I,
    )
    s = re.sub(
        r"\bin\s+the\s+(?:last\s+|past\s+|previous\s+)?\d+\s+minutes?(?:\s+before\s+(?:this|the)\s+\w+)?\b",
        "__WINDOW__",
        s,
        flags=re.I,
    )
    return s


def _parse_leaf(
    leaf_text: str,
    strings: list[str],
    parens: list[str],
    vlists: list[tuple[str, list[Any]]],
) -> dict[str, Any]:
    s = leaf_text.strip()
    # Remove leading numeric list markers like "(1)"
    s = re.sub(r"^__PAREN_\d+__\s*", lambda m: "" if parens[int(re.search(r"\d+", m.group(0)).group(0))].strip().isdigit() else m.group(0), s).strip()
    full_unmasked = _unmask_parens(s, parens)
    # Remove noise clarifying parens for cleaner operator extraction while keeping full_unmasked for fact resolution
    s_clean = _unmask_parens(s, parens)
    s_clean = re.sub(r"\(both\s+ends\s+of\s+the\s+window\s+included\)", "", s_clean, flags=re.I)
    s_clean = re.sub(r"\(values\s+of\s+different\s+types\s+differ\)", "", s_clean, flags=re.I)
    s_clean = re.sub(r"\s+", " ", s_clean).strip()

    # 1. Pre-masked list operators (__VLIST_k__)
    vm = re.search(r"__VLIST_(\d+)__", s_clean)
    if vm:
        op, val = vlists[int(vm.group(1))]
        lhs = (s_clean[: vm.start()] + " " + s_clean[vm.end() :]).strip()
        fact = _resolve_fact_keyword(lhs, full_unmasked)
        return {"fact": fact, "op": op, "value": val}

    s_outer = _strip_feature_subclauses(s_clean)

    # 2. is_missing ("is missing or null", "is null", "is missing")
    mm = re.search(
        r"\b(?:is|was)\s+(?:missing\s+or\s+null|null\s+or\s+missing|missing|null)\b",
        s_outer,
        re.I,
    )
    if mm:
        lhs = s_outer[: mm.start()].strip()
        fact = _resolve_fact_keyword(lhs, full_unmasked)
        return {"fact": fact, "op": "is_missing", "value": None}

    # 3. Age-band plain-word enum check (MUST precede generic `gte` for "aged 60 or more"!)
    age_band_pats: list[tuple[re.Pattern[str], str]] = [
        (re.compile(r"\b(?:aged\s+)?60\s*(?:\+|or\s+more|or\s+older|or\s+above)\b", re.I), "60+"),
        (re.compile(r"\b(?:aged\s+)?18\s*(?:to|-)\s*25\b", re.I), "18-25"),
        (re.compile(r"\b(?:aged\s+)?26\s*(?:to|-)\s*35\b", re.I), "26-35"),
        (re.compile(r"\b(?:aged\s+)?36\s*(?:to|-)\s*45\b", re.I), "36-45"),
        (re.compile(r"\b(?:aged\s+)?46\s*(?:to|-)\s*59\b", re.I), "46-59"),
    ]
    for apat, aval in age_band_pats:
        am = apat.search(s_outer)
        if am:
            op = "neq" if re.search(r"\bis\s+not\s+equal\s+to\b|\bis\s+something\s+other\s+than\b", s_outer[: am.start()], re.I) else "eq"
            return {"fact": "event.customer.age_band", "op": op, "value": aval}

    # 4. Explicit neq ("is not equal to", "is something other than", "does not equal")
    neq_m = re.search(
        r"\b(?:is\s+not\s+equal\s+to|is\s+something\s+other\s+than|does\s+not\s+equal)\s+",
        s_outer,
        re.I,
    )
    if neq_m:
        lhs = s_outer[: neq_m.start()].strip()
        rhs = s_outer[neq_m.end() :].strip()
        ok, val, _ = _parse_single_value_token(rhs, strings)
        if not ok:
            raise RuleCompilationError(f"Cannot parse neq value in: {s_clean}")
        fact = _resolve_fact_keyword(lhs, full_unmasked)
        return {"fact": fact, "op": "neq", "value": val}

    # 5. Explicit eq ("is equal to", "equals")
    eq_m = re.search(r"\b(?:is\s+equal\s+to|equals)\s+", s_outer, re.I)
    if eq_m:
        lhs = s_outer[: eq_m.start()].strip()
        rhs = s_outer[eq_m.end() :].strip()
        ok, val, _ = _parse_single_value_token(rhs, strings)
        if not ok:
            raise RuleCompilationError(f"Cannot parse eq value in: {s_clean}")
        fact = _resolve_fact_keyword(lhs, full_unmasked)
        return {"fact": fact, "op": "eq", "value": val}

    # 6. Numeric boundary comparisons (strip inner feature filter/window tokens first!)
    boundary_pats: list[tuple[re.Pattern[str], str]] = [
        (re.compile(r"\bat\s+least\s+(-?\d+)\b", re.I), "gte"),
        (
            re.compile(
                r"\b(-?\d+)\s*(?:taka|minutes?|mins?|days?|times?|hours?|%)?(?:\s+ago)?\s+or\s+more\b",
                re.I,
            ),
            "gte",
        ),
        (re.compile(r"\b(?:greater|more)\s+than\s+or\s+equal\s+to\s+(-?\d+)\b", re.I), "gte"),
        (re.compile(r">=\s*(-?\d+)\b"), "gte"),
        (re.compile(r"\b(?:no\s+more\s+than|at\s+most)\s+(-?\d+)\b", re.I), "lte"),
        (
            re.compile(
                r"\b(-?\d+)\s*(?:taka|minutes?|mins?|days?|times?|hours?|%)?(?:\s+ago)?\s+or\s+(?:less|fewer)\b",
                re.I,
            ),
            "lte",
        ),
        (re.compile(r"\b(?:less|fewer)\s+than\s+or\s+equal\s+to\s+(-?\d+)\b", re.I), "lte"),
        (re.compile(r"<=\s*(-?\d+)\b"), "lte"),
        (re.compile(r"\b(?:more|greater|higher|larger)\s+than\s+(-?\d+)\b", re.I), "gt"),
        (re.compile(r">\s*(-?\d+)\b"), "gt"),
        (re.compile(r"\b(?:less|fewer|lower|smaller)\s+than\s+(-?\d+)\b", re.I), "lt"),
        (re.compile(r"<\s*(-?\d+)\b"), "lt"),
    ]
    for bpat, bop in boundary_pats:
        bm = bpat.search(s_outer)
        if bm:
            val = int(bm.group(1))
            lhs = (s_outer[: bm.start()] + " " + s_outer[bm.end() :]).strip()
            fact = _resolve_fact_keyword(lhs, full_unmasked)
            return {"fact": fact, "op": bop, "value": val}

    # 7. Implicit eq with quoted string, boolean, number, or plain-word enum/idiom
    # Check quoted string / explicit type token first
    type_m = re.search(
        r"\b(?:is|was)\s+(?:the\s+(?:number|string|boolean)\s+)?(?:__STR_\d+__|-?\d+|true|false)\b",
        s_outer,
        re.I,
    )
    if type_m:
        lhs = s_outer[: type_m.start()].strip()
        rhs = re.sub(r"^(?:is|was)\s+", "", type_m.group(0), flags=re.I)
        ok, val, _ = _parse_single_value_token(rhs, strings)
        if ok:
            fact = _resolve_fact_keyword(lhs, full_unmasked)
            return {"fact": fact, "op": "eq", "value": val}

    # Check bare __STR_k__ at end or after preposition ("from __STR_0__", "written __STR_0__", "is __STR_0__")
    str_m = re.search(r"__STR_(\d+)__", s_outer)
    if str_m:
        val = strings[int(str_m.group(1))]
        lhs = (s_outer[: str_m.start()] + " " + s_outer[str_m.end() :]).strip()
        fact = _resolve_fact_keyword(lhs, full_unmasked)
        return {"fact": fact, "op": "eq", "value": val}

    # Check boolean/semantic built-in idioms
    fact_guess = _resolve_fact_keyword(s_outer, full_unmasked)
    if fact_guess == "counterparty.is_new":
        if re.search(r"\bnever\s+paid\b", s_outer, re.I):
            return {"fact": "counterparty.is_new", "op": "eq", "value": True}
        if re.search(
            r"\bnot\s+new\b|\bexisting\s+payee\b|\bfalse\b|\b(?:already\s+)?paid\s+(?:this\s+payee\s+)?before\b",
            s_outer,
            re.I,
        ):
            return {"fact": "counterparty.is_new", "op": "eq", "value": False}
        return {"fact": "counterparty.is_new", "op": "eq", "value": True}

    if fact_guess == "counterparty.confirmed_fraud":
        if re.search(r"\bfalse\b|\bnot\s+confirmed\b", s_outer, re.I):
            return {"fact": "counterparty.confirmed_fraud", "op": "eq", "value": False}
        return {"fact": "counterparty.confirmed_fraud", "op": "eq", "value": True}

    if fact_guess == "txn.geo_is_home":
        if re.search(
            r"\baway\s+from\b|\bnot\s+from\b|\boutside\b|\bdifferent\s+from\b|\bfalse\b",
            s_outer,
            re.I,
        ):
            return {"fact": "txn.geo_is_home", "op": "eq", "value": False}
        return {"fact": "txn.geo_is_home", "op": "eq", "value": True}

    if fact_guess == "event.success":
        if re.search(r"\bfailed\b|\bdid\s+not\s+work\b|\bunsuccessful\b|\bfalse\b", s_outer, re.I):
            return {"fact": "event.success", "op": "eq", "value": False}
        return {"fact": "event.success", "op": "eq", "value": True}

    if fact_guess == "event.rail":
        for rname in ("NPSB", "BEFTN", "RTGS", "INTERNAL"):
            if re.search(rf"\b{rname}\b", s_outer, re.I):
                return {"fact": "event.rail", "op": "eq", "value": rname}

    if fact_guess == "event.entry_mode":
        if re.search(r"\bonline\b", s_outer, re.I):
            return {"fact": "event.entry_mode", "op": "eq", "value": "ONLINE"}
        if re.search(r"\bpos\b|\bpoint\s+of\s+sale\b", s_outer, re.I):
            return {"fact": "event.entry_mode", "op": "eq", "value": "POS"}

    if fact_guess == "event.verdict":
        if re.search(r"\bfraud\w*\b", s_outer, re.I):
            return {"fact": "event.verdict", "op": "eq", "value": "FRAUD"}
        if re.search(r"\blegit\w*\b", s_outer, re.I):
            return {"fact": "event.verdict", "op": "eq", "value": "LEGIT"}

    if fact_guess == "event.customer.segment":
        for seg_pat, seg_val in (
            (r"\belderly\b", "ELDERLY"),
            (r"\bsalaried\b", "SALARIED"),
            (r"\bstudent\b", "STUDENT"),
            (r"\bbusiness\b", "BUSINESS"),
            (r"\bexpat\w*\b", "EXPAT_FAMILY"),
            (r"\bgeneral\b", "GENERAL"),
        ):
            if re.search(seg_pat, s_outer, re.I):
                return {"fact": "event.customer.segment", "op": "eq", "value": seg_val}

    if fact_guess == "event.type":
        for tpat, tval in _PLAIN_EVENT_TYPES:
            if tpat.search(s_outer):
                return {"fact": "event.type", "op": "eq", "value": tval}

    # Check bare number at end ("... is 0" / "... is 5")
    num_m = re.search(r"\b(?:is|was)\s+(-?\d+)\b", s_outer, re.I)
    if num_m:
        return {"fact": fact_guess, "op": "eq", "value": int(num_m.group(1))}

    # Fallback if an undefined fact had a boolean phrasing like "is active" / "is true"
    if fact_guess.startswith("unknown."):
        if re.search(r"\bfalse\b", s_outer, re.I):
            return {"fact": fact_guess, "op": "eq", "value": False}
        return {"fact": fact_guess, "op": "eq", "value": True}

    raise RuleCompilationError(f"Unable to extract operator/value from leaf: {s_clean}")


def _compile_rule_engine_a(rule_text: str) -> dict[str, Any]:
    """Compile a single English rule text using Engine A (deterministic semantic parser)."""
    masked_str, strings = _mask_strings(rule_text.strip())
    masked_paren, parens = _mask_parens(masked_str)
    masked_vlist, vlists = _mask_value_lists(masked_paren, strings)
    then_obj, stop, cond_text = _extract_outcome_and_condition(masked_vlist)
    when_ast = _parse_condition(cond_text, strings, parens, vlists)
    return {"when": when_ast, "then": then_obj, "stop": stop}


def parse_rule_deterministic(rule_id: str, text: str) -> dict[str, Any]:
    body = _compile_rule_engine_a(text)
    return {"id": rule_id, "when": body["when"], "then": body["then"], "stop": body["stop"]}
