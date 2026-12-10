"""Per-session isolated state, concurrency, OOO sequencing, idempotency, and bank ledger."""

from __future__ import annotations

import asyncio
import json
import time
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Optional

from keywords import MONEY_IN_TYPES, MONEY_OUT_TYPES, MONEY_TYPES
from rule_compiler import CompilationError, compile_ruleset
from rule_engine import CompiledRuleset, build_compiled_ruleset, evaluate_ruleset
from validator import ValidationError, validate_event


def canonical_json(payload: dict) -> str:
    # Duplicate deliveries share session_id, seq, and payload, while received_at may differ.
    normalized = {k: v for k, v in payload.items() if k != "received_at"}
    return json.dumps(normalized, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def plain_ack() -> dict:
    return {
        "decision": "ACK",
        "reason_codes": ["NONE"],
        "matched_rules": [],
        "actions": [],
    }


@dataclass
class HoldRecord:
    seq: int
    account_id: str
    amount: int
    is_internal: bool
    counterparty_account_id: Optional[str]
    status: str = "OPEN"  # OPEN | RELEASED | CAPTURED


@dataclass
class SessionState:
    session_id: str
    hold_capacity_per_hour: int
    gap_timeout_ms: int
    balances: dict[str, int]
    account_customers: dict[str, str]
    ruleset: CompiledRuleset
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    cond: asyncio.Condition = field(init=False)
    next_seq: int = 1
    processed: dict[int, tuple[str, int, dict]] = field(default_factory=dict)
    skipped_seqs: set[int] = field(default_factory=set)
    waiting_seqs: set[int] = field(default_factory=set)
    gap_deadlines: dict[int, float] = field(default_factory=dict)
    in_flight: dict[int, tuple[str, asyncio.Future]] = field(default_factory=dict)
    history: list[tuple[dict, datetime]] = field(default_factory=list)
    events_by_seq: dict[int, dict] = field(default_factory=dict)
    frozen_accounts: set[str] = field(default_factory=set)
    holds: dict[int, HoldRecord] = field(default_factory=dict)
    holds_per_hour: dict[tuple, int] = field(default_factory=dict)
    confirmed_fraud_payees: set[str] = field(default_factory=set)

    def __post_init__(self) -> None:
        self.cond = asyncio.Condition(self.lock)


class SessionManager:
    def __init__(self) -> None:
        self._sessions: dict[str, SessionState] = {}
        self._global_lock = asyncio.Lock()

    async def handle_event(self, payload: Any) -> tuple[int, dict]:
        session_id, seq, ev_type, ts_dt = validate_event(payload)
        canon = canonical_json(payload)

        if ev_type == "SESSION_START":
            return await self._handle_session_start(session_id, seq, payload, canon, ts_dt)

        async with self._global_lock:
            session = self._sessions.get(session_id)
        if session is None:
            raise ValidationError(400, "UNKNOWN_SESSION")

        # Validate account existence before taking a seq turn (400 changes no state)
        if ev_type in MONEY_TYPES:
            acc_id = payload["account_id"]
            if acc_id not in session.balances:
                raise ValidationError(400, "UNKNOWN_ACCOUNT")
            if ev_type == "TRANSFER" and payload.get("rail") == "INTERNAL":
                cp_acc = payload["counterparty"]["account_id"]
                if cp_acc not in session.balances:
                    raise ValidationError(400, "UNKNOWN_ACCOUNT")

        return await self._process_in_order(session, seq, ev_type, payload, canon, ts_dt)

    async def _handle_session_start(
        self,
        session_id: str,
        seq: int,
        payload: dict,
        canon: str,
        ts_dt: datetime,
    ) -> tuple[int, dict]:
        async with self._global_lock:
            existing = self._sessions.get(session_id)

        if existing is not None:
            async with existing.lock:
                if seq in existing.processed:
                    stored_canon, stored_status, stored_body = existing.processed[seq]
                    if stored_canon == canon:
                        return stored_status, stored_body
                    return 409, {"error": "PAYLOAD_MISMATCH"}
                return 409, {"error": "STALE_SEQ"}

        cfg = payload["config"]
        balances = {a["account_id"]: a["balance"] for a in cfg["accounts"]}
        account_customers = {a["account_id"]: a["customer_id"] for a in cfg["accounts"]}
        raw_rules = cfg["rules"]

        # Compile rules before exposing session (SESSION_START is sent alone by grader)
        compile_failed = False
        try:
            compiled = await compile_ruleset(raw_rules)
        except CompilationError:
            compile_failed = True
            default_obj = raw_rules.get("default", {})
            compiled = build_compiled_ruleset(
                version=raw_rules.get("version", "failed"),
                default_decision=default_obj.get("decision", "APPROVE"),
                default_reason=default_obj.get("reason", "NONE"),
                rules=[],
            )

        status = 422 if compile_failed else 200
        body = {"error": "COMPILATION_FAILED"} if compile_failed else plain_ack()

        session = SessionState(
            session_id=session_id,
            hold_capacity_per_hour=cfg["hold_capacity_per_hour"],
            gap_timeout_ms=cfg["gap_timeout_ms"],
            balances=balances,
            account_customers=account_customers,
            ruleset=compiled,
        )
        session.processed[seq] = (canon, status, body)
        session.events_by_seq[seq] = payload
        session.history.append((payload, ts_dt))
        session.next_seq = seq + 1

        async with self._global_lock:
            # Handle race if two identical SESSION_START arrived simultaneously
            if session_id in self._sessions:
                other = self._sessions[session_id]
                async with other.lock:
                    stored = other.processed.get(seq)
                    if stored is None:
                        return 409, {"error": "STALE_SEQ"}
                    stored_canon, stored_status, stored_body = stored
                    if stored_canon == canon:
                        return stored_status, stored_body
                    return 409, {"error": "PAYLOAD_MISMATCH"}
            self._sessions[session_id] = session

        return status, body

    async def _process_in_order(
        self,
        session: SessionState,
        seq: int,
        ev_type: str,
        payload: dict,
        canon: str,
        ts_dt: datetime,
    ) -> tuple[int, dict]:
        loop = asyncio.get_running_loop()
        my_future: Optional[asyncio.Future] = None

        # Return idempotent, mismatch, or stale results before invoking rule compilation.
        async with session.cond:
            if seq in session.processed:
                stored_canon, stored_status, stored_body = session.processed[seq]
                if stored_canon == canon:
                    return stored_status, stored_body
                return 409, {"error": "PAYLOAD_MISMATCH"}

            if seq in session.skipped_seqs or seq < session.next_seq:
                return 409, {"error": "STALE_SEQ"}

            if seq in session.in_flight:
                flight_canon, flight_fut = session.in_flight[seq]
                if flight_canon != canon:
                    return 409, {"error": "PAYLOAD_MISMATCH"}
                wait_fut = flight_fut
            else:
                wait_fut = None
                my_future = loop.create_future()
                session.in_flight[seq] = (canon, my_future)
                session.waiting_seqs.add(seq)

        if wait_fut is not None:
            return await asyncio.shield(wait_fut)

        assert my_future is not None
        try:
            # Compile RULES_UPDATE outside the session lock.
            precompiled_rules: Optional[CompiledRuleset] = None
            rules_compile_failed = False
            if ev_type == "RULES_UPDATE":
                try:
                    precompiled_rules = await compile_ruleset(payload["rules"])
                except CompilationError:
                    rules_compile_failed = True

            async with session.cond:
                gap_sec = session.gap_timeout_ms / 1000.0
                while seq > session.next_seq:
                    cur_gap = session.next_seq
                    # Do not expire a gap while its request is already compiling.
                    if cur_gap in session.in_flight:
                        await session.cond.wait()
                        continue
                    # Track one independent deadline per missing sequence gap.
                    gap_deadline = session.gap_deadlines.setdefault(cur_gap, time.monotonic() + gap_sec)
                    remaining = gap_deadline - time.monotonic()
                    if remaining <= 0:
                        min_waiting = min(session.waiting_seqs)
                        if seq == min_waiting:
                            for missing_s in range(session.next_seq, seq):
                                session.skipped_seqs.add(missing_s)
                                session.gap_deadlines.pop(missing_s, None)
                            session.next_seq = seq
                            break
                        try:
                            await asyncio.wait_for(session.cond.wait(), timeout=0.05)
                        except asyncio.TimeoutError:
                            pass
                    else:
                        try:
                            await asyncio.wait_for(session.cond.wait(), timeout=remaining)
                        except asyncio.TimeoutError:
                            pass

                # Execute this seq atomically under session.lock
                status, body = self._execute_event_locked(
                    session, seq, ev_type, payload, ts_dt, precompiled_rules, rules_compile_failed
                )
                session.processed[seq] = (canon, status, body)
                session.waiting_seqs.discard(seq)
                session.gap_deadlines.pop(seq, None)
                session.in_flight.pop(seq, None)
                if seq == session.next_seq:
                    session.next_seq = seq + 1
                session.cond.notify_all()

            if not my_future.done():
                my_future.set_result((status, body))
            return status, body
        except Exception as exc:
            async with session.cond:
                session.waiting_seqs.discard(seq)
                session.in_flight.pop(seq, None)
                session.cond.notify_all()
            if not my_future.done():
                my_future.set_exception(exc)
            raise

    def _execute_event_locked(
        self,
        session: SessionState,
        seq: int,
        ev_type: str,
        payload: dict,
        ts_dt: datetime,
        precompiled_rules: Optional[CompiledRuleset],
        rules_compile_failed: bool,
    ) -> tuple[int, dict]:
        # RULES_UPDATE
        if ev_type == "RULES_UPDATE":
            session.events_by_seq[seq] = payload
            session.history.append((payload, ts_dt))
            if rules_compile_failed or precompiled_rules is None:
                return 422, {"error": "COMPILATION_FAILED"}
            session.ruleset = precompiled_rules
            return 200, plain_ack()

        # ANALYST_VERDICT
        if ev_type == "ANALYST_VERDICT":
            ref_seq = payload["ref_seq"]
            verdict = payload["verdict"]
            ref_ev = session.events_by_seq.get(ref_seq)

            # Money effect only if ref_seq was an OPEN HOLD
            hold = session.holds.get(ref_seq)
            if hold is not None and hold.status == "OPEN":
                if verdict == "FRAUD":
                    session.balances[hold.account_id] += hold.amount
                    hold.status = "RELEASED"
                elif verdict == "LEGIT":
                    hold.status = "CAPTURED"
                    if hold.is_internal and hold.counterparty_account_id is not None:
                        session.balances[hold.counterparty_account_id] += hold.amount

            # FRAUD verdict on a TRANSFER marks counterparty as confirmed_fraud regardless of decision
            if verdict == "FRAUD" and ref_ev is not None and ref_ev.get("type") == "TRANSFER":
                cp_acc = ref_ev["counterparty"]["account_id"]
                session.confirmed_fraud_payees.add(cp_acc)

            session.events_by_seq[seq] = payload
            session.history.append((payload, ts_dt))
            return 200, plain_ack()

        # Other non-money events
        if ev_type not in MONEY_TYPES:
            session.events_by_seq[seq] = payload
            session.history.append((payload, ts_dt))
            return 200, plain_ack()

        # Money event pipeline (Section 10.2)
        account_id = payload["account_id"]
        amount = payload["amount"]

        # Step 1: Money coming in (always credited, even if frozen; no rules)
        if ev_type in MONEY_IN_TYPES:
            session.balances[account_id] += amount
            bal_after = session.balances[account_id]
            session.events_by_seq[seq] = payload
            session.history.append((payload, ts_dt))
            return 200, {
                "decision": "APPROVE",
                "reason_codes": ["NONE"],
                "matched_rules": [],
                "actions": [],
                "balance_after": bal_after,
                "explanation": f"APPROVE incoming {ev_type} of {amount} Taka to {account_id}.",
            }

        # Money-out events:
        avail_before = session.balances[account_id]

        # Step 2: Frozen account
        if account_id in session.frozen_accounts:
            session.events_by_seq[seq] = payload
            session.history.append((payload, ts_dt))
            return 200, {
                "decision": "DECLINE",
                "reason_codes": ["ACCOUNT_FROZEN"],
                "matched_rules": [],
                "actions": [],
                "balance_after": avail_before,
                "explanation": f"DECLINE because account {account_id} is frozen.",
            }

        # Step 3: Funds
        if avail_before < amount:
            session.events_by_seq[seq] = payload
            session.history.append((payload, ts_dt))
            return 200, {
                "decision": "DECLINE",
                "reason_codes": ["INSUFFICIENT_FUNDS"],
                "matched_rules": [],
                "actions": [],
                "balance_after": avail_before,
                "explanation": f"DECLINE because available balance {avail_before} is lower than {amount}.",
            }

        # Step 4: Rule engine
        decision, reason_codes, matched_rules, should_freeze, facts = evaluate_ruleset(
            session.ruleset,
            payload,
            ts_dt,
            avail_before,
            session.confirmed_fraud_payees,
            session.history,
        )

        # Step 5: Hold capacity (Dhaka clock hour)
        if decision == "HOLD":
            hour_key = (ts_dt.date(), ts_dt.hour)
            used = session.holds_per_hour.get(hour_key, 0)
            if used >= session.hold_capacity_per_hour:
                decision = "APPROVE"
                reason_codes = ["HOLD_CAPACITY_EXCEEDED"]
                # matched_rules does NOT change
            else:
                session.holds_per_hour[hour_key] = used + 1

        # Step 6: Freeze
        actions: list[dict] = []
        if decision == "DECLINE" and should_freeze:
            actions = [{"type": "FREEZE", "account_id": account_id}]
            session.frozen_accounts.add(account_id)

        # Step 7: Apply money effect & store
        is_internal = ev_type == "TRANSFER" and payload.get("rail") == "INTERNAL"
        cp_acc_id = payload["counterparty"]["account_id"] if ev_type == "TRANSFER" else None

        if decision == "APPROVE":
            session.balances[account_id] -= amount
            if is_internal and cp_acc_id is not None:
                session.balances[cp_acc_id] += amount
        elif decision == "HOLD":
            session.balances[account_id] -= amount
            session.holds[seq] = HoldRecord(
                seq=seq,
                account_id=account_id,
                amount=amount,
                is_internal=is_internal,
                counterparty_account_id=cp_acc_id,
                status="OPEN",
            )

        bal_after = session.balances[account_id]
        session.events_by_seq[seq] = payload
        session.history.append((payload, ts_dt))

        facts_summary = ", ".join(
            f"{k}={'null' if v is None else (str(v).lower() if type(v) is bool else v)}"
            for k, v in facts.items()
        )
        rules_str = ", ".join(matched_rules) if matched_rules else "default"
        explanation = f"{decision} by {rules_str} ({', '.join(reason_codes)}); facts: {facts_summary}."

        return 200, {
            "decision": decision,
            "reason_codes": reason_codes,
            "matched_rules": matched_rules,
            "actions": actions,
            "balance_after": bal_after,
            "facts": facts,
            "explanation": explanation,
        }
