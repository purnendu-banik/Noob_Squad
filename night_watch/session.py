"""Session management, out-of-order reorder buffer, and 7-step bank ledger pipeline."""

from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass, field
from typing import Any

from .compiler import RuleCompilationError, compile_ruleset
from .evaluator import evaluate_compiled_ruleset
from .validation import MONEY_IN_TYPES, MONEY_TYPES, validate_event

MAX_GAP_WAIT_SECONDS = 6.5


def canonical_payload(event: dict[str, Any]) -> str:
    """Serialize an event canonically excluding non-semantic arrival metadata (received_at)."""
    normalized = {k: v for k, v in event.items() if k != "received_at"}
    return json.dumps(normalized, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _ack_body() -> dict[str, Any]:
    return {
        "decision": "ACK",
        "reason_codes": ["NONE"],
        "matched_rules": [],
        "actions": [],
    }


def _format_facts(facts: dict[str, Any]) -> str:
    if not facts:
        return "none"
    return ", ".join(f"{k}={json.dumps(v, ensure_ascii=False)}" for k, v in facts.items())


@dataclass
class BufferedEvent:
    event: dict[str, Any]
    canonical: str
    future: asyncio.Future[tuple[int, dict[str, Any]]]
    arrived_at: float


@dataclass
class SessionActor:
    """Per-session isolated state and sequential event processor."""

    session_id: str
    lock: asyncio.Lock
    initialized: bool = False
    next_seq: int = 1
    hold_capacity_per_hour: int = 0
    gap_timeout_ms: int = 1500
    session_accounts: set[str] = field(default_factory=set)
    balances: dict[str, int] = field(default_factory=dict)
    frozen_accounts: set[str] = field(default_factory=set)
    holds_used_by_hour: dict[str, int] = field(default_factory=dict)
    open_holds: dict[int, dict[str, Any]] = field(default_factory=dict)
    confirmed_fraud_payees: set[str] = field(default_factory=set)
    compiled_ruleset: dict[str, Any] = field(
        default_factory=lambda: {
            "version": "",
            "default": {"decision": "APPROVE", "reason": "NONE"},
            "rules": [],
            "enabled_fact_keywords": [],
        }
    )
    history: list[dict[str, Any]] = field(default_factory=list)
    processed_events_by_seq: dict[int, dict[str, Any]] = field(default_factory=dict)
    stored: dict[int, tuple[str, tuple[int, dict[str, Any]]]] = field(default_factory=dict)
    buffer: dict[int, BufferedEvent] = field(default_factory=dict)
    _timer_task: asyncio.Task[None] | None = field(default=None, repr=False)
    _gap_watching_seq: int | None = field(default=None, repr=False)
    _gap_started_at: float | None = field(default=None, repr=False)

    def _cancel_timer(self) -> None:
        current = asyncio.current_task()
        if (
            self._timer_task is not None
            and self._timer_task is not current
            and not self._timer_task.done()
        ):
            self._timer_task.cancel()
        self._timer_task = None

    def schedule_gap_timer(self) -> None:
        """Schedule (or reschedule) a gap timeout for the active missing seq."""
        self._cancel_timer()
        if not self.buffer:
            self._gap_watching_seq = None
            self._gap_started_at = None
            return
        loop = asyncio.get_running_loop()
        now = loop.time()
        if self._gap_watching_seq != self.next_seq or self._gap_started_at is None:
            self._gap_watching_seq = self.next_seq
            self._gap_started_at = now
        gap_deadline = self._gap_started_at + max(self.gap_timeout_ms, 0) / 1000.0
        http_budget_deadline = (
            min(entry.arrived_at for entry in self.buffer.values()) + MAX_GAP_WAIT_SECONDS
        )
        delay = max(0.0, min(gap_deadline, http_budget_deadline) - now)
        self._timer_task = loop.create_task(self._on_gap_timeout(delay, self.next_seq))

    async def _on_gap_timeout(self, delay: float, watched_seq: int) -> None:
        try:
            await asyncio.sleep(delay)
        except asyncio.CancelledError:
            return

        async with self.lock:
            self._timer_task = None
            if not self.buffer or self.next_seq != watched_seq or self.next_seq in self.buffer:
                if self.buffer:
                    self.schedule_gap_timer()
                return
            # Skip only the active contiguous missing block up to the earliest buffered seq.
            self.next_seq = min(self.buffer.keys())
            await self._drain_buffer_locked()
            self._gap_watching_seq = None
            self._gap_started_at = None
            if self.buffer:
                self.schedule_gap_timer()

    async def process_next_and_drain(
        self, event: dict[str, Any], canonical: str
    ) -> tuple[int, dict[str, Any]]:
        """Process the expected next_seq event and drain any contiguous buffered events."""
        self._cancel_timer()
        resp = await self._process_single_event(event, canonical)
        await self._drain_buffer_locked()
        self._gap_watching_seq = None
        self._gap_started_at = None
        if self.buffer:
            self.schedule_gap_timer()
        return resp

    async def _drain_buffer_locked(self) -> None:
        while self.next_seq in self.buffer:
            entry = self.buffer.pop(self.next_seq)
            resp = await self._process_single_event(entry.event, entry.canonical)
            if not entry.future.done():
                entry.future.set_result(resp)

    async def _process_single_event(
        self, event: dict[str, Any], canonical: str
    ) -> tuple[int, dict[str, Any]]:
        seq: int = event["seq"]
        event_type: str = event["type"]

        if event_type == "SESSION_START":
            resp = await self._handle_session_start(event)
        elif event_type == "RULES_UPDATE":
            resp = await self._handle_rules_update(event)
        elif event_type == "ANALYST_VERDICT":
            resp = self._handle_analyst_verdict(event)
        elif event_type in MONEY_TYPES:
            resp = self._handle_money_event(event)
        else:
            resp = (200, _ack_body())

        self.history.append(event)
        self.processed_events_by_seq[seq] = event
        self.stored[seq] = (canonical, resp)
        self.next_seq = seq + 1
        return resp

    async def _handle_session_start(self, event: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        config = event["config"]
        self.initialized = True
        self.hold_capacity_per_hour = config["hold_capacity_per_hour"]
        self.gap_timeout_ms = config["gap_timeout_ms"]
        self.balances = {acc["account_id"]: acc["balance"] for acc in config["accounts"]}
        self.session_accounts = set(self.balances.keys())

        rules_json = config["rules"]
        try:
            self.compiled_ruleset = await compile_ruleset(rules_json)
            return (200, _ack_body())
        except RuleCompilationError:
            self.compiled_ruleset = {
                "version": rules_json["version"],
                "default": dict(rules_json["default"]),
                "rules": [],
                "enabled_fact_keywords": [],
            }
            return (422, {"error": "COMPILATION_FAILED"})

    async def _handle_rules_update(self, event: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        try:
            self.compiled_ruleset = await compile_ruleset(event["rules"])
            return (200, _ack_body())
        except RuleCompilationError:
            # Keep the previous compiled ruleset active on failure.
            return (422, {"error": "COMPILATION_FAILED"})

    def _handle_analyst_verdict(self, event: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        ref_seq: int = event["ref_seq"]
        verdict: str = event["verdict"]

        hold = self.open_holds.get(ref_seq)
        if hold is not None and hold["open"]:
            hold["open"] = False
            if verdict == "FRAUD":
                self.balances[hold["account_id"]] += hold["amount"]
            elif verdict == "LEGIT":
                if hold["is_internal"] and hold["receiver_id"] is not None:
                    self.balances[hold["receiver_id"]] += hold["amount"]

        # Confirmed fraud payee applies to ANY processed TRANSFER (APPROVE, HOLD, or DECLINE).
        ref_event = self.processed_events_by_seq.get(ref_seq)
        if ref_event is not None and ref_event["type"] == "TRANSFER" and verdict == "FRAUD":
            self.confirmed_fraud_payees.add(ref_event["counterparty"]["account_id"])

        return (200, _ack_body())

    def _handle_money_event(self, event: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        seq: int = event["seq"]
        event_type: str = event["type"]
        account_id: str = event["account_id"]
        amount: int = event["amount"]

        # Step 1: Money coming in (always credits, even if frozen).
        if event_type in MONEY_IN_TYPES:
            self.balances[account_id] += amount
            balance_after = self.balances[account_id]
            return (
                200,
                {
                    "decision": "APPROVE",
                    "reason_codes": ["NONE"],
                    "matched_rules": [],
                    "actions": [],
                    "balance_after": balance_after,
                    "explanation": (
                        f"APPROVE {event_type} credit of {amount} Taka to {account_id}; "
                        f"balance_after={balance_after}."
                    ),
                },
            )

        # Step 2: Frozen account (money-out).
        if account_id in self.frozen_accounts:
            balance_after = self.balances[account_id]
            return (
                200,
                {
                    "decision": "DECLINE",
                    "reason_codes": ["ACCOUNT_FROZEN"],
                    "matched_rules": [],
                    "actions": [],
                    "balance_after": balance_after,
                    "explanation": (
                        f"DECLINE {event_type} of {amount} Taka (ACCOUNT_FROZEN): "
                        f"account {account_id} is frozen; balance_after={balance_after}."
                    ),
                },
            )

        # Step 3: Insufficient funds (money-out).
        avail_before = self.balances[account_id]
        if avail_before < amount:
            return (
                200,
                {
                    "decision": "DECLINE",
                    "reason_codes": ["INSUFFICIENT_FUNDS"],
                    "matched_rules": [],
                    "actions": [],
                    "balance_after": avail_before,
                    "explanation": (
                        f"DECLINE {event_type} of {amount} Taka (INSUFFICIENT_FUNDS): "
                        f"available balance {avail_before} is less than {amount}; "
                        f"balance_after={avail_before}."
                    ),
                },
            )

        # Step 4: Evaluate live ruleset.
        eval_res = evaluate_compiled_ruleset(
            self.compiled_ruleset,
            event,
            self.history,
            avail_before,
            self.confirmed_fraud_payees,
        )
        decision: str = eval_res["decision"]
        reason_codes: list[str] = list(eval_res["reason_codes"])
        matched_rules: list[str] = list(eval_res["matched_rules"])
        any_decline_freeze: bool = bool(eval_res["any_decline_freeze"])
        facts: dict[str, Any] = eval_res["facts"]

        # Step 5: Hold capacity (bucketed by Dhaka hour YYYY-MM-DDTHH).
        hour_bucket = event["ts"][:13]
        capacity_overridden = False
        if decision == "HOLD":
            used = self.holds_used_by_hour.get(hour_bucket, 0)
            if used >= self.hold_capacity_per_hour:
                decision = "APPROVE"
                reason_codes = ["HOLD_CAPACITY_EXCEEDED"]
                capacity_overridden = True

        # Step 6: Freeze (only on final DECLINE when any matched DECLINE rule has freeze=True).
        if decision == "DECLINE" and any_decline_freeze:
            actions: list[dict[str, str]] = [{"type": "FREEZE", "account_id": account_id}]
            self.frozen_accounts.add(account_id)
        else:
            actions = []

        # Step 7: Apply money effect and build response.
        is_internal = event_type == "TRANSFER" and event["rail"] == "INTERNAL"
        receiver_id = event["counterparty"]["account_id"] if is_internal else None

        if decision == "APPROVE":
            self.balances[account_id] -= amount
            if is_internal and receiver_id is not None:
                self.balances[receiver_id] += amount
        elif decision == "HOLD":
            self.balances[account_id] -= amount
            self.holds_used_by_hour[hour_bucket] = self.holds_used_by_hour.get(hour_bucket, 0) + 1
            self.open_holds[seq] = {
                "seq": seq,
                "account_id": account_id,
                "amount": amount,
                "is_internal": is_internal,
                "receiver_id": receiver_id,
                "open": True,
            }

        balance_after = self.balances[account_id]
        rules_desc = ", ".join(matched_rules) if matched_rules else "default"
        reasons_desc = ", ".join(reason_codes)
        extras = []
        if capacity_overridden:
            extras.append("hold capacity exceeded -> APPROVE")
        if actions:
            extras.append(f"account {account_id} frozen")
        extra_suffix = f" [{'; '.join(extras)}]" if extras else ""
        explanation = (
            f"{decision} by {rules_desc} ({reasons_desc}){extra_suffix}; "
            f"facts: {_format_facts(facts)}."
        )

        return (
            200,
            {
                "decision": decision,
                "reason_codes": reason_codes,
                "matched_rules": matched_rules,
                "actions": actions,
                "balance_after": balance_after,
                "facts": facts,
                "explanation": explanation,
            },
        )

    def shutdown(self) -> None:
        self._cancel_timer()
        for entry in self.buffer.values():
            if not entry.future.done():
                entry.future.cancel()
        self.buffer.clear()


class SessionManager:
    """Manages isolated concurrent sessions indexed by session_id."""

    def __init__(self) -> None:
        self._locks: dict[str, asyncio.Lock] = {}
        self._sessions: dict[str, SessionActor] = {}

    def _get_lock(self, session_id: str) -> asyncio.Lock:
        lock = self._locks.get(session_id)
        if lock is None:
            lock = asyncio.Lock()
            self._locks[session_id] = lock
        return lock

    async def handle_event(self, event: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        session_id = event.get("session_id")
        if not isinstance(session_id, str) or not session_id:
            err = validate_event(event, session_exists=False, session_accounts=None)
            return (400, {"error": err or "MISSING_FIELD"})

        lock = self._get_lock(session_id)
        future_to_wait: asyncio.Future[tuple[int, dict[str, Any]]] | None = None

        async with lock:
            actor = self._sessions.get(session_id)
            session_exists = actor is not None and actor.initialized
            session_accounts = actor.session_accounts if session_exists else None

            err = validate_event(
                event, session_exists=session_exists, session_accounts=session_accounts
            )
            if err is not None:
                return (400, {"error": err})

            seq: int = event["seq"]
            canonical = canonical_payload(event)

            if actor is None:
                actor = SessionActor(session_id=session_id, lock=lock)
                self._sessions[session_id] = actor

            if seq in actor.stored:
                stored_canonical, stored_resp = actor.stored[seq]
                if canonical == stored_canonical:
                    return stored_resp
                return (409, {"error": "PAYLOAD_MISMATCH"})

            if seq < actor.next_seq:
                return (409, {"error": "STALE_SEQ"})

            if seq == actor.next_seq:
                return await actor.process_next_and_drain(event, canonical)

            # Out-of-order future event (seq > actor.next_seq)
            if seq in actor.buffer:
                buf_entry = actor.buffer[seq]
                if canonical != buf_entry.canonical:
                    return (409, {"error": "PAYLOAD_MISMATCH"})
                future_to_wait = buf_entry.future
            else:
                loop = asyncio.get_running_loop()
                fut: asyncio.Future[tuple[int, dict[str, Any]]] = loop.create_future()
                actor.buffer[seq] = BufferedEvent(
                    event=event,
                    canonical=canonical,
                    future=fut,
                    arrived_at=loop.time(),
                )
                actor.schedule_gap_timer()
                future_to_wait = fut

        return await future_to_wait

    async def close(self) -> None:
        for actor in self._sessions.values():
            actor.shutdown()
