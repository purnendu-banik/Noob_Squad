"""Live HTTP subprocess integration test using uvicorn and httpx over TCP."""

from __future__ import annotations

import asyncio
import socket
import subprocess
import sys
import time
from pathlib import Path

import httpx

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_live_uvicorn_http_health_and_concurrent_decide() -> None:
    port = _find_free_port()
    base_url = f"http://127.0.0.1:{port}"
    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "uvicorn",
            "main:app",
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            "--log-level",
            "warning",
        ],
        cwd=str(PROJECT_ROOT),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )

    try:
        async def _run() -> None:
            async with httpx.AsyncClient(base_url=base_url, timeout=8.0) as client:
                # Wait for /health readiness
                deadline = time.monotonic() + 15.0
                health_ok = False
                while time.monotonic() < deadline:
                    try:
                        r = await client.get("/health")
                        if r.status_code == 200 and r.json() == {"status": "ok"}:
                            health_ok = True
                            break
                    except httpx.HTTPError:
                        pass
                    await asyncio.sleep(0.1)
                assert health_ok, "Server did not become healthy within 15s"

                r_head_health = await client.head("/health")
                assert r_head_health.status_code == 200
                r_head_root = await client.head("/")
                assert r_head_root.status_code == 200

                session_id = "S-LIVE-HTTP-1"
                start_event = {
                    "session_id": session_id,
                    "seq": 1,
                    "ts": "2026-12-10T22:00:00+06:00",
                    "received_at": "2026-12-10T22:00:00+06:00",
                    "type": "SESSION_START",
                    "config": {
                        "night_start": "2026-12-10T22:00:00+06:00",
                        "night_end": "2026-12-11T04:00:00+06:00",
                        "hold_capacity_per_hour": 5,
                        "gap_timeout_ms": 1500,
                        "accounts": [
                            {"account_id": "A-LIVE-1", "customer_id": "C-LIVE-1", "balance": 50000}
                        ],
                        "rules": {
                            "version": "R-LIVE-1",
                            "default": {"decision": "APPROVE", "reason": "NONE"},
                            "rules": [
                                {
                                    "id": "R-1",
                                    "priority": 10,
                                    "enabled": True,
                                    "text": (
                                        "If the transaction amount is 20000 Taka or more, "
                                        "then hold it for the analysts as an account takeover, "
                                        "and keep checking the rest."
                                    ),
                                }
                            ],
                        },
                    },
                }

                t0 = time.monotonic()
                r_start = await client.post("/decide", json=start_event)
                assert time.monotonic() - t0 < 8.0
                assert r_start.status_code == 200
                assert r_start.json() == {
                    "decision": "ACK",
                    "reason_codes": ["NONE"],
                    "matched_rules": [],
                    "actions": [],
                }

                customer = {
                    "id": "C-LIVE-1",
                    "segment": "SALARIED",
                    "age_band": "26-35",
                    "account_age_days": 500,
                    "last_active_days": 2,
                    "avg_monthly_out": 20000,
                    "home_geo": "Dhaka",
                }

                events = [
                    {
                        "session_id": session_id,
                        "seq": 2,
                        "ts": "2026-12-10T22:01:00+06:00",
                        "received_at": "2026-12-10T22:01:01+06:00",
                        "type": "BILL_PAY",
                        "customer": customer,
                        "account_id": "A-LIVE-1",
                        "amount": 5000,
                        "biller_category": "ELECTRICITY",
                    },
                    {
                        "session_id": session_id,
                        "seq": 3,
                        "ts": "2026-12-10T22:02:00+06:00",
                        "received_at": "2026-12-10T22:02:01+06:00",
                        "type": "TRANSFER",
                        "customer": customer,
                        "account_id": "A-LIVE-1",
                        "amount": 25000,
                        "rail": "NPSB",
                        "device_id": "D-1",
                        "geo": "Dhaka",
                        "counterparty": {
                            "account_id": "X-99",
                            "bank": "City Bank",
                            "name": "Test Payee",
                            "first_seen": None,
                        },
                        "memo": "rent",
                    },
                    {
                        "session_id": session_id,
                        "seq": 4,
                        "ts": "2026-12-10T22:03:00+06:00",
                        "received_at": "2026-12-10T22:03:01+06:00",
                        "type": "CARD_TXN",
                        "customer": customer,
                        "account_id": "A-LIVE-1",
                        "amount": 25000,
                        "card_id": "CARD-1",
                        "merchant": {"id": "M-1", "category": "ELECTRONICS", "country": "BD"},
                        "entry_mode": "ONLINE",
                    },
                ]

                # Fire seq 4, 3, 2 concurrently out of order over real TCP
                t_wave = time.monotonic()
                resps = await asyncio.gather(
                    client.post("/decide", json=events[2]),
                    client.post("/decide", json=events[1]),
                    client.post("/decide", json=events[0]),
                )
                elapsed = time.monotonic() - t_wave
                assert elapsed < 4.0, f"Concurrent TCP wave took too long: {elapsed:.2f}s"

                by_seq = {seq: resp for seq, resp in zip((4, 3, 2), resps)}

                r2 = by_seq[2]
                assert r2.status_code == 200
                b2 = r2.json()
                assert b2["decision"] == "APPROVE"
                assert b2["reason_codes"] == ["NONE"]
                assert b2["matched_rules"] == []
                assert b2["balance_after"] == 45000

                r3 = by_seq[3]
                assert r3.status_code == 200
                b3 = r3.json()
                assert b3["decision"] == "HOLD"
                assert b3["reason_codes"] == ["ACCOUNT_TAKEOVER"]
                assert b3["matched_rules"] == ["R-1"]
                assert b3["balance_after"] == 20000

                r4 = by_seq[4]
                assert r4.status_code == 200
                b4 = r4.json()
                assert b4["decision"] == "DECLINE"
                assert b4["reason_codes"] == ["INSUFFICIENT_FUNDS"]
                assert b4["matched_rules"] == []
                assert b4["balance_after"] == 20000

        asyncio.run(_run())

        cli_proc = subprocess.run(
            [sys.executable, str(PROJECT_ROOT / "test_live_url.py"), base_url],
            cwd=str(PROJECT_ROOT),
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert cli_proc.returncode == 0, f"test_live_url.py failed:\n{cli_proc.stdout}\n{cli_proc.stderr}"
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
