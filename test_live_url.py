"""Standalone CLI smoke test against a live deployed Night Watch URL."""

from __future__ import annotations

import asyncio
import copy
import json
import os
import sys
import time
from pathlib import Path

import httpx

DEFAULT_FIXTURE_PATH = (
    Path(__file__).resolve().parent / "tests" / "fixtures" / "Night_Watch_Night_0.json"
)

MONEY_EVENT_TYPES = {
    "TRANSFER",
    "MFS_CASHOUT",
    "CARD_TXN",
    "BILL_PAY",
    "SALARY_CREDIT",
    "REMITTANCE_IN",
}


def _find_fixture(explicit_path: str | None = None) -> Path:
    if explicit_path:
        p = Path(explicit_path)
        if not p.is_file():
            raise FileNotFoundError(f"Fixture not found: {p}")
        return p
    env_path = os.environ.get("NIGHT_0_PATH")
    if env_path:
        p = Path(env_path)
        if not p.is_file():
            raise FileNotFoundError(f"Fixture not found from NIGHT_0_PATH: {p}")
        return p
    if DEFAULT_FIXTURE_PATH.is_file():
        return DEFAULT_FIXTURE_PATH
    raise FileNotFoundError(f"Fixture not found: {DEFAULT_FIXTURE_PATH}")


def _assert_delivery_matches(delivery: dict, resp: httpx.Response) -> None:
    seq = delivery["event"]["seq"]
    expected_status = delivery["status"]
    expected_body = delivery["body"]

    assert resp.status_code == expected_status, (
        f"seq={seq}: status {resp.status_code} != {expected_status}: {resp.text}"
    )
    actual = resp.json()

    for key in ("decision", "reason_codes", "matched_rules", "actions"):
        assert actual.get(key) == expected_body[key], (
            f"seq={seq} {key}: {actual.get(key)!r} != {expected_body[key]!r}"
        )

    if "balance_after" in expected_body:
        assert actual.get("balance_after") == expected_body["balance_after"], (
            f"seq={seq} balance_after: {actual.get('balance_after')!r} != {expected_body['balance_after']!r}"
        )

    if "facts" in expected_body:
        assert actual.get("facts") == expected_body["facts"], (
            f"seq={seq} facts: {actual.get('facts')!r} != {expected_body['facts']!r}"
        )

    if delivery["event"]["type"] in MONEY_EVENT_TYPES:
        assert isinstance(actual.get("explanation"), str) and actual["explanation"].strip(), (
            f"seq={seq}: expected non-empty explanation on money event"
        )


async def run_checks(base_url: str, fixture_path: str | None = None) -> None:
    base = base_url.rstrip("/")
    night0 = json.loads(_find_fixture(fixture_path).read_text(encoding="utf-8"))
    live_session_id = f"S-LIVE-{int(time.time() * 1000)}"

    deliveries = []
    for d in night0["deliveries"]:
        copied = copy.deepcopy(d)
        copied["event"]["session_id"] = live_session_id
        deliveries.append(copied)

    async with httpx.AsyncClient(timeout=20.0) as client:
        # 1. Health checks (GET and HEAD)
        r_get = await client.get(f"{base}/health")
        assert r_get.status_code == 200, f"GET /health failed: {r_get.status_code} {r_get.text}"
        assert r_get.json() == {"status": "ok"}, f"GET /health body mismatch: {r_get.json()!r}"
        print(f"GET /health -> {r_get.status_code} {r_get.json()}")

        r_head = await client.head(f"{base}/health")
        assert r_head.status_code == 200, f"HEAD /health failed: {r_head.status_code}"
        print(f"HEAD /health -> {r_head.status_code}")

        # 2. Validation checks (400 MALFORMED_JSON and 400 UNKNOWN_SESSION)
        r_bad_json = await client.post(
            f"{base}/decide",
            content=b"{not-valid-json",
            headers={"Content-Type": "application/json"},
        )
        assert r_bad_json.status_code == 400, f"Expected 400, got {r_bad_json.status_code}"
        assert r_bad_json.json() == {"error": "MALFORMED_JSON"}, r_bad_json.text
        print(f"MALFORMED_JSON check -> {r_bad_json.status_code} {r_bad_json.json()}")

        r_unknown_sess = await client.post(
            f"{base}/decide",
            json={
                "session_id": f"{live_session_id}-MISSING",
                "seq": 2,
                "type": "SIM_SWAP",
                "ts": "2026-12-10T22:40:00+06:00",
                "received_at": "2026-12-10T22:40:00+06:00",
                "customer": {
                    "id": "C-1",
                    "segment": "GENERAL",
                    "age_band": "26-35",
                    "account_age_days": 100,
                    "last_active_days": 1,
                    "avg_monthly_out": 1000,
                    "home_geo": "Dhaka",
                },
            },
        )
        assert r_unknown_sess.status_code == 400, (
            f"Expected 400, got {r_unknown_sess.status_code}: {r_unknown_sess.text}"
        )
        assert r_unknown_sess.json() == {"error": "UNKNOWN_SESSION"}, r_unknown_sess.text
        print(f"UNKNOWN_SESSION check -> {r_unknown_sess.status_code} {r_unknown_sess.json()}")

        # 3. Night 0 replay (sequential + concurrent [4, 3] OOO wave with 50ms stagger)
        idx = 0
        while idx < len(deliveries):
            d = deliveries[idx]
            if d.get("wave") == "ooo":
                block_id = d.get("block")
                wave = []
                while idx < len(deliveries) and (
                    deliveries[idx].get("wave") == "ooo"
                    and deliveries[idx].get("block") == block_id
                ):
                    wave.append(deliveries[idx])
                    idx += 1

                # Fire out-of-order block concurrently with a 50ms stagger (seq 4 then seq 3).
                wave_sorted = sorted(wave, key=lambda item: item["event"]["seq"], reverse=True)

                async def _send_staggered(item: dict, delay_s: float) -> tuple[dict, httpx.Response]:
                    if delay_s > 0:
                        await asyncio.sleep(delay_s)
                    resp = await client.post(f"{base}/decide", json=item["event"])
                    return item, resp

                results = await asyncio.gather(
                    *[_send_staggered(item, i * 0.05) for i, item in enumerate(wave_sorted)]
                )
                for item, resp in results:
                    _assert_delivery_matches(item, resp)
                    print(
                        f"OOO seq={item['event']['seq']} ({item['event']['type']}) -> "
                        f"{resp.status_code} {resp.json()['decision']}"
                    )
            else:
                resp = await client.post(f"{base}/decide", json=d["event"])
                _assert_delivery_matches(d, resp)
                print(
                    f"seq={d['event']['seq']} ({d['event']['type']}) -> "
                    f"{resp.status_code} {resp.json()['decision']}"
                )
                idx += 1

    print(f"ALL LIVE CHECKS PASSED for {base} (session_id={live_session_id})")


def main() -> None:
    if len(sys.argv) < 2:
        print("Usage: uv run python test_live_url.py <BASE_URL> [fixture_path]", file=sys.stderr)
        sys.exit(2)
    base_url = sys.argv[1]
    fixture_path = sys.argv[2] if len(sys.argv) > 2 else None
    asyncio.run(run_checks(base_url, fixture_path))


if __name__ == "__main__":
    main()
