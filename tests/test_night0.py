"""Night 0 end-to-end replay test against Night_Watch_Night_0.json."""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path

import httpx

from night_watch.app import app

NIGHT_0_PATH = Path(
    os.environ.get(
        "NIGHT_0_PATH",
        Path(__file__).resolve().parent / "fixtures" / "Night_Watch_Night_0.json",
    )
)

MONEY_EVENT_TYPES = {
    "TRANSFER",
    "MFS_CASHOUT",
    "CARD_TXN",
    "BILL_PAY",
    "SALARY_CREDIT",
    "REMITTANCE_IN",
}


def _assert_delivery_matches(delivery: dict, resp: httpx.Response) -> None:
    expected_status = delivery["status"]
    expected_body = delivery["body"]
    event_type = delivery["event"]["type"]

    assert resp.status_code == expected_status, (
        f"seq={delivery['event']['seq']} status={resp.status_code} != {expected_status}: {resp.text}"
    )
    actual = resp.json()

    for key in ("decision", "reason_codes", "matched_rules", "actions"):
        assert actual.get(key) == expected_body[key], (
            f"seq={delivery['event']['seq']} key={key}: {actual.get(key)!r} != {expected_body[key]!r}"
        )

    if "balance_after" in expected_body:
        assert actual.get("balance_after") == expected_body["balance_after"]
    else:
        assert actual.get("balance_after") is None

    if "facts" in expected_body:
        assert actual.get("facts") == expected_body["facts"], (
            f"seq={delivery['event']['seq']} facts mismatch: {actual.get('facts')!r} != {expected_body['facts']!r}"
        )

    if event_type in MONEY_EVENT_TYPES:
        explanation = actual.get("explanation")
        assert isinstance(explanation, str) and len(explanation.strip()) > 0, (
            f"seq={delivery['event']['seq']} missing non-empty explanation on money event"
        )


def test_night0_replay_with_ooo_staggered_wave() -> None:
    fixture = json.loads(NIGHT_0_PATH.read_text(encoding="utf-8"))
    deliveries = fixture["deliveries"]
    waves = fixture["waves"]

    async def _run() -> None:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            i = 0
            while i < len(deliveries):
                d = deliveries[i]
                if d["wave"] == "seq":
                    resp = await client.post("/decide", json=d["event"])
                    _assert_delivery_matches(d, resp)
                    i += 1
                elif d["wave"] == "ooo":
                    block_idx = d["block"]
                    block_deliveries: list[dict] = []
                    while (
                        i < len(deliveries)
                        and deliveries[i]["wave"] == "ooo"
                        and deliveries[i]["block"] == block_idx
                    ):
                        block_deliveries.append(deliveries[i])
                        i += 1

                    by_seq = {item["event"]["seq"]: item for item in block_deliveries}
                    order = waves[block_idx]["order"]
                    assert order == [4, 3]

                    async def _send_after(item: dict, delay_s: float) -> tuple[dict, httpx.Response]:
                        if delay_s > 0:
                            await asyncio.sleep(delay_s)
                        r = await client.post("/decide", json=item["event"])
                        return item, r

                    tasks = [
                        asyncio.create_task(_send_after(by_seq[seq_num], idx * 0.05))
                        for idx, seq_num in enumerate(order)
                    ]
                    results = await asyncio.gather(*tasks)
                    for item, resp in results:
                        _assert_delivery_matches(item, resp)
                else:
                    raise AssertionError(f"Unknown wave kind: {d['wave']}")

            # Idempotent duplicate replay of seq 6 after SESSION_END
            seq6_delivery = next(item for item in deliveries if item["event"]["seq"] == 6)
            dup_resp = await client.post("/decide", json=seq6_delivery["event"])
            _assert_delivery_matches(seq6_delivery, dup_resp)

    asyncio.run(_run())
