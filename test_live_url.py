"""Run Night 0 exact replay + validation checks against ANY live HTTPS base URL.

Usage:
    python test_live_url.py https://your-deployed-service.up.railway.app
"""

from __future__ import annotations

import concurrent.futures
import json
import sys
import time
from pathlib import Path

import requests


def main() -> None:
    if len(sys.argv) < 2:
        print("Usage: python test_live_url.py <BASE_URL>")
        sys.exit(1)

    base = sys.argv[1].rstrip("/")
    candidates = [
        Path(__file__).resolve().parent / "Night_Watch_Night_0.json",
        Path(__file__).resolve().parent.parent / "problem_set" / "Night_Watch_Night_0.json",
    ]
    night0_path = next((p for p in candidates if p.exists()), candidates[-1])
    night0 = json.loads(night0_path.read_text(encoding="utf-8"))
    deliveries = night0["deliveries"]

    # Unique session_id per run so you can re-test the live server safely!
    run_suffix = str(int(time.time()))
    for d in deliveries:
        d["event"]["session_id"] = f"{d['event']['session_id']}-LIVE-{run_suffix}"

    print(f"Testing live service: {base}")

    # 1. Health check
    t0 = time.perf_counter()
    r = requests.get(f"{base}/health", timeout=30)
    ms = (time.perf_counter() - t0) * 1000
    assert r.status_code == 200 and r.json() == {"status": "ok"}, f"Health failed: {r.status_code} {r.text}"
    print(f"[PASS] GET /health -> 200 OK ({ms:.0f} ms)")

    def post_ev(ev: dict, expected_status: int, expected_body: dict, label: str) -> None:
        ts = time.perf_counter()
        resp = requests.post(f"{base}/decide", json=ev, timeout=8)
        elapsed = (time.perf_counter() - ts) * 1000
        assert resp.status_code == expected_status, f"{label}: status {resp.status_code} != {expected_status} ({resp.text})"
        actual = resp.json()
        for k in ("decision", "reason_codes", "matched_rules", "actions"):
            assert actual.get(k) == expected_body.get(k), f"{label} mismatch {k}: {actual} vs {expected_body}"
        if "balance_after" in expected_body:
            assert actual.get("balance_after") == expected_body["balance_after"], f"{label} balance_after mismatch"
        if "facts" in expected_body:
            assert actual.get("facts") == expected_body["facts"], f"{label} facts mismatch: {actual.get('facts')} vs {expected_body['facts']}"
        print(f"[PASS] {label} -> {resp.status_code} ({elapsed:.0f} ms)")

    # seq 1 & 2
    for idx in (0, 1):
        d = deliveries[idx]
        post_ev(d["event"], d["status"], d["body"], f"seq={d['event']['seq']} ({d['event']['type']})")

    # Out-of-order wave: seq 4 then seq 3 after 40ms
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        f4 = pool.submit(post_ev, deliveries[3]["event"], deliveries[3]["status"], deliveries[3]["body"], "seq=4 OOO (SIM_SWAP)")
        time.sleep(0.04)
        f3 = pool.submit(post_ev, deliveries[2]["event"], deliveries[2]["status"], deliveries[2]["body"], "seq=3 OOO (LOGIN)")
        f4.result()
        f3.result()

    # seq 5, 6, 7
    for idx in (4, 5, 6):
        d = deliveries[idx]
        post_ev(d["event"], d["status"], d["body"], f"seq={d['event']['seq']} ({d['event']['type']})")

    # Duplicate idempotency on seq 6
    d6 = deliveries[5]
    post_ev(d6["event"], 200, d6["body"], "seq=6 DUPLICATE (idempotency)")

    # Malformed JSON -> 400 MALFORMED_JSON
    r_bad = requests.post(f"{base}/decide", data=b"{broken", headers={"Content-Type": "application/json"}, timeout=8)
    assert r_bad.status_code == 400 and r_bad.json() == {"error": "MALFORMED_JSON"}
    print("[PASS] Malformed JSON -> 400 MALFORMED_JSON")

    print("\nALL LIVE CHECKS PASSED 100%!")


if __name__ == "__main__":
    main()
