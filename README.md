# Night Watch — Real-Time Fraud Rule Engine & Bank Ledger

- **Team Name:** `Noobs_Squad`
- **Team ID:** `RCF27-HACK-YY7A6V`
- **Team Members:** `Purnendu, Abshary, Rubayet, Rudrojit`
- **Live Public HTTPS Base URL:** `https://noob-squad.onrender.com`
- **Health Endpoint:** `GET /health` & `HEAD /health` (`200 {"status": "ok"}`)
- **GitHub Repository:** `https://github.com/purnendu-banik/Noob_Squad` (branch `night-watch-v2`)

Night Watch is the real-time fraud evaluation and bank ledger service built for **Byte City AI Hackathon (RUET CSE Fest 2K27 — Mission 01)**.

It exposes:
- `GET /health` & `HEAD /health` → `200 {"status": "ok"}`
- `POST /decide` → validates events, orders out-of-order deliveries per `session_id`, compiles natural-English fraud rules on the fly, computes historical features, and enforces Byte City Bank's 7-step money pipeline with strict concurrency, idempotency, and ledger integrity.

---

## Architecture

- **`night_watch/validation.py`**: Strict raw JSON parsing (`NaN`/`Infinity` rejected) and full schema/type validation for all **15** event types (`400` error codes without mutating state or consuming `seq`).
- **`night_watch/keywords.py`**: Canonical definitions of all **36** `event.*` fields, **8** built-in facts, and **49** `f.*` historical features.
- **`night_watch/compiler.py`**: Deterministic `<1 ms` semantic compiler (plus optional async LLM batch fallback with SHA-256 caching) translating natural-English rules into structured ASTs supporting all **10** operators, strict types, and up to 5 levels of nested `all`/`any`/`not`.
- **`night_watch/evaluator.py`**: Evaluates enabled rules in `(priority, id)` order with strict missing/type-mismatch semantics, `stop` short-circuiting, and `DECLINE > HOLD > APPROVE` aggregation.
- **`night_watch/features.py`**: Computes built-in facts and all **49** `f.*` windowed/latest-event features in Dhaka time (`UTC+06:00`).
- **`night_watch/session.py`**: Per-session isolated `SessionActor` with `asyncio.Lock` serialization, canonical payload idempotency (`409 PAYLOAD_MISMATCH` / `409 STALE_SEQ`), out-of-order reorder buffer with `gap_timeout_ms` (`1500 ms`) skipping, and the 7-step money & analyst-verdict ledger pipeline.
- **`night_watch/app.py` & `main.py`**: FastAPI service and Uvicorn entrypoint.

---

## Running Locally

### 1. Install dependencies with `uv`
```bash
uv sync
```

### 2. Start the server
```bash
uv run uvicorn main:app --host 0.0.0.0 --port 8000
```

Or directly via Python:
```bash
uv run python main.py
```

### 3. Run the automated test suite
```bash
uv run pytest -v
```

### 4. Run the live URL smoke test
```bash
uv run python test_live_url.py https://noob-squad.onrender.com
```

---

## Deployment

Deployment configurations are included for:
- **Render**: `render.yaml` (`GET /health` health check)
- **Docker**: `Dockerfile`
- **Procfile-based hosts**: `Procfile`

### Start Command
```bash
uvicorn main:app --host 0.0.0.0 --port ${PORT:-8000}
```

### Keeping Free-Tier Instances Awake (48-Hour Evaluation Window)

When deploying on Render Free, configure **UptimeRobot** to keep the instance warm during the 48-hour evaluation window:
1. Create a new **HTTP(s)** monitor in UptimeRobot pointing to `https://noob-squad.onrender.com/health`.
2. Set the monitoring interval to **5 minutes**.
3. Verify the monitor receives HTTP `200` with `{"status":"ok"}` so cold starts never exceed the 90-second readiness window or cause mid-evaluation downtime.

---

## AI Tools & Models Disclosure

- **Development Assistants:** **Google Antigravity (Gemini models)** used for specification verification across the problem statement and rule language, deterministic rule compiler design, and automated test generation.
- **Default Runtime Compiler:** Zero-key `<1 ms` deterministic semantic parser (`night_watch/compiler.py`).
- **Optional Runtime LLM Batch Fallback (via env vars):** **Groq (`qwen/qwen3.8-27b`, `openai/gpt-oss-120b`, `openai/gpt-oss-20b`)**, **Google Gemini (`gemini-2.5-flash`, `gemini-2.0-flash`)**, **OpenAI (`gpt-4o-mini`)**, and **OpenRouter (`google/gemini-2.5-flash`)**.

---

## Open-Source Libraries & Credits

- **FastAPI** — MIT License
- **Uvicorn** — BSD-3-Clause License
- **HTTPX** — BSD-3-Clause License
- **pytest** & **pytest-asyncio** / **AnyIO** — MIT License
- **uv** — Apache-2.0 / MIT License
