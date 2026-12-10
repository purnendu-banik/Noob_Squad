# Byte City AI Hackathon — Mission 01: Night Watch API

- **Team Name:** Noobs_Squad
- **Team ID:** `RCF27-HACK-YY7A6V`
- **Team Members:** Purnendu, Abshary, Rubayet, Rudrojit
- **Live Public Base URL:** `https://noob-squad.onrender.com`
- **Health Endpoint:** `GET https://noob-squad.onrender.com/health` (`HTTP 200`, `{"status": "ok"}`)
- **GitHub Repository:** `https://github.com/purnendu-banik/Noob_Squad`

## Tech Stack
- **Language:** Python 3.12+
- **Framework & Server:** FastAPI, Uvicorn
- **HTTP Client:** HTTPX (async LLM rule compiler)
- **Hosting & Uptime:** Render Web Service + UptimeRobot (5-minute `/health` monitor)
- **Testing:** Pytest, AnyIO, Requests

## Architecture Overview
- `main.py` — FastAPI service exposing `GET /health` and `POST /decide` with strict JSON parsing.
- `validator.py` — Strict schema validation returning exact `400` error codes (`MALFORMED_JSON`, `MISSING_FIELD`, `INVALID_FIELD`, `UNKNOWN_TYPE`, `UNKNOWN_SESSION`, `UNKNOWN_ACCOUNT`).
- `keywords.py` — Declarative Night Watch Keyword Table (all 15 event types, 36 event fields, 8 built-in facts, and all 49 history features).
- `features.py` — Exact computation of built-in facts and history features in `seq` order, inclusive `[t - W, t]` windows, Dhaka calendar days, and strict type-tagged distinct sets.
- `rule_compiler.py` — Hybrid spoken-English rule compiler: in-memory rule-text cache -> 3-model Groq fallback chain (`qwen/qwen3.8-27b` -> `openai/gpt-oss-120b` -> `openai/gpt-oss-20b`) + optional Gemini/OpenAI fallback -> strict AST validator & keyword normalizer -> deterministic §1.7 fallback parser.
- `rule_engine.py` — Exact evaluator implementing `(priority, id)` ordering, strict JSON typing (`bool != int`), Unicode NFC lowercase `contains_any`, missing-fact semantics (preserving literal `not`), `stop` flag, and graded `facts` reporting.
- `session_manager.py` — Per-`session_id` isolated state with `asyncio.Condition` out-of-order sequencing (`gap_timeout_ms`), idempotency cache, `409 PAYLOAD_MISMATCH` / `409 STALE_SEQ`, atomic ledger, holds, Dhaka-hour analyst capacity, analyst verdicts (`FRAUD`/`LEGIT` + `counterparty.confirmed_fraud`), and account freezes.

## Local Setup & Run Instructions
```bash
git clone https://github.com/purnendu-banik/Noob_Squad.git
cd Noob_Squad
python -m venv venv
# Windows PowerShell:
.\venv\Scripts\Activate.ps1
# Linux/macOS:
# source venv/bin/activate
pip install -r requirements.txt
# Copy .env.example to .env and set GROQ_API_KEY (and optionally GEMINI_API_KEY)
uvicorn main:app --host 0.0.0.0 --port 8000
```

## Running Automated Tests
```bash
# Local full suite (Night 0 exact replay + all 9 scoring dimensions + 20-rule live compiler torture test):
pytest -v

# Against deployed live HTTPS URL:
python test_live_url.py https://noob-squad.onrender.com
```

## AI Tools & Coding Assistants Used (Mandatory Disclosure)
- **Antigravity (Google Deepmind AI coding assistant)** — used for specification analysis, modular API architecture, rule compiler prompt engineering, and automated test generation.
- **Groq API (`qwen/qwen3.8-27b`, `openai/gpt-oss-120b`, `openai/gpt-oss-20b`)** (and optional Gemini API fallback via environment variables) — used at runtime by `rule_compiler.py` to compile spoken-English fraud rules into JSON rule ASTs.
- All code, edge cases, and live deployment tests were reviewed and verified by the team.

## Open-Source Libraries & Credits
- FastAPI (MIT License)
- Uvicorn (BSD-3-Clause License)
- HTTPX (BSD-3-Clause License)
- python-dotenv (BSD-3-Clause License)
- Pytest & AnyIO (MIT License)
- Requests (Apache-2.0 License)
