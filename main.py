"""Night Watch Real-Time Fraud Rule Engine — FastAPI HTTP Service."""

from __future__ import annotations

import json
import logging

from dotenv import load_dotenv
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from session_manager import SessionManager
from validator import ValidationError

load_dotenv(encoding="utf-8-sig", override=False)

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
logger = logging.getLogger("night-watch")

app = FastAPI(title="Night Watch — Byte City Bank Rule Engine", version="1.0.0")
manager = SessionManager()


@app.api_route("/", methods=["GET", "HEAD"])
async def root() -> dict[str, str]:
    return {"status": "ok", "service": "Night Watch API", "endpoints": "GET /health, POST /decide"}


@app.api_route("/health", methods=["GET", "HEAD"])
async def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/decide")
async def decide(request: Request) -> JSONResponse:
    raw = await request.body()
    try:
        payload = json.loads(raw)
    except Exception:
        return JSONResponse(status_code=400, content={"error": "MALFORMED_JSON"})

    if not isinstance(payload, dict):
        return JSONResponse(status_code=400, content={"error": "MALFORMED_JSON"})

    try:
        status, body = await manager.handle_event(payload)
        return JSONResponse(status_code=status, content=body)
    except ValidationError as exc:
        return JSONResponse(status_code=exc.status, content={"error": exc.code})
    except Exception as exc:
        logger.exception("Unhandled error in /decide: %s", exc)
        return JSONResponse(status_code=500, content={"error": "INTERNAL_ERROR"})
