"""FastAPI application exposing GET /health and POST /decide."""

from __future__ import annotations

from contextlib import asynccontextmanager
from typing import AsyncIterator

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from .session import SessionManager
from .validation import parse_raw_json


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    manager = SessionManager()
    app.state.session_manager = manager
    try:
        yield
    finally:
        await manager.close()


def create_app() -> FastAPI:
    application = FastAPI(title="Night Watch", version="0.1.0", lifespan=lifespan)

    @application.api_route("/", methods=["GET", "HEAD"])
    @application.api_route("/health", methods=["GET", "HEAD"])
    async def health() -> JSONResponse:
        return JSONResponse(status_code=200, content={"status": "ok"})

    @application.post("/decide")
    async def decide(request: Request) -> JSONResponse:
        raw_bytes = await request.body()
        event, parse_err = parse_raw_json(raw_bytes)
        if parse_err is not None or event is None:
            return JSONResponse(
                status_code=400,
                content={"error": parse_err or "MALFORMED_JSON"},
            )

        manager: SessionManager | None = getattr(request.app.state, "session_manager", None)
        if manager is None:
            manager = SessionManager()
            request.app.state.session_manager = manager

        status_code, body = await manager.handle_event(event)
        return JSONResponse(status_code=status_code, content=body)

    return application


app = create_app()
