"""Entrypoint for Night Watch HTTP service."""

from __future__ import annotations

import os

import uvicorn

from night_watch.app import app

__all__ = ["app"]

if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8000"))
    uvicorn.run("main:app", host="0.0.0.0", port=port)
