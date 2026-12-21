"""Minimal Core FastAPI package for AgentGuard (local MVP)."""

from api.app import app, create_app

__all__ = ["app", "create_app"]
