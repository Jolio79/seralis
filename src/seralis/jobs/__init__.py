"""Procrastinate asynchronous job worker package (PostgreSQL, zero Redis)."""

from __future__ import annotations

from seralis.jobs.worker import app, create_procrastinate_app

__all__ = ["app", "create_procrastinate_app"]
