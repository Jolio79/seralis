"""Global pytest isolation guard: tests must never touch real user data."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest


@pytest.fixture(autouse=True)
def _isolate_seralis_portable_dirs(tmp_path: Path) -> Iterator[None]:
    """Redirect the vault and inbox dirs into each test's tmp_path.

    It owns its MonkeyPatch: `monkeypatch.undo()` in a test must never lift this isolation.
    """
    guard = pytest.MonkeyPatch()
    guard.setenv("SERALIS_DATA_DIR", str(tmp_path / "vault"))
    guard.setenv("SERALIS_INBOX_DIR", str(tmp_path / "inbox"))
    yield
    guard.undo()
