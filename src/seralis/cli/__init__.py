"""Seralis CLI package."""

from __future__ import annotations

import warnings

# pyhanko still imports DSA support, which Seralis never uses: do not show that to every user.
warnings.filterwarnings("ignore", message="DSA is deprecated", module=r"pyhanko\..*")

from seralis.cli.main import main, run_audit_path  # noqa: E402

__all__ = ["main", "run_audit_path"]
