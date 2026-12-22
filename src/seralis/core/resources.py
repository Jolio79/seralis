"""Locate bundled data files, both from a checkout and from an installed wheel."""

from __future__ import annotations

from pathlib import Path

_PACKAGED = Path(__file__).resolve().parents[1] / "_data"
_ROOT = _PACKAGED if _PACKAGED.is_dir() else Path(__file__).resolve().parents[3]


def resource_path(*parts: str) -> Path:
    """Path of a file or folder shipped with Seralis (config, schemas, templates, samples)."""
    return _ROOT.joinpath(*parts)
