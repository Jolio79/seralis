"""A newcomer's first minute: the demo runs, and the wheel carries every data file it needs."""

from __future__ import annotations

import tomllib
from pathlib import Path

import pytest

from seralis.cli.main import main

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_demo_needs_no_argument_and_names_what_breaks(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["demo"]) == 0
    out = capsys.readouterr().out
    assert "5 routers" in out
    assert "BREAKS" in out


def test_wheel_ships_every_resource_folder() -> None:
    data = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    shipped = data["tool"]["hatch"]["build"]["targets"]["wheel"]["force-include"]
    for source, target in shipped.items():
        assert (REPO_ROOT / source).is_dir()
        assert target == f"seralis/_data/{source}"
    assert {"config", "schemas", "templates"} <= set(shipped)
