"""The Python engine, the API, the CLI and the UI share one hand-checked reference."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from seralis.api.app import create_app
from seralis.cli.main import main
from seralis.link_budget import LinkBudgetRequest, compute_link_budget

REFERENCE = json.loads(
    (Path(__file__).resolve().parents[1] / "fixtures" / "link_budget_reference.json").read_text(
        encoding="utf-8"
    )
)


def test_engine_api_and_cli_match_the_reference(capsys: pytest.CaptureFixture[str]) -> None:
    req, expected = REFERENCE["request"], REFERENCE["result"]
    assert compute_link_budget(LinkBudgetRequest.model_validate(req)).model_dump() == expected

    response = TestClient(create_app()).post("/api/v1/link-budget", json=req)
    assert response.status_code == 200
    assert response.json() == expected

    argv = [f"--{name.replace('_', '-')}={value}" for name, value in req.items()]
    assert main(["link-budget", *argv]) == 0
    assert json.loads(capsys.readouterr().out) == expected


def test_a_link_below_threshold_is_not_feasible_and_bad_input_is_refused() -> None:
    weak = {**REFERENCE["request"], "tx_power_dbm": -10, "distance_km": 100}
    assert compute_link_budget(LinkBudgetRequest.model_validate(weak)).feasible is False
    bad = {**REFERENCE["request"], "distance_km": 0}
    assert TestClient(create_app()).post("/api/v1/link-budget", json=bad).status_code == 422
