"""CLI subcommand for the clear-sky link budget (CLI == API, SG-06)."""

from __future__ import annotations

import argparse
from typing import Any

from seralis.link_budget import LinkBudgetRequest, compute_link_budget


def register_link_budget_subparsers(sub: Any) -> None:
    p = sub.add_parser("link-budget", help="Clear-sky free-space budget of one radio link.")
    p.add_argument("--distance-km", type=float, required=True)
    p.add_argument("--frequency-ghz", type=float, required=True)
    p.add_argument("--tx-power-dbm", type=float, required=True)
    p.add_argument("--tx-gain-dbi", type=float, required=True)
    p.add_argument("--rx-gain-dbi", type=float, required=True)
    p.add_argument("--fixed-losses-db", type=float, default=0.0)
    p.add_argument("--rx-threshold-dbm", type=float, required=True)


def cmd_link_budget(args: argparse.Namespace) -> int:
    fields = {name: getattr(args, name) for name in LinkBudgetRequest.model_fields}
    print(compute_link_budget(LinkBudgetRequest.model_validate(fields)).model_dump_json())
    return 0


LINK_BUDGET_HANDLERS = {"link-budget": cmd_link_budget}
