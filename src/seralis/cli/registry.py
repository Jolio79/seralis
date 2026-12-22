"""Central CLI extension registry keeping cli/main.py concise and well under 400 lines."""

from __future__ import annotations

import argparse
from collections.abc import Callable

from seralis.cli.core_net import CORE_NET_HANDLERS, register_core_net_subparsers
from seralis.cli.discover import DISCOVER_HANDLERS, register_discover_subparsers
from seralis.cli.hostsec import HOSTSEC_HANDLERS, register_hostsec_subparsers
from seralis.cli.link_budget import LINK_BUDGET_HANDLERS, register_link_budget_subparsers
from seralis.cli.summary import DEMO_HANDLERS, register_demo_subparser
from seralis.cli.telemetry import TELEMETRY_HANDLERS, register_telemetry_subparsers

EXTENSION_HANDLERS: dict[str, Callable[[argparse.Namespace], int]] = {
    **DEMO_HANDLERS,
    **DISCOVER_HANDLERS,
    **LINK_BUDGET_HANDLERS,
    **CORE_NET_HANDLERS,
    **TELEMETRY_HANDLERS,
    **HOSTSEC_HANDLERS,
}


def register_extension_subparsers(
    sub: argparse._SubParsersAction[argparse.ArgumentParser],
) -> None:
    """Attach the modular CLI subparsers to the main Seralis parser."""
    register_demo_subparser(sub)
    register_discover_subparsers(sub)
    register_link_budget_subparsers(sub)
    register_core_net_subparsers(sub)
    register_telemetry_subparsers(sub)
    register_hostsec_subparsers(sub)
