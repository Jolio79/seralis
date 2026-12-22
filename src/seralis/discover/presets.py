"""Loader for declarative RFC 5737 synthetic E2E network presets (config/discover/presets.yaml)."""

from __future__ import annotations

from typing import Any, Literal

import yaml

from seralis.core.resources import resource_path
from seralis.discover.models import DiscoveryProtocol, MappedLink, MappedNode, ServiceFlow

PresetProfile = Literal["telecom_operator", "multi_branch_bank"]
PresetTuple = tuple[
    str, str, list[MappedNode], list[MappedLink], list[ServiceFlow], list[DiscoveryProtocol]
]

_PRESETS_PATH = resource_path("config", "discover", "presets.yaml")


def _load_preset(profile: PresetProfile) -> PresetTuple:
    raw: dict[str, Any] = yaml.safe_load(_PRESETS_PATH.read_text(encoding="utf-8"))
    entry: dict[str, Any] = raw["presets"][profile]
    nodes = [MappedNode.model_validate(n) for n in entry["nodes"]]
    links = [MappedLink.model_validate(lk) for lk in entry["links"]]
    flows = [ServiceFlow.model_validate(f) for f in entry["flows"]]
    protos: list[DiscoveryProtocol] = list(entry["protocols_parsed"])
    return str(entry["snapshot_id"]), str(entry["profile_name"]), nodes, links, flows, protos


def preset_bank_data() -> PresetTuple:
    """Load the RFC 5737 synthetic Multi-Branch Bank preset."""
    return _load_preset("multi_branch_bank")


def preset_telecom_data() -> PresetTuple:
    """Load the RFC 5737 synthetic Telecom Operator preset."""
    return _load_preset("telecom_operator")
