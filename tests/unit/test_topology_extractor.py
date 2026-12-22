"""Unit tests for inferred logical topology & cryptographic exposure graph."""

from __future__ import annotations

from pathlib import Path

from seralis.cli import run_audit_path
from seralis.topology import INFERRED_TOPOLOGY_DISCLAIMER, extract_logical_topology

FIXTURES_DIR = Path(__file__).resolve().parents[1] / "fixtures" / "rfc5737"


def test_extract_logical_topology_infers_nodes_services_and_shared_subnet_links() -> None:
    report = run_audit_path(FIXTURES_DIR)
    graph = extract_logical_topology(report)

    assert graph.disclaimer == INFERRED_TOPOLOGY_DISCLAIMER
    assert len(graph.nodes) == 5
    # All 4 synthetic fixtures share 10.20.0.0/24 mgmt subnet -> 3 hub-and-spoke inferred links
    assert len(graph.edges) == 4
    assert all(edge.quantum_vulnerable for edge in graph.edges)

    vendors = {node.vendor for node in graph.nodes}
    assert vendors == {"Cisco", "Huawei", "Juniper", "MikroTik", "ZTE"}
    assert all("Telnet" in node.exposed_services for node in graph.nodes)
    assert all(node.risk_level == "critical" for node in graph.nodes)
