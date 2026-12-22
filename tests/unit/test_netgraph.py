"""Network graph: single points of failure, centrality, attack paths, N-1 what-if."""

from __future__ import annotations

import json
from decimal import Decimal
from pathlib import Path

from fastapi.testclient import TestClient

from seralis.api.app import create_app
from seralis.cli.main import main as cli_main
from seralis.topology import (
    TopologyEdge,
    TopologyGraph,
    TopologyNode,
    analyze_netgraph,
    compute_betweenness_centrality,
    find_articulation_points,
    simulate_node_failure,
)


def _sample_star_graph() -> TopologyGraph:
    nodes = [
        TopologyNode(
            id="core-hub",
            label="CORE-HUB-01",
            vendor="Cisco",
            os_version="IOS-XE",
            mgmt_ip="192.0.2.1",
            risk_level="high",
            findings_count=2,
            critical_findings=0,
            pqc_vulnerable_count=2,
            exposed_services=["IKEv2", "SSH"],
        ),
        TopologyNode(
            id="edge-telnet",
            label="EDGE-BRANCH-A",
            vendor="Huawei",
            os_version="VRP",
            mgmt_ip="192.0.2.2",
            risk_level="critical",
            findings_count=4,
            critical_findings=2,
            pqc_vulnerable_count=1,
            exposed_services=["Telnet", "SNMPv1/v2c"],
        ),
        TopologyNode(
            id="branch-b",
            label="EDGE-BRANCH-B",
            vendor="MikroTik",
            os_version="RouterOS",
            mgmt_ip="192.0.2.3",
            risk_level="medium",
            findings_count=1,
            critical_findings=0,
            pqc_vulnerable_count=1,
            exposed_services=["SSH"],
        ),
        TopologyNode(
            id="branch-c",
            label="EDGE-BRANCH-C",
            vendor="Juniper",
            os_version="Junos",
            mgmt_ip="192.0.2.4",
            risk_level="low",
            findings_count=0,
            critical_findings=0,
            pqc_vulnerable_count=0,
            exposed_services=["SSH"],
        ),
    ]
    edges = [
        TopologyEdge(
            id="e1",
            source="core-hub",
            target="edge-telnet",
            label="Mgmt 192.0.2.0/24",
            link_kind="shared_mgmt_subnet",
            quantum_vulnerable=True,
        ),
        TopologyEdge(
            id="e2",
            source="core-hub",
            target="branch-b",
            label="Mgmt 192.0.2.0/24",
            link_kind="shared_mgmt_subnet",
            quantum_vulnerable=True,
        ),
        TopologyEdge(
            id="e3",
            source="core-hub",
            target="branch-c",
            label="Mgmt 192.0.2.0/24",
            link_kind="shared_mgmt_subnet",
            quantum_vulnerable=False,
        ),
    ]
    return TopologyGraph(nodes=nodes, edges=edges)


def test_tarjan_spof_brandes_and_ring_redundancy() -> None:
    star_adj = {"hub": {"a", "b", "c"}, "a": {"hub"}, "b": {"hub"}, "c": {"hub"}}
    assert find_articulation_points(star_adj) == {"hub"}
    cb = compute_betweenness_centrality(star_adj)
    assert cb["hub"] == Decimal("1.0000")
    assert cb["a"] == Decimal("0.0000")

    ring_adj = {"n1": {"n2", "n4"}, "n2": {"n1", "n3"}, "n3": {"n2", "n4"}, "n4": {"n3", "n1"}}
    assert find_articulation_points(ring_adj) == set()


def test_netgraph_attack_paths_and_what_if_n1() -> None:
    graph = _sample_star_graph()
    res = analyze_netgraph(graph)
    assert res.nodes_count == 4
    assert res.edges_count == 3
    assert res.spof_count == 1
    assert res.node_metrics[0].node_id == "core-hub"
    assert res.node_metrics[0].status == "CRITICAL_SPOF"
    assert len(res.attack_paths) >= 1
    assert res.attack_paths[0].entry_node_id == "edge-telnet"
    assert res.default_what_if is not None
    assert res.default_what_if.failed_node_id == "core-hub"
    assert res.default_what_if.spof_triggered is True
    assert len(res.default_what_if.isolated_node_ids) == 2

    leaf_sim = simulate_node_failure(graph, "branch-c")
    assert leaf_sim.spof_triggered is False
    assert leaf_sim.isolated_node_ids == []


def test_netgraph_cli_and_api(tmp_path: Path) -> None:
    fixtures_dir = Path(__file__).resolve().parents[1] / "fixtures" / "rfc5737"
    ng_json = tmp_path / "netgraph.json"
    rc = cli_main(["netgraph-analyze", str(fixtures_dir), "--json-out", str(ng_json)])
    assert rc == 0
    ng_data = json.loads(ng_json.read_text(encoding="utf-8"))
    assert ng_data["analysis"]["nodes_count"] >= 5

    app = create_app(work_dir=tmp_path / "api_data")
    client = TestClient(app)

    demo_resp = client.get("/api/v1/demo/rfc5737")
    assert demo_resp.status_code == 200
    demo_payload = demo_resp.json()
    assert demo_payload["netgraph"]["nodes_count"] >= 5
    assert demo_payload["netgraph"]["spof_count"] >= 1
