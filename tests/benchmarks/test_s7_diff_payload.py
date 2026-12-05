"""S7 regression gate for serialized graph delta size."""

import json

import pytest

from ether.graph.store import GraphStore
from ether.graph.telemetry import GraphTelemetryCompiler
from ether.schemas.network import NetworkHost

MIN_REDUCTION_PERCENT = 80
NODE_FIELDS = ("id", "schema_type", "pik", "data", "status")


def require_payload_reduction(full_state: dict, candidate: dict) -> None:
    full_bytes = len(json.dumps(full_state, separators=(",", ":")).encode("utf-8"))
    candidate_bytes = len(json.dumps(candidate, separators=(",", ":")).encode("utf-8"))
    reduction = 100 * (full_bytes - candidate_bytes) / full_bytes
    result = f"S7 reduction: {reduction:.1f}% ({full_bytes:,} B → {candidate_bytes:,} B)"
    assert reduction >= MIN_REDUCTION_PERCENT, (
        f"{result}; expected at least {MIN_REDUCTION_PERCENT}%"
    )
    print(result)


@pytest.mark.benchmark
@pytest.mark.asyncio
async def test_s7_diff_payload_reduction():
    store = GraphStore(":memory:")
    await store.initialize()
    try:
        _, session_id = await store.get_or_create_default_session()
        baseline = [
            NetworkHost.create(ip=f"192.0.2.{index}", hostname=f"fixture-{index}")
            for index in range(1, 33)
        ]
        await store.upsert_findings_batch(session_id, baseline)

        action_id = "s7-change"
        updated_id, added_id = await store.upsert_findings_batch(
            session_id,
            [
                NetworkHost.create(ip="192.0.2.1", hostname="updated"),
                NetworkHost.create(ip="192.0.2.33", hostname="added"),
            ],
            action_id=action_id,
        )
        diff = await GraphTelemetryCompiler(store, session_id).compute_graph_diff(
            action_id=action_id
        )
        nodes, edges = await store.get_graph(session_id)
    finally:
        await store.close()

    assert [node["id"] for node in diff["added_nodes"]] == [added_id]
    assert [node["id"] for node in diff["updated_nodes"]] == [updated_id]
    assert len(nodes) == 33
    assert not edges
    full_state = {
        "session_id": session_id,
        "nodes": [{field: node[field] for field in NODE_FIELDS} for node in nodes],
        "edges": edges,
    }
    require_payload_reduction(full_state, diff)

    # A regression that resends every node must fail the same budget check.
    with pytest.raises(AssertionError, match=r"S7 reduction: 0\.0%"):
        require_payload_reduction(full_state, full_state)
