"""S7 regression gate for serialized graph delta size."""

import json

import pytest

from ether.graph.store import GraphStore
from ether.graph.telemetry import GraphTelemetryCompiler
from ether.schemas.network import NetworkHost

MIN_REDUCTION_PERCENT = 80
NODE_FIELDS = ("id", "schema_type", "pik", "data", "status")


def compact_json_size(payload: dict) -> int:
    return len(json.dumps(payload, separators=(",", ":")).encode("utf-8"))


def require_payload_reduction(baseline_bytes: int, candidate_bytes: int) -> None:
    reduction = 100 * (baseline_bytes - candidate_bytes) / baseline_bytes
    result = f"S7 reduction: {reduction:.1f}% ({baseline_bytes:,} B → {candidate_bytes:,} B)"
    assert reduction >= MIN_REDUCTION_PERCENT, (
        f"{result}; expected at least {MIN_REDUCTION_PERCENT}%"
    )
    print(result)


@pytest.mark.benchmark
@pytest.mark.parametrize(
    ("baseline_bytes", "candidate_bytes"),
    [(36, 1801), (36, 1877), (1000, 201)],
    ids=["archived-run-4", "archived-run-6", "just-below-budget"],
)
def test_s7_rejects_candidates_that_miss_the_reduction_target(baseline_bytes, candidate_bytes):
    with pytest.raises(AssertionError, match=r"expected at least 80%") as error:
        require_payload_reduction(baseline_bytes, candidate_bytes)
    assert f"({baseline_bytes:,} B → {candidate_bytes:,} B)" in str(error.value)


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
    snapshot_bytes = compact_json_size(full_state)
    require_payload_reduction(snapshot_bytes, compact_json_size(diff))

    # A regression that resends every node must fail the same budget check.
    with pytest.raises(AssertionError, match=r"S7 reduction: 0\.0%"):
        require_payload_reduction(snapshot_bytes, snapshot_bytes)
