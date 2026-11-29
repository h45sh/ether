#!/usr/bin/env python3
"""Graph scale probe for the roadmap's current-state table.

Measures ingest throughput, resident memory growth, full-table load latency,
action-scoped diff latency/payload, and telemetry snapshot latency at increasing
graph sizes. Uses an in-memory SQLite database so the numbers are comparable
across runs and do not touch operator data.

Usage:
    PYTHONPATH=src .venv/bin/python scripts/bench_graph_scale.py
    PYTHONPATH=src .venv/bin/python scripts/bench_graph_scale.py --sizes 1000,10000,50000
    PYTHONPATH=src .venv/bin/python scripts/bench_graph_scale.py --json
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import time
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from ether.graph.store import GraphStore  # noqa: E402
from ether.graph.telemetry import GraphTelemetryCompiler  # noqa: E402
from ether.schemas.network import NetworkService  # noqa: E402


def rss_mb() -> float:
    """Return the current process RSS in MiB (Linux)."""
    try:
        with open("/proc/self/status", encoding="ascii") as handle:
            for line in handle:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1]) / 1024.0
    except OSError:
        pass
    return 0.0


def _findings(count: int) -> List[NetworkService]:
    """Build `count` findings with unique PIKs across host/port pairs."""
    return [
        NetworkService.create(
            host_ip=f"10.{i // 60000}.0.1",
            port=(i % 60000) + 1,
            protocol="tcp",
            service_name="http",
        )
        for i in range(count)
    ]


async def measure(nodes: int, budget: int, snapshot_timeout: float) -> Dict[str, Any]:
    store = GraphStore(":memory:")
    try:
        await store.initialize()
        _, session_id = await store.get_or_create_default_session()

        findings = _findings(nodes)
        rss_before = rss_mb()
        started = time.perf_counter()
        for offset in range(0, len(findings), 1000):
            await store.upsert_findings_batch(session_id, findings[offset : offset + 1000])
        ingest_seconds = time.perf_counter() - started
        rss_after_ingest = rss_mb()

        started = time.perf_counter()
        loaded = await store.get_all_nodes(session_id)
        load_seconds = time.perf_counter() - started
        rss_after_load = rss_mb()

        extra = NetworkService.create(
            host_ip="192.0.2.10", port=443, protocol="tcp", service_name="https"
        )
        node_ids = await store.upsert_findings_batch(session_id, [extra])
        node = await store.get_node(session_id, node_ids[0])
        action_id = node["action_id"] if node else None

        compiler = GraphTelemetryCompiler(store, session_id)
        started = time.perf_counter()
        diff = await compiler.compute_graph_diff(action_id=action_id)
        diff_seconds = time.perf_counter() - started
        diff_bytes = len(json.dumps(diff).encode("utf-8"))

        snapshot_seconds: float | None
        snapshot_bytes: int | None
        try:
            started = time.perf_counter()
            snapshot = await asyncio.wait_for(
                compiler.compile_telemetry_snapshot(max_tokens=budget),
                timeout=snapshot_timeout,
            )
            snapshot_seconds = time.perf_counter() - started
            snapshot_bytes = len(json.dumps(snapshot).encode("utf-8"))
        except asyncio.TimeoutError:
            snapshot_seconds = None
            snapshot_bytes = None

        return {
            "nodes": nodes,
            "ingest_per_sec": round(nodes / ingest_seconds, 1),
            "rss_ingest_mb": round(rss_after_ingest - rss_before, 1),
            "rss_load_mb": round(rss_after_load - rss_before, 1),
            "load_seconds": round(load_seconds, 3),
            "loaded_nodes": len(loaded),
            "diff_seconds": round(diff_seconds, 3),
            "diff_bytes": diff_bytes,
            "snapshot_seconds": None if snapshot_seconds is None else round(snapshot_seconds, 3),
            "snapshot_bytes": snapshot_bytes,
        }
    finally:
        await store.close()


async def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sizes", default="1000,10000", help="Comma-separated node counts")
    parser.add_argument("--budget", type=int, default=2000, help="Snapshot token budget")
    parser.add_argument(
        "--snapshot-timeout",
        type=float,
        default=60.0,
        help="Per-size snapshot timeout in seconds",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON instead of a table")
    args = parser.parse_args()

    sizes = [int(value) for value in args.sizes.split(",") if value.strip()]
    results = []
    for size in sizes:
        result = await measure(size, args.budget, args.snapshot_timeout)
        results.append(result)
        if not args.json:
            snapshot = (
                "timeout"
                if result["snapshot_seconds"] is None
                else f"{result['snapshot_seconds']:.3f}s"
            )
            print(
                f"{result['nodes']:>7} "
                f"{result['ingest_per_sec']:>9.0f}/s "
                f"{result['rss_ingest_mb']:>7.1f}MB "
                f"{result['load_seconds']:>7.3f}s "
                f"{result['diff_seconds']:>7.3f}s "
                f"{result['diff_bytes']:>7}B "
                f"{snapshot:>9}"
            )
            sys.stdout.flush()

    if args.json:
        print(json.dumps(results, indent=2))


if __name__ == "__main__":
    os.environ.setdefault("ETHER_LOG_LEVEL", "ERROR")
    asyncio.run(main())
