# ADR 0020 — Consistent Entity Graph reads and sealed diffs

## Status

Accepted

## Decision

A composite Entity Graph read returns nodes and edges from one committed database view, even if a writer commits during the read. GraphStore owns that view. Existing response filters still apply, so an edge may refer to a node deliberately excluded by a filter.

Introduce the read through an additive GraphStore operation and verify it through the SDK first. Migrate other composite readers in follow-up changes with coverage for their existing output and filtering behavior.

Graph diffs for sealed sessions use recorded Finding statuses to compute the status breakdown and preserve the existing response fields and filters. They perform no decay reconciliation. Open-session diffs continue to reconcile automatically as specified in [ADR 0006](0006-temporal-graph-state-decay-and-identity-anchoring.md). The write guard remains authoritative under [ADR 0012](0012-sealed-graph-persistence-unified-scope-and-execution-seams.md) and [ADR 0018](0018-pre-epoch4-sealing-audit-identity-and-cli-seams.md).

If sealing wins the race with a diff's decay reconciliation, the diff falls back to recorded state once it confirms sealing caused the rejected write. Other permission failures propagate to the caller.

Separate node and edge reads reproduced an SDK response whose edge referred to a node committed midway through the read. Unconditional decay reconciliation also caused sealed diffs to fail at the write guard. These guarantees let callers read coherent graph state and revisit a sealed diff without changing the evidentiary record.
