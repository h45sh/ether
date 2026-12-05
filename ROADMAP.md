# Ether Roadmap

> **Last updated:** 2026-11-30 · **Current milestone:** M1 · **Review cadence:** weekly
> **Vision:** [The Substrate Beneath Security Tools](docs/blog/the-substrate.md)
> **Claims:** [docs/claims.md](docs/claims.md) · **Archive:** [docs/archive/roadmap-2026-11.md](docs/archive/roadmap-2026-11.md)

This document is strategy, not a task list. It defines the milestone order and
the measurable exit criteria for each milestone. Implementation work lives in
GitHub Issues: each milestone has one top-level epic with an ordered task list.

| Milestone | Epic | Status |
|---|---|---|
| M1 Truth | [#24](https://github.com/h45sh/ether/issues/24) | Active |
| M2 Scale | [#25](https://github.com/h45sh/ether/issues/25) | Next |
| M3 Signal | [#26](https://github.com/h45sh/ether/issues/26) | Planned |
| M4 Boundary | [#27](https://github.com/h45sh/ether/issues/27) | Planned |
| M5 Interactive | [#28](https://github.com/h45sh/ether/issues/28) | Planned |
| M6 Mesh | [#29](https://github.com/h45sh/ether/issues/29) | Unscheduled |

Unscheduled work mined from the archived roadmap lives in the
[backlog epic #64](https://github.com/h45sh/ether/issues/64). It is not ordered
and has no milestone until it is scheduled.

---

## What Ether is

Ether is a headless process supervisor and deterministic graph telemetry engine
for security tooling. It spawns tools as pure argument vectors, normalizes their
output into typed findings, indexes them by SHA-256 Primary Identity Keys, and
exposes the result over CLI, Python SDK, and MCP. It contains no UI.

## Current state

Measured **2026-11-29** on `dev@f48aa87`. Reproduce with
`scripts/bench_graph_scale.py`.

| Capability | Result | Verdict |
|---|---|---|
| Test suite | 551 passed, coverage above the 75% gate, 64 s | Meets the gate |
| Adapters | 36 with manifests; fuzz matrix 0 crashes | True |
| MCP surface | 18 tools | True |
| Graph @ 1k nodes | +9.8 MB RSS, load 13 ms, diff 41 ms, snapshot 574 ms | OK |
| Graph @ 10k nodes | +52.0 MB RSS, load 139 ms, diff 425 ms, snapshot 17.4 s | Snapshot is O(N²) |
| Graph @ 50k nodes | Did not finish in 180 s | Unusable |
| Token reduction | 0.0% measured (36 B raw vs 1,877 B diff) | Unproven |

The graph numbers are the load-bearing fact in this roadmap. At 10k nodes the
engine already spends 52 MB to answer a query and 17 seconds to produce a
snapshot; at 50k it does not complete. Until that changes, "data-intensive" and
"token-saving" are targets, not descriptions.

---

## M1 — Truth

**Goal:** every public claim is measured or removed, and the benchmark can fail.
**Why now:** the roadmap cannot be trusted while it repeats unmeasured numbers.

**Exit criteria:**
- Every public number has a verdict in [`docs/claims.md`](docs/claims.md).
- The S7 benchmark fails on a deliberate regression.
- Token ROI is measured on real `nmap -sV` and `nuclei` runs.
- The wheel installs beside a conflicting `tools` package.
- The runtime in `src/ether` is independent of host applications.

**Track:** [#24](https://github.com/h45sh/ether/issues/24)

## M2 — Scale

**Goal:** the graph is the system of record at 100k nodes.
**Why now:** 10k nodes already costs +52 MB and a 17.4 s snapshot; 50k does not
complete.

**Exit criteria:**
- p95 query < 100 ms, diff < 250 ms, snapshot < 1 s at 100k nodes.
- Ingest >= 2k/s and RSS delta < 50 MB at 100k nodes.
- No full-session loads remain in hot paths.
- Replay reconstructs state bit-for-bit.
- 10 concurrent sessions show no leakage.

**Track:** [#25](https://github.com/h45sh/ether/issues/25)

## M3 — Signal

**Goal:** agent diffs are measurably smaller than raw output.
**Why now:** the diff is the product; today it is a full payload and the
measured reduction is 0%.

**Exit criteria:**
- >= 60% measured reduction on `nmap -sV`.
- <= 8 KB for a 1k-finding session.
- MCP annotations on 18/18 tools.
- No bare exceptions over MCP.
- The agent eval blocks regressions.

**Track:** [#26](https://github.com/h45sh/ether/issues/26)

## M4 — Boundary

**Goal:** `SAFE` is a boundary, not a guardrail.
**Why now:** argv inspection cannot stop DNS rebinding, redirects, proxies, or
tool-internal resolution.

**Exit criteria:**
- Egress is blocked without an explicit allow.
- Quota exhaustion is contained.
- A missing binary degrades to a container.
- 0 cross-tenant leaks in the escape suite.

**Security note:** this milestone describes controls only. Exploit reproduction
and bypass details belong in a private security advisory, not public issues.

**Track:** [#27](https://github.com/h45sh/ether/issues/27)

## M5 — Interactive

**Goal:** interactive tools are supervised too.

**Exit criteria:**
- `msfconsole`, `gdb`, and `ssh` work headlessly.
- `.cast` replay is deterministic.
- `kill -9` mid-write recovers via WAL replay.

**Track:** [#28](https://github.com/h45sh/ether/issues/28)

## M6 — Mesh

**Goal:** many engines, one graph. **Not scheduled.**

**Exit criteria:**
- An ADR is accepted before any M6 work starts.

**Track:** [#29](https://github.com/h45sh/ether/issues/29)

---

## Non-goals

- No UI, TUI, or presentation code (headless invariant).
- No bundled scanner engines; adapters wrap, never reimplement.
- No new adapters until M2 and M3 exit.
- No pre-written ADRs for unscheduled work.
- No public number that is not in `docs/claims.md`.

## Risks

| Risk | Trigger | Impact | Mitigation |
|---|---|---|---|
| Claim unsupported | External review | Credibility | Claim ledger + falsifiable benchmark |
| `SAFE` mistaken for a sandbox | Multi-tenant use | Security incident | Rename to "guardrail"; M4 egress work |
| Adapter treadmill | Tool releases | Maintenance debt | Core/extended/community tiers |
| Benchmark self-grading | Green score, red reality | False confidence | Negative controls |
| Bus factor | Single maintainer | Stall | ADRs + mechanical gates |
| Scope explosion | New milestone enthusiasm | M2 never ships | Non-goals + milestone gate |

## Claims

Every public number lives in [`docs/claims.md`](docs/claims.md). Open items:
token reduction (unproven; M3), `SAFE` containment (overclaim; M4), CLI/MCP
parity (unverified), and the retired vector-latency and coverage claims.

## Decisions

ADRs 0001–0020 are accepted. Superseded decisions are marked in their ADR. New
ADRs are written when a milestone starts, not before.

## Archive

The pre-2026-12 roadmap is frozen at
[`docs/archive/roadmap-2026-11.md`](docs/archive/roadmap-2026-11.md). Delivered
work lives in [`CHANGELOG.md`](CHANGELOG.md).
