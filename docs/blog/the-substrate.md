# The Substrate Beneath Security Tools

*Why the security toolchain needs a runtime, not another wrapper.*

Every security tool is a process. Nmap opens sockets, nuclei evaluates templates, ffuf throws requests at a wordlist. Each one is excellent at its job. But between the tools there is nothing: no scheduler, no memory model, no shared state, no audit trail. We have spent thirty years making the tools better and almost no time making the space between them coherent.

The result is familiar. An operator pipes one tool into another and parses text with `grep`, `awk`, and hope. A CI job runs a scanner and fails the build on a regex. An AI agent spawns a shell, reads a flood of ANSI noise, loses the thread, and tries again. The tools are deterministic; the layer above them is improvised.

Ether is an attempt to build that missing layer: a supervisory runtime for security tooling.

## What an operating system already knows

The analogy is not decorative. A supervisory runtime has a small set of responsibilities, and each one maps directly onto a problem in security tooling.

**The scheduler** decides what runs, when, and for how long. Ether spawns tools as pure argument vectors, enforces timeouts, escalates from `SIGTERM` to `SIGKILL`, and guarantees that cancellation leaves no orphans.

**The memory manager** bounds what a process can consume. Ether streams raw output to disk in 64KB chunks and keeps a byte-bounded ring buffer in memory, so a tool that emits gigabytes cannot exhaust the host.

**The driver layer** hides hardware differences behind a stable interface. Ether's adapters hide the difference between a binary that emits XML, one that emits JSONL, and one that is a Python coroutine with no binary at all. Callers see typed findings.

**The filesystem** gives every object a stable name. Ether gives every finding a deterministic SHA-256 identity derived from its schema and primary key, so the same host discovered by three tools is one node, not three.

**Protection rings** separate trusted from untrusted. Ether has a policy seam: `SAFE` for scoped, guardrailed work, `UNRESTRICTED` for authorized red-team engagements.

**The audit log** records what happened. Ether writes an append-only, hash-chained record of every action and its output, so a session can be replayed and verified rather than trusted.

None of these ideas are new. They are the ordinary responsibilities of an operating system. What is new is applying them to the layer *between* security tools, where today there is only a shell.

## Six invariants

The runtime is defined by six invariants. They are not features; they are properties the engine must preserve as it grows.

1. **Execution is bounded and attributable.** No shell interpolation. No inherited secrets. No unbounded buffers. Every action has an owner, a timeout, and a record.
2. **Normalization is typed and deterministic.** Every tool's output becomes a schema-validated finding. Identity is a hash, not a string match, so deduplication is a property of the data model rather than a heuristic.
3. **State is the system of record.** The graph is not a cache in front of the tools; it is the durable answer to "what do we know?" Events are append-only, and state is reconstructible from them.
4. **Policy is a seam, not a scatter of checks.** Safe and unrestricted execution are two configurations of one boundary, not two code paths with different bugs.
5. **Telemetry is smaller than the raw stream.** An agent should receive a delta — what changed — rather than a transcript. The engine's job is to compress the world into decisions, not to forward the noise.
6. **Audit is cryptographic.** Hash chaining and sealed sessions make tampering detectable. Trust is verified, not assumed.

If a capability violates one of these, it does not belong in the engine. That is the substrate test.

## The substrate test

A capability belongs in Ether only if it is **tool-agnostic** and **headless**.

Tool-agnostic means the engine cannot know what nmap is. It knows about processes, streams, schemas, identities, and policies. Anything tool-specific lives in an adapter. This is why adding a tool is a plugin, not a patch to the core.

Headless means the engine cannot own a screen. The moment it renders a TUI, it inherits a terminal's assumptions: one user, one session, one size. A headless engine can be driven by a CLI, an SDK, a CI job, a daemon, or an agent, and can run many sessions at once.

The test is severe on purpose. It is what keeps a runtime from turning into an application.

## What it enables

The point of a substrate is what can be built on top of it.

**Agent loops that don't drown.** An autonomous agent should ask "what changed?" after a scan, not read the scan. A delta is small, typed, and attributable. The agent spends context on the decision, not on the transcript. This is the difference between an agent that can run twenty steps and one that can run two.

**CI gates that are deterministic.** A pipeline step should return a typed result and a stable exit code, not a wall of text that a regex guesses at. The same graph that serves an agent can serve a build.

**Forensics that survive scrutiny.** An engagement should end with a verifiable record: what ran, against what, what it found, and whether the log was altered. Hash chaining makes that a property of the format rather than a promise in a report.

**Scale without a rewrite.** A graph with deterministic identity and append-only events can be queried, replayed, and eventually distributed. The data model is the part that has to be right first; everything else is an optimization.

## What it refuses to be

Ether is not a scanner. It does not reimplement nmap or nuclei; it supervises them and normalizes what they emit. A scanner competes on detection; a runtime competes on coherence.

Ether is not a UI. There is no dashboard, no TUI, no widget tree. Operators get a CLI, agents get MCP, applications get an SDK. Presentation is someone else's layer.

Ether is not a SaaS. It runs locally, against local tools, with local state. The graph is a SQLite file you can copy, inspect, and archive. That is a deliberate constraint: the engine should be usable on a laptop, in a lab, and in a pipeline without a control plane.

## The horizon

The engine is early. The current work is making the existing claims true: measuring what the diffs actually save, making the graph hold at engagement scale, and turning `SAFE` from a guardrail into a boundary. After that come interactive tools under a real PTY, and eventually a mesh where several engines share one graph.

That order is deliberate. A runtime earns the right to distribute by being correct on one machine first.

The roadmap is the order of arrival. This essay is the destination.

---

*Published 2026-11-29. See the [roadmap](../../ROADMAP.md) for what is being built next, and the [claim ledger](../claims.md) for what has actually been measured.*
