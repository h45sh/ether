<div align="center">

# ETHER

**The Reactive Telemetry & Process Supervisor Substrate for Cybersecurity Tooling & Autonomous AI Agents**

[PyPI](https://pypi.org/project/ether-core/) · [Documentation Hub](https://github.com/h45sh/ether/blob/main/docs/README.md) · [Roadmap](https://github.com/h45sh/ether/blob/main/ROADMAP.md) · [Contributing](https://github.com/h45sh/ether/blob/main/docs/CONTRIBUTING.md) · [Security Policy](https://github.com/h45sh/ether/blob/main/docs/SECURITY.md)

[![CodeQL Security Analysis](https://github.com/h45sh/ether/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/h45sh/ether/actions/workflows/codeql.yml)
[![PyPI](https://img.shields.io/pypi/v/ether-core.svg)](https://pypi.org/project/ether-core/)
[![Python Version](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13-blue)](https://www.python.org/)
[![Docker](https://img.shields.io/badge/docker-ghcr.io-blue.svg)](https://github.com/h45sh/ether/pkgs/container/ether)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Code Style: Ruff](https://img.shields.io/badge/code%20style-ruff-000000.svg)](https://github.com/astral-sh/ruff)
[![Architecture: Headless Core](https://img.shields.io/badge/architecture-headless%20core-success)](https://github.com/h45sh/ether/blob/main/docs/explanation/architecture.md)

*Ether operates as a deterministic process supervisor and reactive telemetry engine for cybersecurity operations—supervising CLI processes, normalizing streaming stdout/stderr into typed findings, and maintaining a live, event-sourced entity graph without UI bloat.*

*Read the manifesto: [The Substrate Beneath Security Tools](docs/blog/the-substrate.md) · Every public number is audited in the [claim ledger](docs/claims.md).*

</div>

---

## What is Ether?

Security tools like `nmap`, `nuclei`, `ffuf`, and `gobuster` are essential, but orchestrating them in modern workflows or autonomous AI agent loops is notoriously fragile:
- **Unstructured Terminal Noise:** Tools spew unstructured ANSI garbage. Parsing stdout line-by-line in ad-hoc bash scripts breaks easily.
- **LLM Context Window Exhaustion:** AI agents executing raw bash subshells burn context on raw terminal output, lose state across commands, and suffer from hallucinations.
- **No Unified World State:** Discovered entities (hosts, ports, URLs, CVEs) are trapped in disparate text files without a shared relational model.
- **Prompt Injection Risks:** Raw scanner output from untrusted targets can contain prompt injection attacks targeting LLM agents.

**Ether solves this at the substrate level.** It acts as an execution supervisor and telemetry compiler that sits between cybersecurity tools and userland applications (AI agents, CLI operators, and security automation pipelines).

---

## The Supervisory Architecture for Cybersecurity Operations

To understand Ether, consider the role of a traditional supervisory runtime: it schedules processes, manages memory bounds, abstracts tool interfaces via standardized drivers, enforces security boundaries, and provides predictable runtime guarantees.

**Ether applies this supervisory runtime model to cybersecurity tools and autonomous AI agents:**

| Supervisory Architecture Role | Ether Runtime Substrate |
| :--- | :--- |
| **Process Scheduler & Lifecycle** (`fork`/`exec`, cgroups) | **Async Process Supervisor**: Pure argument vectors (`create_subprocess_exec`), zero `shell=True`, 64KB log disk spooling (`LogSpooler`), and automatic `SIGTERM` $\to$ `SIGKILL` timeouts. |
| **Virtual Memory Management (VMM)** | **Bounded Memory Governor**: Strictly caps RAM consumption at **< 10MB** per active job using byte- and chunk-bounded ring buffers (`ByteBoundedRingBuffer`, 2 MB / 5,000 chunks). |
| **Device Drivers** (`/dev/*` hardware modules) | **Pluggable Smart Adapters**: Decoupled drivers in `tools/<name>/` normalizing heterogenous CLI outputs into structured Pydantic finding schemas. |
| **Filesystem & Inodes** (ext4, deterministic paths) | **Deterministic GraphStore**: SQLite WAL engine indexing findings by deterministic SHA-256 **Primary Identity Keys (PIK)** ($H(\text{schema} + \text{sorted\_pik})$). |
| **Security Rings / Access Controls** | **Dual GatePolicy Seam**: Engine-level enforcement of `GatePolicy.SAFE` (SSRF/IMDS blocking, CIDR boundaries) vs `GatePolicy.UNRESTRICTED` (unconstrained execution for red-teams). |
| **Hardware State Invariance & Migration** | **Cryptographic Identity Anchoring & Temporal Decay**: Decouples volatile IPs via cryptographic fingerprints (`tls:`, `ssh:`, `favicon:`) and decays stale states (`confirmed` $\to$ `flapping` $\to$ `stale`). |
| **Embedded Hardware Acceleration** | **Zero-Egress Vector Memory (`sqlite-vec`)**: Embedded 384-dimensional unit vector engine for low-millisecond semantic search without external model downloads or API egress. |
| **System Audit & Forensic Log** | **Cryptographic Forensic Auditing (`ForensicLogManager`)**: Append-only event sourcing with SHA-256 hash chaining, automatic session-close gzip compaction, and set-theoretic graph deltas ($\Delta = S_{t+1} \setminus S_t$) that return only changed findings. |
| **Userland Syscalls & IPC** (`read`, `write`, `ioctl`) | **Native Model Context Protocol (MCP)**, **Headless CLI**, and **Async Python SDK**. |

```
┌────────────────────────────────────────────────────────────────────────┐
│                   APPLICATIONS & AGENTS (Userland)                     │
│                                                                        │
│  [Autonomous AI Agents]        [CLI Operators]          [Custom SDK]   │
│  (Claude, Cursor, Swarms)    (Red-Teams / Scripts)    (Security Apps)  │
└────────────┬────────────────────────────┬───────────────────────┬──────┘
             │ (Model Context Protocol)   │ (Terminal CLI)        │ (Python)
             ▼                            ▼                       ▼
┌────────────────────────────────────────────────────────────────────────┐
│                    ETHER UNIFIED SYSTEM CALL RUNTIME                   │
├────────────────────────────────────────────────────────────────────────┤
│                           ETHER RUNTIME CORE                           │
│                                                                        │
│  ┌─────────────────────────┐  ┌─────────────────────────────────────┐  │
│  │ Process & Ring Governor │  │ Deterministic Reactive GraphStore   │  │
│  │ - Pure Argument Vectors │  │ - SHA-256 Primary Identity Keys     │  │
│  │ - 64KB Disk Spooler     │  │ - Idempotent Non-Destructive Upsert │  │
│  │ - <10MB RAM Ring Buffer │  │ - Temporal Decay & Identity Anchors │  │
│  │ - Secret Scrubbing      │  │ - Embedded Vector Memory (sqlite-vec)│ │
│  └─────────────────────────┘  └─────────────────────────────────────┘  │
│  ┌─────────────────────────┐  ┌─────────────────────────────────────┐  │
│  │ GatePolicy Enforcement  │  │ AI Telemetry & Injection Sandbox    │  │
│  │ - SAFE (SSRF/IMDS Def)  │  │ - Graph Deltas (not raw dumps)      │  │
│  │ - UNRESTRICTED Policy   │  │ - Neutralized Prompt Injection Bounds│ │
│  └─────────────────────────┘  └─────────────────────────────────────┘  │
│                                │                                       │
│                                ▼                                       │
│  ┌──────────────────────────────────────────────────────────────────┐  │
│  │ Universal Device Driver Layer (Smart Adapters: tools/*)          │  │
│  │ - Tier A: In-Process Coroutines (http_probe, dnspython)          │  │
│  │ - Tier B: Binary Subprocesses (nmap, nuclei, ffuf, subfinder...) │  │
│  └──────────────────────────────────────────────────────────────────┘  │
└────────────────────────────────────────────────────────────────────────┘
```

### The 6 Core Engine Subsystems

1. **Async Process Supervisor & Memory Governor**
   Spawns binaries strictly via pure argument vectors (`asyncio.create_subprocess_exec`) without shell interpolation (`shell=True`). Strips all host API keys and operator secrets (`OPENAI_*`, `AWS_*`, `SSH_*`, `AZURE_*`, `*_TOKEN`, `*_SECRET`, `*_PASSWORD`, `*_API_KEY`) via `sanitize_subprocess_env`. Spools gigabytes of raw console output directly to disk with 64KB buffering while strictly capping in-memory ring buffers (`ByteBoundedRingBuffer`: 2 MB / 5,000 chunks) below **10MB RAM**.

2. **Deterministic Entity State Machine & Decoupled GraphStore**
   Entities (Hosts, Services, Vulnerabilities, Endpoints) are indexed by mathematical **Primary Identity Keys (PIKs)**. Node IDs are deterministic SHA-256 hashes of `(schema_type + sorted_pik)`. Ingesting the same finding across multiple tools non-destructively merges attributes into a single node rather than creating duplicate graph clutter. Concurrency is governed by a dedicated **`WriteQueue`** with exact-ownership batch coalescing and a read connection pool with `PRAGMA query_only = ON`.

3. **Cryptographic Identity Anchoring & Temporal State Decay**
   Decouples volatile IP addresses from logical service identities using invariant cryptographic fingerprints (`tls:<sha256>`, `ssh:<fingerprint>`, `favicon:<hash>`). When a service migrates across cloud IPs, Ether automatically links cross-IP identity migration edges (`anchored_identity`). Unseen nodes undergo automatic confidence state decay (`confirmed` $\to$ `flapping` $\to$ `stale`).

4. **Zero-Egress Embedded Vector Memory (`sqlite-vec`)**
   Discovered findings are automatically converted into 384-dimensional unit vectors stored inside SQLite via `VectorIndex` and `sqlite-vec`'s `vec0` virtual table. Enables low-millisecond k-NN semantic search and task-directed context retrieval for AI agents with **zero model downloads, zero external API keys, and zero network egress**.

5. **Dual-Mode Security Policy Seam (`ScopeValidator` & `GatePolicy`)**
   Provides first-class runtime policy enforcement:
   * `GatePolicy.SAFE`: Enforces strict CIDR scope guardrails via Radix Trie lookup, blocks cloud metadata endpoints (AWS IMDSv2 `169.254.169.254`, GCP, Azure), and dynamically validates tool targets.
   * `GatePolicy.UNRESTRICTED`: Unlocks raw, unconstrained execution for authorized red-team engagements and advanced penetration testing operations.

6. **AI Prompt Injection Boundary & Cryptographic Audit Trails**
   Protects AI reasoning loops from malicious target payloads (e.g. prompt injection embedded in target HTTP headers, TLS certs, or HTML comments). Wraps untrusted target stdout inside structural `<untrusted_scan_output>` boundary tags with closing tag breakout neutralization (`<\/untrusted_scan_output>`) and strict length bounding (`max_chars=100_000`). All executed actions generate an append-only cryptographic `AuditRecord` in `~/.ether/audit/{session_id}.jsonl` with SHA-256 hash chaining and session-close gzip compaction.

---

## What Goals Can You Achieve with Ether?

### 1. Autonomous AI Agent Pentesting (Cursor / Claude Desktop / Swarms)
Connect LLM agents directly to Ether via the native **Model Context Protocol (MCP)**. Instead of flooding an LLM with raw console logs, Ether returns **Graph Deltas** ($\Delta = S_{t+1} \setminus S_t$) containing only newly discovered or mutated findings, while preventing prompt injection via structural `<untrusted_scan_output>` sandboxing.

### 2. Unified Attack Surface Mapping & Asset Discovery
Run multi-stage reconnaissance loops chaining passive DNS (`whois`, `dnspython`, `subfinder`), port scanning (`nmap`), and web probing (`http_probe`, `ffuf`). Ether automatically correlates all findings into a deterministic SQLite WAL graph using SHA-256 Primary Identity Keys (PIK), resolving cross-IP migrations and cryptographic service anchors.

### 3. Continuous CI/CD Security Regression Gates
Incorporate automated security validation into GitHub Actions or GitLab CI. Use `ether run` in CI pipelines to probe staging targets, assert zero high/critical vulnerabilities, and export cryptographically verifiable forensic logs with zero UI overhead.

### 4. Forensic Session Replay & Cryptographically Verified Audits
Every executed command and parsed finding is logged into an append-only event source. Export complete engagement sessions into password-protected, encrypted archives (AES-256-GCM + Argon2id) for compliance audits, client delivery, or post-incident review.

---

## Installation

### Prerequisites
- Python $\ge 3.11$
- Linux or macOS

```bash
# Option A: Fast Global CLI & MCP Install with pipx (Recommended)
pipx install ether-core

# Option B: Standard Python Install
pip install ether-core

# Option C: Local Development Clone
git clone https://github.com/h45sh/ether.git
cd ether
uv venv && source .venv/bin/activate
uv pip install -e ".[dev]"

# Install supervised external security tools (nmap, nuclei, ffuf, etc.)
./scripts/install_deps.sh
```

---

## How to Use Ether: 4 Core Methods

Ether is multi-modal by design. You can drive the engine through any of the following four interfaces:

### Method 1: The Headless CLI (For Operators & Shell Automation)

The `ether` CLI provides 11 high-leverage subcommands to manage workspaces, supervise scans, query the graph, search findings, and audit architectural drift:

```bash
# 1. Verify environment health and discovered security tools
ether doctor

# 2. Inspect available tool adapters (36 registered adapters; use ETHER_PLUGIN_TRUST_MODE=dev if bundled tools lack .sha256/.sig sidecars)
ether tool list

# 3. Create a dedicated investigation session
SESSION_ID=$(ether session create "Target Perimeter Recon" --json | jq -r '.session_id')

# 4. Supervise a tool scan (stdout is normalized streamingly into the graph)
ether run nmap 192.168.1.50 --session-id "$SESSION_ID" --params '{"flags": "-sV -p 80,443,8080"}'

# 5. List discovered finding nodes in the session graph
ether graph list-nodes "$SESSION_ID"

# 6. Perform offline semantic vector search over findings (k-NN cosine distance)
ether graph search "$SESSION_ID" "Log4j RCE vulnerabilities or exposed web panels"

# 7. View credentials with plaintext unmasking
ether graph search "$SESSION_ID" "admin" --unmask

# 8. Verify cryptographic audit chain of custody and log file hashes
ether session verify-audit "$SESSION_ID"

# 9. Extract token-budgeted AI telemetry snapshot
ether telemetry snapshot "$SESSION_ID" --budget 2000

# 10. Export forensic audit archive (encrypted with AES-256-GCM)
ether graph export "$SESSION_ID" -o engagement_backup.enc --encrypt --passphrase "StrongPassword123"

# 11. Audit architectural drift against an expected baseline
ether drift audit "$SESSION_ID" --baseline baseline.json --record
```

*For complete CLI reference and all flags, see the [Headless CLI Operations Guide](https://github.com/h45sh/ether/blob/main/docs/how-to/cli-usage.md).*

---

### Method 2: Native AI Agent MCP Server (For Claude Desktop, Cursor, & Swarms)

Ether provides a built-in **Model Context Protocol (MCP)** server over standard I/O (`stdio`) or Server-Sent Events (`sse`), exposing **18 high-leverage supervisory tools** (plus MCP resources for schemas/guidance and workflow prompts): `execute_tool`, `execute_pipeline`, `query_graph`, `inspect_entity`, `get_diff`, `get_telemetry_snapshot`, `search_findings_semantic`, `abort_action`, `get_attack_path`, `get_blast_radius`, `get_crown_jewels`, `list_tools`, `get_tool_info`, `manage_session`, `verify_session_audit`, `read_action_log`, `get_deception_report`, and `audit_drift`.

#### Zero-Friction Setup for Claude Desktop (`claude_desktop_config.json`)
```json
{
  "mcpServers": {
    "ether": {
      "command": "ether",
      "args": ["mcp"]
    }
  }
}
```

#### Zero-Friction Setup for Cursor (`.cursor/mcp.json`)
```json
{
  "mcpServers": {
    "ether": {
      "command": "ether",
      "args": ["mcp"]
    }
  }
}
```

*(Note: If installed via `pipx` without global PATH symlinks, replace `"command": "ether"` with `"command": "pipx"`, `"args": ["run", "ether-core", "mcp"]`.)*

#### Prompting Your AI Agent
Once connected, give your agent natural language cybersecurity tasks:
> *"Perform an initial recon of 10.10.10.25. Run nmap to discover web services, inspect the graph for findings, and search for potential remote code execution vectors."*

The agent will autonomously invoke `execute_tool`, retrieve graph deltas via `get_diff`, and query vector memory via `search_findings_semantic` without flooding its context window.

*For complete MCP instructions, see the [Agent Telemetry & MCP Guide](https://github.com/h45sh/ether/blob/main/docs/how-to/agent-telemetry-mcp.md).*

---

### Method 3: Python Async SDK (For Custom Applications & Pipelines)

Embed Ether directly into your Python scripts or custom security platforms:

```python
import asyncio
from ether import ActionGateway, GatePolicy, GraphStore, ToolRegistry
from ether.schemas.network import NetworkHost, NetworkService


async def main():
    # 1. Initialize SQLite WAL Storage (in-memory or persistent disk path)
    store = GraphStore(":memory:")
    await store.initialize()

    # 2. Create Workspace and Session
    ws_id = await store.create_workspace("Engagement Alpha")
    sess_id = await store.create_session(ws_id, "External Surface Recon")

    # 3. Discover Pluggable Tool Adapters
    registry = ToolRegistry()
    registry.load_tools()

    # 4. Enforce Security Gate Policy (SAFE for defensive scopes, UNRESTRICTED for red-teams)
    gateway = ActionGateway(registry, store, policy=GatePolicy.SAFE)

    # 5. Insert Discovered Entity Findings
    host = NetworkHost.create(ip="10.10.10.5", hostname="target.internal")
    await store.upsert_finding(sess_id, host)

    service = NetworkService.create(
        host_ip="10.10.10.5",
        port=80,
        protocol="tcp",
        service_name="http",
        banner="nginx/1.18.0",
    )
    node_id = await store.upsert_finding(sess_id, service)

    # 6. Query Graph Nodes
    nodes = await store.get_all_nodes(sess_id)
    print(f"Discovered {len(nodes)} entities in session graph.")

    # 7. Semantic k-NN Search over findings via sqlite-vec
    results = await store.semantic_search(sess_id, "HTTP web server", limit=5)
    for r in results:
        print(f"Matched Node [{r['node_id']}]: Distance {r['distance']:.4f}")

    await store.close()


if __name__ == "__main__":
    asyncio.run(main())
```

---

### Method 4: Docker Container (For Containerized & Cloud Workflows)

Run Ether as a multi-arch OCI container image pre-loaded with all security binaries (`nmap`, `nuclei`, `subfinder`, `ffuf`, `nikto`, `sqlmap`, `searchsploit`):

```bash
# Build the Docker image locally
docker build -t ether:latest .

# Run CLI diagnostic check inside container
docker run --rm -v ~/.ether:/root/.ether ether:latest doctor

# Run an external scan and persist the graph state to host volume
docker run --rm -v ~/.ether:/root/.ether ether:latest run nmap 192.168.1.50

# Run MCP server over stdio for containerized agents
docker run -i --rm -v ~/.ether:/root/.ether ether:latest mcp
```

---

## Architectural Guarantees & Invariants

Ether strictly adheres to the following mechanical engineering contracts:

| Invariant | Technical Implementation | Guarantee |
| :--- | :--- | :--- |
| **Strict Headless Core** | Zero Textual, curses, or UI imports | Verified via AST linting (`pytest -m tier0`). Pure headless engine. |
| **Process Isolation** | Pure argument vectors (`asyncio.create_subprocess_exec`) | Zero `shell=True`. 100% immune to shell injection. |
| **Bounded Memory Ceiling** | `ByteBoundedRingBuffer` (2 MB / 5,000 chunks) & 64KB disk spooling | Memory usage strictly capped at **<10MB** per active job. |
| **Secret Scrubbing** | Child environment scrubbing (`sanitize_subprocess_env`) | Host API keys (`OPENAI_*`, `AWS_*`, `SSH_*`) never leak to child tools. |
| **Deterministic State** | Primary Identity Key (PIK) hashing via SHA-256 | Non-destructive idempotent entity merging in SQLite WAL. |
| **Graph Deltas** | Set-theoretic delta calculation ($\Delta = S_{t+1} \setminus S_t$) | Returns only changed findings; token savings are measured in M3. |
| **Dual Policy Seam** | `GatePolicy.SAFE` vs `GatePolicy.UNRESTRICTED` | Defends against SSRF & cloud metadata theft; unlocks unconstrained execution for red-teams. |
| **Offline Vector RAG** | Native `sqlite-vec` k-NN search (384-dimensional) | High-speed semantic search with zero network egress or external API calls. |
| **Forensic Audit Integrity** | SHA-256 block hash chaining (`ForensicLogManager`) | Tamper-evident action ledger and automatic session-close gzip compaction. |

---

## Empirical Performance & Mechanical Invariants

Ether is empirically validated across automated mechanical testbeds and multi-scenario cyber-range simulations, verifying concurrency, memory bounds, protocol symmetry, and security isolation:

### Mechanical Invariants & Operational Verification

| Focus Area | Verified Mechanical Guarantee | Target Benchmark / Status |
| :--- | :--- | :--- |
| **Packaging & Isolation** | Clean wheel build (`uv build --wheel`), standalone execution outside repository tree, 36 discovered adapters, 18 MCP tools (`stdio`), fallback bundled wordlists. | Standalone isolation verified |
| **CLI / MCP Symmetry** | Shared Pydantic schemas across the Headless CLI and the native Model Context Protocol (MCP) server. | Parity tracked in [docs/claims.md](docs/claims.md) |
| **Reactive Pipeline DAGs** | Real-time streaming tool chains (`subfinder \| nmap \| nuclei`) with asynchronous queue backpressure and non-blocking propagation. | In-memory stream propagation |
| **Adversarial Defenses** | Active blocking of HTTP 302 redirects to cloud IMDS (`169.254.169.254`), IP evasion defense, zero leak of host secrets (`ETHER_*`, `OPENAI_*`). | Blocked under SAFE (guardrail, not a sandbox) |
| **Graph Intelligence** | Multi-hop pivot graph exploration, crown jewels pathfinding, blast radius analysis, deterministic PIK merging. | Zero duplicated nodes |
| **Deception Defenses** | TCP banner-loop tarpit detection, Bayesian deception scoring on port sprawl, automated exclusion of canary ports. | Real-time belief updating |
| **Stealth & Firewall Accuracy** | Accurate preservation of `filtered` firewall states, native SYN scan flags, deterministic graph deltas. | Exact state fidelity |
| **Identity Anchoring & Drift** | Cryptographic fingerprinting (`tls:`, `ssh:`, `favicon:`), cross-IP migration tracking, temporal confidence decay. | Cryptographic anchoring |
| **Storage & Memory Limits** | **1,800+ upserts/sec** measured WAL write throughput with `WriteQueue` batching, **0.366MB** RSS delta (<10MB log-buffer ceiling). | Concurrency & RAM bounds met |
| **Forensic Chain-of-Custody** | Cryptographic SHA-256 block hash chaining, closed session immutability (`PermissionError`), AES-256-GCM encrypted archives. | Tamper-evident verification |

### Empirical Run 1 Benchmark

| Evaluation Metric | Measured Benchmark | Engineering Impact & Real-World Capability |
| :--- | :--- | :--- |
| **Token Economics ROI** | **Pending measurement (M3)** | Set-theoretic diffs ($\Delta = S_{t+1} \setminus S_t$) return only changed findings. The former token-reduction figure is retired until measured; see [docs/claims.md](docs/claims.md). |
| **Security Boundary Block Rate** | **14/14 blocked in the adversarial suite** | Prompt-injection tag breakouts, SSRF attempts, and cloud metadata theft (AWS IMDSv2 `169.254.169.254`, GCP, Azure) blocked under `GatePolicy.SAFE`. SAFE is a guardrail, not a sandbox; see [docs/claims.md](docs/claims.md). |
| **Universal Parser Crash Invariant** | **0.00% Crash Rate** | 0 crashes across **648 hostile stream invocations** (36 adapters × 18 streams: broken ANSI, truncated JSON chunks, null bytes, and 20,000-token adversarial buffer floods). |
| **Bounded Memory Ceiling** | **1.46 MB Peak Heap RAM** | Bounded circular ring buffers (`deque(maxlen=5000)`) strictly respected the <10MB ceiling during high-throughput multi-agent execution. |
| **Forensic Chain of Custody** | **Verifies end-to-end** | Continuous SHA-256 block hash chaining (`ForensicLogManager`) linking all executed actions, with automatic gzip compaction upon session closure (`ether session verify-audit`). |
| **Entity Graph Ingestion** | **Deterministic PIK merge** | Disparate multi-tool findings automatically normalized into deterministic SHA-256 Primary Identity Keys (PIK) without duplicated graph clutter. |

*For complete evaluation data, see the [Master Ether Evaluation Report](reports/run_1/master_ether_evaluation_report.html).*

---

## Universal Smart Adapter Arsenal (36 Pluggable Adapters)

Ether decouples command building, execution, and stream normalization into pluggable tool adapters located in `tools/<name>/`:

| Domain | Tool | Tier | Purpose & Capabilities | Normalized Schemas Produced |
| :--- | :--- | :--- | :--- | :--- |
| **Network & Port Scanning** | **`nmap`** | Subprocess (Tier B) | Host discovery, port scanning, OS detection, service versioning | `network.host`, `network.service` |
| | **`masscan`** | Subprocess (Tier B) | Asynchronous ultra-high-rate TCP port scanner | `network.host`, `network.service` |
| | **`naabu`** | Subprocess (Tier B) | Fast port scanner with flexible probe mechanics | `network.host`, `network.service` |
| | **`rustscan`** | Subprocess (Tier B) | High-speed port scanner with adaptive timeouts | `network.host`, `network.service` |
| | **`zmap`** | Subprocess (Tier B) | Single-packet network scanner for internet-scale surveys | `network.host`, `network.service` |
| | **`stealth_scan`** | Native Coroutine (Tier A) | Low-observable stealth TCP SYN scanner with honeypot/tarpit detection | `network.host`, `network.service` |
| **Web Surface & APIs** | **`gobuster`** | Subprocess (Tier B) | High-throughput URI, vhost, and directory brute-forcing | `web.endpoint`, `dns.record` |
| | **`ffuf`** | Subprocess (Tier B) | High-speed web fuzzer for paths, parameters, and headers | `web.endpoint` |
| | **`feroxbuster`** | Subprocess (Tier B) | Recursive content discovery and multi-threaded enumeration | `web.endpoint` |
| | **`katana`** | Subprocess (Tier B) | Next-generation web crawler and spidering framework | `web.endpoint`, `web.resource` |
| | **`kiterunner`** | Subprocess (Tier B) | OpenAPI, Swagger, and REST API route dictionary discovery | `web.endpoint` |
| | **`arjun`** | Subprocess (Tier B) | HTTP query parameter discovery and injection surface finder | `web.parameter`, `web.endpoint` |
| | **`nikto`** | Subprocess (Tier B) | Comprehensive web server misconfiguration and CGI scanner | `vulnerability.found`, `audit.misconfig` |
| | **`wpscan`** | Subprocess (Tier B) | WordPress core, plugin, and theme vulnerability auditor | `vulnerability.found`, `web.technology` |
| **DNS & OSINT** | **`subfinder`** | Subprocess (Tier B) | Fast passive subdomain discovery using curated online sources | `dns.record`, `domain.info` |
| | **`amass`** | Subprocess (Tier B) | In-depth network mapping and external asset discovery | `dns.record`, `network.netblock` |
| | **`dnspython`** | Native Coroutine (Tier A) | Wire-level RFC 1035 DNS interrogator and AXFR auditor | `dns.record`, `domain.info` |
| | **`dnsrecon`** | Subprocess (Tier B) | Advanced DNS enumeration and cache snooping tool | `dns.record` |
| | **`whois`** | Subprocess (Tier B) | Regional Internet Registry (RIR) and ASN lookup client | `network.netblock`, `domain.info` |
| | **`crtsh`** | Native Coroutine (Tier A) | Certificate Transparency log search for domain intelligence | `dns.record`, `tls.certificate` |
| | **`cloud_enum`** | Subprocess (Tier B) | Multi-cloud public asset enumerator (AWS S3, Azure Blob, GCP) | `cloud.asset` |
| **Vulnerability & Exploits** | **`nuclei`** | Subprocess (Tier B) | Template-driven protocol vulnerability scanner | `vulnerability.found` |
| | **`sqlmap`** | Subprocess (Tier B) | Automated SQL injection detection and database extraction | `vulnerability.found` |
| | **`ghauri`** | Subprocess (Tier B) | Advanced automated SQL injection detection engine | `vulnerability.found` |
| | **`searchsploit`** | Subprocess (Tier B) | Exploit-DB offline archive search and PoC indexing | `exploit.reference` |
| | **`cve_search`** | Native Coroutine (Tier A) | National Vulnerability Database (NVD) CVE lookup engine | `vulnerability.found` |
| **Credentials & Auth** | **`hydra`** | Subprocess (Tier B) | Network logon cracker across 50+ protocols (SSH, HTTP, SMB) | `credential.found` |
| | **`netexec`** | Subprocess (Tier B) | Active Directory and network exploitation assessment suite | `network.host`, `credential.found` |
| **In-Process Probers (Tier A)** | **`http_probe`** | Native Coroutine (Tier A) | In-process HTTP banner grabbing and tech fingerprinting | `web.endpoint`, `web.technology` |
| | **`tls_probe`** | Native Coroutine (Tier A) | In-process TLS/SSL handshake analysis and certificate validation | `tls.certificate`, `tls.cipher_suite` |
| | **`sslyze`** | Native Coroutine (Tier A) | In-depth SSL/TLS cipher suite and protocol security auditor | `tls.certificate`, `tls.cipher_suite` |
| | **`imds_probe`** | Native Coroutine (Tier A) | Cloud instance metadata service (IMDSv1/IMDSv2) token extractor | `cloud.asset` |
| | **`mysql_probe`** | Native Coroutine (Tier A) | Asynchronous MySQL service handshaking and banner probe | `database.service` |
| | **`postgres_probe`** | Native Coroutine (Tier A) | Asynchronous PostgreSQL protocol greeting and auth probe | `database.service` |
| | **`redis_probe`** | Native Coroutine (Tier A) | Lightweight async Redis info and unauthorized access probe | `database.service` |

*To build or scaffold your own tool adapter, consult the [Adapter Authoring Guide](https://github.com/h45sh/ether/blob/main/docs/how-to/author-adapters.md) and use the official [Ether DevKit (`ether-devkit`)](https://github.com/h45sh/ether-devkit) developer CLI & agent skill (`pipx install git+https://github.com/h45sh/ether-devkit.git` or `npx skills add h45sh/ether-devkit`).*

---

## Testing & Verification

Ether operates on the **"Review Proof, Not Code"** engineering model. Every release must pass 100% of mechanical verification gates:

```bash
# Execute the comprehensive 6-stage release preflight check
./scripts/release-check.sh

# Run Tier 0 AST Invariants & Property-Based Tests (<2s)
pytest -m tier0

# Run Universal Adapter Fuzzing Suite across all tool adapters
pytest -m fuzz

# Run Full Regression Suite (421+ tests)
pytest tests/

# Evaluate Performance Limits & Benchmark Invariants
python3 tests/benchmarks/runner.py --check

# Run In-Tree AST Mutation Testing
python3 tests/mutation/run_mutation_tests.py --target=canonicalize
```

---

## Documentation Hub (Diátaxis Framework)

Ether’s documentation is structured according to the **[Diátaxis Framework](https://diataxis.fr/)**:

```text
                                  PRACTICAL (Doing)
                                         ▲
                                         │
               Tutorials                 │             How-To Guides
          (Learning-Oriented)            │          (Problem-Oriented)
       "Show me how to get started"      │      "Show me how to solve a task"
       - [Quickstart Tutorial]           │      - [Headless CLI Operations]
         (docs/tutorials/quickstart.md)  │        (docs/how-to/cli-usage.md)
                                         │      - [Agent Telemetry & MCP]
                                         │        (docs/how-to/agent-telemetry-mcp.md)
                                         │      - [Authoring Tool Adapters]
                                         │        (docs/how-to/author-adapters.md)
                                         │      - [Contributing Guidelines]
                                         │        (docs/CONTRIBUTING.md)
     ────────────────────────────────────┼────────────────────────────────────
                                         │
                 Explanation             │               Reference
          (Understanding-Oriented)       │         (Information-Oriented)
        "Help me understand the why"     │     "Give me the technical specs"
        - [Architecture Deep Dive]       │     - [Schema Registry (25 Models)]
          (docs/explanation/architecture.md)      (docs/reference/schema-registry.md)
        - [Database & Graph State]       │     - [Engineering Standards]
          (docs/explanation/database.md) │        (docs/reference/engineering-standards.md)
        - [Performance Benchmarks]       │     - [Domain Glossary]
          (docs/benchmarks/README.md)    │        (docs/reference/glossary.md)
                                         │     - [Master Roadmap (6 Milestones)]
                                         │        (ROADMAP.md)
                                         ▼
                                 THEORETICAL (Knowing)
```

---

## License

Ether is released under the **MIT License**. See [LICENSE](https://github.com/h45sh/ether/blob/main/LICENSE) for details.
