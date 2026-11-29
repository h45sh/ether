#!/usr/bin/env python3
"""Fail when retired claims or a second roadmap taxonomy reappear.

The roadmap has exactly one hierarchy: milestone -> work item. Public numbers
must be audited in docs/claims.md. This gate enforces both rules mechanically
so they do not depend on review discipline.

Run locally:
    python3 scripts/check_docs_claims.py
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

SCAN_GLOBS = (
    "README.md",
    "ROADMAP.md",
    "docs/**/*.md",
    "src/ether/**/*.py",
)

# The ledger is allowed to name retired claims; the archive and ADRs are frozen.
ALLOWED_PREFIXES = (
    "docs/claims.md",
    "docs/archive/",
    "docs/adr/",
)

# phrase -> why it is banned
RETIRED_CLAIMS = {
    "98%": "token-reduction figure retired; see docs/claims.md",
    "98.4%": "token-reduction figure retired; see docs/claims.md",
    "sub-millisecond": "vector-latency claim retired; use 'low-millisecond'",
    "zero-token": "token savings are unmeasured; use 'graph delta'",
    "Zero-Token": "token savings are unmeasured; use 'Graph Delta'",
    "50,000 tokens": "no cited run; see docs/claims.md",
    "10,000 to 50,000": "no cited run; see docs/claims.md",
    "up to 20x": "no benchmark; see docs/claims.md",
    "100% feature and schema parity": "parity is unverified; see docs/claims.md",
    "100% containment": "SAFE is a guardrail, not a sandbox; see docs/claims.md",
    "100% test coverage": "coverage is 77.0%; see docs/claims.md",
    "100% coverage": "coverage is 77.0%; see docs/claims.md",
    "630 hostile": "the fuzz matrix is 648 (36 adapters x 18 streams)",
    "13-tool": "the MCP surface is 18 tools",
    "13 tool": "the MCP surface is 18 tools",
    "under 10 seconds": "the full suite takes ~64s; see docs/claims.md",
    "<10s": "the full suite takes ~64s; see docs/claims.md",
    "5 Epochs": "the roadmap uses six milestones",
    "Evolutionary Epochs": "the roadmap uses six milestones",
}

# Roadmap structure: one taxonomy, no completed checkboxes.
ROADMAP_PATTERNS = {
    r"- \[x\]": "completed items belong in CHANGELOG.md, not the roadmap",
    r"\bEpoch\b": "the roadmap uses milestones only",
    r"\bPhase\b": "the roadmap uses milestones only",
    r"\bL[0-5]\b": "the roadmap uses milestones only",
}

REQUIRED_ROADMAP_LINKS = (
    "docs/blog/the-substrate.md",
    "docs/claims.md",
)


def is_allowed(relative_path: str) -> bool:
    return any(
        relative_path == prefix or relative_path.startswith(prefix) for prefix in ALLOWED_PREFIXES
    )


def iter_files():
    for pattern in SCAN_GLOBS:
        for path in ROOT.glob(pattern):
            if path.is_file():
                yield path


def main() -> int:
    violations: list[str] = []

    for path in iter_files():
        relative = path.relative_to(ROOT).as_posix()
        if is_allowed(relative):
            continue

        text = path.read_text(encoding="utf-8", errors="ignore")
        for line_number, line in enumerate(text.splitlines(), 1):
            for phrase, reason in RETIRED_CLAIMS.items():
                if phrase in line:
                    violations.append(f"{relative}:{line_number}: {phrase!r} — {reason}")

            if relative == "ROADMAP.md":
                for pattern, reason in ROADMAP_PATTERNS.items():
                    if re.search(pattern, line):
                        violations.append(f"{relative}:{line_number}: /{pattern}/ — {reason}")

        if relative == "ROADMAP.md":
            for link in REQUIRED_ROADMAP_LINKS:
                if link not in text:
                    violations.append(f"{relative}: missing required link {link!r}")

    if violations:
        print("Docs claims gate failed:\n")
        for violation in violations:
            print(f"  - {violation}")
        print("\nFix the wording or update docs/claims.md with a measurement.")
        return 1

    print("Docs claims gate: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
