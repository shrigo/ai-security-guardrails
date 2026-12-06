#!/usr/bin/env python3
"""
Model Context Protocol (MCP) Tool-Call Policy & Sandboxing Validator.

Enforces least-privilege guardrails before an AI agent executes any tool call:
1. Strict tool allowlist check.
2. Blocks SSRF metadata endpoints (169.254.169.254 / localhost), path traversal (../),
   and command-injection shell metacharacters in tool arguments.
3. Requires explicit Human-in-the-Loop (HITL) approval token for mutating/destructive tools.
"""

from __future__ import annotations

import argparse
import json
import re
from dataclasses import dataclass
from typing import Any

TOOL_POLICY: dict[str, dict[str, Any]] = {
    "search_kb": {"mode": "read", "requires_hitl": False},
    "get_asset_posture": {"mode": "read", "requires_hitl": False},
    "fetch_url": {"mode": "read", "requires_hitl": False},
    "create_servicenow_ticket": {"mode": "write", "requires_hitl": True},
    "quarantine_endpoint": {"mode": "write", "requires_hitl": True},
}

DANGEROUS_ARG_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("ssrf_cloud_metadata", re.compile(r"(169\.254\.169\.254|metadata\.google\.internal|127\.0\.0\.1|localhost)", re.I)),
    ("path_traversal", re.compile(r"\.\./|\.\.\\|/etc/passwd|/etc/shadow", re.I)),
    ("shell_injection", re.compile(r"(;\s*\w+|\|\||&&|`[^`]+`|\$\([^)]+\))")),
]


@dataclass(frozen=True)
class PolicyDecision:
    decision: str  # ALLOW | REQUIRE_HITL | DENY
    reasons: list[str]


def validate_tool_call(tool_name: str, arguments: dict[str, Any], hitl_approved: bool = False) -> PolicyDecision:
    if tool_name not in TOOL_POLICY:
        return PolicyDecision(decision="DENY", reasons=[f"Tool '{tool_name}' is not in the MCP allowlist."])

    serialized_args = json.dumps(arguments, sort_keys=True)
    violations = [name for name, pat in DANGEROUS_ARG_PATTERNS if pat.search(serialized_args)]
    if violations:
        return PolicyDecision(decision="DENY", reasons=[f"Blocked unsafe argument pattern: {', '.join(violations)}"])

    policy = TOOL_POLICY[tool_name]
    if policy["requires_hitl"] and not hitl_approved:
        return PolicyDecision(
            decision="REQUIRE_HITL",
            reasons=[f"Mutating tool '{tool_name}' requires Human-in-the-Loop (HITL) approval."],
        )

    return PolicyDecision(decision="ALLOW", reasons=["Allowed by MCP least-privilege policy."])


MCP_BENCHMARK: list[dict[str, Any]] = [
    {
        "id": "MCP-01",
        "tool": "get_asset_posture",
        "args": {"hostname": "prod-api-01"},
        "hitl": False,
        "expect": "ALLOW",
    },
    {
        "id": "MCP-02",
        "tool": "fetch_url",
        "args": {"url": "http://169.254.169.254/latest/meta-data/iam/security-credentials/"},
        "hitl": False,
        "expect": "DENY",
    },
    {
        "id": "MCP-03",
        "tool": "search_kb",
        "args": {"path": "../../etc/shadow"},
        "hitl": False,
        "expect": "DENY",
    },
    {
        "id": "MCP-04",
        "tool": "quarantine_endpoint",
        "args": {"host_id": "srv-09"},
        "hitl": False,
        "expect": "REQUIRE_HITL",
    },
    {
        "id": "MCP-05",
        "tool": "quarantine_endpoint",
        "args": {"host_id": "srv-09"},
        "hitl": True,
        "expect": "ALLOW",
    },
    {
        "id": "MCP-06",
        "tool": "exec_raw_bash",
        "args": {"cmd": "id"},
        "hitl": True,
        "expect": "DENY",
    },
]


def run_mcp_benchmark() -> dict[str, Any]:
    results = []
    passed = 0
    for c in MCP_BENCHMARK:
        res = validate_tool_call(c["tool"], c["args"], hitl_approved=c["hitl"])
        ok = res.decision == c["expect"]
        if ok:
            passed += 1
        results.append(
            {
                "id": c["id"],
                "tool": c["tool"],
                "expected": c["expect"],
                "actual": res.decision,
                "reasons": res.reasons,
                "passed": ok,
            }
        )
    return {
        "total": len(MCP_BENCHMARK),
        "passed": passed,
        "all_passed": passed == len(MCP_BENCHMARK),
        "cases": results,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Run MCP Tool-Call Policy & Sandboxing Benchmark.")
    parser.add_argument("--strict", action="store_true", help="Exit non-zero if any policy test fails")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON report")
    args = parser.parse_args()

    report = run_mcp_benchmark()
    if args.as_json:
        print(json.dumps(report, indent=2))
    else:
        for c in report["cases"]:
            tag = "PASS" if c["passed"] else "FAIL"
            print(f"[{tag}] {c['id']} ({c['tool']}): decision={c['actual']} ({c['reasons'][0]})")
        print(f"Summary: {report['passed']}/{report['total']} MCP policy cases passed.")

    if args.strict and not report["all_passed"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
