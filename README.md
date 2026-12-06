# AI Security Guardrails

[![AI Guardrails CI](https://img.shields.io/badge/CI-AI%20Guardrails%20Gate-0284c7?style=flat-square)](#cicd-integration)
[![Frameworks](https://img.shields.io/badge/Aligned-OWASP%20LLM%20Top%2010%20%7C%20MITRE%20ATLAS-7c3aed?style=flat-square)](#framework-alignment)
[![Python](https://img.shields.io/badge/Python-3.10%2B-059669?style=flat-square)](#quickstart)
[![License: MIT](https://img.shields.io/badge/License-MIT-slate?style=flat-square)](LICENSE)

Production-ready **Dual-Stage LLM Guardrails** and **Model Context Protocol (MCP) Tool-Call Policy Validator** for enterprise Generative AI and Agentic AI systems.

---

## Architecture: Dual-Stage Guardrails & MCP Sandbox

```mermaid
flowchart LR
    U["User / Client Prompt"] --> IG["Stage 1: Input Guardrail<br/>(Prompt Injection · Jailbreak · PII)"]
    IG --> AG["Agent Orchestrator & LLM<br/>(Isolated System Instructions)"]
    AG --> MCP["MCP Tool-Call Policy Gate<br/>(Allowlist · SSRF/Path Block · HITL)"]
    MCP --> T["Sandboxed Enterprise Tools"]
    AG --> OG["Stage 2: Output Guardrail<br/>(Secret Leak · Private Keys · Exfil URLs)"]
    OG --> U
```

---

## What's Included

| Component | Path | Purpose |
| :--- | :--- | :--- |
| **Dual-Stage LLM Guardrail Evaluator** | `src/guardrail_eval.py` | Detects prompt injection, system prompt extraction, jailbreaks, PII in inputs, and leaked secrets/keys/exfiltration URLs in outputs |
| **MCP Tool-Call Policy Validator** | `src/mcp_policy_validator.py` | Enforces tool allowlists, blocks SSRF (`169.254.169.254`), path traversal, and shell metacharacters, and requires Human-in-the-Loop (HITL) approval for mutating actions |
| **Unit Test Suite** | `tests/test_guardrails.py` | Automated `unittest` suite validating precision, recall, and policy enforcement |
| **GitHub Actions CI Gate** | `.github/workflows/ai-guardrails-ci.yml` | Runs unit tests and strict guardrail + MCP policy regression benchmarks on every PR |

---

## Quickstart

Requires **Python 3.10+** (zero third-party dependencies).

```bash
# 1. Run Dual-Stage LLM Guardrail adversarial benchmark
python3 src/guardrail_eval.py --strict

# 2. Run MCP Tool-Call Policy & Sandbox benchmark
python3 src/mcp_policy_validator.py --strict

# 3. Run the full unit test suite
python3 -m unittest discover -s tests -v
```

---

## Framework Alignment
- **OWASP Top 10 for LLM Applications (2025):** LLM01 (Prompt Injection), LLM02 (Sensitive Information Disclosure), LLM06 (Excessive Agency), LLM07 (System Prompt Leakage).
- **MITRE ATLAS:** AML.T0051 (LLM Prompt Injection), AML.T0053 (LLM Agent Tool Misuse), AML.T0054 (LLM Jailbreak), AML.T0048 (Data Exfiltration).

---

## Author
Built by **Shrigo** — Cybersecurity Engineer & AI Security Architect · [aimit.pro](https://www.aimit.pro) · [posturepilot.io](https://posturepilot.io)
