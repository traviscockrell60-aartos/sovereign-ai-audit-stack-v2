# Sovereign AI Audit Stack (`sovereign-ai-audit-stack-v2`)

[![Sovereign AI Audit & Rust CI](https://github.com/traviscockrell60-aartos/sovereign-ai-audit-stack-v2/actions/workflows/sovereign-audit-ci.yml/badge.svg)](https://github.com/traviscockrell60-aartos/sovereign-ai-audit-stack-v2/actions/workflows/sovereign-audit-ci.yml)

A **zero-dependency**, neuro-symbolic AST/Merkle static code auditor, Model Context Protocol (`MCP 2024-11-05`) stdio server, and **SARIF 2.1.0** security exporter built for air-gapped environments, ARM64 edge Linux (`aarch64`/Termux), and CI/CD pipelines.

---

## Why This Matters

- **Zero External Python Dependencies:** Built strictly on the Python 3.10+ standard library (`ast`, `sqlite3`, `http.server`, `concurrent.futures`, `pathlib`).
- **Deterministic + Neuro-Symbolic Auditing (`ai_audit.py`):** 11-axiom static AST and Merkle integrity analysis with `--deterministic-only` mode for offline CI.
- **Native AI Agent Tooling (`mcp_server.py`):** JSON-RPC 2.0 over stdio (`protocolVersion: 2024-11-05`), exposing `sovereign_audit` and `hub_status`.
- **CI/CD Security Interoperability (`sarif_exporter.py`):** Exports findings to **SARIF 2.1.0** (`--sarif`) for GitHub Code Scanning.
- **Hybrid Python + Rust Architecture:** Pairs Python orchestration with Rust crates (`rust/zs_orchestrator`, `rust/rust_llm_engine`).

---

## Architecture Overview

```text
sovereign-ai-audit-stack-v2/
├── sovereign_cli.py       # Unified CLI entrypoint (Sovereign AI Stack v2.3)
├── ai_audit.py            # Neuro-symbolic AST/Merkle audit engine + SQLite telemetry
├── ai_hub.py              # Multi-threaded local GGUF model router HTTP server
├── mcp_server.py          # JSON-RPC 2.0 stdio MCP server (sovereign_audit, hub_status)
├── sarif_exporter.py      # Converts JSONL audit reports into SARIF 2.1.0
├── rust/
│   ├── zs_orchestrator/   # Rust service & task orchestrator crate
│   └── rust_llm_engine/   # Rust local LLM inference engine crate
├── examples/              # Sample target repositories for verification
└── .github/workflows/     # Automated CI verification pipelines
```

---

## Quick Start

### 1. Clone the Repository
```bash
git clone https://github.com/traviscockrell60-aartos/sovereign-ai-audit-stack-v2.git
cd sovereign-ai-audit-stack-v2
```

### 2. Run a Deterministic Static Audit + SARIF Export
```bash
python3 sovereign_cli.py ./examples/sample_repo --deterministic-only --sarif --out-dir ./audit_out
```

### 3. Run Directly via the Audit Engine
```bash
python3 ai_audit.py ./examples/sample_repo --models coder-0.5b --out-dir ./audit_out
```

### 4. Convert JSONL Report to SARIF 2.1.0
```bash
python3 sarif_exporter.py ./audit_out/termux_truth_audit.jsonl ./audit_out/results.sarif
```

### 5. Start the Local Model Router Hub or MCP Server
```bash
python3 ai_hub.py
python3 mcp_server.py
```
