# Sovereign AI Stack v2.3

Air-gapped Neuro-Symbolic Code Security Auditor (11-Axiom Hallucination Quarantine), Local GGUF Router, MCP Stdio Server, SARIF v2.1.0 Exporter, and Rust Multi-Agent Pipeline.

## Quick Start
```bash
python3 sovereign_cli.py ./examples/sample_repo --models coder-0.5b --sarif
```

## Quick Start

### 1. Clone the Repository
```bash
git clone https://github.com/traviscockrell60-aartos/sovereign-ai-audit-stack-v2.git
cd sovereign-ai-audit-stack-v2
```

### 2. Run a Deterministic Static Audit + SARIF Export
No third-party packages are required:
```bash
python3 sovereign_cli.py ./examples/sample_repo --deterministic-only --sarif --out-dir ./audit_out
```

### 3. Run Directly via the Audit Engine with Custom Models
```bash
python3 ai_audit.py ./examples/sample_repo --models coder-0.5b --out-dir ./audit_out
```

### 4. Convert an Existing Audit JSONL Report to SARIF 2.1.0
```bash
python3 sarif_exporter.py ./audit_out/termux_truth_audit.jsonl ./audit_out/results.sarif
```

### 5. Start the Local Model Router Hub or MCP Server
```bash
python3 ai_hub.py
python3 mcp_server.py
```
