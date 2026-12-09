#!/usr/bin/env python3
import json, subprocess, sys, tempfile, urllib.request
from pathlib import Path
BASE = Path(__file__).resolve().parent
def send(mid, res=None, err=None):
    p = {"jsonrpc": "2.0", "id": mid}
    p["error" if err else "result"] = err or res
    sys.stdout.write(json.dumps(p) + "\n"); sys.stdout.flush()
for line in sys.stdin:
    if not line.strip(): continue
    req = json.loads(line); mid = req.get("id"); m = req.get("method", "")
    if m == "initialize":
        send(mid, {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}, "serverInfo": {"name": "sovereign-ai-stack-mcp", "version": "2.3.0"}})
    elif m == "tools/list":
        send(mid, {"tools": [{"name": "sovereign_audit", "description": "Neuro-symbolic AST/Merkle + 11-Axiom audit", "inputSchema": {"type": "object", "properties": {"target_dir": {"type": "string"}, "models": {"type": "string", "default": "coder-0.5b"}, "deterministic_only": {"type": "boolean", "default": True}}, "required": ["target_dir"]}}, {"name": "hub_status", "description": "Local GGUF router status", "inputSchema": {"type": "object", "properties": {}}}]})
    elif m == "tools/call":
        p = req.get("params", {}); name = p.get("name", ""); args = p.get("arguments", {})
        if name == "sovereign_audit":
            with tempfile.TemporaryDirectory() as td:
                cmd = [sys.executable, str(BASE / "ai_audit.py"), args.get("target_dir", "."), "--models", str(args.get("models", "coder-0.5b")), "--out-dir", td]
                if args.get("deterministic_only", True): cmd.append("--deterministic-only")
                pr = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
                md = Path(td) / "termux_truth_audit.md"
                send(mid, {"content": [{"type": "text", "text": md.read_text() if md.exists() else pr.stdout + pr.stderr}]})
        elif name == "hub_status":
            try:
                txt = urllib.request.urlopen("http://127.0.0", timeout=3).read().decode()
                send(mid, {"content": [{"type": "text", "text": txt}]})
            except Exception as e:
                send(mid, {"content": [{"type": "text", "text": str(e)}], "isError": True})
