#!/usr/bin/env python3
import json, sys
from pathlib import Path
def export(jp: Path, sp: Path):
    res = []
    if jp.exists():
        for ln in jp.read_text().splitlines():
            if not ln.strip(): continue
            rec = json.loads(ln)
            for i, it in enumerate(rec.get("findings") or rec.get("verified_findings") or rec.get("verified") or rec.get("alerts") or []):
                msg = it if isinstance(it, str) else it.get("message") or it.get("claim") or json.dumps(it)
                uri = it.get("file", "unknown") if isinstance(it, dict) else "unknown"
                line = max(1, int(it.get("line", 1))) if isinstance(it, dict) else 1
                res.append({"ruleId": f"SOVEREIGN-{i+1:02d}", "level": "warning", "message": {"text": msg}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": line}}}]})
    sp.write_text(json.dumps({"$schema": "https://schemastore.org", "version": "2.1.0", "runs": [{"tool": {"driver": {"name": "Sovereign Neuro-Symbolic Auditor", "version": "2.3.0"}}, "results": res}]}, indent=2))
if __name__ == "__main__":
    export(Path(sys.argv[1]), Path(sys.argv[2]))
    print(f"[SARIF] Exported {sys.argv[2]}")
