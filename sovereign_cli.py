#!/usr/bin/env python3
import argparse, os, subprocess, sys, tempfile
from pathlib import Path
BASE = Path(__file__).resolve().parent
def main():
    ap = argparse.ArgumentParser(description="Sovereign AI Stack v2.3 CLI")
    ap.add_argument("target", nargs="?", default=str(BASE / "examples/sample_repo"))
    ap.add_argument("--models", default="coder-0.5b")
    ap.add_argument("--out-dir", default=os.path.join(tempfile.gettempdir(), "sovereign_audit_out"))
    ap.add_argument("--sarif", action="store_true")
    ap.add_argument("--deterministic-only", action="store_true")
    a = ap.parse_args()
    out = Path(a.out_dir).resolve(); out.mkdir(parents=True, exist_ok=True)
    cmd = [sys.executable, str(BASE / "ai_audit.py"), str(Path(a.target).resolve()), "--models", a.models, "--out-dir", str(out)]
    if a.deterministic_only: cmd.append("--deterministic-only")
    r = subprocess.run(cmd, timeout=300)
    jl = out / "termux_truth_audit.jsonl"
    if a.sarif and jl.exists():
        subprocess.run([sys.executable, str(BASE / "sarif_exporter.py"), str(jl), str(out / "sovereign_audit.sarif")], timeout=30)
    print(f"[DONE] v2.3 pipeline complete -> {out}")
    return r.returncode
if __name__ == "__main__": raise SystemExit(main())
