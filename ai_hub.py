import argparse, json, os, signal, subprocess, sys, threading, time, urllib.error, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HOME = Path.home()
MODELS_DIR = HOME / "models"
PUBLIC_PORT = 8080
BACKEND_LOCK = threading.Lock()
STATE = {"swap_mode": False, "active_backend": None, "models": {}, "procs": {}, "stats": {"plan": 0, "code": 0, "audit": 0, "default": 0}}

def classify_model(name):
    n = name.lower()
    if any(k in n for k in ("code", "qwen", "starcoder")): return "code"
    if any(k in n for k in ("dolphin", "instruct", "mistral", "llama")): return "plan_audit"
    return "general"

def scan_models():
    ggufs = sorted(MODELS_DIR.glob("*.gguf")) if MODELS_DIR.exists() else []
    if not ggufs: sys.exit("[!] No .gguf models in ~/models")
    for idx, p in enumerate(ggufs):
        STATE["models"][p.stem.lower()] = {"path": p, "port": 8081 + idx, "role": classify_model(p.stem)}

def stop_all_backends():
    for _, (proc, lf) in list(STATE["procs"].items()):
        try: proc.terminate(); proc.wait(timeout=2)
        except Exception: proc.kill()
        try: lf.close()
        except Exception: pass
    subprocess.run(["pkill", "-f", "llama-server"], stderr=subprocess.DEVNULL)
    STATE["procs"].clear()
    STATE["active_backend"] = None
    time.sleep(0.5)

def start_backend(alias):
    with BACKEND_LOCK:
        if alias in STATE["procs"] and STATE["procs"][alias][0].poll() is None:
            return True
        if STATE["swap_mode"]:
            stop_all_backends()
        info = STATE["models"][alias]
        port = info["port"]
        log_path = HOME / f"llama_{alias}.log"
        print(f"[+] Booting '{alias}' ({info['role']}) on port {port}...")
        lf = open(log_path, "w")
        proc = subprocess.Popen(["llama-server", "-m", str(info["path"]), "--alias", alias, "--port", str(port), "-t", "4", "-tb", "6", "-c", "8192", "-np", "1", "-b", "512", "-ub", "256", "--cache-type-k", "q8_0", "--cache-type-v", "q8_0", "-fa", "on", "-n", "512"], stdout=lf, stderr=subprocess.STDOUT)
        STATE["procs"][alias] = (proc, lf)
        for _ in range(45):
            if proc.poll() is not None: return False
            try:
                if urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=1).status == 200:
                    STATE["active_backend"] = alias
                    print(f"[OK] '{alias}' online -> 127.0.0.1:{port}")
                    return True
            except Exception:
                time.sleep(1)
        return False

def select_target_alias(payload):
    req = str(payload.get("model", "")).lower()
    msgs = json.dumps(payload.get("messages", [])).lower()
    for a in STATE["models"]:
        if a and a in req: return a
    if any(k in msgs for k in ("auditor", "security", "concurrency")): STATE["stats"]["audit"] += 1; role = "plan_audit"
    elif any(k in msgs for k in ("architect", "plan", "roadmap")): STATE["stats"]["plan"] += 1; role = "plan_audit"
    elif any(k in msgs for k in ("coder", "implement", "cargo", "rust", "fn ", "def ")): STATE["stats"]["code"] += 1; role = "code"
    else: STATE["stats"]["default"] += 1; role = "plan_audit"
    for a, info in STATE["models"].items():
        if info["role"] == role: return a
    return next(iter(STATE["models"]))

def wire_environment():
    bashrc = HOME / ".bashrc"
    marker = "# === AI_HUB_V2 ==="
    coder = next((a for a, i in STATE["models"].items() if i["role"] == "code"), "local-model")
    planner = next((a for a, i in STATE["models"].items() if i["role"] == "plan_audit"), "local-model")
    cfg = f'\n{marker}\nexport OPENAI_API_BASE="http://127.0.0.1:{PUBLIC_PORT}/v1"\nexport OPENAI_BASE_URL="http://127.0.0.1:{PUBLIC_PORT}/v1"\nexport OPENAI_API_KEY="sk-local"\nalias ai-hub=\'python3 "$HOME/ai_hub.py"\'\nalias ai-hub-swap=\'python3 "$HOME/ai_hub.py" --swap\'\nalias ai-status=\'curl -s http://127.0.0.1:{PUBLIC_PORT}/status\'\nalias zs=\'zerostack --provider llamacpp --model {planner} --no-context-files --accept-all --no-session -p\'\nalias zs-code=\'zerostack --provider llamacpp --model {coder} --no-context-files --accept-all --no-session -p\'\nalias zso=\'cd "$HOME/zs_orchestrator/target/release" && ./zs_orchestrator\'\n# === END_AI_HUB_V2 ===\n'
    ex = bashrc.read_text() if bashrc.exists() else ""
    if marker in ex: ex = ex.split(marker)[0].rstrip()
    bashrc.write_text(ex + cfg)
    if (HOME / "samsung_ai.sh").exists(): subprocess.run(["bash", str(HOME / "samsung_ai.sh")], stderr=subprocess.DEVNULL)

class HubHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/status":
            self.send_response(200); self.send_header("Content-Type", "application/json"); self.end_headers()
            self.wfile.write(json.dumps({"swap_mode": STATE["swap_mode"], "active": STATE["active_backend"], "models": {k: v["role"] for k, v in STATE["models"].items()}, "stats": STATE["stats"]}, indent=2).encode())
            return
        if self.path in ("/v1/models", "/models"):
            self.send_response(200); self.send_header("Content-Type", "application/json"); self.end_headers()
            self.wfile.write(json.dumps({"object": "list", "data": [{"id": a, "object": "model"} for a in STATE["models"]]}).encode())
            return
        self._proxy(b"")
    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        self._proxy(self.rfile.read(n) if n > 0 else b"")
    def _proxy(self, body):
        payload = json.loads(body.decode("utf-8")) if body else {}
        alias = select_target_alias(payload)
        if not start_backend(alias):
            self.send_response(503); self.end_headers(); self.wfile.write(b'{"error":"backend failed"}'); return
        if isinstance(payload, dict) and "model" in payload:
            payload["model"] = alias; body = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(f"http://127.0.0.1:{STATE['models'][alias]['port']}{self.path}", data=body or None, headers={"Content-Type": "application/json"}, method=self.command)
        try:
            with urllib.request.urlopen(req, timeout=600) as r:
                self.send_response(r.status)
                self.send_header("Content-Type", r.headers.get("Content-Type", "application/json"))
                self.send_header("Cache-Control", "no-cache")
                self.end_headers()
                while True:
                    chunk = r.readline() if "event-stream" in r.headers.get("Content-Type", "") else r.read(1024)
                    if not chunk:
                        break
                    self.wfile.write(chunk)
                    self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as e:
            try:
                self.send_response(502)
                self.end_headers()
                self.wfile.write(json.dumps({"error": str(e)}).encode())
            except (BrokenPipeError, ConnectionResetError):
                pass
    def log_message(self, *a): pass

if __name__ == "__main__":
    p = argparse.ArgumentParser(); p.add_argument("--swap", action="store_true")
    STATE["swap_mode"] = p.parse_args().swap
    signal.signal(signal.SIGINT, lambda s, f: (stop_all_backends(), sys.exit(0)))
    subprocess.run(["termux-wake-lock"], stderr=subprocess.DEVNULL)
    stop_all_backends(); scan_models(); wire_environment()
    targets = [next(iter(STATE["models"]))] if STATE["swap_mode"] else list(STATE["models"])
    for a in targets:
        if not start_backend(a): sys.exit(1)
    print(f"=== AI HUB ACTIVE ON http://127.0.0.1:{PUBLIC_PORT} ===")
    ThreadingHTTPServer.allow_reuse_address = True; ThreadingHTTPServer(("127.0.0.1", PUBLIC_PORT), HubHandler).serve_forever()
