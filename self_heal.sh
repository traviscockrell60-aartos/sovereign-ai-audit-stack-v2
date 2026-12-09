#!/usr/bin/env bash
set -u

SELF_PATH=$(realpath "$0")
MODE="fix"
SCAN_ALL=0
TARGET=""
for arg in "$@"; do
    case "$arg" in
        --upgrade|-u) MODE="upgrade" ;;
        --all|-a)     SCAN_ALL=1 ;;
        *)            TARGET="$arg" ;;
    esac
done

if [ "$SCAN_ALL" -eq 1 ]; then
    echo "=== SWARM MODE: Scanning workspace scripts ==="
    for f in "$HOME"/*.py "$HOME"/*.sh; do
        [ -f "$f" ] || continue
        case "$f" in *.bak) continue ;; esac
        [ "$(realpath "$f")" = "$SELF_PATH" ] && continue
        echo ">>> Swarm target: $f"
        if [ "$MODE" = "upgrade" ]; then "$SELF_PATH" --upgrade "$f" || true; else "$SELF_PATH" "$f" || true; fi
    done
    exit 0
fi

if [ -z "$TARGET" ] || [ ! -f "$TARGET" ]; then echo "Usage: heal [--upgrade] [--all] <script>"; exit 1; fi
REAL_TARGET=$(realpath "$TARGET")
MAX_RETRIES=5
ATTEMPT=1
HUB_URL="http://127.0.0.1:8080"
CODER_URL="http://127.0.0.1:8081"
OUT_LOG="$HOME/audit_out.log"
ERR_LOG="$HOME/audit_err.log"
LEDGER="$HOME/audit_ledger.jsonl"
HIST_DIR="$HOME/.heal_snapshots"
mkdir -p "$HIST_DIR"

command -v termux-wake-lock >/dev/null 2>&1 && termux-wake-lock
cleanup() { command -v termux-wake-unlock >/dev/null 2>&1 && termux-wake-unlock; }
trap cleanup EXIT INT TERM

TS=$(date +%Y%m%d_%H%M%S)
BASE_NAME=$(basename "$REAL_TARGET")
ORIG_BAK="$HIST_DIR/${BASE_NAME}.${TS}.orig.bak"
LAST_GOOD="$HIST_DIR/${BASE_NAME}.last_good.bak"
cp "$REAL_TARGET" "$ORIG_BAK"
cp "$REAL_TARGET" "$LAST_GOOD"
echo "[INFO] Snapshot: $ORIG_BAK | Mode: $MODE"

is_port_up() { curl -sf "$1/v1/models" >/dev/null 2>&1 || curl -sf "$1/status" >/dev/null 2>&1 || curl -sf "$1/health" >/dev/null 2>&1; }
if ! is_port_up "$HUB_URL" && ! is_port_up "$CODER_URL"; then
    nohup python3 "$HOME/ai_hub.py" </dev/null > "$HOME/ai_hub.log" 2>&1 &
    for _ in $(seq 1 30); do is_port_up "$HUB_URL" && break; sleep 1; done
fi

IS_SERVER=0
grep -qE "ThreadingHTTPServer|HTTPServer|app\.run|uvicorn" "$REAL_TARGET" 2>/dev/null && IS_SERVER=1
case "$REAL_TARGET" in *.py) RUNNER="python3" ;; *.sh) RUNNER="bash" ;; *.js) RUNNER="node" ;; *) RUNNER="" ;; esac

run_target_check() {
    if [ "$IS_SERVER" -eq 1 ] && [ "$RUNNER" = "python3" ]; then python3 -m py_compile "$REAL_TARGET" </dev/null > "$OUT_LOG" 2> "$ERR_LOG"
    elif [ "$RUNNER" = "bash" ]; then bash -n "$REAL_TARGET" </dev/null > "$OUT_LOG" 2> "$ERR_LOG"
    elif [ -n "$RUNNER" ]; then "$RUNNER" "$REAL_TARGET" </dev/null > "$OUT_LOG" 2> "$ERR_LOG"
    else chmod +x "$REAL_TARGET"; "$REAL_TARGET" </dev/null > "$OUT_LOG" 2> "$ERR_LOG"; fi
}
ai_engine() {
    python3 - "$REAL_TARGET" "$ERR_LOG" "$HUB_URL" "$CODER_URL" "$1" "$2" "$LEDGER" << 'PYEOF'
import ast, datetime, difflib, json, os, re, sys, urllib.request
args = list(sys.argv); args.pop(0)
target_path, err_path, hub_url, coder_url, action, attempt_num, ledger_path = [args.pop(0) for _ in range(7)]
orig_code = open(target_path, encoding="utf-8", errors="replace").read()
err_text = open(err_path, encoding="utf-8", errors="replace").read()[-1500:] if os.path.exists(err_path) else ""
def call_llm(url, sys_msg, user_msg, max_tok=1536):
    payload = json.dumps({"messages": [{"role": "system", "content": sys_msg}, {"role": "user", "content": user_msg}], "temperature": 0.1, "max_tokens": max_tok, "stream": True}).encode()
    req = urllib.request.Request(f"{url}/v1/chat/completions", data=payload, headers={"Content-Type": "application/json"})
    out = []
    with urllib.request.urlopen(req, timeout=600) as resp:
        for raw in resp:
            line = raw.decode("utf-8", errors="replace").strip()
            if not line.startswith("data: ") or line == "data: [DONE]":
                continue
            c = json.loads(line[6:]).get("choices", [])
            tok = (c.pop(0) if c else {}).get("delta", {}).get("content", "")
            if tok:
                out.append(tok)
                if len(out) % 20 == 0:
                    print(".", end="", flush=True)
    if out:
        print("", flush=True)
    return "".join(out)
def log_l(st, dt):
    open(ledger_path, "a", encoding="utf-8").write(json.dumps({"ts": datetime.datetime.now(datetime.timezone.utc).isoformat(), "file": target_path, "action": action, "attempt": attempt_num, "status": st, "detail": dt}) + "\n")
if action == "fix":
    u, tag = (coder_url, "coder-0.5b") if str(attempt_num) == "1" else (hub_url, "dolphin")
    print(f"[AI-FIX] Attempt {attempt_num}: querying {tag}...", flush=True)
    reply = call_llm(u, "Output ONLY the full fixed file inside ```.", f"Fix error in {target_path}. Return ONLY full fixed code in ```.\nERROR:\n{err_text}\n\nCODE:\n```\n{orig_code}\n```")
else:
    print("[STAGE 1/3] Principal audit via dolphin (8080)...", flush=True)
    crit = call_llm(hub_url, "Principal systems auditor. Be concise.", f"Audit for real bugs, leaks, timeouts, or reply ONLY OPTIMAL:\n```\n{orig_code}\n```", 512)
    print(f"[AUDIT REPORT]\n{crit.strip()}\n", flush=True)
    if "OPTIMAL" in crit.upper() and len(crit.strip()) < 30: log_l("optimal", "clean"); sys.exit(0)
    print("[STAGE 2/3] Synthesizing upgrade via coder-0.5b (8081)...", flush=True)
    reply = call_llm(coder_url, "Output ONLY full upgraded code inside ```.", f"Apply upgrades preserving CLI:\n{crit}\n\nCODE:\n```\n{orig_code}\n```")
    tag = "dolphin+coder-0.5b"
m = re.search(r"```(?:[a-zA-Z0-9_-]+)?\n(.*?)```", reply, re.DOTALL)
new_code = m.group(1) if m else reply.strip()
if not new_code.strip() or (len(orig_code.splitlines()) > 10 and len(new_code.splitlines()) < int(len(orig_code.splitlines()) * 0.6)):
    print("[REJECTED] Empty or truncated output."); log_l("rejected", "size_guard"); sys.exit(0)
if target_path.endswith(".py"):
    try: ast.parse(new_code)
    except SyntaxError as se: print(f"[REJECTED] AST error: {se}"); log_l("rejected", str(se)); sys.exit(0)
if action == "upgrade":
    diff_txt = "".join(difflib.unified_diff(orig_code.splitlines(True), new_code.splitlines(True)))
    if not diff_txt.strip(): print("[INFO] No changes."); sys.exit(0)
    print("[STAGE 3/3] Adversarial diff review via dolphin (8080)...", flush=True)
    verd = call_llm(hub_url, "Reply ONLY APPROVE or REJECT: reason.", f"Does this diff break functionality?\n{diff_txt[:3000]}", 128)
    print(f"[REVIEW VERDICT] {verd.strip()}", flush=True)
    if "REJECT" in verd.upper(): log_l("rejected", verd.strip()[:200]); sys.exit(0)
open(target_path, "w", encoding="utf-8").write(new_code.rstrip() + "\n")
print(f"[APPLIED] {action.upper()} via {tag}"); log_l("applied", tag)
PYEOF
}

while [ "$ATTEMPT" -le "$MAX_RETRIES" ]; do
    echo "=== [Attempt $ATTEMPT/$MAX_RETRIES] $REAL_TARGET ==="
    run_target_check; EXIT_CODE=$?
    if [ "$EXIT_CODE" -eq 0 ]; then
        cp "$REAL_TARGET" "$LAST_GOOD"; echo "[PASS] Exit code 0"
        if [ "$MODE" = "upgrade" ]; then
            ai_engine "upgrade" "$ATTEMPT" && run_target_check || { cp "$LAST_GOOD" "$REAL_TARGET"; echo "[ROLLBACK] Restored"; exit 1; }
            python3 -c "import difflib,sys; print(''.join(difflib.unified_diff(open(sys.argv[1]).readlines(), open(sys.argv[2]).readlines())))" "$ORIG_BAK" "$REAL_TARGET"
        fi
        rm -f "$LAST_GOOD"; exit 0
    fi
    echo "[FAIL] Exit $EXIT_CODE"; cat "$ERR_LOG"
    MISSING_MOD=$(sed -n "s/.*No module named '\([^']*\)'.*/\1/p" "$ERR_LOG" | head -n 1)
    [ -n "$MISSING_MOD" ] && python3 -m pip install -q "$MISSING_MOD" </dev/null
    ai_engine "fix" "$ATTEMPT"
    [ ! -s "$REAL_TARGET" ] && cp "$LAST_GOOD" "$REAL_TARGET"
    ATTEMPT=$((ATTEMPT + 1)); sleep 1
done
echo "[STOPPED] Max retries reached. Snapshot: $ORIG_BAK"; exit 1
