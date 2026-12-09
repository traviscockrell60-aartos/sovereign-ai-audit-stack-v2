#!/usr/bin/env bash
set -euo pipefail

VERSION="4.14"
BACKEND="llamacpp"
MODEL="dolphin"
BASE_URL="http://127.0.0.1:8080"
TEMPERATURE="0.2"
NUM_PREDICT="1024"
CURL_TIMEOUT="120"
BATCH_FILE=""
VERIFY_LEDGER=0
DECOMPOSE=1
GROUND_WEB=0

LEDGER_FILE="${HOME}/truth_ledger.jsonl"
LEDGER_LOCK="${HOME}/.truth_ledger.lock"
FALLBACK_LOCK_DIR="${HOME}/.truth_ledger_lock.d"
ACTIVE_TMP_DIR=""
ACTIVE_CHILD_PID=""

is_valid_number() {
  local val="${1:-}"
  [[ "$val" =~ ^[0-9]+(\.[0-9]+)?$ ]]
}

is_valid_int() {
  local val="${1:-}"
  [[ "$val" =~ ^-?[0-9]+$ ]]
}

strip_leading_zeros_uint() {
  local raw="$1"
  raw="${raw#"${raw%%[!0]*}"}"
  printf '%s' "${raw:-0}"
}

sanitize_snippet() {
  local raw="${1:-}"
  printf '%s' "$raw" | tr -d '\000-\037' | tr '\n\r' '  ' | head -c 300
}

normalize_config() {
  case "${BACKEND:-}" in
    ollama|llamacpp) ;;
    *)
      echo "Error: invalid backend '${BACKEND:-}'. Use 'ollama' or 'llamacpp'." >&2
      exit 2
      ;;
  esac

  if [[ -z "${MODEL:-}" ]]; then
    echo "Error: model name cannot be empty." >&2
    exit 2
  fi

  if [[ -z "${BASE_URL:-}" ]] || ! [[ "$BASE_URL" =~ ^https?:// ]]; then
    echo "Error: base URL must start with http:// or https://." >&2
    exit 2
  fi

  if is_valid_number "${TEMPERATURE:-}"; then
    TEMPERATURE="$(jq -rn --arg t "$TEMPERATURE" '$t | tonumber' 2>/dev/null || echo "0.2")"
  else
    TEMPERATURE="0.2"
  fi

  local norm_predict norm_timeout
  if [[ "${NUM_PREDICT:-}" =~ ^[0-9]+$ ]]; then
    norm_predict="$(strip_leading_zeros_uint "$NUM_PREDICT")"
    if (( norm_predict == 0 )); then
      NUM_PREDICT="1024"
    else
      NUM_PREDICT="$norm_predict"
    fi
  else
    NUM_PREDICT="1024"
  fi

  if [[ "${CURL_TIMEOUT:-}" =~ ^[0-9]+$ ]]; then
    norm_timeout="$(strip_leading_zeros_uint "$CURL_TIMEOUT")"
    if (( norm_timeout == 0 )); then
      CURL_TIMEOUT="120"
    else
      CURL_TIMEOUT="$norm_timeout"
    fi
  else
    CURL_TIMEOUT="120"
  fi

  BASE_URL="${BASE_URL%/}"
}

release_fallback_lock() {
  if [[ -d "$FALLBACK_LOCK_DIR" ]]; then
    rm -rf "$FALLBACK_LOCK_DIR" 2>/dev/null || true
  fi
}

cleanup() {
  local exit_code=$?
  trap - EXIT INT TERM

  if [[ -n "${ACTIVE_CHILD_PID:-}" ]]; then
    if kill -0 "$ACTIVE_CHILD_PID" 2>/dev/null; then
      kill -TERM "$ACTIVE_CHILD_PID" 2>/dev/null || true
      sleep 0.1
      if kill -0 "$ACTIVE_CHILD_PID" 2>/dev/null; then
        kill -KILL "$ACTIVE_CHILD_PID" 2>/dev/null || true
      fi
    fi
    ACTIVE_CHILD_PID=""
  fi

  release_fallback_lock

  if [[ -n "${ACTIVE_TMP_DIR:-}" && -d "$ACTIVE_TMP_DIR" ]]; then
    rm -rf "$ACTIVE_TMP_DIR" 2>/dev/null || true
    ACTIVE_TMP_DIR=""
  fi

  if [[ -t 1 ]]; then
    tput cnorm 2>/dev/null || true
  fi

  exit "$exit_code"
}

trap cleanup EXIT INT TERM

ensure_tmp_dir() {
  if [[ -z "${ACTIVE_TMP_DIR:-}" || ! -d "$ACTIVE_TMP_DIR" ]]; then
    ACTIVE_TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/truth_audit.XXXXXX")"
  fi
}

ensure_ledger_ready() {
  local ledger_dir
  ledger_dir="$(dirname "$LEDGER_FILE")"
  if ! mkdir -p "$ledger_dir" 2>/dev/null; then
    echo "Error: cannot create ledger directory: $ledger_dir" >&2
    return 1
  fi
  if ! touch "$LEDGER_FILE" 2>/dev/null; then
    echo "Error: cannot write to ledger file: $LEDGER_FILE" >&2
    return 1
  fi
}

compute_sha256() {
  local input_str="${1:-}"
  if command -v sha256sum >/dev/null 2>&1; then
    printf '%s' "$input_str" | sha256sum | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    printf '%s' "$input_str" | shasum -a 256 | awk '{print $1}'
  elif command -v openssl >/dev/null 2>&1; then
    printf '%s' "$input_str" | openssl dgst -sha256 | awk '{print $NF}'
  else
    echo "Error: no SHA-256 tool found (install coreutils or openssl)." >&2
    return 1
  fi
}

is_lock_stale() {
  local dir_path="$1"
  [[ -d "$dir_path" ]] || return 1

  local now mtime age
  now="$(date +%s)"
  mtime=""

  if stat -c %Y "$dir_path" >/dev/null 2>&1; then
    mtime="$(stat -c \%Y "$dir_path" 2>/dev/null || true)"
  elif stat -f %m "$dir_path" >/dev/null 2>&1; then
    mtime="$(stat -f \%m "$dir_path" 2>/dev/null || true)"
  fi

  if [[ -n "$mtime" && "$mtime" =~ ^[0-9]+$ ]]; then
    mtime="$(strip_leading_zeros_uint "$mtime")"
    now="$(strip_leading_zeros_uint "$now")"
    age=$(( now - mtime ))
    (( age > 30 ))
    return $?
  fi

  if find "$dir_path" -maxdepth 0 -mmin +0 2>/dev/null | grep -q .; then
    return 0
  fi

  return 1
}

acquire_fallback_lock() {
  local tries=0
  local max_tries=100
  while ! mkdir "$FALLBACK_LOCK_DIR" 2>/dev/null; do
    if is_lock_stale "$FALLBACK_LOCK_DIR"; then
      release_fallback_lock
      continue
    fi
    tries=$(( tries + 1 ))
    if (( tries >= max_tries )); then
      echo "Error: timed out waiting for fallback ledger lock." >&2
      return 1
    fi
    sleep 0.1
  done
  return 0
}

run_with_spinner() {
  local label="$1"
  shift
  local out_file="$1"
  shift

  ensure_tmp_dir
  local err_file="${ACTIVE_TMP_DIR}/cmd_err.$$"
  : > "$err_file"

  "$@" >"$out_file" 2>"$err_file" &
  local pid=$!
  ACTIVE_CHILD_PID="$pid"

  local spin='|/-\\'
  local idx=0
  if [[ -t 1 ]]; then
    tput civis 2>/dev/null || true
  fi

  while kill -0 "$pid" 2>/dev/null; do
    if [[ -t 1 ]]; then
      printf '\r[%c] %s' "${spin:idx%4:1}" "$label" >&2
      idx=$(( idx + 1 ))
    fi
    sleep 0.12
  done

  local rc=0
  if ! wait "$pid"; then
    rc=$?
  fi
  ACTIVE_CHILD_PID=""

  if [[ -t 1 ]]; then
    printf '\r\033[K' >&2
    tput cnorm 2>/dev/null || true
  fi

  if (( rc != 0 )) && [[ -s "$err_file" ]]; then
    cat "$err_file" >&2
  fi
  rm -f "$err_file" 2>/dev/null || true
  return "$rc"
}

extract_json_object() {
  local raw_text="${1:-}"
  python3 -c '
import sys, json
raw = sys.argv[1]
dec = json.JSONDecoder()
for i, ch in enumerate(raw):
    if ch == "{":
        try:
            obj, _ = dec.raw_decode(raw[i:])
            if isinstance(obj, dict):
                print(json.dumps(obj, sort_keys=True, separators=(",", ":")))
                sys.exit(0)
        except Exception:
            pass
sys.exit(1)
' "$raw_text"
}

call_llm_raw() {
  local system_prompt="$1"
  local user_prompt="$2"
  local out_file="${3:-}"

  local resp content
  resp="$(curl -sS --max-time "${CURL_TIMEOUT:-120}" \
    -H "Content-Type: application/json" \
    -d "$(jq -n --arg m "$MODEL" --arg s "$system_prompt" --arg u "$user_prompt" --argjson t "${TEMPERATURE:-0.2}" --argjson max "${NUM_PREDICT:-512}" '{model:$m, temperature:$t, max_tokens:$max, messages:[{role:"system",content:$s},{role:"user",content:$u}]}')" \
    "${BASE_URL}/v1/chat/completions")" || return 1

  content="$(printf '%s' "$resp" | jq -r '.choices[0].message.content // empty')"
  if [[ -z "${content//[[:space:]]/}" ]]; then
    echo "Error: empty model response: $resp" >&2
    return 1
  fi

  if [[ -n "$out_file" ]]; then
    printf '%s\n' "$content" > "$out_file"
  else
    printf '%s\n' "$content"
  fi
}

write_ledger_record() {
  local claim_str="$1"
  local grounding_file="$2"
  local debate_file="$3"
  local verdict_file="$4"

  ensure_ledger_ready || return 1
  ensure_tmp_dir

  local prev_hash="GENESIS"
  if [[ -s "$LEDGER_FILE" ]]; then
    local last_non_empty
    last_non_empty="$(sed 's/\r$//' "$LEDGER_FILE" | grep -v '^[[:space:]]*$' | tail -n 1 || true)"
    if [[ -n "$last_non_empty" ]] && printf '%s' "$last_non_empty" | jq -e '.entry_hash' >/dev/null 2>&1; then
      prev_hash="$(printf '%s' "$last_non_empty" | jq -r '.entry_hash // "GENESIS"')"
    fi
  fi

  local ts
  ts="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"

  local canonical_verdict
  if [[ -s "$verdict_file" ]] && canonical_verdict="$(extract_json_object "$(cat "$verdict_file")")"; then
    :
  else
    canonical_verdict="$(cat "$verdict_file" 2>/dev/null || true)"
  fi

  local hash_input entry_hash
  hash_input="${prev_hash}|${ts}|${claim_str}|${canonical_verdict}"
  entry_hash="$(compute_sha256 "$hash_input")" || return 1

  local safe_grounding_file="${ACTIVE_TMP_DIR}/grounding.txt"
  local safe_debate_file="${ACTIVE_TMP_DIR}/debate.txt"
  local safe_verdict_file="${ACTIVE_TMP_DIR}/verdict.txt"

  cp "$grounding_file" "$safe_grounding_file" 2>/dev/null || : > "$safe_grounding_file"
  cp "$debate_file" "$safe_debate_file" 2>/dev/null || : > "$safe_debate_file"
  printf '%s' "$canonical_verdict" > "$safe_verdict_file"

  local new_line
  if printf '%s' "$canonical_verdict" | jq -e 'type == "object"' >/dev/null 2>&1; then
    new_line="$(jq -cn \
      --arg prev_hash "$prev_hash" \
      --arg timestamp "$ts" \
      --arg claim "$claim_str" \
      --arg entry_hash "$entry_hash" \
      --rawfile grounding "$safe_grounding_file" \
      --rawfile debate_transcript "$safe_debate_file" \
      --slurpfile verdict_obj "$safe_verdict_file" \
      '{
        prev_hash: $prev_hash,
        timestamp: $timestamp,
        claim: $claim,
        grounding: $grounding,
        debate_transcript: $debate_transcript,
        arbiter_verdict: $verdict_obj[0],
        entry_hash: $entry_hash
      }')"
  else
    new_line="$(jq -cn \
      --arg prev_hash "$prev_hash" \
      --arg timestamp "$ts" \
      --arg claim "$claim_str" \
      --arg entry_hash "$entry_hash" \
      --rawfile grounding "$safe_grounding_file" \
      --rawfile debate_transcript "$safe_debate_file" \
      --rawfile verdict_raw "$safe_verdict_file" \
      '{
        prev_hash: $prev_hash,
        timestamp: $timestamp,
        claim: $claim,
        grounding: $grounding,
        debate_transcript: $debate_transcript,
        arbiter_verdict: $verdict_raw,
        entry_hash: $entry_hash
      }')"
  fi

  local out_line_file="${ACTIVE_TMP_DIR}/new_ledger_line.jsonl"
  printf '%s\n' "$new_line" > "$out_line_file"

  if command -v flock >/dev/null 2>&1; then
    if ! (
      flock -w 10 200 || exit 1
      cat "$out_line_file" >> "$LEDGER_FILE"
    ) 200>"$LEDGER_LOCK"; then
      echo "Error: failed to acquire lock or append to $LEDGER_FILE." >&2
      return 1
    fi
  else
    acquire_fallback_lock || return 1
    local append_rc=0
    if ! cat "$out_line_file" >> "$LEDGER_FILE"; then
      append_rc=$?
    fi
    release_fallback_lock
    if (( append_rc != 0 )); then
      echo "Error: failed to append to $LEDGER_FILE." >&2
      return 1
    fi
  fi

  return 0
}

verify_ledger() {
  ensure_ledger_ready || return 1
  if [[ ! -s "$LEDGER_FILE" ]]; then
    echo "Ledger is empty ($LEDGER_FILE)."
    return 0
  fi

  local expected_prev="GENESIS"
  local idx=0
  local errors=0
  local line

  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line%$'\r'}"
    [[ -z "${line//[[:space:]]/}" ]] && continue
    idx=$(( idx + 1 ))

    if ! printf '%s' "$line" | jq -e 'type == "object"' >/dev/null 2>&1; then
      echo "FAIL [line $idx]: invalid JSON object."
      errors=$(( errors + 1 ))
      continue
    fi

    local rec_prev rec_ts rec_claim rec_hash rec_verdict_canon
    rec_prev="$(printf '%s' "$line" | jq -r '.prev_hash // ""')"
    rec_ts="$(printf '%s' "$line" | jq -r '.timestamp // ""')"
    rec_claim="$(printf '%s' "$line" | jq -r '.claim // ""')"
    rec_hash="$(printf '%s' "$line" | jq -r '.entry_hash // ""')"
    rec_verdict_canon="$(printf '%s' "$line" | jq -rc '
      if (.arbiter_verdict | type) == "string" then
        .arbiter_verdict
      else
        (.arbiter_verdict | tojson)
      end
    ')"

    if [[ "$rec_prev" != "$expected_prev" ]]; then
      echo "FAIL [line $idx]: broken prev_hash (expected $expected_prev, got $rec_prev)."
      errors=$(( errors + 1 ))
    fi

    local calc_hash
    calc_hash="$(compute_sha256 "${rec_prev}|${rec_ts}|${rec_claim}|${rec_verdict_canon}")" || return 1

    if [[ "$rec_hash" != "$calc_hash" ]]; then
      echo "FAIL [line $idx]: hash mismatch (stored $rec_hash, computed $calc_hash)."
      errors=$(( errors + 1 ))
    fi

    expected_prev="$rec_hash"
  done < "$LEDGER_FILE"

  if (( errors == 0 )); then
    echo "OK: verified $idx ledger entries cleanly."
    return 0
  else
    echo "FAILED: $errors hash/chain errors detected across $idx entries."
    return 1
  fi
}

audit_claim() {
  local raw_claim="${1:-}"
  raw_claim="$(printf '%s' "$raw_claim" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')"
  if [[ -z "$raw_claim" ]]; then
    echo "Error: claim cannot be empty." >&2
    return 1
  fi

  ensure_tmp_dir
  local grounding_file="${ACTIVE_TMP_DIR}/grounding.txt"
  local prover_file="${ACTIVE_TMP_DIR}/prover.txt"
  local falsifier_file="${ACTIVE_TMP_DIR}/falsifier.txt"
  local arbiter_raw_file="${ACTIVE_TMP_DIR}/arbiter_raw.txt"
  local arbiter_json_file="${ACTIVE_TMP_DIR}/arbiter.json"
  local debate_file="${ACTIVE_TMP_DIR}/debate.txt"

  : > "$grounding_file"

  if (( GROUND_WEB == 1 )) && command -v curl >/dev/null 2>&1; then
    local encoded_q ddg_json
    encoded_q="$(jq -rn --arg q "$raw_claim" '$q|@uri')"
    ddg_json="$(curl -sS --max-time 15 "https://api.duckduckgo.com/?q=${encoded_q}&format=json&no_html=1&skip_disambig=1" 2>/dev/null || true)"
    if [[ -n "$ddg_json" ]] && printf '%s' "$ddg_json" | jq -e 'type == "object"' >/dev/null 2>&1; then
      printf '%s\n' "$ddg_json" | jq -r '
        [
          (if (.AbstractText // "") != "" then "Abstract: " + .AbstractText else empty end),
          (.RelatedTopics[]? | .Text? // empty)
        ] | .[:5][]
      ' > "$grounding_file" 2>/dev/null || true
    fi
  fi

  local decompose_hint=""
  if (( DECOMPOSE == 1 )); then
    decompose_hint="First break compound claims into atomic sub-claims before arguing."
  fi

  local grounding_ctx=""
  if [[ -s "$grounding_file" ]]; then
    grounding_ctx=$'Reference snippets:\n'"$(cat "$grounding_file")"
  fi

  local prover_prompt
  prover_prompt=$'Claim: '"${raw_claim}"$'\n'"${grounding_ctx}"

  run_with_spinner "Prover building strongest case" "$prover_file" \
    call_llm_raw \
    "You are the Prover in an epistemic audit. Present the strongest evidence and logical support for the claim without inventing citations. ${decompose_hint}" \
    "$prover_prompt" || return 1

  local falsifier_prompt
  falsifier_prompt=$'Claim: '"${raw_claim}"$'\nProver argument:\n'"$(cat "$prover_file")"

  run_with_spinner "Falsifier testing counter-evidence" "$falsifier_file" \
    call_llm_raw \
    "You are the Falsifier in an epistemic audit. Attack hidden assumptions, find counterexamples, missing controls, and alternative explanations. Be rigorous and concise." \
    "$falsifier_prompt" || return 1

  local arbiter_prompt
  arbiter_prompt=$'Claim: '"${raw_claim}"$'\nProver:\n'"$(cat "$prover_file")"$'\nFalsifier:\n'"$(cat "$falsifier_file")"

  run_with_spinner "Arbiter weighing truth vs proof" "$arbiter_raw_file" \
    call_llm_raw \
    'You are the Arbiter. Separate rhetorical proof from empirical/logical truth. Replace the placeholder values with your actual assessment (integers 0-100 for confidence, and a concise 1-2 sentence verdict string) and output ONLY valid JSON matching: {"prior_confidence":50,"posterior_confidence":85,"verdict":"Your concise verdict here.","key_uncertainties":["uncertainty 1"]}' \
    "$arbiter_prompt" || return 1

  local parsed_arbiter
  if parsed_arbiter="$(extract_json_object "$(cat "$arbiter_raw_file")")"; then
    printf '%s\n' "$parsed_arbiter" > "$arbiter_json_file"
  else
    cp "$arbiter_raw_file" "$arbiter_json_file"
  fi

  {
    printf '=== PROVER ===\n'
    cat "$prover_file"
    printf '\n=== FALSIFIER ===\n'
    cat "$falsifier_file"
    printf '\n'
  } > "$debate_file"

  local v_prior="50"
  local v_post="50"
  local v_verdict=""
  local delta=0

  if jq -e 'type == "object"' "$arbiter_json_file" >/dev/null 2>&1; then
    v_prior="$(jq -r '(.prior_confidence // 50) | tostring | gsub("[^0-9.-]"; "") | (tonumber? // 50) | round' "$arbiter_json_file" 2>/dev/null || echo "50")"
    v_post="$(jq -r '(.posterior_confidence // 50) | tostring | gsub("[^0-9.-]"; "") | (tonumber? // 50) | round' "$arbiter_json_file" 2>/dev/null || echo "50")"
    v_verdict="$(jq -r '.verdict // ""' "$arbiter_json_file" 2>/dev/null || true)"
  fi

  if [[ -z "$v_verdict" ]]; then
    v_verdict="$(cat "$arbiter_raw_file")"
  fi

  is_valid_int "$v_prior" || v_prior="50"
  is_valid_int "$v_post" || v_post="50"
  delta=$(( v_post - v_prior ))

  printf '\nVerdict: %s\n' "$v_verdict"
  printf 'Confidence: %s%% -> %s%% (delta: %+d)\n' "$v_prior" "$v_post" "$delta"

  write_ledger_record "$raw_claim" "$grounding_file" "$debate_file" "$arbiter_json_file" || return 1
  return 0
}

while getopts ":m:b:u:t:n:f:vgdh" opt; do
  case "$opt" in
    m) MODEL="$OPTARG" ;;
    b) BACKEND="$OPTARG" ;;
    u) BASE_URL="$OPTARG" ;;
    t) TEMPERATURE="$OPTARG" ;;
    n) NUM_PREDICT="$OPTARG" ;;
    f) BATCH_FILE="$OPTARG" ;;
    v) VERIFY_LEDGER=1 ;;
    g) GROUND_WEB=1 ;;
    d) DECOMPOSE=0 ;;
    h)
      printf '%s\n' \
        "Usage: truth_over_proof.sh [options] [claim]" \
        "  -m MODEL     Model name (default: llama3.2)" \
        "  -b BACKEND   Backend: ollama or llamacpp (default: ollama)" \
        "  -u URL       Base URL (default: http://127.0.0.1:11434)" \
        "  -t TEMP      Sampling temperature (default: 0.2)" \
        "  -n TOKENS    Max output tokens (default: 1024)" \
        "  -f FILE      Audit claims line-by-line from FILE" \
        "  -g           Enable DuckDuckGo snippet grounding" \
        "  -d           Disable sub-claim decomposition hint" \
        "  -v           Verify SHA-256 ledger integrity" \
        "  -h           Show this help"
      exit 0
      ;;
    :)
      echo "Error: option -$OPTARG requires an argument." >&2
      exit 2
      ;;
    \?)
      echo "Error: unknown option -$OPTARG." >&2
      exit 2
      ;;
  esac
done
shift $(( OPTIND - 1 ))

if ! command -v jq >/dev/null 2>&1; then
  echo "Error: jq is required (install via 'pkg install jq')." >&2
  exit 1
fi
if ! command -v curl >/dev/null 2>&1; then
  echo "Error: curl is required (install via 'pkg install curl')." >&2
  exit 1
fi

normalize_config

if (( VERIFY_LEDGER == 1 )); then
  verify_ledger
  exit $?
fi

if [[ -n "$BATCH_FILE" ]]; then
  if [[ ! -r "$BATCH_FILE" ]]; then
    echo "Error: cannot read batch file: $BATCH_FILE" >&2
    exit 1
  fi
  batch_errors=0
  line_claim=""
  while IFS= read -r line_claim || [[ -n "$line_claim" ]]; do
    line_claim="${line_claim%$'\r'}"
    [[ -z "${line_claim//[[:space:]]/}" ]] && continue
    if ! audit_claim "$line_claim"; then
      batch_errors=$(( batch_errors + 1 ))
    fi
  done < "$BATCH_FILE"
  if (( batch_errors > 0 )); then
    exit 1
  fi
  exit 0
fi

if (( $# > 0 )); then
  audit_claim "$*"
  exit $?
fi

while true; do
  printf '\nClaim to audit (or "quit"): '
  if ! IFS= read -r input_line; then
    printf '\n'
    break
  fi
  input_line="${input_line%$'\r'}"
  case "$input_line" in
    quit|exit) break ;;
    "") continue ;;
    *) audit_claim "$input_line" || true ;;
  esac
done
