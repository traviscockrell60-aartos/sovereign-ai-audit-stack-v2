# Truth Over Proof Verification Script (Termux)

#!/usr/bin/env bash# ==============================================================================# Truth Over Proof (TOP) - Cryptographic Evidence & Integrity Verifier# Designed for Termux (Android)## Description:#   Establishes immutable, verifiable proof for files, text claims, or logs.#   1. Generates a deterministic SHA-256 hash (digital fingerprint).#   2. Creates an Ed25519 cryptographic signature (via OpenSSL) to prove origin.#   3. Appends an immutable, tamper-evident timestamped entry to a local ledger.#   4. Verifies existing evidence against its cryptographic proof.# ==============================================================================
set -euo pipefail
# Configuration Directories
TOP_DIR="$HOME/.truth_over_proof"
KEY_DIR="$TOP_DIR/keys"
LEDGER_FILE="$TOP_DIR/ledger.csv"
PRIV_KEY="$KEY_DIR/ed25519_private.pem"
PUB_KEY="$KEY_DIR/ed25519_public.pem"
# Colors for terminal output
GREEN='\033[0;32m'
RED='\033[0;31m'
CYAN='\033[0;36m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color
# ------------------------------------------------------------------------------# Ensure required dependencies and directories exist# ------------------------------------------------------------------------------
init_env() {
    mkdir -p "$KEY_DIR"
    chmod 700 "$KEY_DIR"

    # Check for OpenSSL and coreutils (sha256sum)
    if ! command -v openssl >/dev/null 2>&1 || ! command -v sha256sum >/dev/null 2>&1; then
        echo -e "${YELLOW}[*] Installing required packages (openssl, coreutils)...${NC}"
        pkg update -y && pkg install -y openssl-tool coreutils
    fi

    # Generate Ed25519 keypair if it doesn't exist
    if [[ ! -f "$PRIV_KEY" || ! -f "$PUB_KEY" ]]; then
        echo -e "${CYAN}[*] Generating new Ed25519 cryptographic keypair...${NC}"
        openssl genpkey -algorithm Ed25519 -out "$PRIV_KEY" 2>/dev/null
        openssl pkey -in "$PRIV_KEY" -pubout -out "$PUB_KEY" 2>/dev/null
        chmod 600 "$PRIV_KEY"
        echo -e "${GREEN}[+] Keys generated and saved in $KEY_DIR${NC}"
    fi

    # Initialize tamper-evident ledger with headers if missing
    if [[ ! -f "$LEDGER_FILE" ]]; then
        echo "TIMESTAMP_UTC,LABEL,SHA256_HASH,SIGNATURE_B64,PREV_ENTRY_HASH" > "$LEDGER_FILE"
    fi
}
# ------------------------------------------------------------------------------# Calculate hash of the last line in the ledger (hash-chaining)# ------------------------------------------------------------------------------
get_last_ledger_hash() {
    tail -n 1 "$LEDGER_FILE" | sha256sum | awk '{print $1}'
}
# ------------------------------------------------------------------------------# Seal a file or text statement with cryptographic proof# ------------------------------------------------------------------------------
seal_evidence() {
    local target="$1"
    local label="${2:-Unlabeled_Evidence}"
    local temp_file=""
    local cleanup_temp=false

    if [[ -f "$target" ]]; then
        file_to_hash="$target"
    else
        # Treat input as a raw text statement
        temp_file=$(mktemp)
        printf "%s" "$target" > "$temp_file"
        file_to_hash="$temp_file"
        cleanup_temp=true
    fi

    local timestamp
    timestamp=$(date -u +"%Y-%m-%dT%H:%M:%SZ")

    # 1. Compute SHA-256 Digest
    local file_hash
    file_hash=$(sha256sum "$file_to_hash" | awk '{print $1}')

    # 2. Construct payload (Timestamp + Hash) and sign with Ed25519 private key
    local payload="${timestamp}|${file_hash}"
    local payload_file
    payload_file=$(mktemp)
    printf "%s" "$payload" > "$payload_file"

    local sig_b64
    sig_b64=$(openssl pkeyutl -sign -inkey "$PRIV_KEY" -rawin -in "$payload_file" | base64 -w 0)

    # 3. Chain to previous ledger entry
    local prev_hash
    prev_hash=$(get_last_ledger_hash)

    # Escape commas in label
    local safe_label="${label//,/;}"

    # 4. Append to ledger and output standalone .proof file
    echo "${timestamp},${safe_label},${file_hash},${sig_b64},${prev_hash}" >> "$LEDGER_FILE"

    local proof_out="${TOP_DIR}/${safe_label}_${timestamp//:/-}.proof"
    cat <<EOF > "$proof_out"
-----BEGIN TRUTH OVER PROOF CERTIFICATE-----
Label: $safe_label
Timestamp (UTC): $timestamp
SHA-256 Digest: $file_hash
Previous Chain Hash: $prev_hash
Ed25519 Signature: $sig_b64
Public Key Fingerprint: $(sha256sum "$PUB_KEY" | awk '{print $1}')
-----END TRUTH OVER PROOF CERTIFICATE-----
EOF

    # Cleanup temporary files
    rm -f "$payload_file"
    if [[ "$cleanup_temp" == true && -n "$temp_file" ]]; then
        rm -f "$temp_file"
    fi

    echo -e "${GREEN}[✓] Evidence Cryptographically Sealed!${NC}"
    echo -e "  ${CYAN}Timestamp:${NC} $timestamp"
    echo -e "  ${CYAN}SHA-256:${NC}   $file_hash"
    echo -e "  ${CYAN}Proof File:${NC} $proof_out"
}
# ------------------------------------------------------------------------------# Verify a file or text against a .proof certificate# ------------------------------------------------------------------------------
verify_evidence() {
    local target="$1"
    local proof_file="$2"

    if [[ ! -f "$proof_file" ]]; then
        echo -e "${RED}[!] Proof file not found: $proof_file${NC}"
        exit 1
    fi

    local temp_file=""
    local cleanup_temp=false

    if [[ -f "$target" ]]; then
        file_to_hash="$target"
    else
        temp_file=$(mktemp)
        printf "%s" "$target" > "$temp_file"
        file_to_hash="$temp_file"
        cleanup_temp=true
    fi

    # Extract fields from proof certificate
    local recorded_ts recorded_hash recorded_sig
    recorded_ts=$(grep "^Timestamp (UTC):" "$proof_file" | cut -d' ' -f3-)
    recorded_hash=$(grep "^SHA-256 Digest:" "$proof_file" | cut -d' ' -f3-)
    recorded_sig=$(grep "^Ed25519 Signature:" "$proof_file" | cut -d' ' -f3-)

    # Recalculate current SHA-256
    local actual_hash
    actual_hash=$(sha256sum "$file_to_hash" | awk '{print $1}')

    if [[ "$cleanup_temp" == true && -n "$temp_file" ]]; then
        rm -f "$temp_file"
    fi

    echo -e "${CYAN}[*] Verifying integrity and signature...${NC}"

    # Check 1: Hash match
    if [[ "$actual_hash" != "$recorded_hash" ]]; then
        echo -e "${RED}[✗] FAILED: Data has been altered! Hash mismatch.${NC}"
        echo "    Expected: $recorded_hash"
        echo "    Actual:   $actual_hash"
        exit 1
    fi

    # Check 2: Cryptographic Signature verification
    local payload="${recorded_ts}|${recorded_hash}"
    local payload_file sig_bin_file
    payload_file=$(mktemp)
    sig_bin_file=$(mktemp)

    printf "%s" "$payload" > "$payload_file"
    printf "%s" "$recorded_sig" | base64 -d > "$sig_bin_file"

    if openssl pkeyutl -verify -pubin -inkey "$PUB_KEY" -rawin -in "$payload_file" -sigfile "$sig_bin_file" >/dev/null 2>&1; then
        echo -e "${GREEN}[✓] VERIFIED: Data is authentic, unaltered, and validly signed at ${recorded_ts}.${NC}"
        rm -f "$payload_file" "$sig_bin_file"
        exit 0
    else
        echo -e "${RED}[✗] FAILED: Cryptographic signature is invalid!${NC}"
        rm -f "$payload_file" "$sig_bin_file"
        exit 1
    fi
}
# ------------------------------------------------------------------------------# Audit the entire local hash-chained ledger for tampering# ------------------------------------------------------------------------------
audit_ledger() {
    echo -e "${CYAN}[*] Auditing local hash-chained ledger...${NC}"
    local line_num=0
    local expected_prev=""

    while IFS= read -r line; do
        line_num=$((line_num + 1))
        if [[ $line_num -eq 1 ]]; then
            expected_prev=$(printf "%s\n" "$line" | sha256sum | awk '{print $1}')
            continue
        fi

        local recorded_prev
        recorded_prev=$(echo "$line" | awk -F',' '{print $5}')

        if [[ "$recorded_prev" != "$expected_prev" ]]; then
            echo -e "${RED}[✗] TAMPERING DETECTED at ledger line $line_num!${NC}"
            exit 1
        fi
        expected_prev=$(printf "%s\n" "$line" | sha256sum | awk '{print $1}')
    done < "$LEDGER_FILE"

    echo -e "${GREEN}[✓] Ledger intact! All $((line_num - 1)) entries verified.${NC}"
}
# ------------------------------------------------------------------------------# Main Menu / CLI Dispatcher# ------------------------------------------------------------------------------
init_env
case "${1:-}" in
    seal)
        if [[ -z "${2:-}" ]]; then
            echo "Usage: $0 seal <file_path_or_text_string> [label]"
            exit 1
        fi
        seal_evidence "$2" "${3:-Evidence}"
        ;;
    verify)
        if [[ -z "${2:-}" || -z "${3:-}" ]]; then
            echo "Usage: $0 verify <file_path_or_text_string> <path_to.proof>"
            exit 1
        fi
        verify_evidence "$2" "$3"
        ;;
    audit)
        audit_ledger
        ;;
    *)
        echo -e "${CYAN}Truth Over Proof (TOP) - Termux Verification Tool${NC}"
        echo "Usage:"
        echo "  $0 seal <file_or_text> [label]      - Hash, sign, and timestamp evidence"
        echo "  $0 verify <file_or_text> <.proof>   - Verify data against a proof certificate"
        echo "  $0 audit                            - Audit the local hash-chained ledger"
        ;;esac



