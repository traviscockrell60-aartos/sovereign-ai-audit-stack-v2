#!/usr/bin/env python3
"""
Termux Sovereign Neuro-Symbolic Directory Audit Engine (Production Ready)
"""

import ast
import concurrent.futures
import hashlib
import json
import math
import os
import re
import shutil
import sqlite3
import stat
import struct
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import argparse
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

DEFAULT_TARGET_DIR = os.path.expanduser("~")
BACKUP_ROOT_DIR = Path.home() / ".termux_audit_backups"
DEFAULT_LOCAL_URL = "http://127.0.0.1:8080/v1/chat/completions"
DEFAULT_LOCAL_KEY = os.environ.get("LOCAL_AI_API_KEY", "local-no-key-required")

MAX_FILES_TO_SCAN = 1000
MAX_FILE_SIZE_BYTES = 1024 * 1024
MAX_AI_LINES_PER_FILE = 200
MAX_AI_CONTEXT_CHARS = 28000
ENTROPY_THRESHOLD = 4.6
MAX_REFLEXION_RETRIES = 1
MAX_AI_WORKERS = 4

VALID_SEVERITIES = {"HIGH", "MEDIUM", "LOW", "INFO"}
VALID_CATEGORIES = {"PERMISSIONS", "SECRETS", "SUSPICIOUS_CODE", "LOGIC_FLAW", "HYGIENE"}

IGNORED_DIRS = {
    ".git", "node_modules", "__pycache__", ".cache", ".npm", ".cargo",
    "venv", ".venv", "target", ".heal_snapshots", "build", ".mypy_cache", ".pytest_cache", ".termux_audit_backups"
}

SENSITIVE_FILENAMES = {
    ".env", ".bashrc", ".zshrc", ".profile", ".bash_profile", ".zprofile",
    "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa", "authorized_keys",
    "known_hosts", "credentials", "config.json", "secrets.json", ".netrc", ".pgpass"
}

TEXT_EXTENSIONS = {
    ".py", ".sh", ".bash", ".zsh", ".js", ".ts", ".jsx", ".tsx", ".json",
    ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".env", ".txt",
    ".md", ".xml", ".html", ".sql", ".service", ".timer", ".c", ".cpp", ".go", ".rs"
}


def compute_hashes(filepath: Path) -> Optional[Tuple[str, str]]:
    sha256 = hashlib.sha256()
    blake2 = hashlib.blake2b(digest_size=32)
    try:
        with open(filepath, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                sha256.update(chunk)
                blake2.update(chunk)
        return sha256.hexdigest(), blake2.hexdigest()
    except Exception:
        return None


def compute_merkle_tree(file_hashes: List[Tuple[str, str]]) -> Tuple[str, Dict[str, str]]:
    if not file_hashes:
        return hashlib.sha256(b"EMPTY_DIRECTORY").hexdigest(), {}
    sorted_items = sorted(file_hashes, key=lambda x: x[0])
    leaf_map: Dict[str, str] = {}
    level: List[str] = []
    for path, digest in sorted_items:
        leaf_hash = hashlib.sha256(f"LEAF:{path}:{digest}".encode("utf-8")).hexdigest()
        leaf_map[path] = leaf_hash
        level.append(leaf_hash)
    while len(level) > 1:
        next_level: List[str] = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else left
            parent = hashlib.sha256(f"NODE:{left}:{right}".encode("utf-8")).hexdigest()
            next_level.append(parent)
        level = next_level
    return level[0], leaf_map


def shannon_entropy(data: str) -> float:
    if not data:
        return 0.0
    freq: Dict[str, int] = {}
    for ch in data:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(data)
    return -sum((count / length) * math.log2(count / length) for count in freq.values())


def has_mixed_secret_charset(token: str) -> bool:
    classes = sum([
        any(c.isupper() for c in token),
        any(c.islower() for c in token),
        any(c.isdigit() for c in token),
        any(c in "+/=_-." for c in token),
    ])
    return classes >= 3
# --- CHUNK 1 OK ---

def inspect_binary_or_db(filepath: Path) -> Dict[str, Any]:
    meta: Dict[str, Any] = {"file_type": "BINARY_OPAQUE", "details": None, "suspicious_indicators": []}
    try:
        with open(filepath, "rb") as f:
            header = f.read(64)
        if header.startswith(b"\x7fELF") and len(header) >= 20:
            ei_class = "64-bit" if header[4] == 2 else ("32-bit" if header[4] == 1 else "unknown-bit")
            ei_data = "<" if header[5] == 1 else ">"
            endian_str = "LSB" if header[5] == 1 else "MSB"
            e_type_val, e_machine_val = struct.unpack(f"{ei_data}HH", header[16:20])
            elf_types = {1: "REL", 2: "EXEC", 3: "DYN (PIE/Shared)", 4: "CORE"}
            arch_map = {3: "x86", 40: "ARM", 62: "x86_64", 183: "AArch64", 243: "RISC-V"}
            etype = elf_types.get(e_type_val, f"TYPE_{e_type_val}")
            arch = arch_map.get(e_machine_val, f"ARCH_{e_machine_val}")
            with open(filepath, "rb") as bf:
                blob = bf.read(131072)
            ascii_strings = re.findall(rb"[\x20-\x7e]{6,}", blob)
            indicators = []
            for raw_s in ascii_strings:
                s = raw_s.decode("ascii", errors="ignore")
                if any(k in s for k in ("/bin/sh", "/bin/bash", "LD_PRELOAD", "http://", "https://", "ptrace")):
                    indicators.append(s[:80])
                    if len(indicators) >= 5:
                        break
            meta["file_type"] = "ELF_BINARY"
            meta["details"] = f"ELF {ei_class} {endian_str} {etype} ({arch})"
            meta["suspicious_indicators"] = indicators
        elif header.startswith(b"SQLite format 3\x00"):
            meta["file_type"] = "SQLITE_DB"
            try:
                encoded_path = urllib.parse.quote(filepath.as_posix(), safe="/")
                uri = f"file:{encoded_path}?mode=ro"
                with sqlite3.connect(uri, uri=True, timeout=2.0) as conn:
                    cur = conn.execute("SELECT type, name FROM sqlite_master WHERE type IN ('table', 'trigger', 'view');")
                    objs = [f"{r[0]}:{r[1]}" for r in cur.fetchall()]
                    triggers = [o for o in objs if o.startswith("trigger:")]
                    meta["details"] = f"SQLite3 objects={objs[:12]}"
                    if triggers:
                        meta["suspicious_indicators"] = [f"Database contains active SQL triggers: {triggers}"]
            except Exception as db_err:
                meta["details"] = f"SQLite3 unreadable/locked: {db_err}"
        elif header.startswith(b"PK\x03\x04"):
            meta["file_type"] = "ZIP_ARCHIVE"
            meta["details"] = "ZIP/APK/JAR container"
    except Exception:
        pass
    return meta


def is_likely_text(filepath: Path) -> bool:
    if filepath.suffix.lower() in TEXT_EXTENSIONS or filepath.name in SENSITIVE_FILENAMES:
        return True
    try:
        with open(filepath, "rb") as f:
            chunk = f.read(1024)
            if b"\x00" in chunk:
                return False
            chunk.decode("utf-8")
            return True
    except Exception:
        return False


class InterProceduralPythonTaintAnalyzer(ast.NodeVisitor):
    TAINT_SOURCES = {
        "input", "os.getenv", "os.environ.get", "sys.argv",
        "urllib.request.urlopen", "requests.get", "requests.post",
        "socket.recv", "flask.request.args.get", "flask.request.form.get"
    }
    DIRECT_SINKS = {
        "eval": ("HIGH", "Arbitrary code execution via built-in eval()"),
        "exec": ("HIGH", "Arbitrary code execution via built-in exec()"),
        "compile": ("MEDIUM", "Dynamic code compilation via compile()"),
        "__import__": ("MEDIUM", "Dynamic module import via __import__()"),
        "os.system": ("HIGH", "OS command execution via os.system()"),
        "os.popen": ("HIGH", "OS command execution via os.popen()"),
        "pickle.loads": ("HIGH", "Insecure deserialization via pickle.loads()"),
        "pickle.load": ("HIGH", "Insecure deserialization via pickle.load()"),
        "yaml.load": ("MEDIUM", "Potentially unsafe YAML deserialization (prefer yaml.safe_load)"),
        "marshal.loads": ("HIGH", "Insecure bytecode deserialization via marshal.loads()"),
    }
    SENSITIVE_VAR_TOKENS = ("secret", "password", "passwd", "api_key", "apikey", "token", "private_key", "auth_key")

    def __init__(self, rel_path: str, lines_map: Dict[int, str]):
        self.rel_path = rel_path
        self.lines_map = lines_map
        self.scope_stack: List[Dict[str, str]] = [{}]
        self.taint_returning_funcs: Dict[str, str] = {}
        self.findings: List[Dict[str, Any]] = []

    def _lookup_taint(self, var_name: str, override_scope: Optional[Dict[str, str]] = None) -> Optional[str]:
        if override_scope is not None:
            return override_scope.get(var_name)
        for frame in reversed(self.scope_stack):
            if var_name in frame:
                return frame[var_name]
        return None

    def _set_taint(self, var_name: str, origin: Optional[str]) -> None:
        current_frame = self.scope_stack[-1]
        if origin is None:
            current_frame.pop(var_name, None)
        else:
            current_frame[var_name] = origin

    def _resolve_name(self, node: ast.AST) -> str:
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Attribute):
            base = self._resolve_name(node.value)
            return f"{base}.{node.attr}" if base else node.attr
        if isinstance(node, ast.Subscript):
            return self._resolve_name(node.value)
        return ""

    def _expr_contains_taint(self, node: ast.AST, override_scope: Optional[Dict[str, str]] = None) -> Optional[str]:
        if isinstance(node, ast.Name):
            origin = self._lookup_taint(node.id, override_scope)
            if origin:
                return f"{node.id} <- {origin}"
        if isinstance(node, ast.Call):
            cname = self._resolve_name(node.func)
            if cname in self.TAINT_SOURCES:
                return cname
            if cname in self.taint_returning_funcs:
                return f"{cname}() -> {self.taint_returning_funcs[cname]}"
        if isinstance(node, (ast.Subscript, ast.Attribute)):
            rname = self._resolve_name(node)
            if rname in {"os.environ", "sys.argv"}:
                return rname
            origin = self._lookup_taint(rname, override_scope)
            if origin:
                return f"{rname} <- {origin}"
        for child in ast.iter_child_nodes(node):
            found = self._expr_contains_taint(child, override_scope)
            if found:
                return found
        return None
# --- CHUNK 2 OK ---

    def analyze(self, tree: ast.AST) -> List[Dict[str, Any]]:
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                fn_taints: Dict[str, str] = {arg.arg: f"param:{arg.arg}" for arg in node.args.args}
                ordered_nodes = sorted(
                    (n for n in ast.walk(node) if hasattr(n, "lineno")),
                    key=lambda n: (getattr(n, "lineno", 0), getattr(n, "col_offset", 0))
                )
                for sub in ordered_nodes:
                    if isinstance(sub, ast.Assign):
                        t_orig = self._expr_contains_taint(sub.value, fn_taints)
                        for tgt in sub.targets:
                            if isinstance(tgt, ast.Name):
                                if t_orig:
                                    fn_taints[tgt.id] = t_orig
                                else:
                                    fn_taints.pop(tgt.id, None)
                    elif isinstance(sub, ast.Return) and sub.value is not None:
                        ret_taint = self._expr_contains_taint(sub.value, fn_taints)
                        if ret_taint:
                            self.taint_returning_funcs[node.name] = ret_taint
        self.visit(tree)
        return self.findings

    def _visit_func(self, node: ast.AST) -> None:
        assert isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        self.scope_stack.append({})
        self.generic_visit(node)
        self.scope_stack.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._visit_func(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._visit_func(node)

    def visit_Assign(self, node: ast.Assign) -> None:
        lineno = getattr(node, "lineno", 0)
        taint_origin = self._expr_contains_taint(node.value)
        for target in node.targets:
            if isinstance(target, ast.Name):
                self._set_taint(target.id, taint_origin)
                if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                    if len(node.value.value) >= 8:
                        var_lower = target.id.lower()
                        if any(tok in var_lower for tok in self.SENSITIVE_VAR_TOKENS):
                            self.findings.append({
                                "source": "DETERMINISTIC_AST",
                                "severity": "HIGH",
                                "category": "SECRETS",
                                "file_path": self.rel_path,
                                "line_number": lineno,
                                "exact_quote": target.id,
                                "claim": f"AST Secret Detection: Hardcoded credential assigned to `{target.id}`.",
                                "remediation": f"Move `{target.id}` into environment variables (`os.environ.get`) at `{self.rel_path}:{lineno}`."
                            })
        self.generic_visit(node)

    def visit_AugAssign(self, node: ast.AugAssign) -> None:
        if isinstance(node.target, ast.Name):
            taint_origin = self._expr_contains_taint(node.value)
            if taint_origin:
                self._set_taint(node.target.id, taint_origin)
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        call_name = self._resolve_name(node.func)
        lineno = getattr(node, "lineno", 0)
        line_text = self.lines_map.get(lineno, "").strip()
        all_call_exprs: List[ast.AST] = list(node.args) + [kw.value for kw in node.keywords]
        tainted_args = [t for t in (self._expr_contains_taint(expr) for expr in all_call_exprs) if t]

        if call_name in self.DIRECT_SINKS:
            sev, desc = self.DIRECT_SINKS[call_name]
            if call_name == "yaml.load" and "SafeLoader" in line_text:
                self.generic_visit(node)
                return
            taint_note = f" [TAINT FLOW: {', '.join(tainted_args)}]" if tainted_args else ""
            self.findings.append({
                "source": "DETERMINISTIC_AST_TAINT" if tainted_args else "DETERMINISTIC_AST",
                "severity": "HIGH" if tainted_args else sev,
                "category": "SUSPICIOUS_CODE",
                "file_path": self.rel_path,
                "line_number": lineno,
                "exact_quote": call_name.split(".")[-1],
                "claim": f"Inter-Procedural AST Analysis: {desc}.{taint_note}",
                "remediation": f"Sanitize inputs or replace `{call_name}` at `{self.rel_path}:{lineno}`."
            })

        if call_name.startswith("subprocess."):
            for kw in node.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    taint_note = f" with tainted flow ({', '.join(tainted_args)})" if tainted_args else ""
                    self.findings.append({
                        "source": "DETERMINISTIC_AST_TAINT" if tainted_args else "DETERMINISTIC_AST",
                        "severity": "HIGH",
                        "category": "SUSPICIOUS_CODE",
                        "file_path": self.rel_path,
                        "line_number": lineno,
                        "exact_quote": "shell=True",
                        "claim": f"Inter-Procedural AST Analysis: `{call_name}` called with `shell=True`{taint_note}.",
                        "remediation": f"Pass command as list and set `shell=False` at `{self.rel_path}:{lineno}`."
                    })

        if call_name.endswith(".execute") and node.args:
            first_arg = node.args[0]
            sql_taint = self._expr_contains_taint(first_arg)
            if isinstance(first_arg, (ast.JoinedStr, ast.BinOp)) or sql_taint:
                taint_info = f" ({sql_taint})" if sql_taint else ""
                self.findings.append({
                    "source": "DETERMINISTIC_AST_TAINT",
                    "severity": "HIGH",
                    "category": "LOGIC_FLAW",
                    "file_path": self.rel_path,
                    "line_number": lineno,
                    "exact_quote": "execute",
                    "claim": f"AST Taint Analysis: Dynamic/tainted query passed to SQL `.execute()`{taint_info} (SQL injection).",
                    "remediation": f"Use parameterized placeholders (`?`) at `{self.rel_path}:{lineno}`."
                })
        self.generic_visit(node)


def run_deterministic_analyzers(rel_path: str, truth: Dict[str, Any]) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    mode = truth["st_mode"]
    perms = truth["permissions"]
    lines_map: Dict[int, str] = truth["lines"]
    fname = Path(rel_path).name
    bin_meta = truth["binary_meta"]

    if mode & stat.S_ISUID:
        findings.append({
            "source": "DETERMINISTIC_OS", "severity": "HIGH", "category": "PERMISSIONS",
            "file_path": rel_path, "line_number": 0, "exact_quote": perms,
            "claim": f"SUID bit set on `{rel_path}` (`{perms}`), risking privilege escalation.",
            "remediation": f"chmod u-s \"{rel_path}\""
        })
    if mode & stat.S_IWOTH:
        findings.append({
            "source": "DETERMINISTIC_OS", "severity": "HIGH", "category": "PERMISSIONS",
            "file_path": rel_path, "line_number": 0, "exact_quote": perms,
            "claim": f"World-writable permissions (`{perms}`) expose `{rel_path}` to unauthorized modification.",
            "remediation": f"chmod o-w \"{rel_path}\""
        })
    if fname in {"id_rsa", "id_ed25519", "id_ecdsa", "id_dsa"} and perms not in {"0600", "0400"}:
        findings.append({
            "source": "DETERMINISTIC_OS", "severity": "HIGH", "category": "PERMISSIONS",
            "file_path": rel_path, "line_number": 0, "exact_quote": perms,
            "claim": f"SSH private key `{rel_path}` has loose mode `{perms}` (must be `0600`).",
            "remediation": f"chmod 600 \"{rel_path}\""
        })
    if bin_meta.get("suspicious_indicators"):
        findings.append({
            "source": "DETERMINISTIC_FORENSICS", "severity": "MEDIUM", "category": "SUSPICIOUS_CODE",
            "file_path": rel_path, "line_number": 0, "exact_quote": bin_meta["file_type"],
            "claim": f"{bin_meta['file_type']} forensic alert ({bin_meta['details']}): {bin_meta['suspicious_indicators']}",
            "remediation": f"Inspect binary/DB artifact `{rel_path}` with `strings` or `sqlite3`."
        })

    shell_patterns = [
        (re.compile(r"(curl|wget)\s+[^|]+\|\s*(ba)?sh"), "HIGH", "Remote script piped directly into shell (`curl|bash`)."),
        (re.compile(r"\bLD_PRELOAD\s*="), "HIGH", "Dynamic linker hijack variable `LD_PRELOAD` set."),
        (re.compile(r"/dev/tcp/\d+\.\d+\.\d+\.\d+/\d+"), "HIGH", "Bash `/dev/tcp` reverse shell redirection detected."),
        (re.compile(r"base64\s+(-d|--decode)"), "MEDIUM", "Base64 decoding pipeline detected (audit payload)."),
        (re.compile(r"chmod\s+777\b"), "MEDIUM", "Insecure `chmod 777` command found in script."),
    ]
    token_re = re.compile(r"""['"]([A-Za-z0-9+/=_-]{24,})['"]""")

    for lineno, line in lines_map.items():
        for pat, sev, desc in shell_patterns:
            m = pat.search(line)
            if m:
                findings.append({
                    "source": "DETERMINISTIC_REGEX", "severity": sev, "category": "SUSPICIOUS_CODE",
                    "file_path": rel_path, "line_number": lineno, "exact_quote": m.group(0),
                    "claim": desc, "remediation": f"Review and harden `{rel_path}:{lineno}`."
                })
        for m in token_re.finditer(line):
            candidate = m.group(1)
            if (
                not candidate.startswith(("http://", "https://", "/"))
                and has_mixed_secret_charset(candidate)
                and shannon_entropy(candidate) >= ENTROPY_THRESHOLD
            ):
                ent = shannon_entropy(candidate)
                findings.append({
                    "source": "DETERMINISTIC_ENTROPY", "severity": "MEDIUM", "category": "SECRETS",
                    "file_path": rel_path, "line_number": lineno, "exact_quote": candidate[:20],
                    "claim": f"High-entropy literal detected (Shannon entropy={ent:.2f} bits/char), likely an API key/secret.",
                    "remediation": f"Rotate credential if active and move to environment variables (`{rel_path}:{lineno}`)."
                })

    if rel_path.endswith(".py") and truth["raw_text"]:
        try:
            tree = ast.parse(truth["raw_text"], filename=rel_path)
            analyzer = InterProceduralPythonTaintAnalyzer(rel_path, lines_map)
            findings.extend(analyzer.analyze(tree))
        except SyntaxError:
            pass
    return findings


def build_ground_truth(target_dir: str) -> Tuple[Dict[str, Any], Dict[str, Dict[str, Any]], List[Dict[str, Any]]]:
    root_path = Path(target_dir).resolve()
    if not root_path.exists() or not root_path.is_dir():
        raise FileNotFoundError(f"Target directory does not exist or is not a directory: {root_path}")
    inventory: Dict[str, Any] = {
        "target_directory": str(root_path),
        "scan_timestamp": time.strftime("%Y-%m-%d %H:%M:%S %Z"),
        "merkle_root": "", "total_files_scanned": 0, "total_dirs_scanned": 0, "skipped_files": 0, "files": []
    }
    ground_truth_index: Dict[str, Dict[str, Any]] = {}
    deterministic_findings: List[Dict[str, Any]] = []
    visited_inodes: Set[Tuple[int, int]] = set()
    merkle_inputs: List[Tuple[str, str]] = []

    for current_root, dirs, files in os.walk(root_path, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in IGNORED_DIRS)
        inventory["total_dirs_scanned"] += len(dirs)
        for filename in sorted(files):
            if filename == "ai_audit.py" or filename.startswith("termux_truth_audit."):
                continue
            if inventory["total_files_scanned"] >= MAX_FILES_TO_SCAN:
                inventory["skipped_files"] += 1
                continue
            filepath = Path(current_root) / filename
            try:
                if filepath.is_symlink():
                    inventory["skipped_files"] += 1
                    continue
                st = filepath.stat()
                inode_key = (st.st_dev, st.st_ino)
                if inode_key in visited_inodes:
                    inventory["skipped_files"] += 1
                    continue
                visited_inodes.add(inode_key)
                hashes = compute_hashes(filepath)
                if hashes is None:
                    inventory["skipped_files"] += 1
                    continue
                sha256_hex, blake2_hex = hashes
                perms = f"{st.st_mode & 0o7777:04o}"
                size = st.st_size
                rel_path = filepath.relative_to(root_path).as_posix()
                merkle_inputs.append((rel_path, sha256_hex))
                numbered_lines: Dict[int, str] = {}
                ai_preview_lines: List[str] = []
                binary_meta = {"file_type": "UTF8_TEXT", "details": None, "suspicious_indicators": []}
                if size <= MAX_FILE_SIZE_BYTES and is_likely_text(filepath):
                    try:
                        with open(filepath, "r", encoding="utf-8", errors="replace") as f:
                            for idx, raw_line in enumerate(f, start=1):
                                clean = raw_line.rstrip("\r\n")
                                numbered_lines[idx] = clean
                                if idx <= MAX_AI_LINES_PER_FILE:
                                    ai_preview_lines.append(f"{idx}: {clean}")
                                elif idx == MAX_AI_LINES_PER_FILE + 1:
                                    ai_preview_lines.append("... [TRUNCATED FOR AI CONTEXT WINDOW]")
                    except Exception as read_err:
                        ai_preview_lines.append(f"[Error reading file: {read_err}]")
                else:
                    binary_meta = inspect_binary_or_db(filepath)

                truth_record = {
                    "abs_path": str(filepath), "st_mode": st.st_mode, "size_bytes": size,
                    "permissions": perms, "world_writable": bool(st.st_mode & stat.S_IWOTH),
                    "executable": bool(st.st_mode & 0o111), "sha256": sha256_hex, "blake2b": blake2_hex,
                    "binary_meta": binary_meta, "lines": numbered_lines, "raw_text": "\n".join(numbered_lines.values())
                }
                ground_truth_index[rel_path] = truth_record
                file_findings = run_deterministic_analyzers(rel_path, truth_record)
                deterministic_findings.extend(file_findings)
                inventory["files"].append({
                    "path": rel_path, "size_bytes": size, "permissions": perms,
                    "world_writable": truth_record["world_writable"], "executable": truth_record["executable"],
                    "sha256_short": sha256_hex[:16], "file_type": binary_meta["file_type"],
                    "binary_details": binary_meta["details"], "has_deterministic_alert": bool(file_findings),
                    "numbered_content": "\n".join(ai_preview_lines) if ai_preview_lines else None
                })
                inventory["total_files_scanned"] += 1
            except Exception:
                inventory["skipped_files"] += 1

    merkle_root, leaf_map = compute_merkle_tree(merkle_inputs)
    inventory["merkle_root"] = merkle_root
    for rel_p, leaf_h in leaf_map.items():
        ground_truth_index[rel_p]["merkle_leaf"] = leaf_h
        ground_truth_index[rel_p]["merkle_root"] = merkle_root
    return inventory, ground_truth_index, deterministic_findings
# --- CHUNK 3B OK ---

def build_ai_context_payload(inventory: Dict[str, Any]) -> str:
    def priority_key(fobj: Dict[str, Any]) -> Tuple[int, str]:
        p = fobj["path"]
        if fobj.get("has_deterministic_alert") or fobj.get("world_writable"):
            return (0, p)
        if Path(p).name in SENSITIVE_FILENAMES or p.endswith((".sh", ".py", ".env", ".service")):
            return (1, p)
        return (2, p)

    prioritized_files = sorted(inventory["files"], key=priority_key)
    packed_files: List[Dict[str, Any]] = []
    used_chars = 512
    for fobj in prioritized_files:
        entry = {
            "path": fobj["path"], "size_bytes": fobj["size_bytes"], "permissions": fobj["permissions"],
            "world_writable": fobj["world_writable"], "executable": fobj["executable"],
            "file_type": fobj["file_type"], "binary_details": fobj["binary_details"],
            "numbered_content": fobj["numbered_content"],
        }
        entry_len = len(json.dumps(entry))
        if used_chars + entry_len <= MAX_AI_CONTEXT_CHARS:
            packed_files.append(entry)
            used_chars += entry_len
        else:
            stub = {k: v for k, v in entry.items() if k != "numbered_content"}
            stub["numbered_content"] = "[OMITTED DUE TO LOCAL LLM CONTEXT BUDGET]"
            stub_len = len(json.dumps(stub))
            if used_chars + stub_len <= MAX_AI_CONTEXT_CHARS + 4000:
                packed_files.append(stub)
                used_chars += stub_len

    return json.dumps({
        "target_directory": inventory["target_directory"],
        "merkle_root": inventory["merkle_root"],
        "total_files_scanned": inventory["total_files_scanned"],
        "files": packed_files,
    }, indent=2)


def detect_local_model(ai_url: str) -> str:
    try:
        base = ai_url.split("/v1/")[0] + "/v1/models"
        raw = json.loads(urllib.request.urlopen(base, timeout=3).read().decode("utf-8"))
        if isinstance(raw.get("data"), list) and raw["data"]:
            return str(raw["data"][0]["id"])
    except Exception:
        pass
    return "local-model"


def _call_chat_completion(ai_url: str, model_name: str, api_key: str, messages: List[Dict[str, str]]) -> List[Dict[str, Any]]:
    payload = {"model": model_name, "messages": messages, "temperature": 0.0, "max_tokens": 512, "response_format": {"type": "json_object"}, "stream": False}
    req = urllib.request.Request(
        ai_url, data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {api_key}"}, method="POST"
    )
    with urllib.request.urlopen(req, timeout=300) as resp:
        raw_resp = json.loads(resp.read().decode("utf-8"))
        content = raw_resp["choices"][0]["message"]["content"].strip()
        fence_match = re.search(r"```(?:json)?\s*(\{.*\})\s*```", content, re.DOTALL)
        if fence_match:
            content = fence_match.group(1)
        else:
            brace_match = re.search(r"(\{.*\})", content, re.DOTALL)
            if brace_match:
                content = brace_match.group(1)
        parsed = json.loads(content)
        findings = parsed.get("findings", [])
        if not isinstance(findings, list):
            raise ValueError(f"Model `{model_name}` returned non-list 'findings'.")
        for f in findings:
            f["source"] = f"AI_MODEL:{model_name}"
        return findings


import subprocess

def verify_lean4_proof(lean_code: str) -> Tuple[bool, str]:
    """Axiom 12: Verify a formal Lean 4 proof with zero sorrys or custom axioms."""
    if not lean_code or not lean_code.strip():
        return False, "Empty Lean 4 proof"
    for forbidden in ("sorry", "admit", "axiom "):
        if forbidden in lean_code:
            return False, f"Forbidden keyword '{forbidden.strip()}' in Lean proof"
    proof_dir = Path.home() / "sovereign_proofs"
    claim_file = proof_dir / "SovereignProofs" / "ClaimCheck.lean"
    try:
        claim_file.write_text(lean_code)
        res = subprocess.run(
            ["proot-distro", "login", "ubuntu", "--", "bash", "-lc",
             f"cd {proof_dir} && lake env lean -DwarningAsError=true SovereignProofs/ClaimCheck.lean"],
            capture_output=True, text=True, timeout=45
        )
        if res.returncode == 0:
            return True, "Lean 4 kernel verified (0 errors, 0 sorrys)"
        err = (res.stderr or res.stdout).strip().splitlines()[-3:]
        return False, " | ".join(err) if err else "Lean 4 verification failed"
    except Exception as e:
        return False, f"Lean 4 execution error: {e}"


def verify_truth_over_proof(
    ai_claims: List[Dict[str, Any]], ground_truth: Dict[str, Dict[str, Any]]
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    verified: List[Dict[str, Any]] = []
    rejected: List[Dict[str, Any]] = []
    required_keys = {"file_path", "line_number", "exact_quote", "claim"}

    for claim in ai_claims:
        if not isinstance(claim, dict) or not required_keys.issubset(claim.keys()):
            rejected.append({
                "file_path": str(claim.get("file_path", "UNKNOWN")) if isinstance(claim, dict) else "MALFORMED",
                "claim": str(claim), "_rejection_reason": "Axiom 1 Failed: Missing required keys."
            })
            continue
        sev = str(claim.get("severity", "INFO")).upper()
        cat = str(claim.get("category", "LOGIC_FLAW")).upper()
        claim["severity"] = sev if sev in VALID_SEVERITIES else "INFO"
        claim["category"] = cat if cat in VALID_CATEGORIES else "LOGIC_FLAW"
        file_path = str(claim["file_path"]).strip()
        quote = str(claim["exact_quote"]).strip()
        claim_text = str(claim["claim"]).lower()
        try:
            line_num = int(claim["line_number"])
        except (ValueError, TypeError):
            claim["_rejection_reason"] = f"Axiom 1 Failed: Non-integer line_number '{claim['line_number']}'."
            rejected.append(claim)
            continue

        if file_path not in ground_truth:
            claim["_rejection_reason"] = f"Axiom 2 Failed: Path '{file_path}' does not exist."
            rejected.append(claim)
            continue
        truth = ground_truth[file_path]
        if not quote:
            claim["_rejection_reason"] = "Axiom 3 Failed: Empty 'exact_quote'."
            rejected.append(claim)
            continue
        if ("world-writable" in claim_text or "world writable" in claim_text) and not truth["world_writable"]:
            claim["_rejection_reason"] = f"Axiom 7 Failed: Claimed world-writable, actual mode `{truth['permissions']}`."
            rejected.append(claim)
            continue
        if "suid" in claim_text and not (truth["st_mode"] & stat.S_ISUID):
            claim["_rejection_reason"] = f"Axiom 8 Failed: Claimed SUID, actual mode `{truth['permissions']}`."
            rejected.append(claim)
            continue
        if "executable permission" in claim_text and not truth["executable"]:
            claim["_rejection_reason"] = f"Axiom 9 Failed: Claimed executable, actual mode `{truth['permissions']}`."
            rejected.append(claim)
            continue
        ftype = truth["binary_meta"]["file_type"]
        if "elf binary" in claim_text and ftype != "ELF_BINARY":
            claim["_rejection_reason"] = f"Axiom 10 Failed: Claimed ELF binary, actual `{ftype}`."
            rejected.append(claim)
            continue

        if line_num == 0:
            actual_perms = truth["permissions"]
            actual_size = str(truth["size_bytes"])
            valid_meta = {actual_perms, f"0o{actual_perms}", actual_perms.lstrip("0") or "0", actual_size, ftype}
            if quote in valid_meta:
                claim["_truth_proof"] = f"OS stat verified: mode={actual_perms}, size={truth['size_bytes']}B, SHA256={truth['sha256'][:16]}"
                claim["sha256"] = truth["sha256"]
                claim["merkle_leaf"] = truth.get("merkle_leaf")
                lean_code = str(claim.get("lean_proof", "")).strip()
                if lean_code:
                    ok, lean_msg = verify_lean4_proof(lean_code)
                    if not ok:
                        claim["rejection_reason"] = f"Axiom 12 Failed (Lean 4): {lean_msg}"
                        rejected.append(claim)
                        continue
                    claim["truth_proof"] += f" | Axiom 12: {lean_msg}"
                verified.append(claim)
            else:
                claim["_rejection_reason"] = f"Axiom 4 Failed: Quote '{quote}' != mode '{actual_perms}' or size '{actual_size}'."
                rejected.append(claim)
            continue

        if line_num > 0:
            lines_map = truth["lines"]
            if line_num not in lines_map:
                claim["_rejection_reason"] = f"Axiom 5 Failed: Line {line_num} out of bounds (max {len(lines_map)})."
                rejected.append(claim)
                continue
            actual_line = lines_map[line_num]
            if len(actual_line.strip()) > 5 and len(quote) < 3:
                claim["_rejection_reason"] = f"Axiom 3 Failed: Trivial quote `{quote}` rejected."
                rejected.append(claim)
                continue
            if quote in actual_line:
                claim["_truth_proof"] = f"Verbatim match at `{file_path}:{line_num}` -> `{actual_line.strip()}` (SHA256={truth['sha256'][:12]})"
                claim["sha256"] = truth["sha256"]
                claim["merkle_leaf"] = truth.get("merkle_leaf")
                verified.append(claim)
            else:
                claim["_rejection_reason"] = f"Axiom 6 Failed: Quote `{quote}` not on line {line_num}. Actual: `{actual_line}`"
                rejected.append(claim)
            continue

        claim["_rejection_reason"] = f"Axiom 5 Failed: Negative line_number ({line_num})."
        rejected.append(claim)
    return verified, rejected
# --- CHUNK 4A OK ---

def query_with_reflexion(
    ai_url: str, model_name: str, api_key: str, ai_context_json: str, ground_truth: Dict[str, Dict[str, Any]]
) -> Tuple[str, List[Dict[str, Any]], List[Dict[str, Any]]]:
    if len(ai_context_json) > 8000:
        try:
            obj = json.loads(ai_context_json)
        except Exception:
            obj = None
        items = list(obj.items()) if isinstance(obj, dict) else ([(str(i), x) for i, x in enumerate(obj)] if isinstance(obj, list) else [])
        if len(items) > 1:
            all_v, all_r = [], []
            for idx, (k, v) in enumerate(items, 1):
                sub = json.dumps({k: v} if isinstance(obj, dict) else [v])[:7500]
                print(f"      -> [Batch {idx}/{len(items)}] ({len(sub)} chars)...")
                vv, rr = query_with_reflexion(ai_url, model_name, api_key, sub, ground_truth)
                all_v.extend(vv)
                all_r.extend(rr)
            return all_v, all_r
        ai_context_json = ai_context_json[:7500]

    system_prompt = (
        "You are an elite Linux/Android Termux security auditor. Analyze the numbered JSON directory scan. "
        "Every claim MUST cite exact file_path, exact integer line_number (or 0 for metadata), and exact verbatim "
        "`exact_quote` (>=3 chars). Respond ONLY with valid JSON: "
        '{"findings": [{"severity": "HIGH|MEDIUM|LOW|INFO", "category": "PERMISSIONS|SECRETS|SUSPICIOUS_CODE|LOGIC_FLAW|HYGIENE", '
        '"file_path": "rel/path", "line_number": 12, "exact_quote": "verbatim text", "claim": "explanation", "remediation": "fix", "lean_proof": "optional Lean 4 theorem"}]}'
    )
    messages = [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": f"Perform a rigorous security & logic audit:\n{ai_context_json}"}
    ]
    initial_claims = _call_chat_completion(ai_url, model_name, api_key, messages)
    verified, rejected = verify_truth_over_proof(initial_claims, ground_truth)

    if rejected and MAX_REFLEXION_RETRIES > 0:
        critique_lines = [f"- `{r.get('file_path')}` rejected: {r.get('_rejection_reason')}" for r in rejected]
        clean_rejected = [{k: v for k, v in r.items() if not k.startswith("_") and k != "source"} for r in rejected]
        reflexion_prompt = (
            "These claims FAILED formal 11-axiom verification:\n" + "\n".join(critique_lines) +
            "\nCorrect the exact line_number and verbatim exact_quote or drop the claim. Respond ONLY with valid JSON."
        )
        messages.append({"role": "assistant", "content": json.dumps({"findings": clean_rejected})})
        messages.append({"role": "user", "content": reflexion_prompt})
        try:
            corrected = _call_chat_completion(ai_url, model_name, api_key, messages)
            re_verified, final_rejected = verify_truth_over_proof(corrected, ground_truth)
            verified.extend(re_verified)
            rejected = final_rejected
        except Exception:
            pass
    return model_name, verified, rejected


def deduplicate_findings(
    deterministic: List[Dict[str, Any]], ai_verified: List[Dict[str, Any]], ground_truth: Dict[str, Dict[str, Any]]
) -> List[Dict[str, Any]]:
    merged: Dict[Tuple[str, int, str], Dict[str, Any]] = {}
    for item in deterministic:
        fpath, lnum, cat = item["file_path"], int(item["line_number"]), item.get("category", "GENERAL")
        truth = ground_truth[fpath]
        if lnum == 0:
            item["_truth_proof"] = f"Deterministic OS/Forensic stat: mode={truth['permissions']}, SHA256={truth['sha256'][:16]}"
        else:
            item["_truth_proof"] = f"Deterministic match at `{fpath}:{lnum}` -> `{truth['lines'].get(lnum, '').strip()}`"
        item["sha256"] = truth["sha256"]
        item["merkle_leaf"] = truth.get("merkle_leaf")
        item["corroborated_by"] = [item["source"]]
        merged[(fpath, lnum, cat)] = item

    for item in ai_verified:
        fpath, lnum, cat = item["file_path"], int(item["line_number"]), item.get("category", "GENERAL")
        key = (fpath, lnum, cat)
        if key in merged:
            src = item.get("source", "AI")
            if src not in merged[key]["corroborated_by"]:
                merged[key]["corroborated_by"].append(src)
        else:
            item["corroborated_by"] = [item.get("source", "AI")]
            merged[key] = item

    rank = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}
    return sorted(merged.values(), key=lambda x: (rank.get(x.get("severity", "INFO").upper(), 9), x["file_path"], int(x["line_number"])))


def render_markdown_report(
    inventory: Dict[str, Any], final_findings: List[Dict[str, Any]], rejected_claims: List[Dict[str, Any]],
    models_queried: List[str], ai_errors: List[str]
) -> str:
    lines = [
        "# Termux Sovereign Neuro-Symbolic Audit Report",
        f"- **Target:** `{inventory['target_directory']}`",
        f"- **Merkle Root (SHA-256):** `{inventory['merkle_root']}`",
        f"- **Files Audited:** {inventory['total_files_scanned']} (Skipped: {inventory['skipped_files']})",
        f"- **Local AI Models:** {', '.join(f'`{m}`' for m in models_queried) if models_queried else 'Deterministic Only'}",
        f"- **Truth-Over-Proof Score:** {len(final_findings)} Verified | {len(rejected_claims)} Hallucinations Quarantined\n",
    ]
    if ai_errors:
        lines.extend(["> **AI Warnings:**"] + [f"> - {e}" for e in ai_errors] + [""])
    lines.append("---\n## 1. Verified Findings (11-Axiom & Cryptographically Confirmed)")
    if not final_findings:
        lines.append("- **[INFO]** Zero verified issues found.")
    else:
        for idx, f in enumerate(final_findings, start=1):
            lnum = int(f["line_number"])
            loc = f"{f['file_path']}:{lnum}" if lnum > 0 else f"{f['file_path']} (OS Metadata)"
            lines.append(f"### {idx}. [{f.get('severity', 'INFO')}] {f.get('category', 'GENERAL')} — `{loc}`")
            lines.append(f"- **Finding:** {f.get('claim')}")
            lines.append(f"- **Corroborated By:** `{', '.join(f.get('corroborated_by', []))}`")
            lines.append(f"- **Ground Truth Proof:** {f.get('_truth_proof')}")
            lines.append(f"- **Remediation:** `{f.get('remediation', 'Manual review')}`\n")
    lines.append("---\n## 2. Quarantined AI Claims (Failed 11-Axiom Gate)")
    if not rejected_claims:
        lines.append("- *None — 100% of AI claims satisfied all 11 axioms.*")
    else:
        for bad in rejected_claims:
            lines.append(f"- **Rejected `{bad.get('file_path', 'UNKNOWN')}`:** {bad.get('_rejection_reason')}")
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description="Termux Sovereign Neuro-Symbolic Audit Engine")
    parser.add_argument("target_dir", nargs="?", default=DEFAULT_TARGET_DIR if os.path.exists(DEFAULT_TARGET_DIR) else os.getcwd())
    parser.add_argument("--url", default=DEFAULT_LOCAL_URL)
    parser.add_argument("--models", default=None)
    parser.add_argument("--deterministic-only", action="store_true")
    parser.add_argument("--out-dir", default=".")
    args = parser.parse_args()

    print(f"[1/4] Building Merkle & Inter-Procedural AST ground truth for: {args.target_dir}")
    inventory, ground_truth, deterministic_findings = build_ground_truth(args.target_dir)
    print(f"      -> Indexed {inventory['total_files_scanned']} files | Merkle: {inventory['merkle_root'][:16]}... | Deterministic alerts: {len(deterministic_findings)}")

    ai_verified_all: List[Dict[str, Any]] = []
    ai_rejected_all: List[Dict[str, Any]] = []
    ai_errors: List[str] = []
    if args.deterministic_only:
        models_list = []
    elif args.models:
        models_list = [m.strip() for m in args.models.split(",") if m.strip()]
    else:
        models_list = [detect_local_model(args.url)]

    if models_list:
        ai_ctx = build_ai_context_payload(inventory)
        print(f"[2/4] Querying local AI {models_list} @ {args.url} ({len(ai_ctx)} chars)...")
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(MAX_AI_WORKERS, len(models_list))) as pool:
            futs = {pool.submit(query_with_reflexion, args.url, m, DEFAULT_LOCAL_KEY, ai_ctx, ground_truth): m for m in models_list}
            for fut in concurrent.futures.as_completed(futs):
                m_name = futs[fut]
                try:
                    _, ver, rej = fut.result()
                    print(f"      -> `{m_name}`: Verified={len(ver)} | Quarantined={len(rej)}")
                    ai_verified_all.extend(ver)
                    ai_rejected_all.extend(rej)
                except Exception as e:
                    ai_errors.append(f"Model `{m_name}` failed: {e}")

    print("[3/4] Deduplicating & binding findings...")
    final_findings = deduplicate_findings(deterministic_findings, ai_verified_all, ground_truth)
    report_md = render_markdown_report(inventory, final_findings, ai_rejected_all, models_list, ai_errors)
    print("\n" + "=" * 72 + "\n" + report_md + "\n" + "=" * 72)

    out_dir = Path(args.out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "termux_truth_audit.md").write_text(report_md, encoding="utf-8")
    with open(out_dir / "termux_truth_audit.jsonl", "w", encoding="utf-8") as jf:
        for entry in final_findings:
            jf.write(json.dumps(entry) + "\n")
    print(f"[+] Saved reports to {out_dir}/termux_truth_audit.md and .jsonl")


if __name__ == "__main__":
    main()
# --- CHUNK 4B OK ---
