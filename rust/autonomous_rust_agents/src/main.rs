use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::env;
use std::error::Error;
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};
use tokio::fs;
use tokio::process::Command;

struct CliConfig {
    task: String,
    workspace_dir: String,
    max_iterations: usize,
    stream_tokens: bool,
    git_commit: bool,
}

fn parse_cli_args() -> CliConfig {
    let args: Vec<String> = env::args().collect();
    let mut task = String::from(
        "Build a thread-safe in-memory sliding-window RateLimiter with per-key quota tracking, \
         custom error types, automatic expired-entry pruning, and clock-drift safety using std only.",
    );
    let mut workspace_dir = String::from("./generated_crate");
    let mut max_iterations: usize = 4;
    let mut stream_tokens = true;
    let mut git_commit = true;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--task" | "-t" if i + 1 < args.len() => {
                task = args[i + 1].clone();
                i += 1;
            }
            "--workspace" | "-w" if i + 1 < args.len() => {
                workspace_dir = args[i + 1].clone();
                i += 1;
            }
            "--max-iters" | "-n" if i + 1 < args.len() => {
                if let Ok(parsed) = args[i + 1].parse::<usize>() {
                    max_iterations = parsed.max(1);
                }
                i += 1;
            }
            "--no-stream" => stream_tokens = false,
            "--no-git" => git_commit = false,
            _ => {}
        }
        i += 1;
    }

    CliConfig {
        task,
        workspace_dir,
        max_iterations,
        stream_tokens,
        git_commit,
    }
}

#[derive(Serialize)]
struct ChatCompletionRequest {
    model: String,
    messages: Vec<ChatMessage>,
    temperature: f32,
    max_tokens: u32,
    stream: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    response_format: Option<Value>,
}

#[derive(Serialize, Deserialize, Clone)]
struct ChatMessage {
    role: String,
    content: String,
}

#[derive(Deserialize)]
struct ChatCompletionResponse {
    choices: Option<Vec<ChatChoice>>,
    error: Option<ApiErrorDetail>,
}

#[derive(Deserialize)]
struct ChatChoice {
    message: ChatChoiceMessage,
}

#[derive(Deserialize)]
struct ChatChoiceMessage {
    content: Option<String>,
}

#[derive(Deserialize)]
struct ApiErrorDetail {
    message: String,
}

#[derive(Deserialize)]
struct StreamChunk {
    choices: Option<Vec<StreamChoice>>,
}

#[derive(Deserialize)]
struct StreamChoice {
    delta: StreamDelta,
}

#[derive(Deserialize)]
struct StreamDelta {
    content: Option<String>,
}

#[derive(Deserialize, Serialize, Debug, Clone)]
struct GeneratedProject {
    files: HashMap<String, String>,
}

#[derive(Deserialize, Debug, Clone)]
struct AuditVerdict {
    approved: bool,
    #[serde(default)]
    score: f32,
    #[serde(default)]
    summary: String,
    #[serde(default)]
    issues: Vec<AuditIssue>,
}

impl AuditVerdict {
    fn normalized_score(&self) -> u8 {
        self.score.round().clamp(0.0, 100.0) as u8
    }
}

#[derive(Deserialize, Debug, Clone, Default)]
struct AuditIssue {
    #[serde(default = "default_severity")]
    severity: String,
    #[serde(default = "default_file")]
    file: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    suggested_fix: String,
}

fn default_severity() -> String {
    "MEDIUM".to_string()
}

fn default_file() -> String {
    "src/lib.rs".to_string()
}
struct SandboxResult {
    test_passed: bool,
    clippy_passed: bool,
    combined_logs: String,
}

fn truncate_utf8_safe(input: &str, max_bytes: usize) -> String {
    if input.len() <= max_bytes {
        return input.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    format!(
        "{}\n... [TRUNCATED {} BYTES] ...",
        &input[..end],
        input.len() - end
    )
}

fn sanitize_relative_path(rel_path: &str) -> Option<PathBuf> {
    let path = Path::new(rel_path);
    if path.is_absolute() {
        return None;
    }
    let mut clean = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Normal(part) => clean.push(part),
            Component::CurDir => {}
            _ => return None,
        }
    }
    let first = clean.components().next()?.as_os_str().to_str()?;
    if matches!(first, ".git" | "target" | "Cargo.toml" | "Cargo.lock") {
        return None;
    }
    Some(clean)
}

async fn run_cargo_and_clippy_sandbox(
    workspace_dir: &str,
    project: &GeneratedProject,
) -> Result<SandboxResult, Box<dyn Error>> {
    let root = Path::new(workspace_dir);
    let src_dir = root.join("src");
    let tests_dir = root.join("tests");

    if src_dir.exists() {
        fs::remove_dir_all(&src_dir).await?;
    }
    if tests_dir.exists() {
        fs::remove_dir_all(&tests_dir).await?;
    }
    fs::create_dir_all(&src_dir).await?;

    let cargo_toml = r#"[package]
name = "agent_generated_crate"
version = "0.1.0"
edition = "2021"

[lints.rust]
unsafe_code = "forbid"
"#;
    fs::write(root.join("Cargo.toml"), cargo_toml).await?;

    let mut wrote_lib = false;
    for (rel_path, code) in &project.files {
        if let Some(safe_rel) = sanitize_relative_path(rel_path) {
            if safe_rel == Path::new("src/lib.rs") {
                wrote_lib = true;
            }
            let full_path = root.join(&safe_rel);
            if let Some(parent) = full_path.parent() {
                fs::create_dir_all(parent).await?;
            }
            fs::write(&full_path, code).await?;
        }
    }

    if !wrote_lib {
        let mut lib_code = String::new();
        for rel_path in project.files.keys() {
            if let Some(stem) = rel_path.strip_prefix("src/").and_then(|p| p.strip_suffix(".rs")) {
                if stem != "main" {
                    lib_code.push_str(&format!("pub mod {};\npub use {}::*;\n", stem, stem));
                }
            }
        }
        if lib_code.is_empty() {
            return Ok(SandboxResult {
                test_passed: false,
                clippy_passed: false,
                combined_logs: "SANDBOX ERROR: Coder output did not include any `src/*.rs` file.".to_string(),
            });
        }
        fs::write(src_dir.join("lib.rs"), lib_code).await?;
    }

    let test_out = Command::new("cargo")
        .args(["test", "--color", "never"])
        .current_dir(root)
        .output()
        .await?;

    let test_passed = test_out.status.success();
    let test_logs = format!(
        "=== CARGO TEST ({}) ===\nSTDOUT:\n{}\nSTDERR:\n{}",
        if test_passed { "PASS" } else { "FAIL" },
        String::from_utf8_lossy(&test_out.stdout),
        String::from_utf8_lossy(&test_out.stderr)
    );

    let (clippy_passed, clippy_logs) = if test_passed {
        let clippy_out = Command::new("cargo")
            .args([
                "clippy",
                "--all-targets",
                "--color",
                "never",
                "--",
                "-D",
                "warnings",
            ])
            .current_dir(root)
            .output()
            .await;

        match clippy_out {
            Ok(out) => {
                let ok = out.status.success();
                (
                    ok,
                    format!(
                        "\n=== CARGO CLIPPY ({}) ===\n{}",
                        if ok { "PASS" } else { "WARNINGS/ERRORS" },
                        String::from_utf8_lossy(&out.stderr)
                    ),
                )
            }
            Err(_) => (
                true,
                "\n=== CARGO CLIPPY SKIPPED (not installed) ===".to_string(),
            ),
        }
    } else {
        (false, String::new())
    };

    let full_logs = format!("{}{}", test_logs, clippy_logs);
    Ok(SandboxResult {
        test_passed,
        clippy_passed,
        combined_logs: truncate_utf8_safe(&full_logs, 7000),
    })
}

async fn git_commit_checkpoint(workspace_dir: &str, message: &str) {
    let root = Path::new(workspace_dir);
    if !root.join(".git").exists() {
        let _ = Command::new("git")
            .args(["init", "-q"])
            .current_dir(root)
            .output()
            .await;
        let _ = Command::new("git")
            .args(["config", "user.email", "agents@termux.local"])
            .current_dir(root)
            .output()
            .await;
        let _ = Command::new("git")
            .args(["config", "user.name", "Rust Agent Orchestrator"])
            .current_dir(root)
            .output()
            .await;
        let _ = fs::write(root.join(".gitignore"), "/target\n").await;
    }
    let _ = Command::new("git")
        .args(["add", "-A"])
        .current_dir(root)
        .output()
        .await;
    let _ = Command::new("git")
        .args(["commit", "-q", "-m", message])
        .current_dir(root)
        .output()
        .await;
}

fn extract_json_object(raw: &str) -> String {
    let without_thinking = if let Some(end_think) = raw.rfind("</think>") {
        &raw[end_think + "</think>".len()..]
    } else {
        raw
    };

    let trimmed = without_thinking.trim();
    if let Some(start) = trimmed.find('{') {
        let candidate_slice = &trimmed[start..];
        let mut stream = serde_json::Deserializer::from_str(candidate_slice).into_iter::<Value>();
        if let Some(Ok(val)) = stream.next() {
            if let Ok(serialized) = serde_json::to_string(&val) {
                return serialized;
            }
        }
        if let Some(end) = candidate_slice.rfind('}') {
            return candidate_slice[..=end].to_string();
        }
    }
    trimmed.to_string()
}

fn process_sse_line(line: &str, accumulated: &mut String, token_count: &mut usize) {
    let trimmed = line.trim();
    if let Some(raw_data) = trimmed.strip_prefix("data:") {
        let data = raw_data.trim();
        if data.is_empty() || data == "[DONE]" {
            return;
        }
        if let Ok(parsed) = serde_json::from_str::<StreamChunk>(data) {
            if let Some(choices) = parsed.choices {
                for ch in choices {
                    if let Some(delta) = ch.delta.content {
                        accumulated.push_str(&delta);
                        *token_count += 1;
                        if *token_count % 25 == 0 {
                            print!(".");
                            let _ = io::stdout().flush();
                        }
                    }
                }
            }
        }
    }
}
struct Agent {
    name: String,
    base_url: String,
    model: String,
    system_prompt: String,
    temperature: f32,
    max_tokens: u32,
    force_json_object: bool,
}

impl Agent {
    fn new(
        name: &str,
        base_url: &str,
        model: &str,
        system_prompt: &str,
        temperature: f32,
        max_tokens: u32,
        force_json_object: bool,
    ) -> Self {
        Self {
            name: name.to_string(),
            base_url: base_url.trim_end_matches('/').to_string(),
            model: model.to_string(),
            system_prompt: system_prompt.to_string(),
            temperature,
            max_tokens,
            force_json_object,
        }
    }

    async fn call(
        &self,
        client: &Client,
        api_key: &str,
        prompt: &str,
        stream_to_stdout: bool,
    ) -> Result<String, Box<dyn Error>> {
        let url = format!("{}/chat/completions", self.base_url);
        let response_format = if self.force_json_object {
            Some(json!({ "type": "json_object" }))
        } else {
            None
        };

        let payload = ChatCompletionRequest {
            model: self.model.clone(),
            messages: vec![
                ChatMessage {
                    role: "system".to_string(),
                    content: self.system_prompt.clone(),
                },
                ChatMessage {
                    role: "user".to_string(),
                    content: prompt.to_string(),
                },
            ],
            temperature: self.temperature,
            max_tokens: self.max_tokens,
            stream: stream_to_stdout,
            response_format,
        };

        let mut backoff = Duration::from_secs(2);
        let mut last_error = String::new();

        for attempt in 1..=3 {
            let start_time = Instant::now();
            let res = client
                .post(&url)
                .header("Authorization", format!("Bearer {}", api_key))
                .header("Content-Type", "application/json")
                .json(&payload)
                .send()
                .await;

            match res {
                Ok(mut response) => {
                    let status = response.status();
                    if !status.is_success() {
                        let err_body = response.text().await.unwrap_or_default();
                        last_error = format!("[{}] HTTP {}: {}", self.name, status, err_body);
                        if status.is_client_error() && status.as_u16() != 429 {
                            return Err(last_error.into());
                        }
                    } else if stream_to_stdout {
                        let mut accumulated = String::new();
                        let mut byte_buffer: Vec<u8> = Vec::new();
                        let mut token_count = 0usize;

                        print!("[{}] Streaming: ", self.name);
                        let _ = io::stdout().flush();

                        while let Some(chunk) = response.chunk().await? {
                            byte_buffer.extend_from_slice(&chunk);
                            while let Some(newline_pos) =
                                byte_buffer.iter().position(|&b| b == b'\n')
                            {
                                let line_bytes: Vec<u8> =
                                    byte_buffer.drain(..=newline_pos).collect();
                                let line = String::from_utf8_lossy(&line_bytes);
                                process_sse_line(&line, &mut accumulated, &mut token_count);
                            }
                        }

                        if !byte_buffer.is_empty() {
                            let trailing = String::from_utf8_lossy(&byte_buffer);
                            process_sse_line(&trailing, &mut accumulated, &mut token_count);
                        }

                        println!(
                            " done ({} chunks in {:.1}s)",
                            token_count,
                            start_time.elapsed().as_secs_f32()
                        );
                        if !accumulated.trim().is_empty() {
                            return Ok(accumulated);
                        }
                        last_error = format!("[{}] Empty SSE stream", self.name);
                    } else {
                        let raw_body = response.text().await.unwrap_or_default();
                        match serde_json::from_str::<ChatCompletionResponse>(&raw_body) {
                            Ok(parsed) => {
                                if let Some(err) = parsed.error {
                                    last_error =
                                        format!("[{}] Endpoint Error: {}", self.name, err.message);
                                } else if let Some(text) = parsed
                                    .choices
                                    .and_then(|mut c| c.pop())
                                    .and_then(|c| c.message.content)
                                {
                                    if !text.trim().is_empty() {
                                        return Ok(text);
                                    }
                                }
                                last_error = format!("[{}] Empty response content", self.name);
                            }
                            Err(e) => {
                                last_error = format!("[{}] JSON decode error: {}", self.name, e);
                            }
                        }
                    }
                }
                Err(e) => {
                    last_error = format!("[{}] Network error: {}", self.name, e);
                }
            }

            if attempt < 3 {
                eprintln!("\n{} — retrying in {:?}...", last_error, backoff);
                tokio::time::sleep(backoff).await;
                backoff *= 2;
            }
        }

        Err(last_error.into())
    }
}
#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let cfg = parse_cli_args();
    let base_url = env::var("LLM_BASE_URL").unwrap_or_else(|_| "http://127.0.0".to_string());
    let api_key = env::var("LLM_API_KEY").unwrap_or_else(|_| "local-termux".to_string());
    let max_tokens: u32 = env::var("LLM_MAX_TOKENS").ok().and_then(|v| v.parse().ok()).unwrap_or(4096);

    let architect_model = env::var("ARCHITECT_MODEL").unwrap_or_else(|_| "local-model".to_string());
    let coder_model = env::var("CODER_MODEL").unwrap_or_else(|_| "local-model".to_string());
    let auditor_model = env::var("AUDITOR_MODEL").unwrap_or_else(|_| "local-model".to_string());

    println!("============================================================");
    println!("AUTONOMOUS MULTI-FILE RUST ORCHESTRATOR (TERMUX)");
    println!("Endpoint : {}", base_url);
    println!("Workspace: {}", cfg.workspace_dir);
    println!("Task     : {}", cfg.task);
    println!("============================================================\n");

    let client = Client::builder().timeout(Duration::from_secs(1800)).build()?;

    let architect = Agent::new(
        "ARCHITECT",
        &base_url,
        &architect_model,
        "You are a Principal Rust Architect. Design a clean, modular `std`-only Rust library crate \
         split across `src/error.rs`, `src/lib.rs`, and `tests/integration.rs`. Specify exact \
         public types, trait bounds (`Send + Sync`), error variants, edge cases, and unit/integration tests.",
        0.2,
        max_tokens,
        false,
    );

    let coder = Agent::new(
        "CODER",
        &base_url,
        &coder_model,
        "You are an expert Rust systems engineer. Implement the Architect's multi-file crate using \
         ONLY the Rust standard library (`std`) with ZERO `unsafe` blocks and ZERO `.unwrap()` or \
         `.expect()` in `src/`. Respond ONLY with a valid JSON object matching:\n\
         {\"files\": {\"src/error.rs\": \"...\", \"src/lib.rs\": \"...\", \"tests/integration.rs\": \"...\"}}\n\
         Ensure `src/lib.rs` declares `pub mod error;` and passes both `cargo test` and `cargo clippy -- -D warnings`.",
        0.25,
        max_tokens,
        true,
    );

    let security_auditor = Agent::new(
        "SEC-AUDITOR",
        &base_url,
        &auditor_model,
        "You are a Rust Security & Panic Auditor. Inspect all files and build logs for: \
         `.unwrap()`, `.expect()`, indexing panics (`slice[i]`), integer overflow, or path/input bugs. \
         Respond ONLY with valid JSON:\n\
         {\"approved\": bool, \"score\": 0-100, \"summary\": \"string\", \
         \"issues\": [{\"severity\": \"HIGH|MEDIUM|LOW\", \"file\": \"src/lib.rs\", \"description\": \"string\", \"suggested_fix\": \"string\"}]}",
        0.1,
        max_tokens,
        true,
    );

    let logic_auditor = Agent::new(
        "CONCURRENCY-AUDITOR",
        &base_url,
        &auditor_model,
        "You are a Rust Concurrency & Edge-Case Auditor. Inspect all files and test logs for: \
         lock poisoning handling, race conditions, monotonic `Instant` clock-drift safety, memory leaks \
         (unbounded map growth), and missing test coverage. Respond ONLY with valid JSON:\n\
         {\"approved\": bool, \"score\": 0-100, \"summary\": \"string\", \
         \"issues\": [{\"severity\": \"HIGH|MEDIUM|LOW\", \"file\": \"src/lib.rs\", \"description\": \"string\", \"suggested_fix\": \"string\"}]}",
        0.1,
        max_tokens,
        true,
    );
    println!("=== PHASE 1: ARCHITECT BLUEPRINT ===");
    let blueprint = architect.call(&client, &api_key, &cfg.task, cfg.stream_tokens).await?;
    println!("\n{}\n", truncate_utf8_safe(&blueprint, 2500));

    let mut last_project: Option<GeneratedProject> = None;
    let mut feedback_history = String::new();

    for attempt in 1..=cfg.max_iterations {
        println!("=== ITERATION {}/{} ===", attempt, cfg.max_iterations);

        let coder_prompt = if attempt == 1 {
            format!("Task:\n{}\n\nArchitect Blueprint:\n{}", cfg.task, blueprint)
        } else {
            let prev_json = serde_json::to_string_pretty(&last_project).unwrap_or_default();
            format!(
                "Task:\n{}\n\nPrevious Multi-File JSON:\n{}\n\nCompiler, Clippy & Dual-Auditor Feedback:\n{}\n\n\
                 Fix every issue and return the updated JSON object with all files.",
                cfg.task,
                truncate_utf8_safe(&prev_json, 7000),
                feedback_history
            )
        };

        let raw_coder = coder.call(&client, &api_key, &coder_prompt, cfg.stream_tokens).await?;
        let clean_coder_json = extract_json_object(&raw_coder);

        let project: GeneratedProject = match serde_json::from_str(&clean_coder_json) {
            Ok(p) => p,
            Err(e) => {
                println!("[CODER] Invalid JSON structure ({}), retrying next iteration...", e);
                feedback_history = format!(
                    "Your previous response failed JSON parsing: {}. Output ONLY valid JSON `{{\"files\": {{...}}}}`.",
                    e
                );
                continue;
            }
        };

        println!(
            "[SANDBOX] Materialized {} files ({:?}) -> running `cargo test` & `cargo clippy`...",
            project.files.len(),
            project.files.keys().collect::<Vec<_>>()
        );

        let sandbox = run_cargo_and_clippy_sandbox(&cfg.workspace_dir, &project).await?;
        println!(
            "[SANDBOX] Tests: {} | Clippy: {}",
            if sandbox.test_passed { "PASS" } else { "FAIL" },
            if sandbox.clippy_passed { "PASS" } else { "FAIL" }
        );

        let serialized_files = serde_json::to_string_pretty(&project.files)?;
        let audit_prompt = format!(
            "Task:\n{}\n\nTests Passed: {} | Clippy Passed: {}\n\nBuild & Test Logs:\n{}\n\nCrate Files:\n{}",
            cfg.task,
            sandbox.test_passed,
            sandbox.clippy_passed,
            sandbox.combined_logs,
            truncate_utf8_safe(&serialized_files, 8000)
        );

        println!("[AUDITORS] Running parallel Security & Concurrency review...");
        let (sec_res, logic_res) = tokio::join!(
            security_auditor.call(&client, &api_key, &audit_prompt, false),
            logic_auditor.call(&client, &api_key, &audit_prompt, false)
        );

        let sec_verdict: AuditVerdict = serde_json::from_str(&extract_json_object(&sec_res?))
            .map_err(|e| format!("Security Auditor JSON parse failure: {}", e))?;
        let logic_verdict: AuditVerdict = serde_json::from_str(&extract_json_object(&logic_res?))
            .map_err(|e| format!("Concurrency Auditor JSON parse failure: {}", e))?;

        println!(
            "[SEC-AUDITOR]         Approved: {:<5} | Score: {:>3}/100 | {}",
            sec_verdict.approved, sec_verdict.normalized_score(), sec_verdict.summary
        );
        println!(
            "[CONCURRENCY-AUDITOR] Approved: {:<5} | Score: {:>3}/100 | {}",
            logic_verdict.approved, logic_verdict.normalized_score(), logic_verdict.summary
        );

        let all_passed = sandbox.test_passed && sandbox.clippy_passed && sec_verdict.approved && logic_verdict.approved;

        if cfg.git_commit {
            let commit_msg = format!(
                "iter-{}: tests={} clippy={} sec={} conc={}",
                attempt, sandbox.test_passed, sandbox.clippy_passed,
                sec_verdict.normalized_score(), logic_verdict.normalized_score()
            );
            git_commit_checkpoint(&cfg.workspace_dir, &commit_msg).await;
        }

        if all_passed {
            println!("\n=== CONSENSUS REACHED & VERIFIED ===");
            println!("Production crate ready at: {}", cfg.workspace_dir);
            return Ok(());
        }

        let mut combined_issues = String::new();
        for (idx, issue) in sec_verdict.issues.iter().chain(logic_verdict.issues.iter()).enumerate() {
            combined_issues.push_str(&format!(
                "{}. [{}] ({}) {} -> Fix: {}\n",
                idx + 1, issue.severity, issue.file, issue.description, issue.suggested_fix
            ));
        }

        feedback_history = format!("{}\n\n=== COMBINED AUDITOR ISSUES ===\n{}", sandbox.combined_logs, combined_issues);
        last_project = Some(project);
        println!("[ORCHESTRATOR] Feeding diagnostics into next self-healing iteration...\n");
    }

    println!("=== MAX ITERATIONS REACHED ===");
    println!("Review git history & latest files inside `{}`.", cfg.workspace_dir);
    Ok(())
}
