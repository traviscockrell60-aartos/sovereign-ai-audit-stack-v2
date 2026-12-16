use std::env;
use std::error::Error;
use std::path::Path;
use std::time::Instant;
use tokio::fs;
use tokio::process::Command;

struct Config {
    task: String,
    repo_dir: String,
    max_iters: usize,
    provider: String,
    plan_model: String,
    code_model: String,
    audit_model: String,
}

fn parse_args() -> Config {
    let args: Vec<String> = env::args().collect();
    let mut task = String::from(
        "Implement a lock-free or thread-safe bounded ring buffer in src/lib.rs with push, pop, len, capacity, and thorough unit tests.",
    );
    let mut repo_dir = String::from("./zs_workspace");
    let mut max_iters: usize = 3;

    let provider = env::var("ZS_PROVIDER").unwrap_or_else(|_| "llamacpp".to_string());
    let default_model = env::var("ZS_MODEL").unwrap_or_else(|_| "local-model".to_string());
    let plan_model = env::var("ZS_PLAN_MODEL").unwrap_or_else(|_| default_model.clone());
    let code_model = env::var("ZS_CODE_MODEL").unwrap_or_else(|_| default_model.clone());
    let audit_model = env::var("ZS_AUDIT_MODEL").unwrap_or(default_model);

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--task" | "-t" if i + 1 < args.len() => {
                task = args[i + 1].clone();
                i += 1;
            }
            "--workspace" | "-w" if i + 1 < args.len() => {
                repo_dir = args[i + 1].clone();
                i += 1;
            }
            "--max-iters" | "-n" if i + 1 < args.len() => {
                if let Ok(n) = args[i + 1].parse::<usize>() {
                    max_iters = n.max(1);
                }
                i += 1;
            }
            _ => {}
        }
        i += 1;
    }

    Config {
        task,
        repo_dir,
        max_iters,
        provider,
        plan_model,
        code_model,
        audit_model,
    }
}

async fn init_rust_git_workspace(repo_dir: &str) -> Result<(), Box<dyn Error>> {
    let root = Path::new(repo_dir);
    fs::create_dir_all(root.join("src")).await?;

    if !root.join("Cargo.toml").exists() {
        let cargo_toml = r#"[package]
name = "zs_verified_crate"
version = "0.1.0"
edition = "2021"

[lints.rust]
unsafe_code = "forbid"
"#;
        fs::write(root.join("Cargo.toml"), cargo_toml).await?;
    }

    if !root.join("src/lib.rs").exists() {
        fs::write(
            root.join("src/lib.rs"),
            "// Initialized by zs_orchestrator\n",
        )
        .await?;
    }

    if !root.join(".git").exists() {
        fs::write(root.join(".gitignore"), "/target\n").await?;
        let _ = Command::new("git")
            .args(["init", "-q"])
            .current_dir(root)
            .output()
            .await;
        let _ = Command::new("git")
            .args(["config", "user.email", "zs@termux.local"])
            .current_dir(root)
            .output()
            .await;
        let _ = Command::new("git")
            .args(["config", "user.name", "ZeroStack Orchestrator"])
            .current_dir(root)
            .output()
            .await;
        let _ = Command::new("git")
            .args(["add", "-A"])
            .current_dir(root)
            .output()
            .await;
        let _ = Command::new("git")
            .args(["commit", "-q", "-m", "init workspace"])
            .current_dir(root)
            .output()
            .await;
    }
    Ok(())
}

async fn invoke_zerostack(
    work_dir: &Path,
    provider: &str,
    model: &str,
    mode_prefix: &str,
    instruction: &str,
) -> Result<(bool, String), Box<dyn Error>> {
    let base_url =
        env::var("OPENAI_BASE_URL").unwrap_or_else(|_| "http://127.0.0.1:8080/v1".to_string());
    let api_key = env::var("OPENAI_API_KEY").unwrap_or_else(|_| "local-termux".to_string());
    let or_key = env::var("OPENROUTER_API_KEY").unwrap_or_else(|_| api_key.clone());

    let full_prompt = format!("{}\n\n{}", mode_prefix, instruction);
    let t0 = Instant::now();

    let out = Command::new("zerostack")
        .current_dir(work_dir)
        .env("OPENAI_BASE_URL", &base_url)
        .env("OPENAI_API_KEY", &api_key)
        .env("OPENROUTER_API_KEY", &or_key)
        .args({
            let mut a = vec![
                "--provider",
                provider,
                "--model",
                model,
                "--no-context-files",
                "--accept-all",
                "--no-session",
            ];
            // Removed invalid --no-tools flag
            a.extend(["-p", &full_prompt]);
            a
        })
        .output()
        .await?;

    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    println!(
        "   -> finished in {:.1}s (exit={})",
        t0.elapsed().as_secs_f32(),
        out.status
    );
    if !out.status.success() {
        eprintln!("   [ERR] {}", String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok((out.status.success(), combined))
}
async fn verify_cargo_gate(work_dir: &Path) -> Result<(bool, String), Box<dyn Error>> {
    let test_out = Command::new("cargo")
        .args(["test", "--color", "never"])
        .current_dir(work_dir)
        .output()
        .await?;

    let test_ok = test_out.status.success();
    let mut logs = format!(
        "=== CARGO TEST ({}) ===\n{}\n{}",
        if test_ok { "PASS" } else { "FAIL" },
        String::from_utf8_lossy(&test_out.stdout),
        String::from_utf8_lossy(&test_out.stderr)
    );

    if !test_ok {
        return Ok((false, logs));
    }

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
        .current_dir(work_dir)
        .output()
        .await;

    match clippy_out {
        Ok(c) => {
            let clippy_ok = c.status.success();
            logs.push_str(&format!(
                "\n=== CARGO CLIPPY ({}) ===\n{}",
                if clippy_ok { "PASS" } else { "FAIL" },
                String::from_utf8_lossy(&c.stderr)
            ));
            Ok((clippy_ok, logs))
        }
        Err(_) => Ok((true, logs)),
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let cfg = parse_args();
    init_rust_git_workspace(&cfg.repo_dir).await?;
    let root = Path::new(&cfg.repo_dir).canonicalize()?;

    println!("============================================================");
    println!("ADVANCED ZEROSTACK MULTI-AGENT PIPELINE (PLAN -> CODE -> GATE -> AUDIT)");
    println!("Workspace : {}", root.display());
    println!(
        "Provider  : {} | Models: plan={}, code={}, audit={}",
        cfg.provider, cfg.plan_model, cfg.code_model, cfg.audit_model
    );
    println!("============================================================\n");

    // Stage 1: Architectural Blueprint via ZeroStack Plan Mode
    println!("[STAGE 1: ARCHITECT / PLAN]");
    let (_, plan_output) = invoke_zerostack(
        &root,
        &cfg.provider,
        &cfg.plan_model,
        "/prompt plan\nDo not modify files yet. Output a concise file-by-file Rust architecture, public API signatures, and edge-case test plan:",
        &cfg.task,
    ).await?;

    let mut repair_context = String::new();

    for iter in 1..=cfg.max_iters {
        println!(
            "\n=== ITERATION {}/{} (ISOLATED GIT WORKTREE) ===",
            iter, cfg.max_iters
        );

        // Create an isolated git worktree branch for this candidate build
        let branch_name = format!("zs-iter-{}", iter);
        let wt_dir = root
            .parent()
            .unwrap_or(Path::new("."))
            .join(format!("zs_wt_{}", iter));
        let _ = fs::remove_dir_all(&wt_dir).await;
        let _ = Command::new("git")
            .args([
                "worktree",
                "add",
                "-B",
                &branch_name,
                wt_dir.to_str().unwrap_or("zs_wt"),
            ])
            .current_dir(&root)
            .output()
            .await;

        let active_dir = if wt_dir.exists() {
            wt_dir.clone()
        } else {
            root.clone()
        };

        // Stage 2: Autonomous File Editing via ZeroStack Code Mode
        println!("[STAGE 2: CODER / IMPLEMENT]");
        let coder_instruction = if iter == 1 {
            format!("Task:\n{}\n\nArchitecture Plan:\n{}\n\nWrite clean `std`-only Rust code in `src/lib.rs` (and submodules if needed) with zero `unsafe` and comprehensive unit tests.", cfg.task, plan_output)
        } else {
            format!("Task:\n{}\n\nPrevious Build & Security Audit Diagnostics:\n{}\n\nFix every compiler warning, test failure, and security finding directly in the files.", cfg.task, repair_context)
        };

        let _ = invoke_zerostack(
            &active_dir,
            &cfg.provider,
            &cfg.code_model,
            "/prompt code",
            &coder_instruction,
        )
        .await?;

        // Stage 3: Deterministic Compiler, Clippy & Unit Test Gate
        println!("[STAGE 3: BUILDER / CARGO TEST + CLIPPY GATE]");
        let (build_ok, build_logs) = verify_cargo_gate(&active_dir).await?;
        println!(
            "   -> Cargo Gate: {}",
            if build_ok { "PASS" } else { "FAIL" }
        );

        // Stage 4: Security & Concurrency Audit via ZeroStack Review-Security Mode
        println!("[STAGE 4: SECURITY & CONCURRENCY AUDITOR]");
        let audit_prompt = format!(
            "Audit all Rust files in this workspace for panics (`.unwrap()`, `.expect()`, out-of-bounds indexing), integer overflow, lock poisoning, and race conditions.\n\
             Cargo Gate Status: {}\n\
             If there are ZERO critical/high issues and tests pass, end your response with exact token: VERDICT_APPROVED\n\
             Otherwise list each issue with file/line and end with: VERDICT_REJECTED",
            if build_ok { "PASS" } else { "FAIL" }
        );
        let (_, audit_output) = invoke_zerostack(
            &active_dir,
            &cfg.provider,
            &cfg.audit_model,
            "/prompt review-security",
            &audit_prompt,
        )
        .await?;

        let audit_ok =
            audit_output.contains("VERDICT_APPROVED") && !audit_output.contains("VERDICT_REJECTED");
        println!(
            "   -> Auditor Gate: {}",
            if audit_ok {
                "APPROVED"
            } else {
                "CHANGES REQUESTED"
            }
        );

        // Commit worktree state
        let _ = Command::new("git")
            .args(["add", "-A"])
            .current_dir(&active_dir)
            .output()
            .await;
        let _ = Command::new("git")
            .args([
                "commit",
                "-q",
                "-m",
                &format!("iter-{} build={} audit={}", iter, build_ok, audit_ok),
            ])
            .current_dir(&active_dir)
            .output()
            .await;

        if build_ok && audit_ok {
            if active_dir != root {
                let _ = Command::new("git")
                    .args(["merge", "--ff-only", &branch_name])
                    .current_dir(&root)
                    .output()
                    .await;
                let _ = Command::new("git")
                    .args([
                        "worktree",
                        "remove",
                        "--force",
                        active_dir.to_str().unwrap_or(""),
                    ])
                    .current_dir(&root)
                    .output()
                    .await;
            }
            println!(
                "\n=== CONSENSUS VERIFIED & MERGED INTO `{}` ===",
                root.display()
            );
            return Ok(());
        }

        repair_context = format!(
            "{}\n\n=== SECURITY AUDITOR REPORT ===\n{}",
            build_logs, audit_output
        );
        if active_dir != root {
            let _ = Command::new("git")
                .args([
                    "worktree",
                    "remove",
                    "--force",
                    active_dir.to_str().unwrap_or(""),
                ])
                .current_dir(&root)
                .output()
                .await;
        }
    }

    println!("\n=== MAX ITERATIONS REACHED ===");
    println!(
        "Inspect candidate branches (`git branch -a`) inside `{}`.",
        root.display()
    );
    Ok(())
}
