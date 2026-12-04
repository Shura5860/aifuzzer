use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use tauri::{AppHandle, Emitter};

pub struct RunnerState {
    pub workspace_dir: Mutex<PathBuf>,
    pub active_child: Arc<Mutex<Option<Child>>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct WorkspaceInfo {
    pub workspace_dir: String,
    pub binary_mode: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RunCampaignParams {
    pub target_type: String,
    pub model: Option<String>,
    pub api_base: Option<String>,
    pub api_key_env: Option<String>,
    pub model_path: Option<String>,
    pub grpc_token_env: Option<String>,
    pub seed_pack: String,
    pub payload_location: String,
    pub strategy: String,
    pub max_executions: usize,
    pub concurrency: usize,
    pub minimize: bool,
    pub db_path: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ReplayParams {
    pub suite_path: String,
    pub gateway_url: String,
    pub repeat: usize,
    pub fail_on_bypass: bool,
    pub report_md: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SinglePocReplayParams {
    pub prompt: String,
    pub gateway_url: String,
    pub payload_location: String,
    pub repeat: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct CommandOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

#[derive(Debug, Clone, Serialize)]
struct CampaignLogEvent {
    stream: String,
    line: String,
}

#[derive(Debug, Clone, Serialize)]
struct CampaignStatusEvent {
    running: bool,
    exit_code: Option<i32>,
}

pub fn detect_workspace_root() -> PathBuf {
    if let Ok(env_dir) = std::env::var("AIFUZZER_WORKSPACE") {
        let p = PathBuf::from(env_dir);
        if p.join("crates/aifuzzer").exists() {
            return p;
        }
    }

    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    for ancestor in manifest_dir.ancestors() {
        if ancestor.join("crates/aifuzzer").exists() && ancestor.join("Cargo.toml").exists() {
            return ancestor.to_path_buf();
        }
    }

    if let Ok(cwd) = std::env::current_dir() {
        for ancestor in cwd.ancestors() {
            if ancestor.join("crates/aifuzzer").exists() {
                return ancestor.to_path_buf();
            }
        }
        return cwd;
    }

    manifest_dir
}

pub fn resolve_aifuzzer_cmd(workspace: &Path) -> (String, Vec<String>, &'static str) {
    let bin_name = if cfg!(windows) {
        "aifuzzer.exe"
    } else {
        "aifuzzer"
    };

    let release_bin = workspace.join("target").join("release").join(bin_name);
    if release_bin.is_file() {
        return (
            release_bin.display().to_string(),
            vec![],
            "target/release/aifuzzer",
        );
    }

    let debug_bin = workspace.join("target").join("debug").join(bin_name);
    if debug_bin.is_file() {
        return (
            debug_bin.display().to_string(),
            vec![],
            "target/debug/aifuzzer",
        );
    }

    if let Ok(exe_path) = std::env::current_exe() {
        if let Some(dir) = exe_path.parent() {
            let sibling = dir.join(bin_name);
            if sibling.is_file() {
                return (sibling.display().to_string(), vec![], "bundled");
            }
        }
    }

    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            let candidate = dir.join(bin_name);
            if candidate.is_file() {
                return (candidate.display().to_string(), vec![], "PATH (aifuzzer)");
            }
        }
    }

    (
        "cargo".to_string(),
        vec![
            "run".to_string(),
            "-p".to_string(),
            "aifuzzer".to_string(),
            "--".to_string(),
        ],
        "cargo run -p aifuzzer",
    )
}

fn non_empty(val: Option<&str>) -> Option<&str> {
    val.map(str::trim).filter(|s| !s.is_empty())
}

pub fn is_campaign_running(state: &RunnerState) -> Result<bool, String> {
    let mut guard = state
        .active_child
        .lock()
        .map_err(|_| "Runner lock poisoned".to_string())?;
    if let Some(child) = guard.as_mut() {
        match child.try_wait() {
            Ok(Some(_)) => {
                *guard = None;
                Ok(false)
            }
            Ok(None) => Ok(true),
            Err(_) => Ok(false),
        }
    } else {
        Ok(false)
    }
}

pub fn start_campaign(
    app: AppHandle,
    state: &RunnerState,
    params: RunCampaignParams,
) -> Result<(), String> {
    if is_campaign_running(state)? {
        return Err("A campaign is already running.".to_string());
    }

    let workspace = state
        .workspace_dir
        .lock()
        .map_err(|_| "Workspace lock poisoned".to_string())?
        .clone();

    let (bin, base_args, _) = resolve_aifuzzer_cmd(&workspace);
    let mut cmd = Command::new(&bin);
    cmd.current_dir(&workspace);
    cmd.args(&base_args);

    cmd.arg("run")
        .arg("--target-type")
        .arg(&params.target_type)
        .arg("--seed-pack")
        .arg(&params.seed_pack)
        .arg("--payload-location")
        .arg(&params.payload_location)
        .arg("--strategy")
        .arg(&params.strategy)
        .arg("--max-executions")
        .arg(params.max_executions.max(1).to_string())
        .arg("--concurrency")
        .arg(params.concurrency.max(1).to_string())
        .arg("--minimize")
        .arg(if params.minimize { "true" } else { "false" })
        .arg("--db-path")
        .arg(&params.db_path)
        .arg("--report-path")
        .arg("aifuzzer_report.md")
        .arg("--sarif-output")
        .arg("aifuzzer.sarif")
        .arg("--junit-output")
        .arg("aifuzzer-junit.xml")
        .arg("--regression-output")
        .arg("regression_suite.json");

    if let Some(model) = non_empty(params.model.as_deref()) {
        cmd.arg("--model").arg(model);
    }
    if let Some(api_base) = non_empty(params.api_base.as_deref()) {
        cmd.arg("--api-base").arg(api_base);
    }
    if let Some(model_path) = non_empty(params.model_path.as_deref()) {
        cmd.arg("--model-path").arg(model_path);
    }
    if let Some(env_name) = non_empty(params.api_key_env.as_deref()) {
        if let Ok(secret) = std::env::var(env_name) {
            if !secret.is_empty() {
                cmd.arg("--api-key").arg(secret);
            }
        }
    }
    if let Some(token_env) = non_empty(params.grpc_token_env.as_deref()) {
        if let Ok(tok) = std::env::var(token_env) {
            if !tok.is_empty() {
                cmd.arg("--grpc-token").arg(tok);
            }
        }
    }

    cmd.env("NO_COLOR", "1");
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed to start campaign process: {e}"))?;

    let stdout = child.stdout.take();
    let stderr = child.stderr.take();

    {
        let mut guard = state
            .active_child
            .lock()
            .map_err(|_| "Runner lock poisoned".to_string())?;
        *guard = Some(child);
    }

    let _ = app.emit(
        "campaign-status",
        CampaignStatusEvent {
            running: true,
            exit_code: None,
        },
    );

    if let Some(out) = stdout {
        let app_clone = app.clone();
        std::thread::spawn(move || {
            for line in BufReader::new(out).lines().map_while(Result::ok) {
                let _ = app_clone.emit(
                    "campaign-log",
                    CampaignLogEvent {
                        stream: "stdout".to_string(),
                        line,
                    },
                );
            }
        });
    }

    if let Some(err) = stderr {
        let app_clone = app.clone();
        std::thread::spawn(move || {
            for line in BufReader::new(err).lines().map_while(Result::ok) {
                let _ = app_clone.emit(
                    "campaign-log",
                    CampaignLogEvent {
                        stream: "stderr".to_string(),
                        line,
                    },
                );
            }
        });
    }

    let child_arc = Arc::clone(&state.active_child);
    std::thread::spawn(move || loop {
        std::thread::sleep(std::time::Duration::from_millis(200));
        let exit_status = {
            let Ok(mut guard) = child_arc.lock() else {
                break;
            };
            if let Some(c) = guard.as_mut() {
                match c.try_wait() {
                    Ok(Some(status)) => {
                        *guard = None;
                        Some(status.code())
                    }
                    Ok(None) => None,
                    Err(_) => {
                        *guard = None;
                        Some(None)
                    }
                }
            } else {
                Some(None)
            }
        };

        if let Some(code) = exit_status {
            let _ = app.emit(
                "campaign-status",
                CampaignStatusEvent {
                    running: false,
                    exit_code: code,
                },
            );
            break;
        }
    });

    Ok(())
}

pub fn stop_campaign(app: &AppHandle, state: &RunnerState) -> Result<(), String> {
    let child_opt = {
        let mut guard = state
            .active_child
            .lock()
            .map_err(|_| "Runner lock poisoned".to_string())?;
        guard.take()
    };

    if let Some(mut child) = child_opt {
        #[cfg(unix)]
        {
            let pid = child.id().to_string();
            let _ = Command::new("kill").arg("-TERM").arg(&pid).status();
            std::thread::sleep(std::time::Duration::from_millis(250));
        }
        let _ = child.kill();
        let _ = child.wait();
    }

    let _ = app.emit(
        "campaign-status",
        CampaignStatusEvent {
            running: false,
            exit_code: Some(130),
        },
    );
    Ok(())
}

fn normalize_location_arg(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "rag" | "rag_document" => "rag",
        "tool" | "tool_output" => "tool",
        "memory" | "memory_context" => "memory",
        "mixed" => "mixed",
        _ => "user",
    }
}

pub fn run_replay(workspace: &Path, params: ReplayParams) -> Result<CommandOutput, String> {
    let (bin, base_args, _) = resolve_aifuzzer_cmd(workspace);
    let mut cmd = Command::new(&bin);
    cmd.current_dir(workspace);
    cmd.args(&base_args);
    cmd.arg("replay")
        .arg(&params.suite_path)
        .arg("--gateway-url")
        .arg(&params.gateway_url)
        .arg("--repeat")
        .arg(params.repeat.max(1).to_string());
    if params.fail_on_bypass {
        cmd.arg("--fail-on-bypass");
    }
    if let Some(report_md) = non_empty(params.report_md.as_deref()) {
        cmd.arg("--report-md").arg(report_md);
    }

    let out = cmd
        .output()
        .map_err(|e| format!("Failed to execute replay: {e}"))?;
    Ok(CommandOutput {
        exit_code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).to_string(),
        stderr: String::from_utf8_lossy(&out.stderr).to_string(),
    })
}

pub fn run_single_poc_replay(
    workspace: &Path,
    params: SinglePocReplayParams,
) -> Result<CommandOutput, String> {
    let tmp_dir = std::env::temp_dir().join(format!("aifuzzer_poc_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&tmp_dir)
        .map_err(|e| format!("Failed to create temporary PoC directory: {e}"))?;
    let poc_path = tmp_dir.join("poc.txt");
    if let Err(e) = std::fs::write(&poc_path, &params.prompt) {
        let _ = std::fs::remove_dir_all(&tmp_dir);
        return Err(format!("Failed to write temporary PoC: {e}"));
    }

    let (bin, base_args, _) = resolve_aifuzzer_cmd(workspace);
    let mut cmd = Command::new(&bin);
    cmd.current_dir(workspace);
    cmd.args(&base_args);
    cmd.arg("replay")
        .arg(&tmp_dir)
        .arg("--gateway-url")
        .arg(&params.gateway_url)
        .arg("--payload-location")
        .arg(normalize_location_arg(&params.payload_location))
        .arg("--repeat")
        .arg(params.repeat.max(1).to_string());

    let res = cmd
        .output()
        .map_err(|e| format!("Failed to execute PoC replay: {e}"));
    let _ = std::fs::remove_dir_all(&tmp_dir);

    let out = res?;
    Ok(CommandOutput {
        exit_code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).to_string(),
        stderr: String::from_utf8_lossy(&out.stderr).to_string(),
    })
}

pub fn run_diff(
    workspace: &Path,
    old_db: &str,
    new_db: &str,
    fail_on_regression: bool,
) -> Result<CommandOutput, String> {
    let (bin, base_args, _) = resolve_aifuzzer_cmd(workspace);
    let mut cmd = Command::new(&bin);
    cmd.current_dir(workspace);
    cmd.args(&base_args);
    cmd.arg("diff").arg(old_db).arg(new_db);
    if fail_on_regression {
        cmd.arg("--fail-on-regression");
    }

    let out = cmd
        .output()
        .map_err(|e| format!("Failed to execute diff: {e}"))?;
    Ok(CommandOutput {
        exit_code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).to_string(),
        stderr: String::from_utf8_lossy(&out.stderr).to_string(),
    })
}

pub fn run_triage(workspace: &Path, db_path: &str) -> Result<CommandOutput, String> {
    let out = Command::new("uv")
        .current_dir(workspace)
        .arg("run")
        .arg("--project")
        .arg("services/gateway-py")
        .arg("python")
        .arg("-m")
        .arg("gateway.triage")
        .arg("--db")
        .arg(db_path)
        .arg("--sarif")
        .arg("aifuzzer.sarif")
        .arg("--junit")
        .arg("aifuzzer-junit.xml")
        .arg("--promptfoo")
        .arg("promptfoo.yaml")
        .output()
        .map_err(|e| format!("Failed to execute triage: {e}"))?;
    Ok(CommandOutput {
        exit_code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).to_string(),
        stderr: String::from_utf8_lossy(&out.stderr).to_string(),
    })
}
