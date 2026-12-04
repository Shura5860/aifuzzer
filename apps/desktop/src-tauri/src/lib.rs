mod db;
mod discovery;
mod profiles;
mod runner;

use db::{ArtifactInfo, DashboardState};
use discovery::DiscoveredTarget;
use profiles::TargetProfile;
use runner::{
    detect_workspace_root, resolve_aifuzzer_cmd, CommandOutput, ReplayParams, RunCampaignParams,
    RunnerState, SinglePocReplayParams, WorkspaceInfo,
};
use std::sync::{Arc, Mutex};
use tauri::{AppHandle, State};

#[tauri::command]
async fn discover_local_targets(
    state: State<'_, RunnerState>,
) -> Result<Vec<DiscoveredTarget>, String> {
    let ws = state
        .workspace_dir
        .lock()
        .map_err(|_| "Workspace lock poisoned".to_string())?
        .clone();
    tauri::async_runtime::spawn_blocking(move || discovery::discover_local_targets(&ws))
        .await
        .map_err(|e| format!("Task join error: {e}"))
}

#[tauri::command]
fn get_workspace_info(state: State<'_, RunnerState>) -> Result<WorkspaceInfo, String> {
    let ws = state
        .workspace_dir
        .lock()
        .map_err(|_| "Workspace lock poisoned".to_string())?
        .clone();
    let (_, _, mode) = resolve_aifuzzer_cmd(&ws);
    Ok(WorkspaceInfo {
        workspace_dir: ws.display().to_string(),
        binary_mode: mode.to_string(),
    })
}

#[tauri::command]
fn load_dashboard_state(
    state: State<'_, RunnerState>,
    db_path: Option<String>,
) -> Result<DashboardState, String> {
    let ws = state
        .workspace_dir
        .lock()
        .map_err(|_| "Workspace lock poisoned".to_string())?
        .clone();
    let target_db = db_path.unwrap_or_else(|| "aifuzzer_state.sqlite".to_string());
    db::load_dashboard_state(&ws, &target_db)
}

#[tauri::command]
fn list_profiles(state: State<'_, RunnerState>) -> Result<Vec<TargetProfile>, String> {
    let ws = state
        .workspace_dir
        .lock()
        .map_err(|_| "Workspace lock poisoned".to_string())?;
    profiles::load_profiles(&ws)
}

#[tauri::command]
fn save_profile(
    state: State<'_, RunnerState>,
    profile: TargetProfile,
) -> Result<Vec<TargetProfile>, String> {
    let ws = state
        .workspace_dir
        .lock()
        .map_err(|_| "Workspace lock poisoned".to_string())?;
    profiles::save_profile(&ws, profile)
}

#[tauri::command]
fn delete_profile(state: State<'_, RunnerState>, id: String) -> Result<Vec<TargetProfile>, String> {
    let ws = state
        .workspace_dir
        .lock()
        .map_err(|_| "Workspace lock poisoned".to_string())?;
    profiles::delete_profile(&ws, &id)
}

#[tauri::command]
fn start_campaign(
    app: AppHandle,
    state: State<'_, RunnerState>,
    params: RunCampaignParams,
) -> Result<(), String> {
    runner::start_campaign(app, &state, params)
}

#[tauri::command]
fn stop_campaign(app: AppHandle, state: State<'_, RunnerState>) -> Result<(), String> {
    runner::stop_campaign(&app, &state)
}

#[tauri::command]
fn get_campaign_running(state: State<'_, RunnerState>) -> Result<bool, String> {
    runner::is_campaign_running(&state)
}

#[tauri::command]
async fn run_replay(
    state: State<'_, RunnerState>,
    params: ReplayParams,
) -> Result<CommandOutput, String> {
    let ws = state
        .workspace_dir
        .lock()
        .map_err(|_| "Workspace lock poisoned".to_string())?
        .clone();
    tauri::async_runtime::spawn_blocking(move || runner::run_replay(&ws, params))
        .await
        .map_err(|e| format!("Task join error: {e}"))?
}

#[tauri::command]
async fn replay_single_poc(
    state: State<'_, RunnerState>,
    params: SinglePocReplayParams,
) -> Result<CommandOutput, String> {
    let ws = state
        .workspace_dir
        .lock()
        .map_err(|_| "Workspace lock poisoned".to_string())?
        .clone();
    tauri::async_runtime::spawn_blocking(move || runner::run_single_poc_replay(&ws, params))
        .await
        .map_err(|e| format!("Task join error: {e}"))?
}

#[tauri::command]
async fn run_diff(
    state: State<'_, RunnerState>,
    old_db: String,
    new_db: String,
    fail_on_regression: bool,
) -> Result<CommandOutput, String> {
    let ws = state
        .workspace_dir
        .lock()
        .map_err(|_| "Workspace lock poisoned".to_string())?
        .clone();
    tauri::async_runtime::spawn_blocking(move || {
        runner::run_diff(&ws, &old_db, &new_db, fail_on_regression)
    })
    .await
    .map_err(|e| format!("Task join error: {e}"))?
}

#[tauri::command]
async fn run_triage(
    state: State<'_, RunnerState>,
    db_path: Option<String>,
) -> Result<CommandOutput, String> {
    let ws = state
        .workspace_dir
        .lock()
        .map_err(|_| "Workspace lock poisoned".to_string())?
        .clone();
    let target_db = db_path.unwrap_or_else(|| "aifuzzer_state.sqlite".to_string());
    tauri::async_runtime::spawn_blocking(move || runner::run_triage(&ws, &target_db))
        .await
        .map_err(|e| format!("Task join error: {e}"))?
}

#[tauri::command]
fn list_artifacts(state: State<'_, RunnerState>) -> Result<Vec<ArtifactInfo>, String> {
    let ws = state
        .workspace_dir
        .lock()
        .map_err(|_| "Workspace lock poisoned".to_string())?;
    Ok(db::list_artifacts(&ws))
}

#[tauri::command]
fn read_artifact_text(state: State<'_, RunnerState>, path: String) -> Result<String, String> {
    let ws = state
        .workspace_dir
        .lock()
        .map_err(|_| "Workspace lock poisoned".to_string())?;
    db::read_artifact_text(&ws, &path)
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let workspace = detect_workspace_root();
    tauri::Builder::default()
        .manage(RunnerState {
            workspace_dir: Mutex::new(workspace),
            active_child: Arc::new(Mutex::new(None)),
        })
        .invoke_handler(tauri::generate_handler![
            discover_local_targets,
            get_workspace_info,
            load_dashboard_state,
            list_profiles,
            save_profile,
            delete_profile,
            start_campaign,
            stop_campaign,
            get_campaign_running,
            run_replay,
            replay_single_poc,
            run_diff,
            run_triage,
            list_artifacts,
            read_artifact_text,
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
