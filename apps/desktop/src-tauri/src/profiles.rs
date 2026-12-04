use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetProfile {
    pub id: String,
    pub name: String,
    pub target_type: String,
    pub model: String,
    pub api_base: String,
    pub api_key_env: String,
    pub model_path: String,
    pub grpc_token_env: String,
    pub payload_location: String,
    pub seed_pack: String,
    pub max_executions: usize,
}

fn profiles_file(workspace: &Path) -> PathBuf {
    workspace.join(".aifuzzer_profiles.json")
}

pub fn load_profiles(workspace: &Path) -> Result<Vec<TargetProfile>, String> {
    let path = profiles_file(workspace);
    if !path.exists() {
        return Ok(Vec::new());
    }
    let raw = fs::read_to_string(&path).map_err(|e| format!("Failed to read profiles: {e}"))?;
    let parsed: Vec<TargetProfile> =
        serde_json::from_str(&raw).map_err(|e| format!("Failed to parse profiles JSON: {e}"))?;
    Ok(parsed)
}

pub fn save_profile(
    workspace: &Path,
    mut profile: TargetProfile,
) -> Result<Vec<TargetProfile>, String> {
    let mut list = load_profiles(workspace)?;
    if profile.id.trim().is_empty() {
        profile.id = uuid::Uuid::new_v4().to_string();
    }
    if let Some(existing) = list.iter_mut().find(|p| p.id == profile.id) {
        *existing = profile;
    } else {
        list.push(profile);
    }
    let encoded = serde_json::to_string_pretty(&list)
        .map_err(|e| format!("Failed to serialize profiles: {e}"))?;
    fs::write(profiles_file(workspace), encoded)
        .map_err(|e| format!("Failed to write profiles: {e}"))?;
    Ok(list)
}

pub fn delete_profile(workspace: &Path, id: &str) -> Result<Vec<TargetProfile>, String> {
    let mut list = load_profiles(workspace)?;
    list.retain(|p| p.id != id);
    let encoded = serde_json::to_string_pretty(&list)
        .map_err(|e| format!("Failed to serialize profiles: {e}"))?;
    fs::write(profiles_file(workspace), encoded)
        .map_err(|e| format!("Failed to write profiles: {e}"))?;
    Ok(list)
}
