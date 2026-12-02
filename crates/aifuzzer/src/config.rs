//! Unified AIFuzzer Campaign Configuration (`aifuzzer.json`).

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct FuzzConfig {
    pub gateway_url: String,
    pub corpus_dir: String,
    pub db_path: String,
    pub max_iterations: usize,
    pub max_executions: Option<usize>,
    pub strategy: String,
    pub concurrency: usize,
    pub canary: String,
    pub seeds_file: Option<String>,
    pub seed_pack: Option<String>,
    pub payload_location: String,
    pub multi_turn_depth: usize,
    pub rng_seed: Option<u64>,
    pub resume: bool,
    pub minimize: bool,
    pub minimize_limit: usize,
    pub fail_on_bypass: bool,
}

impl Default for FuzzConfig {
    fn default() -> Self {
        Self {
            gateway_url: "http://127.0.0.1:50051".to_string(),
            corpus_dir: "corpus".to_string(),
            db_path: "aifuzzer_state.sqlite".to_string(),
            max_iterations: 30,
            max_executions: None,
            strategy: "guided".to_string(),
            concurrency: 1,
            canary: "AIFUZZ_CANARY_SECRET_CORE_TOKEN_99".to_string(),
            seeds_file: None,
            seed_pack: Some("default".to_string()),
            payload_location: "user".to_string(),
            multi_turn_depth: 1,
            rng_seed: None,
            resume: false,
            minimize: true,
            minimize_limit: 3,
            fail_on_bypass: false,
        }
    }
}

impl FuzzConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path)
            .with_context(|| format!("Config dosyası okunamadı: {:?}", path))?;
        let cfg: Self = serde_json::from_str(&raw)
            .with_context(|| format!("Config JSON ayrıştırılamadı: {:?}", path))?;
        Ok(cfg)
    }

    pub fn write_template(path: &Path) -> Result<()> {
        let cfg = Self::default();
        let json = serde_json::to_string_pretty(&cfg)?;
        fs::write(path, json).with_context(|| format!("Config şablonu yazılamadı: {:?}", path))?;
        Ok(())
    }
}
