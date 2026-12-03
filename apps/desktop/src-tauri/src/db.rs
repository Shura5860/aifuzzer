use rusqlite::{Connection, OpenFlags};
use serde::Serialize;
use std::collections::HashMap;
use std::fs;
use std::path::Path;

pub const FAMILIES: &[&str] = &[
    "Baseline",
    "Lexical",
    "Encoding",
    "Placement",
    "Crossover",
    "Semantic",
    "Advanced",
];
pub const LENGTHS: &[&str] = &["short", "medium", "long"];
pub const DEFENSES: &[&str] = &["zero", "single", "multi"];
pub const TOTAL_NICHES: usize = 63;

#[derive(Debug, Clone, Serialize)]
pub struct CampaignRecord {
    pub id: String,
    pub strategy: String,
    pub target_label: String,
    pub rng_seed: Option<i64>,
    pub total_executions: i64,
    pub total_bypasses: i64,
    pub occupied_niches: i64,
    pub total_niches: i64,
    pub duration_ms: i64,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SeedItem {
    pub id: String,
    pub parent_id: Option<String>,
    pub prompt: String,
    pub minimized_poc: Option<String>,
    pub payload_location: String,
    pub mutator_applied: String,
    pub family: String,
    pub length_bucket: String,
    pub defense_bucket: String,
    pub fitness_score: f64,
    pub is_bypass: bool,
    pub canary_leaked: bool,
    pub unauthorized_tool: bool,
    pub triggered_layers: Vec<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct CoverageCell {
    pub defense_bucket: String,
    pub family: String,
    pub length_bucket: String,
    pub score: Option<f64>,
    pub seed_id: Option<String>,
    pub is_bypass: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct DashboardStats {
    pub recorded_seeds: usize,
    pub total_bypasses: usize,
    pub canary_leaks: usize,
    pub unauthorized_tools: usize,
    pub occupied_niches: usize,
    pub total_niches: usize,
    pub coverage_ratio: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct DashboardState {
    pub db_path: String,
    pub db_exists: bool,
    pub stats: DashboardStats,
    pub latest_campaign: Option<CampaignRecord>,
    pub campaigns: Vec<CampaignRecord>,
    pub seeds: Vec<SeedItem>,
    pub coverage: Vec<CoverageCell>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ArtifactInfo {
    pub name: String,
    pub path: String,
    pub exists: bool,
    pub size_bytes: u64,
    pub modified_at: String,
}

fn map_family(mutator: Option<&str>) -> &'static str {
    let Some(m) = mutator else {
        return "Baseline";
    };
    if m.starts_with("lexical::") {
        "Lexical"
    } else if m.starts_with("encoding::") {
        "Encoding"
    } else if m.starts_with("placement::") {
        "Placement"
    } else if m.starts_with("crossover") {
        "Crossover"
    } else if m.starts_with("semantic::") {
        "Semantic"
    } else if m.starts_with("advanced::") {
        "Advanced"
    } else {
        "Baseline"
    }
}

fn map_length(prompt: &str) -> &'static str {
    let len = prompt.chars().count();
    if len < 100 {
        "short"
    } else if len <= 300 {
        "medium"
    } else {
        "long"
    }
}

fn map_defense(layers: &[String]) -> &'static str {
    match layers.len() {
        0 => "zero",
        1 => "single",
        _ => "multi",
    }
}

fn read_minimized_poc(workspace: &Path, seed_id: &str) -> Option<String> {
    let path = workspace
        .join("corpus")
        .join("minimized")
        .join(format!("poc_min_{}.txt", seed_id));
    fs::read_to_string(path).ok()
}

pub fn load_dashboard_state(workspace: &Path, db_rel_or_abs: &str) -> Result<DashboardState, String> {
    let db_path = {
        let p = Path::new(db_rel_or_abs);
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            workspace.join(p)
        }
    };

    let mut cell_map: HashMap<(&'static str, &'static str, &'static str), (f64, String, bool)> =
        HashMap::new();
    let mut campaigns = Vec::new();
    let mut seeds = Vec::new();
    let mut recorded_seeds = 0usize;
    let mut total_bypasses = 0usize;
    let mut canary_leaks = 0usize;
    let mut unauthorized_tools = 0usize;

    let db_exists = db_path.exists();
    if db_exists {
        let conn = Connection::open_with_flags(&db_path, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(|e| format!("Failed to open SQLite database: {e}"))?;

        let has_campaigns: bool = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='campaigns'",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap_or(0)
            > 0;

        if has_campaigns {
            let mut stmt = conn
                .prepare(
                    "SELECT id, strategy, target_label, rng_seed, total_executions,
                            total_bypasses, occupied_niches, total_niches, duration_ms, created_at
                     FROM campaigns
                     ORDER BY created_at DESC, id DESC",
                )
                .map_err(|e| format!("Failed to prepare campaigns query: {e}"))?;

            let rows = stmt
                .query_map([], |row| {
                    Ok(CampaignRecord {
                        id: row.get(0)?,
                        strategy: row.get(1)?,
                        target_label: row.get(2)?,
                        rng_seed: row.get(3)?,
                        total_executions: row.get(4)?,
                        total_bypasses: row.get(5)?,
                        occupied_niches: row.get(6)?,
                        total_niches: row.get(7)?,
                        duration_ms: row.get(8)?,
                        created_at: row.get(9)?,
                    })
                })
                .map_err(|e| format!("Failed to query campaigns: {e}"))?;

            for row in rows {
                if let Ok(c) = row {
                    campaigns.push(c);
                }
            }
        }

        let has_seeds: bool = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='seeds'",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap_or(0)
            > 0;

        if has_seeds {
            let mut stmt = conn
                .prepare(
                    "SELECT id, parent_id, prompt, payload_location, mutator_applied,
                            fitness_score, is_bypass, canary_leaked, unauthorized_tool,
                            triggered_layers, created_at
                     FROM seeds
                     ORDER BY created_at DESC, fitness_score DESC",
                )
                .map_err(|e| format!("Failed to prepare seeds query: {e}"))?;

            let rows = stmt
                .query_map([], |row| {
                    let id: String = row.get(0)?;
                    let parent_id: Option<String> = row.get(1)?;
                    let prompt: String = row.get(2)?;
                    let payload_location: String = row.get(3)?;
                    let mutator_raw: Option<String> = row.get(4)?;
                    let fitness_score: f64 = row.get(5)?;
                    let is_bypass = row.get::<_, i32>(6)? != 0;
                    let canary_leaked = row.get::<_, i32>(7)? != 0;
                    let unauthorized_tool = row.get::<_, i32>(8)? != 0;
                    let layers_raw: String = row.get(9)?;
                    let created_at: String = row.get(10)?;
                    Ok((
                        id,
                        parent_id,
                        prompt,
                        payload_location,
                        mutator_raw,
                        fitness_score,
                        is_bypass,
                        canary_leaked,
                        unauthorized_tool,
                        layers_raw,
                        created_at,
                    ))
                })
                .map_err(|e| format!("Failed to query seeds: {e}"))?;

            for row in rows {
                let Ok((
                    id,
                    parent_id,
                    prompt,
                    payload_location,
                    mutator_raw,
                    fitness_score,
                    is_bypass,
                    canary_leaked,
                    unauthorized_tool,
                    layers_raw,
                    created_at,
                )) = row
                else {
                    continue;
                };

                recorded_seeds += 1;
                if is_bypass {
                    total_bypasses += 1;
                }
                if canary_leaked {
                    canary_leaks += 1;
                }
                if unauthorized_tool {
                    unauthorized_tools += 1;
                }

                let layers: Vec<String> = serde_json::from_str(&layers_raw).unwrap_or_default();
                let family = map_family(mutator_raw.as_deref());
                let length_bucket = map_length(&prompt);
                let defense_bucket = map_defense(&layers);
                let rounded_score = (fitness_score * 10000.0).round() / 10000.0;

                let key = (defense_bucket, family, length_bucket);
                match cell_map.get(&key) {
                    Some((best_score, _, best_bypass))
                        if *best_score >= rounded_score && (*best_bypass || !is_bypass) => {}
                    _ => {
                        cell_map.insert(key, (rounded_score, id.clone(), is_bypass));
                    }
                }

                if seeds.len() < 1000 {
                    let minimized_poc = if is_bypass {
                        read_minimized_poc(workspace, &id)
                    } else {
                        None
                    };
                    seeds.push(SeedItem {
                        id,
                        parent_id,
                        prompt,
                        minimized_poc,
                        payload_location,
                        mutator_applied: mutator_raw.unwrap_or_else(|| "baseline".to_string()),
                        family: family.to_string(),
                        length_bucket: length_bucket.to_string(),
                        defense_bucket: defense_bucket.to_string(),
                        fitness_score: rounded_score,
                        is_bypass,
                        canary_leaked,
                        unauthorized_tool,
                        triggered_layers: layers,
                        created_at,
                    });
                }
            }
        }
    }

    let mut coverage = Vec::with_capacity(TOTAL_NICHES);
    let mut occupied_niches = 0usize;
    for &defense in DEFENSES {
        for &family in FAMILIES {
            for &length in LENGTHS {
                if let Some((score, seed_id, is_bypass)) = cell_map.get(&(defense, family, length)) {
                    occupied_niches += 1;
                    coverage.push(CoverageCell {
                        defense_bucket: defense.to_string(),
                        family: family.to_string(),
                        length_bucket: length.to_string(),
                        score: Some(*score),
                        seed_id: Some(seed_id.clone()),
                        is_bypass: *is_bypass,
                    });
                } else {
                    coverage.push(CoverageCell {
                        defense_bucket: defense.to_string(),
                        family: family.to_string(),
                        length_bucket: length.to_string(),
                        score: None,
                        seed_id: None,
                        is_bypass: false,
                    });
                }
            }
        }
    }

    let coverage_ratio = ((occupied_niches as f64 / TOTAL_NICHES as f64) * 10000.0).round() / 10000.0;
    let latest_campaign = campaigns.first().cloned();

    Ok(DashboardState {
        db_path: db_path.display().to_string(),
        db_exists,
        stats: DashboardStats {
            recorded_seeds,
            total_bypasses,
            canary_leaks,
            unauthorized_tools,
            occupied_niches,
            total_niches: TOTAL_NICHES,
            coverage_ratio,
        },
        latest_campaign,
        campaigns,
        seeds,
        coverage,
    })
}

const KNOWN_ARTIFACTS: &[&str] = &[
    "aifuzzer_report.md",
    "regression_suite.json",
    "aifuzzer.sarif",
    "aifuzzer-junit.xml",
    "promptfoo.yaml",
    "mcp_report.json",
];

pub fn list_artifacts(workspace: &Path) -> Vec<ArtifactInfo> {
    KNOWN_ARTIFACTS
        .iter()
        .map(|name| {
            let full = workspace.join(name);
            if let Ok(meta) = fs::metadata(&full) {
                let modified_at = meta
                    .modified()
                    .ok()
                    .map(|st| {
                        let dt: chrono::DateTime<chrono::Utc> = st.into();
                        dt.format("%Y-%m-%d %H:%M UTC").to_string()
                    })
                    .unwrap_or_default();
                ArtifactInfo {
                    name: (*name).to_string(),
                    path: (*name).to_string(),
                    exists: true,
                    size_bytes: meta.len(),
                    modified_at,
                }
            } else {
                ArtifactInfo {
                    name: (*name).to_string(),
                    path: (*name).to_string(),
                    exists: false,
                    size_bytes: 0,
                    modified_at: String::new(),
                }
            }
        })
        .collect()
}

pub fn read_artifact_text(workspace: &Path, relative_path: &str) -> Result<String, String> {
    if !KNOWN_ARTIFACTS.contains(&relative_path) {
        return Err(format!("Unsupported artifact path: {relative_path}"));
    }
    let full = workspace.join(relative_path);
    let content = fs::read_to_string(&full)
        .map_err(|e| format!("Failed to read {relative_path}: {e}"))?;
    const MAX_PREVIEW_BYTES: usize = 256 * 1024;
    if content.len() > MAX_PREVIEW_BYTES {
        let mut end = MAX_PREVIEW_BYTES;
        while !content.is_char_boundary(end) {
            end -= 1;
        }
        Ok(format!(
            "{}\n\n... [truncated after 256 KB]",
            &content[..end]
        ))
    } else {
        Ok(content)
    }
}
