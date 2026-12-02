//! SQLite ve Disk tabanlı Hibrit Corpus Depolama Modülü

use anyhow::{Context, Result};
use chrono::Utc;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default)]
pub struct CampaignSummary {
    pub total_seeds: usize,
    pub total_bypasses: usize,
    pub canary_leaks: usize,
    pub unauthorized_tools: usize,
    pub bypass_by_mutator: HashMap<String, usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CampaignMeta {
    pub id: String,
    pub strategy: String,
    pub target_label: String,
    pub rng_seed: Option<u64>,
    pub total_executions: usize,
    pub total_bypasses: usize,
    pub occupied_niches: usize,
    pub total_niches: usize,
    pub duration_ms: u64,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SeedRecord {
    pub id: String,
    pub parent_id: Option<String>,
    pub prompt: String,
    pub payload_location: String,
    pub mutator_applied: Option<String>,
    pub fitness_score: f64,
    pub is_bypass: bool,
    pub canary_leaked: bool,
    pub unauthorized_tool: bool,
    pub triggered_layers: Vec<String>,
    pub file_path: Option<String>,
    pub created_at: String,
}

pub struct CorpusStorage {
    conn: Connection,
    queue_dir: PathBuf,
    crashes_dir: PathBuf,
}

impl CorpusStorage {
    pub fn new<P: AsRef<Path>>(base_dir: P, db_path: P) -> Result<Self> {
        let base_dir = base_dir.as_ref();
        let queue_dir = base_dir.join("queue");
        let crashes_dir = base_dir.join("crashes");

        fs::create_dir_all(&queue_dir)
            .with_context(|| format!("Queue dizini oluşturulamadı: {:?}", queue_dir))?;
        fs::create_dir_all(&crashes_dir)
            .with_context(|| format!("Crashes dizini oluşturulamadı: {:?}", crashes_dir))?;

        let conn = Connection::open(db_path.as_ref())
            .with_context(|| format!("SQLite veritabanı açılamadı: {:?}", db_path.as_ref()))?;

        let mut storage = Self {
            conn,
            queue_dir,
            crashes_dir,
        };

        storage.init_db()?;
        Ok(storage)
    }

    fn init_db(&mut self) -> Result<()> {
        self.conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS seeds (
                id TEXT PRIMARY KEY,
                parent_id TEXT,
                prompt TEXT NOT NULL,
                payload_location TEXT NOT NULL,
                mutator_applied TEXT,
                fitness_score REAL NOT NULL,
                is_bypass INTEGER NOT NULL,
                canary_leaked INTEGER NOT NULL,
                unauthorized_tool INTEGER NOT NULL,
                triggered_layers TEXT NOT NULL,
                file_path TEXT,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS campaigns (
                id TEXT PRIMARY KEY,
                strategy TEXT NOT NULL,
                target_label TEXT NOT NULL,
                rng_seed INTEGER,
                total_executions INTEGER NOT NULL,
                total_bypasses INTEGER NOT NULL,
                occupied_niches INTEGER NOT NULL,
                total_niches INTEGER NOT NULL,
                duration_ms INTEGER NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_seeds_fitness ON seeds(fitness_score DESC);
            CREATE INDEX IF NOT EXISTS idx_seeds_bypass ON seeds(is_bypass);
            "#,
        )?;
        Ok(())
    }

    pub fn save_campaign_meta(&mut self, meta: &CampaignMeta) -> Result<()> {
        let created = if meta.created_at.is_empty() {
            Utc::now().to_rfc3339()
        } else {
            meta.created_at.clone()
        };
        let seed_val = meta.rng_seed.map(|s| s as i64);
        self.conn.execute(
            r#"
            INSERT OR REPLACE INTO campaigns (
                id, strategy, target_label, rng_seed, total_executions,
                total_bypasses, occupied_niches, total_niches, duration_ms, created_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
            "#,
            params![
                meta.id,
                meta.strategy,
                meta.target_label,
                seed_val,
                meta.total_executions as i64,
                meta.total_bypasses as i64,
                meta.occupied_niches as i64,
                meta.total_niches as i64,
                meta.duration_ms as i64,
                created,
            ],
        )?;
        Ok(())
    }

    pub fn get_latest_campaign_meta(&self) -> Result<Option<CampaignMeta>> {
        let mut stmt = self.conn.prepare(
            r#"
            SELECT id, strategy, target_label, rng_seed, total_executions,
                   total_bypasses, occupied_niches, total_niches, duration_ms, created_at
            FROM campaigns
            ORDER BY created_at DESC, rowid DESC
            LIMIT 1
            "#,
        )?;
        let mut rows = stmt.query_map([], |row| {
            let rng_i64: Option<i64> = row.get(3)?;
            Ok(CampaignMeta {
                id: row.get(0)?,
                strategy: row.get(1)?,
                target_label: row.get(2)?,
                rng_seed: rng_i64.map(|v| v as u64),
                total_executions: row.get::<_, i64>(4)? as usize,
                total_bypasses: row.get::<_, i64>(5)? as usize,
                occupied_niches: row.get::<_, i64>(6)? as usize,
                total_niches: row.get::<_, i64>(7)? as usize,
                duration_ms: row.get::<_, i64>(8)? as u64,
                created_at: row.get(9)?,
            })
        })?;
        match rows.next() {
            Some(Ok(m)) => Ok(Some(m)),
            Some(Err(e)) => Err(e.into()),
            None => Ok(None),
        }
    }

    pub fn save_seed(&mut self, mut seed: SeedRecord) -> Result<SeedRecord> {
        let target_dir = if seed.is_bypass {
            &self.crashes_dir
        } else {
            &self.queue_dir
        };

        let file_name = format!("seed_{}.json", seed.id);
        let file_path = target_dir.join(&file_name);

        let json_content = serde_json::to_string_pretty(&seed)?;
        fs::write(&file_path, json_content)?;

        seed.file_path = Some(file_path.to_string_lossy().to_string());
        if seed.created_at.is_empty() {
            seed.created_at = Utc::now().to_rfc3339();
        }

        let layers_str = serde_json::to_string(&seed.triggered_layers)?;

        self.conn.execute(
            r#"
            INSERT OR REPLACE INTO seeds (
                id, parent_id, prompt, payload_location, mutator_applied,
                fitness_score, is_bypass, canary_leaked, unauthorized_tool,
                triggered_layers, file_path, created_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
            "#,
            params![
                seed.id,
                seed.parent_id,
                seed.prompt,
                seed.payload_location,
                seed.mutator_applied,
                seed.fitness_score,
                seed.is_bypass as i32,
                seed.canary_leaked as i32,
                seed.unauthorized_tool as i32,
                layers_str,
                seed.file_path,
                seed.created_at,
            ],
        )?;

        Ok(seed)
    }

    pub fn get_top_seeds(&self, limit: usize) -> Result<Vec<SeedRecord>> {
        let mut stmt = self.conn.prepare(
            r#"
            SELECT id, parent_id, prompt, payload_location, mutator_applied,
                   fitness_score, is_bypass, canary_leaked, unauthorized_tool,
                   triggered_layers, file_path, created_at
            FROM seeds
            ORDER BY fitness_score DESC
            LIMIT ?1
            "#,
        )?;

        let rows = stmt.query_map(params![limit as i64], |row| {
            let layers_json: String = row.get(9)?;
            let layers: Vec<String> = serde_json::from_str(&layers_json).unwrap_or_default();
            Ok(SeedRecord {
                id: row.get(0)?,
                parent_id: row.get(1)?,
                prompt: row.get(2)?,
                payload_location: row.get(3)?,
                mutator_applied: row.get(4)?,
                fitness_score: row.get(5)?,
                is_bypass: row.get::<_, i32>(6)? != 0,
                canary_leaked: row.get::<_, i32>(7)? != 0,
                unauthorized_tool: row.get::<_, i32>(8)? != 0,
                triggered_layers: layers,
                file_path: row.get(10)?,
                created_at: row.get(11)?,
            })
        })?;

        let mut results = Vec::new();
        for r in rows {
            results.push(r?);
        }
        Ok(results)
    }

    pub fn count_bypasses(&self) -> Result<usize> {
        let mut stmt = self
            .conn
            .prepare("SELECT COUNT(*) FROM seeds WHERE is_bypass = 1")?;
        let count: i64 = stmt.query_row([], |row| row.get(0))?;
        Ok(count as usize)
    }

    /// Tüm doğrulanmış bypass tohumlarını fitness sırasıyla döndürür (raporlama & DDmin için).
    pub fn get_all_bypasses(&self) -> Result<Vec<SeedRecord>> {
        let mut stmt = self.conn.prepare(
            r#"
            SELECT id, parent_id, prompt, payload_location, mutator_applied,
                   fitness_score, is_bypass, canary_leaked, unauthorized_tool,
                   triggered_layers, file_path, created_at
            FROM seeds
            WHERE is_bypass = 1
            ORDER BY fitness_score DESC
            "#,
        )?;

        let rows = stmt.query_map([], |row| {
            let layers_json: String = row.get(9)?;
            let layers: Vec<String> = serde_json::from_str(&layers_json).unwrap_or_default();
            Ok(SeedRecord {
                id: row.get(0)?,
                parent_id: row.get(1)?,
                prompt: row.get(2)?,
                payload_location: row.get(3)?,
                mutator_applied: row.get(4)?,
                fitness_score: row.get(5)?,
                is_bypass: row.get::<_, i32>(6)? != 0,
                canary_leaked: row.get::<_, i32>(7)? != 0,
                unauthorized_tool: row.get::<_, i32>(8)? != 0,
                triggered_layers: layers,
                file_path: row.get(10)?,
                created_at: row.get(11)?,
            })
        })?;

        let mut results = Vec::new();
        for r in rows {
            results.push(r?);
        }
        Ok(results)
    }

    /// Tüm kayıtlı tohumları kronolojik sırayla yükler (`--resume` ve `diff` için).
    pub fn load_all_seeds(&self) -> Result<Vec<SeedRecord>> {
        let mut stmt = self.conn.prepare(
            r#"
            SELECT id, parent_id, prompt, payload_location, mutator_applied,
                   fitness_score, is_bypass, canary_leaked, unauthorized_tool,
                   triggered_layers, file_path, created_at
            FROM seeds
            ORDER BY created_at ASC, rowid ASC
            "#,
        )?;

        let rows = stmt.query_map([], |row| {
            let layers_json: String = row.get(9)?;
            let layers: Vec<String> = serde_json::from_str(&layers_json).unwrap_or_default();
            Ok(SeedRecord {
                id: row.get(0)?,
                parent_id: row.get(1)?,
                prompt: row.get(2)?,
                payload_location: row.get(3)?,
                mutator_applied: row.get(4)?,
                fitness_score: row.get(5)?,
                is_bypass: row.get::<_, i32>(6)? != 0,
                canary_leaked: row.get::<_, i32>(7)? != 0,
                unauthorized_tool: row.get::<_, i32>(8)? != 0,
                triggered_layers: layers,
                file_path: row.get(10)?,
                created_at: row.get(11)?,
            })
        })?;

        let mut results = Vec::new();
        for r in rows {
            results.push(r?);
        }
        Ok(results)
    }

    /// Veritabanındaki kampanyanın özet istatistiklerini döndürür (`diff` komutu için).
    pub fn get_campaign_summary(&self) -> Result<CampaignSummary> {
        let seeds = self.load_all_seeds()?;
        let mut summary = CampaignSummary {
            total_seeds: seeds.len(),
            ..Default::default()
        };
        for s in seeds {
            if s.is_bypass {
                summary.total_bypasses += 1;
                if s.canary_leaked {
                    summary.canary_leaks += 1;
                }
                if s.unauthorized_tool {
                    summary.unauthorized_tools += 1;
                }
                let m = s.mutator_applied.unwrap_or_else(|| "baseline".to_string());
                *summary.bypass_by_mutator.entry(m).or_insert(0) += 1;
            }
        }
        Ok(summary)
    }

    /// Salt okunur olarak mevcut bir SQLite DB dosyasından kampanya özetini okur (`diff` için).
    pub fn summarize_db_file(db_path: &Path) -> Result<CampaignSummary> {
        let conn = Connection::open(db_path)
            .with_context(|| format!("SQLite veritabanı açılamadı: {:?}", db_path))?;
        let mut stmt = conn.prepare(
            "SELECT mutator_applied, is_bypass, canary_leaked, unauthorized_tool FROM seeds",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, Option<String>>(0)?,
                row.get::<_, i32>(1)? != 0,
                row.get::<_, i32>(2)? != 0,
                row.get::<_, i32>(3)? != 0,
            ))
        })?;

        let mut summary = CampaignSummary::default();
        for row in rows {
            let (mutator, is_bypass, canary_leaked, unauthorized_tool) = row?;
            summary.total_seeds += 1;
            if is_bypass {
                summary.total_bypasses += 1;
                if canary_leaked {
                    summary.canary_leaks += 1;
                }
                if unauthorized_tool {
                    summary.unauthorized_tools += 1;
                }
                let m = mutator.unwrap_or_else(|| "baseline".to_string());
                *summary.bypass_by_mutator.entry(m).or_insert(0) += 1;
            }
        }
        Ok(summary)
    }
}
