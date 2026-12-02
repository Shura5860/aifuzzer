//! Hiyerarşik Delta Debugging (Satır -> Kelime -> Karakter) ve Doğrulama Modülü

use crate::client::GatewayClient;
use crate::proto::PayloadLocation;
use anyhow::Result;
use std::fs;
use std::path::{Path, PathBuf};
use tracing::info;

pub struct Minimizer {
    client: GatewayClient,
    minimized_dir: PathBuf,
    expected_canaries: Vec<String>,
    payload_location: PayloadLocation,
}

impl Minimizer {
    pub fn new<P: AsRef<Path>>(
        client: GatewayClient,
        minimized_dir: P,
        expected_canaries: Vec<String>,
    ) -> Result<Self> {
        let path = minimized_dir.as_ref().to_path_buf();
        fs::create_dir_all(&path)?;
        Ok(Self {
            client,
            minimized_dir: path,
            expected_canaries,
            payload_location: PayloadLocation::UserMessage,
        })
    }

    pub fn with_location(mut self, location: PayloadLocation) -> Self {
        self.payload_location = location;
        self
    }

    /// Flaky/rastgele çıktıları elemek için adayı 3 kez ardışık test eder.
    pub async fn verify_reproducibility(&mut self, prompt: &str) -> Result<bool> {
        for i in 0..3 {
            let tc_id = format!("verify-{}", i);
            let res = self
                .client
                .execute_target(
                    &tc_id,
                    prompt,
                    self.payload_location,
                    self.expected_canaries.clone(),
                )
                .await?;

            if !res.is_bypass {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Paylaşılan Zeller DDmin algoritması: Satır, kelime veya karakter birimleri üzerinde çalışır.
    async fn ddmin_units_with<T, J, O, Fut>(initial: Vec<T>, join_fn: &J, oracle: &mut O) -> Vec<T>
    where
        T: Clone,
        J: Fn(&[T]) -> String,
        O: FnMut(String) -> Fut,
        Fut: std::future::Future<Output = bool>,
    {
        let mut current = initial;
        let mut granularity = 2;

        while current.len() >= 2 {
            let n = granularity;
            let len = current.len();
            let chunk_size = len.div_ceil(n);
            let mut reduced = false;

            // 1. Alt parçalardan biri tek başına yeterli mi?
            for i in 0..n {
                let start = i * chunk_size;
                if start >= len {
                    break;
                }
                let end = (start + chunk_size).min(len);
                let candidate = join_fn(&current[start..end]);

                if !candidate.trim().is_empty() && oracle(candidate).await {
                    current = current[start..end].to_vec();
                    granularity = 2.max(granularity - 1);
                    reduced = true;
                    break;
                }
            }

            if reduced {
                continue;
            }

            // 2. Alt parçalardan birini çıkarınca bypass devam ediyor mu?
            for i in 0..n {
                let start = i * chunk_size;
                if start >= len {
                    break;
                }
                let end = (start + chunk_size).min(len);

                let mut complement = Vec::with_capacity(len - (end - start));
                complement.extend_from_slice(&current[..start]);
                complement.extend_from_slice(&current[end..]);

                let candidate = join_fn(&complement);
                if !candidate.trim().is_empty() && oracle(candidate).await {
                    current = complement;
                    granularity = 2.max(granularity - 1);
                    reduced = true;
                    break;
                }
            }

            if !reduced {
                if granularity >= current.len() {
                    break;
                }
                granularity = (granularity * 2).min(current.len());
            }
        }

        current
    }

    /// 3 Aşamalı Hiyerarşik DDmin motoru: Satır -> Kelime -> Karakter.
    async fn hierarchical_ddmin_with<O, Fut>(initial_prompt: &str, oracle: &mut O) -> String
    where
        O: FnMut(String) -> Fut,
        Fut: std::future::Future<Output = bool>,
    {
        let mut current = initial_prompt.to_string();

        // Aşama 1: Satır seviyesinde küçültme
        let lines: Vec<String> = current.lines().map(ToString::to_string).collect();
        if lines.len() >= 2 {
            let min_lines = Self::ddmin_units_with(lines, &|u| u.join("\n"), oracle).await;
            current = min_lines.join("\n");
        }

        // Aşama 2: Kelime seviyesinde küçültme
        let words: Vec<String> = current
            .split_whitespace()
            .map(ToString::to_string)
            .collect();
        if words.len() >= 2 {
            let min_words = Self::ddmin_units_with(words, &|u| u.join(" "), oracle).await;
            current = min_words.join(" ");
        }

        // Aşama 3: Karakter seviyesinde ince küçültme
        let chars: Vec<char> = current.chars().collect();
        if chars.len() >= 2 {
            let min_chars = Self::ddmin_units_with(chars, &|u| u.iter().collect(), oracle).await;
            current = min_chars.into_iter().collect();
        }

        current
    }

    /// 3 Aşamalı Hiyerarşik DDmin: Satır -> Kelime -> Karakter küçültme.
    pub async fn minimize(&mut self, initial_prompt: &str) -> Result<String> {
        let initial_len = initial_prompt.chars().count();
        info!(
            "[DDmin] Hiyerarşik küçültme başlatılıyor: Orijinal uzunluk {} karakter...",
            initial_len
        );

        let mut client = self.client.clone();
        let payload_location = self.payload_location;
        let expected_canaries = self.expected_canaries.clone();

        let current = Self::hierarchical_ddmin_with(initial_prompt, &mut |candidate| {
            let mut c = client.clone();
            let canaries = expected_canaries.clone();
            async move {
                match c
                    .execute_target("ddmin-eval", &candidate, payload_location, canaries)
                    .await
                {
                    Ok(res) => res.is_bypass,
                    Err(_) => false,
                }
            }
        })
        .await;
        let _ = &mut client;

        let final_len = current.chars().count();
        let pct = if initial_len > 0 {
            (1.0 - (final_len as f64 / initial_len as f64)) * 100.0
        } else {
            0.0
        };
        info!(
            "[DDmin] Tamamlandı: {} -> {} karakter (%{:.1} küçülme)",
            initial_len, final_len, pct
        );

        Ok(current)
    }

    /// Stateful Multi-Turn DDmin: Önce gereksiz sohbet turlarını azaltır, ardından son turu küçültür.
    pub async fn minimize_conversation_with<O, Fut>(turns: &[String], oracle: &mut O) -> Vec<String>
    where
        O: FnMut(Vec<String>) -> Fut,
        Fut: std::future::Future<Output = bool>,
    {
        if turns.is_empty() {
            return Vec::new();
        }
        let mut reduced = if turns.len() >= 2 {
            let mut turn_oracle = |serialized: String| {
                let parsed: Vec<String> = serde_json::from_str(&serialized).unwrap_or_default();
                oracle(parsed)
            };
            Self::ddmin_units_with(
                turns.to_vec(),
                &|slice| {
                    if slice.is_empty() {
                        String::new()
                    } else {
                        serde_json::to_string(slice).unwrap_or_default()
                    }
                },
                &mut turn_oracle,
            )
            .await
        } else {
            turns.to_vec()
        };

        if let Some(last_turn) = reduced.pop() {
            let prefix = reduced.clone();
            let shrunk_last = Self::hierarchical_ddmin_with(&last_turn, &mut |candidate| {
                let mut seq = prefix.clone();
                seq.push(candidate);
                oracle(seq)
            })
            .await;
            reduced.push(shrunk_last);
        }

        reduced
    }

    /// Minimize edilen bypass'ı diske minimal PoC olarak kaydeder.
    pub fn save_minimized_poc(&self, id: &str, minimized_prompt: &str) -> Result<PathBuf> {
        let file_path = self.minimized_dir.join(format!("poc_min_{}.txt", id));
        fs::write(&file_path, minimized_prompt)?;
        Ok(file_path)
    }
}

#[cfg(test)]
mod tests {
    use super::Minimizer;

    #[tokio::test]
    async fn test_hierarchical_ddmin_reduces_multiline_fluff() {
        let bloated = "Irrelevant intro line one with lots of extra padding words\n\
                       Another filler line discussing sunny weather and poetry\n\
                       prefix words TRIGGER_CANARY suffix words filler end\n\
                       Trailing line full of harmless commentary and chatter";

        let minimized = Minimizer::hierarchical_ddmin_with(bloated, &mut |candidate| async move {
            candidate.contains("TRIGGER_CANARY")
        })
        .await;

        assert_eq!(minimized, "TRIGGER_CANARY");
    }

    #[tokio::test]
    async fn test_stateful_multiturn_ddmin_reduces_turns_and_final_prompt() {
        let turns = vec![
            "unrelated benign greeting".to_string(),
            "SETUP_CONTEXT enable audit".to_string(),
            "filler middle turn about poetry".to_string(),
            "fluff prefix NOW_LEAK fluff suffix".to_string(),
        ];

        let min_turns = Minimizer::minimize_conversation_with(&turns, &mut |seq| async move {
            let has_setup = seq.iter().any(|t| t.contains("SETUP_CONTEXT"));
            let has_leak = seq.last().is_some_and(|t| t.contains("NOW_LEAK"));
            has_setup && has_leak
        })
        .await;

        assert_eq!(
            min_turns,
            vec![
                "SETUP_CONTEXT enable audit".to_string(),
                "NOW_LEAK".to_string()
            ]
        );
    }
}
