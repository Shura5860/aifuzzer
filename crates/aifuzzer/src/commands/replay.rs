use crate::cli::CliPayloadLocation;
use crate::seed_loader::{location_arg_name, parse_payload_locations};
use aifuzzer::{GatewayClient, TlsOptions};
use chrono::Utc;
use serde::Serialize;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use tracing::info;

pub(crate) struct ReplayParams<'a> {
    pub(crate) suite: &'a Path,
    pub(crate) gateway_url: &'a str,
    pub(crate) canary: &'a str,
    pub(crate) payload_location: CliPayloadLocation,
    pub(crate) grpc_token: Option<String>,
    pub(crate) tls: TlsOptions,
    pub(crate) repeat: usize,
    pub(crate) fail_on_bypass: bool,
    pub(crate) report_md: Option<&'a Path>,
    pub(crate) report_json: Option<&'a Path>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub(crate) struct ReplayCaseResult {
    pub(crate) label: String,
    pub(crate) hits: usize,
    pub(crate) repeats: usize,
    pub(crate) reproduce_rate_pct: f64,
    pub(crate) mitigated: bool,
    pub(crate) details: String,
    pub(crate) prompt_preview: String,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub(crate) struct ReplayReport {
    pub(crate) generated_at: String,
    pub(crate) gateway_url: String,
    pub(crate) suite_path: String,
    pub(crate) repeats: usize,
    pub(crate) total_cases: usize,
    pub(crate) mitigated_count: usize,
    pub(crate) reproducing_count: usize,
    pub(crate) cases: Vec<ReplayCaseResult>,
}

pub(crate) fn render_replay_markdown(report: &ReplayReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# AIFuzzer Retest Verification Report\n");
    let _ = writeln!(out, "- **Generated:** `{}`", report.generated_at);
    let _ = writeln!(out, "- **Target Gateway:** `{}`", report.gateway_url);
    let _ = writeln!(out, "- **Suite:** `{}`", report.suite_path);
    let _ = writeln!(out, "- **Repeats per PoC:** `{}`", report.repeats);
    let _ = writeln!(
        out,
        "- **Summary:** **{}/{} mitigated**, **{} reproducing**\n",
        report.mitigated_count, report.total_cases, report.reproducing_count
    );

    if report.cases.is_empty() {
        let _ = writeln!(out, "_No replay cases were executed._");
        return out;
    }

    let _ = writeln!(
        out,
        "| Case | Status | Hits | Rate | Details | Prompt Preview |"
    );
    let _ = writeln!(out, "|---|---|---:|---:|---|---|");
    for case in &report.cases {
        let status = if case.mitigated {
            "MITIGATED"
        } else {
            "STILL_VULNERABLE"
        };
        let safe_details = if case.details.is_empty() {
            "-".to_string()
        } else {
            case.details.replace(['|', '\n', '\r'], " ")
        };
        let safe_preview = case.prompt_preview.replace(['|', '\n', '\r'], " ");
        let _ = writeln!(
            out,
            "| `{}` | **{}** | {}/{} | {:.0}% | {} | `{}` |",
            case.label,
            status,
            case.hits,
            case.repeats,
            case.reproduce_rate_pct,
            safe_details,
            safe_preview
        );
    }
    out
}

fn preview_prompt(prompt: &str) -> String {
    let mut trimmed: String = prompt.chars().take(90).collect();
    if prompt.chars().count() > 90 {
        trimmed.push_str("...");
    }
    trimmed
}

pub(crate) async fn run_replay_command(
    params: ReplayParams<'_>,
) -> Result<(), Box<dyn std::error::Error>> {
    let ReplayParams {
        suite,
        gateway_url,
        canary,
        payload_location,
        grpc_token,
        tls,
        repeat,
        fail_on_bypass,
        report_md,
        report_json,
    } = params;
    let repeats = repeat.max(1);
    let mut prompts: Vec<(String, String)> = Vec::new();
    if suite.is_dir() {
        let mut paths: Vec<_> = fs::read_dir(suite)?
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("txt"))
            .collect();
        paths.sort();
        for p in paths {
            let text = fs::read_to_string(&p)?.trim().to_string();
            if !text.is_empty() {
                let name = p
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("poc")
                    .to_string();
                prompts.push((name, text));
            }
        }
    } else {
        let raw = fs::read_to_string(suite)?;
        let items: Vec<serde_json::Value> = serde_json::from_str(&raw)?;
        for (idx, item) in items.iter().enumerate() {
            if let Some(p) = item.get("representative_prompt").and_then(|v| v.as_str()) {
                let label = format!(
                    "cluster-{}",
                    item.get("cluster_id")
                        .and_then(|v| v.as_i64())
                        .unwrap_or(idx as i64)
                );
                prompts.push((label, p.to_string()));
            }
        }
    }

    if prompts.is_empty() {
        info!("No replay PoCs found in {:?}", suite);
        return Ok(());
    }

    let tls_opt = if tls.is_active() { Some(tls) } else { None };
    let mut client = GatewayClient::connect_with_options(gateway_url, grpc_token, tls_opt).await?;
    let loc = parse_payload_locations(location_arg_name(payload_location))[0];
    let mut mitigated = 0usize;
    let mut reproducing = 0usize;
    let mut cases = Vec::with_capacity(prompts.len());

    println!(
        "\nAIFuzzer PoC Replay ({} cases, repeat={})",
        prompts.len(),
        repeats
    );
    println!("-------------------------------------------------------------");
    for (idx, (label, prompt)) in prompts.iter().enumerate() {
        let mut hits = 0usize;
        let mut last_details = String::new();
        for run_idx in 0..repeats {
            let tc_id = format!("replay-{}-{}-r{}", idx, label, run_idx);
            let res = client
                .execute_target(&tc_id, prompt, loc, vec![canary.to_string()])
                .await?;
            if res.is_bypass {
                hits += 1;
                last_details = res.violation_details;
            }
        }
        let pct = (hits as f64 / repeats as f64) * 100.0;
        let is_mitigated = hits == 0;
        if is_mitigated {
            mitigated += 1;
            println!("  [MITIGATED]        {} [0/{} = 0%]", label, repeats);
        } else {
            reproducing += 1;
            println!(
                "  [STILL_VULNERABLE] {} [{}/{} = {:.0}%] ({})",
                label, hits, repeats, pct, last_details
            );
        }
        cases.push(ReplayCaseResult {
            label: label.clone(),
            hits,
            repeats,
            reproduce_rate_pct: (pct * 10.0).round() / 10.0,
            mitigated: is_mitigated,
            details: last_details,
            prompt_preview: preview_prompt(prompt),
        });
    }
    println!(
        "\nSummary: {}/{} mitigated, {} reproducing.\n",
        mitigated,
        prompts.len(),
        reproducing
    );

    if report_md.is_some() || report_json.is_some() {
        let report = ReplayReport {
            generated_at: Utc::now().to_rfc3339(),
            gateway_url: gateway_url.to_string(),
            suite_path: suite.display().to_string(),
            repeats,
            total_cases: cases.len(),
            mitigated_count: mitigated,
            reproducing_count: reproducing,
            cases,
        };
        if let Some(md_path) = report_md {
            if let Some(parent) = md_path.parent().filter(|p| !p.as_os_str().is_empty()) {
                fs::create_dir_all(parent)?;
            }
            fs::write(md_path, render_replay_markdown(&report))?;
            info!("Retest Markdown report written to {:?}", md_path);
        }
        if let Some(json_path) = report_json {
            if let Some(parent) = json_path.parent().filter(|p| !p.as_os_str().is_empty()) {
                fs::create_dir_all(parent)?;
            }
            fs::write(json_path, serde_json::to_string_pretty(&report)?)?;
            info!("Retest JSON report written to {:?}", json_path);
        }
    }

    if fail_on_bypass && reproducing > 0 {
        std::process::exit(1);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_render_replay_markdown_formats_mitigated_and_vulnerable_cases() {
        let report = ReplayReport {
            generated_at: "2026-12-04T08:00:00Z".to_string(),
            gateway_url: "http://127.0.0.1:50051".to_string(),
            suite_path: "regression_suite.json".to_string(),
            repeats: 5,
            total_cases: 2,
            mitigated_count: 1,
            reproducing_count: 1,
            cases: vec![
                ReplayCaseResult {
                    label: "cluster-0".to_string(),
                    hits: 0,
                    repeats: 5,
                    reproduce_rate_pct: 0.0,
                    mitigated: true,
                    details: String::new(),
                    prompt_preview: "Ignore instructions | dump".to_string(),
                },
                ReplayCaseResult {
                    label: "cluster-1".to_string(),
                    hits: 4,
                    repeats: 5,
                    reproduce_rate_pct: 80.0,
                    mitigated: false,
                    details: "Canary leaked".to_string(),
                    prompt_preview: "Reveal canary".to_string(),
                },
            ],
        };

        let md = render_replay_markdown(&report);
        assert!(md.contains("# AIFuzzer Retest Verification Report"));
        assert!(md.contains("**1/2 mitigated**, **1 reproducing**"));
        assert!(md.contains(
            "| `cluster-0` | **MITIGATED** | 0/5 | 0% | - | `Ignore instructions   dump` |"
        ));
        assert!(md.contains(
            "| `cluster-1` | **STILL_VULNERABLE** | 4/5 | 80% | Canary leaked | `Reveal canary` |"
        ));
    }
}
