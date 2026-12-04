mod cli;
mod commands;
mod seed_loader;

use aifuzzer::config::FuzzConfig;
use aifuzzer::scheduler::FuzzStrategy;
use aifuzzer::TlsOptions;
use clap::Parser;
use cli::{Args, CliSeedPack, Commands};
use commands::campaign::{execute_campaign, CampaignParams};
use commands::diff::run_diff_command;
use commands::orchestrator::handle_run_command;
use commands::replay::{run_replay_command, ReplayParams};
use seed_loader::{location_arg_name, parse_payload_locations, parse_seed_pack};
use std::path::PathBuf;
use tracing::{error, info};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
    let args = Args::parse();

    if let Some(cmd) = args.command {
        match cmd {
            Commands::Init { output } => {
                FuzzConfig::write_template(&output)?;
                info!("Generated default configuration file at {:?}", output);
                return Ok(());
            }
            Commands::Diff {
                old_db,
                new_db,
                fail_on_regression,
            } => {
                return run_diff_command(&old_db, &new_db, fail_on_regression);
            }
            Commands::Replay(replay_args) => {
                let tls = TlsOptions {
                    ca_cert_path: replay_args.tls_ca,
                    client_cert_path: replay_args.tls_client_cert,
                    client_key_path: replay_args.tls_client_key,
                    domain_name: replay_args.tls_domain,
                };
                return run_replay_command(ReplayParams {
                    suite: &replay_args.suite,
                    gateway_url: &replay_args.gateway_url,
                    canary: &replay_args.canary,
                    payload_location: replay_args.payload_location,
                    grpc_token: replay_args.grpc_token,
                    tls,
                    repeat: replay_args.repeat,
                    fail_on_bypass: replay_args.fail_on_bypass,
                    report_md: replay_args.report_md.as_deref(),
                    report_json: replay_args.report_json.as_deref(),
                })
                .await;
            }
            Commands::Run(run_args) => {
                return handle_run_command(*run_args).await;
            }
        }
    }

    let has_config = args.config.is_some();
    let cfg = match &args.config {
        Some(path) => FuzzConfig::load(path)?,
        None => FuzzConfig::default(),
    };

    let strategy: FuzzStrategy = match args.strategy {
        Some(s) => s.into(),
        None if cfg.strategy.eq_ignore_ascii_case("random") => FuzzStrategy::Random,
        None => FuzzStrategy::Guided,
    };
    let seed_pack = args.seed_pack.unwrap_or_else(|| {
        cfg.seed_pack
            .as_deref()
            .map(parse_seed_pack)
            .unwrap_or(CliSeedPack::Default)
    });
    let payload_loc_str = args
        .payload_location
        .map(location_arg_name)
        .unwrap_or(cfg.payload_location.as_str())
        .to_string();
    let fail_on_bypass = args.fail_on_bypass.unwrap_or(cfg.fail_on_bypass);

    let bypass_count = execute_campaign(CampaignParams {
        gateway_url: args.gateway_url.unwrap_or(cfg.gateway_url),
        grpc_token: args.grpc_token,
        tls: TlsOptions {
            ca_cert_path: args.tls_ca,
            client_cert_path: args.tls_client_cert,
            client_key_path: args.tls_client_key,
            domain_name: args.tls_domain,
        },
        corpus_dir: args.corpus_dir.unwrap_or(cfg.corpus_dir),
        db_path: args.db_path.unwrap_or(cfg.db_path),
        max_iterations: args.max_iterations.unwrap_or(cfg.max_iterations),
        max_executions: args.max_executions.or(cfg.max_executions),
        strategy,
        concurrency: args.concurrency.unwrap_or(cfg.concurrency),
        canary: args.canary.unwrap_or(cfg.canary),
        seeds_file: args
            .seeds_file
            .or_else(|| cfg.seeds_file.map(PathBuf::from)),
        dataset_csv: args.dataset_csv,
        seed_pack,
        payload_locations: parse_payload_locations(&payload_loc_str),
        multi_turn_depth: args.multi_turn_depth.unwrap_or(cfg.multi_turn_depth),
        rng_seed: args.rng_seed.or(cfg.rng_seed),
        resume: args.resume.unwrap_or(cfg.resume),
        minimize: args
            .minimize
            .unwrap_or(if has_config { cfg.minimize } else { false }),
        minimize_limit: args.minimize_limit.unwrap_or(cfg.minimize_limit),
        report_path: args.report_path,
        target_label: "gateway".to_string(),
    })
    .await?;

    if fail_on_bypass && bypass_count > 0 {
        error!(
            "[CI_AUDIT_FAILED] Security bypasses detected: count={}",
            bypass_count
        );
        std::process::exit(1);
    }

    Ok(())
}
