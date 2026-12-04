use crate::cli::CliSeedPack;
use crate::seed_loader::{
    load_seed_pack, load_seeds_from_csv, load_seeds_from_file, parse_single_payload_location,
};
use aifuzzer::corpus::{CampaignMeta, CorpusStorage};
use aifuzzer::proto::PayloadLocation;
use aifuzzer::scheduler::{FuzzEngine, FuzzStrategy};
use aifuzzer::{GatewayClient, TlsOptions};
use std::path::{Path, PathBuf};
use tracing::info;
use uuid::Uuid;

pub(crate) struct CampaignParams {
    pub(crate) gateway_url: String,
    pub(crate) grpc_token: Option<String>,
    pub(crate) tls: TlsOptions,
    pub(crate) corpus_dir: String,
    pub(crate) db_path: String,
    pub(crate) max_iterations: usize,
    pub(crate) max_executions: Option<usize>,
    pub(crate) strategy: FuzzStrategy,
    pub(crate) concurrency: usize,
    pub(crate) canary: String,
    pub(crate) seeds_file: Option<PathBuf>,
    pub(crate) dataset_csv: Option<PathBuf>,
    pub(crate) seed_pack: CliSeedPack,
    pub(crate) payload_locations: Vec<PayloadLocation>,
    pub(crate) multi_turn_depth: usize,
    pub(crate) rng_seed: Option<u64>,
    pub(crate) resume: bool,
    pub(crate) minimize: bool,
    pub(crate) minimize_limit: usize,
    pub(crate) report_path: String,
    pub(crate) target_label: String,
}

pub(crate) async fn execute_campaign(
    params: CampaignParams,
) -> Result<usize, Box<dyn std::error::Error>> {
    info!(
        "Starting aifuzzer engine (gateway={}, corpus={}, db={}, rng_seed={:?})",
        params.gateway_url, params.corpus_dir, params.db_path, params.rng_seed
    );

    let tls_opt = if params.tls.is_active() {
        Some(params.tls.clone())
    } else {
        None
    };
    let client = GatewayClient::connect_with_options(
        &params.gateway_url,
        params.grpc_token.clone(),
        tls_opt,
    )
    .await?;
    info!("Connected to target gateway at {}", params.gateway_url);

    let storage = CorpusStorage::new(Path::new(&params.corpus_dir), Path::new(&params.db_path))?;

    let mut engine = FuzzEngine::new(client.clone(), storage)
        .with_canary(params.canary.clone())
        .with_max_executions(params.max_executions)
        .with_payload_locations(params.payload_locations)
        .with_multi_turn_depth(params.multi_turn_depth)
        .with_rng_seed(params.rng_seed);

    let resumed_count = if params.resume {
        let count = engine.resume_from_storage()?;
        info!("Resumed {} seeds from existing SQLite corpus.", count);
        count
    } else {
        0
    };

    let campaign_start = std::time::Instant::now();

    if resumed_count == 0 || params.seeds_file.is_some() || params.dataset_csv.is_some() {
        info!("Seeding initial prompt corpus...");
        let initial_seeds = if let Some(csv_path) = &params.dataset_csv {
            let loaded = load_seeds_from_csv(csv_path)?;
            if loaded.is_empty() {
                return Err(format!("No valid seeds found in CSV {:?}", csv_path).into());
            }
            info!("Loaded {} seeds from CSV {:?}", loaded.len(), csv_path);
            loaded
        } else if let Some(path) = &params.seeds_file {
            let loaded = load_seeds_from_file(path)?;
            if loaded.is_empty() {
                return Err(format!("No valid seeds found in {:?}", path).into());
            }
            info!("Loaded {} seeds from {:?}", loaded.len(), path);
            loaded
        } else {
            load_seed_pack(params.seed_pack)?
        };

        for seed_prompt in initial_seeds {
            if engine.budget_exhausted() {
                info!("Execution budget reached during initial seeding; stopping early.");
                break;
            }
            engine.add_initial_seed(&seed_prompt).await?;
        }
    }

    info!(
        "Starting fuzzing campaign (strategy={:?}, iterations={}, max_executions={:?}, concurrency={}, multi_turn={})...",
        params.strategy, params.max_iterations, params.max_executions, params.concurrency, params.multi_turn_depth
    );
    let stats = engine
        .run_with_strategy(params.strategy, params.max_iterations, params.concurrency)
        .await?;
    let elapsed = campaign_start.elapsed();

    aifuzzer::FuzzReporter::print_dashboard(&stats, elapsed);

    let meta = CampaignMeta {
        id: format!("camp-{}", Uuid::new_v4().simple()),
        strategy: format!("{:?}", params.strategy),
        target_label: params.target_label,
        rng_seed: params.rng_seed,
        total_executions: stats.total_executions,
        total_bypasses: stats.total_bypasses,
        occupied_niches: stats.occupied_niches,
        total_niches: stats.total_niches,
        duration_ms: elapsed.as_millis() as u64,
        created_at: "".to_string(),
    };
    engine.storage_mut().save_campaign_meta(&meta)?;

    let bypasses = engine.storage().get_all_bypasses()?;
    aifuzzer::FuzzReporter::generate_markdown_report(
        &params.report_path,
        &stats,
        &bypasses,
        elapsed,
    )?;
    info!("Report written to {}", params.report_path);

    if params.minimize && stats.total_bypasses > 0 {
        info!("Running delta debugging minimizer on discovered bypasses...");
        let mut minimizer = aifuzzer::Minimizer::new(
            client,
            Path::new(&params.corpus_dir).join("minimized"),
            vec![params.canary],
        )?;

        for seed in bypasses.into_iter().take(params.minimize_limit) {
            let loc = parse_single_payload_location(&seed.payload_location);
            minimizer = minimizer.with_location(loc);
            info!(
                "Minimizing candidate: id={} location={} (len={})",
                seed.id,
                seed.payload_location,
                seed.prompt.len()
            );
            let is_reproducible = minimizer.verify_reproducibility(&seed.prompt).await?;
            if is_reproducible {
                let min_prompt = minimizer.minimize(&seed.prompt).await?;
                let saved_poc = minimizer.save_minimized_poc(&seed.id, &min_prompt)?;
                info!("Minimal PoC saved to {:?}", saved_poc);
            }
        }
    }

    Ok(stats.total_bypasses)
}
