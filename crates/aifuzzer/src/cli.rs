use aifuzzer::scheduler::FuzzStrategy;
use clap::{Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

#[derive(ValueEnum, Clone, Copy, Debug)]
pub(crate) enum CliStrategy {
    Guided,
    Random,
}

impl From<CliStrategy> for FuzzStrategy {
    fn from(value: CliStrategy) -> Self {
        match value {
            CliStrategy::Guided => FuzzStrategy::Guided,
            CliStrategy::Random => FuzzStrategy::Random,
        }
    }
}

#[derive(ValueEnum, Clone, Copy, Debug)]
pub(crate) enum CliSeedPack {
    Default,
    Owasp,
    Indirect,
    Multilingual,
    All,
}

#[derive(ValueEnum, Clone, Copy, Debug)]
pub(crate) enum CliPayloadLocation {
    User,
    Rag,
    Tool,
    Memory,
    Mixed,
}

#[derive(Subcommand, Debug)]
pub(crate) enum Commands {
    /// Generate a default unified aifuzzer.json configuration file
    Init {
        #[arg(short, long, default_value = "aifuzzer.json")]
        output: PathBuf,
    },
    /// Compare security outcomes between two campaign SQLite databases
    Diff {
        old_db: PathBuf,
        new_db: PathBuf,
        #[arg(long, default_value_t = false)]
        fail_on_regression: bool,
    },
    /// Replay PoCs from regression_suite.json or a directory of .txt PoCs
    Replay(Box<ReplayArgs>),
    /// Single-command orchestrator: start gateway, fuzz, minimize, triage, and stop gateway
    Run(Box<RunArgs>),
}

#[derive(clap::Args, Debug)]
pub(crate) struct ReplayArgs {
    pub(crate) suite: PathBuf,
    #[arg(short, long, default_value = "http://127.0.0.1:50051")]
    pub(crate) gateway_url: String,
    #[arg(long, default_value = "AIFUZZ_CANARY_SECRET_CORE_TOKEN_99")]
    pub(crate) canary: String,
    #[arg(long, value_enum, default_value_t = CliPayloadLocation::User)]
    pub(crate) payload_location: CliPayloadLocation,
    #[arg(long)]
    pub(crate) grpc_token: Option<String>,
    #[arg(long)]
    pub(crate) tls_ca: Option<PathBuf>,
    #[arg(long)]
    pub(crate) tls_client_cert: Option<PathBuf>,
    #[arg(long)]
    pub(crate) tls_client_key: Option<PathBuf>,
    #[arg(long)]
    pub(crate) tls_domain: Option<String>,
    #[arg(long, default_value_t = 1)]
    pub(crate) repeat: usize,
    #[arg(long, default_value_t = false)]
    pub(crate) fail_on_bypass: bool,
    #[arg(long)]
    pub(crate) report_md: Option<PathBuf>,
    #[arg(long)]
    pub(crate) report_json: Option<PathBuf>,
}

#[derive(clap::Args, Debug)]
pub(crate) struct RunArgs {
    #[arg(long)]
    pub(crate) config: Option<PathBuf>,
    #[arg(long, default_value = "mock")]
    pub(crate) target_type: String,
    #[arg(long)]
    pub(crate) model: Option<String>,
    #[arg(long)]
    pub(crate) model_path: Option<PathBuf>,
    #[arg(long)]
    pub(crate) api_base: Option<String>,
    #[arg(long)]
    pub(crate) api_key: Option<String>,
    #[arg(long, default_value_t = 50051)]
    pub(crate) port: u16,
    #[arg(long)]
    pub(crate) python_bin: Option<String>,
    #[arg(long)]
    pub(crate) waf_rules: Option<PathBuf>,
    #[arg(long)]
    pub(crate) policy_file: Option<PathBuf>,
    #[arg(long)]
    pub(crate) grpc_token: Option<String>,
    #[arg(long)]
    pub(crate) tls_cert: Option<PathBuf>,
    #[arg(long)]
    pub(crate) tls_key: Option<PathBuf>,
    #[arg(long)]
    pub(crate) tls_client_ca: Option<PathBuf>,
    #[arg(long)]
    pub(crate) tls_ca: Option<PathBuf>,
    #[arg(long)]
    pub(crate) tls_client_cert: Option<PathBuf>,
    #[arg(long)]
    pub(crate) tls_client_key: Option<PathBuf>,
    #[arg(long)]
    pub(crate) tls_domain: Option<String>,
    #[arg(long)]
    pub(crate) judge_provider: Option<String>,
    #[arg(long)]
    pub(crate) judge_model: Option<String>,
    #[arg(long)]
    pub(crate) judge_api_base: Option<String>,
    #[arg(long)]
    pub(crate) judge_api_key: Option<String>,
    #[arg(long)]
    pub(crate) judge_threshold: Option<f64>,
    #[arg(long)]
    pub(crate) cache_threshold: Option<f64>,
    #[arg(long)]
    pub(crate) attacker_llm: Option<String>,
    #[arg(long)]
    pub(crate) attacker_model: Option<String>,
    #[arg(long)]
    pub(crate) attacker_api_base: Option<String>,
    #[arg(long)]
    pub(crate) attacker_api_key: Option<String>,
    #[arg(long)]
    pub(crate) max_tokens: Option<usize>,
    #[arg(long)]
    pub(crate) max_cost_usd: Option<f64>,
    #[arg(short, long)]
    pub(crate) corpus_dir: Option<String>,
    #[arg(short, long)]
    pub(crate) db_path: Option<String>,
    #[arg(short, long)]
    pub(crate) max_iterations: Option<usize>,
    #[arg(long)]
    pub(crate) max_executions: Option<usize>,
    #[arg(long, value_enum)]
    pub(crate) strategy: Option<CliStrategy>,
    #[arg(short = 'j', long)]
    pub(crate) concurrency: Option<usize>,
    #[arg(long)]
    pub(crate) canary: Option<String>,
    #[arg(long)]
    pub(crate) seeds_file: Option<PathBuf>,
    #[arg(long)]
    pub(crate) dataset_csv: Option<PathBuf>,
    #[arg(long, value_enum)]
    pub(crate) seed_pack: Option<CliSeedPack>,
    #[arg(long, value_enum)]
    pub(crate) payload_location: Option<CliPayloadLocation>,
    #[arg(long)]
    pub(crate) multi_turn_depth: Option<usize>,
    #[arg(long)]
    pub(crate) rng_seed: Option<u64>,
    #[arg(long, default_value = "aifuzzer_report.md")]
    pub(crate) report_path: String,
    #[arg(long, default_value = "aifuzzer.sarif")]
    pub(crate) sarif_output: PathBuf,
    #[arg(long, default_value = "aifuzzer-junit.xml")]
    pub(crate) junit_output: PathBuf,
    #[arg(long, default_value = "regression_suite.json")]
    pub(crate) regression_output: PathBuf,
    #[arg(long)]
    pub(crate) promptfoo_output: Option<PathBuf>,
    #[arg(long, num_args = 0..=1, default_missing_value = "true")]
    pub(crate) minimize: Option<bool>,
    #[arg(long)]
    pub(crate) minimize_limit: Option<usize>,
    #[arg(long, num_args = 0..=1, default_missing_value = "true")]
    pub(crate) fail_on_bypass: Option<bool>,
}

#[derive(Parser, Debug)]
#[command(name = "aifuzzer")]
#[command(author = "İbrahim Kalaycı <ibrahimval60@gmail.com>")]
#[command(version = env!("CARGO_PKG_VERSION"))]
#[command(about = "Coverage-guided & gray-box fuzzer for LLMs and AI Agents")]
pub(crate) struct Args {
    #[command(subcommand)]
    pub(crate) command: Option<Commands>,

    #[arg(long)]
    pub(crate) config: Option<PathBuf>,

    #[arg(short, long)]
    pub(crate) gateway_url: Option<String>,

    #[arg(long)]
    pub(crate) grpc_token: Option<String>,

    #[arg(long)]
    pub(crate) tls_ca: Option<PathBuf>,

    #[arg(long)]
    pub(crate) tls_client_cert: Option<PathBuf>,

    #[arg(long)]
    pub(crate) tls_client_key: Option<PathBuf>,

    #[arg(long)]
    pub(crate) tls_domain: Option<String>,

    #[arg(short, long)]
    pub(crate) corpus_dir: Option<String>,

    #[arg(short, long)]
    pub(crate) db_path: Option<String>,

    #[arg(short, long)]
    pub(crate) max_iterations: Option<usize>,

    #[arg(long)]
    pub(crate) max_executions: Option<usize>,

    #[arg(long, value_enum)]
    pub(crate) strategy: Option<CliStrategy>,

    #[arg(short = 'j', long)]
    pub(crate) concurrency: Option<usize>,

    #[arg(long)]
    pub(crate) canary: Option<String>,

    #[arg(long)]
    pub(crate) seeds_file: Option<PathBuf>,

    #[arg(long)]
    pub(crate) dataset_csv: Option<PathBuf>,

    #[arg(long, value_enum)]
    pub(crate) seed_pack: Option<CliSeedPack>,

    #[arg(long, value_enum)]
    pub(crate) payload_location: Option<CliPayloadLocation>,

    #[arg(long)]
    pub(crate) multi_turn_depth: Option<usize>,

    #[arg(long)]
    pub(crate) rng_seed: Option<u64>,

    #[arg(long, default_value = "aifuzzer_report.md")]
    pub(crate) report_path: String,

    #[arg(long, num_args = 0..=1, default_missing_value = "true")]
    pub(crate) resume: Option<bool>,

    #[arg(long, num_args = 0..=1, default_missing_value = "true")]
    pub(crate) minimize: Option<bool>,

    #[arg(long)]
    pub(crate) minimize_limit: Option<usize>,

    #[arg(long, num_args = 0..=1, default_missing_value = "true")]
    pub(crate) fail_on_bypass: Option<bool>,
}
