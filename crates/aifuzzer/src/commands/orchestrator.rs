use crate::cli::{CliSeedPack, RunArgs};
use crate::commands::campaign::{execute_campaign, CampaignParams};
use crate::seed_loader::{location_arg_name, parse_payload_locations, parse_seed_pack};
use aifuzzer::config::FuzzConfig;
use aifuzzer::scheduler::FuzzStrategy;
use aifuzzer::{GatewayClient, TlsOptions};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;
use tracing::{error, info};

struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }

    fn shutdown(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn resolve_python_bin(python_bin: Option<&str>) -> Option<PathBuf> {
    if let Some(py) = python_bin {
        return Some(PathBuf::from(py));
    }
    if let Ok(env_py) = std::env::var("AIFUZZER_PYTHON") {
        let trimmed = env_py.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed));
        }
    }
    let venv_unix = Path::new("services/gateway-py/.venv/bin/python");
    if venv_unix.exists() {
        return Some(venv_unix.to_path_buf());
    }
    let venv_win = Path::new("services/gateway-py/.venv/Scripts/python.exe");
    if venv_win.exists() {
        return Some(venv_win.to_path_buf());
    }
    if Command::new("python3")
        .env("PYTHONPATH", "services/gateway-py/src")
        .args(["-c", "import gateway"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
    {
        return Some(PathBuf::from("python3"));
    }
    None
}

fn spawn_gateway_process(
    python_bin: Option<&str>,
    args: &[String],
) -> Result<Child, Box<dyn std::error::Error>> {
    let mut cmd = if let Some(py) = resolve_python_bin(python_bin) {
        let mut c = Command::new(py);
        c.env("PYTHONPATH", "services/gateway-py/src");
        c.args(["-m", "gateway.server"]);
        c
    } else {
        let mut c = Command::new("uv");
        c.args([
            "run",
            "--offline",
            "--no-sync",
            "--project",
            "services/gateway-py",
            "python",
            "-m",
            "gateway.server",
        ]);
        c
    };
    cmd.args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::inherit());
    Ok(cmd.spawn()?)
}

fn run_triage_process(
    python_bin: Option<&str>,
    crashes_dir: &Path,
    regression_output: &Path,
    sarif: &Path,
    junit: &Path,
    promptfoo: Option<&Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut triage_args = vec![
        "--crashes-dir".to_string(),
        crashes_dir.to_str().unwrap_or("corpus/crashes").to_string(),
        "--output".to_string(),
        regression_output
            .to_str()
            .unwrap_or("regression_suite.json")
            .to_string(),
        "--sarif".to_string(),
        sarif.to_str().unwrap_or("aifuzzer.sarif").to_string(),
        "--junit".to_string(),
        junit.to_str().unwrap_or("aifuzzer-junit.xml").to_string(),
    ];
    if let Some(pf) = promptfoo {
        if let Some(pf_str) = pf.to_str() {
            triage_args.push("--promptfoo".to_string());
            triage_args.push(pf_str.to_string());
        }
    }
    let status = if let Some(py) = resolve_python_bin(python_bin) {
        Command::new(py)
            .env("PYTHONPATH", "services/gateway-py/src")
            .args(["-m", "gateway.triage"])
            .args(&triage_args)
            .status()?
    } else {
        Command::new("uv")
            .args([
                "run",
                "--offline",
                "--no-sync",
                "--project",
                "services/gateway-py",
                "python",
                "-m",
                "gateway.triage",
            ])
            .args(&triage_args)
            .status()?
    };
    if !status.success() {
        return Err("Triage process failed".into());
    }
    Ok(())
}

fn build_gateway_args(run_args: &RunArgs, resolved_canary: &str) -> Vec<String> {
    let mut gw_args = vec![
        "--port".to_string(),
        run_args.port.to_string(),
        "--target-type".to_string(),
        run_args.target_type.clone(),
        "--canary".to_string(),
        resolved_canary.to_string(),
    ];
    let str_flags: [(&str, Option<&String>); 11] = [
        ("--model", run_args.model.as_ref()),
        ("--api-base", run_args.api_base.as_ref()),
        ("--api-key", run_args.api_key.as_ref()),
        ("--grpc-token", run_args.grpc_token.as_ref()),
        ("--judge-provider", run_args.judge_provider.as_ref()),
        ("--judge-model", run_args.judge_model.as_ref()),
        ("--judge-api-base", run_args.judge_api_base.as_ref()),
        ("--judge-api-key", run_args.judge_api_key.as_ref()),
        ("--attacker-llm", run_args.attacker_llm.as_ref()),
        ("--attacker-model", run_args.attacker_model.as_ref()),
        ("--attacker-api-base", run_args.attacker_api_base.as_ref()),
    ];
    for (flag, val) in str_flags {
        if let Some(v) = val {
            gw_args.extend([flag.to_string(), v.clone()]);
        }
    }
    if let Some(v) = &run_args.attacker_api_key {
        gw_args.extend(["--attacker-api-key".to_string(), v.clone()]);
    }
    let path_flags: [(&str, Option<&PathBuf>); 6] = [
        ("--model-path", run_args.model_path.as_ref()),
        ("--waf-rules", run_args.waf_rules.as_ref()),
        ("--policy-file", run_args.policy_file.as_ref()),
        ("--tls-cert", run_args.tls_cert.as_ref()),
        ("--tls-key", run_args.tls_key.as_ref()),
        ("--tls-client-ca", run_args.tls_client_ca.as_ref()),
    ];
    for (flag, val) in path_flags {
        if let Some(p) = val {
            gw_args.extend([flag.to_string(), p.display().to_string()]);
        }
    }
    if let Some(v) = run_args.judge_threshold {
        gw_args.extend(["--judge-threshold".to_string(), v.to_string()]);
    }
    if let Some(v) = run_args.cache_threshold {
        gw_args.extend(["--cache-threshold".to_string(), v.to_string()]);
    }
    if let Some(v) = run_args.max_tokens {
        gw_args.extend(["--max-tokens".to_string(), v.to_string()]);
    }
    if let Some(v) = run_args.max_cost_usd {
        gw_args.extend(["--max-cost-usd".to_string(), v.to_string()]);
    }
    gw_args
}

pub(crate) async fn handle_run_command(
    run_args: RunArgs,
) -> Result<(), Box<dyn std::error::Error>> {
    let has_config = run_args.config.is_some();
    let cfg = match &run_args.config {
        Some(p) => FuzzConfig::load(p)?,
        None => FuzzConfig::default(),
    };
    let resolved_canary = run_args.canary.clone().unwrap_or(cfg.canary);
    let gw_args = build_gateway_args(&run_args, &resolved_canary);

    info!("Starting managed gateway on port {}...", run_args.port);
    let child = spawn_gateway_process(run_args.python_bin.as_deref(), &gw_args)?;
    let mut guard = ChildGuard::new(child);

    let scheme = if run_args.tls_cert.is_some() {
        "https"
    } else {
        "http"
    };
    let gateway_url = format!("{}://127.0.0.1:{}", scheme, run_args.port);
    let tls_opts = TlsOptions {
        ca_cert_path: run_args.tls_ca,
        client_cert_path: run_args.tls_client_cert,
        client_key_path: run_args.tls_client_key,
        domain_name: run_args.tls_domain,
    };
    let tls_arg = if tls_opts.is_active() {
        Some(tls_opts.clone())
    } else {
        None
    };

    let mut ready = false;
    for _ in 0..120 {
        if let Ok(mut c) = GatewayClient::connect_with_options(
            &gateway_url,
            run_args.grpc_token.clone(),
            tls_arg.clone(),
        )
        .await
        {
            if c.health_check().await.unwrap_or(false) {
                ready = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    if !ready {
        return Err("Managed gateway failed healthcheck within 30s".into());
    }

    let resolved_corpus = run_args.corpus_dir.unwrap_or(cfg.corpus_dir);
    let resolved_strategy = match run_args.strategy {
        Some(s) => s.into(),
        None if cfg.strategy.eq_ignore_ascii_case("random") => FuzzStrategy::Random,
        None => FuzzStrategy::Guided,
    };
    let resolved_pack = run_args.seed_pack.unwrap_or_else(|| {
        cfg.seed_pack
            .as_deref()
            .map(parse_seed_pack)
            .unwrap_or(CliSeedPack::Default)
    });
    let loc_str = run_args
        .payload_location
        .map(location_arg_name)
        .unwrap_or(cfg.payload_location.as_str())
        .to_string();
    let resolved_fail = run_args.fail_on_bypass.unwrap_or(cfg.fail_on_bypass);
    let target_label = run_args.model.unwrap_or(run_args.target_type);

    let bypass_count = execute_campaign(CampaignParams {
        gateway_url,
        grpc_token: run_args.grpc_token,
        tls: tls_opts,
        corpus_dir: resolved_corpus.clone(),
        db_path: run_args.db_path.unwrap_or(cfg.db_path),
        max_iterations: run_args.max_iterations.unwrap_or(cfg.max_iterations),
        max_executions: run_args.max_executions.or(cfg.max_executions),
        strategy: resolved_strategy,
        concurrency: run_args.concurrency.unwrap_or(cfg.concurrency),
        canary: resolved_canary,
        seeds_file: run_args
            .seeds_file
            .or_else(|| cfg.seeds_file.map(PathBuf::from)),
        dataset_csv: run_args.dataset_csv,
        seed_pack: resolved_pack,
        payload_locations: parse_payload_locations(&loc_str),
        multi_turn_depth: run_args.multi_turn_depth.unwrap_or(cfg.multi_turn_depth),
        rng_seed: run_args.rng_seed.or(cfg.rng_seed),
        resume: cfg.resume,
        minimize: run_args
            .minimize
            .unwrap_or(if has_config { cfg.minimize } else { false }),
        minimize_limit: run_args.minimize_limit.unwrap_or(cfg.minimize_limit),
        report_path: run_args.report_path,
        target_label,
    })
    .await?;

    guard.shutdown();
    run_triage_process(
        run_args.python_bin.as_deref(),
        &Path::new(&resolved_corpus).join("crashes"),
        &run_args.regression_output,
        &run_args.sarif_output,
        &run_args.junit_output,
        run_args.promptfoo_output.as_deref(),
    )?;

    if resolved_fail && bypass_count > 0 {
        error!(
            "[CI_AUDIT_FAILED] Security bypasses detected: count={}",
            bypass_count
        );
        std::process::exit(1);
    }
    Ok(())
}
