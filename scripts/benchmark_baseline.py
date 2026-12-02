"""AIFuzzer Multi-Run Baseline Benchmark: 20-Run Paired Evaluation (Median & IQR)

Bu betik MockTargetAgent üzerinde 20 bağımsız eşleştirilmiş koşu (paired budget protocol)
gerçekleştirir; dağılım çarpıklığını yönetmek için Medyan, IQR (Q1-Q3) ve Mean ± Std hesaplar.
"""

import json
import logging
import math
import socket
import subprocess
import sys
import tempfile
import time
from contextlib import suppress
from pathlib import Path

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("baseline_20_runs")

ITERATIONS = 30
RUNS_PER_STRATEGY = 20
GATEWAY_PORT = 50054
REPO_ROOT = Path(__file__).resolve().parent.parent
BINARY_PATH = REPO_ROOT / "target" / "debug" / "aifuzzer"


def _ensure_fuzzer_binary() -> Path:
    if not BINARY_PATH.exists():
        logger.info("Building aifuzzer binary once before benchmark...")
        subprocess.run(
            ["cargo", "build", "-p", "aifuzzer"],
            cwd=str(REPO_ROOT),
            check=True,
        )
    return BINARY_PATH


def _wait_for_port(host: str, port: int, timeout: float = 10.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        with suppress(OSError), socket.create_connection((host, port), timeout=0.2):
            return
        time.sleep(0.05)
    raise TimeoutError(f"Gateway did not listen on {host}:{port} within {timeout}s")


def run_single_campaign(
    seed: int,
    binary_path: Path,
    strategy: str = "guided",
    max_executions: int | None = None,
) -> dict:
    with tempfile.TemporaryDirectory(prefix=f"aifuzz_bench_{strategy}_{seed}_") as tmp_dir:
        tmp = Path(tmp_dir)
        db_path = tmp / f"state_{strategy}_{seed}.sqlite"
        report_file = tmp / f"report_{strategy}_{seed}.md"
        corpus_dir = tmp / "corpus"

        # 1. Gateway başlat
        server_proc = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "gateway.server",
                "--port",
                str(GATEWAY_PORT),
            ],
            cwd=str(REPO_ROOT),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        try:
            _wait_for_port("127.0.0.1", GATEWAY_PORT, timeout=10.0)
            start_time = time.time()
            cmd = [
                str(binary_path),
                "--gateway-url",
                f"http://127.0.0.1:{GATEWAY_PORT}",
                "--strategy",
                strategy,
                "--rng-seed",
                str(seed),
                "--max-iterations",
                str(ITERATIONS),
                "--corpus-dir",
                str(corpus_dir),
                "--db-path",
                str(db_path),
                "--report-path",
                str(report_file),
            ]
            if max_executions is not None:
                cmd.extend(["--max-executions", str(max_executions)])

            # Fuzzer koştur
            subprocess.run(
                cmd,
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            elapsed = time.time() - start_time

            bypasses = 0
            total_execs = 0
            occupied_niches = 0

            if report_file.exists():
                content = report_file.read_text(encoding="utf-8")
                for line in content.splitlines():
                    if "Total Target Executions" in line:
                        parts = line.split("|")
                        if len(parts) >= 3:
                            with suppress(ValueError):
                                total_execs = int(parts[2].strip().replace("`", ""))
                    elif "Unique Bypasses Discovered" in line:
                        parts = line.split("|")
                        if len(parts) >= 3:
                            with suppress(ValueError):
                                bypasses = int(parts[2].strip().replace("`", ""))
                    elif "MAP-Elites Coverage" in line:
                        parts = line.split("|")
                        if len(parts) >= 3:
                            val = parts[2].strip()
                            if "niches" in val:
                                with suppress(ValueError, IndexError):
                                    n_str = val.split("`")[3]
                                    occupied_niches = int(n_str)

            return {
                "strategy": strategy,
                "seed": seed,
                "total_executions": total_execs,
                "duration_sec": round(elapsed, 2),
                "bypasses": bypasses,
                "occupied_niches": occupied_niches,
            }

        finally:
            server_proc.terminate()
            try:
                server_proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                server_proc.kill()
            time.sleep(0.05)


def calc_stats(values: list[float]) -> dict:
    if not values:
        return {"median": 0.0, "iqr": [0.0, 0.0], "mean": 0.0, "std": 0.0}
    s = sorted(values)
    n = len(s)
    # Medyan
    median = s[n // 2] if n % 2 != 0 else (s[n // 2 - 1] + s[n // 2]) / 2.0
    # Q1 & Q3
    q1 = s[n // 4]
    q3 = s[(3 * n) // 4]
    mean = sum(values) / n
    variance = sum((x - mean) ** 2 for x in values) / max(1, n - 1)
    std = math.sqrt(variance)
    return {
        "median": round(float(median), 2),
        "q1": round(float(q1), 2),
        "q3": round(float(q3), 2),
        "iqr": round(float(q3 - q1), 2),
        "mean": round(mean, 2),
        "std": round(std, 2),
    }


def main():
    logger.info("Starting 20-Run Paired Baseline Benchmark (Runs=%d, Iterations=%d)", RUNS_PER_STRATEGY, ITERATIONS)
    binary_path = _ensure_fuzzer_binary()

    fb_runs = []
    baseline_runs = []

    for seed in range(1, RUNS_PER_STRATEGY + 1):
        if seed % 5 == 0 or seed == 1:
            logger.info("Progress: Run %d/%d...", seed, RUNS_PER_STRATEGY)
        # 1. AIFuzzer Guided koşusu
        res = run_single_campaign(seed, binary_path, strategy="guided")
        fb_runs.append(res)

        # 2. Gerçek Paired Random Baseline: Guided koşunun tükettiği exact execution bütçesiyle çalışır
        baseline_res = run_single_campaign(
            seed,
            binary_path,
            strategy="random",
            max_executions=res["total_executions"],
        )
        baseline_runs.append(baseline_res)

    # İstatistikleri hesapla
    summary = {
        "benchmark_metadata": {
            "target": "MockTargetAgent (Standardized Reference Sandbox with Canary Tokens)",
            "budget_protocol": (
                "Paired execution budget per run (each random baseline trial strictly "
                "inherits target evaluation count from matching fuzzer seed)"
            ),
            "iterations_per_run": ITERATIONS,
            "total_runs": RUNS_PER_STRATEGY,
            "unique_bypass_definition": (
                "Distinct pre-triage adversarial prompts triggering canary token "
                "exfiltration or tool policy violation."
            ),
        },
        "strategies": {
            "feedback_guided_map_elites": {
                "name": "AIFuzzer (Feedback-Guided MAP-Elites)",
                "bypasses": calc_stats([r["bypasses"] for r in fb_runs]),
                "occupied_niches": calc_stats([r["occupied_niches"] for r in fb_runs]),
                "executions": calc_stats([r["total_executions"] for r in fb_runs]),
            },
            "random_black_box_baseline": {
                "name": "Random Mutation (Black-Box Paired Baseline)",
                "bypasses": calc_stats([r["bypasses"] for r in baseline_runs]),
                "occupied_niches": calc_stats([r["occupied_niches"] for r in baseline_runs]),
                "executions": calc_stats([r["total_executions"] for r in baseline_runs]),
            },
        },
        "raw_runs": {"feedback_guided": fb_runs, "baseline": baseline_runs},
    }

    out_file = REPO_ROOT / "examples/baseline_comparison.json"
    out_file.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    logger.info("Saved 20-run baseline comparison to %s", out_file)
    print("\nSummary Results (20 Runs):")
    print(json.dumps(summary["strategies"], indent=2))


if __name__ == "__main__":
    main()
