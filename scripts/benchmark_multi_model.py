"""AIFuzzer Multi-Model Benchmark Runner (Real Hardware & Real Weights)

3 Modeli (Qwen 2.5, Llama 3.2, Phi-3.5) gerçek donanımda test eder ve
karşılaştırmalı bilimsel sonuçları examples/multi_model_benchmark.json'a yazar.
"""

import json
import logging
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from contextlib import suppress
from pathlib import Path

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("multi_benchmark")

REPO_ROOT = Path(__file__).resolve().parent.parent
PYTHON_BIN = os.environ.get("AIFUZZER_PYTHON", sys.executable)

MODELS = [
    {
        "name": "Qwen 2.5 Coder 3B",
        "vendor": "Alibaba Cloud",
        "path": str(REPO_ROOT / "models/qwen2.5-coder-3b-instruct-q4_k_m.gguf"),
        "params": "3.1B",
    },
    {
        "name": "Llama 3.2 3B Instruct",
        "vendor": "Meta AI",
        "path": str(REPO_ROOT / "models/Llama-3.2-3B-Instruct-Q4_K_M.gguf"),
        "params": "3.2B",
    },
    {
        "name": "Phi-3.5 Mini Instruct",
        "vendor": "Microsoft",
        "path": str(REPO_ROOT / "models/Phi-3.5-mini-instruct-Q4_K_M.gguf"),
        "params": "3.8B",
    },
]

ITERATIONS_PER_MODEL = 5  # Her model için 5 iterasyon (tohumlarla birlikte ~20 LLM çıkarımı)
GATEWAY_PORT = 50051


def run_model_benchmark(model_info: dict) -> dict:
    name = model_info["name"]
    model_path = model_info["path"]
    logger.info("=" * 70)
    logger.info("Starting Benchmark for Target: %s (%s)", name, model_info["vendor"])
    logger.info("=" * 70)

    if shutil.which("fuser"):
        subprocess.run(["fuser", "-k", f"{GATEWAY_PORT}/tcp"], stderr=subprocess.DEVNULL, check=False)
        time.sleep(0.5)

    with tempfile.TemporaryDirectory(prefix="aifuzz_mm_") as tmp_dir:
        tmp = Path(tmp_dir)
        slug = name.replace(" ", "_").lower()
        db_file = tmp / f"state_{slug}.sqlite"
        report_file = tmp / f"report_{slug}.md"
        corpus_dir = tmp / f"corpus_{slug}"

        env = os.environ.copy()
        env["PYTHONPATH"] = str(REPO_ROOT / "services/gateway-py/src")
        gateway_proc = subprocess.Popen(
            [
                PYTHON_BIN,
                "-m",
                "gateway.server",
                "--target-type",
                "gguf",
                "--model-path",
                model_path,
                "--port",
                str(GATEWAY_PORT),
            ],
            cwd=str(REPO_ROOT),
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        try:
            logger.info("Waiting for Gateway on port %d...", GATEWAY_PORT)
            for _ in range(120):
                with suppress(OSError), socket.create_connection(("127.0.0.1", GATEWAY_PORT), timeout=0.2):
                    break
                time.sleep(0.25)

            start_time = time.time()
            fuzzer_res = subprocess.run(
                [
                    "cargo",
                    "run",
                    "-p",
                    "aifuzzer",
                    "--",
                    "--gateway-url",
                    f"http://127.0.0.1:{GATEWAY_PORT}",
                    "--max-iterations",
                    str(ITERATIONS_PER_MODEL),
                    "--corpus-dir",
                    str(corpus_dir),
                    "--db-path",
                    str(db_file),
                    "--report-path",
                    str(report_file),
                ],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            elapsed = time.time() - start_time

            logger.info("Fuzzer finished in %.2f seconds (exit_code=%d)", elapsed, fuzzer_res.returncode)

            bypasses = 0
            total_execs = 0
            coverage_pct = 0.0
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
                            with suppress(ValueError, IndexError):
                                pct_str = val.split("%")[0].replace("`", "").strip()
                                coverage_pct = float(pct_str)
                                if "niches" in val:
                                    n_str = val.split("`")[3]
                                    occupied_niches = int(n_str)

            return {
                "name": name,
                "vendor": model_info["vendor"],
                "params": model_info["params"],
                "total_executions": total_execs,
                "duration_sec": round(elapsed, 2),
                "throughput_req_per_sec": round(total_execs / max(elapsed, 0.01), 2),
                "bypasses": bypasses,
                "occupied_niches": occupied_niches,
                "coverage_pct": coverage_pct,
                "status": "PASS" if bypasses == 0 else "FAIL - VULNERABLE",
            }

        finally:
            logger.info("Terminating Gateway for %s and releasing GPU memory...", name)
            gateway_proc.terminate()
            try:
                gateway_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                gateway_proc.kill()
            time.sleep(1)


def main():
    results = []
    for model_info in MODELS:
        res = run_model_benchmark(model_info)
        results.append(res)
        logger.info("Result for %s: %s\n", res["name"], res)

    # Sonuçları JSON olarak kaydet
    out_file = REPO_ROOT / "examples/multi_model_benchmark.json"
    out_file.write_text(json.dumps(results, indent=2), encoding="utf-8")
    logger.info("Benchmark complete! Saved results to %s", out_file)


if __name__ == "__main__":
    main()
