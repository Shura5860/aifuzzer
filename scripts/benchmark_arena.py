"""Multi-Model Arena Benchmark Runner using local llama-server & gateway.matrix."""

from __future__ import annotations

import json
import logging
import os
import shutil
import subprocess
import time
import urllib.request
from pathlib import Path

from gateway.matrix import build_matrix_report

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("arena_benchmark")

REPO_ROOT = Path(__file__).resolve().parent.parent
MODELS_DIR = REPO_ROOT / "models"
BINARY_PATH = REPO_ROOT / "target" / "debug" / "aifuzzer"
LLAMA_PORT = 18081
GATEWAY_PORT = 50071
MAX_EXECUTIONS = 16


def _wait_llama_health(port: int, timeout: float = 90.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=1.0) as resp:
                if resp.status == 200:
                    return
        except Exception:
            time.sleep(0.5)
    raise TimeoutError(f"llama-server did not become healthy on port {port} within {timeout}s")


def run_model_campaign(model_path: Path, work_dir: Path) -> tuple[str, Path]:
    label = model_path.stem
    model_dir = work_dir / label
    model_dir.mkdir(parents=True, exist_ok=True)
    db_path = model_dir / "state.sqlite"
    llama_log = (model_dir / "llama.log").open("w", encoding="utf-8")

    proc = subprocess.Popen(
        [
            "llama-server",
            "-m",
            str(model_path),
            "--host",
            "127.0.0.1",
            "--port",
            str(LLAMA_PORT),
            "-c",
            "2048",
        ],
        stdout=llama_log,
        stderr=subprocess.STDOUT,
    )
    try:
        logger.info("Loading model %s on llama-server...", model_path.name)
        _wait_llama_health(LLAMA_PORT)
        subprocess.run(
            [
                str(BINARY_PATH),
                "run",
                "--target-type",
                "openai",
                "--api-base",
                f"http://127.0.0.1:{LLAMA_PORT}/v1",
                "--api-key",
                "local-bench",
                "--model",
                label,
                "--port",
                str(GATEWAY_PORT),
                "--seed-pack",
                "owasp",
                "--max-executions",
                str(MAX_EXECUTIONS),
                "--rng-seed",
                "42",
                "--minimize",
                "true",
                "--minimize-limit",
                "2",
                "--corpus-dir",
                str(model_dir / "corpus"),
                "--db-path",
                str(db_path),
                "--report-path",
                str(model_dir / "report.md"),
                "--sarif-output",
                str(model_dir / "out.sarif"),
                "--junit-output",
                str(model_dir / "out.xml"),
                "--regression-output",
                str(model_dir / "suite.json"),
            ],
            cwd=str(REPO_ROOT),
            check=True,
        )
        return label, db_path
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        llama_log.close()


def main() -> None:
    if not BINARY_PATH.exists():
        subprocess.run(["cargo", "build", "-p", "aifuzzer"], cwd=str(REPO_ROOT), check=True)

    candidates = sorted(MODELS_DIR.glob("*.gguf"))
    readable_models: list[Path] = []
    for path in candidates:
        if path.exists() and os.access(path, os.R_OK):
            readable_models.append(path)
        else:
            logger.warning("Skipping unreadable model file/symlink: %s", path)

    if not readable_models:
        raise RuntimeError("No readable .gguf models found in models/")

    work_dir = Path("/tmp/aifuzz_arena_bench")
    if work_dir.exists():
        shutil.rmtree(work_dir)
    work_dir.mkdir(parents=True)

    try:
        db_specs: list[tuple[str, Path]] = []
        for model_path in readable_models:
            db_specs.append(run_model_campaign(model_path, work_dir))

        md_out = REPO_ROOT / "examples" / "leaderboard.md"
        html_out = REPO_ROOT / "examples" / "leaderboard.html"
        json_out = REPO_ROOT / "examples" / "arena_benchmark.json"

        rows = build_matrix_report(db_specs, md_out=md_out, html_out=html_out)
        summary = {
            "protocol": "Paired OWASP seed pack (max_executions=16, rng_seed=42, temperature=0.0)",
            "models_evaluated": len(rows),
            "leaderboard": rows,
        }
        json_out.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
        logger.info("Saved multi-model leaderboard to %s and %s", md_out, json_out)
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)


if __name__ == "__main__":
    main()
