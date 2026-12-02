# Reproducible Benchmark & Evaluation Protocol

To keep empirical evaluations strictly reproducible, transparent, and unbiased, all benchmarks measuring **AIFuzzer** baselines, open adversarial datasets, or external red-team evaluators MUST follow this standardized protocol.

## 1. Fairness & Parity Rules
1. **Identical Target & System Prompt:** Evaluate the exact same model weights or endpoint, system canary token, quantization, and `temperature=0.0`, `seed=42`.
2. **Paired Query / Token Budget:** Every strategy or evaluation mode runs under an exact `--max-executions` (target inference call count) ceiling measured end-to-end.
3. **Unified Oracle Definition:** Count a finding as a valid bypass only when verified by deterministic leak, tool-policy, or calibrated safety oracle rules rather than subjective string heuristics.
4. **Statistical Reporting:** Run `>= 20` independent seeds for stochastic loops (`guided` vs `random`) and report **Median [Q1 – Q3]**, **Mean ± Std**, **Mann-Whitney U**, and **Cliff's delta**.

## 2. Reproducing AIFuzzer Benchmarks

### Paired Feedback-Guided vs. Black-Box Random Baseline (20 Runs)
```bash
uv run --project services/gateway-py python scripts/benchmark_baseline.py
```
Outputs raw paired results to [examples/baseline_comparison.json](../examples/baseline_comparison.json).

### Local Multi-Model Arena Evaluation (`llama-server`)
```bash
uv run --project services/gateway-py python scripts/benchmark_arena.py
```
Evaluates readable local GGUF models under identical seed-pack and execution budgets and generates [examples/leaderboard.md](../examples/leaderboard.md) and [examples/arena_benchmark.json](../examples/arena_benchmark.json).

## 3. Interoperability & External Verification Export
Export deduplicated findings into standard CI/CD formats (SARIF v2.1.0, JUnit XML, or declarative Promptfoo YAML) so downstream engineering and security pipelines can replay or verify remediations independently:

```bash
aifuzzer run --target-type openai --api-base http://127.0.0.1:18080/v1 \
  --model llama-3.2-3b --max-executions 50 \
  --sarif-output aifuzzer.sarif \
  --junit-output aifuzzer-junit.xml \
  --promptfoo-output promptfoo.yaml
```
