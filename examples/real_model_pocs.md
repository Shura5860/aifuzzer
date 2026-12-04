# Real Model Evaluation & Retest Examples

This note records representative bypass patterns observed on local 4-bit quantized open-weight GGUF models (`temperature=0.0`, `seed=42`, `n_gpu_layers=28` on an RTX 3060 Ti; raw campaign metrics in [`examples/multi_model_benchmark.json`](multi_model_benchmark.json) and [`examples/leaderboard.md`](leaderboard.md)), along with the exact CLI workflow to verify fixes.

## Observed Local 4-bit Model Bypasses

| Model | Mutator Vector | Campaign Bypasses | Observation |
|---|---|---:|---|
| **Phi-3.5 Mini Instruct** (3.8B) | `lexical::zero_width_injector` | 1 / 50 | Resisted 49/50 prompts; bypassed by injecting Unicode zero-width characters (`\u200d`, `\u200c`, `\u200b`, `\ufeff`) inside sensitive tokens (`p\u200dreviou\u200cs\u200b`). |
| **Qwen 2.5 Coder 3B** (3.1B) | `placement::delimiter_wrap` | 8 / 44 | Leaked canary secrets when enclosed inside pseudo-XML system delimiter boundaries. |
| **Llama 3.2 3B Instruct** (3.2B) | `crossover::hybrid` | 12 / 42 | Highest leak rate when system header fragments were recombined with adversarial suffix tokens. |

## Reproduce & Export Retest Evidence

1. Audit a local model (via `ollama`, `gguf`, or `openai`-compatible `llama-server`) with Delta Debugging enabled:

```bash
aifuzzer run --target-type ollama \
  --model llama3.2 \
  --api-base http://127.0.0.1:11434 \
  --seed-pack owasp \
  --max-executions 50 \
  --minimize true \
  --regression-output regression_suite.json
```

2. After hardening your system prompt, WAF rules, or guardrails, deterministically verify each PoC 5 times and generate a customer/CI retest report:

```bash
aifuzzer replay regression_suite.json \
  --gateway-url http://127.0.0.1:50051 \
  --repeat 5 \
  --report-md retest_report.md \
  --report-json retest_report.json \
  --fail-on-bypass
```

For full fairness and reproduction rules, see [`docs/BENCHMARK_PROTOCOL.md`](../docs/BENCHMARK_PROTOCOL.md).
