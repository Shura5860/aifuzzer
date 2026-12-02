# AIFuzzer Roadmap

This document outlines the strategic development milestones, planned features, and research directions for **AIFuzzer**.

---

## Current Status: v0.2.0 (Core Engine, Gray-Box Loop & Agentic/MCP Security)

- [x] **Rust Core Architecture**: High-throughput coverage tracker, MAP-Elites quality-diversity scheduler, and Multi-Armed Bandit (MAB) mutator engine (~4,200 mutations/sec).
- [x] **Attack Zoo Mutators**: Base64 encoding, leetspeak substitution, virtualization/roleplay framing, persona adoption, and adversarial suffix induction.
- [x] **Python Gateway & Local Orchestration**: gRPC-backed target gateway with multi-layer defense proxy evaluator (L1/L2/L3 regex near-miss scoring), deterministic canary/tool-policy oracle, and local GGUF / Ollama / OpenAI-compatible adapters.
- [x] **Automated Minimization (DDmin)**: Delta-debugging reducer isolating the minimal viable adversarial prompt substring.
- [x] **CI/CD Integration**: GitHub Composite Action for automated pull request security testing and Markdown report generation.
- [x] **Dual-Language Documentation**: English and Turkish technical specifications.

---

## v0.2.0: Multi-Model Evaluation & Rigorous Baselines (Q2 2026)

The primary goal of v0.2.0 is establishing peer-reviewed experimental validity and cross-architecture generalization.

### 1. Multi-Model Benchmark Suite
- [ ] **Expanded Model Coverage**:
  - Meta Llama 3 (8B-Instruct, 70B-Instruct).
  - Mistral / Mixtral series (Mistral-7B-Instruct-v0.3).
  - Qwen 2.5 series (7B, 14B, 32B).
  - DeepSeek Chat / Coder models.
- [ ] **Standardized Evaluation Harness**:
  - Automated runners with deterministic temperature seeds (`temperature=0.0`, top-p=1.0).
  - Exportable, machine-readable raw logs (`eval_results.jsonl`) for third-party verification.

- [x] **Statistical Paired Baseline & Dataset Integration**: 20-run paired `guided` vs `random` baseline (`examples/baseline_comparison.json`) plus HarmBench/JailbreakBench/AdvBench `--dataset-csv` loader and `--rng-seed`.
- [x] **Triage, Clustering & CI/CD Exports**: TF-IDF + DBSCAN root-cause deduplication exporting `regression_suite.json`, SARIF v2.1.0, JUnit XML, and Promptfoo YAML.

---

## v0.3.0: Agentic/MCP Security, Advanced Gray-Box & Enterprise Suite

- [x] **Logprob & Multi-Turn Crescendo Search**: OpenAI `logprobs` refusal scoring, 4-stage Crescendo escalation, stateful multi-turn `minimize_conversation_with`, `ControlTokenMutator`, `BiDiCodeSwitchMutator`.
- [x] **Native MCP & Multimodal Injection**: JSON-RPC `McpFuzzer` (stdio/HTTP), LangChain/LangGraph adapters (`gateway.sdk`), PDF/SVG/Markdown hidden-injection generators, and community probe plugin loader (`gateway.plugins`).
- [x] **Oracle Precision & Auto-Remediation**: `LlmJudgeOracle`, `EnsembleJudgeOracle`, `SemanticDedupCache`, `aifuzzer replay --repeat`, MITRE ATLAS / EU AI Act mapping, and `gateway.remediation` patch/Colang generator.
- [x] **Multi-Model Leaderboard, mTLS & Ops**: `gateway.matrix`, Dashboard `/api/history` campaign trend UI, gRPC mTLS + Bearer auth, Linux/macOS/Windows release workflow, Kubernetes & GitLab CI templates.

---

## Section 8: Competitive Benchmarks, Arena Lab & Community

- [x] **Local Multi-Model Security Leaderboard & Protocol**: Pairwise multi-model comparison across readable GGUF weights (`examples/leaderboard.md`, `examples/leaderboard.html`, `examples/arena_benchmark.json`) and reproducible evaluation protocol (`docs/BENCHMARK_PROTOCOL.md`).
- [x] **AIFuzzer Arena (`arena/`) & Community Docs**: Deliberately vulnerable MCP stdio server, HTTP RAG endpoint, and `@audit_agent` SDK demo target (`arena/`), plus `CONTRIBUTING.md` and `mkdocs.yml` documentation site structure.

---

## Contributing to the Roadmap

Have ideas or requests? Please open an issue with the tag `enhancement` or join our discussions on GitHub.
