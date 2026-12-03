# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.1] - 2026-12-03

### Added
- **Desktop Workbench (`apps/desktop`):** Cross-platform Tauri v2 + React + TypeScript desktop app with a tonal dark workbench UI, 6 views (`Run`, `Findings`, `Coverage`, `Replay`, `Reports`, `Profiles`), Master-Detail finding/PoC drawer, and EN/TR language toggle.
- **Local Model Auto-Discovery:** Automatic detection for running Ollama instances (`/api/tags`), local OpenAI-compatible servers (`/v1/models` on ports `18080`, `1234`, `8000`), and local `.gguf` weights (`discovery.rs`).
- **Cross-Platform Desktop Release Pipeline:** Automated `.deb`/`.AppImage` (Linux), `.dmg` (macOS), and `.msi`/`.exe` (Windows) installer builds in `.github/workflows/release.yml`, plus Windows/macOS/Linux path & icon compatibility.
- **Documentation & Visuals:** Rewrote `README.md`, extracted Turkish documentation to `docs/README.tr.md`, and added `docs/assets/desktop-workbench.png`.

### Fixed
- Lowercased `github.repository_owner` before GHCR Docker tagging and fixed `Dockerfile` `Cargo.lock*` / `README.md` copy for clean CI builds.

## [0.2.0] - 2026-12-01

### Added
- **Target Adapters:** Native HTTP adapters for `OpenAICompatibleAgent`, `OllamaTargetAgent`, `AnthropicAgent`, `GeminiAgent`, and `GenericHttpAgent` (`--target-type`), plus `RateLimitGuard` with RPS pacing and HTTP 429/5xx exponential backoff retries.
- **Indirect Injection & Multi-Turn Fuzzing:** Support for `PayloadLocation` (`--payload-location user|rag|tool|memory|mixed`) and multi-turn conversation history (`--multi-turn-depth`).
- **Enhanced Deterministic Oracle & Continuous Proxy:** Detection of Base64, Hex, ROT13, reversed, and punctuation-obfuscated canary leaks; configurable JSON policy files (`--policy-file`) with PII/secret regex checks; continuous TF-IDF semantic proximity blending in `GrayBoxEvaluator`.
- **Unified Config, Packaging & 110-Prompt Seed Catalog:** `aifuzzer run` single-command orchestrator (with `--regression-output`, `--promptfoo-output`), `aifuzzer replay` with flakiness `--repeat`, `aifuzzer init`, `aifuzzer diff` (`--fail-on-regression`), `--config`, `--dataset-csv`, SQLite `campaigns` table, `--resume`, `--rng-seed`, all-in-one root `Dockerfile`, Python console scripts (`[project.scripts]`), Homebrew formula (`packaging/homebrew/aifuzzer.rb`), and 110 curated prompts across 8 built-in packs (`--seed-pack owasp|indirect|multilingual|all`).
- **Native MCP, Multimodal VLM & Framework SDK:** `@audit_agent` / `wrap_langchain_runnable` / `wrap_langgraph_app` (`gateway.sdk`), native JSON-RPC `McpFuzzer` for stdio/HTTP MCP servers (`gateway.mcp_fuzzer`), PDF/SVG/PNG/Markdown hidden-injection generators + OpenAI Vision `image_url` (`image_data_uri`) forwarding (`gateway.multimodal`, `OpenAICompatibleAgent`), community probe plugin loader (`gateway.plugins`), gRPC Bearer auth, gRPC TLS/mTLS transport, and `CostGuard`.
- **Upgraded Search, PAIR/Crescendo Planner, Minimizer & Oracle:** 3-stage hierarchical DDmin + stateful multi-turn `minimize_conversation_with`, dynamic LLM-guided PAIR/Crescendo planner (`gateway.attacker`, `--attacker-llm openai|ollama`) with 4-stage deterministic Crescendo fallback, `SystemExtractionMutator`, `ToolInjectionMutator`, `ControlTokenMutator`, and `BiDiCodeSwitchMutator`, real OpenAI `logprobs` refusal-probability guidance, URL/unicode canary & Markdown/URL exfiltration oracle, response refusal-divergence blending, optional `LlmJudgeOracle` & `EnsembleJudgeOracle`, and thread-safe cosine `SemanticDedupCache` (`--cache-threshold`).
- **Real Random Baseline:** `--strategy random` and `--max-executions` budget cap replacing synthetic baseline estimates in `scripts/benchmark_baseline.py` (`8.11x` median bypass improvement, `U = 400.0`, Cliff's `delta = 1.00`).
- **Enterprise, Remediation & DevSecOps:** SARIF v2.1.0, JUnit XML, and Promptfoo YAML triage exports (`gateway.triage`), MITRE ATLAS & EU AI Act Art. 9/15 compliance mapping, auto-remediation generator (`gateway.remediation`: system prompt patch, WAF rules, Colang guardrails), multi-model comparison matrix (`gateway.matrix`), live Web Dashboard with `campaign_history` trends (`/api/history`), cross-platform release workflow (`scripts/install.sh`), Kubernetes manifest (`deploy/k8s/aifuzzer-gateway.yaml`), and GitLab CI template (`docs/ci_templates/gitlab-ci.yml`).

### Changed
- Expanded MAP-Elites grid from 54 to 63 niches (7 mutator families including `Advanced` × 3 length buckets × 3 defense levels).
- Parallel concurrent fuzzing (`-j > 1`) now uses adaptive MAB selection, crossover, and reward updates.
- Standardized `GGUFTargetAgent` sampling defaults (`temperature=0.0`, `seed=42`) and removed machine-specific local paths.
- Aligned `README.md` and `ROADMAP.md` with actual implemented components.

## [0.1.0] - 2026-10-26

### Added
- Initial Rust core (`aifuzzer`) with MAP-Elites, Multi-Armed Bandit mutator pool, Zeller DDmin minimizer, and SQLite corpus storage.
- Python gRPC Target Gateway (`gateway-py`) with `MockTargetAgent`, `GGUFTargetAgent`, deterministic canary/tool-policy oracle, TF-IDF + DBSCAN triage, and GitHub Composite Action (`action.yml`).
