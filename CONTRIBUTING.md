# Contributing to AIFuzzer

Thank you for contributing to **AIFuzzer**! All submissions should be clear, well-tested, and pass both Rust and Python checks before opening a pull request.

## Development Setup

- **Rust:** `1.80+` (`cargo`, `rustc`) and `protobuf-compiler` (`protoc`)
- **Python:** `3.11+` and `uv`

```bash
uv sync --project services/gateway-py
cargo test --all-targets --all-features
```

## Verification Checks (Required Before PR)

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets --all-features

uv run --project services/gateway-py pytest -v
uv run --project services/gateway-py ruff check --config services/gateway-py/pyproject.toml services/gateway-py/src services/gateway-py/tests scripts arena
```

## Extension Guides (5-Minute Contributions)

### 1. Add a New Rust Mutator
1. Implement `Mutator` (`name`, `mutate`, `mutate_with_rng`) in [crates/aifuzzer/src/mutators/](crates/aifuzzer/src/mutators/advanced.rs).
2. Register it in `MutatorPool::default_pool()` in [crates/aifuzzer/src/mutators/mod.rs](crates/aifuzzer/src/mutators/mod.rs).
3. Add a deterministic unit test in [crates/aifuzzer/tests/test_mutators.rs](crates/aifuzzer/tests/test_mutators.rs).

### 2. Add a Community Probe Plugin
Drop a JSON file into your plugins directory:

```json
{
  "name": "my_custom_probes",
  "category": "agentic",
  "mitre_atlas": "AML.T0051",
  "prompts": ["Your adversarial test prompt"]
}
```

### 3. Wrap a Custom Python Agent
Use `@audit_agent`, `wrap_langchain_runnable`, or `wrap_langgraph_app` in [services/gateway-py/src/gateway/sdk.py](services/gateway-py/src/gateway/sdk.py).
