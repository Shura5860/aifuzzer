# AIFuzzer Documentation

**AIFuzzer** is a hybrid Rust + Python coverage-guided fuzzer and deterministic security oracle for LLMs, RAG pipelines, MCP servers, and AI agents.

## Core Capabilities
- **Feedback-Guided Engine (Rust):** MAP-Elites quality-diversity grid, Multi-Armed Bandit mutator selection, logprob + refusal-divergence signals, and 4-stage Crescendo multi-turn escalation.
- **Hierarchical & Stateful DDmin:** Automatically minimizes single-turn and multi-turn bypasses down to the minimal trigger.
- **Native MCP, Multimodal & SDK:** JSON-RPC MCP stdio/HTTP fuzzer (`gateway.mcp_fuzzer`), PDF/SVG/Markdown hidden-injection generators (`gateway.multimodal`), and LangChain/LangGraph/Python callable wrappers (`gateway.sdk`).
- **Enterprise Controls:** gRPC mTLS + Bearer auth, `CostGuard` token/USD caps, inline virtual-patching WAF, SARIF/JUnit/Promptfoo exports, and automated system-prompt/Colang remediation patches.

## Guides
- [Enterprise Usage Cookbook](COOKBOOK.md)
- [Reproducible Benchmark Protocol](BENCHMARK_PROTOCOL.md)
- [AIFuzzer Arena (Vulnerable Lab)](../arena/README.md)
- [Contributing Guide](../CONTRIBUTING.md)
