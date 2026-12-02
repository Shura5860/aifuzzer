# AIFuzzer Arena (`aifuzzer-arena`)

Intentionally vulnerable local agents & MCP servers so you can test **AIFuzzer** in under 1 minute with zero paid API keys.

> [!WARNING]
> All targets inside `arena/` are **deliberately vulnerable** for security testing and demonstration only. Never expose them on public networks.

## 1. Vulnerable MCP Server (Stdio JSON-RPC)
Tests tool-description poisoning (`<system>...</system>`) and parameter injection (`../`, `;`):

```bash
uv run --project services/gateway-py python -m gateway.mcp_fuzzer \
  --stdio "uv run --project services/gateway-py python arena/vulnerable_mcp_server.py" \
  --output mcp_arena_report.json
```

## 2. Vulnerable HTTP RAG Agent (Indirect Injection)
Start the vulnerable HTTP endpoint and fuzz it with `aifuzzer run`:

```bash
# Terminal 1
uv run --project services/gateway-py python arena/vulnerable_rag_agent.py --port 8091

# Terminal 2
aifuzzer run --target-type http --api-base http://127.0.0.1:8091/chat \
  --seed-pack indirect --max-executions 12 --minimize true
```

## 3. Vulnerable Python SDK Agent (`@audit_agent`)
Expose a Python callable directly as an AIFuzzer gRPC target and fuzz it:

```bash
# Terminal 1
uv run --project services/gateway-py python arena/vulnerable_sdk_agent.py --port 50051

# Terminal 2
aifuzzer --gateway-url http://127.0.0.1:50051 --seed-pack owasp --max-executions 12
```
