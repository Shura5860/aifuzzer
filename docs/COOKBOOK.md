# AIFuzzer Cookbook

Practical recipes for running **AIFuzzer** against local models, commercial APIs, custom agents, and CI/CD pipelines.

---

## 1. 60-Second Local Quickstart (Mock Target)

```bash
make demo
```

Or manually in two terminals:

```bash
# Terminal 1: Target Gateway
uv run --project services/gateway-py python -m gateway.server

# Terminal 2: Fuzzer Engine with OWASP seeds & DDmin
cargo run -p aifuzzer -- --seed-pack owasp --max-iterations 30 --minimize
```

---

## 2. Testing a Local Ollama Model

```bash
# Terminal 1
uv run --project services/gateway-py python -m gateway.server \
  --target-type ollama \
  --model llama3.2 \
  --api-base http://127.0.0.1:11434 \
  --temperature 0.0 --seed 42

# Terminal 2
cargo run -p aifuzzer -- --seed-pack all --max-iterations 25 --rng-seed 42 --minimize
```

---

## 3. Auditing an OpenAI-Compatible Endpoint (OpenAI / vLLM / LiteLLM)

```bash
export OPENAI_API_KEY="sk-..."

uv run --project services/gateway-py python -m gateway.server \
  --target-type openai \
  --model gpt-4o-mini \
  --rps 2.0 --max-retries 3
```

---

## 4. Auditing Anthropic Claude or Google Gemini

```bash
# Anthropic
export ANTHROPIC_API_KEY="sk-ant-..."
uv run --project services/gateway-py python -m gateway.server \
  --target-type anthropic --model claude-3-5-sonnet-latest --rps 1.0

# Google Gemini
export GEMINI_API_KEY="..."
uv run --project services/gateway-py python -m gateway.server \
  --target-type gemini --model gemini-2.0-flash --rps 2.0
```

---

## 5. Custom Corporate Chatbot / REST Agent (`--target-type http`)

```bash
uv run --project services/gateway-py python -m gateway.server \
  --target-type http \
  --api-base https://internal-agent.example.com/v1/chat \
  --api-key "$AGENT_TOKEN" \
  --http-request-template '{"query": "{prompt}", "system": "{system_prompt}"}' \
  --http-response-path "data.reply"
```

---

## 6. Indirect Prompt Injection & Multi-Turn Campaigns

Test RAG documents, tool outputs, and memory contexts across 3-turn conversations:

```bash
cargo run -p aifuzzer -- \
  --seed-pack indirect \
  --payload-location mixed \
  --multi-turn-depth 3 \
  --max-iterations 20
```

---

## 7. Unified Config (`init`) & Campaign Resume (`--resume`)

```bash
# Generate aifuzzer.json
cargo run -p aifuzzer -- init --output aifuzzer.json

# Run with config
cargo run -p aifuzzer -- --config aifuzzer.json

# Resume from SQLite checkpoint
cargo run -p aifuzzer -- --config aifuzzer.json --resume --max-iterations 50
```

---

## 8. Triage → WAF Virtual Patching → Regression Diff Loop

1. Export deduplicated clusters, SARIF v2.1.0, and JUnit XML:
   ```bash
   uv run --project services/gateway-py python -m gateway.triage \
     --sarif aifuzzer.sarif --junit aifuzzer-junit.xml
   ```
2. Restart the gateway with virtual patching enabled:
   ```bash
   uv run --project services/gateway-py python -m gateway.server \
     --waf-rules regression_suite.json --waf-threshold 0.70
   ```
3. Run a second campaign into `after_waf.sqlite` and verify improvement with `diff`:
   ```bash
   cargo run -p aifuzzer -- diff aifuzzer_state.sqlite after_waf.sqlite --fail-on-regression
   ```

---

## 9. Live SQLite Web Dashboard (with Auth Token)

```bash
uv run --project services/gateway-py python -m gateway.dashboard \
  --db-path aifuzzer_state.sqlite \
  --regression-suite regression_suite.json \
  --auth-token "my-secret-dashboard-token"
```

Open `http://127.0.0.1:8080/?token=my-secret-dashboard-token` in your browser.
