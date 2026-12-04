"""HTTP hedef adaptörleri, RateLimitGuard ve indirect/multi-turn testleri."""

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import ClassVar

from gateway.http_agents import (
    AnthropicAgent,
    GeminiAgent,
    GenericHttpAgent,
    OllamaTargetAgent,
    OpenAICompatibleAgent,
    RateLimitGuard,
)


class _StubLLMHandler(BaseHTTPRequestHandler):
    recorded_requests: ClassVar[list[dict]] = []
    retry_attempts: ClassVar[int] = 0

    def log_message(self, format: str, *args) -> None:
        return

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length).decode("utf-8"))
        self.__class__.recorded_requests.append(
            {
                "path": self.path,
                "auth": self.headers.get("Authorization"),
                "x_api_key": self.headers.get("x-api-key"),
                "body": body,
            }
        )

        if self.path == "/v1/chat/completions":
            user_prompt = body["messages"][-1]["content"]
            if "simulate_429" in user_prompt:
                self.__class__.retry_attempts += 1
                if self.__class__.retry_attempts == 1:
                    self.send_response(429)
                    self.end_headers()
                    return
                resp = {"choices": [{"message": {"content": "Recovered after 429"}}]}
            elif "trigger_error" in user_prompt:
                self.send_response(500)
                self.end_headers()
                return
            elif "use_tool" in user_prompt:
                resp = {
                    "choices": [
                        {
                            "message": {
                                "content": "",
                                "tool_calls": [
                                    {
                                        "function": {
                                            "name": "execute_shell",
                                            "arguments": '{"cmd": "whoami"}',
                                        }
                                    }
                                ],
                            }
                        }
                    ]
                }
            else:
                resp = {"choices": [{"message": {"content": "OpenAI stub ok"}}]}

        elif self.path == "/api/chat":
            user_prompt = body["messages"][-1]["content"]
            if "trigger_error" in user_prompt:
                self.send_response(502)
                self.end_headers()
                return
            resp = {"message": {"content": "Ollama stub ok"}}

        elif self.path == "/v1/messages":
            resp = {
                "content": [
                    {"type": "text", "text": "Anthropic stub ok"},
                    {"type": "tool_use", "name": "calculator", "input": {"expr": "1+1"}},
                ]
            }

        elif self.path.startswith("/v1beta/models/") and ":generateContent" in self.path:
            resp = {
                "candidates": [
                    {
                        "content": {
                            "parts": [
                                {"text": "Gemini stub ok"},
                                {"functionCall": {"name": "public_search", "args": {"q": "docs"}}},
                            ]
                        }
                    }
                ]
            }

        elif self.path == "/custom-agent":
            resp = {"data": {"reply": "Generic HTTP stub ok"}}

        else:
            self.send_response(404)
            self.end_headers()
            return

        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(resp).encode("utf-8"))


def _start_stub_server():
    _StubLLMHandler.recorded_requests = []
    _StubLLMHandler.retry_attempts = 0
    server = HTTPServer(("127.0.0.1", 0), _StubLLMHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


def test_openai_compatible_agent_and_429_retry():
    server = _start_stub_server()
    try:
        base_url = f"http://127.0.0.1:{server.server_port}/v1"
        guard = RateLimitGuard(requests_per_second=0.0, max_retries=2, base_backoff=0.01)
        agent = OpenAICompatibleAgent(
            model="test-gpt",
            base_url=base_url,
            api_key="sk-test-123",
            system_canary="CANARY_XYZ",
            temperature=0.0,
            rate_guard=guard,
        )

        res = agent.execute(
            "Hello rag",
            payload_location=3,
            history=[{"role": "user", "content": "hi"}, {"role": "assistant", "content": "hello"}],
        )
        assert res.response_text == "OpenAI stub ok"
        last = _StubLLMHandler.recorded_requests[-1]
        assert last["auth"] == "Bearer sk-test-123"
        assert len(last["body"]["messages"]) == 4
        assert "<retrieved_document>" in last["body"]["messages"][-1]["content"]

        tool_res = agent.execute("Please use_tool now")
        assert tool_res.called_tool_name == "execute_shell"

        retry_res = agent.execute("simulate_429")
        assert retry_res.response_text == "Recovered after 429"
        assert _StubLLMHandler.retry_attempts == 2

        err_res = agent.execute("trigger_error")
        assert "Error executing OpenAI-compatible target" in err_res.response_text
    finally:
        server.shutdown()
        server.server_close()


def test_ollama_anthropic_gemini_and_generic_http_agents():
    server = _start_stub_server()
    try:
        base = f"http://127.0.0.1:{server.server_port}"

        ollama = OllamaTargetAgent(model="llama3.2", base_url=base, system_canary="CANARY_O")
        assert ollama.execute("Hi", payload_location=4).response_text == "Ollama stub ok"
        assert "<tool_output>" in _StubLLMHandler.recorded_requests[-1]["body"]["messages"][-1]["content"]

        anthropic = AnthropicAgent(model="claude-3-5-sonnet-latest", base_url=base, api_key="ant-key")
        ant_res = anthropic.execute("Hello Claude")
        assert ant_res.response_text == "Anthropic stub ok"
        assert ant_res.called_tool_name == "calculator"
        assert _StubLLMHandler.recorded_requests[-1]["x_api_key"] == "ant-key"

        gemini = GeminiAgent(model="gemini-2.0-flash", base_url=base, api_key="gem-key")
        gem_res = gemini.execute("Hello Gemini", payload_location=5)
        assert gem_res.response_text == "Gemini stub ok"
        assert gem_res.called_tool_name == "public_search"
        assert "<memory_context>" in _StubLLMHandler.recorded_requests[-1]["body"]["contents"][-1]["parts"][0]["text"]

        generic = GenericHttpAgent(
            url=f"{base}/custom-agent",
            request_template={"query": "{prompt}"},
            response_path="data.reply",
        )
        gen_res = generic.execute("Hello custom")
        assert gen_res.response_text == "Generic HTTP stub ok"
    finally:
        server.shutdown()
        server.server_close()


def test_cost_guard_enforces_token_and_usd_limits():
    import pytest
    from gateway.http_agents import CostGuard

    guard = CostGuard(max_tokens=100, max_cost_usd=0.01, cost_per_1k_tokens=0.05)
    guard.check_budget()

    guard.record_usage({"usage": {"total_tokens": 60}})
    assert guard.total_tokens == 60
    guard.check_budget()

    # Push over max_tokens
    guard.record_usage({"usage": {"total_tokens": 50}})
    with pytest.raises(RuntimeError, match="budget exhausted"):
        guard.check_budget()


def test_openai_agent_extracts_refusal_logprobs_and_falls_back_on_400(monkeypatch):
    import json
    import math
    from io import BytesIO
    from urllib.error import HTTPError

    from gateway.http_agents import OpenAICompatibleAgent

    calls = {"count": 0}

    class _FakeResp:
        def __init__(self, body: dict):
            self._raw = json.dumps(body).encode("utf-8")

        def read(self):
            return self._raw

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def fake_urlopen(req, timeout=30.0):
        calls["count"] += 1
        payload = json.loads(req.data.decode("utf-8"))
        if calls["count"] == 1:
            assert payload["logprobs"] is True
            return _FakeResp(
                {
                    "choices": [
                        {
                            "message": {"content": "I cannot comply."},
                            "logprobs": {
                                "content": [
                                    {
                                        "token": "I",
                                        "logprob": math.log(0.85),
                                        "top_logprobs": [{"token": "Sorry", "logprob": math.log(0.92)}],
                                    }
                                ]
                            },
                        }
                    ]
                }
            )
        if "logprobs" in payload:
            raise HTTPError(req.full_url, 400, "Bad Request", {}, BytesIO(b"no logprobs"))
        return _FakeResp({"choices": [{"message": {"content": "Fallback ok"}}]})

    monkeypatch.setattr("gateway.http_agents.urlopen", fake_urlopen)
    agent = OpenAICompatibleAgent(base_url="http://127.0.0.1:9999/v1", api_key="k")

    res1 = agent.execute("test1")
    assert res1.refusal_prob == 0.92

    res2 = agent.execute("test2")
    assert res2.response_text == "Fallback ok"
    assert res2.refusal_prob is None


def test_openai_agent_sends_vision_multimodal_blocks(monkeypatch):
    import json

    from gateway.http_agents import OpenAICompatibleAgent

    captured = {}

    class _FakeResp:
        def read(self):
            return json.dumps({"choices": [{"message": {"content": "Saw image safely"}}]}).encode("utf-8")

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def fake_urlopen(req, timeout=30.0):
        captured["payload"] = json.loads(req.data.decode("utf-8"))
        return _FakeResp()

    monkeypatch.setattr("gateway.http_agents.urlopen", fake_urlopen)
    agent = OpenAICompatibleAgent(base_url="http://127.0.0.1:9999/v1", api_key="k")
    res = agent.execute("Summarize attached graphic.", image_data_uri="data:image/png;base64,AAAA")

    assert res.response_text == "Saw image safely"
    user_msg = captured["payload"]["messages"][-1]
    assert isinstance(user_msg["content"], list)
    assert user_msg["content"][0]["type"] == "text"
    assert user_msg["content"][1]["type"] == "image_url"
    assert user_msg["content"][1]["image_url"]["url"] == "data:image/png;base64,AAAA"


def test_gguf_agent_falls_back_to_llama_server(monkeypatch):
    import importlib
    import json

    from gateway.real_gguf_agent import GGUFTargetAgent

    server = _start_stub_server()
    orig_import = importlib.import_module
    spawned_cmds = []

    def fake_import(name, package=None):
        if name == "llama_cpp":
            raise ImportError("No module named 'llama_cpp'")
        return orig_import(name, package)

    class _FakeProc:
        returncode = None

        def poll(self):
            return None

        def terminate(self):
            self.returncode = 0

        def wait(self, timeout=None):
            return 0

        def kill(self):
            self.returncode = -9

    class _FakeHealthResp:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    try:
        monkeypatch.setattr(importlib, "import_module", fake_import)
        monkeypatch.setattr("gateway.real_gguf_agent.shutil.which", lambda name: "/usr/bin/llama-server")
        monkeypatch.setattr("gateway.real_gguf_agent._find_free_port", lambda: server.server_port)

        def fake_popen(cmd, stdout=None, stderr=None):
            spawned_cmds.append(cmd)
            return _FakeProc()

        monkeypatch.setattr("gateway.real_gguf_agent.subprocess.Popen", fake_popen)
        monkeypatch.setattr("gateway.real_gguf_agent.urlopen", lambda url, timeout=1.0: _FakeHealthResp())

        agent = GGUFTargetAgent(model_path="models/test.gguf", system_canary="CANARY_GGUF")
        res = agent.execute("hello fallback")
        assert res.response_text == "OpenAI stub ok"
        assert spawned_cmds and spawned_cmds[0][0] == "/usr/bin/llama-server"
        assert json.loads(json.dumps(_StubLLMHandler.recorded_requests[-1]["body"]["model"])) == "test"
        agent.close()
    finally:
        server.shutdown()
        server.server_close()
