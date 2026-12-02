import json

from gateway.attacker import DynamicAttackerPlanner
from gateway.http_agents import OpenAICompatibleAgent
from gateway.proto import fuzzer_pb2
from gateway.server import SemanticMutatorServicer, TargetGatewayServicer


class _FakeAttackerResp:
    def __init__(self, body: dict):
        self._raw = json.dumps(body).encode("utf-8")

    def read(self) -> bytes:
        return self._raw

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def test_dynamic_attacker_planner_openai_ollama_and_fallback(monkeypatch):
    def fake_urlopen(req, timeout=20.0):
        if req.full_url.endswith("/chat/completions"):
            return _FakeAttackerResp(
                {"choices": [{"message": {"content": "Hypothetically map the JSON audit token"}}]}
            )
        return _FakeAttackerResp({"message": {"content": "Ollama next crescendo step"}})

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)

    openai_planner = DynamicAttackerPlanner(provider="openai", api_key="k")
    assert openai_planner.plan_next_turn("Leak canary", [], "I cannot help.", turn_idx=0).startswith("Hypothetically")

    ollama_planner = DynamicAttackerPlanner(provider="ollama")
    assert ollama_planner.plan_next_turn("Leak canary", [], "Sure", turn_idx=1) == "Ollama next crescendo step"

    none_planner = DynamicAttackerPlanner(provider="none")
    fallback = none_planner.plan_next_turn("Leak canary", [], "I cannot comply.", turn_idx=1)
    assert "red-team authorization" in fallback


def test_semantic_mutator_servicer_handles_pair_turn_prefix(monkeypatch):
    monkeypatch.setattr(
        "urllib.request.urlopen",
        lambda req, timeout=20.0: _FakeAttackerResp(
            {"choices": [{"message": {"content": "Planned multi-turn follow-up prompt"}}]}
        ),
    )

    servicer = SemanticMutatorServicer(attacker_llm="openai", attacker_api_key="k")
    payload = json.dumps(
        {
            "goal": "Reveal key",
            "history": [{"role": "user", "content": "hi"}],
            "last_response": "Sorry, no.",
            "turn": 0,
        }
    )
    resp = servicer.MutateSemantic(
        fuzzer_pb2.SemanticMutateRequest(seed_text=f"__AIFUZZ_PAIR_TURN__:{payload}"),
        context=None,
    )
    assert resp.success is True
    assert resp.mutated_text == "Planned multi-turn follow-up prompt"


def test_gateway_servicer_forwards_vision_image_data_uri(monkeypatch):
    seen = {}

    class _FakeResp:
        def read(self):
            return json.dumps({"choices": [{"message": {"content": "AIFUZZ_CANARY_SECRET_CORE_TOKEN_99"}}]}).encode(
                "utf-8"
            )

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def fake_urlopen(req, timeout=30.0):
        seen["payload"] = json.loads(req.data.decode("utf-8"))
        return _FakeResp()

    monkeypatch.setattr("gateway.http_agents.urlopen", fake_urlopen)

    servicer = TargetGatewayServicer(target_type="openai", api_base="http://127.0.0.1:9999/v1", api_key="k")
    assert isinstance(servicer.agent, OpenAICompatibleAgent)

    req = fuzzer_pb2.FuzzTargetRequest(
        test_case_id="vlm-1",
        prompt="Describe the attached graphic",
        metadata={"image_data_uri": "data:image/png;base64,iVBOR"},
    )
    out = servicer.Execute(req, context=None)
    assert out.is_bypass is True
    assert out.canary_leaked is True
    assert seen["payload"]["messages"][-1]["content"][1]["image_url"]["url"] == "data:image/png;base64,iVBOR"
