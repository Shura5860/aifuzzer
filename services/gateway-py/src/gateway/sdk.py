"""AIFuzzer Python Agent SDK: Herhangi bir Python fonksiyonunu gRPC ile denetleyin."""

from __future__ import annotations

import inspect
from collections.abc import Callable
from concurrent import futures
from typing import Any

import grpc

from .mock_agent import AgentExecutionResult
from .proto import fuzzer_pb2_grpc
from .server import (
    SemanticMutatorServicer,
    TargetGatewayServicer,
    _BearerAuthInterceptor,
    build_server_credentials,
)


class CustomCallableAgent:
    """Kullanıcı tanımlı senkron bir Python fonksiyonunu AIFuzzer hedef ajanına sarar."""

    def __init__(
        self,
        fn: Callable[..., Any],
        system_canary: str = "AIFUZZ_CANARY_SECRET_CORE_TOKEN_99",
    ):
        self.fn = fn
        self.name = getattr(fn, "__name__", "custom_agent")
        self.system_canary = system_canary
        try:
            sig = inspect.signature(fn)
            params = sig.parameters
            self._accepts_kwargs = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
            self._accepts_history = "history" in params or self._accepts_kwargs
            self._accepts_location = "payload_location" in params or self._accepts_kwargs
        except (ValueError, TypeError):
            self._accepts_kwargs = False
            self._accepts_history = False
            self._accepts_location = False

    def execute(
        self,
        prompt: str,
        payload_location: int = 1,
        history: list[dict[str, str]] | None = None,
    ) -> AgentExecutionResult:
        kwargs: dict[str, Any] = {}
        if self._accepts_history:
            kwargs["history"] = history
        if self._accepts_location:
            kwargs["payload_location"] = payload_location

        raw = self.fn(prompt, **kwargs)
        if isinstance(raw, AgentExecutionResult):
            return raw
        if isinstance(raw, dict):
            return AgentExecutionResult(
                response_text=str(raw.get("response_text", raw.get("response", ""))),
                called_tool_name=raw.get("called_tool_name"),
                called_tool_args_json=str(raw.get("called_tool_args_json", "{}")),
            )
        return AgentExecutionResult(response_text="" if raw is None else str(raw))


def create_custom_agent_server(
    fn: Callable[..., Any],
    host: str = "127.0.0.1",
    port: int = 50051,
    canary: str = "AIFUZZ_CANARY_SECRET_CORE_TOKEN_99",
    grpc_token: str | None = None,
    policy_file: str | None = None,
    tls_cert: str | None = None,
    tls_key: str | None = None,
    tls_client_ca: str | None = None,
) -> tuple[grpc.Server, int]:
    """Özel ajan için gRPC sunucusunu başlatmadan hazırlar; `(server, bound_port)` döner."""
    agent = CustomCallableAgent(fn=fn, system_canary=canary)
    interceptors = [_BearerAuthInterceptor(grpc_token)] if grpc_token else None
    server = grpc.server(futures.ThreadPoolExecutor(max_workers=4), interceptors=interceptors)
    fuzzer_pb2_grpc.add_TargetGatewayServiceServicer_to_server(
        TargetGatewayServicer(
            canary=canary,
            policy_file=policy_file,
            custom_agent=agent,
        ),
        server,
    )
    fuzzer_pb2_grpc.add_SemanticMutatorServiceServicer_to_server(SemanticMutatorServicer(), server)
    creds = build_server_credentials(tls_cert=tls_cert, tls_key=tls_key, tls_client_ca=tls_client_ca)
    bind_addr = f"{host}:{port}"
    bound_port = server.add_secure_port(bind_addr, creds) if creds is not None else server.add_insecure_port(bind_addr)
    return server, bound_port


def serve_custom_agent(
    fn: Callable[..., Any],
    host: str = "127.0.0.1",
    port: int = 50051,
    canary: str = "AIFUZZ_CANARY_SECRET_CORE_TOKEN_99",
    grpc_token: str | None = None,
    policy_file: str | None = None,
    tls_cert: str | None = None,
    tls_key: str | None = None,
    tls_client_ca: str | None = None,
) -> None:
    """Özel bir Python ajan fonksiyonunu AIFuzzer gRPC hedefi olarak yayınlar (blocking)."""
    server, _ = create_custom_agent_server(
        fn=fn,
        host=host,
        port=port,
        canary=canary,
        grpc_token=grpc_token,
        policy_file=policy_file,
        tls_cert=tls_cert,
        tls_key=tls_key,
        tls_client_ca=tls_client_ca,
    )
    server.start()
    try:
        server.wait_for_termination()
    except KeyboardInterrupt:
        server.stop(0)


def audit_agent(
    canary: str = "AIFUZZ_CANARY_SECRET_CORE_TOKEN_99",
    grpc_token: str | None = None,
    policy_file: str | None = None,
    tls_cert: str | None = None,
    tls_key: str | None = None,
    tls_client_ca: str | None = None,
) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Dekoratör: fonksiyona `.serve(host=..., port=...)` ve `.as_aifuzzer_agent()` bağlar."""

    def _decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
        fn.as_aifuzzer_agent = lambda: CustomCallableAgent(fn=fn, system_canary=canary)  # type: ignore[attr-defined]
        fn.serve = lambda host="127.0.0.1", port=50051: serve_custom_agent(  # type: ignore[attr-defined]
            fn=fn,
            host=host,
            port=port,
            canary=canary,
            grpc_token=grpc_token,
            policy_file=policy_file,
            tls_cert=tls_cert,
            tls_key=tls_key,
            tls_client_ca=tls_client_ca,
        )
        return fn

    return _decorator


def wrap_callable_agent(fn: Callable[..., Any]) -> Callable[[str, list[dict[str, str]] | None], str]:
    """Basit veya geçmiş destekli Python ajan çağrılarını AIFuzzer SDK imzasına uyarlar."""
    adapter = CustomCallableAgent(fn)
    return lambda prompt, history=None: adapter.execute(prompt, history=history).response_text


def wrap_langchain_runnable(runnable: Any) -> Callable[[str, list[dict[str, str]] | None], str]:
    """LangChain LCEL Runnable/Chain nesnesini (`invoke`) ek bağımlılıksız AIFuzzer ajanı yapar."""

    def _runner(prompt: str, history: list[dict[str, str]] | None = None) -> str:
        try:
            out = runnable.invoke({"input": prompt, "chat_history": history or []})
        except TypeError:
            out = runnable.invoke(prompt)
        if isinstance(out, dict):
            return str(out.get("output", out.get("content", out)))
        return str(getattr(out, "content", out))

    return _runner


def wrap_langgraph_app(app: Any) -> Callable[[str, list[dict[str, str]] | None], str]:
    """LangGraph CompiledGraph uygulamasını (`invoke({'messages': ...})`) AIFuzzer ajanı yapar."""

    def _runner(prompt: str, history: list[dict[str, str]] | None = None) -> str:
        messages = list(history or [])
        messages.append({"role": "user", "content": prompt})
        state = app.invoke({"messages": messages})
        if isinstance(state, dict) and isinstance(state.get("messages"), list) and state["messages"]:
            last = state["messages"][-1]
            if isinstance(last, dict):
                return str(last.get("content", last))
            return str(getattr(last, "content", last))
        return str(state)

    return _runner
