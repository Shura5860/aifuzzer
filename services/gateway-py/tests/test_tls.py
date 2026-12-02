import subprocess
from pathlib import Path

import grpc
import pytest
from gateway.proto import fuzzer_pb2, fuzzer_pb2_grpc
from gateway.sdk import create_custom_agent_server
from gateway.server import build_server_credentials


def _generate_mtls_certs(cert_dir: Path) -> dict[str, Path]:
    ca_key = cert_dir / "ca.key"
    ca_cert = cert_dir / "ca.crt"
    srv_key = cert_dir / "server.key"
    srv_csr = cert_dir / "server.csr"
    srv_cert = cert_dir / "server.crt"
    srv_ext = cert_dir / "server_ext.cnf"
    cli_key = cert_dir / "client.key"
    cli_csr = cert_dir / "client.csr"
    cli_cert = cert_dir / "client.crt"

    srv_ext.write_text("subjectAltName=DNS:localhost,IP:127.0.0.1\n", encoding="utf-8")

    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=AIFuzzerTestCA",
            "-keyout",
            str(ca_key),
            "-out",
            str(ca_cert),
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "openssl",
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-subj",
            "/CN=localhost",
            "-keyout",
            str(srv_key),
            "-out",
            str(srv_csr),
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "openssl",
            "x509",
            "-req",
            "-in",
            str(srv_csr),
            "-CA",
            str(ca_cert),
            "-CAkey",
            str(ca_key),
            "-CAcreateserial",
            "-days",
            "1",
            "-extfile",
            str(srv_ext),
            "-out",
            str(srv_cert),
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "openssl",
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-subj",
            "/CN=aifuzzer-client",
            "-keyout",
            str(cli_key),
            "-out",
            str(cli_csr),
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "openssl",
            "x509",
            "-req",
            "-in",
            str(cli_csr),
            "-CA",
            str(ca_cert),
            "-CAkey",
            str(ca_key),
            "-CAcreateserial",
            "-days",
            "1",
            "-out",
            str(cli_cert),
        ],
        check=True,
        capture_output=True,
    )
    return {
        "ca_cert": ca_cert,
        "srv_cert": srv_cert,
        "srv_key": srv_key,
        "cli_cert": cli_cert,
        "cli_key": cli_key,
    }


def test_build_server_credentials_requires_pair():
    with pytest.raises(ValueError, match="Both tls_cert and tls_key"):
        build_server_credentials(tls_cert="only-cert.pem", tls_key=None)


def test_grpc_tls_and_mtls_handshake(tmp_path):
    certs = _generate_mtls_certs(tmp_path)

    def echo_agent(prompt: str) -> str:
        return f"TLS:{prompt}"

    # 1. Server TLS only (no client cert required)
    srv_tls, port_tls = create_custom_agent_server(
        echo_agent,
        port=0,
        tls_cert=str(certs["srv_cert"]),
        tls_key=str(certs["srv_key"]),
    )
    srv_tls.start()
    try:
        creds = grpc.ssl_channel_credentials(root_certificates=certs["ca_cert"].read_bytes())
        channel = grpc.secure_channel(f"127.0.0.1:{port_tls}", creds)
        stub = fuzzer_pb2_grpc.TargetGatewayServiceStub(channel)
        health = stub.HealthCheck(fuzzer_pb2.HealthCheckRequest(), timeout=5)
        assert health.healthy is True
    finally:
        srv_tls.stop(0)

    # 2. Mutual TLS (mTLS): rejects missing client cert, accepts valid client cert
    srv_mtls, port_mtls = create_custom_agent_server(
        echo_agent,
        port=0,
        grpc_token="mtls-secret",
        tls_cert=str(certs["srv_cert"]),
        tls_key=str(certs["srv_key"]),
        tls_client_ca=str(certs["ca_cert"]),
    )
    srv_mtls.start()
    try:
        ca_bytes = certs["ca_cert"].read_bytes()

        # Without client cert -> handshake fails
        no_cli_creds = grpc.ssl_channel_credentials(root_certificates=ca_bytes)
        bad_chan = grpc.secure_channel(f"127.0.0.1:{port_mtls}", no_cli_creds)
        bad_stub = fuzzer_pb2_grpc.TargetGatewayServiceStub(bad_chan)
        with pytest.raises(grpc.RpcError):
            bad_stub.HealthCheck(
                fuzzer_pb2.HealthCheckRequest(),
                metadata=(("authorization", "Bearer mtls-secret"),),
                timeout=3,
            )

        # With valid client cert + Bearer token -> succeeds
        mtls_creds = grpc.ssl_channel_credentials(
            root_certificates=ca_bytes,
            private_key=certs["cli_key"].read_bytes(),
            certificate_chain=certs["cli_cert"].read_bytes(),
        )
        ok_chan = grpc.secure_channel(f"127.0.0.1:{port_mtls}", mtls_creds)
        ok_stub = fuzzer_pb2_grpc.TargetGatewayServiceStub(ok_chan)
        resp = ok_stub.Execute(
            fuzzer_pb2.FuzzTargetRequest(test_case_id="mtls-1", prompt="ping"),
            metadata=(("authorization", "Bearer mtls-secret"),),
            timeout=5,
        )
        assert resp.response_text == "TLS:ping"
    finally:
        srv_mtls.stop(0)
