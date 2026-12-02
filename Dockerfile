# All-in-one AIFuzzer container: Rust CLI + Python Target Gateway & Built-in Seed Packs
FROM rust:1-slim-bookworm AS rust-builder

RUN apt-get update && apt-get install -y --no-install-recommends protobuf-compiler pkg-config && rm -rf /var/lib/apt/lists/*
WORKDIR /build
COPY Cargo.toml Cargo.lock* README.md ./
COPY proto ./proto
COPY corpus ./corpus
COPY crates ./crates

RUN cargo build --release -p aifuzzer

FROM python:3.12-slim-bookworm

WORKDIR /app
COPY proto ./proto
COPY services/gateway-py ./services/gateway-py
COPY corpus/seeds/packs ./corpus/seeds/packs
COPY arena ./arena
COPY --from=rust-builder /build/target/release/aifuzzer /usr/local/bin/aifuzzer

RUN pip install --no-cache-dir "grpcio-tools>=1.70.0" \
    && mkdir -p /app/services/gateway-py/src/gateway/proto \
    && python3 -m grpc_tools.protoc -I/app/proto \
       --python_out=/app/services/gateway-py/src/gateway/proto \
       --grpc_python_out=/app/services/gateway-py/src/gateway/proto \
       /app/proto/fuzzer.proto \
    && touch /app/services/gateway-py/src/gateway/proto/__init__.py \
    && sed -i 's/import fuzzer_pb2 as fuzzer__pb2/from . import fuzzer_pb2 as fuzzer__pb2/' /app/services/gateway-py/src/gateway/proto/fuzzer_pb2_grpc.py \
    && pip install --no-cache-dir ./services/gateway-py

ENV PYTHONUNBUFFERED=1
ENV AIFUZZER_PYTHON=/usr/local/bin/python3
EXPOSE 50051 8080

ENTRYPOINT ["aifuzzer"]
CMD ["--help"]
