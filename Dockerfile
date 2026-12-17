# syntax=docker/dockerfile:1
FROM rust:1.93-slim AS builder
RUN apt-get update && apt-get install -y --no-install-recommends \
        cmake build-essential pkg-config libssl-dev \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .

ARG SERVICE=tenant-service
ARG FEATURES=""
RUN if [ -n "$FEATURES" ]; then \
        cargo build --release -p "$SERVICE" --features "$FEATURES"; \
    else \
        cargo build --release -p "$SERVICE"; \
    fi

FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*
ARG SERVICE=tenant-service
COPY --from=builder /src/target/release/${SERVICE} /usr/local/bin/service
EXPOSE 8081 8082 18093
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/service"]
