# syntax=docker/dockerfile:1.7

FROM rust:1.97-bookworm AS builder
WORKDIR /src

COPY Cargo.toml Cargo.lock* ./
COPY src ./src

RUN cargo build --release --locked --bin velpane-relay && \
    strip /src/target/release/velpane-relay

FROM gcr.io/distroless/cc-debian12:nonroot
LABEL org.opencontainers.image.title="velpane-relay" \
      org.opencontainers.image.description="Apache-2.0 Zero-Knowledge RFC 8656 TURN Relay" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.source="https://github.com/velpane/velpane-relay"

COPY --from=builder /src/target/release/velpane-relay /usr/local/bin/velpane-relay

USER nonroot:nonroot
EXPOSE 3478/udp 3478/tcp 443/tcp 9090/tcp

ENTRYPOINT ["/usr/local/bin/velpane-relay"]
