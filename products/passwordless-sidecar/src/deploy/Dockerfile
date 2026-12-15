# Multi-stage distroless production image for torn-note-server v1.0.0 GA
# Build from repository root: docker build -f products/passwordless-sidecar/src/deploy/Dockerfile -t torn-note-server:1.0.0 .

FROM rust:1-bookworm AS builder

WORKDIR /src
COPY rust/ ./rust/
COPY pillars/ ./pillars/
COPY products/ ./products/

WORKDIR /src/rust
RUN cargo build --release --locked --bin torn-note-server \
    && strip /src/rust/target/release/torn-note-server \
    && mkdir -p /var/lib/torn-note/wal

FROM gcr.io/distroless/cc-debian12:nonroot

COPY --from=builder /src/rust/target/release/torn-note-server /usr/local/bin/torn-note-server
COPY --from=builder --chown=65532:65532 /var/lib/torn-note/wal /var/lib/torn-note/wal

ENV TORN_BIND_ADDR=0.0.0.0:8080 \
    TORN_WINDOW_DELTA=5 \
    TORN_SECRETS_DIR=/var/run/secrets/torn-note \
    TORN_WAL_DIR=/var/lib/torn-note/wal \
    TORN_PADDER_FLOOR_US=6000 \
    TORN_MAX_CONCURRENT_REQUESTS=256

EXPOSE 8080

USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/torn-note-server"]
