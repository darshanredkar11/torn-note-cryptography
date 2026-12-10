# Multi-stage distroless production image for torn-note-server v1.0.0 GA
# Build from repository root: docker build -f deploy/Dockerfile -t torn-note-server:1.0.0 .

FROM rust:1-bookworm AS builder

WORKDIR /src
COPY rust/ ./rust/

WORKDIR /src/rust
RUN cargo build --release --locked --bin torn-note-server \
    && strip /src/rust/target/release/torn-note-server

FROM gcr.io/distroless/cc-debian12:nonroot

COPY --from=builder /src/rust/target/release/torn-note-server /usr/local/bin/torn-note-server

ENV TORN_BIND_ADDR=0.0.0.0:8080 \
    TORN_WINDOW_DELTA=5

EXPOSE 8080

USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/torn-note-server"]
