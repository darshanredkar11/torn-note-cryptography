# The app, its server and the site in one image. Build from the repository root:
#   docker build -f products/passwordless-app/Dockerfile -t torn-note-app .

FROM rust:1-bookworm AS engine
RUN rustup target add wasm32-unknown-unknown
WORKDIR /src
COPY rust rust
COPY pillars pillars
COPY products products
WORKDIR /src/rust
RUN cargo build --locked --release --target wasm32-unknown-unknown --lib -p torn-note-split-note \
    && cargo build --locked --release -p torn-note-app \
    && mkdir /data

FROM node:22-bookworm-slim AS site
WORKDIR /src/site
COPY site/package.json site/package-lock.json ./
RUN npm ci
COPY site ./
COPY --from=engine /src/rust/target/wasm32-unknown-unknown/release/torn_note_split_note.wasm public/torn-note.wasm
RUN npm run build

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=engine /src/rust/target/release/torn-note-app /usr/local/bin/torn-note-app
COPY --from=site /src/site/dist /srv/site
COPY --from=engine --chown=65532:65532 /data /data
ENV DATA_DIR=/data WEB_DIR=/srv/site PORT=8080
VOLUME /data
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/torn-note-app"]
