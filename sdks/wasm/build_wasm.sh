#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../rust"
cargo build --release --locked --target wasm32-wasip1 -p torn-note-sdk-core
