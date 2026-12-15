#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SCENARIO="all"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --scenario)
      SCENARIO="${2:-all}"
      shift 2
      ;;
    --scenario=*)
      SCENARIO="${1#*=}"
      shift
      ;;
    -h|--help)
      echo "Usage: $0 [--scenario all|v2-all|breach|treasury|byzantine|wallet|storm|v2-stark|v2-pqc|v2-tripwire|v2-relay-wal]"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      echo "Usage: $0 [--scenario all|v2-all|breach|treasury|byzantine|wallet|storm|v2-stark|v2-pqc|v2-tripwire|v2-relay-wal]" >&2
      exit 1
      ;;
  esac
done

echo ">>> [1/4] Rust End-to-End Scenarios (--scenario ${SCENARIO})"
(cd "$ROOT_DIR/rust" && cargo run --offline --release --bin simulate -- --scenario "$SCENARIO" --storm-count 512)

if [[ "$SCENARIO" == "all" || "$SCENARIO" == "v2-all" ]]; then
  echo ""
  echo ">>> [2/4] Offline Evidence & STARK Bundle Verification"
  (cd "$ROOT_DIR/rust" && cargo run --offline --release --bin generate_and_verify_proofs -- --verify-only)
  if [[ -f "$ROOT_DIR/pillars/01-core/proofs/stark_proof.json" ]]; then
    (cd "$ROOT_DIR/rust" && cargo run --offline --release --bin generate_and_verify_proofs -- --v2-stark --verify-only)
  fi

  echo ""
  echo ">>> [3/4] Node.js Protocol & Identity Vault Benchmarks"
  (cd "$ROOT_DIR/implementations/node" && npm test)
  (cd "$ROOT_DIR/implementations/node" && node benchmark.js)

  echo ""
  echo ">>> [4/4] Groth16 ZK Proof Verification (if pillars/01-core/proofs/groth16_proof.json present)"
  if [[ -f "$ROOT_DIR/pillars/01-core/proofs/groth16_proof.json" ]]; then
    (cd "$ROOT_DIR/zk/circuit" && node prove_and_verify.mjs --verify-only)
  else
    echo "Skipped Groth16 verify-only (run 'cd zk/circuit && npm run prove' first)."
  fi
fi
