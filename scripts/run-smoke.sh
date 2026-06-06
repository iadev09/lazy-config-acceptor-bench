#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

for provider in aws-lc ring; do
  cargo run -p tcp-rustls023 --release -- \
    --provider "$provider" \
    --mode single-config \
    --samples 1000 \
    --warmup 100 \
    --concurrency 1 \
    --csv

  cargo run -p tcp-rustls023 --release -- \
    --provider "$provider" \
    --mode lazy-selected \
    --samples 1000 \
    --warmup 100 \
    --concurrency 1 \
    --csv
done
