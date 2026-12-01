#!/bin/sh
set -euo pipefail

taplo check nft-blockd.toml tombi.toml
cargo test --release
cargo build --release
cargo deny check
cargo release patch --no-publish --execute
