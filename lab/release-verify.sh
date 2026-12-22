#!/usr/bin/env bash
# Run on Linux with the pinned, verified Stalwart binary. No public SMTP traffic.
set -euo pipefail
cd "$(dirname "$0")/.."
for tool in cargo node curl jq openssl; do
  command -v "$tool" >/dev/null || { echo "Missing release prerequisite: $tool" >&2; exit 2; }
done
: "${STALWART_BIN:?Set STALWART_BIN to the verified Stalwart 1.2.4 executable}"
test -x "$STALWART_BIN"
cargo fmt --check
node --check web/app.js
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
cargo build --locked
target_dir=$(cargo metadata --format-version 1 --no-deps | jq -er '.target_directory')
export MAIL_APP_BIN="$target_dir/debug/sovereign-mail"
bash lab/production-edge-verify.sh
bash lab/run.sh verify
bash lab/run.sh tenant-verify
bash lab/run.sh oauth-verify
bash lab/run.sh backup-verify
echo 'PASS: local Linux release verification. Public DNS/TLS/SMTP acceptance remains a deployment gate.'
