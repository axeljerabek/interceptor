#!/bin/sh
# Try the Interceptor in two minutes, no web server needed:
# fetch the published crawler networks, then replay a small sample log in shadow mode.
set -e
cd "$(dirname "$0")/../.."
cargo build --release -q
export AII_CONFIG=examples/demo/config.json
mkdir -p examples/demo/state
./target/release/ai-interceptor lists
./target/release/ai-interceptor replay examples/demo/access.log
