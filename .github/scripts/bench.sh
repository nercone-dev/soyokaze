#!/usr/bin/env bash
# The part of a benchmark job that is particular to this crate, run by
# nercone-dev/workflows' bench.yml (bench-script) after `cargo bench`:
#
# 1. summarizes the benchmark results into the job summary;
# 2. installs the load tools (h2load from nghttp2, oha; nginx on macOS);
# 3. starts examples/bench_server and drives it with load.sh;
# 4. on Linux and macOS, starts nginx and drives it the same way;
# 5. summarizes the load runs.
#
# bench.yml sets BENCH_OS, BENCH_ARCH, BENCH_TARGET, BENCH_RESULTS (the output
# of cargo bench) and BENCH_OUTPUT (uploaded as the job's artifact). Run from
# the repository root. .docs/ci.md describes the whole workflow.

set -euo pipefail

if [ "$BENCH_OS" = windows ]; then
    export PYTHON=python
fi
python=${PYTHON:-python3}
title="($BENCH_ARCH-$BENCH_OS)"
server="$RUNNER_TEMP/server"
load="$BENCH_OUTPUT/load-$BENCH_TARGET.jsonl"

"$python" -I .github/scripts/ci.py bench "$BENCH_RESULTS" "Benchmarks $title" >> "$GITHUB_STEP_SUMMARY"

summarize() {
    if [ -f "$load" ]; then
        "$python" -I .github/scripts/ci.py load "$load" "Load $title" >> "$GITHUB_STEP_SUMMARY"
    fi
    if [ -f "$server/server.log" ]; then
        cp "$server/server.log" "$BENCH_OUTPUT/server.log"
    fi
}
trap summarize EXIT

case "$BENCH_OS" in
    linux)
        sudo apt-get update
        sudo apt-get install -y nghttp2-client
        # Built from crates.io source rather than downloaded as a binary.
        cargo install oha --locked --version "^1"
        ;;
    macos)
        brew install nghttp2 oha nginx
        ;;
esac

cargo build --release --example bench_server --example bench_client

mkdir -p "$server"
(while true; do sleep 3600; done) 2>/dev/null | target/release/examples/bench_server 18080 4 13 "$server" > "$server/server.log" 2>&1 &
"$python" -I .github/scripts/ci.py wait http://127.0.0.1:18080/

.github/scripts/load.sh soyokaze 18080 18081 "$server/cert.pem" "$load"

nginx="$RUNNER_TEMP/nginx"
mkdir -p "$nginx"
case "$BENCH_OS" in
    linux)
        sed -e "s|@CERTS@|/certs|g" -e "s|@PREFIX@|/tmp|g" .github/scripts/nginx.conf > "$nginx/nginx.conf"
        docker run -d --name nginx --network host \
            -v "$nginx/nginx.conf:/etc/nginx/nginx.conf:ro" \
            -v "$server:/certs:ro" \
            nginx:mainline
        ;;
    macos)
        sed -e "s|@CERTS@|$server|g" -e "s|@PREFIX@|$nginx|g" .github/scripts/nginx.conf > "$nginx/nginx.conf"
        nginx -g "daemon off;" -c "$nginx/nginx.conf" -p "$nginx" &
        ;;
    *)
        exit 0
        ;;
esac
"$python" -I .github/scripts/ci.py wait http://127.0.0.1:28080/
.github/scripts/load.sh nginx 28080 28081 "$server/cert.pem" "$load"
