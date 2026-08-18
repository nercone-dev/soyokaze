#!/usr/bin/env bash
# Drives one running server with every load tool on hand, and appends one JSON
# line per run to OUT:
#
#   load.sh LABEL PLAIN_PORT TLS_PORT CERT OUT
#
# LABEL names the server in the results, PLAIN_PORT serves HTTP/1.1 and h2c,
# TLS_PORT serves HTTP/1.1 and HTTP/2 over TLS and HTTP/3 over QUIC, and CERT
# is the PEM file the server's certificate is in. A tool that is not installed
# is skipped, so the same script runs everywhere: h2load and oha where they
# exist, and this crate's own client (examples/bench_client.rs) on every
# platform. LOAD_TIME sets the seconds per run (default 5), BENCH_CLIENT the
# client binary, and PYTHON the interpreter (python3 by default; Windows names
# it python).

set -uo pipefail

label=$1
plain=$2
tls=$3
cert=$4
out=$5
duration=${LOAD_TIME:-5}
client=${BENCH_CLIENT:-target/release/examples/bench_client}
python=${PYTHON:-python3}

record() {
    # record CASE REQUESTS_PER_SECOND DETAIL
    "$python" -I -c 'import json, sys; print(json.dumps({"server": sys.argv[1], "case": sys.argv[2], "requests_per_second": sys.argv[3], "detail": sys.argv[4]}))' \
        "$label" "$1" "$2" "$3" >> "$out"
}

h2() {
    # h2 CASE h2load-arguments...
    local name=$1
    shift
    local output
    output=$(h2load -t 2 -D "$duration" "$@" 2>&1)
    local rate
    rate=$(echo "$output" | sed -n 's/.*finished in [^,]*, \([0-9.]*\) req\/s.*/\1/p')
    local detail
    detail=$(echo "$output" | sed -n 's/^requests: \(.*\)$/\1/p')
    record "$name" "${rate:-0}" "$detail"
}

oh() {
    # oh CASE oha-arguments...
    local name=$1
    shift
    local output
    output=$(oha --no-tui -z "${duration}s" --output-format json "$@" 2>/dev/null)
    local parsed
    parsed=$(echo "$output" | "$python" -I -c 'import json, sys
d = json.load(sys.stdin)
s, l = d["summary"], d["latencyPercentiles"]
print("%.0f\tp50 %.2f ms, p99 %.2f ms, success %.3f" % (s["requestsPerSec"], l["p50"] * 1000, l["p99"] * 1000, s["successRate"]))' 2>/dev/null)
    record "$name" "${parsed%%$'\t'*}" "${parsed#*$'\t'}"
}

own() {
    # own CASE URL VERSION CONNECTIONS [CERT]
    local output
    output=$("$client" "$2" "$3" "$4" "$duration" ${5:+"$5"} 2>&1)
    record "$1" "$(echo "$output" | sed -n 's/^\([0-9]*\) req\/s.*/\1/p')" "$(echo "$output" | sed 's/^[0-9]* req\/s  //')"
}

if command -v h2load > /dev/null; then
    h2 "h1 keep-alive c100" --h1 -c 100 "http://127.0.0.1:$plain/"
    h2 "h2c c100 m1" -c 100 -m 1 "http://127.0.0.1:$plain/"
    h2 "h2c c16 m100" -c 16 -m 100 "http://127.0.0.1:$plain/"
    h2 "tls h1 c100" --h1 -c 100 "https://localhost:$tls/"
    h2 "tls h2 c50 m10" -c 50 -m 10 "https://localhost:$tls/"
fi

if command -v oha > /dev/null; then
    oh "h1 new connection c50" --disable-keepalive -c 50 "http://127.0.0.1:$plain/"
    oh "tls new connection c50" --disable-keepalive --insecure -c 50 "https://localhost:$tls/"
fi

own "h1 c16 (soyokaze client)" "http://127.0.0.1:$plain/" 1.1 16
own "h2 c16 (soyokaze client)" "https://localhost:$tls/" 2 16 "$cert"
own "h3 c16 (soyokaze client)" "https://localhost:$tls/" 3 16 "$cert"
