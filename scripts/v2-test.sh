#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN_DIR=${BIN_DIR:-"$ROOT/target/debug"}
USER_TO_SHARE=${VALLEY_TEST_USER:-${USER:-$(id -un)}}
SRV_PORT=${VALLEY_TEST_V2_SERVER_PORT:-18662}
ECHO_ONE=${VALLEY_TEST_V2_ECHO_ONE:-22333}
ECHO_TWO=${VALLEY_TEST_V2_ECHO_TWO:-22334}
GW_START=${VALLEY_TEST_V2_GATEWAY_PORT:-22600}
GW_END=$((GW_START + 10))
METRICS_PORT=${VALLEY_TEST_V2_METRICS_PORT:-19091}

if [[ ! -x "$BIN_DIR/valley-server" || ! -x "$BIN_DIR/valley-client" || ! -x "$BIN_DIR/examples/echo_server" ]]; then
  echo "build first: cargo build && cargo build --example echo_server" >&2
  exit 1
fi

TMP=$(mktemp -d /tmp/valley-v2.XXXXXX)
SERVER_PID=""
CLIENT_PID=""
ECHO_ONE_PID=""
ECHO_TWO_PID=""

cleanup() {
  [[ -n "$CLIENT_PID" ]] && kill "$CLIENT_PID" 2>/dev/null || true
  [[ -n "$SERVER_PID" ]] && kill "$SERVER_PID" 2>/dev/null || true
  [[ -n "$ECHO_ONE_PID" ]] && kill "$ECHO_ONE_PID" 2>/dev/null || true
  [[ -n "$ECHO_TWO_PID" ]] && kill "$ECHO_TWO_PID" 2>/dev/null || true
  wait "$CLIENT_PID" "$SERVER_PID" "$ECHO_ONE_PID" "$ECHO_TWO_PID" 2>/dev/null || true
}
trap cleanup EXIT

fail() {
  echo "FAIL: $*" >&2
  echo "--- client.log" >&2; cat "$TMP/client.log" 2>/dev/null >&2 || true
  echo "--- enroll.log" >&2; cat "$TMP/enroll.log" 2>/dev/null >&2 || true
  echo "--- server.log" >&2; tail -n 100 "$TMP/server.log" 2>/dev/null >&2 || true
  exit 1
}

wait_port() {
  local port=$1
  for _ in $(seq 1 100); do
    ss -ltn 2>/dev/null | grep -q ":$port " && return 0
    sleep 0.1
  done
  return 1
}

cat > "$TMP/server.toml" <<EOF
[server]
bind = "127.0.0.1"
port = $SRV_PORT

[gateway]
bind = "127.0.0.1"
port_start = $GW_START
port_end = $GW_END

[state]
dir = "$TMP/state"

[security]
heartbeat_interval_secs = 2
heartbeat_timeout_secs = 10
max_clients = 20
max_shares_per_client = 4
max_connections_per_share = 5
allow_public_gateway = false
allow_root = false
allow_token_auth = false
enrollment_token_ttl_secs = 300
device_cert_validity_days = 30
max_connection_attempts_per_ip_per_minute = 10

[tls]
server_name = "valley-server"

[metrics]
enabled = true
bind = "127.0.0.1"
port = $METRICS_PORT

[logging]
level = "debug"
EOF

cd "$TMP"
"$BIN_DIR/valley-server" --config server.toml init > init.out 2>&1
TOKEN=$(awk '/Device token/{print $NF}' init.out)
[[ -n "$TOKEN" ]] || fail "init did not print a device token"

"$BIN_DIR/examples/echo_server" "127.0.0.1:$ECHO_ONE" > echo-one.log 2>&1 & ECHO_ONE_PID=$!
"$BIN_DIR/examples/echo_server" "127.0.0.1:$ECHO_TWO" > echo-two.log 2>&1 & ECHO_TWO_PID=$!
"$BIN_DIR/valley-server" --config server.toml run > server.log 2>&1 & SERVER_PID=$!

wait_port "$SRV_PORT" || fail "valley server did not listen on $SRV_PORT"
wait_port "$ECHO_ONE" || fail "first echo server did not listen"
wait_port "$ECHO_TWO" || fail "second echo server did not listen"
wait_port "$METRICS_PORT" || fail "metrics listener did not start"

"$BIN_DIR/valley-client" enroll \
  --host 127.0.0.1 --port "$SRV_PORT" \
  --ca-cert "$TMP/state/ca.pem" \
  --device-id device-default --token "$TOKEN" \
  --device-cert "$TMP/device.pem" --device-key "$TMP/device-key.pem" \
  > enroll.log 2>&1 || fail "enrollment failed"
[[ -s "$TMP/device.pem" && -s "$TMP/device-key.pem" ]] || fail "enrollment did not write credentials"

set +e
"$BIN_DIR/valley-client" enroll \
  --host 127.0.0.1 --port "$SRV_PORT" \
  --ca-cert "$TMP/state/ca.pem" \
  --device-id device-default --token "$TOKEN" \
  --device-cert "$TMP/reused.pem" --device-key "$TMP/reused-key.pem" \
  > reuse.log 2>&1
REUSE_STATUS=$?
set -e
[[ $REUSE_STATUS -ne 0 ]] || fail "one-time enrollment token was accepted twice"

cat > client.toml <<EOF
[server]
host = "127.0.0.1"
port = $SRV_PORT
server_name = "valley-server"
ca_cert = "$TMP/state/ca.pem"

[auth]
device_id = "device-default"
token_file = "$TMP/missing-token"
device_cert = "$TMP/device.pem"
device_key = "$TMP/device-key.pem"

[[shares]]
user = "$USER_TO_SHARE"
local_sshd = "127.0.0.1:$ECHO_ONE"
name = "one"

[[shares]]
user = "$USER_TO_SHARE"
local_sshd = "127.0.0.1:$ECHO_TWO"
name = "two"

[reconnect]
enabled = false

[logging]
level = "debug"
EOF

"$BIN_DIR/valley-client" --config client.toml --status-file status.json > client.log 2>&1 & CLIENT_PID=$!
for _ in $(seq 1 100); do
  [[ -s "$TMP/status.json" ]] && break
  sleep 0.1
done
[[ -s "$TMP/status.json" ]] || fail "client did not write status.json"

PORTS=($(grep -o '"gateway_port": [0-9]*' status.json | awk '{print $2}'))
[[ ${#PORTS[@]} -eq 2 ]] || fail "expected two gateway ports, got ${#PORTS[@]}"

exec 3<>/dev/tcp/127.0.0.1/"${PORTS[0]}"; printf 'one-ok\n' >&3; REPLY_ONE=$(head -c 6 <&3); exec 3<&-
exec 3<>/dev/tcp/127.0.0.1/"${PORTS[1]}"; printf 'two-ok\n' >&3; REPLY_TWO=$(head -c 6 <&3); exec 3<&-
[[ "$REPLY_ONE" == "one-ok" && "$REPLY_TWO" == "two-ok" ]] || fail "multi-share routing failed"

"$BIN_DIR/valley-server" --config server.toml devices | grep -q 'mtls' || fail "device did not switch to mTLS"
"$BIN_DIR/valley-server" --config server.toml metrics | grep -q 'valley_remote_enrollment_success_total 1' || fail "control metrics missing enrollment"
curl -fsS "http://127.0.0.1:$METRICS_PORT/metrics" | grep -q 'valley_remote_active_shares 2' || fail "HTTP metrics missing active shares"
curl -fsS "http://127.0.0.1:$METRICS_PORT/healthz" | grep -q '^ok$' || fail "health endpoint failed"

for _ in $(seq 1 20); do
  (exec 9<>/dev/tcp/127.0.0.1/"$SRV_PORT"; exec 9<&-) 2>/dev/null || true
done
sleep 0.2
"$BIN_DIR/valley-server" --config server.toml metrics | grep -Eq 'valley_remote_rate_limited_total [1-9][0-9]*' || fail "rate limiter did not trigger"

echo "v2 test passed (mTLS, enrollment, multi-share, metrics, rate limit)"
echo "logs: $TMP"
