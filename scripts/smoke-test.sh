#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN_DIR=${BIN_DIR:-"$ROOT/target/debug"}
USER_TO_SHARE=${VALLEY_TEST_USER:-${SUDO_USER:-${USER}}}
SRV_PORT=${VALLEY_TEST_SERVER_PORT:-18558}
ECHO_PORT=${VALLEY_TEST_ECHO_PORT:-2222}
GW_START=${VALLEY_TEST_GATEWAY_PORT:-22000}
GW_END=$((GW_START + 10))

if [[ ! -x "$BIN_DIR/valley-server" || ! -x "$BIN_DIR/valley-client" || ! -x "$BIN_DIR/examples/echo_server" ]]; then
  echo "build first: cargo build && cargo build --example echo_server" >&2
  exit 1
fi
if ! id "$USER_TO_SHARE" >/dev/null 2>&1; then
  echo "test user $USER_TO_SHARE does not exist" >&2
  exit 1
fi

TMP=$(mktemp -d /tmp/valley-smoke.XXXXXX)
SERVER_PID=""
ECHO_PID=""
CLIENT_PID=""

cleanup() {
  [[ -n "$CLIENT_PID" ]] && kill "$CLIENT_PID" 2>/dev/null || true
  [[ -n "$ECHO_PID" ]] && kill "$ECHO_PID" 2>/dev/null || true
  [[ -n "$SERVER_PID" ]] && kill "$SERVER_PID" 2>/dev/null || true
  wait "$CLIENT_PID" "$ECHO_PID" "$SERVER_PID" 2>/dev/null || true
}
trap cleanup EXIT

fail() {
  echo "FAIL: $*" >&2
  echo "--- client.log" >&2; cat "$TMP/client.log" 2>/dev/null >&2 || true
  echo "--- server.log" >&2; tail -n 80 "$TMP/server.log" 2>/dev/null >&2 || true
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
heartbeat_interval_secs = 5
heartbeat_timeout_secs = 20
max_clients = 10
max_shares_per_client = 2
max_connections_per_share = 5
allow_public_gateway = false
allow_root = false

[tls]
server_name = "valley-server"

[metrics]
enabled = false

[logging]
level = "debug"
EOF

cd "$TMP"
"$BIN_DIR/valley-server" --config server.toml init > init.out 2>&1
TOKEN=$(awk '/Device token/{print $NF}' init.out)
[[ -n "$TOKEN" ]] || fail "init did not print a device token"

"$BIN_DIR/valley-server" --config server.toml run > server.log 2>&1 &
SERVER_PID=$!
"$BIN_DIR/examples/echo_server" "127.0.0.1:$ECHO_PORT" > echo.log 2>&1 &
ECHO_PID=$!

wait_port "$SRV_PORT" || fail "server did not listen on $SRV_PORT"
wait_port "$ECHO_PORT" || fail "echo server did not listen on $ECHO_PORT"

"$BIN_DIR/valley-client" \
  --host 127.0.0.1 --port "$SRV_PORT" \
  --user "$USER_TO_SHARE" --local-sshd "127.0.0.1:$ECHO_PORT" \
  --ca-cert "$TMP/state/ca.pem" \
  --device-id device-default --token "$TOKEN" \
  --status-file "$TMP/status.json" --no-reconnect \
  > client.log 2>&1 &
CLIENT_PID=$!

for _ in $(seq 1 100); do
  [[ -s "$TMP/status.json" ]] && break
  sleep 0.1
done
[[ -s "$TMP/status.json" ]] || fail "client did not write status.json"

SHARE=$(grep -o '"share_id": "[^"]*"' status.json | head -1 | cut -d'"' -f4)
PORT=$(grep -o '"gateway_port": [0-9]*' status.json | awk '{print $2}')
[[ -n "$SHARE" && -n "$PORT" ]] || fail "status.json is missing share details"

exec 3<>/dev/tcp/127.0.0.1/"$PORT"
printf 'smoke-ok\n' >&3
REPLY=$(head -c 8 <&3)
exec 3<&-
[[ "$REPLY" == "smoke-ok" ]] || fail "unexpected echo reply: $REPLY"

"$BIN_DIR/valley-server" --config server.toml status | grep -q "Active shares: 1" || fail "status did not report one share"
"$BIN_DIR/valley-server" --config server.toml connections | grep -q "$SHARE" || fail "connections did not list the share"

set +e
"$BIN_DIR/valley-client" \
  --host 127.0.0.1 --port "$SRV_PORT" \
  --user "$USER_TO_SHARE" --local-sshd "127.0.0.1:$ECHO_PORT" \
  --ca-cert "$TMP/state/ca.pem" \
  --device-id device-default --token WRONG --no-reconnect \
  > wrong-token.log 2>&1
WRONG_STATUS=$?
set -e
[[ $WRONG_STATUS -ne 0 ]] || fail "wrong token was accepted"
grep -q "auth_failed" wrong-token.log || fail "wrong token did not return auth_failed"

"$BIN_DIR/valley-server" --config server.toml revoke "$SHARE" | grep -q "revoked" || fail "revoke failed"
sleep 0.5
if (exec 3<>/dev/tcp/127.0.0.1/"$PORT") 2>/dev/null; then
  exec 3<&-
  fail "gateway port still accepts connections after revoke"
fi

"$BIN_DIR/valley-server" --config server.toml stop | grep -q "stopping" || fail "stop failed"
sleep 0.5
if kill -0 "$SERVER_PID" 2>/dev/null; then
  fail "server is still running after stop"
fi

echo "smoke test passed (share $SHARE, gateway port $PORT)"
echo "logs: $TMP"
