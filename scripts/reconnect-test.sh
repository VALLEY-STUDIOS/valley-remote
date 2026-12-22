#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN_DIR=${BIN_DIR:-"$ROOT/target/debug"}
USER_TO_SHARE=${VALLEY_TEST_USER:-${SUDO_USER:-${USER}}}
SRV_PORT=${VALLEY_TEST_SERVER_PORT:-18565}
ECHO_PORT=${VALLEY_TEST_ECHO_PORT:-2223}
GW_START=${VALLEY_TEST_GATEWAY_PORT:-22190}
GW_END=$((GW_START + 10))

if [[ ! -x "$BIN_DIR/valley-server" || ! -x "$BIN_DIR/valley-client" || ! -x "$BIN_DIR/examples/echo_server" ]]; then
  echo "build first: cargo build && cargo build --example echo_server" >&2
  exit 1
fi

TMP=$(mktemp -d /tmp/valley-reconnect.XXXXXX)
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
heartbeat_interval_secs = 3
heartbeat_timeout_secs = 10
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

"$BIN_DIR/valley-server" --config server.toml run > server.log 2>&1 &
SERVER_PID=$!
"$BIN_DIR/examples/echo_server" "127.0.0.1:$ECHO_PORT" > echo.log 2>&1 &
ECHO_PID=$!
wait_port "$SRV_PORT" || fail "server did not listen on $SRV_PORT"

"$BIN_DIR/valley-client" \
  --host 127.0.0.1 --port "$SRV_PORT" \
  --user "$USER_TO_SHARE" --local-sshd "127.0.0.1:$ECHO_PORT" \
  --ca-cert "$TMP/state/ca.pem" \
  --device-id device-default --token "$TOKEN" \
  --status-file "$TMP/status.json" \
  > client.log 2>&1 &
CLIENT_PID=$!

for _ in $(seq 1 100); do
  [[ -s "$TMP/status.json" ]] && break
  sleep 0.1
done
OLD_SHARE=$(grep -o '"share_id": "[^"]*"' status.json | head -1 | cut -d'"' -f4)
OLD_PORT=$(grep -o '"gateway_port": [0-9]*' status.json | awk '{print $2}')
[[ -n "$OLD_SHARE" ]] || fail "initial share missing"

kill "$SERVER_PID" 2>/dev/null || true
wait "$SERVER_PID" 2>/dev/null || true
SERVER_PID=""
sleep 0.5

"$BIN_DIR/valley-server" --config server.toml run > server2.log 2>&1 &
SERVER_PID=$!
wait_port "$SRV_PORT" || fail "server did not restart"

NEW_SHARE=""
for _ in $(seq 1 150); do
  if [[ -s "$TMP/status.json" ]]; then
    CANDIDATE=$(grep -o '"share_id": "[^"]*"' status.json | head -1 | cut -d'"' -f4)
    if [[ -n "$CANDIDATE" && "$CANDIDATE" != "$OLD_SHARE" ]]; then
      NEW_SHARE=$CANDIDATE
      break
    fi
  fi
  sleep 0.1
done
[[ -n "$NEW_SHARE" ]] || fail "client did not reconnect with a new share"

NEW_PORT=$(grep -o '"gateway_port": [0-9]*' status.json | awk '{print $2}')
exec 3<>/dev/tcp/127.0.0.1/"$NEW_PORT"
printf 'reconnect-ok\n' >&3
REPLY=$(head -c 12 <&3)
exec 3<&-
[[ "$REPLY" == "reconnect-ok" ]] || fail "unexpected reply after reconnect: $REPLY"

echo "reconnect test passed ($OLD_SHARE:$OLD_PORT -> $NEW_SHARE:$NEW_PORT)"
echo "logs: $TMP"
