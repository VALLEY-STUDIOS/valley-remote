#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN_DIR=${BIN_DIR:-"$ROOT/target/debug"}
USER_TO_SHARE=${VALLEY_TEST_USER:-${SUDO_USER:-${USER}}}
SSH_PORT=${VALLEY_TEST_SSH_PORT:-22222}
SRV_PORT=${VALLEY_TEST_SERVER_PORT:-18559}
GW_START=${VALLEY_TEST_GATEWAY_PORT:-22100}
GW_END=$((GW_START + 10))

if [[ $EUID -eq 0 ]]; then
  echo "run as a normal user; the script uses sudo only for sshd" >&2
  exit 1
fi
if [[ "$USER_TO_SHARE" == "root" ]]; then
  echo "refusing to run the SSH test as root" >&2
  exit 1
fi
if ! sudo -n true 2>/dev/null; then
  echo "passwordless sudo is required to start the isolated sshd" >&2
  exit 1
fi
if [[ ! -x "$BIN_DIR/valley-server" || ! -x "$BIN_DIR/valley-client" ]]; then
  echo "build first: cargo build" >&2
  exit 1
fi

TMP=$(mktemp -d /tmp/valley-ssh.XXXXXX)
SSHD_PID=""
SERVER_PID=""
CLIENT_PID=""

cleanup() {
  [[ -n "$CLIENT_PID" ]] && kill "$CLIENT_PID" 2>/dev/null || true
  [[ -n "$SERVER_PID" ]] && kill "$SERVER_PID" 2>/dev/null || true
  if [[ -n "$SSHD_PID" ]]; then
    sudo -n kill "$SSHD_PID" 2>/dev/null || true
  fi
  wait "$CLIENT_PID" "$SERVER_PID" 2>/dev/null || true
  sudo -n wait "$SSHD_PID" 2>/dev/null || true
}
trap cleanup EXIT

fail() {
  echo "FAIL: $*" >&2
  echo "--- client.log" >&2; cat "$TMP/client.log" 2>/dev/null >&2 || true
  echo "--- server.log" >&2; tail -n 80 "$TMP/server.log" 2>/dev/null >&2 || true
  echo "--- sshd.log" >&2; tail -n 80 "$TMP/sshd.log" 2>/dev/null >&2 || true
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

ssh-keygen -q -t ed25519 -N '' -f "$TMP/host_key"
ssh-keygen -q -t ed25519 -N '' -f "$TMP/client_key"
cp "$TMP/client_key.pub" "$TMP/authorized_keys"
chmod 600 "$TMP/authorized_keys"

cat > "$TMP/sshd_config" <<EOF
Port $SSH_PORT
ListenAddress 127.0.0.1
HostKey $TMP/host_key
PidFile $TMP/sshd.pid
AuthorizedKeysFile $TMP/authorized_keys
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
UsePAM no
StrictModes no
PermitRootLogin no
AllowUsers $USER_TO_SHARE
Subsystem sftp internal-sftp
LogLevel VERBOSE
EOF

sudo -n /usr/sbin/sshd -D -e -f "$TMP/sshd_config" > "$TMP/sshd.log" 2>&1 &
SSHD_PID=$!
wait_port "$SSH_PORT" || fail "sshd did not listen on $SSH_PORT"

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
max_connections_per_share = 10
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
wait_port "$SRV_PORT" || fail "valley server did not listen on $SRV_PORT"

"$BIN_DIR/valley-client" \
  --host 127.0.0.1 --port "$SRV_PORT" \
  --user "$USER_TO_SHARE" --local-sshd "127.0.0.1:$SSH_PORT" \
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
PORT=$(grep -o '"gateway_port": [0-9]*' status.json | awk '{print $2}')
[[ -n "$PORT" ]] || fail "status.json is missing gateway_port"

SSH_OPTS=(-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes)
OUT=$(ssh -i "$TMP/client_key" -p "$PORT" "${SSH_OPTS[@]}" "$USER_TO_SHARE"@127.0.0.1 'printf VALLEY_SSH_OK; id -un')
[[ "$OUT" == *VALLEY_SSH_OK* ]] || fail "ssh command did not return VALLEY_SSH_OK"
[[ "$OUT" == *"$USER_TO_SHARE"* ]] || fail "ssh command returned the wrong user: $OUT"

PTY_OUT=$(ssh -tt -i "$TMP/client_key" -p "$PORT" "${SSH_OPTS[@]}" "$USER_TO_SHARE"@127.0.0.1 'printf PTY_OK')
[[ "$PTY_OUT" == *PTY_OK* ]] || fail "PTY session failed"

echo pwd | sftp -b - -i "$TMP/client_key" -P "$PORT" "${SSH_OPTS[@]}" "$USER_TO_SHARE"@127.0.0.1 > sftp.log 2>&1 || fail "sftp failed"
grep -q "Remote working directory" sftp.log || fail "sftp did not report a remote working directory"

EXPECTED=$(ssh-keygen -lf "$TMP/host_key.pub" | awk '{print $2}')
SERVED=$(ssh-keyscan -p "$PORT" 127.0.0.1 2>/dev/null | ssh-keygen -lf - | awk '{print $2}')
[[ -n "$EXPECTED" && "$EXPECTED" == "$SERVED" ]] || fail "host key mismatch: expected=$EXPECTED served=$SERVED"

echo "SSH E2E test passed (gateway port $PORT, host key $EXPECTED)"
echo "logs: $TMP"
