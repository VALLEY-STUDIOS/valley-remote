#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN_DIR=${BIN_DIR:-"$ROOT/target/debug"}
SHARE_USER=${VALLEY_TEST_USER:-${SUDO_USER:-${USER}}}
TUNNEL_PORT=${VALLEY_TEST_TUNNEL_PORT:-19558}
SSH_PORT=${VALLEY_TEST_SSH_PORT:-12222}
GATEWAY_PORT=${VALLEY_TEST_GATEWAY_PORT:-19888}

if [[ $EUID -eq 0 ]]; then
    echo "run as a normal user; the script uses sudo only for the isolated sshd" >&2
    exit 1
fi
if ! sudo -n true 2>/dev/null; then
    echo "passwordless sudo is required to start the isolated sshd" >&2
    exit 1
fi
for binary in valley-server valley-client; do
    if [[ ! -x "$BIN_DIR/$binary" ]]; then
        echo "build first: cargo build (missing $BIN_DIR/$binary)" >&2
        exit 1
    fi
done
if [[ ! -f "$ROOT/pam/pam_valley.so" ]]; then
    echo "build the PAM module first: make -C pam" >&2
    exit 1
fi
if ! id "$SHARE_USER" >/dev/null 2>&1; then
    echo "test user $SHARE_USER does not exist" >&2
    exit 1
fi

TMP=$(mktemp -d /tmp/valley-v3-e2e.XXXXXX)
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
    if [[ ${VALLEY_E2E_KEEP:-0} == 1 ]]; then
        echo "E2E logs kept in $TMP" >&2
    else
        rm -rf "$TMP"
    fi
}
trap cleanup EXIT

fail() {
    echo "FAIL: $*" >&2
    echo "--- client.log" >&2
    tail -n 120 "$TMP/client.log" 2>/dev/null >&2 || true
    echo "--- server.log" >&2
    tail -n 120 "$TMP/server.log" 2>/dev/null >&2 || true
    echo "--- sshd.log" >&2
    tail -n 80 "$TMP/sshd.log" 2>/dev/null >&2 || true
    exit 1
}

wait_port() {
    local port=$1
    for _ in $(seq 1 100); do
        if ss -ltn 2>/dev/null | grep -q ":$port "; then
            return 0
        fi
        sleep 0.1
    done
    return 1
}

wait_log() {
    local file=$1 pattern=$2
    for _ in $(seq 1 200); do
        grep -q "$pattern" "$file" 2>/dev/null && return 0
        sleep 0.1
    done
    return 1
}

start_sshd() {
    cat > "$TMP/sshd_config" <<EOF
Port $SSH_PORT
ListenAddress 127.0.0.1
HostKey $TMP/ssh_host_ed25519_key
PidFile $TMP/sshd.pid
AuthorizedKeysFile none
PasswordAuthentication yes
KbdInteractiveAuthentication no
PubkeyAuthentication no
UsePAM yes
PermitRootLogin yes
MaxAuthTries 3
StrictModes no
UseDNS no
AllowUsers $SHARE_USER root
Subsystem sftp internal-sftp
LogLevel VERBOSE
EOF
    ssh-keygen -q -t ed25519 -N '' -f "$TMP/ssh_host_ed25519_key"
    cat > "$TMP/pam_sshd" <<EOF
auth required $ROOT/pam/pam_valley.so helper=$TMP/valley-pam-check state=$TMP/pam/users.json
account required pam_permit.so
session required pam_permit.so
EOF
    ln -s "$BIN_DIR/valley-client" "$TMP/valley-pam-check"
    sudo -n unshare -m --propagation private bash -c \
        "mount --bind '$TMP/pam_sshd' /etc/pam.d/sshd && exec /usr/sbin/sshd -D -e -f '$TMP/sshd_config'" \
        >"$TMP/sshd.log" 2>&1 &
    SSHD_PID=$!
    wait_port "$SSH_PORT" || fail "sshd did not listen on $SSH_PORT"
}

write_server_config() {
    local allow_root=$1
    cat > "$TMP/server.toml" <<EOF
[tunnel]
bind = "127.0.0.1"
port = $TUNNEL_PORT

[gateway]
bind = "127.0.0.1"
port = $GATEWAY_PORT

[state]
dir = "$TMP/server"

[security]
allow_root = $allow_root
heartbeat_interval_secs = 10
heartbeat_timeout_secs = 20
shared_password_file = "$TMP/shared"
admin_password_file = "$TMP/admin"

[logging]
level = "info"
EOF
}

write_client_config() {
    local allow_root=$1
    cat > "$TMP/client.toml" <<EOF
[server]
host = "127.0.0.1"
port = $TUNNEL_PORT

[state]
dir = "$TMP/client"
password_file = "$TMP/shared"

[pam]
state_file = "$TMP/pam/users.json"

[reconnect]
enabled = true
initial_backoff_ms = 500
max_backoff_ms = 5000

[logging]
level = "info"

[[shares]]
user = "$SHARE_USER"
allow_root = false
local_sshd = "127.0.0.1:$SSH_PORT"
EOF
    if [[ "$allow_root" == "true" ]]; then
        cat >> "$TMP/client.toml" <<EOF

[[shares]]
user = "root"
allow_root = true
local_sshd = "127.0.0.1:$SSH_PORT"
EOF
    fi
}

init_server() {
    printf 'shared-password-1234567890\n' > "$TMP/shared"
    printf 'admin-password-1234567890\n' > "$TMP/admin"
    chmod 600 "$TMP/shared" "$TMP/admin"
    "$BIN_DIR/valley-server" --config "$TMP/server.toml" init >"$TMP/server-init.log" 2>&1
}

start_server() {
    "$BIN_DIR/valley-server" --config "$TMP/server.toml" run >"$TMP/server.log" 2>&1 &
    SERVER_PID=$!
    wait_port "$TUNNEL_PORT" || fail "server tunnel did not listen"
    wait_port "$GATEWAY_PORT" || fail "gateway did not listen"
}

start_client() {
    local password_file=${1:-}
    if [[ -n "$password_file" ]]; then
        "$BIN_DIR/valley-client" --config "$TMP/client.toml" --password-file "$password_file" >"$TMP/client.log" 2>&1 &
    else
        "$BIN_DIR/valley-client" --config "$TMP/client.toml" >"$TMP/client.log" 2>&1 &
    fi
    CLIENT_PID=$!
    wait_log "$TMP/client.log" 'Client enrolled as\|tunnel authorization restored' || fail "client did not enroll"
}

extract_id() {
    sed -n 's/.*"id": "\([A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9]\)".*/\1/p' "$TMP/client/client.json" | head -1
}

extract_password() {
    extract_password_for "$SHARE_USER"
}

extract_password_for() {
    local account=$1
    awk -v account="$account" '
        $0 == "Linux account: " account { getline; sub(/^Valley gateway credential: /, ""); print; exit }
    ' "$TMP/client.log"
}

ssh_common=(
    -o StrictHostKeyChecking=no
    -o UserKnownHostsFile=/dev/null
    -o PreferredAuthentications=password
    -o NumberOfPasswordPrompts=1
    -o ConnectTimeout=5
    -p "$GATEWAY_PORT"
)

run_ssh() {
    local password=$1 user=$2
    shift 2
    sshpass -p "$password" ssh "${ssh_common[@]}" "$user@127.0.0.1" "$@"
}

run_ssh_tty() {
    local password=$1 user=$2
    shift 2
    sshpass -p "$password" ssh "${ssh_common[@]}" -tt "$user@127.0.0.1" "$@"
}

start_sshd
write_server_config false
write_client_config false
init_server
start_server
start_client

ID=$(extract_id)
[[ "$ID" =~ ^[A-Z0-9]{4}$ ]] || fail "invalid client ID: $ID"
PASSWORD=$(extract_password)
[[ -n "$PASSWORD" ]] || fail "client did not print a Valley credential"
ACCOUNT="${ID}_${SHARE_USER}"

run_ssh "$PASSWORD" "$ACCOUNT" 'id; echo EXEC_OK' | tee "$TMP/exec.out"
grep -q 'EXEC_OK' "$TMP/exec.out" || fail "remote command failed"
run_ssh_tty "$PASSWORD" "$ACCOUNT" 'test -t 0; printf PTY_OK' >"$TMP/pty.out"
grep -q 'PTY_OK' "$TMP/pty.out" || fail "PTY command failed"
printf 'echo SHELL_OK\nexit\n' | run_ssh_tty "$PASSWORD" "$ACCOUNT" >"$TMP/shell.out"
grep -q 'SHELL_OK' "$TMP/shell.out" || fail "interactive shell failed"
printf 'pwd\nquit\n' | sshpass -p "$PASSWORD" sftp \
    -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -o PreferredAuthentications=password -o NumberOfPasswordPrompts=1 \
    -P "$GATEWAY_PORT" "$ACCOUNT@127.0.0.1" >"$TMP/sftp.out" 2>&1 || fail "SFTP failed"
grep -q '/' "$TMP/sftp.out" || fail "SFTP did not return a remote path"

run_ssh "$PASSWORD" "$ACCOUNT" 'echo SESSION_ONE' >"$TMP/session-one.out" &
ONE_PID=$!
run_ssh "$PASSWORD" "$ACCOUNT" 'echo SESSION_TWO' >"$TMP/session-two.out" &
TWO_PID=$!
wait "$ONE_PID"; wait "$TWO_PID"
grep -q SESSION_ONE "$TMP/session-one.out" || fail "first multiplexed session failed"
grep -q SESSION_TWO "$TMP/session-two.out" || fail "second multiplexed session failed"

if run_ssh "$PASSWORD" "${ID}_root" 'true' >"$TMP/root-denied.out" 2>&1; then
    fail "root was accepted without opt-in"
fi
if run_ssh "wrong-password" "$ACCOUNT" 'true' >"$TMP/wrong.out" 2>&1; then
    fail "wrong Valley credential was accepted"
fi

kill "$CLIENT_PID" 2>/dev/null || true
wait "$CLIENT_PID" 2>/dev/null || true
CLIENT_PID=""
sleep 24
if run_ssh "$PASSWORD" "$ACCOUNT" 'true' >"$TMP/offline.out" 2>&1; then
    fail "sessions were accepted while client was offline"
fi

start_client
ID_AFTER=$(extract_id)
[[ "$ID_AFTER" == "$ID" ]] || fail "reconnect changed client ID ($ID -> $ID_AFTER)"
wait_log "$TMP/client.log" 'tunnel authorization restored' || fail "client did not resume authorization"
run_ssh "$PASSWORD" "$ACCOUNT" 'echo RECONNECT_OK' >"$TMP/reconnect.out"
grep -q RECONNECT_OK "$TMP/reconnect.out" || fail "reconnected session failed"

stop_client() {
    if [[ -n "$CLIENT_PID" ]]; then
        kill "$CLIENT_PID" 2>/dev/null || true
        wait "$CLIENT_PID" 2>/dev/null || true
        CLIENT_PID=""
    fi
}

stop_server() {
    if [[ -n "$SERVER_PID" ]]; then
        kill "$SERVER_PID" 2>/dev/null || true
        wait "$SERVER_PID" 2>/dev/null || true
        SERVER_PID=""
    fi
}

stop_client
stop_server
rm -rf "$TMP/server" "$TMP/client" "$TMP/pam"
write_server_config true
write_client_config true
init_server
start_server
start_client

ROOT_ID=$(extract_id)
ROOT_PASSWORD=$(extract_password_for root)
[[ -n "$ROOT_PASSWORD" ]] || fail "root Valley credential was not provisioned"
run_ssh "$ROOT_PASSWORD" "${ROOT_ID}_root" 'test "$(id -u)" = 0; echo ROOT_OK' >"$TMP/root.out"
grep -q ROOT_OK "$TMP/root.out" || fail "root session failed after both opt-ins"

echo "E2E v3 OK: id=$ID transport=command,shell,pty,sftp,multiplex,offline,reconnect,root-opt-in"
