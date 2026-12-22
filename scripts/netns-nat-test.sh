#!/usr/bin/env bash
set -euo pipefail

if [[ ${EUID} -ne 0 ]]; then
  echo "run this test as root: sudo $0" >&2
  exit 1
fi

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN_DIR=${BIN_DIR:-"$ROOT/target/debug"}
if [[ ! -x "$BIN_DIR/valley-server" || ! -x "$BIN_DIR/valley-client" || ! -x "$BIN_DIR/examples/echo_server" ]]; then
  echo "build first: cargo build && cargo build --example echo_server" >&2
  exit 1
fi

TMP=$(mktemp -d /tmp/valley-nat.XXXXXX)
CLIENT_NS="valley-client-$$"
ROUTER_NS="valley-router-$$"
SERVER_PID=""
ECHO_PID=""
CLIENT_PID=""

cleanup() {
  [[ -n "$CLIENT_PID" ]] && kill "$CLIENT_PID" 2>/dev/null || true
  [[ -n "$ECHO_PID" ]] && kill "$ECHO_PID" 2>/dev/null || true
  [[ -n "$SERVER_PID" ]] && kill "$SERVER_PID" 2>/dev/null || true
  iptables -D INPUT -i veth-host -m comment --comment valley-nat-test -j ACCEPT 2>/dev/null || true
  iptables -D OUTPUT -o veth-host -m comment --comment valley-nat-test -j ACCEPT 2>/dev/null || true
  ip link del veth-host 2>/dev/null || true
  ip netns del "$CLIENT_NS" 2>/dev/null || true
  ip netns del "$ROUTER_NS" 2>/dev/null || true
  wait "$CLIENT_PID" "$ECHO_PID" "$SERVER_PID" 2>/dev/null || true
}
trap cleanup EXIT

cat > "$TMP/server.toml" <<EOF
[server]
bind = "0.0.0.0"
port = 18564

[gateway]
bind = "127.0.0.1"
port_start = 22170
port_end = 22180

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

"$BIN_DIR/valley-server" --config "$TMP/server.toml" init > "$TMP/init.out" 2>&1
TOKEN=$(awk '/Device token/{print $NF}' "$TMP/init.out")

"$BIN_DIR/valley-server" --config "$TMP/server.toml" run > "$TMP/server.log" 2>&1 &
SERVER_PID=$!

ip netns add "$CLIENT_NS"
ip netns add "$ROUTER_NS"
ip link add veth-host type veth peer name veth-host-br
ip link set veth-host-br netns "$ROUTER_NS"
ip link add veth-client type veth peer name veth-client-br
ip link set veth-client netns "$CLIENT_NS"
ip link set veth-client-br netns "$ROUTER_NS"

ip addr add 10.20.0.2/24 dev veth-host
ip link set veth-host up
iptables -I INPUT 1 -i veth-host -m comment --comment valley-nat-test -j ACCEPT
iptables -I OUTPUT 1 -o veth-host -m comment --comment valley-nat-test -j ACCEPT

ip netns exec "$ROUTER_NS" ip addr add 10.20.0.1/24 dev veth-host-br
ip netns exec "$ROUTER_NS" ip link set veth-host-br up
ip netns exec "$ROUTER_NS" ip addr add 10.10.0.1/24 dev veth-client-br
ip netns exec "$ROUTER_NS" ip link set veth-client-br up
ip netns exec "$ROUTER_NS" sysctl -qw net.ipv4.ip_forward=1
ip netns exec "$ROUTER_NS" nft add table ip valley_nat
ip netns exec "$ROUTER_NS" nft 'add chain ip valley_nat postrouting { type nat hook postrouting priority srcnat; policy accept; }'
ip netns exec "$ROUTER_NS" nft add rule ip valley_nat postrouting oifname "veth-host-br" masquerade

ip netns exec "$CLIENT_NS" ip link set lo up
ip netns exec "$CLIENT_NS" ip addr add 10.10.0.2/24 dev veth-client
ip netns exec "$CLIENT_NS" ip link set veth-client up
ip netns exec "$CLIENT_NS" ip route add default via 10.10.0.1

"$BIN_DIR/examples/echo_server" 10.20.0.2:2222 > "$TMP/echo.log" 2>&1 &
ECHO_PID=$!

for _ in $(seq 1 100); do
  ss -ltn 2>/dev/null | grep -q ':18564 ' && break
  sleep 0.1
done

ip netns exec "$CLIENT_NS" "$BIN_DIR/valley-client" \
  --host 10.20.0.2 --port 18564 --user reizonIA \
  --local-sshd 10.20.0.2:2222 \
  --ca-cert "$TMP/state/ca.pem" \
  --device-id device-default --token "$TOKEN" \
  --status-file "$TMP/status.json" --no-reconnect \
  > "$TMP/client.log" 2>&1 &
CLIENT_PID=$!

for _ in $(seq 1 100); do
  [[ -s "$TMP/status.json" ]] && break
  sleep 0.1
done

PORT=$(grep -o '"gateway_port": [0-9]*' "$TMP/status.json" | awk '{print $2}')
if [[ -z "${PORT:-}" ]]; then
  echo "client did not create a share" >&2
  cat "$TMP/client.log" >&2
  cat "$TMP/server.log" >&2
  exit 1
fi

exec 3<>/dev/tcp/127.0.0.1/"$PORT"
printf 'nat-ok\n' >&3
REPLY=$(head -c 6 <&3)
exec 3<&-

if [[ "$REPLY" != "nat-ok" ]]; then
  echo "unexpected reply: $REPLY" >&2
  exit 1
fi

if ! grep -q 'peer=10.20.0.1' "$TMP/server.log"; then
  echo "server did not observe the masqueraded source address" >&2
  cat "$TMP/server.log" >&2
  exit 1
fi

echo "NAT test passed (client behind masquerading router, gateway port $PORT)"
echo "Logs: $TMP"
