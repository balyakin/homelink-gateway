#!/bin/bash
set -euo pipefail
go_binary=${HOMELINK_GO_BINARY:-$(command -v go)}
PATH=/usr/sbin:/usr/bin:/sbin:/bin
LC_ALL=C
umask 077

test "$(id -u)" -eq 0
for command_name in ip nft mount unshare runuser sed sha256sum curl ping tcpdump timeout stat wc awk; do
    command -v "$command_name" >/dev/null
done
test -d /etc/homelink
test -d /usr/local/share/homelink
getent passwd homelink >/dev/null
test -c /dev/net/tun

job_id=${HOMELINK_CI_JOB_ID:-local$$}
[[ "$job_id" =~ ^[A-Za-z0-9]{1,16}$ ]]
suffix=$(printf '%s' "$job_id" | sha256sum | cut -c1-8)
gateway_ns=hlgw-$suffix
wan_ns=hlwan-$suffix
client_names=(hlc1-$suffix hlc2-$suffix hlc3-$suffix hlc4-$suffix hlc5-$suffix)

if test "${HOMELINK_NETNS_MOUNT:-}" != 1; then
    exec unshare --mount --propagation private env HOMELINK_NETNS_MOUNT=1 HOMELINK_CI_JOB_ID="$job_id" \
        HOMELINK_GO_BINARY="$go_binary" "$0"
fi

root=$(mktemp -d /tmp/homelink-netns.XXXXXXXX)
pids=()
client_pids=()
cleanup() {
    local status=$?
    set +e
    if test "$status" -ne 0 && test -d "$root/output"; then
        local evidence="$PWD/artifacts/netns-$suffix"
        rm -rf -- "$evidence"
        mkdir -p "$evidence"
        cp -a "$root/output/." "$evidence/"
    fi
    for pid in "${pids[@]}"; do
        kill "$pid" 2>/dev/null
    done
    for pid in "${pids[@]}"; do
        wait "$pid" 2>/dev/null
    done
    if ip netns list | grep -Fq "$gateway_ns"; then
        ip netns exec "$gateway_ns" "$PWD/deploy/scripts/homelink-net-down" 2>/dev/null
    fi
    for namespace in "${client_names[@]}" "$gateway_ns" "$wan_ns"; do
        ip netns del "$namespace" 2>/dev/null
    done
    umount /usr/local/share/homelink 2>/dev/null
    umount /etc/homelink 2>/dev/null
    rm -rf -- "$root"
    if test "$status" -ne 0; then
        trap - EXIT INT TERM
        exit "$status"
    fi
}
trap cleanup EXIT INT TERM

install -d -m 0755 "$root/etc" "$root/share" "$root/bin" "$root/output"
mount --bind "$root/etc" /etc/homelink
mount --bind "$root/share" /usr/local/share/homelink
cp deploy/nftables/homelink.nft.template /usr/local/share/homelink/homelink.nft.template
chmod 0644 /usr/local/share/homelink/homelink.nft.template

homelink_gid=$(id -g homelink)
install -d -o root -g "$homelink_gid" -m 0750 /etc/homelink /etc/homelink/devices.d /etc/homelink/secrets
install -d -o root -g root -m 0700 /etc/homelink/devices.d/.staging
install -o root -g "$homelink_gid" -m 0640 /dev/null /etc/homelink/devices.d/.pairing.lock
printf '%s' '0123456789abcdef0123456789abcdef' >/etc/homelink/logging.salt
chown root:"$homelink_gid" /etc/homelink/logging.salt
chmod 0640 /etc/homelink/logging.salt

cat >/etc/homelink/config.yaml <<'YAML'
version: 1
listen:
  http: "127.0.0.1:8787"
  metrics: "127.0.0.1:8788"
  max_header_bytes: 16384
public:
  signaling_url: "wss://vpn.example.com/v1/signal"
  bootstrap_bypass_ips: ["8.8.8.8"]
  bootstrap_bypass_ipv6: []
signaling:
  allowed_origins: []
webrtc:
  udp_port_min: 50000
  udp_port_max: 50100
  public_ips: []
  enable_udp4: true
  enable_udp6: false
  ice_transport_policy: "all"
  ice_servers: []
network:
  tun_name: "hlink0"
  wan_interface: "wan0"
  mtu: 1280
  server_ipv4: "10.73.0.1"
  server_ipv6: "fd73:686f:6d65::1"
  ipv6_mode: "block"
  dns_servers: ["9.9.9.9"]
devices:
  directory: "/etc/homelink/devices.d"
  max_active_sessions: 4
  one_active_session_per_device: true
security:
  signaling_timestamp_skew_seconds: 120
  first_message_timeout_seconds: 3
  offer_timeout_seconds: 10
  initial_handshake_timeout_seconds: 25
  control_auth_timeout_seconds: 5
  ping_interval_seconds: 10
  dead_after_seconds: 30
  graceful_close_timeout_seconds: 2
  max_signaling_message_bytes: 262144
  max_signaling_payload_bytes: 194560
  max_control_message_bytes: 8192
  max_pending_ice_candidates: 128
  max_pending_packets: 256
  max_datachannel_buffered_bytes: 1048576
  datachannel_low_water_bytes: 262144
rate_limit:
  source_per_minute: 20
  source_burst: 5
  device_per_minute: 5
  device_burst: 2
  max_source_buckets: 8192
  bucket_ttl_seconds: 600
  max_pending_connections: 32
logging:
  level: "info"
  format: "json"
  salt_file: "/etc/homelink/logging.salt"
YAML
chown root:"$homelink_gid" /etc/homelink/config.yaml
chmod 0640 /etc/homelink/config.yaml
printf '%s\n' 'TUN_NAME=hlink0' 'WAN_IF=wan0' >/etc/homelink/network.env
chown root:"$homelink_gid" /etc/homelink/network.env
chmod 0640 /etc/homelink/network.env

device_ids=(
    11111111-1111-4111-8111-111111111111
    22222222-2222-4222-8222-222222222222
    33333333-3333-4333-8333-333333333333
    44444444-4444-4444-8444-444444444444
    55555555-5555-4555-8555-555555555555
)
create_device() {
    local index=$1
    local host=$((index + 2))
    local id=${device_ids[$index]}
    local key
    key=$(printf '%032d' "$((index + 1))" | base64 | tr '+/' '-_' | tr -d '=\n')
    cat >"/etc/homelink/devices.d/$id.json" <<JSON
{"schema_version":2,"device_id":"$id","display_name":"netns-$index","client_ipv4":"10.73.0.$host","client_ipv6":"fd73:686f:6d65::$host","psk_b64u":"$key","enabled":true,"created_at":"2026-01-01T00:00:00Z"}
JSON
    chown root:"$homelink_gid" "/etc/homelink/devices.d/$id.json"
    chmod 0640 "/etc/homelink/devices.d/$id.json"
    cat >"$root/device-$index.bundle.json" <<JSON
{"schema_version":2,"profile_id":"$id","device_id":"$id","display_name":"netns-$index","client_ipv4":"10.73.0.$host","client_ipv6":"fd73:686f:6d65::$host","signaling_url":"wss://vpn.example.com/v1/signal","psk_b64u":"$key","bootstrap_bypass_ips":["8.8.8.8"],"bootstrap_bypass_ipv6":[]}
JSON
    chmod 0600 "$root/device-$index.bundle.json"
}
for index in 0 1 2 3 4; do
    create_device "$index"
done

"$go_binary" build -trimpath -buildvcs=false -o "$root/bin/homelinkd" ./cmd/homelinkd
"$go_binary" build -trimpath -buildvcs=false -o "$root/bin/homelinkctl" ./cmd/homelinkctl
"$go_binary" build -trimpath -buildvcs=false -o "$root/bin/pion-client" ./integration/pion_client
chmod 0755 "$root" "$root/bin" "$root/bin/homelinkd" "$root/bin/homelinkctl" "$root/bin/pion-client"

ip netns add "$gateway_ns"
ip netns add "$wan_ns"
for namespace in "${client_names[@]}"; do
    ip netns add "$namespace"
done
ip -n "$gateway_ns" link set lo up
ip -n "$wan_ns" link set lo up
for namespace in "${client_names[@]}"; do
    ip -n "$namespace" link set lo up
done

ip link add gw-wan type veth peer name wan-gw
ip link set gw-wan netns "$gateway_ns"
ip link set wan-gw netns "$wan_ns"
ip -n "$gateway_ns" link set gw-wan name wan0
ip -n "$wan_ns" link set wan-gw name gw0
ip -n "$gateway_ns" addr add 172.31.0.1/24 dev wan0
ip -n "$wan_ns" addr add 172.31.0.2/24 dev gw0
ip -n "$wan_ns" addr add 8.8.8.8/32 dev lo
ip -n "$gateway_ns" link set wan0 up
ip -n "$wan_ns" link set gw0 up
ip -n "$gateway_ns" route add default via 172.31.0.2
ip -n "$wan_ns" route add 10.73.0.0/24 via 172.31.0.1

for index in 0 1 2 3 4; do
    peer=$((index + 1))
    ip link add "gw-c$peer" type veth peer name "c$peer-gw"
    ip link set "gw-c$peer" netns "$gateway_ns"
    ip link set "c$peer-gw" netns "${client_names[$index]}"
    ip -n "$gateway_ns" addr add "172.20.$peer.1/24" dev "gw-c$peer"
    ip -n "${client_names[$index]}" addr add "172.20.$peer.2/24" dev "c$peer-gw"
    ip -n "$gateway_ns" link set "gw-c$peer" up
    ip -n "${client_names[$index]}" link set "c$peer-gw" up
    ip -n "${client_names[$index]}" route add default via "172.20.$peer.1"
done
ip netns exec "$gateway_ns" sysctl -q -w net.ipv4.ip_forward=1

ip netns exec "$gateway_ns" nft add table inet "foreign_$suffix"
ip netns exec "$gateway_ns" nft add chain inet "foreign_$suffix" preserve
foreign_before=$(ip netns exec "$gateway_ns" nft list table inet "foreign_$suffix")

ip netns exec "$gateway_ns" "$PWD/deploy/scripts/homelink-net-up"
first_rules=$(ip netns exec "$gateway_ns" nft list table inet homelink | sed -E 's/handle [0-9]+//g')
ip netns exec "$gateway_ns" "$PWD/deploy/scripts/homelink-net-up"
second_rules=$(ip netns exec "$gateway_ns" nft list table inet homelink | sed -E 's/handle [0-9]+//g')
test "$first_rules" = "$second_rules"
test "$foreign_before" = "$(ip netns exec "$gateway_ns" nft list table inet "foreign_$suffix")"
grep -Fq 'maxseg size set 1240' <<<"$second_rules"
if test "${HOMELINK_NETNS_STRACE:-}" = 1; then
    ip netns exec "$gateway_ns" strace -f -o "$root/output/verify-config.strace" \
        "$root/bin/homelinkctl" verify-config \
        --config /etc/homelink/config.yaml >"$root/output/verify-config.log" 2>&1
else
    ip netns exec "$gateway_ns" "$root/bin/homelinkctl" \
        verify-config --config /etc/homelink/config.yaml \
        >"$root/output/verify-config.log" 2>&1
fi
grep -Fxq '{"status":"ok"}' "$root/output/verify-config.log"

ip netns exec "$wan_ns" "$root/bin/pion-client" --udp-echo 8.8.8.8:9000 >"$root/output/echo.log" 2>&1 &
pids+=("$!")
ip netns exec "$wan_ns" "$root/bin/pion-client" --tcp-http 8.8.8.8:9001 >"$root/output/http.log" 2>&1 &
pids+=("$!")
ip netns exec "$gateway_ns" "$root/bin/pion-client" --ws-proxy 0.0.0.0:18787 >"$root/output/proxy.log" 2>&1 &
pids+=("$!")
ip netns exec "$gateway_ns" runuser -u homelink -- "$root/bin/homelinkd" --config /etc/homelink/config.yaml >"$root/output/daemon.log" 2>&1 &
pids+=("$!")

for attempt in $(seq 1 12); do
    if ip netns exec "$gateway_ns" bash -c 'exec 3<>/dev/tcp/127.0.0.1/8787' 2>/dev/null; then
        break
    fi
    sleep 1
done
ip netns exec "$gateway_ns" bash -c 'exec 3<>/dev/tcp/127.0.0.1/8787'

for index in 0 1 2 3; do
    peer=$((index + 1))
    extra_args=(--repeat-packet 5s)
    if test "$index" -eq 0; then
        extra_args=(--repeat-packet 5s --negative-probes --tag-output "$root/old-session-tag")
    elif test "$index" -eq 3; then
        extra_args=(--burst 4096)
    fi
    ip netns exec "${client_names[$index]}" "$root/bin/pion-client" \
        --signaling "ws://172.20.$peer.1:18787/v1/signal" \
        --bundle "$root/device-$index.bundle.json" \
        --target-ip 8.8.8.8 --target-port 9000 --expect-nat-source 172.31.0.1 \
        --payload "device-$index" --stay 90s "${extra_args[@]}" >"$root/output/client-$index.log" 2>&1 &
    client_pid=$!
    pids+=("$client_pid")
    client_pids+=("$client_pid")
done

for attempt in $(seq 1 25); do
    ready=0
    for index in 0 1 2 3; do
        if grep -Fq '"state":"packet-ok"' "$root/output/client-$index.log"; then
            ready=$((ready + 1))
        fi
    done
    test "$ready" -eq 4 && break
    sleep 1
done
for index in 0 1 2 3; do
    grep -Fq '"state":"active"' "$root/output/client-$index.log"
    grep -Fq '"state":"packet-ok"' "$root/output/client-$index.log"
done
for attempt in $(seq 1 20); do
    if grep -Fq '"state":"negative-probes-ok"' "$root/output/client-0.log" &&
        grep -Fq '"state":"burst-sent"' "$root/output/client-3.log"; then
        break
    fi
    sleep 1
done
grep -Fq '"state":"negative-probes-ok"' "$root/output/client-0.log"
grep -Fq '"state":"burst-sent"' "$root/output/client-3.log"
test -s "$root/old-session-tag"
test "$(stat -c '%a' "$root/old-session-tag")" = 600

# The saturated fourth client must not stop packet progress for the other three.
for attempt in $(seq 1 15); do
    progressing=0
    for index in 0 1 2; do
        count=$(grep -Fc '"state":"packet-ok"' "$root/output/client-$index.log" || true)
        test "$count" -ge 2 && progressing=$((progressing + 1))
    done
    test "$progressing" -eq 3 && break
    sleep 1
done
for index in 0 1 2; do
    test "$(grep -Fc '"state":"packet-ok"' "$root/output/client-$index.log")" -ge 2
done

set +e
ip netns exec "${client_names[4]}" "$root/bin/pion-client" \
    --signaling "ws://172.20.5.1:18787/v1/signal" --bundle "$root/device-4.bundle.json" \
    >"$root/output/capacity.log" 2>&1
capacity_status=$?
ip netns exec "${client_names[4]}" "$root/bin/pion-client" \
    --signaling "ws://172.20.5.1:18787/v1/signal" --bundle "$root/device-1.bundle.json" \
    >"$root/output/duplicate.log" 2>&1
duplicate_status=$?
set -e
test "$capacity_status" -ne 0
test "$duplicate_status" -ne 0
grep -Fq 'SERVER_CAPACITY' "$root/output/capacity.log"
grep -Fq 'DEVICE_ALREADY_CONNECTED' "$root/output/duplicate.log"

# OUTPUT policy must prevent host-local injection into an active client route.
for index in 1 2 3; do
    kill -STOP "${client_pids[$index]}"
done
sleep 1
metrics_before=$(ip netns exec "$gateway_ns" curl --fail --silent http://127.0.0.1:8788/metrics)
to_client_before=$(sed -n 's/.*"packets_to_client_total":\([0-9][0-9]*\).*/\1/p' <<<"$metrics_before")
test -n "$to_client_before"
! ip netns exec "$gateway_ns" ping -c 1 -W 1 -I hlink0 10.73.0.2 >/dev/null 2>&1
metrics_after=$(ip netns exec "$gateway_ns" curl --fail --silent http://127.0.0.1:8788/metrics)
to_client_after=$(sed -n 's/.*"packets_to_client_total":\([0-9][0-9]*\).*/\1/p' <<<"$metrics_after")
test "$to_client_before" = "$to_client_after"
grep -Eq '"drops_bad_frame_total":[1-9][0-9]*' <<<"$metrics_after"
grep -Eq '"drops_policy_total":[1-9][0-9]*' <<<"$metrics_after"
grep -Eq '"drops_ipv6_block_total":[1-9][0-9]*' <<<"$metrics_after"
for index in 1 2 3; do
    kill -CONT "${client_pids[$index]}"
done

# A new generation keeps the address pair and rejects a frame tagged for the old generation.
kill "${client_pids[0]}"
wait "${client_pids[0]}" 2>/dev/null || true
for attempt in $(seq 1 10); do
    current_metrics=$(ip netns exec "$gateway_ns" curl --fail --silent http://127.0.0.1:8788/metrics)
    active_count=$(sed -n 's/.*"sessions_active_current":\([0-9][0-9]*\).*/\1/p' <<<"$current_metrics")
    test "$active_count" -eq 3 && break
    sleep 1
done
test "$active_count" -eq 3

ip netns exec "${client_names[0]}" ip tuntap add dev hlios mode tun
ip -n "${client_names[0]}" addr add 10.73.0.2/32 dev hlios
# A deliberately larger test-side MTU makes either missing clamp observable.
ip -n "${client_names[0]}" link set dev hlios mtu 1500 up
ip -n "${client_names[0]}" route add 8.8.8.8/32 dev hlios src 10.73.0.2
ip netns exec "${client_names[0]}" "$root/bin/pion-client" \
    --signaling "ws://172.20.1.1:18787/v1/signal" --bundle "$root/device-0.bundle.json" \
    --target-ip 8.8.8.8 --target-port 9000 --old-tag-file "$root/old-session-tag" \
    --tun-name hlios --stay 60s >"$root/output/reconnect.log" 2>&1 &
reconnect_pid=$!
pids+=("$reconnect_pid")
for attempt in $(seq 1 20); do
    grep -Fq '"state":"tunnel-ready"' "$root/output/reconnect.log" && break
    kill -0 "$reconnect_pid"
    sleep 1
done
grep -Fq '"state":"active"' "$root/output/reconnect.log"
grep -Fq '"client_ipv4":"10.73.0.2"' "$root/output/reconnect.log"
grep -Fq '"state":"old-tag-rejected"' "$root/output/reconnect.log"
grep -Fq '"state":"tunnel-ready"' "$root/output/reconnect.log"

# Drop ICMP fragmentation-needed during the transfer: successful >64 KiB TCP
# therefore depends on the two directional MSS clamps rather than PMTUD recovery.
pmtud_table="pmtud_$suffix"
ip netns exec "$gateway_ns" nft add table inet "$pmtud_table"
ip netns exec "$gateway_ns" nft "add chain inet $pmtud_table forward { type filter hook forward priority -10; policy accept; }"
ip netns exec "$gateway_ns" nft add rule inet "$pmtud_table" forward \
    ip protocol icmp icmp type destination-unreachable icmp code frag-needed drop

capture_and_fetch() {
    local label=$1
    ip netns exec "$gateway_ns" timeout 20 tcpdump -nn -l -i wan0 -Q out -c 1 \
        'tcp dst port 9001 and (tcp[tcpflags] & tcp-syn != 0)' >"$root/output/$label-wan.mss" 2>&1 &
    local wan_capture=$!
    ip netns exec "$gateway_ns" timeout 20 tcpdump -nn -l -i hlink0 -Q out -c 1 \
        'tcp src port 9001 and (tcp[tcpflags] & tcp-syn != 0)' >"$root/output/$label-tun.mss" 2>&1 &
    local tun_capture=$!
    sleep 1
    ip netns exec "${client_names[0]}" curl --fail --silent --show-error --max-time 15 \
        --interface 10.73.0.2 -D "$root/output/$label.headers" \
        -o "$root/output/$label.body" "http://8.8.8.8:9001/$label"
    wait "$wan_capture"
    wait "$tun_capture"
    test "$(wc -c <"$root/output/$label.body")" -eq 131072
    grep -Eiq '^X-Homelink-Peer: 172[.]31[.]0[.]1[[:space:]]*$' "$root/output/$label.headers"
}

assert_clamped() {
    grep -Fq 'mss 1240' "$1"
}

capture_and_fetch positive
assert_clamped "$root/output/positive-wan.mss"
assert_clamped "$root/output/positive-tun.mss"

# Each negative fixture removes exactly one rule and proves the detector turns red.
# Check the reverse direction first: the forward-negative transfer can legitimately
# populate the WAN peer's PMTU cache and would otherwise hide a missing clamp.
ip netns exec "$gateway_ns" nft -a list chain inet homelink forward >"$root/output/reverse-rules.nft"
reverse_handle=$(awk '/oifname "hlink0".*maxseg.*set 1240/ {print $NF; exit}' "$root/output/reverse-rules.nft")
test -n "$reverse_handle"
ip netns exec "$gateway_ns" nft delete rule inet homelink forward handle "$reverse_handle"
capture_and_fetch missing-reverse
if assert_clamped "$root/output/missing-reverse-tun.mss"; then
    echo 'MSS negative fixture did not detect the missing reverse clamp' >&2
    exit 1
fi
grep -Fq 'mss 1460' "$root/output/missing-reverse-tun.mss"
ip netns exec "$gateway_ns" "$PWD/deploy/scripts/homelink-net-up"

ip netns exec "$gateway_ns" nft -a list chain inet homelink forward >"$root/output/forward-rules.nft"
forward_handle=$(awk '/iifname "hlink0".*maxseg.*set 1240/ {print $NF; exit}' "$root/output/forward-rules.nft")
test -n "$forward_handle"
ip netns exec "$gateway_ns" nft delete rule inet homelink forward handle "$forward_handle"
capture_and_fetch missing-forward
if assert_clamped "$root/output/missing-forward-wan.mss"; then
    echo 'MSS negative fixture did not detect the missing forward clamp' >&2
    exit 1
fi
grep -Fq 'mss 1460' "$root/output/missing-forward-wan.mss"
ip netns exec "$gateway_ns" "$PWD/deploy/scripts/homelink-net-up"

for pid in "${pids[@]}"; do
    kill "$pid" 2>/dev/null || true
done
for pid in "${pids[@]}"; do
    wait "$pid" 2>/dev/null || true
done
pids=()
ip netns exec "$gateway_ns" "$PWD/deploy/scripts/homelink-net-down"
test "$foreign_before" = "$(ip netns exec "$gateway_ns" nft list table inet "foreign_$suffix")"
! ip netns exec "$gateway_ns" nft list table inet homelink >/dev/null 2>&1
! ip -n "$gateway_ns" link show hlink0 >/dev/null 2>&1

echo "HomeLink privileged netns gate passed"
