#!/bin/bash
set -euo pipefail
PATH=/usr/sbin:/usr/bin:/sbin:/bin
LC_ALL=C

test "$(id -u)" -eq 0
test -d /run/systemd/system
test "${HOMELINK_DISPOSABLE_VM:-}" = 1
for command_name in systemctl systemd-analyze install getent curl nft ip groupadd useradd ss getcap awk sed tr; do
    command -v "$command_name" >/dev/null
done

# This test is intentionally destructive within a disposable Debian/Ubuntu VM:
# it installs the shipped absolute paths and exercises the units unchanged.
test ! -e /etc/homelink
test ! -e /usr/local/bin/homelinkd
test ! -e /usr/local/libexec/homelink-net-up

os_id=$(sed -n 's/^ID=//p' /etc/os-release | tr -d '"')
os_version=$(sed -n 's/^VERSION_ID=//p' /etc/os-release | tr -d '"')
case "$os_id:$os_version" in
    debian:12|ubuntu:24.04) ;;
    *) echo 'systemd gate requires Debian 12 or Ubuntu 24.04' >&2; exit 1 ;;
esac

cleanup() {
    set +e
    systemctl stop homelinkd.service homelink-net.service 2>/dev/null
    systemctl disable homelinkd.service homelink-net.service 2>/dev/null
    rm -f /etc/systemd/system/homelinkd.service /etc/systemd/system/homelink-net.service
    rm -f /usr/local/bin/homelinkd /usr/local/libexec/homelink-net-up /usr/local/libexec/homelink-net-down
    rm -rf /etc/homelink /run/homelink
    systemctl daemon-reload 2>/dev/null
}
trap cleanup EXIT INT TERM

if ! getent group homelink >/dev/null; then
    groupadd --system homelink
fi
if ! getent passwd homelink >/dev/null; then
    useradd --system --gid homelink --home-dir /nonexistent --shell /usr/sbin/nologin homelink
fi

case $(uname -m) in
    x86_64) daemon_binary=dist/homelinkd-linux-amd64 ;;
    aarch64) daemon_binary=dist/homelinkd-linux-arm64 ;;
    *) echo 'unsupported systemd test architecture' >&2; exit 1 ;;
esac
test -x "$daemon_binary"
install -D -o root -g root -m 0755 "$daemon_binary" /usr/local/bin/homelinkd
install -D -o root -g root -m 0755 deploy/scripts/homelink-net-up /usr/local/libexec/homelink-net-up
install -D -o root -g root -m 0755 deploy/scripts/homelink-net-down /usr/local/libexec/homelink-net-down
install -D -o root -g root -m 0644 deploy/systemd/homelink-net.service /etc/systemd/system/homelink-net.service
install -D -o root -g root -m 0644 deploy/systemd/homelinkd.service /etc/systemd/system/homelinkd.service

systemd-analyze verify /etc/systemd/system/homelink-net.service /etc/systemd/system/homelinkd.service
systemctl daemon-reload

# A full lab provisioning step supplies exact config, device records, WAN
# interface and Pion peer. Refuse to turn the target-OS gate green without it.
test -x "${HOMELINK_SYSTEMD_PROVISIONER:-}"
"$HOMELINK_SYSTEMD_PROVISIONER"

foreign_before=$(nft list ruleset)
systemctl enable --now homelink-net.service homelinkd.service
systemctl is-active --quiet homelink-net.service
systemctl is-active --quiet homelinkd.service
test "$(systemctl show homelinkd.service -p User --value)" = homelink
test -z "$(systemctl show homelinkd.service -p AmbientCapabilities --value)"
test -z "$(systemctl show homelinkd.service -p CapabilityBoundingSet --value)"
test "$(systemctl show homelinkd.service -p MemoryHigh --value)" = 268435456
test "$(systemctl show homelinkd.service -p MemoryMax --value)" = 402653184
test "$(systemctl show homelinkd.service -p TasksMax --value)" = 128
test "$(systemctl show homelinkd.service -p WatchdogUSec --value)" = 30s
test -z "$(getcap /usr/local/bin/homelinkd)"
daemon_pid=$(systemctl show homelinkd.service -p MainPID --value)
test "$daemon_pid" -gt 1
test "$(awk '/^CapEff:/ {print $2}' "/proc/$daemon_pid/status")" = 0000000000000000
ss -ltn | grep -Fq '127.0.0.1:8787'
ss -ltn | grep -Fq '127.0.0.1:8788'
! ss -ltn | grep -Eq '(0[.]0[.]0[.]0|\[::\]):878[78]'
curl --fail --silent --show-error http://127.0.0.1:8788/healthz >/dev/null
curl --fail --silent --show-error http://127.0.0.1:8788/metrics >/dev/null
host_ipv4=$(ip -4 route get 1.1.1.1 | awk '{for (index=1; index<=NF; index++) if ($index == "src") {print $(index+1); exit}}')
test -n "$host_ipv4"
! curl --fail --silent --connect-timeout 1 "http://$host_ipv4:8788/healthz" >/dev/null 2>&1
pion_report=${HOMELINK_SYSTEMD_PION_REPORT:-}
test -s "$pion_report"
grep -Fq '"state":"active"' "$pion_report"

for attempt in $(seq 1 25); do
    watchdog_timestamp=$(systemctl show homelinkd.service -p WatchdogTimestampMonotonic --value)
    test "${watchdog_timestamp:-0}" -gt 0 && break
    sleep 1
done
test "${watchdog_timestamp:-0}" -gt 0

# A stopped main process cannot emit WATCHDOG=1. The shipped WatchdogSec and
# restart policy must replace it without operator intervention.
watchdog_pid=$daemon_pid
kill -STOP "$watchdog_pid"
for attempt in $(seq 1 65); do
    daemon_pid=$(systemctl show homelinkd.service -p MainPID --value)
    if test "$daemon_pid" -gt 1 && test "$daemon_pid" != "$watchdog_pid" &&
        systemctl is-active --quiet homelinkd.service; then
        break
    fi
    sleep 1
done
test "$daemon_pid" -gt 1
test "$daemon_pid" != "$watchdog_pid"
curl --fail --silent --show-error http://127.0.0.1:8788/healthz >/dev/null

systemctl kill --kill-who=main --signal=SIGHUP homelinkd.service
for attempt in $(seq 1 10); do
    test "$(systemctl show homelinkd.service -p StatusText --value)" = 'reload complete' && break
    sleep 1
done
test "$(systemctl show homelinkd.service -p StatusText --value)" = 'reload complete'
systemctl is-active --quiet homelinkd.service
systemctl restart homelinkd.service
systemctl is-active --quiet homelinkd.service
systemctl stop homelinkd.service homelink-net.service
! ip link show hlink0 >/dev/null 2>&1
! nft list table inet homelink >/dev/null 2>&1
test "$foreign_before" = "$(nft list ruleset)"

echo "HomeLink shipped-systemd gate passed"
