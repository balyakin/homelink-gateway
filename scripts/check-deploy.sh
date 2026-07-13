#!/bin/bash
set -euo pipefail
PATH=/usr/sbin:/usr/bin:/sbin:/bin
LC_ALL=C

grep -Fq 'managed-by=homelink-v1' deploy/nftables/homelink.nft.template
grep -Fq "stat -c '%F:%a:%U:%G' /etc/homelink/network.env" deploy/scripts/homelink-net-up
grep -Fq 'ip tuntap show dev "$TUN_NAME"' deploy/scripts/homelink-net-up
grep -Fq 'count == 2' deploy/scripts/homelink-net-up
grep -Fq '127.0.0.1:8787' deploy/caddy/Caddyfile.example
! grep -Eq 'reverse_proxy.*(8788|healthz|metrics)' deploy/caddy/Caddyfile.example
grep -Fq 'header_up X-Forwarded-For {remote_host}' deploy/caddy/Caddyfile.example
grep -Fq 'log_skip @signal' deploy/caddy/Caddyfile.example
grep -Fq 'protocols h1 h2' deploy/caddy/Caddyfile.example
grep -Fq 'AF_NETLINK' deploy/systemd/homelinkd.service
grep -Fq 'LimitCORE=0' deploy/systemd/homelinkd.service
grep -Fq 'CapabilityBoundingSet=' deploy/systemd/homelinkd.service
grep -Fq 'AmbientCapabilities=' deploy/systemd/homelinkd.service
grep -Fq 'DeviceAllow=/dev/net/tun rw' deploy/systemd/homelinkd.service
! grep -R -E 'nft flush ruleset|(^|[[:space:]])(source|eval)[[:space:]]|caddy upgrade' deploy
grep -Fq 'v2.11.4' docs/INSTALL.md
bash -n deploy/scripts/homelink-net-up deploy/scripts/homelink-net-down scripts/*.sh integration/*.sh

command -v systemd-analyze >/dev/null
unit_root=$(mktemp -d)
cleanup() {
    rm -rf -- "$unit_root"
}
trap cleanup EXIT INT TERM
cp deploy/systemd/homelink-net.service deploy/systemd/homelinkd.service "$unit_root"/
# Verify the exact executable paths above, then isolate syntax validation from the
# installation state of the CI host. Runtime tests install and exercise the
# unmodified units in integration/systemd_test.sh.
sed -i -e 's#^ExecStart=.*#ExecStart=/bin/true#' -e 's#^ExecStop=.*#ExecStop=/bin/true#' "$unit_root"/*.service
systemd-analyze verify "$unit_root"/*.service
