# Installation

HomeLink supports only Debian 12 and Ubuntu Server 24.04 LTS on `amd64` or `arm64`. Run these steps from a clean target
host as root or through `sudo`. Commands assume the repository is the current directory and release binaries have been
verified against `SHA256SUMS`.

## Network prerequisites

Direct mode requires a public DNS name, a publicly trusted certificate, TCP 443 forwarded to Caddy, and the unchanged
UDP range 50000–50100 forwarded to the Linux host. Under CGNAT, both a separately reachable public WSS endpoint and an
operator-controlled TURN/reverse path are required. TURN transports WebRTC data; it cannot publish an unreachable WSS
endpoint. An iPhone on an IPv6-only mobile network additionally needs `webrtc.enable_udp6: true` and public gateway IPv6
or an IPv6-capable TURN server.

The router and host firewall must permit only:

```text
TCP 443         -> Linux host TCP 443
UDP 50000-50100 -> Linux host UDP 50000-50100, unchanged
```

Keep TCP 8787, TCP 8788, `hlink0`, `/healthz`, `/metrics`, and the device directory private. Do not open all UDP ports.
HomeLink never uses UPnP or NAT-PMP.

## Packages, binaries, and account

Install the runtime tools and one supported time synchronizer:

```bash
sudo apt-get update
sudo apt-get install --yes ca-certificates curl iproute2 nftables util-linux systemd-timesyncd
sudo systemctl enable --now systemd-timesyncd.service
test "$(timedatectl show --property=NTPSynchronized --value)" = true
```

If the host already standardizes on chrony, use it instead and verify `chronyc tracking`; do not run two time services.
The last synchronization check is mandatory because signaling permits only ±120 seconds of clock skew.

Select the release architecture and install the files:

```bash
case "$(dpkg --print-architecture)" in
  amd64|arm64) arch="$(dpkg --print-architecture)" ;;
  *) echo "unsupported architecture" >&2; exit 1 ;;
esac
sudo install -o root -g root -m 0755 "dist/homelinkd-linux-${arch}" /usr/local/bin/homelinkd
sudo install -o root -g root -m 0755 "dist/homelinkctl-linux-${arch}" /usr/local/bin/homelinkctl
sudo install -d -o root -g root -m 0755 /usr/local/libexec /usr/local/share/homelink
sudo install -o root -g root -m 0755 deploy/scripts/homelink-net-up /usr/local/libexec/homelink-net-up
sudo install -o root -g root -m 0755 deploy/scripts/homelink-net-down /usr/local/libexec/homelink-net-down
sudo install -o root -g root -m 0644 deploy/nftables/homelink.nft.template /usr/local/share/homelink/homelink.nft.template
sudo install -o root -g root -m 0644 deploy/systemd/homelink-net.service /etc/systemd/system/homelink-net.service
sudo install -o root -g root -m 0644 deploy/systemd/homelinkd.service /etc/systemd/system/homelinkd.service
```

Create the account once, or verify every property of an existing account:

```bash
if ! getent passwd homelink >/dev/null; then
  sudo useradd --system --user-group --home-dir /nonexistent --shell /usr/sbin/nologin homelink
fi
test "$(getent passwd homelink | cut -d: -f6)" = /nonexistent
test "$(getent passwd homelink | cut -d: -f7)" = /usr/sbin/nologin
test "$(id -gn homelink)" = homelink
test "$(id -u homelink)" -lt 1000
test "$(id -G homelink | wc -w)" -eq 1
sudo install -d -o root -g homelink -m 0750 /etc/homelink
sudo install -d -o root -g homelink -m 0750 /etc/homelink/devices.d /etc/homelink/secrets
sudo install -d -o root -g root -m 0700 /etc/homelink/devices.d/.staging
```

## Configuration and secrets

Create the empty lock and 32-byte salt only when absent. Never truncate or replace an existing file. If either guarded
creation is interrupted, remove the incomplete file only after checking that the daemon and every `homelinkctl` process
are stopped, then repeat that single creation.

```bash
if ! sudo test -e /etc/homelink/devices.d/.pairing.lock; then
  sudo bash -c 'set -o noclobber; umask 0137; : > /etc/homelink/devices.d/.pairing.lock'
  sudo chown root:homelink /etc/homelink/devices.d/.pairing.lock
  sudo chmod 0640 /etc/homelink/devices.d/.pairing.lock
fi
if ! sudo test -e /etc/homelink/logging.salt; then
  sudo bash -c 'set -o noclobber; umask 0137; head -c 32 /dev/urandom > /etc/homelink/logging.salt'
  sudo chown root:homelink /etc/homelink/logging.salt
  sudo chmod 0640 /etc/homelink/logging.salt
fi
test "$(sudo stat -c '%F:%a:%U:%G:%s' /etc/homelink/devices.d/.pairing.lock)" = 'regular empty file:640:root:homelink:0'
test "$(sudo stat -c '%F:%a:%U:%G:%s' /etc/homelink/logging.salt)" = 'regular file:640:root:homelink:32'
```

Copy `deploy/config.example.yaml` to a private working file. Replace `vpn.example.com`, both
`REPLACE_WITH_PUBLIC_IPV4` values, and `network.wan_interface`. Documentation addresses are deliberately rejected. For
TURN, add only `turn:`/`turns:` URLs, a username, and a `credential_file` directly below `/etc/homelink/secrets`; install
the credential `0640 root:homelink` and never put it inline in YAML.

```bash
cp deploy/config.example.yaml /tmp/homelink-config.yaml
# Edit /tmp/homelink-config.yaml now; do not leave placeholders.
sudo install -o root -g homelink -m 0640 /tmp/homelink-config.yaml /etc/homelink/config.yaml
rm -- /tmp/homelink-config.yaml
```

Create an exact network bridge file; `WAN_IF` must equal YAML `network.wan_interface`:

```bash
WAN_IF=enp3s0  # replace with the verified public egress interface
printf 'TUN_NAME=hlink0\nWAN_IF=%s\n' "$WAN_IF" >/tmp/homelink-network.env
sudo install -o root -g homelink -m 0640 /tmp/homelink-network.env /etc/homelink/network.env
rm -- /tmp/homelink-network.env
printf 'net.ipv4.ip_forward=1\n' >/tmp/90-homelink.conf
sudo install -o root -g root -m 0644 /tmp/90-homelink.conf /etc/sysctl.d/90-homelink.conf
rm -- /tmp/90-homelink.conf
sudo sysctl --system
test "$(cat /proc/sys/net/ipv4/ip_forward)" = 1
```

Do not enable or alter IPv6 forwarding.

## Caddy 2.11.4

Download only the official release package and verify SHA-512 before installation:

```bash
case "$arch" in
  amd64) caddy_sha512=1c6f5404f3622e46d401d81f4af59677d46b886229c6694d60fd936b87c72d3bb5d1fcf42b55c8d555769fa75acf434ab618fc7e0df2c79cf8512ee580d38d06 ;;
  arm64) caddy_sha512=c43c62b7b583b31c682b3c3e1a31cf03759fbab01dcb0fc7d7fc3a5ce1bef43403583e26133920634a730a9fe31dae1386af4d3f9f3fc19fcc2c29ebf19de235 ;;
esac
curl --fail --location --proto '=https' --tlsv1.2 \
  -o "/tmp/caddy_2.11.4_linux_${arch}.deb" \
  "https://github.com/caddyserver/caddy/releases/download/v2.11.4/caddy_2.11.4_linux_${arch}.deb"
printf '%s  %s\n' "$caddy_sha512" "/tmp/caddy_2.11.4_linux_${arch}.deb" | sha512sum --check --strict
sudo dpkg -i "/tmp/caddy_2.11.4_linux_${arch}.deb"
rm -- "/tmp/caddy_2.11.4_linux_${arch}.deb"
test "$(caddy version | awk '{print $1}')" = v2.11.4
```

Copy the example, replace only the hostname with the same DNS name used by `public.signaling_url`, and validate before
reload. Do not enable Caddy HTTP/3, compression, its admin API, or access logging on `/v1/signal`.

```bash
cp deploy/caddy/Caddyfile.example /tmp/Caddyfile.homelink
# Replace vpn.example.com in /tmp/Caddyfile.homelink now.
caddy adapt --config /tmp/Caddyfile.homelink --validate >/dev/null
caddy validate --config /tmp/Caddyfile.homelink
sudo install -o root -g root -m 0644 /tmp/Caddyfile.homelink /etc/caddy/Caddyfile
rm -- /tmp/Caddyfile.homelink
sudo systemctl reload caddy.service
```

## First start

Validate all root-owned files and kernel prerequisites, then start the exact units in dependency order:

```bash
sudo homelinkctl verify-config --config /etc/homelink/config.yaml
sudo systemd-analyze verify /etc/systemd/system/homelink-net.service /etc/systemd/system/homelinkd.service
sudo systemctl daemon-reload
sudo systemctl enable --now homelink-net.service
sudo systemctl enable --now homelinkd.service caddy.service
sudo systemctl --no-pager --full status homelink-net.service homelinkd.service caddy.service
curl --fail --silent --show-error http://127.0.0.1:8788/healthz
ss -lntup | grep -E '127\.0\.0\.1:878[78]'
```

The health response must be `{"status":"ok","protocol":1,"tun":"up"}`. Continue with [PAIRING.md](PAIRING.md).
