# Operations

## Health, metrics, and logs

Both diagnostic endpoints are local-only. Health is ready only when startup completed and the TUN reader heartbeat is no
older than ten seconds:

```bash
curl --fail --silent --show-error http://127.0.0.1:8788/healthz
curl --fail --silent --show-error http://127.0.0.1:8788/metrics
sudo journalctl --unit=homelinkd.service --since=-1h --no-pager
```

Healthy output is exactly `{"status":"ok","protocol":1,"tun":"up"}`. Capacity exhaustion does not make health fail;
a stale/broken TUN, fatal worker, shutdown, or unsynchronized clock does. Metrics are a fixed label-free JSON document:
watch current reserved/active sessions, queue/backpressure/policy drops, TUN errors, reload failures, worker panics,
rate-limit table exhaustion, and `clock_unsynchronized`. Logs contain only salted pseudonyms; never increase visibility
by logging SDP, ICE, device files, bundles, or packets.

Confirm that diagnostics remain private after firewall or Caddy changes:

```bash
ss -lntp | grep -E '127\.0\.0\.1:878[78]'
sudo nft list table inet homelink
```

## Reload and restart

Device records, TURN credential contents, and logging level may be reloaded. Listener, public, network, protocol limit,
or other restart-only changes cause the candidate generation to be rejected while the previous generation continues.
Always validate first:

```bash
sudo homelinkctl verify-config --config /etc/homelink/config.yaml
sudo systemctl kill --signal=HUP homelinkd.service
sudo journalctl --unit=homelinkd.service --since=-2m --no-pager
```

Reload is atomic: affected active/reserved devices are canceled only after the complete candidate snapshot and secrets
validate. A rejected reload increments `reload_failures_total`. Use `systemctl restart homelinkd.service` only for a
validated restart-only change; the network unit remains up.

If a mutation exits with code 5/`commit_uncertain`, publication is visible but its survival across a crash is uncertain.
Do not send SIGHUP, delete the new bundle, retry the operation, or import either key yet. Keep the daemon running on its
old generation, preserve the exact bundle path, and run:

```bash
sudo homelinkctl verify-config --config /etc/homelink/config.yaml
sudo homelinkctl list --config /etc/homelink/config.yaml
```

If verification fails, stop and preserve all files for recovery. If it succeeds, compare the retained bundle and matching
record locally by `device_id`, addresses, and decoded 32-byte PSK without printing any value; the comparison must emit
only match/mismatch. After a match, fsync both containing directories, rerun `verify-config`, and only then import/reload.
After a mismatch, keep both files, do not reload, revoke the visible record if its identity is known, and re-pair to a new
exclusive output path. Never paste either JSON document into a shell, issue, email, or chat.

## Revoke, enable, rotate, and manual deletion

Normal revocation retains the stable address and record:

```bash
sudo homelinkctl list --config /etc/homelink/config.yaml
sudo homelinkctl revoke --config /etc/homelink/config.yaml --device DEVICE_UUID
sudo systemctl kill --signal=HUP homelinkd.service
curl --fail --silent http://127.0.0.1:8788/metrics
```

Confirm that the device is disabled and its reserved/active session has disappeared. Re-enable without changing its PSK
or address with `homelinkctl enable ... --device DEVICE_UUID`, then HUP. Use rotation and trusted bundle transfer from
[PAIRING.md](PAIRING.md) if the key may be exposed.

Manual deletion is exceptional and root-only. Record the device's `client_ipv4`, revoke and reload as above, verify the
session is absent, then:

```bash
sudo apt-get install --yes conntrack
sudo systemctl stop homelinkd.service
sudo conntrack --delete --orig-src CLIENT_IPV4 || test "$?" -eq 1
sudo conntrack --delete --orig-dst CLIENT_IPV4 || test "$?" -eq 1
sudo rm -- "/etc/homelink/devices.d/DEVICE_UUID.json"
sudo homelinkctl verify-config --config /etc/homelink/config.yaml
sudo systemctl start homelinkd.service
```

Skipping conntrack cleanup risks stale delivery if an address is ever manually reused. The CLI intentionally never
deletes a record or reuses its address.

## Encrypted backup

Use exactly age v1.3.1. `/etc/homelink/backup-recipient.txt` must be a root-owned regular `0644` file containing exactly
one age public recipient line; the corresponding private identity must not exist on the gateway.

The backup set is config, `network.env`, logging salt, every device record, empty `.pairing.lock`, and all TURN credential
files. `.staging` is excluded. The following shape creates no plaintext archive; run it from a root shell on a dedicated
backup filesystem. Replace only `BACKUP_DIR` and the new final filename:

```bash
test "$(age --version)" = v1.3.1
test "$(stat -c '%F:%a:%U:%G' /etc/homelink/backup-recipient.txt)" = 'regular file:644:root:root'
test "$(wc -l </etc/homelink/backup-recipient.txt)" -eq 1
recipient="$(cat /etc/homelink/backup-recipient.txt)"
case "$recipient" in age1*) ;; *) echo 'invalid age recipient' >&2; exit 1 ;; esac
BACKUP_DIR=/mnt/encrypted-backups
final="$BACKUP_DIR/homelink-$(date -u +%Y%m%dT%H%M%SZ).tar.age"
test ! -e "$final"
tmp="$(mktemp --tmpdir="$BACKUP_DIR" .homelink-backup.XXXXXXXX.age)"
chmod 0600 "$tmp"
manifest="$(mktemp)"
chmod 0600 "$manifest"
{
  printf '%s\n' etc/homelink/config.yaml etc/homelink/network.env etc/homelink/logging.salt \
    etc/homelink/devices.d/.pairing.lock
  find /etc/homelink/devices.d -maxdepth 1 -type f -name '*.json' -printf '%P\n' | sed 's#^#etc/homelink/devices.d/#'
  find /etc/homelink/secrets -maxdepth 1 -type f -printf '%P\n' | sed 's#^#etc/homelink/secrets/#'
} | LC_ALL=C sort -u >"$manifest"
tar --create --file=- --directory=/ --files-from="$manifest" --sort=name \
  --format=posix --owner=0 --group=0 --numeric-owner --mtime='UTC 1970-01-01' \
  --pax-option=delete=atime,delete=ctime | age --recipient "$recipient" --output "$tmp"
sync -f "$tmp"
mv --no-clobber -- "$tmp" "$final"
test ! -e "$tmp"
sync -f "$BACKUP_DIR"
rm -- "$manifest"
```

If the final name appeared concurrently, `tmp` remains and the `test` fails; do not overwrite the existing backup. On a
separate recovery host holding the private age identity, fully decrypt and list the stream before declaring it valid:

```bash
age --decrypt --identity /secure/path/homelink-age-key.txt -- "$final" | tar --list --file=-
```

A magic header or nonzero size is not verification. Never upload or sync an unencrypted archive.

## Restore

Restore only a fully verified archive. Stop both units, decrypt into an isolated root-only directory, inspect its exact
contents, then install one complete generation with the original device IDs, addresses, and PSKs:

```bash
sudo systemctl stop homelinkd.service homelink-net.service
restore_dir="$(sudo mktemp -d /root/homelink-restore.XXXXXXXX)"
sudo age --decrypt --identity /secure/path/homelink-age-key.txt -- "$final" | \
  sudo tar --extract --file=- --directory="$restore_dir" --no-same-owner
sudo find "$restore_dir" -type l -print -quit | grep -q . && exit 1 || true
# Inspect the manifest and metadata before replacing the stopped installation.
sudo install -o root -g homelink -m 0640 "$restore_dir/etc/homelink/config.yaml" /etc/homelink/config.yaml
sudo install -o root -g homelink -m 0640 "$restore_dir/etc/homelink/network.env" /etc/homelink/network.env
sudo install -o root -g homelink -m 0640 "$restore_dir/etc/homelink/logging.salt" /etc/homelink/logging.salt
sudo install -o root -g homelink -m 0640 "$restore_dir/etc/homelink/devices.d/.pairing.lock" /etc/homelink/devices.d/.pairing.lock
sudo find "$restore_dir/etc/homelink/devices.d" -maxdepth 1 -type f -name '*.json' \
  -exec install -o root -g homelink -m 0640 '{}' /etc/homelink/devices.d/ \;
sudo find "$restore_dir/etc/homelink/secrets" -maxdepth 1 -type f \
  -exec install -o root -g homelink -m 0640 '{}' /etc/homelink/secrets/ \;
sudo homelinkctl verify-config --config /etc/homelink/config.yaml
sudo systemctl start homelink-net.service homelinkd.service
curl --fail --silent http://127.0.0.1:8788/healthz
```

Confirm one device reconnects, then securely remove the isolated restore directory. Unknown config/device schemas are
never migrated automatically; use [MIGRATION.md](MIGRATION.md).

## Uninstall

Preserve the encrypted backup and device records unless destruction was explicitly authorized. Stop the daemon before
the network unit so the shipped down script removes only the owned `inet homelink` table and `hlink0`:

```bash
sudo systemctl disable --now homelinkd.service
sudo systemctl disable --now homelink-net.service
sudo nft list tables | grep -F 'table inet homelink' && exit 1 || true
ip link show hlink0 >/dev/null 2>&1 && exit 1 || true
sudo rm -- /etc/systemd/system/homelinkd.service /etc/systemd/system/homelink-net.service
sudo rm -- /usr/local/bin/homelinkd /usr/local/bin/homelinkctl
sudo rm -- /usr/local/libexec/homelink-net-up /usr/local/libexec/homelink-net-down
sudo rm -- /usr/local/share/homelink/homelink.nft.template
sudo systemctl daemon-reload
```

Do not disable global IPv4 forwarding automatically; another workload may share it. HomeLink never changes IPv6
forwarding. Remove `/etc/homelink`, the account, sysctl file, or encrypted backups only as a separate deliberate secret-
destruction action after verifying no retained device should reconnect.
