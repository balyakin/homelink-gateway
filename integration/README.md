# Privileged integration tests

Run only on a disposable Linux host/VM with root and no production `inet homelink` table. The netns test needs Go,
`iproute2`, nftables, util-linux, curl, ping, tcpdump, timeout, and a kernel with network namespaces, TUN, conntrack, and
Pion UDP support:

```bash
go build -buildvcs=false -o /tmp/homelinkd ./cmd/homelinkd
go build -buildvcs=false -o /tmp/homelink-pion-client ./integration/pion_client
sudo integration/netns_test.sh
```

The script owns only names beginning `hlink-test-`. It proves four-client routing/NAT, spoof/private/IPv6/bad-frame
drops, fifth and duplicate rejection, queue isolation, reconnect with a new session tag, host-local injection blocking,
PMTUD behavior, two-way MSS 1240, clamp-removal detector failure, and foreign-table preservation. Cleanup failure or any
missing assertion is a failed test.

Run `sudo integration/systemd_test.sh` separately on unmodified Debian 12 and Ubuntu Server 24.04 LTS images. It installs
the shipped units, verifies the account/capability/listener/watchdog contract, reload behavior, and active Pion session.

Physical iPhone, controlled TURN, target-OS, and Intel N100 gates require external lab infrastructure and may never be
marked green when unavailable. Each lab writes the exact release artifacts below; validate them against the exact
40-hex commit before release:

```bash
go run ./integration/reportcheck physical-iphone "$GITHUB_SHA" artifacts/physical-iphone-report.json
go run ./integration/reportcheck n100-slo "$GITHUB_SHA" artifacts/n100-slo-report.json
```

Reports use `schema_version: 1`, `kind` (`physical-iphone` or `n100-slo`), the exact commit, `status: "passed"`, RFC3339
start/end timestamps, environment, checks, measurements, and evidence. The physical report must cover Pion smoke, direct
host and srflx, TURN UDP and TLS/TCP, four distinct devices, fifth/duplicate handling, exact DataChannel properties,
malformed and extra channel rejection, clean/unclean Wi-Fi and cellular reconnect, 30-minute mixed traffic, at least
1,000 unreliable messages under 1% induced loss with zero retransmissions, no plaintext fallback, and zero
cross-delivery. The N100 report must contain every threshold frozen in [bench.md](bench.md). First-failure evidence is
retained; retry does not erase it without analysis.
