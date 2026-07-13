# Threat model

## Trust boundaries

HomeLink trusts the enrolled iPhone holding its per-device PSK, the Linux root operator and host kernel, Caddy, and any
operator-configured TURN service. The public network and home router are untrusted transport. `homelinkd` itself runs as
the locked `homelink` account without root or capabilities; the root oneshot network unit alone owns TUN/nftables setup.

## Threats and mitigations

| Threat | Required mitigation |
|---|---|
| Internet scanning and unknown devices | loopback daemon, Caddy TLS, bounded rate limits, dummy-key HMAC path, generic errors |
| Cross-site WebSocket initiation | default-deny Origin when an Origin header is present |
| Signaling tamper or replay | per-device HMAC, ±120-second timestamp window, committed monotonic sequence |
| Malformed signaling, SDP, ICE, control, or data frames | strict shapes, fixed bounds, exact DataChannel properties, validation before state commit |
| Stalled negotiation or reconnect storm | total handshake deadline, bounded pending admission, source/device token buckets |
| Data before authentication | fresh mutual control proofs and nonzero per-session tag before registry promotion/TUN access |
| Source spoofing or LAN/private access | exact device source match and fixed blocked-destination policy before every TUN write |
| Cross-device delivery | exact destination-to-owner index and token/tag validation; no fallback/broadcast route |
| Queue or memory exhaustion | fixed queue/map capacities, DataChannel watermarks, systemd memory/tasks limits |
| Daemon compromise | no root/capabilities/shell execution, scoped TUN access, nftables defense in depth, core dumps disabled |
| PMTUD blackhole | MTU 1280 and two-way TCP MSS clamp to 1240 |
| Secret leakage | strict owners/modes, safe pseudonymous logs, local metrics, revoke/rotate, age-encrypted backups |
| Dead TUN or bad clock | readiness heartbeat, systemd watchdog, kernel synchronization check |

The MVP captures but blocks IPv6 and disallows all LAN/private/special IPv4 destinations. Diagnostics bind only to
loopback and Caddy publishes only `/v1/signal`.

## Explicit exclusions

HomeLink does not protect against a compromised iPhone with a valid PSK, compromised Linux root/kernel, endpoint
malware, network metadata analysis, a malicious TURN operator observing metadata, total blocking of WSS/WebRTC/TURN,
or anonymity requirements. It does not make plaintext application traffic private after home NAT. It provides no LAN
access, remote shell, proxy, private DNS, IPv6 internet forwarding, automatic router provisioning, or multi-tenant
isolation. A lost PSK requires revoke/rotate and a new trusted import.
