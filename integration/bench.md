# Frozen SLO methodology

This methodology and its thresholds are frozen. They may not change in the same review. A report is valid only for the
exact commit used to build both binaries.

## Reference environment and report fields

Use an Intel N100 (4 cores, 8 GiB RAM) with wired gigabit WAN/LAN and an unmodified supported OS. Record commit, kernel,
OS image, Go version, gateway binary SHA-256, iPhone model/iOS/client SHA, Caddy and TURN versions, selected ICE pair,
network topology, CPU governor/frequency, ambient/CPU temperature, competing processes, start/end UTC timestamps, and
all raw one-second samples. NTP must report synchronized. Do not discard first-failure evidence.

Warm every tested path with representative traffic for exactly five minutes before collecting samples. Use four
distinct device IDs/PSKs and stable unique address pairs for the four-session cases.

## Measurements

1. Direct TCP throughput, one session: run an `iperf3` server beyond the home WAN/NAT and a tunneled client for ten
   minutes; retain one-second JSON intervals. The mean useful throughput must be at least 80 Mbit/s.
2. Direct aggregate throughput, four sessions: start four synchronized ten-minute tunneled TCP streams to distinct
   server ports; sum matching one-second intervals. Aggregate mean must be at least 160 Mbit/s.
3. TURN relay throughput, one session: force `ice_transport_policy: relay`, prove the selected pair is relay, then repeat
   the ten-minute TCP measurement. Mean must be at least 30 Mbit/s.
4. RTT overhead: collect at least 1,000 one-second ICMP samples to the same public target both directly and through
   HomeLink, with the same phone/path and no concurrent load. Compute paired `tunneled - baseline`; p95 must be at most
   30 ms.
5. Handshake: perform at least 100 clean full WSS/PeerConnection reconnects in direct mode and 100 in forced TURN mode.
   Measure monotonic time from complete receipt of `c.hello` to registry `active`; p95 must be at most 8 s direct and
   12 s TURN.
6. Memory/stability: after five-minute warm-up, run four sessions at 20 Mbit/s each with mixed long TCP, short TCP, UDP,
   DNS, and ping traffic for 30 minutes. Sample `/proc/$PID/status` `VmRSS` every ten seconds. Maximum RSS must be at most
   256 MiB and `(last - first) / first` must be at most 10%.
7. Reliability: before and after the mixed run, save the local `/metrics` JSON. For valid traffic, deltas of both queue
   drop counters, bad-frame, policy, IPv6, backpressure, and no-route counters must be zero. Cross-delivery must be zero.
8. Lifecycle: run 100 full connect/disconnect cycles, then compare owned-worker accounting and goroutine diagnostics
   captured by the lab harness. Owned-worker leaks and deadlocks must both be zero.

Illustrative command shapes (replace only lab addresses/ports and PID):

```bash
iperf3 --client PUBLIC_TEST_HOST --port 5201 --time 600 --interval 1 --json >direct-one.json
ping -D -i 1 -c 1000 PUBLIC_TEST_HOST >baseline-ping.txt
ping -D -i 1 -c 1000 PUBLIC_TEST_HOST >tunneled-ping.txt
while kill -0 "$PID" 2>/dev/null; do awk '/VmRSS/{print systime(),$2}' /proc/$PID/status; sleep 10; done >rss-kib.txt
curl --fail --silent http://127.0.0.1:8788/metrics >metrics-before.json
curl --fail --silent http://127.0.0.1:8788/metrics >metrics-after.json
```

The lab harness must preserve raw outputs and emit a schema-1 `n100.json` with numeric measurements for direct one,
direct four aggregate, TURN one, RTT p95, both handshake p95 values, maximum RSS, RSS growth percent, valid-load drops,
cross-delivery, deadlocks, and owned-worker leaks. Validate it with `integration/reportcheck` before upload.
