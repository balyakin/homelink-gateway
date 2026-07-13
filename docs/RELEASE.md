# Release

A release requires a signed semantic-version tag from clean main and green unit, coverage, race, fuzz, privileged netns,
MSS, Debian 12/Ubuntu 24.04 systemd, Caddy 2.11.4, physical iPhone direct/TURN/unreliable-channel, and frozen N100 SLO
reports for the same commit. A missing physical or SLO gate blocks publication.

Build twice in the pinned `golang:1.26.5-bookworm` image with `GOFLAGS=-mod=readonly`, `CGO_ENABLED=0`, explicit
GOOS/GOARCH, `-trimpath -buildvcs=false -ldflags="-s -w -buildid="`. Compare SHA-256 byte-for-byte, run `govulncheck`
on source and every binary, generate per-binary SPDX-JSON with pinned Syft, create `SHA256SUMS`, download and verify all
draft assets, then publish in one final action.
