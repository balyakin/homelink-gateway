# Dependencies

All runtime libraries and development tools are pinned in `go.mod`; `go.sum` is committed and CI uses
`GOFLAGS=-mod=readonly`. The direct runtime inventory is:

| Responsibility | Dependency |
|---|---|
| WebSocket | `github.com/coder/websocket v1.8.15` |
| WebRTC | `github.com/pion/webrtc/v4 v4.2.16` |
| SDP | `github.com/pion/sdp/v3 v3.0.19` |
| validation | `github.com/go-playground/validator/v10 v10.30.3` |
| strict YAML | `go.yaml.in/yaml/v3 v3.0.4` |
| Linux syscalls | `golang.org/x/sys v0.47.0` |

Pinned build/release tools include Go 1.26.5, Mockgen v0.6.0, golangci-lint v2.12.2, govulncheck v1.5.0, Syft v1.44.0,
Caddy v2.11.4, and age v1.3.1 for operator backups. Caddy and age are external executables, not Go runtime imports.

An update must be a separate reviewed change. It must update this inventory and `go.sum`, regenerate mocks, run module
verification, tidy-diff, vet, lint, govulncheck, unit/coverage, race, four fuzz targets, cross-builds, deploy validation,
privileged netns/systemd tests, and refresh per-binary SPDX-JSON SBOMs. Pion, SDP, WebSocket, Caddy, Go, or protocol-edge
updates additionally require the physical iPhone direct/TURN/unreliable-channel gate for the same commit. Thresholds and
the frozen benchmark method cannot change in the dependency PR.

Release CI scans both source and built binaries and emits one SPDX-JSON document per binary. A known vulnerability,
unpinned transitive change, unavailable same-commit physical report, or missing SBOM blocks publication.
