.PHONY: all verify fmt-check generate-check vet lint vuln test race fuzz-smoke build-release clean

all: verify fmt-check generate-check vet lint vuln test build-release

verify:
	go mod verify

fmt-check:
	test -z "$$(gofmt -l .)"

generate-check:
	go generate ./...
	git diff --exit-code

vet:
	go vet ./...

lint:
	go tool golangci-lint run ./...

vuln:
	go tool govulncheck ./...

test:
	go test -count=1 -covermode=atomic -coverprofile=coverage.out ./...
	./scripts/check-coverage.sh coverage.out

race:
	CGO_ENABLED=1 go test -race -count=1 -timeout=10m ./...

fuzz-smoke:
	go test ./pkg/homelinkv1 -run=^$$ -fuzz=^FuzzDecodeFrame$$ -fuzztime=60s
	go test ./pkg/homelinkv1 -run=^$$ -fuzz=^FuzzSignalEnvelope$$ -fuzztime=60s
	go test ./pkg/homelinkv1 -run=^$$ -fuzz=^FuzzIPPacket$$ -fuzztime=60s
	go test ./pkg/homelinkv1 -run=^$$ -fuzz=^FuzzControlMessage$$ -fuzztime=60s

build-release:
	mkdir -p dist
	GOFLAGS=-mod=readonly CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build \
		-trimpath -buildvcs=false -ldflags="-s -w -buildid=" \
		-o dist/homelinkd-linux-amd64 ./cmd/homelinkd
	GOFLAGS=-mod=readonly CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build \
		-trimpath -buildvcs=false -ldflags="-s -w -buildid=" \
		-o dist/homelinkd-linux-arm64 ./cmd/homelinkd
	GOFLAGS=-mod=readonly CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build \
		-trimpath -buildvcs=false -ldflags="-s -w -buildid=" \
		-o dist/homelinkctl-linux-amd64 ./cmd/homelinkctl
	GOFLAGS=-mod=readonly CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build \
		-trimpath -buildvcs=false -ldflags="-s -w -buildid=" \
		-o dist/homelinkctl-linux-arm64 ./cmd/homelinkctl

clean:
	rm -rf dist coverage.out
