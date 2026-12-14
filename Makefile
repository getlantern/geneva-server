# geneva-server — build, test, and e2e targets.

VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
LDFLAGS := -s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT)

.PHONY: build test test-bpf test-race bench bench-e2e vet lint e2e docker package clean

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/geneva-server ./cmd/geneva-server

# Unit tests. The BPF tests (verifier, differential conformance, veth
# datapath) skip unless run as root with GENEVA_BPF_INTEGRATION=1; see
# test-bpf.
test:
	go test ./...

# BPF integration tests: load every program into the running kernel (6.6+)
# and compare its output with the Geneva library, packet for packet.
test-bpf:
	go test -c -o bin/bpfc.test ./internal/bpfc
	go test -c -o bin/bpfdp.test ./internal/bpfdp
	sudo GENEVA_BPF_INTEGRATION=1 bin/bpfc.test
	sudo GENEVA_BPF_INTEGRATION=1 bin/bpfdp.test

test-race:
	go test -race ./...

vet:
	go vet ./...

lint:
	golangci-lint run ./...

# Per-packet run time of compiled generation programs, measured by the kernel
# with BPF_PROG_TEST_RUN. Needs root.
bench:
	go test -c -o bin/bpfc.test ./internal/bpfc
	sudo GENEVA_BPF_INTEGRATION=1 bin/bpfc.test -test.run '^$$' -test.bench .

# Full data-plane benchmark over docker networking: throughput and host CPU
# per GiB across every sidecar state. Args: GiB per condition, concurrent
# streams.
bench-e2e:
	./bench/run.sh $(GIB) $(STREAMS)

# Full e2e over docker networking (requires docker and a 6.6+ kernel).
e2e:
	./e2e/run.sh

docker:
	docker build -t geneva-server:$(VERSION) --build-arg VERSION=$(VERSION) --build-arg COMMIT=$(COMMIT) .

# Build the release .deb locally, exactly as the release workflow does, without
# publishing. Useful for checking the package's contents, dependencies and
# maintainer scripts before tagging.
package:
	goreleaser release --snapshot --clean --skip=publish

clean:
	rm -rf bin dist
