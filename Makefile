VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
IMAGE   ?= vpngw:latest

.PHONY: build test lint image run-dev e2e clean

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o bin/vpngw ./cmd/vpngw

test:
	go test ./cmd/... ./internal/... ./templates/...

lint:
	gofmt -l cmd internal templates | grep -v '^internal/goproxy/' | tee /dev/stderr | (! read)
	go vet ./cmd/... ./internal/... ./templates/...

image:
	docker build --build-arg VERSION=$(VERSION) -t $(IMAGE) .

# Development deployment on this host (see deploy/dev/).
run-dev: image
	docker compose -f deploy/dev/docker-compose.yml up -d --force-recreate

e2e: image
	./test/e2e/run.sh

clean:
	rm -rf bin
