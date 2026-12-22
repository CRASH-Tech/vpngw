VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
IMAGE   ?= vpngw:latest
# With client installers next to clients/info.txt the image includes them.
CLIENTS ?= $(shell ls clients 2>/dev/null | grep -qv '^info.txt$$' && echo true || echo false)

# npm runs in a container when Node is not installed here.
NODE_IMAGE ?= node:24-trixie-slim
NPM ?= $(shell command -v npm >/dev/null 2>&1 && echo npm || echo 'docker run --rm -u $(shell id -u):$(shell id -g) -e HOME=/tmp -v $(CURDIR):/src -w /src/web $(NODE_IMAGE) npm')

.PHONY: build build-go web web-deps web-test test lint image run-dev e2e e2e-sites chart clean

# The binary with the web UI in it.
build: web build-go

# The binary alone: without internal/ui/dist the UI says it is not built.
build-go:
	CGO_ENABLED=0 go build $(if $(wildcard internal/ui/dist/index.html),-tags embedui) -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o bin/vpngw ./cmd/vpngw

web/node_modules: web/package.json web/package-lock.json
	cd web && $(NPM) ci --no-audit --no-fund
	touch web/node_modules

web-deps: web/node_modules

# The web UI into internal/ui/dist (typecheck, then vite).
web: web-deps
	cd web && $(NPM) run build

web-test: web-deps
	cd web && $(NPM) test

# Go tests build without the UI (no embedui tag).
test:
	go test ./cmd/... ./internal/... ./templates/...

lint:
	@out=$$(gofmt -l cmd internal templates); if [ -n "$$out" ]; then echo "not gofmt-formatted:"; echo "$$out"; exit 1; fi
	go vet ./cmd/... ./internal/... ./templates/...

image:
	docker build --build-arg VERSION=$(VERSION) --build-arg CLIENTS=$(CLIENTS) -t $(IMAGE) .

# Development deployment on this host (see deploy/dev/).
run-dev: image
	docker compose -f deploy/dev/docker-compose.yml up -d --force-recreate

e2e: image
	./test/e2e/run.sh

# Sites in containers: an exit node, a gateway for its hosts, link failover.
e2e-sites: image
	docker build -q -t vpngw-testclient test/e2e/client
	./test/e2e/sites.sh

# The Helm chart: lint, and render with each set of values in ci/.
CHART := deploy/k8s/vpngw
chart:
	@for f in $(CHART)/ci/*.yaml; do \
	  echo "== $$f"; helm lint --strict $(CHART) -f $$f && helm template vpngw $(CHART) -f $$f >/dev/null || exit 1; \
	done

clean:
	rm -rf bin internal/ui/dist
