GO ?= go

.PHONY: test build web
test:
	$(GO) test ./...

build:
	mkdir -p dist
	$(GO) build -o dist/morrow-warden-control-plane ./cmd/control-plane
	$(GO) build -o dist/morrow-warden-agent ./cmd/agent

web:
	npm --prefix web run build
