VERSION ?= 0.1.0
LDFLAGS := -s -w -X main.Version=$(VERSION)
DIST := dist
AGENTS_DIR := $(DIST)/agents

.PHONY: all web server server-arm64 server-armv7 agents test clean deploy-pi

all: web server agents

web:
	cd web && npm ci --no-audit --no-fund 2>/dev/null || npm install --no-audit --no-fund
	cd web && npm run build
	touch web/dist/.gitkeep

server:
	mkdir -p $(DIST)
	CGO_ENABLED=0 go build -ldflags="$(LDFLAGS)" -o $(DIST)/truster-server ./cmd/truster-server

server-arm64:
	mkdir -p $(DIST)
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags="$(LDFLAGS)" -o $(DIST)/truster-server-linux-arm64 ./cmd/truster-server

server-armv7:
	mkdir -p $(DIST)
	CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=7 go build -ldflags="$(LDFLAGS)" -o $(DIST)/truster-server-linux-armv7 ./cmd/truster-server

agents:
	mkdir -p $(AGENTS_DIR)
	CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 go build -ldflags="$(LDFLAGS)" -o $(AGENTS_DIR)/truster-agent-linux-amd64       ./cmd/truster-agent
	CGO_ENABLED=0 GOOS=linux   GOARCH=arm64 go build -ldflags="$(LDFLAGS)" -o $(AGENTS_DIR)/truster-agent-linux-arm64       ./cmd/truster-agent
	CGO_ENABLED=0 GOOS=linux   GOARCH=arm GOARM=7 go build -ldflags="$(LDFLAGS)" -o $(AGENTS_DIR)/truster-agent-linux-arm   ./cmd/truster-agent
	CGO_ENABLED=0 GOOS=darwin  GOARCH=arm64 go build -ldflags="$(LDFLAGS)" -o $(AGENTS_DIR)/truster-agent-darwin-arm64      ./cmd/truster-agent
	CGO_ENABLED=0 GOOS=darwin  GOARCH=amd64 go build -ldflags="$(LDFLAGS)" -o $(AGENTS_DIR)/truster-agent-darwin-amd64      ./cmd/truster-agent
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -ldflags="$(LDFLAGS)" -o $(AGENTS_DIR)/truster-agent-windows-amd64.exe ./cmd/truster-agent
	CGO_ENABLED=0 GOOS=windows GOARCH=arm64 go build -ldflags="$(LDFLAGS)" -o $(AGENTS_DIR)/truster-agent-windows-arm64.exe ./cmd/truster-agent

test:
	go test -race -v ./...

deploy-pi:
	./deploy/deploy-pi.sh

clean:
	rm -rf $(DIST)
