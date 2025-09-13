# Makefile for lightweight-security-scanner

.PHONY: build test clean run docker-build docker-run help lint fmt

# Default target
.DEFAULT_GOAL := help

# Variables
BINARY_NAME=scanner
DOCKER_IMAGE=security-scanner
VERSION=$(shell git describe --tags --always --dirty 2>/dev/null || echo "v0.1.0")
LDFLAGS=-ldflags "-X main.version=$(VERSION)"

## build: Build the scanner binary
build:
	@echo "Building $(BINARY_NAME)..."
	go build $(LDFLAGS) -o $(BINARY_NAME) ./cmd/scanner

## test: Run all tests
test:
	@echo "Running tests..."
	go test -v ./...

## test-coverage: Run tests with coverage
test-coverage:
	@echo "Running tests with coverage..."
	go test -v -race -coverprofile=coverage.out ./...
	go tool cover -html=coverage.out -o coverage.html
	@echo "Coverage report generated: coverage.html"

## lint: Run linter
lint:
	@echo "Running linter..."
	golangci-lint run

## fmt: Format code
fmt:
	@echo "Formatting code..."
	go fmt ./...

## clean: Clean build artifacts
clean:
	@echo "Cleaning up..."
	rm -f $(BINARY_NAME)
	rm -f coverage.out coverage.html
	go clean

## run-example: Run scanner against httpbin.org (safe test target)
run-example: build
	@echo "Running example scan..."
	./$(BINARY_NAME) https://httpbin.org --verbose

## run-example-active: Run active scan against httpbin.org
run-example-active: build
	@echo "Running active example scan..."
	./$(BINARY_NAME) https://httpbin.org --mode active --verbose

## run-example-json: Run scanner with JSON output
run-example-json: build
	@echo "Running example scan with JSON output..."
	./$(BINARY_NAME) https://httpbin.org --json-output

## docker-build: Build Docker image
docker-build:
	@echo "Building Docker image..."
	docker build -t $(DOCKER_IMAGE):$(VERSION) .
	docker tag $(DOCKER_IMAGE):$(VERSION) $(DOCKER_IMAGE):latest

## docker-run: Run scanner in Docker container
docker-run: docker-build
	@echo "Running scanner in Docker..."
	docker run --rm $(DOCKER_IMAGE):latest https://httpbin.org --verbose

## docker-run-json: Run scanner in Docker with JSON output
docker-run-json: docker-build
	@echo "Running scanner in Docker with JSON output..."
	docker run --rm $(DOCKER_IMAGE):latest https://httpbin.org --json-output

## install: Install the binary to GOPATH/bin
install: build
	@echo "Installing $(BINARY_NAME)..."
	go install $(LDFLAGS) ./cmd/scanner

## deps: Download dependencies
deps:
	@echo "Downloading dependencies..."
	go mod download
	go mod tidy

## help: Show this help
help: Makefile
	@echo "Available targets:"
	@sed -n 's/^##//p' $< | column -t -s ':' | sed -e 's/^/ /'

# Development targets
.PHONY: dev-setup
## dev-setup: Set up development environment
dev-setup:
	@echo "Setting up development environment..."
	go mod download
	go install golang.org/x/tools/cmd/goimports@latest
	@if ! command -v golangci-lint >/dev/null 2>&1; then \
		echo "Installing golangci-lint..."; \
		curl -sSfL https://raw.githubusercontent.com/golangci/golangci-lint/master/install.sh | sh -s -- -b $(shell go env GOPATH)/bin v1.54.2; \
	fi
	@echo "Development environment ready!"

.PHONY: check
## check: Run all checks (fmt, lint, test)
check: fmt lint test
	@echo "All checks passed!"