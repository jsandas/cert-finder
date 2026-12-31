.PHONY: test test-unit test-integration docker-up docker-down quality lint lint-install fmt-check fmt go-mod-tidy security help

COMPOSE_FILE = integration_tests/docker-compose.yml

# Run all tests and quality checks
test: quality test-unit

# Run unit tests only
test-unit:
	@go test -v ./...

# Run integration tests (requires Docker Compose; run 'make docker-down' if interrupted)
test-integration:
	go test -v -timeout 5m -tags integration ./integration_tests/...

# Start integration test Docker services
docker-up:
	docker compose -f $(COMPOSE_FILE) up -d

# Stop integration test Docker services
docker-down:
	docker compose -f $(COMPOSE_FILE) down

# Run all code quality checks
quality: fmt-check go-mod-tidy lint security
	@echo "All code quality checks passed!"

# Run linting with golangci-lint
lint:
	golangci-lint run --timeout=5m

# Run linting with golangci-lint (install if not present)
lint-install:
	@if ! command -v golangci-lint >/dev/null 2>&1; then \
		echo "Installing golangci-lint..."; \
		go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.10.1; \
	fi
	golangci-lint run --timeout=5m

# Check code formatting
fmt-check:
	@if [ "$(shell gofmt -s -l . | wc -l)" -gt 0 ]; then \
		echo "Code is not formatted. Please run 'gofmt -s -w .'"; \
		gofmt -s -l .; \
		exit 1; \
	fi
	@echo "Code formatting is correct"

# Format code
fmt:
	gofmt -s -w .

# Check go mod tidy
go-mod-tidy:
	@go mod tidy
	@if [ -n "$(shell git status --porcelain | egrep '(go.mod|go.sum)')" ]; then \
		echo "go.mod or go.sum is not tidy. Please run 'go mod tidy'"; \
		exit 1; \
	fi
	@echo "go.mod and go.sum are tidy"

security:
	gosec ./...

# Show help
help:
	@echo "Available targets:"
	@echo "  test               - Run quality checks and unit tests"
	@echo "  test-unit          - Run unit tests"
	@echo "  test-integration   - Run Docker Compose integration tests"
	@echo "  docker-up          - Start integration test Docker services"
	@echo "  docker-down        - Stop integration test Docker services"
	@echo ""
	@echo "Code Quality:"
	@echo "  quality            - Run all code quality checks"
	@echo "  lint               - Run golangci-lint (requires golangci-lint)"
	@echo "  lint-install       - Install golangci-lint and run linting"
	@echo "  fmt-check          - Check code formatting"
	@echo "  fmt                - Format code with gofmt"
	@echo "  go-mod-tidy        - Check if go.mod is tidy"
	@echo ""
	@echo "Other:"
	@echo "  security           - Run security checks with gosec"
	@echo "  help               - Show this help"
