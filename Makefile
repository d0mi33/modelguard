
SHELL := /bin/bash
.DEFAULT_GOAL := help
COMPOSE := docker compose

# Container image prefix for local builds
IMAGE_PREFIX ?= modelguard
# API URL for local curl commands
API_URL ?= http://localhost:8000
# Example model for demo scan (override with MODEL=path/to/model.pkl)
MODEL ?= examples/demo_model.pkl
.PHONY: build
build: ## Build all container images
	$(COMPOSE) build

.PHONY: up
up: ## Start the API server in the background
	$(COMPOSE) up -d
	@echo "API available at $(API_URL)"

.PHONY: down
down: ## Stop all services
	$(COMPOSE) down

.PHONY: logs
logs: ## Tail API logs
	$(COMPOSE) logs -f api
.PHONY: scan
scan: ## Run an example scan against the local API (MODEL=path/to/file)
	@echo "Uploading $(MODEL) to $(API_URL)/scan ..."
	@RESPONSE=$$(curl -sf -X POST "$(API_URL)/scan" -F "model=@$(MODEL)"); \
	 SCAN_ID=$$(echo "$$RESPONSE" | jq -r '.scan_id'); \
	 echo "Scan started: $$SCAN_ID"; \
	 echo "Poll status:  curl -s $(API_URL)/scan/$$SCAN_ID | jq ."; \
	 echo "Get report:   curl -s $(API_URL)/scan/$$SCAN_ID/report"
.PHONY: test
test: test-python test-go ## Run all tests

.PHONY: test-python
test-python: ## Run Python tests (API + scanner)
	pip install -q -r api/requirements.txt pytest httpx 2>/dev/null
	pytest api/tests/ tests/ -v --tb=short

.PHONY: test-go
test-go: ## Run Go tests (webhook)
	cd webhook && go test -v -race ./...
.PHONY: lint
lint: lint-python lint-go ## Run all linters

.PHONY: lint-python
lint-python: ## Lint Python code with ruff
	ruff check api/ scanner/ tester/ tests/
	ruff format --check api/ scanner/ tester/ tests/

.PHONY: lint-go
lint-go: ## Lint Go code
	cd webhook && go vet ./...
.PHONY: helm-install
helm-install: ## Install the Helm chart on the current cluster
	helm upgrade --install modelguard ./helm/modelguard \
		--namespace modelguard \
		--create-namespace \
		--wait \
		--timeout 10m

.PHONY: helm-template
helm-template: ## Render Helm templates to stdout
	helm template modelguard ./helm/modelguard
.PHONY: clean
clean: ## Remove containers, images, and volumes
	$(COMPOSE) down -v --rmi local --remove-orphans
	@echo "Cleaned up."
.PHONY: demo
demo: ## Full demo: build, start, scan an example model, show the report
	@echo "=== ModelGuard Demo ==="
	$(COMPOSE) up -d --build
	@echo "Waiting for API to become healthy ..."
	@for i in $$(seq 1 30); do \
		if curl -sf "$(API_URL)/health" > /dev/null 2>&1; then \
			echo "API is healthy."; \
			break; \
		fi; \
		sleep 2; \
	done
	@if ! curl -sf "$(API_URL)/health" > /dev/null 2>&1; then \
		echo "ERROR: API did not become healthy in time."; \
		$(COMPOSE) logs api; \
		exit 1; \
	fi
	@echo ""
	@echo "--- Submitting scan ---"
	@RESPONSE=$$(curl -sf -X POST "$(API_URL)/scan" -F "model=@$(MODEL)"); \
	 SCAN_ID=$$(echo "$$RESPONSE" | jq -r '.scan_id'); \
	 echo "Scan ID: $$SCAN_ID"; \
	 echo "Polling for results ..."; \
	 for i in $$(seq 1 60); do \
		STATUS=$$(curl -sf "$(API_URL)/scan/$$SCAN_ID" | jq -r '.status'); \
		echo "  [$$i] status: $$STATUS"; \
		if [ "$$STATUS" = "passed" ] || [ "$$STATUS" = "failed" ]; then break; fi; \
		if [ "$$STATUS" = "error" ]; then echo "Scan error"; exit 1; fi; \
		sleep 5; \
	 done; \
	 echo ""; \
	 echo "--- Scan Result ---"; \
	 curl -sf "$(API_URL)/scan/$$SCAN_ID" | jq .; \
	 echo ""; \
	 echo "--- Report ---"; \
	 curl -sf "$(API_URL)/scan/$$SCAN_ID/report" || echo "(report not ready)"
.PHONY: help
help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-18s\033[0m %s\n", $$1, $$2}'
