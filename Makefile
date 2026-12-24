SHELL := /bin/bash
.DEFAULT_GOAL := help

MODEL ?= examples/example_model.pt
VERSION := $(shell sed -n 's/^appVersion: "\(.*\)"/\1/p' helm/modelguard/Chart.yaml)

.PHONY: up
up: ## Start the API with docker compose, on localhost:8000
	docker compose up -d --build --wait

.PHONY: down
down: ## Stop it
	docker compose down

.PHONY: scan
scan: ## Scan a file with the running API, MODEL=path/to/file
	./scripts/scan.sh $(MODEL)

.PHONY: demo
demo: up ## Scan a clean model and a trapped one
	./scripts/demo.sh

.PHONY: images
images: ## Build the images the chart uses
	docker build -t modelguard-api:$(VERSION) -f api/Dockerfile .
	docker build -t modelguard-scanner:$(VERSION) -f scanner/Dockerfile .
	docker build -t modelguard-tester:$(VERSION) -f tester/Dockerfile .
	docker build -t modelguard-webhook:$(VERSION) webhook

.PHONY: install
install: ## Install the chart on the current cluster
	helm upgrade --install modelguard helm/modelguard -n modelguard --create-namespace --wait

.PHONY: test
test: ## Unit tests, including the real scanners if they are installed
	pytest
	cd webhook && go test ./...

.PHONY: e2e
e2e: images ## Full run on a throwaway kind cluster
	./tests/e2e.sh

.PHONY: lint
lint: ## ruff, go vet, helm lint
	ruff check .
	ruff format --check .
	cd webhook && test -z "$$(gofmt -l .)" && go vet ./...
	helm lint helm/modelguard

.PHONY: help
help:
	@grep -hE '^[a-z0-9]+:.*## ' $(MAKEFILE_LIST) | sed 's/:.*## /\t/' | expand -t 10
