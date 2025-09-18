.PHONY: install test test-coverage cs-check cs-fix phpstan build clean help

# Default target
help: ## Show this help message
	@echo 'Usage: make [target]'
	@echo ''
	@echo 'Targets:'
	@awk 'BEGIN {FS = ":.*?## "} /^[a-zA-Z_-]+:.*?## / {printf "  %-15s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

install: ## Install dependencies
	composer install

test: ## Run tests
	composer test

test-coverage: ## Run tests with coverage
	composer test-coverage

cs-check: ## Check coding standards
	composer cs-check

cs-fix: ## Fix coding standards
	composer cs-fix

phpstan: ## Run static analysis
	composer phpstan

build: ## Build PHAR
	@echo "Building PHAR..."
	@mkdir -p build
	@php -d phar.readonly=0 -f build-phar.php

clean: ## Clean build artifacts
	rm -rf build/
	rm -rf coverage/
	rm -f *.phar

all: install test cs-check phpstan ## Run all checks