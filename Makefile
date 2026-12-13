# ==============================================================================
# Makefile - AppSec DevSecOps Tooling (Task 1 & Task 3)
# ==============================================================================

.PHONY: all run scan triage test test-pass test-fail clean baseline-update help

SHELL := /usr/bin/env bash
PYTHON ?= python3
TARGET ?= test-fixtures/legacy_accepted_app.py

all: run

help:
	@echo "AppSec DevSecOps Tooling Commands:"
	@echo "  make run         - Run full end-to-end scan & triage report on default baseline fixture (Exit 0)"
	@echo "  make scan        - Run secrets scanner with baselining on TARGET (default: $(TARGET))"
	@echo "  make triage      - Generate prioritized triage markdown report (artifacts/triage.md)"
	@echo "  make test        - Run automated verification suite for both Exit 0 (pass) and Exit 1 (violation)"
	@echo "  make test-pass   - Verify baselined/clean scan exits with code 0"
	@echo "  make test-fail   - Verify unbaselined leak exits with code 1"
	@echo "  make clean       - Remove generated artifacts"

run:
	@./run.sh $(TARGET)

scan:
	@mkdir -p artifacts
	$(PYTHON) scripts/scan_secrets.py --target $(TARGET)

triage:
	@mkdir -p artifacts
	$(PYTHON) scripts/triage_report.py

test: test-pass test-fail
	@echo ""
	@echo "🎉 [ALL TESTS PASSED] Both exit code 0 and exit code 1 verification tests succeeded!"

test-pass:
	@echo "🧪 [TEST 1/2] Verifying baselined finding exits with 0..."
	@mkdir -p artifacts
	@$(PYTHON) scripts/scan_secrets.py --target test-fixtures/legacy_accepted_app.py > /dev/null
	@$(PYTHON) scripts/triage_report.py > /dev/null
	@echo "  ✅ Test 1 Passed: Expected Exit 0, got Exit 0."

test-fail:
	@echo "🧪 [TEST 2/2] Verifying un-baselined secret leak exits with 1..."
	@mkdir -p artifacts
	@set +e; \
	$(PYTHON) scripts/scan_secrets.py --target test-fixtures/violations/new_leak_app.py > /dev/null 2>&1; \
	EXIT_VAL=$$?; \
	if [ $$EXIT_VAL -eq 1 ]; then \
		echo "  ✅ Test 2 Passed: Expected Exit 1, got Exit 1."; \
	else \
		echo "  ❌ Test 2 Failed: Expected Exit 1, but got Exit $$EXIT_VAL"; \
		exit 1; \
	fi

clean:
	@rm -rf artifacts/*.json artifacts/*.md artifacts/*.sarif
	@echo "🧹 Cleaned artifacts directory."
