#!/usr/bin/env bash
# ==============================================================================
# run.sh - Single-Command DevSecOps Secrets Scanning & Triage Pipeline
# ==============================================================================
# Executes Task 1 (Secrets Scan Wrapper + Baselining) and Task 3 (Triage Report)
#
# Usage:
#   ./run.sh [target_path]
#
# Default target: test-fixtures/legacy_accepted_app.py
# ==============================================================================

set -eo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "${SCRIPT_DIR}"

TARGET="${1:-test-fixtures/legacy_accepted_app.py}"

mkdir -p artifacts

echo "=================================================================="
echo "🚀 Running End-to-End AppSec Secrets Scan & Triage Pipeline"
echo "=================================================================="
echo " Target: ${TARGET}"
echo "=================================================================="

# Track exit code of scanner
SCAN_EXIT_CODE=0
python3 scripts/scan_secrets.py --target "${TARGET}" || SCAN_EXIT_CODE=$?

# Always generate the triage report from scan artifacts
python3 scripts/triage_report.py

echo "=================================================================="
echo "📄 Artifacts generated:"
echo "  • Raw findings       : artifacts/secrets.raw.json"
echo "  • Filtered findings  : artifacts/secrets.filtered.json"
echo "  • Triage summary     : artifacts/triage.md"
echo "=================================================================="

if [ "${SCAN_EXIT_CODE}" -ne 0 ]; then
    echo "❌ [PIPELINE BLOCKED] Actionable new secrets detected. Exit code: ${SCAN_EXIT_CODE}"
    exit "${SCAN_EXIT_CODE}"
else
    echo "✅ [PIPELINE SUCCESS] All findings are clean or baselined. Exit code: 0"
    exit 0
fi
