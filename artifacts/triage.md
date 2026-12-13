# 🛡️ DevSecOps Application Security Triage Report

**Generated:** `2026-12-13 05:48:03 UTC` | **Pipeline Gate Status:** `🟢 PASSED`

---

## 1. Executive Summary: Suppressed vs. New Findings

| Metric | Count | Description / CI Impact |
| :--- | :---: | :--- |
| **Total Raw Findings** | **`3`** | Total candidate credentials detected by scanner |
| **Suppressed (Baseline)** | **`3`** | Known / accepted risks documented in `baseline.json` |
| **Actionable New Findings** | **`0`** | **Un-baselined leaks failing the CI build gate** |
| **Build Gate Decision** | **`🟢 PASSED`** | **PASSED (Clean / Baselined)** |

---

## 2. Findings Distribution by Severity & Category

### A. Severity Breakdown

| Severity Level | Total Detections | Baselined (Suppressed) | New Actionable | Gate Impact |
| :--- | :---: | :---: | :---: | :--- |
| **`HIGH`** | `3` | `3` | **`0`** | 🟢 Suppressed |

### B. Rule Category Breakdown

| Rule ID | Severity | Total | Suppressed | New | Category Description |
| :--- | :---: | :---: | :---: | :---: | :--- |
| `aws-access-key-custom` | `HIGH` | `1` | `1` | **`0`** | AWS Access Key ID |
| `generic-api-key` | `HIGH` | `1` | `1` | **`0`** | Detected a Generic API Key, potentially exposing access to various services and sensitive operations. |
| `generic-api-key-custom` | `HIGH` | `1` | `1` | **`0`** | Generic High Entropy API Key / Secret Token |

---

## 3. Top 5 Prioritized Findings

> **Stable Ordering Rule:** `Severity DESC` $\rightarrow$ `File Path ASC` $\rightarrow$ `Start Line ASC`

| # | Severity | Rule / Finding | Location | Status | Match Snippet | Remediation Action |
| :-: | :---: | :--- | :--- | :---: | :--- | :--- |
| **1** | **`HIGH`** | `generic-api-key` | `test-fixtures/legacy_accepted_app.py:7` | 🟢 `SUPPRESSED` | `api_key = 'sec_live...'` | Identify owning service, rotate credential, and move to secret storage vault. |
| **2** | **`HIGH`** | `generic-api-key-custom` | `test-fixtures/legacy_accepted_app.py:7` | 🟢 `SUPPRESSED` | `api_key = 'sec_live...'` | Revoke leaked API secret at provider; inject via environment variable (e.g. `os.environ['API_KEY']`). |
| **3** | **`HIGH`** | `aws-access-key-custom` | `test-fixtures/legacy_accepted_app.py:10` | 🟢 `SUPPRESSED` | `aws_access_key_id = 'AKIA...'` | Revoke IAM user access key pair in AWS Console; migrate service to IAM Roles / IRSA. |

---

## 4. Remediation Workflow for Engineers

1. **For New Findings (🔴):**
   - Immediately revoke and rotate the affected credential at the provider.
   - Move the secret to an approved secret store (e.g. HashiCorp Vault, AWS Secrets Manager).
   - Inject credentials at runtime using environment variables (`os.getenv(...)`).
2. **For False Positives / Accepted Test Mock Technical Debt (🟢):**
   - Review with AppSec and record approval with rationale in `baseline.json`.
   - Run `python3 scripts/scan_secrets.py` to verify deterministic suppression.

---
*Report generated deterministically by AppSec Tooling Pipeline (`scripts/triage_report.py`).*
