#!/usr/bin/env python3
"""
scripts/triage_report.py
========================
AppSec DevSecOps Tooling: Lightweight Triage Report Generator

Generates a prioritized Markdown summary ('artifacts/triage.md') from scan outputs:
- Counts by severity / rule category
- 'Suppressed vs. New' summary for baselined secrets
- Top 5 prioritized items using stable ordering rule:
  Severity DESC -> File path ASC -> StartLine ASC
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Tuple

# Stable severity hierarchy for deterministic sorting
SEVERITY_WEIGHTS: Dict[str, int] = {
    "CRITICAL": 5,
    "HIGH": 4,
    "MEDIUM": 3,
    "LOW": 2,
    "INFO": 1,
    "UNKNOWN": 0,
}

# Rule to severity heuristic mapping for standard Gitleaks rule IDs
RULE_SEVERITY_MAP: Dict[str, str] = {
    "private-key-custom": "CRITICAL",
    "private-key": "CRITICAL",
    "aws-secret-access-key-custom": "CRITICAL",
    "aws-access-key-custom": "HIGH",
    "aws-access-token": "HIGH",
    "slack-webhook-token": "HIGH",
    "slack-webhook-url": "HIGH",
    "generic-api-key-custom": "HIGH",
    "generic-api-key": "HIGH",
    "jwt": "HIGH",
    "github-pat": "CRITICAL",
    "github-fine-grained-pat": "CRITICAL",
    "stripe-api-token": "CRITICAL",
    "npm-access-token": "HIGH",
    "pypi-upload-token": "HIGH",
}

RULE_REMEDIATION_GUIDE: Dict[str, str] = {
    "aws-secret-access-key-custom": "Rotate AWS IAM key immediately; revoke active sessions; store in AWS Secrets Manager / Vault.",
    "aws-access-key-custom": "Revoke IAM user access key pair in AWS Console; migrate service to IAM Roles / IRSA.",
    "slack-webhook-token": "Invalidate incoming webhook in Slack App settings; configure webhook URL via CI/CD secrets.",
    "slack-webhook-url": "Regenerate Slack webhook in workspace administration; restrict channel permissions.",
    "generic-api-key-custom": "Revoke leaked API secret at provider; inject via environment variable (e.g. `os.environ['API_KEY']`).",
    "generic-api-key": "Identify owning service, rotate credential, and move to secret storage vault.",
    "private-key-custom": "Regenerate asymmetric keypair, deploy new public key to target hosts, and wipe private key from git history.",
}


def infer_severity(finding: Dict[str, Any]) -> str:
    """Infers finding severity from explicit field or rule ID mapping."""
    if finding.get("Severity"):
        return str(finding["Severity"]).upper()
    rule_id = str(finding.get("RuleID", "")).lower()
    for pattern, sev in RULE_SEVERITY_MAP.items():
        if pattern in rule_id:
            return sev
    return "MEDIUM"


def get_remediation(rule_id: str) -> str:
    """Returns concise developer remediation guidance for a given rule ID."""
    rule_lower = rule_id.lower()
    for key, advice in RULE_REMEDIATION_GUIDE.items():
        if key in rule_lower:
            return advice
    return "Revoke/rotate credential immediately and inject value via runtime environment variables."


def sanitize_snippet(snippet: str, max_len: int = 55) -> str:
    """Cleans up match snippet for markdown rendering."""
    clean = snippet.strip().replace("\n", " ").replace("\r", "")
    if len(clean) > max_len:
        return clean[:max_len] + "..."
    return clean


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Generate Lightweight DevSecOps Triage Report in Markdown"
    )
    parser.add_argument(
        "--raw-file",
        default="artifacts/secrets.raw.json",
        help="Path to raw scan JSON findings (default: artifacts/secrets.raw.json)",
    )
    parser.add_argument(
        "--filtered-file",
        default="artifacts/secrets.filtered.json",
        help="Path to filtered scan JSON findings (default: artifacts/secrets.filtered.json)",
    )
    parser.add_argument(
        "--baseline-file",
        default="baseline.json",
        help="Path to baseline.json (default: baseline.json)",
    )
    parser.add_argument(
        "--output",
        default="artifacts/triage.md",
        help="Output markdown report path (default: artifacts/triage.md)",
    )

    args = parser.parse_args()

    raw_path = Path(args.raw_file).resolve()
    filtered_path = Path(args.filtered_file).resolve()
    baseline_path = Path(args.baseline_file).resolve()
    output_path = Path(args.output).resolve()

    # Load Raw Findings
    raw_findings: List[Dict[str, Any]] = []
    if raw_path.exists():
        try:
            with open(raw_path, "r", encoding="utf-8") as f:
                data = json.load(f)
                if isinstance(data, list):
                    raw_findings = data
        except Exception as e:
            print(f"[WARN] Error reading raw findings: {e}", file=sys.stderr)

    # Load Filtered Findings
    new_findings: List[Dict[str, Any]] = []
    filtered_metadata: Dict[str, Any] = {}
    if filtered_path.exists():
        try:
            with open(filtered_path, "r", encoding="utf-8") as f:
                payload = json.load(f)
                if isinstance(payload, dict):
                    new_findings = payload.get("findings", [])
                    filtered_metadata = payload.get("metadata", {})
                elif isinstance(payload, list):
                    new_findings = payload
        except Exception as e:
            print(f"[WARN] Error reading filtered findings: {e}", file=sys.stderr)

    # Load Baseline info
    baseline_items: List[Dict[str, Any]] = []
    if baseline_path.exists():
        try:
            with open(baseline_path, "r", encoding="utf-8") as f:
                b_data = json.load(f)
                baseline_items = b_data.get("suppressions", [])
        except Exception:
            pass

    total_raw = len(raw_findings)
    total_new = len(new_findings)
    total_suppressed = total_raw - total_new if total_raw >= total_new else len(baseline_items)
    ci_status = "BLOCKED (Action Required)" if total_new > 0 else "PASSED (Clean / Baselined)"
    ci_badge = "🔴 BLOCKED" if total_new > 0 else "🟢 PASSED"

    # Category and Severity aggregations
    severity_counts: Dict[str, Dict[str, int]] = {
        "CRITICAL": {"total": 0, "suppressed": 0, "new": 0},
        "HIGH": {"total": 0, "suppressed": 0, "new": 0},
        "MEDIUM": {"total": 0, "suppressed": 0, "new": 0},
        "LOW": {"total": 0, "suppressed": 0, "new": 0},
        "INFO": {"total": 0, "suppressed": 0, "new": 0},
    }

    rule_counts: Dict[str, Dict[str, Any]] = {}

    for finding in raw_findings:
        rule_id = str(finding.get("RuleID", "unknown"))
        sev = infer_severity(finding)
        is_new = any(
            nf.get("Fingerprint") == finding.get("Fingerprint")
            or (
                nf.get("File") == finding.get("File")
                and nf.get("RuleID") == finding.get("RuleID")
                and nf.get("StartLine") == finding.get("StartLine")
            )
            for nf in new_findings
        )

        if sev in severity_counts:
            severity_counts[sev]["total"] += 1
            if is_new:
                severity_counts[sev]["new"] += 1
            else:
                severity_counts[sev]["suppressed"] += 1

        if rule_id not in rule_counts:
            rule_counts[rule_id] = {
                "severity": sev,
                "description": finding.get("Description", ""),
                "total": 0,
                "suppressed": 0,
                "new": 0,
            }
        rule_counts[rule_id]["total"] += 1
        if is_new:
            rule_counts[rule_id]["new"] += 1
        else:
            rule_counts[rule_id]["suppressed"] += 1

    # Stable Ordering Rule: Severity DESC -> File ASC -> StartLine ASC
    def item_sort_key(item: Dict[str, Any]) -> Tuple[int, str, int, str]:
        sev = infer_severity(item)
        weight = SEVERITY_WEIGHTS.get(sev, 0)
        file_path = str(item.get("File", "")).lower()
        start_line = int(item.get("StartLine", 0))
        rule_id = str(item.get("RuleID", ""))
        return (-weight, file_path, start_line, rule_id)

    # Focus top items on actionable new findings first; if none, show top baselined items
    prioritized_pool = list(new_findings) if new_findings else list(raw_findings)
    prioritized_pool.sort(key=item_sort_key)
    top_5 = prioritized_pool[:5]

    # Generate Markdown Report
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    lines: List[str] = [
        "# 🛡️ DevSecOps Application Security Triage Report",
        "",
        f"**Generated:** `{now_str}` | **Pipeline Gate Status:** `{ci_badge}`",
        "",
        "---",
        "",
        "## 1. Executive Summary: Suppressed vs. New Findings",
        "",
        "| Metric | Count | Description / CI Impact |",
        "| :--- | :---: | :--- |",
        f"| **Total Raw Findings** | **`{total_raw}`** | Total candidate credentials detected by scanner |",
        f"| **Suppressed (Baseline)** | **`{total_suppressed}`** | Known / accepted risks documented in `baseline.json` |",
        f"| **Actionable New Findings** | **`{total_new}`** | **Un-baselined leaks failing the CI build gate** |",
        f"| **Build Gate Decision** | **`{ci_badge}`** | **{ci_status}** |",
        "",
        "---",
        "",
        "## 2. Findings Distribution by Severity & Category",
        "",
        "### A. Severity Breakdown",
        "",
        "| Severity Level | Total Detections | Baselined (Suppressed) | New Actionable | Gate Impact |",
        "| :--- | :---: | :---: | :---: | :--- |",
    ]

    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
        stats = severity_counts[sev]
        if stats["total"] > 0:
            badge = "🔴 Fail" if stats["new"] > 0 else "🟢 Suppressed"
            lines.append(
                f"| **`{sev}`** | `{stats['total']}` | `{stats['suppressed']}` | **`{stats['new']}`** | {badge} |"
            )

    lines.extend(
        [
            "",
            "### B. Rule Category Breakdown",
            "",
            "| Rule ID | Severity | Total | Suppressed | New | Category Description |",
            "| :--- | :---: | :---: | :---: | :---: | :--- |",
        ]
    )

    for rule_id, rdata in sorted(
        rule_counts.items(),
        key=lambda x: (-SEVERITY_WEIGHTS.get(x[1]["severity"], 0), x[0]),
    ):
        lines.append(
            f"| `{rule_id}` | `{rdata['severity']}` | `{rdata['total']}` | `{rdata['suppressed']}` | **`{rdata['new']}`** | {rdata['description']} |"
        )

    lines.extend(
        [
            "",
            "---",
            "",
            "## 3. Top 5 Prioritized Findings",
            "",
            "> **Stable Ordering Rule:** `Severity DESC` $\\rightarrow$ `File Path ASC` $\\rightarrow$ `Start Line ASC`",
            "",
        ]
    )

    if not top_5:
        lines.append("🎉 **No findings detected in the current scan scope.** Codebase is clean!")
    else:
        lines.extend(
            [
                "| # | Severity | Rule / Finding | Location | Status | Match Snippet | Remediation Action |",
                "| :-: | :---: | :--- | :--- | :---: | :--- | :--- |",
            ]
        )
        for idx, item in enumerate(top_5, start=1):
            sev = infer_severity(item)
            rule = item.get("RuleID", "N/A")
            file_path = item.get("File", "N/A")
            line = item.get("StartLine", "N/A")
            raw_match = str(item.get("Match", ""))
            snippet = sanitize_snippet(raw_match)
            is_suppressed = any(
                b.get("fingerprint") == item.get("Fingerprint")
                or (b.get("file") == file_path and b.get("rule_id") == rule)
                for b in baseline_items
            )
            status_tag = "🟢 `SUPPRESSED`" if is_suppressed else "🔴 `NEW LEAK`"
            remediation = get_remediation(rule)

            lines.append(
                f"| **{idx}** | **`{sev}`** | `{rule}` | `{file_path}:{line}` | {status_tag} | `{snippet}` | {remediation} |"
            )

    lines.extend(
        [
            "",
            "---",
            "",
            "## 4. Remediation Workflow for Engineers",
            "",
            "1. **For New Findings (🔴):**",
            "   - Immediately revoke and rotate the affected credential at the provider.",
            "   - Move the secret to an approved secret store (e.g. HashiCorp Vault, AWS Secrets Manager).",
            "   - Inject credentials at runtime using environment variables (`os.getenv(...)`).",
            "2. **For False Positives / Accepted Test Mock Technical Debt (🟢):**",
            "   - Review with AppSec and record approval with rationale in `baseline.json`.",
            "   - Run `python3 scripts/scan_secrets.py` to verify deterministic suppression.",
            "",
            "---",
            "*Report generated deterministically by AppSec Tooling Pipeline (`scripts/triage_report.py`).*",
        ]
    )

    report_content = "\n".join(lines) + "\n"

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        f.write(report_content)

    print(f"✅ [SUCCESS] Triage report generated at: {output_path}")
    print(f"   • Total Findings : {total_raw}")
    print(f"   • Suppressed     : {total_suppressed}")
    print(f"   • Actionable New : {total_new}")
    print(f"   • Gate Decision  : {ci_status}")


if __name__ == "__main__":
    main()
