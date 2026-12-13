#!/usr/bin/env python3
"""
scripts/scan_secrets.py
=======================
AppSec DevSecOps Tooling: Gitleaks Secrets Scan Wrapper with Baselining & Suppression

Capabilities:
1. Executes Gitleaks against specified target directory/files with custom TOML config.
2. Generates 'artifacts/secrets.raw.json' with raw scanner detections.
3. Compares detections against 'baseline.json' (accepted technical debt / known issues).
4. Generates 'artifacts/secrets.filtered.json' with actionable new findings.
5. Normalizes file paths to repository-relative paths for portable, deterministic baselines.
6. Exit Codes:
   - 0: No new findings (clean codebase or all findings are baselined).
   - 1: At least one new (non-baseline) secret finding detected.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple


def compute_secret_hash(secret: str) -> str:
    """Computes SHA-256 hash of secret string for safe tracking without plain text leakage."""
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


def normalize_file_path(file_path: str, repo_root: Path) -> str:
    """Converts absolute or variable file path to clean relative path from repo root."""
    if not file_path:
        return ""
    p = Path(file_path)
    try:
        if p.is_absolute():
            return str(p.relative_to(repo_root))
        return str(p)
    except ValueError:
        # Fallback to os.path.relpath
        try:
            return os.path.relpath(str(p), str(repo_root))
        except Exception:
            return str(p)


def compute_finding_fingerprint(finding: Dict[str, Any], repo_root: Path) -> str:
    """
    Returns deterministic, portable fingerprint string for a finding:
    Format: '<relative_file_path>:<rule_id>:<start_line>'
    """
    rel_file = normalize_file_path(str(finding.get("File", "")), repo_root)
    rule_id = str(finding.get("RuleID", "")).strip()
    start_line = str(finding.get("StartLine", "0")).strip()
    return f"{rel_file}:{rule_id}:{start_line}"


def load_baseline(baseline_path: Path) -> Tuple[Set[str], Set[str], Dict[str, Any]]:
    """
    Loads baseline.json and returns:
    - set of fingerprint strings
    - set of (file, rule_id, secret_hash) tuples for resilient content-based matching
    - raw baseline data dictionary
    """
    if not baseline_path.exists():
        print(f"[INFO] Baseline file '{baseline_path}' not found. Starting with empty baseline.")
        return set(), set(), {"version": "1.0.0", "suppressions": []}

    try:
        with open(baseline_path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except Exception as e:
        print(f"[WARN] Failed to parse baseline file '{baseline_path}': {e}. Treating as empty.")
        return set(), set(), {"version": "1.0.0", "suppressions": []}

    fingerprints: Set[str] = set()
    content_tuples: Set[str] = set()

    for item in data.get("suppressions", []):
        fp = item.get("fingerprint")
        if fp:
            fingerprints.add(str(fp).strip())

        file_val = item.get("file", "").strip()
        rule_val = item.get("rule_id", "").strip()
        hash_val = item.get("secret_hash", "").strip()
        if file_val and rule_val and hash_val:
            content_tuples.add(f"{file_val}::{rule_val}::{hash_val}")

    return fingerprints, content_tuples, data


def run_gitleaks_scan(
    target_path: Path,
    config_path: Path,
    raw_output_path: Path,
    repo_root: Path,
    redact_pct: int = 80,
) -> List[Dict[str, Any]]:
    """
    Runs gitleaks CLI against target directory using configured TOML rules.
    Normalizes paths and returns parsed list of findings.
    """
    raw_output_path.parent.mkdir(parents=True, exist_ok=True)

    gitleaks_bin = shutil.which("gitleaks")
    if not gitleaks_bin:
        print(
            "[ERROR] 'gitleaks' executable not found in PATH.\n"
            "Please install gitleaks ('brew install gitleaks' or Docker) to continue.",
            file=sys.stderr,
        )
        sys.exit(2)

    # Clean previous raw output if it exists
    if raw_output_path.exists():
        raw_output_path.unlink()

    # Pass relative path if within repo_root for clean scanner reporting
    try:
        scan_target = str(target_path.relative_to(repo_root))
        if scan_target == ".":
            scan_target = "."
    except ValueError:
        scan_target = str(target_path)

    cmd = [
        gitleaks_bin,
        "dir",
        scan_target,
        "--config",
        str(config_path),
        "--report-format",
        "json",
        "--report-path",
        str(raw_output_path),
        "--exit-code",
        "0",  # Don't fail at binary level; let wrapper handle baseline & exit logic
        f"--redact={redact_pct}",
    ]

    print(f"[INFO] Executing scanner: {' '.join(cmd)}")
    result = subprocess.run(cmd, capture_output=True, text=True, cwd=str(repo_root))

    if result.returncode not in (0, 1):
        print(f"[ERROR] Gitleaks failed with exit code {result.returncode}:\n{result.stderr}", file=sys.stderr)
        sys.exit(result.returncode)

    # Read output file; if empty or missing, it means 0 leaks found
    if not raw_output_path.exists() or raw_output_path.stat().st_size == 0:
        raw_findings: List[Dict[str, Any]] = []
        with open(raw_output_path, "w", encoding="utf-8") as f:
            json.dump(raw_findings, f, indent=2)
        return raw_findings

    try:
        with open(raw_output_path, "r", encoding="utf-8") as f:
            raw_findings = json.load(f)
            if not isinstance(raw_findings, list):
                raw_findings = []
    except json.JSONDecodeError:
        raw_findings = []

    # Normalize file paths in raw findings for consistent downstream processing
    for finding in raw_findings:
        finding["File"] = normalize_file_path(finding.get("File", ""), repo_root)
        finding["Fingerprint"] = compute_finding_fingerprint(finding, repo_root)

    with open(raw_output_path, "w", encoding="utf-8") as f:
        json.dump(raw_findings, f, indent=2)

    return raw_findings


def filter_against_baseline(
    raw_findings: List[Dict[str, Any]],
    baseline_fingerprints: Set[str],
    baseline_content_tuples: Set[str],
    repo_root: Path,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """
    Partitions raw findings into (suppressed_findings, new_findings).
    Applies deterministic baseline matching.
    """
    suppressed: List[Dict[str, Any]] = []
    new_findings: List[Dict[str, Any]] = []

    for finding in raw_findings:
        fp = compute_finding_fingerprint(finding, repo_root)
        file_path = normalize_file_path(str(finding.get("File", "")), repo_root)
        rule_id = str(finding.get("RuleID", "")).strip()
        secret = str(finding.get("Secret", ""))
        sec_hash = compute_secret_hash(secret) if secret else ""
        content_key = f"{file_path}::{rule_id}::{sec_hash}"

        # Enrich finding with computed metadata
        finding_augmented = dict(finding)
        finding_augmented["File"] = file_path
        finding_augmented["SecretHash"] = sec_hash
        finding_augmented["Fingerprint"] = fp

        if fp in baseline_fingerprints or (sec_hash and content_key in baseline_content_tuples):
            finding_augmented["BaselineStatus"] = "SUPPRESSED"
            suppressed.append(finding_augmented)
        else:
            finding_augmented["BaselineStatus"] = "NEW"
            new_findings.append(finding_augmented)

    # Sort deterministically: File ASC, RuleID ASC, StartLine ASC
    def sort_key(item: Dict[str, Any]) -> Tuple[str, str, int]:
        return (
            str(item.get("File", "")),
            str(item.get("RuleID", "")),
            int(item.get("StartLine", 0)),
        )

    suppressed.sort(key=sort_key)
    new_findings.sort(key=sort_key)

    return suppressed, new_findings


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Secrets Scanner Wrapper with Baselining and Noise Suppression (AppSec Tooling)"
    )
    parser.add_argument(
        "--target",
        default=".",
        help="Target directory or file path to scan (default: current directory)",
    )
    parser.add_argument(
        "--config",
        default="config/gitleaks.toml",
        help="Path to gitleaks TOML configuration (default: config/gitleaks.toml)",
    )
    parser.add_argument(
        "--baseline",
        default="baseline.json",
        help="Path to baseline.json containing accepted findings (default: baseline.json)",
    )
    parser.add_argument(
        "--raw-output",
        default="artifacts/secrets.raw.json",
        help="Path to write raw scanner findings (default: artifacts/secrets.raw.json)",
    )
    parser.add_argument(
        "--filtered-output",
        default="artifacts/secrets.filtered.json",
        help="Path to write filtered actionable findings (default: artifacts/secrets.filtered.json)",
    )
    parser.add_argument(
        "--update-baseline",
        action="store_true",
        help="Update baseline.json with all current findings (use with care)",
    )

    args = parser.parse_args()

    repo_root = Path.cwd().resolve()
    target_path = Path(args.target).resolve()
    config_path = Path(args.config).resolve()
    baseline_path = Path(args.baseline).resolve()
    raw_output_path = Path(args.raw_output).resolve()
    filtered_output_path = Path(args.filtered_output).resolve()

    if not config_path.exists():
        print(f"[ERROR] Config file not found at: {config_path}", file=sys.stderr)
        sys.exit(2)

    print("=" * 68)
    print("🔒 APPSEC SECRETS SCANNER (GITLEAKS + BASELINE WRAPPER)")
    print("=" * 68)
    print(f"  Target Path      : {target_path}")
    print(f"  Config File      : {config_path}")
    print(f"  Baseline File    : {baseline_path}")
    print(f"  Raw Output       : {raw_output_path}")
    print(f"  Filtered Output  : {filtered_output_path}")
    print("=" * 68)

    # 1. Run raw scan
    raw_findings = run_gitleaks_scan(
        target_path=target_path,
        config_path=config_path,
        raw_output_path=raw_output_path,
        repo_root=repo_root,
    )

    # 2. If update-baseline flag is set, regenerate baseline.json
    if args.update_baseline:
        print(f"[INFO] Updating baseline at {baseline_path} with {len(raw_findings)} findings...")
        suppressions = []
        for f in raw_findings:
            secret = str(f.get("Secret", ""))
            sec_hash = compute_secret_hash(secret) if secret else ""
            suppressions.append(
                {
                    "fingerprint": compute_finding_fingerprint(f, repo_root),
                    "rule_id": f.get("RuleID", "unknown"),
                    "file": normalize_file_path(f.get("File", ""), repo_root),
                    "start_line": f.get("StartLine", 0),
                    "secret_hash": sec_hash,
                    "rationale": "Auto-baselined finding.",
                    "status": "ACCEPTED_RISK",
                    "approved_at": datetime.now(timezone.utc).isoformat(),
                }
            )
        baseline_data = {
            "version": "1.0.0",
            "updated_at": datetime.now(timezone.utc).isoformat(),
            "description": "Baseline of accepted secret findings.",
            "suppressions": suppressions,
        }
        with open(baseline_path, "w", encoding="utf-8") as bf:
            json.dump(baseline_data, bf, indent=2)
        print(f"[SUCCESS] Updated {baseline_path} successfully.")

    # 3. Load baseline
    baseline_fps, baseline_tuples, _ = load_baseline(baseline_path)

    # 4. Filter findings
    suppressed_findings, new_findings = filter_against_baseline(
        raw_findings, baseline_fps, baseline_tuples, repo_root
    )

    # 5. Write filtered output artifact
    filtered_payload = {
        "metadata": {
            "scan_timestamp": datetime.now(timezone.utc).isoformat(),
            "target": normalize_file_path(str(target_path), repo_root),
            "total_raw_findings": len(raw_findings),
            "suppressed_baseline_findings": len(suppressed_findings),
            "actionable_new_findings": len(new_findings),
        },
        "findings": new_findings,
    }

    filtered_output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(filtered_output_path, "w", encoding="utf-8") as f:
        json.dump(filtered_payload, f, indent=2)

    # 6. Report summary & set exit code
    print("\n📊 SCAN SUMMARY:")
    print(f"  • Total Raw Findings Detected     : {len(raw_findings)}")
    print(f"  • Baselined (Suppressed) Findings : {len(suppressed_findings)}")
    print(f"  • Actionable New Findings (CI)    : {len(new_findings)}")
    print("-" * 68)

    if new_findings:
        print("❌ [FAILURE] New (un-baselined) secrets detected in codebase:")
        for idx, finding in enumerate(new_findings, start=1):
            rule = finding.get("RuleID", "N/A")
            file_ = finding.get("File", "N/A")
            line = finding.get("StartLine", "N/A")
            desc = finding.get("Description", "")
            print(f"   {idx}. [{rule}] {file_}:{line} - {desc}")
        print("\n👉 Remediate new findings or add them to baseline.json with security review.")
        sys.exit(1)
    else:
        print("✅ [SUCCESS] Clean scan! Zero new secret findings detected.")
        if suppressed_findings:
            print(f"   ({len(suppressed_findings)} known finding(s) allowed via baseline.json)")
        sys.exit(0)


if __name__ == "__main__":
    main()
