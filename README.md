# Application Security Tools Engineer - Take-Home Exercise

> **Chosen Tasks:** **Task 1** (Secrets Scan Wrapper + Baselining) & **Task 3** (Lightweight Triage Report)  
> **Target Platform:** Linux / macOS (Local execution via `./run.sh` or `make`)

---

## 1. Quickstart: One-Command Execution

Run the entire pipeline end-to-end with a single command:

```bash
./run.sh
# or
make
```

### What to Expect:
* Executes Gitleaks against code using custom rules in `config/gitleaks.toml`.
* Generates `artifacts/secrets.raw.json` with all raw scanner detections.
* Evaluates detections against `baseline.json` and produces `artifacts/secrets.filtered.json` excluding suppressed findings deterministically.
* Generates `artifacts/triage.md` containing category/severity counts, Suppressed vs. New breakdown, and the Top 5 prioritized findings.
* Returns **Exit Code `0`** when no new findings exist (baseline allowed).

---

## 2. Expected Exit Codes

| Scenario | Command | Exit Code | Expected Result |
| :--- | :--- | :---: | :--- |
| **Clean / Baselined Code** | `./run.sh test-fixtures/legacy_accepted_app.py` | **`0`** | Detections match `baseline.json`; zero new findings; CI passes. |
| **New Secret Violation** | `./run.sh test-fixtures/violations/new_leak_app.py` | **`1`** | Un-baselined leaks detected; actionable findings listed; CI fails. |

To automatically test both exit codes:
```bash
make test
```

---

## 3. Tuning Choices & Rationale (2–5 Lines)

In `config/gitleaks.toml`, we configured explicit Shannon entropy filtering (`entropy = 3.5`) and prefix keyword triggers (`AKIA`, `hooks.slack.com`, `client_secret`) on custom rules to eliminate low-entropy false positives. We implemented global path excludes (`.git/`, `artifacts/`, `baseline.json`) and regex allowlists (`EXAMPLE_KEY`, `DUMMY_TOKEN`) so benign test mocks are ignored while ensuring deterministic detection for production credentials.

---

## 4. Key Deliverables & Artifacts

| Deliverable | Path | Description |
| :--- | :--- | :--- |
| **Pipeline Runner** | [`run.sh`](run.sh) / [`Makefile`](Makefile) | Runs end-to-end scan, baselining, and triage report generation. |
| **Scanner Config** | [`config/gitleaks.toml`](config/gitleaks.toml) | Gitleaks tuning (rules, path excludes, entropy & regex allowlists). |
| **Inspectable Baseline** | [`baseline.json`](baseline.json) | Known/accepted findings with rationale and ticket references. |
| **Scan Wrapper (Task 1)** | [`scripts/scan_secrets.py`](scripts/scan_secrets.py) | Executes scanner, filters against baseline, enforces exit code. |
| **Triage Report (Task 3)** | [`scripts/triage_report.py`](scripts/triage_report.py) | Generates prioritized markdown summary (`artifacts/triage.md`). |
| **Raw Artifact** | `artifacts/secrets.raw.json` | Unfiltered scanner findings. |
| **Filtered Artifact** | `artifacts/secrets.filtered.json` | Filtered actionable findings (post-baseline). |
| **Markdown Summary** | `artifacts/triage.md` | Counts, Top 5 items (Severity DESC $\rightarrow$ File Path ASC), Suppressed vs. New. |
