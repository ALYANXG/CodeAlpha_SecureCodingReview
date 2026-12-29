# CodeAlpha_SecureCodingReview

**CodeAlpha Cybersecurity Internship — Task Submission**  
**Author:** ALYANXG (`alyanstd9@gmail.com`)

A practical application security audit of a Python / Flask internal expense portal (`Northgate Expense Portal`). Combines automated static analysis (`Bandit 1.9.4` + custom `Semgrep` rules) with manual line-by-line code review, complete source-level remediation, and repeatable automated verification.

## Directory Structure

```text
CodeAlpha_SecureCodingReview/
├── vulnerable_app/              # Intentionally vulnerable baseline (5 Python files, 244 LOC)
├── remediated_app/              # Hardened version fixing all 12 consolidated findings (428 LOC)
├── static_analysis/
│   ├── bandit_before_report.txt # Raw Bandit scan on vulnerable_app (17 issues)
│   ├── bandit_before_report.json
│   ├── bandit_after_report.txt  # Raw Bandit scan on remediated_app (0 issues)
│   ├── bandit_after_report.json
│   └── semgrep_rules.yml        # 9 custom rules covering Flask SQLi, XSS, SSRF, cookies, path traversal
├── verification/
│   └── test_security_fixes.py   # Automated Flask test-client verification (12/12 passing)
├── assets/                      # Audit charts (severity, before/after scan, OWASP mapping)
├── Security_Audit_Report.html   # Standalone HTML report (open in browser / Print to PDF)
├── Security_Audit_Report.docx   # Formatted Microsoft Word audit report
└── Security_Audit_Report.md     # Markdown audit report for GitHub reading
```

## Key Results

- **Consolidated Audit Findings:** 12 (3 Critical, 4 High, 3 Medium, 2 Low)
- **Bandit Raw Issues (Before):** 17 (5 High, 6 Medium, 6 Low)
- **Bandit Raw Issues (After):** 0 (1 documented `# nosec B310` on allowlisted `urlopen`)
- **Automated Verification Checks:** 12 / 12 passed

## Reproduce Locally

```powershell
# Install dependencies
pip install flask bcrypt bandit

# Run Bandit on baseline and remediated code
bandit -r vulnerable_app
bandit -r remediated_app

# Optional: run custom Semgrep rules if Semgrep is installed
semgrep --config static_analysis/semgrep_rules.yml vulnerable_app

# Run automated verification suite
python verification/test_security_fixes.py
```

## Findings Summary

| ID | Vulnerability | Severity | CVSS | CWE | Status |
| --- | --- | --- | --- | --- | --- |
| F-01 | SQL Injection in login & search | Critical | 9.8 | CWE-89 | Fixed |
| F-02 | OS Command Injection & unauthenticated export | Critical | 9.8 | CWE-78 | Fixed |
| F-03 | Insecure deserialization via `pickle.loads` | Critical | 9.8 | CWE-502 | Fixed |
| F-04 | Path traversal in receipt download | High | 8.6 | CWE-22 | Fixed |
| F-05 | Missing admin RBAC on expense approval | High | 8.2 | CWE-862 | Fixed |
| F-06 | SSRF in vendor metadata preview | High | 7.5 | CWE-918 | Fixed |
| F-07 | Weak unsalted MD5 password hashing | High | 7.5 | CWE-328 | Fixed |
| F-08 | IDOR on expense record retrieval | Medium | 6.5 | CWE-639 | Fixed |
| F-09 | Reflected XSS via `render_template_string` | Medium | 6.1 | CWE-79 | Fixed |
| F-10 | Unsafe XML parsing / XXE risk | Medium | 5.9 | CWE-611 | Fixed |
| F-11 | Hardcoded secrets, `DEBUG=True`, `0.0.0.0` bind | Low | 4.3 | CWE-798 | Fixed |
| F-12 | Weak PRNG session tokens & missing cookie/HTTP headers | Low | 4.0 | CWE-338 | Fixed |

> **Note:** Credentials and tokens inside `vulnerable_app/config.py` are intentionally fabricated placeholder values strictly for static analysis and educational testing.
