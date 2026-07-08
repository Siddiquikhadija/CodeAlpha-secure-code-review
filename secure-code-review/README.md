# Task 3 — Secure Coding Review: VulnShop (Flask)

This project contains everything for the assignment:

```
secure-code-review/
├── vulnerable_app/     the intentionally vulnerable app (audit target)
├── fixed_app/          remediated version, same features, hardened
├── reports/
│   ├── bandit_report.txt          Bandit scan of vulnerable_app (before)
│   ├── bandit_report_fixed.txt    Bandit scan of fixed_app (after)
│   └── Secure_Coding_Review_Report.docx   full write-up for submission
└── README.md
```

## 1. Set up the environment

```bash
python3 -m venv venv
source venv/bin/activate          # Windows: venv\Scripts\activate
pip install flask bandit werkzeug markupsafe
```

## 2. Run the static analysis yourself (Bandit)

```bash
# Scan the vulnerable app
bandit -r vulnerable_app/

# Scan the fixed app to see the improvement
bandit -r fixed_app/
```

Saved outputs from this run are already in `reports/bandit_report.txt` and
`reports/bandit_report_fixed.txt` if you just want to read the results
without re-running the scan.

## 3. Run the vulnerable app (for demonstration only — do not expose publicly)

```bash
cd vulnerable_app
python3 app.py
```

Visit http://127.0.0.1:5000/login (default creds: `admin` / `admin123`).
Example vulnerabilities you can demo locally:

- SQL injection: try username `' OR '1'='1' -- ` with any password.
- Reflected XSS: visit `/welcome?name=<script>alert(1)</script>`.
- Path traversal: visit `/file?name=../app.py`.
- Command injection: visit `/ping?host=127.0.0.1; id`.

## 4. Run the fixed app

```bash
export FLASK_SECRET_KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
cd fixed_app
python3 app.py
```

Default admin login is `admin` / `ChangeMe!2026` — change it immediately in
any real deployment. The same demo requests above will now fail safely
(400/401/403 responses) instead of executing the attack.

## 5. Read the report

Open `reports/Secure_Coding_Review_Report.docx` for the full write-up:
methodology, all 12 findings with CWE references and severity, before/after
Bandit metrics, and a secure-coding best-practices checklist.
