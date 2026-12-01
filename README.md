# ModelTrust – A Secure AI Artifact Trust and Supply Chain Framework

**ModelTrust** is a web-based AI supply chain security gateway built with **Python, Flask, SQLite, Bootstrap 5, and JavaScript**. It evaluates AI repositories sourced from **GitHub** and **Hugging Face** through independent security analysis modules, enforces configurable organizational security policies, digitally signs approved artifacts, admits only approved artifacts into a **Trusted AI Artifact Registry**, and generates downloadable **PDF Security Assessment Reports**.

---

## Key Capabilities & Modules

1. **Repository Acquisition (`modules/repository_acquisition/`)**
   - Supports HTTPS GitHub (`https://github.com/<owner>/<repo>`) and Hugging Face (`https://huggingface.co/<owner>/<model>`) URLs.
   - Strict URL validation, hostname allowlisting, SSRF defenses, Zip-Slip path traversal protection, and bounded download size/file-count caps.
   - Never executes downloaded repository code.
2. **Repository Provenance Analysis (`modules/provenance/`)**
   - Evaluates ownership, publisher identity, creation/update timestamps, releases, commit history/signatures, and metadata consistency.
   - Does **not** treat repository popularity or age as proof of trustworthiness.
3. **Static Code Security Analysis (`modules/static_analysis/`)**
   - Integrates **Bandit** to scan `.py` source files statically for dangerous constructs, command execution, and unsafe functions without running repository code.
4. **Dependency Vulnerability Analysis (`modules/dependency_analysis/`)**
   - Statically parses `requirements.txt`, `pyproject.toml`, `setup.py` (AST-only), `environment.yml`, and `package.json`.
   - Runs **pip-audit** (safe `--no-deps --disable-pip` mode) and queries the live **OSV API** (`https://api.osv.dev/v1/querybatch`).
5. **Serialization Safety Analysis (`modules/serialization_analysis/`)**
   - Identifies model formats (`.pkl`, `.pickle`, `.pt`, `.pth`, `.bin`, `.joblib`, `.safetensors`, `.onnx`, etc.).
   - Scans Pickle-based artifacts using **PickleScan** without deserializing untrusted files, and recommends safer formats (`safetensors`, `ONNX`).
6. **Integrity Verification (`modules/integrity/`)**
   - Generates streaming per-file **SHA-256** hashes and a deterministic composite repository SHA-256 digest.
   - Compares complete snapshots across assessments and reports changed, added, removed, and unchanged files; partial snapshots are inconclusive.
7. **SBOM Generation (`modules/sbom/`)**
   - Generates a CycloneDX 1.5 AI-BOM with dependency, framework, and model-artifact components, metadata, relationships, and available hashes.
   - Records completeness separately from security risk and reports unavailable metadata instead of inventing component data.
8. **Policy Enforcement Engine (`modules/policy_engine/`)**
   - Evaluates all scan results against configurable rules in `config.py` (`Config.POLICY_RULES`) and classifies each artifact as **APPROVE**, **REVIEW**, or **REJECT**.
   - Never auto-approves artifacts when mandatory security checks fail or are `NOT SCANNED`.
9. **Trust Certification (`modules/certification/`)**
   - Generates an organizational **RSA-2048 (PSS + SHA-256)** key pair stored strictly outside web-served directories (`storage/certificates/keys/`).
   - Digitally signs approved artifact metadata (`repository_url`, `artifact_hash`, `assessment_id`, `issue_date`) and supports cryptographic verification.
10. **Trusted AI Artifact Registry (`modules/registry/`)**
    - SQLite-backed registry admitting **only** `APPROVE`d and digitally certified artifacts, with search and live SHA-256 + RSA signature re-verification.
11. **Security Assessment Reporting (`modules/reporting/`)**
    - Generates structured executive PDF assessment reports using **ReportLab** stored in `storage/reports/`.

---

## Project Structure

```text
modeltrust/
├── app.py
├── config.py
├── requirements.txt
├── README.md
├── frontend/
│   ├── templates/
│   │   ├── base.html
│   │   ├── index.html
│   │   ├── dashboard.html
│   │   ├── analysis.html
│   │   ├── report.html
│   │   └── registry.html
│   └── static/
│       ├── css/style.css
│       ├── js/script.js
│       └── images/
├── modules/
│   ├── repository_acquisition/
│   ├── provenance/
│   ├── static_analysis/
│   ├── dependency_analysis/
│   ├── serialization_analysis/
│   ├── integrity/
│   ├── sbom/
│   ├── policy_engine/
│   ├── certification/
│   ├── reporting/
│   └── registry/
├── database/
│   ├── db.py
│   └── schema.sql
├── storage/
│   ├── downloaded_repositories/
│   ├── sbom_files/
│   ├── reports/
│   └── certificates/
└── utils/
    ├── validators.py
    └── logger.py
```

---

## Installation & Setup

### 1. Prerequisites
- Python **3.11+** (tested on Python 3.13)
- (Optional) **Anchore Syft** CLI for additional local software inventory:
  - Windows: `winget install Anchore.Syft`
  - macOS: `brew install syft`
  - Linux: `curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sh`

### 2. Install Python Dependencies
```bash
pip install -r requirements.txt
```

### 3. Optional Environment Configuration
Create or edit `.env` in the project root:
```env
SECRET_KEY=replace-with-a-strong-secret-key
FLASK_DEBUG=true
# Optional tokens for higher API rate limits or gated repositories (never exposed in UI)
GITHUB_TOKEN=
HUGGINGFACE_TOKEN=
# Optional policy tuning: REVIEW or REJECT for non-malicious Pickle formats
POLICY_UNSAFE_SERIALIZATION_ACTION=REVIEW
# Require an AI-BOM before approval; disable only for deployments that allow missing BOMs
POLICY_REQUIRE_SBOM=true
```

### 4. Run the Application
```bash
python app.py
```
Then open **http://127.0.0.1:5000** in your browser.

The SQLite database (`database/modeltrust.db`), storage directories, and organizational RSA-2048 signing keys (`storage/certificates/keys/`) are automatically initialized on first startup.

### Authentication and report access

The full assessment application (`python app.py`) and authenticated submission application (`python run.py`) use the same account store. Before running either after upgrading, apply the authentication database migrations:

```bash
flask --app run.py db upgrade
python run.py
```

New accounts receive the **Developer** role. To assign an existing account another role from a trusted server shell, use `flask --app run.py set-user-role <email> <developer|authorized_user|administrator>`. Registration cannot choose a privileged role. Set a strong `SECRET_KEY` in the server environment; production uses secure session cookies and requires HTTPS. The role migration keeps legacy administrator flags intact.

Administrators can use `/admin/` to review system and assessment status, manage account roles and active status, grant or revoke report access, review failed sign-in activity, and inspect administrative/report access audit events. Administrative pages and actions require the administrator role on the server. The admin application migration adds account active status, admin audit records, and failed-login security events; apply it with the authentication database migration command above before serving the updated application. The migration is not run automatically at startup.

For the full assessment application's report ownership field, apply `database/migrations/002_report_authorization.sql` once to the configured `MODELTRUST_DB_PATH` database (default: `database/modeltrust.db`) after taking a backup. Startup does not apply this migration. Existing assessments without an authenticated owner are administrator-only until access is explicitly granted. Report grants and report access audit events are stored in the authenticated account database.

### Security scan coverage

Dependency analysis reads Python and npm manifests plus common lockfiles, checks exact versions against OSV.dev, and uses `pip-audit` when available for pinned requirements. Unpinned declarations are reported separately. If vulnerability data cannot be queried, the dependency result is marked **NOT SCANNED** rather than clean. Model artifacts are inspected statically; repository code and downloaded model files are never executed or deserialized. Secret findings and saved scan output redact credential-shaped values. Repository configuration checks inspect scripts and config content without invoking it. Finding records carry scanner/category, normalized severity, location when known, redacted evidence, and remediation guidance.

### AI-BOM, provenance and artifact integrity

Each assessment produces a CycloneDX 1.5 AI-BOM and validates it with the official CycloneDX schema through `cyclonedx-python-lib[json-validation]`. It includes supported PyPI, npm, and Conda identifiers, detected model artifact metadata, available SHA-256 hashes, and only dependency relationships declared in supported manifests or lockfiles. Missing or ambiguous relationships are marked unavailable/partial rather than inferred. BOM metadata states when versions, repository revision, or model files are unavailable; completeness is separate from security risk. The assessment stores hosting-platform metadata and its retrieval source/time. Platform metadata and commit-signature status are not equivalent to independent publisher authentication. Repository snapshots are hashed without executing files; later complete snapshots are compared by path and hash to report changed, added, removed, and unchanged files. Partial acquisitions, unreadable files, or skipped symlinks produce inconclusive integrity results. These records use the existing per-assessment scan-results table; no migration is required.

---

## Security Practices Implemented
- Untrusted repository code is **never** executed (`setup.py` is parsed with Python `ast` only).
- Untrusted Pickle / PyTorch files are **never** deserialized (`picklescan` inspects pickle opcodes statically).
- URL validation enforces HTTPS + strict `github.com` / `huggingface.co` hostname allowlisting + private IP SSRF checks.
- Archive extraction prevents Zip Slip path traversal and skips symlinks.
- All external CLI tools run with `shell=False` and strict execution timeouts.
- Scan statuses explicitly distinguish **PASS**, **WARNING**, **FAIL**, and **NOT SCANNED**.
