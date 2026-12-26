# Android APK Privacy & Secret X-Ray

A fast, 100% local static analysis dashboard for auditing Android `.apk` packages without executing them. Inspect app metadata, hardcoded secrets, manifest misconfigurations, risky permissions, and embedded tracker SDKs in seconds, then export standalone JSON or HTML reports.

![Python](https://img.shields.io/badge/Python-3.10%2B-0A0A0A?style=flat-square&logo=python&logoColor=white)
![Streamlit](https://img.shields.io/badge/Streamlit-Dashboard-0A0A0A?style=flat-square&logo=streamlit&logoColor=white)
![Androguard](https://img.shields.io/badge/Androguard-Static%20Analysis-0A0A0A?style=flat-square)
![Mode](https://img.shields.io/badge/Execution-100%25%20Local%20%26%20Offline-047857?style=flat-square)

---

## Key Features

- **Metadata & Signing Inspection** — Extracts app name, package name, version name/code, min/target SDK levels, file size, SHA-256 hash, component counts, DEX count, and APK signature schemes (`v1`, `v2`, `v3`, `v3.1` or unsigned).
- **Hardcoded Secret Detection** — Scans `.dex`, `.xml`, `.json`, `.properties`, `.txt`, `.js`, and `.arsc` files with 10 curated regex rules (private key blocks, AWS keys, Stripe live keys, Slack tokens/webhooks, Google API keys, JWTs, Firebase URLs, and cleartext HTTP endpoints). Detected credentials are automatically masked and paired with remediation advice.
- **Manifest & Permission Auditing** — Checks `AndroidManifest.xml` for risky configurations (`android:debuggable`, `android:usesCleartextTraffic`, `android:allowBackup`, and missing signatures) and flags 27 dangerous Android permissions (SMS, Call Log, Contacts, Location, Audio, Camera, Storage, System Overlay, and Install Unknown Apps) with plain-English impact descriptions.
- **Tracker SDK Detection** — Identifies 10 known advertising, attribution, analytics, push, and crash-reporting SDKs (Firebase Analytics, AdMob, Meta / Facebook, AppsFlyer, Adjust, Mixpanel, OneSignal, Sentry, Crashlytics, and Unity Ads) with matched signatures and source file references.
- **Privacy & Security Score + Export** — Calculates a transparent 0–100 score and A–F letter grade with a full deduction breakdown, and exports scan results as formatted **JSON** or standalone, print-friendly **HTML** X-Ray reports.
- **100% Local Static Analysis** — Zero uploads and zero telemetry. Uploaded APKs are written to a temporary file solely for scanning, deleted immediately afterward, and cached in memory by SHA-256 hash for fast navigation.

---

## Screenshots

> Add your screenshots to `assets/home.png` and `assets/report.png` to display them here.

### Landing & Upload View
![APK X-Ray Home](assets/home.png)

### Post-Scan Report Dashboard
![APK X-Ray Report](assets/report.png)

---

## Project Structure

```text
apk-x-ray/
├── .streamlit/
│   └── config.toml      # Light monochrome Streamlit theme configuration
├── .gitignore           # Excludes venv/, __pycache__/, *.pyc, and *.apk
├── app.py               # Streamlit UI dashboard with lazy-loaded scanning & caching
├── patterns.py          # Secret regex rules, dangerous permissions, and tracker signatures
├── report_gen.py        # JSON and standalone HTML report exporters
├── requirements.txt     # Python dependencies (streamlit, androguard)
├── scanner.py           # Static APK analyzer powered by Androguard and zipfile
└── README.md
```

---

## Quick Start

### 1. Clone the repository

```bash
git clone <your-repo-url>
cd apk-x-ray
```

### 2. Create and activate a virtual environment

**Windows (PowerShell):**
```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
```

**macOS / Linux:**
```bash
python3 -m venv venv
source venv/bin/activate
```

### 3. Install dependencies

```bash
pip install -r requirements.txt
```

### 4. Launch the dashboard

```bash
streamlit run app.py
```

Open the local URL printed in your terminal (typically `http://localhost:8501`), drop an `.apk` file into the upload zone, and review the generated X-Ray report.

---

## Disclaimer

This tool is intended strictly for **authorized security testing, defensive auditing, and educational use**. Only analyze Android packages that you own or have explicit permission to inspect. Findings are generated via static pattern matching and should be manually verified before acting on them.
