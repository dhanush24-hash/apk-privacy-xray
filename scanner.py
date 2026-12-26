"""Static Android APK analyzer powered by Androguard and zipfile."""

from __future__ import annotations

import hashlib
import os
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from patterns import (
    DANGEROUS_PERMISSIONS,
    IGNORED_HTTP_DOMAINS,
    SECRET_PATTERNS,
    SEVERITY_ORDER,
    TRACKER_SIGNATURES,
)

# Suppress verbose debug logs emitted by Androguard 4.x.
try:
    from loguru import logger as _loguru_logger

    _loguru_logger.disable("androguard")
except Exception:
    pass

# Support both Androguard 4.x and legacy 3.x import paths cleanly.
try:
    from androguard.core.apk import APK
except ImportError:
    from androguard.core.bytecodes.apk import APK

SCANNABLE_EXTENSIONS: tuple[str, ...] = (
    ".dex",
    ".xml",
    ".json",
    ".properties",
    ".txt",
    ".js",
    ".arsc",
)

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"
MAX_ENTRY_BYTES = 50 * 1024 * 1024  # 50 MB safety cap per zip entry
MAX_FINDINGS_PER_PATTERN = 40
MAX_HTTP_FINDINGS = 25
MAX_TRACKER_SOURCE_FILES = 10


def _compute_sha256(file_path: str) -> str:
    """Compute SHA-256 hex digest for the APK file."""
    digest = hashlib.sha256()
    with open(file_path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _parse_bool_attr(raw_value: Any) -> bool | None:
    """Interpret Android XML boolean attribute strings into True, False, or None."""
    if raw_value is None:
        return None
    val = str(raw_value).strip().lower()
    if val in {"true", "1", "-1", "0xffffffff"}:
        return True
    if val in {"false", "0", "0x0", "0x00000000"}:
        return False
    return None


def _get_application_flag(apk: APK, manifest_xml: Any, attr_name: str) -> bool | None:
    """Read a boolean attribute from the manifest <application> tag."""
    raw_val = None
    try:
        raw_val = apk.get_attribute_value("application", attr_name)
    except Exception:
        raw_val = None

    parsed = _parse_bool_attr(raw_val)
    if parsed is not None:
        return parsed

    if manifest_xml is not None:
        try:
            app_node = manifest_xml.find("application")
            if app_node is not None:
                xml_val = app_node.get(f"{ANDROID_NS}{attr_name}")
                return _parse_bool_attr(xml_val)
        except Exception:
            pass
    return None


def _get_signing_info(apk: APK) -> dict[str, Any]:
    """Determine APK signing status and signature scheme versions."""
    schemes: list[str] = []
    checks = [
        ("v1", "is_signed_v1"),
        ("v2", "is_signed_v2"),
        ("v3", "is_signed_v3"),
        ("v3.1", "is_signed_v31"),
    ]
    for label, method_name in checks:
        method = getattr(apk, method_name, None)
        if callable(method):
            try:
                if method():
                    schemes.append(label)
            except Exception:
                continue

    is_signed = bool(schemes)
    if not is_signed:
        try:
            is_signed = bool(apk.is_signed())
        except Exception:
            is_signed = False

    if schemes:
        status = f"Signed ({', '.join(schemes)})"
    elif is_signed:
        status = "Signed"
    else:
        status = "Unsigned"

    return {
        "is_signed": is_signed,
        "signature_schemes": schemes,
        "signing_status": status,
    }


def _safe_str(value: Any, default: str = "Unknown") -> str:
    if value is None:
        return default
    text = str(value).strip()
    return text if text else default


def _extract_metadata(apk: APK, apk_path: str, file_size_mb: float, sha256: str) -> dict[str, Any]:
    """Extract high-level APK metadata safely."""
    signing = _get_signing_info(apk)

    def _try(fn_name: str, default: Any = None) -> Any:
        fn = getattr(apk, fn_name, None)
        if not callable(fn):
            return default
        try:
            val = fn()
            return default if val is None else val
        except Exception:
            return default

    target_sdk = _try("get_target_sdk_version") or _try("get_effective_target_sdk_version")
    activities = _try("get_activities", []) or []
    services = _try("get_services", []) or []
    receivers = _try("get_receivers", []) or []
    providers = _try("get_providers", []) or []
    dex_names = list(_try("get_dex_names", []) or [])

    return {
        "file_name": Path(apk_path).name,
        "app_name": _safe_str(_try("get_app_name"), default="Unknown App"),
        "package_name": _safe_str(_try("get_package"), default="Unknown"),
        "version_name": _safe_str(_try("get_androidversion_name"), default="N/A"),
        "version_code": _safe_str(_try("get_androidversion_code"), default="N/A"),
        "min_sdk": _safe_str(_try("get_min_sdk_version"), default="N/A"),
        "target_sdk": _safe_str(target_sdk, default="N/A"),
        "file_size_mb": round(file_size_mb, 2),
        "sha256": sha256,
        "signing_status": signing["signing_status"],
        "is_signed": signing["is_signed"],
        "signature_schemes": signing["signature_schemes"],
        "main_activity": _safe_str(_try("get_main_activity"), default="N/A"),
        "activities_count": len(activities),
        "services_count": len(services),
        "receivers_count": len(receivers),
        "providers_count": len(providers),
        "dex_count": len(dex_names),
    }


def mask_secret(value: str, secret_name: str = "") -> str:
    """Partially mask sensitive credentials while preserving enough context to triage."""
    cleaned = value.strip()
    if secret_name == "Private Key Block":
        return cleaned

    if secret_name in {"Cleartext HTTP Endpoint", "Firebase URL"}:
        if "?" in cleaned:
            base, _query = cleaned.split("?", 1)
            return f"{base}?<masked>"
        return cleaned

    if len(cleaned) <= 8:
        return cleaned[:2] + "*" * max(len(cleaned) - 2, 2)

    if len(cleaned) <= 16:
        return f"{cleaned[:3]}{'*' * (len(cleaned) - 6)}{cleaned[-3:]}"

    return f"{cleaned[:6]}…{'*' * 6}{cleaned[-4:]}"


def _is_ignored_http_url(url: str) -> bool:
    """Filter out benign XML schemas, license references, and local addresses."""
    if not url or "%s" in url or "%d" in url or "{" in url or "}" in url:
        return True
    try:
        parsed = urlparse(url)
    except Exception:
        return True
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host or "." not in host:
        return True
    for ignored in IGNORED_HTTP_DOMAINS:
        if host == ignored or host.endswith(f".{ignored}"):
            return True
    return False


def _analyze_manifest(
    apk: APK,
    signing_info: dict[str, Any],
) -> tuple[list[dict[str, str]], list[str], list[dict[str, str]]]:
    """Parse AndroidManifest.xml for risky permissions and security misconfigurations."""
    try:
        manifest_xml = apk.get_android_manifest_xml()
    except Exception:
        manifest_xml = None

    try:
        raw_permissions = sorted(set(apk.get_permissions() or []))
    except Exception:
        raw_permissions = []

    risky_permissions: list[dict[str, str]] = []
    for perm in raw_permissions:
        meta = DANGEROUS_PERMISSIONS.get(perm)
        if meta:
            risky_permissions.append(
                {
                    "permission": perm,
                    "label": meta["label"],
                    "category": meta["category"],
                    "severity": meta["severity"],
                    "description": meta["description"],
                }
            )
    risky_permissions.sort(
        key=lambda item: (SEVERITY_ORDER.get(item["severity"], 99), item["label"])
    )

    misconfigurations: list[dict[str, str]] = []

    # android:debuggable
    debuggable = _get_application_flag(apk, manifest_xml, "debuggable")
    if debuggable is True:
        misconfigurations.append(
            {
                "flag": 'android:debuggable="true"',
                "title": "Application is debuggable",
                "status": "Vulnerable",
                "severity": "Critical",
                "description": "Anyone with ADB access can attach a debugger, inspect memory, and extract private app data.",
                "advice": 'Remove android:debuggable="true" or set it to "false" in release builds.',
            }
        )
    else:
        misconfigurations.append(
            {
                "flag": 'android:debuggable',
                "title": "Debug mode disabled",
                "status": "Pass",
                "severity": "Info",
                "description": "The manifest does not enable debugging for this APK.",
                "advice": "No action needed; keep debuggable disabled for production releases.",
            }
        )

    # android:usesCleartextTraffic
    cleartext = _get_application_flag(apk, manifest_xml, "usesCleartextTraffic")
    if cleartext is True:
        misconfigurations.append(
            {
                "flag": 'android:usesCleartextTraffic="true"',
                "title": "Cleartext HTTP traffic allowed",
                "status": "Vulnerable",
                "severity": "High",
                "description": "The app allows unencrypted HTTP connections, exposing requests and responses to interception or tampering.",
                "advice": 'Set android:usesCleartextTraffic="false" and enforce HTTPS via network_security_config.xml.',
            }
        )
    elif cleartext is False:
        misconfigurations.append(
            {
                "flag": 'android:usesCleartextTraffic="false"',
                "title": "Cleartext HTTP traffic blocked",
                "status": "Pass",
                "severity": "Info",
                "description": "The app explicitly disallows unencrypted HTTP traffic.",
                "advice": "No action needed.",
            }
        )
    else:
        misconfigurations.append(
            {
                "flag": "android:usesCleartextTraffic",
                "title": "Cleartext traffic uses platform default",
                "status": "Default",
                "severity": "Info",
                "description": "Blocked by default on Android 9+ (API 28+), but allowed on older Android versions unless explicitly disabled.",
                "advice": 'Explicitly set android:usesCleartextTraffic="false" for defense in depth.',
            }
        )

    # android:allowBackup
    allow_backup = _get_application_flag(apk, manifest_xml, "allowBackup")
    if allow_backup is True:
        misconfigurations.append(
            {
                "flag": 'android:allowBackup="true"',
                "title": "Application data backup enabled",
                "status": "Vulnerable",
                "severity": "Medium",
                "description": "Sensitive app files and shared preferences may be extracted via device backups or ADB backup on supported OS versions.",
                "advice": 'Set android:allowBackup="false" or configure strict dataExtractionRules / fullBackupContent exclusions.',
            }
        )
    elif allow_backup is False:
        misconfigurations.append(
            {
                "flag": 'android:allowBackup="false"',
                "title": "Application data backup disabled",
                "status": "Pass",
                "severity": "Info",
                "description": "The app explicitly prevents full backup extraction of its private data.",
                "advice": "No action needed.",
            }
        )
    else:
        misconfigurations.append(
            {
                "flag": "android:allowBackup",
                "title": "Backup setting not explicitly declared",
                "status": "Default",
                "severity": "Info",
                "description": "Android defaults allowBackup to true when omitted, which can expose private data unless exclusion rules are applied.",
                "advice": 'Explicitly set android:allowBackup="false" if the app handles sensitive data.',
            }
        )

    # Signing status check
    if not signing_info["is_signed"]:
        misconfigurations.append(
            {
                "flag": "APK Signature",
                "title": "APK is unsigned",
                "status": "Vulnerable",
                "severity": "High",
                "description": "No valid v1, v2, v3, or v3.1 signature was detected; the package integrity cannot be verified.",
                "advice": "Sign release builds using APK Signature Scheme v2/v3 with a securely stored keystore.",
            }
        )
    else:
        misconfigurations.append(
            {
                "flag": "APK Signature",
                "title": signing_info["signing_status"],
                "status": "Pass",
                "severity": "Info",
                "description": "The APK package contains a recognized Android signature scheme.",
                "advice": "No action needed; verify the signing certificate matches your trusted release key.",
            }
        )

    misconfigurations.sort(
        key=lambda item: (
            0 if item["status"] == "Vulnerable" else (1 if item["status"] == "Default" else 2),
            SEVERITY_ORDER.get(item["severity"], 99),
        )
    )

    return risky_permissions, raw_permissions, misconfigurations


def _scan_archive_contents(apk_path: str) -> tuple[list[dict[str, str]], list[dict[str, Any]], int, int]:
    """Scan eligible APK archive entries for hardcoded secrets and tracker SDKs."""
    # Pre-encode tracker signature bytes for fast scanning across binary DEX/ARSC entries.
    tracker_byte_rules: list[tuple[str, list[tuple[str, bytes]]]] = [
        (name, [(sig, sig.encode("utf-8")) for sig in info["signatures"]])
        for name, info in TRACKER_SIGNATURES.items()
    ]

    secrets_found: list[dict[str, str]] = []
    seen_secrets: set[tuple[str, str]] = set()
    pattern_counts: dict[str, int] = {}

    tracker_hits: dict[str, dict[str, set[str]]] = {}
    files_scanned = 0
    total_files = 0

    with zipfile.ZipFile(apk_path, "r") as zf:
        infos = zf.infolist()
        total_files = len(infos)

        for info in infos:
            entry_name = info.filename
            if info.is_dir():
                continue
            if not entry_name.lower().endswith(SCANNABLE_EXTENSIONS):
                continue
            if info.file_size <= 0 or info.file_size > MAX_ENTRY_BYTES:
                continue

            try:
                raw_bytes = zf.read(entry_name)
            except Exception:
                continue

            files_scanned += 1

            # 1. Tracker SDK detection (fast raw byte matching)
            for tracker_name, sig_pairs in tracker_byte_rules:
                for sig_text, sig_bytes in sig_pairs:
                    if sig_bytes in raw_bytes:
                        bucket = tracker_hits.setdefault(
                            tracker_name, {"signatures": set(), "files": set()}
                        )
                        bucket["signatures"].add(sig_text)
                        bucket["files"].add(entry_name)

            # 2. Secret pattern detection
            is_binary = entry_name.lower().endswith((".dex", ".arsc"))
            if is_binary:
                text = raw_bytes.decode("latin-1", errors="ignore")
            else:
                text = raw_bytes.decode("utf-8", errors="ignore")

            for rule in SECRET_PATTERNS:
                rule_name: str = rule["name"]
                cap = MAX_HTTP_FINDINGS if rule_name == "Cleartext HTTP Endpoint" else MAX_FINDINGS_PER_PATTERN
                if pattern_counts.get(rule_name, 0) >= cap:
                    continue

                regex = rule["pattern"]
                for match in regex.finditer(text):
                    if pattern_counts.get(rule_name, 0) >= cap:
                        break

                    # Use capture group 1 when defined (e.g., AWS secret value)
                    matched_value = match.group(1) if match.groups() and match.group(1) else match.group(0)
                    matched_value = matched_value.strip().rstrip(".,;:)'\"]}>")

                    if rule_name == "Cleartext HTTP Endpoint" and _is_ignored_http_url(matched_value):
                        continue

                    dedup_key = (rule_name, matched_value)
                    if dedup_key in seen_secrets:
                        continue
                    seen_secrets.add(dedup_key)
                    pattern_counts[rule_name] = pattern_counts.get(rule_name, 0) + 1

                    secrets_found.append(
                        {
                            "name": rule_name,
                            "severity": rule["severity"],
                            "masked_match": mask_secret(matched_value, rule_name),
                            "source_file": entry_name,
                            "description": rule["description"],
                            "advice": rule["advice"],
                        }
                    )

    secrets_found.sort(
        key=lambda item: (
            SEVERITY_ORDER.get(item["severity"], 99),
            item["name"],
            item["source_file"],
        )
    )

    trackers_found: list[dict[str, Any]] = []
    for tracker_name, hit in tracker_hits.items():
        meta = TRACKER_SIGNATURES[tracker_name]
        sorted_files = sorted(hit["files"])
        trackers_found.append(
            {
                "name": tracker_name,
                "category": meta["category"],
                "privacy_impact": meta["privacy_impact"],
                "description": meta["description"],
                "matched_signatures": sorted(hit["signatures"]),
                "source_files": sorted_files[:MAX_TRACKER_SOURCE_FILES],
                "source_files_count": len(sorted_files),
            }
        )

    impact_order = {"High": 0, "Medium": 1, "Low": 2}
    trackers_found.sort(
        key=lambda item: (impact_order.get(item["privacy_impact"], 99), item["name"])
    )

    return secrets_found, trackers_found, files_scanned, total_files


def _calculate_score(
    secrets: list[dict[str, str]],
    risky_permissions: list[dict[str, str]],
    misconfigurations: list[dict[str, str]],
    trackers: list[dict[str, Any]],
) -> tuple[int, str, list[dict[str, Any]]]:
    """Compute a 0-100 Privacy & Security Score, A-F grade, and penalty breakdown."""
    score = 100
    breakdown: list[dict[str, Any]] = []

    def _apply(category: str, detail: str, penalty: int) -> None:
        nonlocal score
        if penalty > 0:
            score -= penalty
            breakdown.append(
                {"category": category, "detail": detail, "deduction": -penalty}
            )

    # Secrets penalties (capped per severity)
    crit_sec = sum(1 for s in secrets if s["severity"] == "Critical")
    high_sec = sum(1 for s in secrets if s["severity"] == "High")
    med_sec = sum(1 for s in secrets if s["severity"] == "Medium")
    _apply("Secrets", f"{crit_sec} critical secret(s) detected (cap -48)", min(crit_sec * 12, 48))
    _apply("Secrets", f"{high_sec} high-severity secret(s) detected (cap -24)", min(high_sec * 6, 24))
    _apply("Secrets", f"{med_sec} medium-severity secret/endpoint(s) (cap -10)", min(med_sec * 2, 10))

    # Manifest & signing misconfigurations
    for item in misconfigurations:
        if item["status"] != "Vulnerable":
            continue
        flag = item["flag"]
        if "debuggable" in flag:
            _apply("Manifest", 'android:debuggable="true"', 20)
        elif "usesCleartextTraffic" in flag:
            _apply("Manifest", 'android:usesCleartextTraffic="true"', 10)
        elif "allowBackup" in flag:
            _apply("Manifest", 'android:allowBackup="true"', 5)
        elif flag == "APK Signature":
            _apply("Signing", "APK is unsigned", 15)

    # Risky permissions penalties (capped per severity)
    crit_perm = sum(1 for p in risky_permissions if p["severity"] == "Critical")
    high_perm = sum(1 for p in risky_permissions if p["severity"] == "High")
    med_perm = sum(1 for p in risky_permissions if p["severity"] == "Medium")
    _apply("Permissions", f"{crit_perm} critical permission(s) (cap -15)", min(crit_perm * 5, 15))
    _apply("Permissions", f"{high_perm} high-risk permission(s) (cap -15)", min(high_perm * 3, 15))
    _apply("Permissions", f"{med_perm} medium-risk permission(s) (cap -6)", min(med_perm * 1, 6))

    # Trackers penalty
    tracker_count = len(trackers)
    _apply("Trackers", f"{tracker_count} ad/analytics tracker SDK(s) (cap -14)", min(tracker_count * 2, 14))

    score = max(0, min(100, score))

    if score >= 90:
        grade = "A"
    elif score >= 75:
        grade = "B"
    elif score >= 60:
        grade = "C"
    elif score >= 40:
        grade = "D"
    else:
        grade = "F"

    return score, grade, breakdown


def scan_apk(apk_path: str) -> dict[str, Any]:
    """Perform static privacy and secret analysis on an Android APK file.

    Returns a structured dictionary suitable for UI rendering and JSON/HTML export.
    """
    start_time = time.perf_counter()

    if not os.path.isfile(apk_path):
        raise FileNotFoundError(f"APK file not found: {apk_path}")

    if not zipfile.is_zipfile(apk_path):
        raise ValueError("The uploaded file is not a valid ZIP/APK archive.")

    file_size_mb = os.path.getsize(apk_path) / (1024 * 1024)
    sha256 = _compute_sha256(apk_path)

    apk = APK(apk_path)
    metadata = _extract_metadata(apk, apk_path, file_size_mb, sha256)
    signing_info = {
        "is_signed": metadata["is_signed"],
        "signature_schemes": metadata["signature_schemes"],
        "signing_status": metadata["signing_status"],
    }

    risky_permissions, all_permissions, misconfigurations = _analyze_manifest(apk, signing_info)
    secrets, trackers, files_scanned, total_files = _scan_archive_contents(apk_path)

    metadata["total_files"] = total_files
    metadata["files_scanned"] = files_scanned

    score, grade, score_breakdown = _calculate_score(
        secrets, risky_permissions, misconfigurations, trackers
    )

    vuln_misconfigs = [m for m in misconfigurations if m["status"] == "Vulnerable"]
    elapsed = round(time.perf_counter() - start_time, 2)

    return {
        "metadata": metadata,
        "score": score,
        "grade": grade,
        "score_breakdown": score_breakdown,
        "summary": {
            "secrets_count": len(secrets),
            "critical_secrets": sum(1 for s in secrets if s["severity"] == "Critical"),
            "high_secrets": sum(1 for s in secrets if s["severity"] == "High"),
            "medium_secrets": sum(1 for s in secrets if s["severity"] == "Medium"),
            "risky_permissions_count": len(risky_permissions),
            "total_permissions_count": len(all_permissions),
            "misconfigurations_count": len(vuln_misconfigs),
            "trackers_count": len(trackers),
            "files_scanned": files_scanned,
            "total_files": total_files,
            "scan_duration_sec": elapsed,
            "scanned_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        },
        "secrets": secrets,
        "risky_permissions": risky_permissions,
        "all_permissions": all_permissions,
        "misconfigurations": misconfigurations,
        "trackers": trackers,
    }
