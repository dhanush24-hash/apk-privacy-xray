"""Detection patterns, dangerous permissions, and tracker signatures for APK X-Ray."""

from __future__ import annotations

import re
from typing import Any

# Hardcoded secret regex definitions.
# Each entry provides a compiled regex, severity level, description, and short fix advice.
SECRET_PATTERNS: list[dict[str, Any]] = [
    {
        "name": "Private Key Block",
        "pattern": re.compile(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"
        ),
        "severity": "Critical",
        "description": "Embedded cryptographic private key header detected inside the APK package.",
        "advice": "Remove private keys from client binaries immediately, rotate the key pair, and perform signing or decryption on a secure backend.",
    },
    {
        "name": "AWS Access Key ID",
        "pattern": re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b"),
        "severity": "Critical",
        "description": "Hardcoded Amazon Web Services access key identifier.",
        "advice": "Revoke and rotate this key in AWS IAM, then issue short-lived credentials through AWS Cognito or a backend API.",
    },
    {
        "name": "AWS Secret Access Key",
        "pattern": re.compile(
            r"""(?i)\baws[_\-\s]?secret[_\-\s]?(?:access[_\-\s]?)?key\b["']?\s*[:=]\s*["']([A-Za-z0-9/+=]{40})["']"""
        ),
        "severity": "Critical",
        "description": "Potential AWS secret access key assigned in configuration or code.",
        "advice": "Rotate the IAM credential immediately and eliminate direct AWS secret storage in mobile apps.",
    },
    {
        "name": "Stripe Live Secret Key",
        "pattern": re.compile(r"\b(?:sk|rk)_live_[0-9a-zA-Z]{24,99}\b"),
        "severity": "Critical",
        "description": "Hardcoded Stripe live secret or restricted API key granting production billing access.",
        "advice": "Roll the live key in the Stripe Dashboard immediately and move payment creation/charges to your server.",
    },
    {
        "name": "Slack Token",
        "pattern": re.compile(
            r"\bxox(?:b|p|a|r|s|e)-[0-9]{10,13}-[0-9]{10,13}-[A-Za-z0-9\-]{20,40}\b"
            r"|\bxox(?:b|p|a|r|s)-[A-Za-z0-9\-]{24,80}\b"
        ),
        "severity": "High",
        "description": "Hardcoded Slack API token that may expose workspace channels or allow impersonation.",
        "advice": "Revoke the token in Slack app settings and proxy Slack integrations through a backend service.",
    },
    {
        "name": "Slack Webhook URL",
        "pattern": re.compile(
            r"https://hooks\.slack\.com/services/T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{20,}"
        ),
        "severity": "High",
        "description": "Hardcoded Slack incoming webhook URL allowing unauthorized messages to channels.",
        "advice": "Regenerate the webhook URL and trigger notifications server-side instead of directly from the app.",
    },
    {
        "name": "Google API Key",
        "pattern": re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"),
        "severity": "High",
        "description": "Hardcoded Google Cloud / Firebase / Maps API key.",
        "advice": "Restrict this key by Android package name, SHA-1 signing certificate, and allowed APIs in Google Cloud Console; rotate if unrestricted.",
    },
    {
        "name": "JWT Token",
        "pattern": re.compile(
            r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"
        ),
        "severity": "High",
        "description": "Hardcoded JSON Web Token (JWT) that may contain claims or reusable session credentials.",
        "advice": "Never embed static JWTs in app binaries; fetch short-lived tokens dynamically at runtime and revoke any leaked tokens.",
    },
    {
        "name": "Firebase URL",
        "pattern": re.compile(
            r"https://[a-zA-Z0-9\-]{3,}\.(?:firebaseio\.com|firebasedatabase\.app)(?:/[A-Za-z0-9\-._~:/?#[\]@!$&'()*+,;=%]*)?"
        ),
        "severity": "Medium",
        "description": "Exposed Firebase Realtime Database endpoint URL.",
        "advice": "Verify Firebase Security Rules require proper authentication and never rely on keeping the database URL secret.",
    },
    {
        "name": "Cleartext HTTP Endpoint",
        "pattern": re.compile(
            r"http://[a-zA-Z0-9][a-zA-Z0-9.\-]*\.[a-zA-Z]{2,}(?::\d{1,5})?(?:/[A-Za-z0-9\-._~:/?#[\]@!$&'()*+,;=%]{0,100})?"
        ),
        "severity": "Medium",
        "description": "Unencrypted HTTP URL detected; traffic sent over HTTP can be intercepted or altered in transit.",
        "advice": "Upgrade the endpoint to HTTPS (TLS 1.2+) and enforce cleartext blocking in network_security_config.xml.",
    },
]

# Benign HTTP domains commonly embedded in Android XML schemas, licenses, and specs.
IGNORED_HTTP_DOMAINS: tuple[str, ...] = (
    "localhost",
    "127.0.0.1",
    "0.0.0.0",
    "schemas.android.com",
    "www.w3.org",
    "w3.org",
    "xmlpull.org",
    "www.apache.org",
    "apache.org",
    "ns.adobe.com",
    "purl.org",
    "www.openssl.org",
    "example.com",
    "example.org",
    "example.net",
    "www.example.com",
    "ietf.org",
    "tools.ietf.org",
    "www.ietf.org",
    "unicode.org",
    "www.unicode.org",
    "jcp.org",
    "java.sun.com",
    "xml.org",
    "www.xml.org",
    "sax.org",
    "www.saxproject.org",
    "xmlns.com",
    "creativecommons.org",
    "opensource.org",
    "www.gnu.org",
    "gnu.org",
    "mozilla.org",
    "www.mozilla.org",
    "crl.godaddy.com",
    "ocsp.godaddy.com",
    "certs.godaddy.com",
    "crl.digicert.com",
    "ocsp.digicert.com",
    "cacerts.digicert.com",
    "crl.sectigo.com",
    "ocsp.sectigo.com",
    "crt.sectigo.com",
    "crl.globalsign.com",
    "ocsp.globalsign.com",
    "ocsp2.globalsign.com",
    "crl.verisign.com",
    "ocsp.verisign.com",
    "crl.thawte.com",
    "ocsp.thawte.com",
    "crl.entrust.net",
    "ocsp.entrust.net",
    "crl.usertrust.com",
    "ocsp.usertrust.com",
    "crl.identrust.com",
    "ocsp.identrust.com",
    "aia.entrust.net",
    "www.slf4j.org",
    "slf4j.org",
    "kotlinlang.org",
    "developer.android.com",
    "source.android.com",
    "issuetracker.google.com",
    "www.googleapis.com",
    "dashif.org",
    "aomedia.org",
    "mpeg.org",
)

# Dangerous Android permissions with severity and plain-English descriptions.
DANGEROUS_PERMISSIONS: dict[str, dict[str, str]] = {
    # SMS
    "android.permission.READ_SMS": {
        "label": "Read SMS",
        "category": "SMS",
        "severity": "Critical",
        "description": "Lets the app read all incoming and stored text messages, including one-time passcodes (OTPs).",
    },
    "android.permission.SEND_SMS": {
        "label": "Send SMS",
        "category": "SMS",
        "severity": "Critical",
        "description": "Lets the app send text messages silently, which can incur carrier charges or send spam.",
    },
    "android.permission.RECEIVE_SMS": {
        "label": "Receive SMS",
        "category": "SMS",
        "severity": "Critical",
        "description": "Lets the app monitor and intercept incoming text messages as they arrive.",
    },
    "android.permission.RECEIVE_MMS": {
        "label": "Receive MMS",
        "category": "SMS",
        "severity": "High",
        "description": "Lets the app monitor and process incoming multimedia messages (MMS).",
    },
    "android.permission.RECEIVE_WAP_PUSH": {
        "label": "Receive WAP Push",
        "category": "SMS",
        "severity": "High",
        "description": "Lets the app receive WAP push messages often used for carrier provisioning or phishing links.",
    },
    # Call Log & Phone
    "android.permission.READ_CALL_LOG": {
        "label": "Read Call Log",
        "category": "Call Log",
        "severity": "Critical",
        "description": "Lets the app read your call history, including phone numbers, timestamps, and call durations.",
    },
    "android.permission.WRITE_CALL_LOG": {
        "label": "Write Call Log",
        "category": "Call Log",
        "severity": "High",
        "description": "Lets the app add, alter, or delete entries in your phone call history.",
    },
    "android.permission.PROCESS_OUTGOING_CALLS": {
        "label": "Process Outgoing Calls",
        "category": "Call Log",
        "severity": "High",
        "description": "Lets the app see dialed numbers and redirect or abort outgoing phone calls.",
    },
    "android.permission.CALL_PHONE": {
        "label": "Make Phone Calls",
        "category": "Call Log",
        "severity": "High",
        "description": "Lets the app initiate phone calls directly without opening the dialer for confirmation.",
    },
    "android.permission.READ_PHONE_STATE": {
        "label": "Read Phone State",
        "category": "Call Log",
        "severity": "Medium",
        "description": "Lets the app access cellular network info, call status, and device identifiers on older Android versions.",
    },
    "android.permission.READ_PHONE_NUMBERS": {
        "label": "Read Phone Numbers",
        "category": "Call Log",
        "severity": "Medium",
        "description": "Lets the app read the phone number(s) assigned to the device.",
    },
    # Contacts
    "android.permission.READ_CONTACTS": {
        "label": "Read Contacts",
        "category": "Contacts",
        "severity": "High",
        "description": "Lets the app access your saved contacts, including names, phone numbers, and email addresses.",
    },
    "android.permission.WRITE_CONTACTS": {
        "label": "Write Contacts",
        "category": "Contacts",
        "severity": "High",
        "description": "Lets the app modify or delete entries in your address book.",
    },
    "android.permission.GET_ACCOUNTS": {
        "label": "Get Accounts",
        "category": "Contacts",
        "severity": "Medium",
        "description": "Lets the app view the list of accounts registered on the device (e.g., Google or email accounts).",
    },
    # Location
    "android.permission.ACCESS_BACKGROUND_LOCATION": {
        "label": "Background Location",
        "category": "Location",
        "severity": "Critical",
        "description": "Lets the app track your physical location continuously even when you are not actively using it.",
    },
    "android.permission.ACCESS_FINE_LOCATION": {
        "label": "Fine Location",
        "category": "Location",
        "severity": "High",
        "description": "Lets the app determine your precise GPS location down to a few meters.",
    },
    "android.permission.ACCESS_COARSE_LOCATION": {
        "label": "Coarse Location",
        "category": "Location",
        "severity": "Medium",
        "description": "Lets the app determine your approximate location using Wi-Fi or cell towers.",
    },
    # Audio & Camera
    "android.permission.RECORD_AUDIO": {
        "label": "Record Audio",
        "category": "Audio",
        "severity": "Critical",
        "description": "Lets the app record audio from the device microphone.",
    },
    "android.permission.CAMERA": {
        "label": "Camera",
        "category": "Camera",
        "severity": "High",
        "description": "Lets the app take photos and record video using the device camera.",
    },
    # Storage
    "android.permission.MANAGE_EXTERNAL_STORAGE": {
        "label": "All Files Access",
        "category": "Storage",
        "severity": "Critical",
        "description": "Grants broad read/write access to nearly every file across shared external storage.",
    },
    "android.permission.READ_EXTERNAL_STORAGE": {
        "label": "Read Storage",
        "category": "Storage",
        "severity": "Medium",
        "description": "Lets the app read photos, videos, downloads, and other files stored on shared storage.",
    },
    "android.permission.WRITE_EXTERNAL_STORAGE": {
        "label": "Write Storage",
        "category": "Storage",
        "severity": "High",
        "description": "Lets the app create, modify, or delete files on shared external storage.",
    },
    "android.permission.READ_MEDIA_IMAGES": {
        "label": "Read Media Images",
        "category": "Storage",
        "severity": "Medium",
        "description": "Lets the app read photos and images stored on the device.",
    },
    "android.permission.READ_MEDIA_VIDEO": {
        "label": "Read Media Video",
        "category": "Storage",
        "severity": "Medium",
        "description": "Lets the app read video files stored on the device.",
    },
    "android.permission.READ_MEDIA_AUDIO": {
        "label": "Read Media Audio",
        "category": "Storage",
        "severity": "Medium",
        "description": "Lets the app read audio files stored on the device.",
    },
    # Special High-Risk Permissions
    "android.permission.SYSTEM_ALERT_WINDOW": {
        "label": "Display Over Other Apps",
        "category": "System Overlay",
        "severity": "Critical",
        "description": "Lets the app draw floating windows over other apps, which can be abused for tapjacking or fake login prompts.",
    },
    "android.permission.REQUEST_INSTALL_PACKAGES": {
        "label": "Install Unknown Apps",
        "category": "App Installation",
        "severity": "Critical",
        "description": "Lets the app prompt the user to install additional APK packages from outside an official app store.",
    },
}

# Known ad, attribution, analytics, and crash-reporting tracker SDK signatures.
TRACKER_SIGNATURES: dict[str, dict[str, Any]] = {
    "Firebase Analytics": {
        "category": "Analytics",
        "privacy_impact": "Medium",
        "description": "Google Firebase Analytics SDK for event logging, user properties, and audience measurement.",
        "signatures": [
            "com.google.firebase.analytics",
            "com/google/firebase/analytics",
            "com.google.android.gms.measurement",
            "com/google/android/gms/measurement",
            "AppMeasurementService",
        ],
    },
    "AdMob": {
        "category": "Advertising",
        "privacy_impact": "High",
        "description": "Google AdMob advertising SDK for ad delivery, targeting, and impression tracking.",
        "signatures": [
            "com.google.android.gms.ads",
            "com/google/android/gms/ads",
            "com.google.ads.",
            "ca-app-pub-",
            "MobileAdsInitProvider",
        ],
    },
    "Meta / Facebook": {
        "category": "Advertising & Analytics",
        "privacy_impact": "High",
        "description": "Meta (Facebook) SDK used for social login, app event tracking, and ad attribution.",
        "signatures": [
            "com.facebook.FacebookSdk",
            "com/facebook/FacebookSdk",
            "com.facebook.appevents",
            "com/facebook/appevents",
            "com.facebook.ads",
            "com/facebook/ads",
            "com.facebook.marketing",
        ],
    },
    "AppsFlyer": {
        "category": "Attribution",
        "privacy_impact": "High",
        "description": "Mobile attribution and marketing analytics SDK that tracks install sources and in-app events.",
        "signatures": [
            "com.appsflyer",
            "com/appsflyer",
            "AppsFlyerLib",
            "af_dev_key",
        ],
    },
    "Adjust": {
        "category": "Attribution",
        "privacy_impact": "High",
        "description": "Mobile measurement and attribution SDK tracking user acquisition, sessions, and conversions.",
        "signatures": [
            "com.adjust.sdk",
            "com/adjust/sdk",
            "AdjustInstance",
        ],
    },
    "Mixpanel": {
        "category": "Analytics",
        "privacy_impact": "Medium",
        "description": "Product analytics SDK capturing user behavior events, funnels, and device metadata.",
        "signatures": [
            "com.mixpanel.android",
            "com/mixpanel/android",
            "MixpanelAPI",
        ],
    },
    "OneSignal": {
        "category": "Push & Engagement",
        "privacy_impact": "Medium",
        "description": "Push notification and customer messaging SDK with user segmentation and delivery tracking.",
        "signatures": [
            "com.onesignal",
            "com/onesignal",
            "OneSignalHmsEventBridge",
        ],
    },
    "Sentry": {
        "category": "Crash Reporting",
        "privacy_impact": "Low",
        "description": "Error monitoring and performance tracing SDK reporting exceptions, breadcrumbs, and device context.",
        "signatures": [
            "io.sentry",
            "io/sentry",
            "SentryAndroid",
            "sentry.dsn",
        ],
    },
    "Crashlytics": {
        "category": "Crash Reporting",
        "privacy_impact": "Low",
        "description": "Firebase/Fabric Crashlytics SDK collecting crash stack traces, device state, and install UUIDs.",
        "signatures": [
            "com.google.firebase.crashlytics",
            "com/google/firebase/crashlytics",
            "com.crashlytics.android",
            "com/crashlytics/android",
            "CrashlyticsRegistrar",
        ],
    },
    "Unity Ads": {
        "category": "Advertising",
        "privacy_impact": "High",
        "description": "Unity Ads monetization SDK serving video/interstitial ads and collecting advertising identifiers.",
        "signatures": [
            "com.unity3d.ads",
            "com/unity3d/ads",
            "com.unity3d.services.ads",
            "com/unity3d/services/ads",
        ],
    },
}

SEVERITY_ORDER: dict[str, int] = {
    "Critical": 0,
    "High": 1,
    "Medium": 2,
    "Low": 3,
    "Info": 4,
}
