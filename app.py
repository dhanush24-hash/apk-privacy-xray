"""Android APK Privacy & Secret X-Ray — Full-width enterprise Glassmorphism UI."""

from __future__ import annotations

import base64
import hashlib
import html
import os
import re
import tempfile
from pathlib import Path
from typing import Any
from urllib.parse import quote

import streamlit as st
import streamlit.components.v1 as components

st.set_page_config(
    page_title="APK X-Ray — Android Static Privacy & Secret Analyzer",
    page_icon=":material/security:",
    layout="wide",
    initial_sidebar_state="collapsed",
)


def _svg_data_uri(svg_markup: str) -> str:
    """URL-encode an SVG string for safe rendering via CSS background-image."""
    encoded = quote(svg_markup.strip(), safe="")
    return f'url("data:image/svg+xml,{encoded}")'


@st.cache_data(show_spinner=False)
def _load_custom_brand_font_css() -> str:
    """Inline @font-face as CustomBrandFont from assets/ when a local font file exists."""
    assets_dir = Path(__file__).resolve().parent / "assets"
    if not assets_dir.is_dir():
        return ""

    candidates: list[Path] = [
        assets_dir / "custom-font.woff2",
        assets_dir / "custom-font.ttf",
    ]
    candidates.extend(sorted(assets_dir.glob("*.woff2")))
    candidates.extend(sorted(assets_dir.glob("*.ttf")))

    for font_path in candidates:
        if font_path.is_file():
            ext = font_path.suffix.lower()
            mime, fmt = ("font/woff2", "woff2") if ext == ".woff2" else ("font/ttf", "truetype")
            b64 = base64.b64encode(font_path.read_bytes()).decode("ascii")
            return (
                "@font-face {"
                'font-family: "CustomBrandFont";'
                f'src: url("data:{mime};base64,{b64}") format("{fmt}");'
                "font-weight: 100 900;"
                "font-style: normal;"
                "font-display: swap;"
                "}"
            )
    return ""


# Geometric #0A0A0A Shield + X-Ray Scan Emblem watermark behind the workspace.
WATERMARK_SVG_URI = _svg_data_uri(
    """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 560 560" fill="none">
      <defs>
        <linearGradient id="shieldFill" x1="120" y1="60" x2="440" y2="490" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stop-color="#0A0A0A" stop-opacity="0.34"/>
          <stop offset="55%" stop-color="#0A0A0A" stop-opacity="0.16"/>
          <stop offset="100%" stop-color="#0A0A0A" stop-opacity="0.28"/>
        </linearGradient>
        <linearGradient id="scanBeam" x1="96" y1="276" x2="464" y2="276" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stop-color="#0A0A0A" stop-opacity="0"/>
          <stop offset="22%" stop-color="#0A0A0A" stop-opacity="0.88"/>
          <stop offset="50%" stop-color="#0A0A0A" stop-opacity="1"/>
          <stop offset="78%" stop-color="#0A0A0A" stop-opacity="0.88"/>
          <stop offset="100%" stop-color="#0A0A0A" stop-opacity="0"/>
        </linearGradient>
      </defs>
      <circle cx="280" cy="280" r="248" stroke="#0A0A0A" stroke-width="1.8" stroke-dasharray="6 10" opacity="0.62"/>
      <circle cx="280" cy="280" r="204" stroke="#0A0A0A" stroke-width="1.4" opacity="0.54"/>
      <circle cx="280" cy="280" r="158" stroke="#0A0A0A" stroke-width="1.1" stroke-dasharray="3 7" opacity="0.42"/>
      <line x1="280" y1="18" x2="280" y2="54" stroke="#0A0A0A" stroke-width="2.4" stroke-linecap="round"/>
      <line x1="280" y1="506" x2="280" y2="542" stroke="#0A0A0A" stroke-width="2.4" stroke-linecap="round"/>
      <line x1="18" y1="280" x2="54" y2="280" stroke="#0A0A0A" stroke-width="2.4" stroke-linecap="round"/>
      <line x1="506" y1="280" x2="542" y2="280" stroke="#0A0A0A" stroke-width="2.4" stroke-linecap="round"/>
      <path d="M280 76L432 134V268C432 372 368 448 280 486C192 448 128 372 128 268V134L280 76Z"
            fill="url(#shieldFill)" stroke="#0A0A0A" stroke-width="4.5" stroke-linejoin="round"/>
      <path d="M280 112L398 157V266C398 349 348 411 280 444C212 411 162 349 162 266V157L280 112Z"
            stroke="#0A0A0A" stroke-width="2" stroke-linejoin="round" opacity="0.76"/>
      <path d="M280 112V444" stroke="#0A0A0A" stroke-width="1.4" opacity="0.42"/>
      <path d="M196 196H228M196 196V228M364 196H332M364 196V228M196 356H228M196 356V324M364 356H332M364 356V324"
            stroke="#0A0A0A" stroke-width="3.5" stroke-linecap="round" opacity="0.80"/>
      <rect x="110" y="254" width="340" height="44" rx="22" fill="#0A0A0A" opacity="0.14"/>
      <line x1="96" y1="276" x2="464" y2="276" stroke="url(#scanBeam)" stroke-width="4.5" stroke-linecap="round"/>
      <circle cx="280" cy="276" r="32" fill="#FFFFFF" fill-opacity="0.58" stroke="#0A0A0A" stroke-width="2.8"/>
      <circle cx="280" cy="276" r="14" stroke="#0A0A0A" stroke-width="2.8"/>
      <circle cx="280" cy="276" r="5" fill="#0A0A0A"/>
      <circle cx="196" cy="276" r="4.5" fill="#0A0A0A"/>
      <circle cx="364" cy="276" r="4.5" fill="#0A0A0A"/>
      <line x1="214" y1="226" x2="262" y2="226" stroke="#0A0A0A" stroke-width="2.2" stroke-linecap="round" opacity="0.48"/>
      <line x1="298" y1="226" x2="346" y2="226" stroke="#0A0A0A" stroke-width="2.2" stroke-linecap="round" opacity="0.48"/>
      <line x1="222" y1="326" x2="262" y2="326" stroke="#0A0A0A" stroke-width="2.2" stroke-linecap="round" opacity="0.48"/>
      <line x1="298" y1="326" x2="338" y2="326" stroke="#0A0A0A" stroke-width="2.2" stroke-linecap="round" opacity="0.48"/>
    </svg>"""
)

# Navbar white Shield + X-Ray emblem rendered via CSS background-image.
LOGO_SVG_URI = _svg_data_uri(
    """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none"
         stroke="#FFFFFF" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
      <path d="M12 2.5L20 5.6V11.8C20 16.8 16.6 20.5 12 22C7.4 20.5 4 16.8 4 11.8V5.6L12 2.5Z"/>
      <line x1="7.5" y1="12" x2="16.5" y2="12"/>
      <circle cx="12" cy="12" r="2.2" fill="#FFFFFF"/>
    </svg>"""
)

# Capability cards & pass icons via CSS data URIs.
ICON_MANIFEST_URI = _svg_data_uri(
    """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none"
         stroke="#0A0A0A" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round">
      <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
      <path d="m9 12 2 2 4-4"/>
    </svg>"""
)
ICON_KEY_URI = _svg_data_uri(
    """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none"
         stroke="#0A0A0A" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round">
      <circle cx="7.5" cy="15.5" r="5.5"/>
      <path d="m21 2-9.6 9.6"/><path d="m15.5 7.5 3 3"/>
    </svg>"""
)
ICON_LOCK_URI = _svg_data_uri(
    """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none"
         stroke="#0A0A0A" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round">
      <rect width="18" height="11" x="3" y="11" rx="2" ry="2"/>
      <path d="M7 11V7a5 5 0 0 1 10 0v4"/>
    </svg>"""
)
ICON_RADAR_URI = _svg_data_uri(
    """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none"
         stroke="#0A0A0A" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round">
      <circle cx="12" cy="12" r="2"/>
      <path d="M16.24 7.76a6 6 0 0 1 0 8.49"/>
      <path d="M7.76 16.24a6 6 0 0 1 0-8.49"/>
      <path d="M19.07 4.93a10 10 0 0 1 0 14.14"/>
      <path d="M4.93 19.07a10 10 0 0 1 0-14.14"/>
    </svg>"""
)
ICON_CHECK_URI = _svg_data_uri(
    """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none"
         stroke="#047857" stroke-width="2.3" stroke-linecap="round" stroke-linejoin="round">
      <polyline points="20 6 9 17 4 12"/>
    </svg>"""
)

# Clean Inter sans-serif + full-width 1280px enterprise Glassmorphism stylesheet.
@st.cache_data(show_spinner=False)
def _build_stylesheet() -> str:
    """Build and cache the CSS stylesheet string once per server start."""
    font_face_css = _load_custom_brand_font_css()
    return f"""
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;500&family=Manrope:wght@400;500;600;700;800&display=swap">
    <style>
      {font_face_css}
      :root {{
        --bg-canvas: #F7F7F8;
        --brand: #0A0A0A;
        --brand-hover: #262626;
        --slate-700: #52525B;
        --slate-600: #52525B;
        --slate-500: #71717A;
        --glass-bg: linear-gradient(135deg, rgba(255, 255, 255, 0.72), rgba(255, 255, 255, 0.44));
        --glass-border: rgba(10, 10, 10, 0.09);
        --glass-shadow: 0 10px 32px rgba(0, 0, 0, 0.06), inset 0 1px 0 rgba(255, 255, 255, 0.95);
        --font-sans: "Manrope", -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
        --font-mono: "JetBrains Mono", monospace;
      }}

      /* Global crisp Manrope typography */
      html, body, .stApp,
      [data-testid="stMain"] button,
      [data-testid="stMain"] input,
      [data-testid="stMain"] [role="tab"],
      [data-testid="stMain"] [data-testid="stMetricLabel"] p,
      [data-testid="stMain"] [data-testid="stMetricValue"],
      .xray-wordmark,
      .xray-status-pill,
      .xray-eyebrow,
      .xray-trust-val,
      .xray-trust-sub,
      .xray-cap-title,
      .xray-cap-desc,
      .xray-upload-head-title,
      .xray-id-name,
      .xray-panel-title,
      .xray-kv-key,
      .xray-kv-val,
      .xray-row-title,
      .xray-row-desc,
      .xray-row-advice,
      .xray-section-label,
      .xray-clean-banner,
      .xray-scan-progress-label,
      .xray-footer {{
        font-family: "Manrope", -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif !important;
      }}

      /* JetBrains Mono for technical tags, paths, package IDs, and matched secrets */
      .mono,
      .xray-version,
      .xray-zero-badge,
      .xray-upload-ext,
      .xray-id-sub,
      .xray-panel-count,
      .xray-row-meta,
      .xray-match-box,
      .xray-sig-chip,
      [data-testid="stFileUploaderDropzoneInstructions"] small,
      [data-testid="stMain"] code,
      [data-testid="stCodeBlock"] pre {{
        font-family: "JetBrains Mono", monospace !important;
      }}

      /* Hide Streamlit chrome, sidebar, deploy button, hamburger menu, and footer */
      section[data-testid="stSidebar"],
      [data-testid="stSidebarCollapsedControl"],
      [data-testid="collapsedControl"],
      header[data-testid="stHeader"],
      [data-testid="stToolbar"],
      [data-testid="stAppDeployButton"],
      [data-testid="stMainMenu"],
      [data-testid="stDecoration"],
      [data-testid="stStatusWidget"],
      #MainMenu,
      footer,
      [data-testid="stFooter"] {{
        display: none !important;
        visibility: hidden !important;
        height: 0 !important;
        min-height: 0 !important;
        pointer-events: none !important;
      }}

      /* Keep zero-height script iframe invisible without throttling rAF */
      iframe[height="0"] {{
        position: fixed !important;
        width: 0 !important;
        height: 0 !important;
        border: 0 !important;
        margin: 0 !important;
        padding: 0 !important;
        pointer-events: none !important;
        opacity: 0 !important;
      }}
      [data-testid="stElementContainer"]:has(iframe[height="0"]) {{
        position: fixed !important;
        height: 0 !important;
        min-height: 0 !important;
        margin: 0 !important;
        padding: 0 !important;
        overflow: hidden !important;
        pointer-events: none !important;
      }}

      /* Crisp ice-white & deep #0A0A0A ambient contrast canvas */
      html, body, .stApp {{
        background-color: var(--bg-canvas) !important;
        color: var(--brand);
        overflow-x: hidden;
      }}
      .stApp {{
        position: relative;
        background-image:
          radial-gradient(ellipse 60% 42% at 14% -6%, rgba(15, 23, 42, 0.05) 0%, rgba(15, 23, 42, 0) 70%),
          radial-gradient(ellipse 54% 40% at 90% 94%, rgba(15, 23, 42, 0.045) 0%, rgba(15, 23, 42, 0) 70%),
          linear-gradient(145deg, #FFFFFF 0%, #F4F5F7 55%, #ECEEF2 100%) !important;
        background-attachment: fixed !important;
      }}

      /* Centered Shield + X-Ray watermark emblem behind the hero/upload workspace */
      .stApp::before {{
        content: "";
        position: fixed;
        top: 50%;
        left: 56%;
        transform: translate(-50%, -50%);
        width: 560px;
        height: 560px;
        background-image: {WATERMARK_SVG_URI};
        background-repeat: no-repeat;
        background-position: center;
        background-size: contain;
        opacity: 0.13;
        z-index: 0;
        pointer-events: none;
      }}

      /* Collapse layout space consumed by fixed navbar & style wrapper blocks */
      [data-testid="stElementContainer"]:has(.xray-navbar),
      [data-testid="stElementContainer"]:has(style) {{
        height: 0 !important;
        min-height: 0 !important;
        margin: 0 !important;
        padding: 0 !important;
        overflow: visible !important;
      }}

      /* Full-width 1280px enterprise container */
      [data-testid="stAppViewContainer"],
      [data-testid="stMain"] {{
        background: transparent !important;
        position: relative;
        z-index: 1;
      }}
      .block-container,
      [data-testid="stMainBlockContainer"] {{
        position: relative;
        z-index: 1;
        max-width: 1280px !important;
        width: 100% !important;
        margin: 0 auto !important;
        padding: 56px 48px 28px 48px !important;
      }}

      /* Base text hierarchy */
      [data-testid="stMain"] h1,
      [data-testid="stMain"] h2,
      [data-testid="stMain"] h3,
      [data-testid="stMain"] h4 {{
        color: var(--brand) !important;
        font-weight: 700;
        letter-spacing: -0.03em;
      }}
      [data-testid="stMain"] p,
      [data-testid="stMain"] li {{
        font-size: 13.5px;
        line-height: 1.55;
        color: var(--slate-700);
      }}
      [data-testid="stMain"] code {{
        font-family: var(--font-mono) !important;
        font-size: 0.82em;
        background: rgba(255, 255, 255, 0.58) !important;
        color: var(--brand) !important;
        border: 1px solid rgba(10, 10, 10, 0.16);
        border-radius: 5px;
        padding: 0.08rem 0.35rem;
      }}

      /* Crisp 160px monochrome specular sheen activated via .glass-hover */
      .xray-navbar::after,
      .st-key-hero_upload_card::after,
      [data-testid="stFileUploaderDropzone"]::after,
      .xray-cap-card::after,
      .st-key-identity_bar::after,
      .st-key-kpi_strip::after,
      .xray-panel::after,
      .xray-list::after {{
        content: "";
        position: absolute;
        inset: 0;
        border-radius: inherit;
        pointer-events: none;
        z-index: 2;
        background: radial-gradient(
          160px circle at var(--mx, 50%) var(--my, 50%),
          rgba(255, 255, 255, 0.92) 0%,
          rgba(10, 10, 10, 0.08) 46%,
          transparent 74%
        );
        opacity: 0;
        transition: opacity 0.18s ease;
      }}
      .xray-navbar.glass-hover::after,
      .st-key-hero_upload_card.glass-hover::after,
      [data-testid="stFileUploaderDropzone"].glass-hover::after,
      .xray-cap-card.glass-hover::after,
      .st-key-identity_bar.glass-hover::after,
      .st-key-kpi_strip.glass-hover::after,
      .xray-panel.glass-hover::after,
      .xray-list.glass-hover::after {{
        opacity: 1;
      }}
      .st-key-hero_upload_card.glass-hover,
      [data-testid="stFileUploaderDropzone"].glass-hover,
      .xray-cap-card.glass-hover,
      .st-key-identity_bar.glass-hover,
      .st-key-kpi_strip.glass-hover,
      .xray-panel.glass-hover,
      .xray-list.glass-hover {{
        border-color: rgba(10, 10, 10, 0.24) !important;
      }}

      /* Full-width fixed navbar pinned flush to viewport corners */
      .xray-navbar {{
        position: fixed;
        top: 0;
        left: 0;
        width: 100vw;
        box-sizing: border-box;
        padding: 14px 28px;
        z-index: 999;
        background: var(--glass-bg);
        backdrop-filter: blur(11px);
        -webkit-backdrop-filter: blur(11px);
        border-bottom: 1px solid var(--glass-border);
        box-shadow: var(--glass-shadow);
        display: flex;
        align-items: center;
        overflow: hidden;
      }}
      .xray-brand {{
        position: relative;
        z-index: 3;
        display: flex;
        align-items: center;
        gap: 0.65rem;
        margin-right: auto;
      }}
      .xray-brand-mark {{
        display: inline-flex;
        align-items: center;
        justify-content: center;
        width: 32px;
        height: 32px;
        border-radius: 9px;
        background-image: {LOGO_SVG_URI}, linear-gradient(135deg, #0A0A0A 0%, #262626 100%);
        background-repeat: no-repeat, no-repeat;
        background-position: center, center;
        background-size: 18px 18px, 100% 100%;
        border: 1px solid rgba(255, 255, 255, 0.55);
        box-shadow: 0 4px 14px rgba(10, 10, 10, 0.26), inset 0 1px 0 rgba(255, 255, 255, 0.35);
        flex-shrink: 0;
      }}
      .xray-wordmark {{
        font-size: 0.98rem;
        font-weight: 700;
        letter-spacing: -0.02em;
        color: #0A0A0A;
      }}
      .xray-version {{
        font-family: "JetBrains Mono", monospace !important;
        font-size: 0.7rem;
        font-weight: 500;
        color: #18181B;
        background: rgba(10, 10, 10, 0.04);
        border: 1px solid rgba(10, 10, 10, 0.10);
        border-radius: 6px;
        padding: 0.1rem 0.44rem;
      }}
      .xray-nav-right {{
        position: relative;
        z-index: 3;
        display: flex;
        align-items: center;
        gap: 0.55rem;
      }}
      .xray-status-pill {{
        display: inline-flex;
        align-items: center;
        gap: 0.45rem;
        font-size: 0.76rem;
        font-weight: 500;
        color: #52525B;
        background: rgba(255, 255, 255, 0.65);
        border: 1px solid rgba(255, 255, 255, 0.88);
        border-radius: 999px;
        padding: 0.28rem 0.76rem;
        box-shadow: 0 2px 10px rgba(10, 10, 10, 0.07);
        white-space: nowrap;
      }}
      .xray-live-dot {{
        width: 7px;
        height: 7px;
        border-radius: 50%;
        background: #10B981;
        box-shadow: 0 0 0 3px rgba(16, 185, 129, 0.20);
      }}
      .xray-zero-badge {{
        font-family: "JetBrains Mono", monospace !important;
        font-size: 0.7rem;
        font-weight: 500;
        color: #18181B;
        background: rgba(10, 10, 10, 0.04);
        border: 1px solid rgba(10, 10, 10, 0.10);
        border-radius: 999px;
        padding: 0.26rem 0.68rem;
        white-space: nowrap;
      }}

      /* CSS data-URI icons */
      .xray-ico {{
        display: inline-block;
        width: 17px;
        height: 17px;
        background-repeat: no-repeat;
        background-position: center;
        background-size: contain;
        flex-shrink: 0;
      }}
      .ico-manifest {{ background-image: {ICON_MANIFEST_URI}; }}
      .ico-key {{ background-image: {ICON_KEY_URI}; }}
      .ico-lock {{ background-image: {ICON_LOCK_URI}; }}
      .ico-radar {{ background-image: {ICON_RADAR_URI}; }}
      .ico-check {{ background-image: {ICON_CHECK_URI}; width: 16px; height: 16px; }}

      /* 2-Column Enterprise Hero: Left Editorial Copy */
      .xray-hero-left {{
        padding: 0.25rem 0.5rem 0.5rem 0;
      }}
      .xray-eyebrow {{
        display: inline-flex;
        align-items: center;
        gap: 0.45rem;
        font-size: 0.72rem;
        font-weight: 600;
        letter-spacing: 0.1em;
        text-transform: uppercase;
        color: #18181B;
        background: rgba(10, 10, 10, 0.04);
        border: 1px solid rgba(10, 10, 10, 0.10);
        border-radius: 999px;
        padding: 0.28rem 0.78rem;
        margin-bottom: 1.1rem;
      }}
      .xray-hero-left h1 {{
        font-size: clamp(2.4rem, 3.6vw, 3.3rem) !important;
        font-weight: 700 !important;
        line-height: 1.12 !important;
        letter-spacing: -0.03em !important;
        color: #0A0A0A !important;
        margin: 0 !important;
        max-width: 14ch;
      }}
      .xray-hero-subtitle {{
        font-size: 1.05rem !important;
        font-weight: 400 !important;
        line-height: 1.6 !important;
        color: #52525B !important;
        margin: 1.1rem 0 0 0 !important;
        max-width: 48ch;
      }}
      .xray-trust-row {{
        display: flex;
        align-items: stretch;
        flex-wrap: wrap;
        margin-top: 2rem;
        padding-top: 1.35rem;
        border-top: 1px solid rgba(10, 10, 10, 0.12);
        gap: 0;
      }}
      .xray-trust-item {{
        padding: 0 1.4rem 0 0;
        margin-right: 1.4rem;
        border-right: 1px solid rgba(10, 10, 10, 0.14);
        display: flex;
        flex-direction: column;
        gap: 0.18rem;
      }}
      .xray-trust-item:last-child {{
        border-right: none;
        margin-right: 0;
        padding-right: 0;
      }}
      .xray-trust-val {{
        font-size: 0.9rem;
        font-weight: 600;
        color: #0A0A0A;
        letter-spacing: -0.01em;
      }}
      .xray-trust-sub {{
        font-size: 0.78rem;
        font-weight: 400;
        color: #71717A;
      }}

      /* 2-Column Enterprise Hero: Right Frosted Glass Upload Card */
      .st-key-hero_upload_card {{
        position: relative;
        overflow: hidden;
        padding: 28px !important;
        border-radius: 20px !important;
        background: var(--glass-bg) !important;
        backdrop-filter: blur(11px);
        -webkit-backdrop-filter: blur(11px);
        border: 1px solid var(--glass-border) !important;
        box-shadow: var(--glass-shadow);
      }}
      .st-key-hero_upload_card > * {{
        position: relative;
        z-index: 3;
      }}
      .xray-upload-head {{
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 0.75rem;
        margin-bottom: 1rem;
      }}
      .xray-upload-head-title {{
        font-size: 0.92rem;
        font-weight: 600;
        color: #0A0A0A;
        letter-spacing: -0.01em;
      }}
      .xray-upload-head-sub {{
        font-size: 0.78rem;
        color: #71717A;
        margin-top: 0.12rem;
      }}
      .xray-upload-ext {{
        font-family: "JetBrains Mono", monospace !important;
        font-size: 0.68rem;
        font-weight: 500;
        color: #18181B;
        background: rgba(10, 10, 10, 0.04);
        border: 1px solid rgba(10, 10, 10, 0.10);
        border-radius: 6px;
        padding: 0.18rem 0.5rem;
        white-space: nowrap;
      }}

      @keyframes xrayDashPulse {{
        0%, 100% {{ outline-color: rgba(10, 10, 10, 0.40); }}
        50% {{ outline-color: #0A0A0A; }}
      }}
      @keyframes xrayShimmerSweep {{
        0% {{ transform: translateX(-125%) skewX(-18deg); opacity: 0; }}
        20% {{ opacity: 1; }}
        80% {{ opacity: 1; }}
        100% {{ transform: translateX(135%) skewX(-18deg); opacity: 0; }}
      }}
      @keyframes xrayIndeterminate {{
        0% {{ transform: translateX(-100%); }}
        100% {{ transform: translateX(300%); }}
      }}

      [data-testid="stFileUploader"] {{
        width: 100%;
      }}
      [data-testid="stFileUploaderDropzone"] {{
        position: relative;
        overflow: hidden;
        background: rgba(255, 255, 255, 0.54) !important;
        border: 1px solid rgba(255, 255, 255, 0.85) !important;
        outline: 1.5px dashed rgba(10, 10, 10, 0.30);
        outline-offset: -7px;
        border-radius: 14px !important;
        padding: 2.1rem 1.5rem !important;
        box-shadow: inset 0 1px 2px rgba(255, 255, 255, 0.85);
        transition:
          transform 0.25s cubic-bezier(0.22, 1, 0.36, 1),
          outline-color 0.25s cubic-bezier(0.22, 1, 0.36, 1),
          box-shadow 0.25s cubic-bezier(0.22, 1, 0.36, 1),
          background 0.25s cubic-bezier(0.22, 1, 0.36, 1);
      }}
      [data-testid="stFileUploaderDropzone"]::before {{
        content: "";
        position: absolute;
        inset: 0;
        width: 48%;
        pointer-events: none;
        z-index: 1;
        background: linear-gradient(90deg, transparent 0%, rgba(255, 255, 255, 0.55) 50%, transparent 100%);
        transform: translateX(-125%) skewX(-18deg);
        opacity: 0;
      }}
      [data-testid="stFileUploaderDropzone"]:hover {{
        outline-color: #0A0A0A;
        background: rgba(255, 255, 255, 0.72) !important;
        box-shadow: 0 12px 30px rgba(10, 10, 10, 0.14), inset 0 1px 1px rgba(255, 255, 255, 0.95);
        transform: translateY(-2px);
        animation: xrayDashPulse 1.8s ease-in-out infinite;
      }}
      [data-testid="stFileUploaderDropzone"]:hover::before {{
        animation: xrayShimmerSweep 0.95s cubic-bezier(0.22, 1, 0.36, 1) forwards;
      }}
      [data-testid="stFileUploaderDropzone"].xray-dragover {{
        outline-color: #0A0A0A !important;
        outline-width: 2px;
        background: linear-gradient(135deg, rgba(10, 10, 10, 0.10), rgba(255, 255, 255, 0.68)) !important;
        box-shadow: 0 16px 38px rgba(10, 10, 10, 0.22), 0 0 0 4px rgba(10, 10, 10, 0.12) !important;
        transform: translateY(-3px) scale(1.006);
        animation: xrayDashPulse 1s ease-in-out infinite;
      }}
      [data-testid="stFileUploaderDropzone"] > * {{
        position: relative;
        z-index: 3;
      }}
      [data-testid="stFileUploaderDropzoneInstructions"] span {{
        color: #0A0A0A !important;
        font-weight: 600 !important;
        font-size: 0.92rem !important;
      }}
      [data-testid="stFileUploaderDropzoneInstructions"] small {{
        color: #52525B !important;
        font-family: var(--font-mono) !important;
        font-size: 0.74rem !important;
      }}
      [data-testid="stFileUploaderDropzone"] svg {{
        color: #0A0A0A !important;
        fill: #0A0A0A !important;
        transition: transform 0.25s cubic-bezier(0.22, 1, 0.36, 1);
      }}
      [data-testid="stFileUploaderDropzone"]:hover svg,
      [data-testid="stFileUploaderDropzone"].xray-dragover svg {{
        transform: translateY(-3px);
      }}
      [data-testid="stFileUploaderDropzone"] button {{
        background: #0A0A0A !important;
        color: #FFFFFF !important;
        border: 1px solid #0A0A0A !important;
        border-radius: 9px !important;
        font-weight: 600 !important;
        font-size: 0.84rem !important;
        padding: 0.5rem 1.2rem !important;
        box-shadow: 0 6px 16px rgba(0, 0, 0, 0.14);
        transition:
          background 0.2s cubic-bezier(0.22, 1, 0.36, 1),
          transform 0.16s cubic-bezier(0.22, 1, 0.36, 1),
          box-shadow 0.2s cubic-bezier(0.22, 1, 0.36, 1);
      }}
      [data-testid="stFileUploaderDropzone"] button p,
      [data-testid="stFileUploaderDropzone"] button span {{
        color: #FFFFFF !important;
      }}
      [data-testid="stFileUploaderDropzone"] button:hover {{
        background: #262626 !important;
        border-color: #262626 !important;
        box-shadow: 0 10px 24px rgba(0, 0, 0, 0.20);
        transform: translateY(-1px);
      }}
      [data-testid="stFileUploaderDropzone"] button:hover svg {{
        transform: translateY(-2.5px);
      }}
      [data-testid="stFileUploaderDropzone"] button:active {{
        transform: scale(0.97) !important;
      }}
      .xray-upload-foot {{
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 0.5rem;
        margin-top: 0.85rem;
        font-size: 0.74rem;
        color: #71717A;
      }}

      /* Compact inline scanning progress bar */
      .xray-scan-progress {{
        margin-top: 0.8rem;
        padding: 0.72rem 0.95rem;
        border-radius: 10px;
        background: rgba(255, 255, 255, 0.76);
        border: 1px solid rgba(10, 10, 10, 0.18);
        box-shadow: 0 6px 18px rgba(10, 10, 10, 0.08);
      }}
      .xray-scan-progress-head {{
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 0.5rem;
        margin-bottom: 0.42rem;
      }}
      .xray-scan-progress-label {{
        font-size: 0.79rem;
        font-weight: 600;
        color: #0A0A0A;
        display: inline-flex;
        align-items: center;
        gap: 0.45rem;
      }}
      .xray-scan-dot {{
        width: 7px;
        height: 7px;
        border-radius: 50%;
        background: #0A0A0A;
        box-shadow: 0 0 0 3px rgba(10, 10, 10, 0.18);
      }}
      .xray-scan-rail {{
        width: 100%;
        height: 4px;
        border-radius: 999px;
        background: rgba(10, 10, 10, 0.12);
        overflow: hidden;
      }}
      .xray-scan-bar {{
        width: 36%;
        height: 100%;
        border-radius: 999px;
        background: linear-gradient(90deg, rgba(10, 10, 10, 0.35), #0A0A0A, rgba(10, 10, 10, 0.35));
        animation: xrayIndeterminate 1.15s cubic-bezier(0.4, 0, 0.2, 1) infinite;
      }}

      /* Compact 44x52 File Pop & Tear micro-animation */
      .xray-tear-burst {{
        position: fixed;
        width: 44px;
        height: 52px;
        margin-left: -22px;
        margin-top: -26px;
        pointer-events: none;
        z-index: 10000;
        will-change: transform, opacity;
      }}
      .xray-tear-half {{
        position: absolute;
        inset: 0;
        border-radius: 6px;
        background: linear-gradient(155deg, #FFFFFF 0%, #F4F5F7 100%);
        border: 1.5px solid #0A0A0A;
        box-shadow: 0 6px 16px rgba(0, 0, 0, 0.14);
        will-change: transform, opacity;
        overflow: hidden;
      }}
      .xray-tear-half::before {{
        content: "APK";
        position: absolute;
        left: 0;
        right: 0;
        bottom: 9px;
        text-align: center;
        font-family: var(--font-mono);
        font-size: 9px;
        font-weight: 700;
        letter-spacing: 0.06em;
        color: #0A0A0A;
      }}
      .xray-tear-half::after {{
        content: "";
        position: absolute;
        top: 11px;
        left: 9px;
        right: 9px;
        height: 2px;
        background: rgba(10, 10, 10, 0.32);
        box-shadow: 0 6px 0 rgba(10, 10, 10, 0.22), 0 12px 0 rgba(10, 10, 10, 0.16);
        border-radius: 2px;
      }}
      .xray-tear-left {{
        clip-path: polygon(0 0, 52% 0, 44% 20%, 56% 38%, 45% 58%, 55% 78%, 48% 100%, 0 100%);
        animation: xrayTearLeft 750ms cubic-bezier(0.22, 1, 0.36, 1) forwards;
      }}
      .xray-tear-right {{
        clip-path: polygon(52% 0, 100% 0, 100% 100%, 48% 100%, 55% 78%, 45% 58%, 56% 38%, 44% 20%);
        animation: xrayTearRight 750ms cubic-bezier(0.22, 1, 0.36, 1) forwards;
      }}
      .xray-tear-spark {{
        position: absolute;
        left: 50%;
        top: 50%;
        width: 4px;
        height: 36px;
        margin-left: -2px;
        margin-top: -18px;
        border-radius: 999px;
        background: linear-gradient(180deg, transparent 0%, #0A0A0A 50%, transparent 100%);
        box-shadow: 0 0 10px rgba(10, 10, 10, 0.65);
        opacity: 0;
        will-change: transform, opacity;
        animation: xrayTearSpark 750ms ease-out forwards;
      }}
      @keyframes xrayTearLeft {{
        0%   {{ opacity: 0; transform: translate3d(0, 12px, 0) scale(0.4); }}
        18%  {{ opacity: 1; transform: translate3d(0, -14px, 0) scale(1.08); }}
        28%  {{ opacity: 1; transform: translate3d(0, -12px, 0) scale(1.0); }}
        68%  {{ opacity: 1; transform: translate3d(-14px, -10px, 0) rotate(-12deg) scale(1.0); }}
        100% {{ opacity: 0; transform: translate3d(-18px, 6px, 0) rotate(-16deg) scale(0.94); }}
      }}
      @keyframes xrayTearRight {{
        0%   {{ opacity: 0; transform: translate3d(0, 12px, 0) scale(0.4); }}
        18%  {{ opacity: 1; transform: translate3d(0, -14px, 0) scale(1.08); }}
        28%  {{ opacity: 1; transform: translate3d(0, -12px, 0) scale(1.0); }}
        68%  {{ opacity: 1; transform: translate3d(14px, -10px, 0) rotate(12deg) scale(1.0); }}
        100% {{ opacity: 0; transform: translate3d(18px, 6px, 0) rotate(16deg) scale(0.94); }}
      }}
      @keyframes xrayTearSpark {{
        0%, 26% {{ opacity: 0; transform: translate3d(0, -12px, 0) scaleY(0.3); }}
        44%     {{ opacity: 1; transform: translate3d(0, -12px, 0) scaleY(1.15); }}
        68%     {{ opacity: 0.7; transform: translate3d(0, -10px, 0) scaleY(0.85); }}
        100%    {{ opacity: 0; transform: translate3d(0, 0, 0) scaleY(0.2); }}
      }}

      /* Full-width 4-Card Capability Grid */
      .xray-cap-grid {{
        position: relative;
        z-index: 1;
        width: 100%;
        margin: 1.2rem 0 0 0;
        display: grid;
        grid-template-columns: repeat(4, 1fr);
        gap: 20px;
      }}
      .xray-cap-card {{
        position: relative;
        overflow: hidden;
        padding: 22px 24px;
        border-radius: 16px;
        background: var(--glass-bg);
        backdrop-filter: blur(11px);
        -webkit-backdrop-filter: blur(11px);
        border: 1px solid var(--glass-border);
        box-shadow: var(--glass-shadow);
        display: flex;
        flex-direction: column;
        gap: 0.65rem;
        transition: transform 0.22s cubic-bezier(0.22, 1, 0.36, 1), box-shadow 0.22s ease, border-color 0.22s ease;
      }}
      .xray-cap-card > * {{
        position: relative;
        z-index: 3;
      }}
      .xray-cap-card:hover {{
        transform: translateY(-3px);
        border-color: rgba(10, 10, 10, 0.26);
        box-shadow: 0 18px 44px rgba(10, 10, 10, 0.14), inset 0 1px 1px rgba(255, 255, 255, 0.95);
      }}
      .xray-cap-icon-box {{
        width: 36px;
        height: 36px;
        border-radius: 10px;
        background: rgba(10, 10, 10, 0.07);
        border: 1px solid rgba(10, 10, 10, 0.14);
        display: inline-flex;
        align-items: center;
        justify-content: center;
      }}
      .xray-cap-title {{
        font-size: 0.95rem;
        font-weight: 600;
        color: #0A0A0A;
        letter-spacing: -0.015em;
        margin: 0;
      }}
      .xray-cap-desc {{
        font-size: 0.84rem;
        font-weight: 400;
        color: #52525B;
        line-height: 1.55;
        margin: 0;
      }}

      /* Minimal production footer */
      .xray-footer {{
        position: relative;
        z-index: 1;
        margin-top: 3rem;
        padding-top: 1.25rem;
        border-top: 1px solid rgba(10, 10, 10, 0.12);
        display: flex;
        align-items: center;
        justify-content: space-between;
        flex-wrap: wrap;
        gap: 0.75rem;
        font-size: 0.78rem;
        color: #71717A;
      }}
      .xray-footer strong {{
        color: #0A0A0A;
        font-weight: 600;
      }}

      /* Post-Scan App Identity Bar (full-width frosted glass) */
      .st-key-identity_bar {{
        position: relative;
        overflow: hidden;
        background: var(--glass-bg);
        backdrop-filter: blur(11px);
        -webkit-backdrop-filter: blur(11px);
        border: 1px solid var(--glass-border);
        border-radius: 16px;
        box-shadow: var(--glass-shadow);
        padding: 1.1rem 1.4rem;
        margin-bottom: 1rem;
      }}
      .st-key-identity_bar > * {{
        position: relative;
        z-index: 3;
      }}
      .xray-id-title-row {{
        display: flex;
        align-items: center;
        gap: 0.55rem;
        flex-wrap: wrap;
      }}
      .xray-id-name {{
        font-size: 1.28rem;
        font-weight: 700;
        color: #0A0A0A;
        letter-spacing: -0.02em;
      }}
      .xray-id-sub {{
        font-family: var(--font-mono) !important;
        font-size: 0.78rem;
        color: #52525B;
        margin-top: 0.28rem;
        display: flex;
        flex-wrap: wrap;
        gap: 0.45rem;
        align-items: center;
      }}
      .xray-sep {{
        color: #94A3B8;
      }}

      /* Identity bar buttons */
      .st-key-identity_bar [data-testid="stDownloadButton"] button,
      .st-key-identity_bar [data-testid="stButton"] button {{
        border-radius: 8px !important;
        font-size: 0.82rem !important;
        font-weight: 600 !important;
        padding: 0.4rem 0.9rem !important;
        min-height: 36px !important;
        transition: background 0.16s ease, border-color 0.16s ease, color 0.16s ease, box-shadow 0.16s ease;
      }}
      .st-key-dl_json_top button,
      .st-key-dl_html_top button,
      .st-key-clear_scan_btn button {{
        background: rgba(255, 255, 255, 0.76) !important;
        border: 1px solid rgba(10, 10, 10, 0.20) !important;
        color: #0A0A0A !important;
        box-shadow: 0 2px 8px rgba(10, 10, 10, 0.06);
      }}
      .st-key-dl_json_top button p,
      .st-key-dl_html_top button p,
      .st-key-clear_scan_btn button p {{
        color: #0A0A0A !important;
      }}
      .st-key-dl_json_top button:hover,
      .st-key-dl_html_top button:hover,
      .st-key-clear_scan_btn button:hover {{
        background: rgba(255, 255, 255, 0.95) !important;
        border-color: #0A0A0A !important;
      }}

      /* 5-column KPI Strip */
      .st-key-kpi_strip {{
        position: relative;
        overflow: hidden;
        background: var(--glass-bg);
        backdrop-filter: blur(11px);
        -webkit-backdrop-filter: blur(11px);
        border: 1px solid var(--glass-border);
        border-radius: 16px;
        box-shadow: var(--glass-shadow);
        padding: 0.3rem 0;
        margin-bottom: 1.35rem;
      }}
      .st-key-kpi_strip > * {{
        position: relative;
        z-index: 3;
      }}
      .st-key-kpi_strip [data-testid="stHorizontalBlock"] {{
        gap: 0 !important;
      }}
      .st-key-kpi_strip [data-testid="stColumn"] {{
        border-right: 1px solid rgba(10, 10, 10, 0.10);
        padding: 0.72rem 1.3rem !important;
      }}
      .st-key-kpi_strip [data-testid="stColumn"]:last-child {{
        border-right: none;
      }}
      .st-key-kpi_strip [data-testid="stMetric"] {{
        background: transparent !important;
        border: none !important;
        box-shadow: none !important;
        padding: 0 !important;
      }}
      .st-key-kpi_strip [data-testid="stMetricLabel"],
      .st-key-kpi_strip [data-testid="stMetricLabel"] p {{
        font-size: 0.72rem !important;
        font-weight: 600 !important;
        text-transform: uppercase;
        letter-spacing: 0.06em;
        color: #71717A !important;
      }}
      .st-key-kpi_strip [data-testid="stMetricValue"] {{
        font-size: 1.65rem !important;
        font-weight: 700 !important;
        color: #0A0A0A !important;
        letter-spacing: -0.02em;
      }}
      .st-key-kpi_strip [data-testid="stMetricDelta"] {{
        font-family: var(--font-mono) !important;
        font-size: 0.74rem !important;
        color: #52525B !important;
      }}
      .st-key-kpi_strip [data-testid="stMetricDelta"] svg {{
        display: none !important;
      }}

      /* Underline tabs */
      [data-baseweb="tab-list"],
      [role="tablist"] {{
        background: transparent !important;
        border: none !important;
        border-bottom: 1px solid rgba(10, 10, 10, 0.16) !important;
        border-radius: 0 !important;
        padding: 0 !important;
        gap: 1.6rem !important;
        margin-bottom: 1.1rem !important;
        box-shadow: none !important;
      }}
      [data-baseweb="tab"],
      [role="tab"] {{
        background: transparent !important;
        border: none !important;
        border-bottom: 2px solid transparent !important;
        border-radius: 0 !important;
        padding: 0.68rem 0.12rem !important;
        color: #52525B !important;
        font-size: 0.88rem !important;
        font-weight: 500 !important;
        transition: color 0.15s ease, border-color 0.15s ease;
      }}
      [data-baseweb="tab"] p,
      [role="tab"] p {{
        color: inherit !important;
        font-size: 0.88rem !important;
      }}
      [data-baseweb="tab"]:hover,
      [role="tab"]:hover {{
        color: #0A0A0A !important;
        background: transparent !important;
      }}
      [data-baseweb="tab"][aria-selected="true"],
      [role="tab"][aria-selected="true"] {{
        color: #0A0A0A !important;
        font-weight: 600 !important;
        border-bottom: 2px solid #0A0A0A !important;
        background: transparent !important;
        box-shadow: none !important;
      }}
      [data-baseweb="tab-highlight"],
      [data-baseweb="tab-border"] {{
        display: none !important;
      }}

      /* Frosted glass panels & metadata table */
      .xray-panel {{
        position: relative;
        overflow: hidden;
        background: var(--glass-bg);
        backdrop-filter: blur(11px);
        -webkit-backdrop-filter: blur(11px);
        border: 1px solid var(--glass-border);
        border-radius: 16px;
        box-shadow: var(--glass-shadow);
      }}
      .xray-panel > * {{
        position: relative;
        z-index: 3;
      }}
      .xray-panel-header {{
        padding: 0.78rem 1.15rem;
        border-bottom: 1px solid rgba(10, 10, 10, 0.10);
        background: rgba(255, 255, 255, 0.34);
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 0.5rem;
      }}
      .xray-panel-title {{
        font-size: 0.78rem;
        font-weight: 600;
        letter-spacing: 0.05em;
        text-transform: uppercase;
        color: #0A0A0A;
      }}
      .xray-panel-count {{
        font-family: var(--font-mono);
        font-size: 0.72rem;
        color: #71717A;
      }}
      .xray-kv-row {{
        display: grid;
        grid-template-columns: 180px minmax(0, 1fr);
        padding: 0.64rem 1.15rem;
        border-bottom: 1px solid rgba(10, 10, 10, 0.08);
        gap: 0.75rem;
        align-items: baseline;
      }}
      .xray-kv-row:last-child {{
        border-bottom: none;
      }}
      .xray-kv-key {{
        font-size: 0.8rem;
        color: #71717A;
        font-weight: 500;
      }}
      .xray-kv-val {{
        font-size: 0.84rem;
        color: #0A0A0A;
        font-weight: 500;
        word-break: break-word;
      }}
      .mono {{
        font-family: var(--font-mono) !important;
        font-size: 0.78rem;
      }}

      /* Security posture bar inside overview */
      .xray-score-body {{
        padding: 1.15rem;
      }}
      .xray-score-top {{
        display: flex;
        align-items: baseline;
        justify-content: space-between;
        margin-bottom: 0.6rem;
      }}
      .xray-score-num {{
        font-family: var(--font-mono) !important;
        font-size: 2rem;
        font-weight: 700;
        color: #0A0A0A;
        line-height: 1;
      }}
      .xray-score-denom {{
        font-size: 0.9rem;
        color: #71717A;
        font-weight: 500;
      }}
      .xray-bar-track {{
        width: 100%;
        height: 7px;
        border-radius: 999px;
        background: rgba(10, 10, 10, 0.12);
        overflow: hidden;
        margin-bottom: 0.95rem;
      }}
      .xray-bar-fill {{
        height: 100%;
        border-radius: 999px;
      }}
      .xray-ded-row {{
        display: flex;
        align-items: flex-start;
        justify-content: space-between;
        gap: 0.75rem;
        padding: 0.56rem 0;
        border-top: 1px solid rgba(10, 10, 10, 0.08);
        font-size: 0.82rem;
      }}
      .xray-ded-cat {{
        font-family: var(--font-mono) !important;
        font-size: 0.69rem;
        font-weight: 600;
        color: #0A0A0A;
        text-transform: uppercase;
        margin-right: 0.45rem;
      }}
      .xray-ded-pts {{
        font-family: var(--font-mono) !important;
        font-weight: 600;
        color: #B91C1C;
        white-space: nowrap;
      }}

      /* High-density findings list */
      .xray-list {{
        position: relative;
        overflow: hidden;
        background: var(--glass-bg);
        backdrop-filter: blur(11px);
        -webkit-backdrop-filter: blur(11px);
        border: 1px solid var(--glass-border);
        border-radius: 16px;
        box-shadow: var(--glass-shadow);
      }}
      .xray-list > * {{
        position: relative;
        z-index: 3;
      }}
      .xray-row {{
        padding: 0.95rem 1.15rem 0.95rem 1.2rem;
        border-bottom: 1px solid rgba(10, 10, 10, 0.08);
        border-left: 3.5px solid transparent;
        transition: background 0.14s ease;
      }}
      .xray-row:last-child {{
        border-bottom: none;
      }}
      .xray-row:hover {{
        background: rgba(255, 255, 255, 0.36);
      }}
      .sev-critical {{ border-left-color: #B91C1C; }}
      .sev-high {{ border-left-color: #B45309; }}
      .sev-medium {{ border-left-color: #1D4ED8; }}
      .sev-low {{ border-left-color: #047857; }}
      .sev-info {{ border-left-color: #71717A; }}

      .xray-row-top {{
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 0.75rem;
        flex-wrap: wrap;
        margin-bottom: 0.32rem;
      }}
      .xray-row-title-wrap {{
        display: flex;
        align-items: center;
        gap: 0.55rem;
        flex-wrap: wrap;
      }}
      .xray-row-title {{
        font-size: 0.91rem;
        font-weight: 600;
        color: #0A0A0A;
      }}
      .xray-row-meta {{
        font-family: var(--font-mono) !important;
        font-size: 0.74rem;
        color: #52525B;
        word-break: break-all;
      }}
      .xray-match-box {{
        font-family: var(--font-mono) !important;
        font-size: 0.77rem;
        color: #0A0A0A;
        background: rgba(255, 255, 255, 0.66);
        border: 1px solid rgba(10, 10, 10, 0.14);
        border-radius: 7px;
        padding: 0.38rem 0.68rem;
        margin: 0.42rem 0;
        word-break: break-all;
      }}
      .xray-row-desc {{
        font-size: 0.84rem;
        color: #52525B;
        line-height: 1.52;
      }}
      .xray-row-advice {{
        font-size: 0.8rem;
        color: #52525B;
        margin-top: 0.3rem;
        line-height: 1.48;
      }}
      .xray-row-advice strong {{
        color: #0A0A0A;
        font-weight: 600;
      }}
      .xray-sig-wrap {{
        display: flex;
        flex-wrap: wrap;
        gap: 0.35rem;
        margin-top: 0.44rem;
      }}
      .xray-sig-chip {{
        font-family: var(--font-mono) !important;
        font-size: 0.7rem;
        color: #0A0A0A;
        background: rgba(255, 255, 255, 0.76);
        border: 1px solid rgba(10, 10, 10, 0.18);
        border-radius: 5px;
        padding: 0.12rem 0.44rem;
      }}

      /* High-contrast severity badges */
      .xtag {{
        display: inline-flex;
        align-items: center;
        font-family: var(--font-mono) !important;
        font-size: 0.66rem;
        font-weight: 600;
        text-transform: uppercase;
        letter-spacing: 0.04em;
        padding: 0.15rem 0.54rem;
        border-radius: 999px;
        white-space: nowrap;
      }}
      .xtag-critical {{ color: #B91C1C; background: #FEF2F2; border: 1px solid #FECACA; }}
      .xtag-high {{ color: #B45309; background: #FFFBEB; border: 1px solid #FDE68A; }}
      .xtag-medium {{ color: #1D4ED8; background: #EFF6FF; border: 1px solid #BFDBFE; }}
      .xtag-low {{ color: #047857; background: #ECFDF5; border: 1px solid #A7F3D0; }}
      .xtag-neutral {{ color: #52525B; background: rgba(255, 255, 255, 0.76); border: 1px solid rgba(10, 10, 10, 0.16); }}

      /* Clean pass / empty banner */
      .xray-clean-banner {{
        display: flex;
        align-items: center;
        gap: 0.65rem;
        padding: 0.95rem 1.15rem;
        border: 1px solid #A7F3D0;
        border-left: 3.5px solid #047857;
        background: rgba(236, 253, 245, 0.84);
        backdrop-filter: blur(10px);
        -webkit-backdrop-filter: blur(10px);
        border-radius: 12px;
        color: #065F46;
        font-size: 0.86rem;
        font-weight: 500;
      }}
      .xray-section-label {{
        font-size: 0.78rem;
        font-weight: 600;
        text-transform: uppercase;
        letter-spacing: 0.06em;
        color: #0A0A0A;
        margin: 1.2rem 0 0.58rem 0;
      }}

      /* Native filter controls & expander */
      [data-testid="stTextInput"] input {{
        background: rgba(255, 255, 255, 0.72) !important;
        backdrop-filter: blur(10px);
        -webkit-backdrop-filter: blur(10px);
        border: 1px solid rgba(10, 10, 10, 0.18) !important;
        border-radius: 9px !important;
        color: #0A0A0A !important;
        font-size: 0.84rem !important;
      }}
      [data-testid="stTextInput"] input::placeholder {{
        color: #71717A !important;
      }}
      [data-testid="stTextInput"] input:focus {{
        border-color: #0A0A0A !important;
        box-shadow: 0 0 0 3px rgba(10, 10, 10, 0.14) !important;
      }}
      [data-testid="stWidgetLabel"] p {{
        font-size: 0.76rem !important;
        font-weight: 600 !important;
        color: #52525B !important;
      }}
      [data-testid="stExpander"] details {{
        background: var(--glass-bg) !important;
        backdrop-filter: blur(11px);
        -webkit-backdrop-filter: blur(11px);
        border: 1px solid var(--glass-border) !important;
        border-radius: 14px !important;
        box-shadow: var(--glass-shadow);
        margin-top: 1rem;
      }}
      [data-testid="stExpander"] summary p {{
        font-size: 0.84rem !important;
        font-weight: 600 !important;
        color: #0A0A0A !important;
      }}
      [data-testid="stCodeBlock"] pre {{
        background: rgba(255, 255, 255, 0.82) !important;
        border: 1px solid rgba(10, 10, 10, 0.14) !important;
        border-radius: 9px !important;
        font-family: var(--font-mono) !important;
        font-size: 0.76rem !important;
        color: #0A0A0A !important;
      }}
      [data-testid="stAlert"] {{
        background: rgba(255, 255, 255, 0.78) !important;
        backdrop-filter: blur(10px);
        -webkit-backdrop-filter: blur(10px);
        border: 1px solid rgba(255, 255, 255, 0.88) !important;
        border-radius: 12px !important;
      }}

      /* Keyboard accessibility */
      button:focus-visible,
      input:focus-visible,
      [role="tab"]:focus-visible {{
        outline: 2px solid #0A0A0A !important;
        outline-offset: 2px !important;
      }}

      /* Responsive breakpoints */
      @media (max-width: 1024px) {{
        .block-container,
        [data-testid="stMainBlockContainer"] {{
          padding: 88px 28px 36px 28px !important;
        }}
        .xray-cap-grid {{
          grid-template-columns: repeat(2, 1fr);
          gap: 16px;
        }}
      }}
      @media (max-width: 720px) {{
        .block-container,
        [data-testid="stMainBlockContainer"] {{
          padding: 82px 18px 32px 18px !important;
        }}
        .stApp::before {{
          left: 50%;
          width: 400px;
          height: 400px;
        }}
        .xray-navbar {{ padding: 12px 16px; }}
        .xray-status-pill {{ display: none; }}
        .xray-hero-left {{ padding: 0.5rem 0 0.75rem 0; }}
        .xray-hero-left h1 {{ max-width: none; }}
        .xray-trust-item {{ border-right: none; padding-right: 0; margin-right: 1.2rem; margin-bottom: 0.6rem; }}
        .xray-cap-grid {{ grid-template-columns: 1fr; }}
        .st-key-kpi_strip [data-testid="stColumn"] {{
          border-right: none;
          border-bottom: 1px solid rgba(10, 10, 10, 0.10);
        }}
        .xray-kv-row {{ grid-template-columns: 1fr; gap: 0.15rem; }}
      }}
    </style>
    """


st.html(_build_stylesheet())

# Guaranteed move & drag glass pointer reflection + dragover + 44x52 Pop & Tear.
components.html(
    """
    <script>
    (function () {
      const win = window.parent;
      const doc = win.document;
      if (!doc) return;

      // Clean up any previous listeners cleanly across Streamlit reruns.
      if (typeof win.__apkXrayPointerCleanup === 'function') {
        win.__apkXrayPointerCleanup();
      }
      if (typeof win.__xrayMouseCleanup === 'function') {
        win.__xrayMouseCleanup();
      }

      // Inject dedicated CSS into parent document <head>.
      let styleEl = doc.getElementById('apk-xray-pointer-css');
      if (!styleEl) {
        styleEl = doc.createElement('style');
        styleEl.id = 'apk-xray-pointer-css';
        doc.head.appendChild(styleEl);
      }
      styleEl.textContent = [
        '#apk-xray-pointer-glow {',
        '  position: fixed;',
        '  top: 0;',
        '  left: 0;',
        '  width: 220px;',
        '  height: 220px;',
        '  pointer-events: none;',
        '  z-index: 9999;',
        '  border-radius: 50%;',
        '  will-change: transform, opacity;',
        '  opacity: 0;',
        '  transition: opacity 0.2s ease;',
        '  mix-blend-mode: normal;',
        '  transform: translate3d(-999px, -999px, 0);',
        '  background: radial-gradient(circle, rgba(255, 255, 255, 0.95) 0%, rgba(15, 23, 42, 0.085) 38%, rgba(15, 23, 42, 0.03) 62%, transparent 75%);',
        '}'
      ].join(' ');

      // Inject single GPU-accelerated reflection element directly into parent <body>.
      let glowEl = doc.getElementById('apk-xray-pointer-glow');
      if (!glowEl) {
        glowEl = doc.createElement('div');
        glowEl.id = 'apk-xray-pointer-glow';
        glowEl.setAttribute('aria-hidden', 'true');
        doc.body.appendChild(glowEl);
      }

      const SELECTOR = [
        '.xray-navbar',
        '.st-key-hero_upload_card',
        '[data-testid="stFileUploaderDropzone"]',
        '.xray-cap-card',
        '.st-key-identity_bar',
        '.st-key-kpi_strip',
        '.xray-panel',
        '.xray-list'
      ].join(',');

      let rafId = null;
      let activeCard = null;
      let lastX = 0;
      let lastY = 0;

      function findGlassCard(x, y) {
        if (typeof doc.elementsFromPoint !== 'function') return null;
        const stack = doc.elementsFromPoint(x, y);
        for (let i = 0; i < stack.length; i++) {
          const node = stack[i];
          if (!node || node === glowEl || !node.closest) continue;
          const match = node.closest(SELECTOR);
          if (match) return match;
        }
        return null;
      }

      function renderPointerFrame() {
        rafId = null;
        glowEl.style.transform = 'translate3d(' + (lastX - 110) + 'px, ' + (lastY - 110) + 'px, 0)';
        glowEl.style.opacity = '1';

        const card = findGlassCard(lastX, lastY);
        if (card !== activeCard) {
          if (activeCard) {
            activeCard.classList.remove('glass-hover');
          }
          activeCard = card;
          if (activeCard) {
            activeCard.classList.add('glass-hover');
          }
        }
        if (activeCard) {
          const rect = activeCard.getBoundingClientRect();
          activeCard.style.setProperty('--mx', (lastX - rect.left) + 'px');
          activeCard.style.setProperty('--my', (lastY - rect.top) + 'px');
        }
      }

      function onPointerMove(ev) {
        if (typeof ev.clientX !== 'number' || typeof ev.clientY !== 'number') return;
        lastX = ev.clientX;
        lastY = ev.clientY;
        if (rafId === null) {
          rafId = win.requestAnimationFrame(renderPointerFrame);
        }
      }

      function onRootLeave() {
        glowEl.style.opacity = '0';
        if (activeCard) {
          activeCard.classList.remove('glass-hover');
          activeCard = null;
        }
        if (rafId !== null) {
          win.cancelAnimationFrame(rafId);
          rafId = null;
        }
      }

      let lastBurstTs = 0;

      function spawnTearBurst(anchorEl) {
        const now = win.performance ? win.performance.now() : Date.now();
        if (now - lastBurstTs < 65) return;
        lastBurstTs = now;

        const target = anchorEl || doc.querySelector('[data-testid="stFileUploaderDropzone"]');
        if (!target) return;
        const rect = target.getBoundingClientRect();
        const burst = doc.createElement('div');
        burst.className = 'xray-tear-burst';
        burst.style.left = (rect.left + rect.width / 2) + 'px';
        burst.style.top = (rect.top + rect.height / 2 - 6) + 'px';
        burst.setAttribute('aria-hidden', 'true');
        burst.innerHTML =
          '<span class="xray-tear-half xray-tear-left"></span>' +
          '<span class="xray-tear-half xray-tear-right"></span>' +
          '<span class="xray-tear-spark"></span>';
        doc.body.appendChild(burst);
        win.setTimeout(function () {
          if (burst.parentNode) burst.parentNode.removeChild(burst);
        }, 780);
      }

      function onDocClick(ev) {
        const btn = ev.target && ev.target.closest
          ? ev.target.closest('[data-testid="stFileUploaderDropzone"] button')
          : null;
        if (btn) spawnTearBurst(btn);
      }

      function onDocChange(ev) {
        const input = ev.target;
        if (
          input &&
          input.tagName === 'INPUT' &&
          input.type === 'file' &&
          input.closest &&
          input.closest('[data-testid="stFileUploader"]')
        ) {
          const dz = input.closest('[data-testid="stFileUploader"]').querySelector('[data-testid="stFileUploaderDropzone"]');
          spawnTearBurst(dz || input);
        }
      }

      function onDragOver(ev) {
        onPointerMove(ev);
        const dz = ev.target && ev.target.closest
          ? ev.target.closest('[data-testid="stFileUploaderDropzone"]')
          : null;
        if (dz) dz.classList.add('xray-dragover');
      }

      function onDragLeave(ev) {
        const dz = ev.target && ev.target.closest
          ? ev.target.closest('[data-testid="stFileUploaderDropzone"]')
          : null;
        if (dz && (!ev.relatedTarget || !dz.contains(ev.relatedTarget))) {
          dz.classList.remove('xray-dragover');
        }
      }

      function onDrop(ev) {
        const dz = ev.target && ev.target.closest
          ? ev.target.closest('[data-testid="stFileUploaderDropzone"]')
          : null;
        if (dz) {
          dz.classList.remove('xray-dragover');
          spawnTearBurst(dz);
        }
      }

      // Track both moving and dragging everywhere across the parent window.
      win.addEventListener('pointermove', onPointerMove, { passive: true, capture: true });
      win.addEventListener('mousemove', onPointerMove, { passive: true, capture: true });
      if (doc.documentElement) {
        doc.documentElement.addEventListener('mouseleave', onRootLeave, { passive: true });
      }
      doc.addEventListener('click', onDocClick, true);
      doc.addEventListener('change', onDocChange, true);
      doc.addEventListener('dragenter', onDragOver, true);
      doc.addEventListener('dragover', onDragOver, true);
      doc.addEventListener('dragleave', onDragLeave, true);
      doc.addEventListener('drop', onDrop, true);

      win.__apkXrayPointerCleanup = function () {
        win.removeEventListener('pointermove', onPointerMove, { capture: true });
        win.removeEventListener('mousemove', onPointerMove, { capture: true });
        if (doc.documentElement) {
          doc.documentElement.removeEventListener('mouseleave', onRootLeave);
        }
        doc.removeEventListener('click', onDocClick, true);
        doc.removeEventListener('change', onDocChange, true);
        doc.removeEventListener('dragenter', onDragOver, true);
        doc.removeEventListener('dragover', onDragOver, true);
        doc.removeEventListener('dragleave', onDragLeave, true);
        doc.removeEventListener('drop', onDrop, true);
        if (rafId !== null) {
          win.cancelAnimationFrame(rafId);
          rafId = null;
        }
        if (activeCard) {
          activeCard.classList.remove('glass-hover');
          activeCard = null;
        }
      };
    })();
    </script>
    """,
    height=0,
)

GRADE_COLORS: dict[str, tuple[str, str]] = {
    "A": ("#047857", "xtag-low"),
    "B": ("#1D4ED8", "xtag-medium"),
    "C": ("#B45309", "xtag-high"),
    "D": ("#B45309", "xtag-high"),
    "F": ("#B91C1C", "xtag-critical"),
}


def _safe_filename(name: str) -> str:
    stem = os.path.splitext(name)[0]
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", stem).strip("_")
    return cleaned or "apk_xray_report"


def _esc(val: Any) -> str:
    return html.escape("" if val is None else str(val), quote=True)


def _sev_class(label: str) -> str:
    norm = str(label).strip().lower()
    if norm.startswith(("critical", "vulnerable")):
        return "critical"
    if norm.startswith("high"):
        return "high"
    if norm.startswith(("medium", "default")):
        return "medium"
    if norm.startswith(("low", "pass", "safe")):
        return "low"
    return "info"


def _tag_html(label: str, force_kind: str | None = None) -> str:
    kind = force_kind or _sev_class(label)
    cls_map = {
        "critical": "xtag-critical",
        "high": "xtag-high",
        "medium": "xtag-medium",
        "low": "xtag-low",
        "info": "xtag-neutral",
        "neutral": "xtag-neutral",
    }
    return f'<span class="xtag {cls_map.get(kind, "xtag-neutral")}">{_esc(label)}</span>'


def _render_footer() -> None:
    st.html(
        """
        <footer class="xray-footer">
          <span><strong>APK X-Ray v1.0</strong> &middot; Local Static Analysis Engine &middot; All scans execute locally on your machine</span>
          <span class="mono">Offline &middot; No Telemetry</span>
        </footer>
        """
    )


@st.cache_data(show_spinner=False)
def _scan_apk_cached(file_hash: str, _uploaded_bytes: bytes, original_name: str) -> dict[str, Any]:
    """Lazy-import scanner/androguard only on upload and cache results by SHA-256."""
    from scanner import scan_apk

    _ = file_hash
    tmp_path = ""
    try:
        with tempfile.NamedTemporaryFile(delete=False, suffix=".apk") as tmp_file:
            tmp_file.write(_uploaded_bytes)
            tmp_path = tmp_file.name

        result = scan_apk(tmp_path)
        result["metadata"]["file_name"] = original_name
        return result
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


@st.cache_data(show_spinner=False)
def _build_reports_cached(file_hash: str, _results: dict[str, Any]) -> tuple[str, str]:
    """Cache JSON & HTML report generation keyed by APK SHA-256 hash."""
    from report_gen import generate_html_report, generate_json_report

    _ = file_hash
    return generate_json_report(_results), generate_html_report(_results)


# Initialize session state cleanly.
if "xray_results" not in st.session_state:
    st.session_state.xray_results = None
if "xray_hash" not in st.session_state:
    st.session_state.xray_hash = None
if "uploader_nonce" not in st.session_state:
    st.session_state.uploader_nonce = 0

# Full-width fixed frosted-glass top navbar.
st.html(
    """
    <nav class="xray-navbar" role="banner">
      <div class="xray-brand">
        <span class="xray-brand-mark" aria-hidden="true"></span>
        <span class="xray-wordmark">APK X-Ray</span>
        <span class="xray-version">v1.0</span>
      </div>
      <div class="xray-nav-right">
        <span class="xray-status-pill">
          <span class="xray-live-dot"></span>
          Local Static Engine &middot; Offline
        </span>
        <span class="xray-zero-badge">Zero Upload</span>
      </div>
    </nav>
    """
)

results = st.session_state.xray_results

# ---------------------------------------------------------------------------
# Landing View (2-Column Enterprise Hero + Full-Width 4-Card Capability Grid)
# ---------------------------------------------------------------------------
if results is None:
    hero_left, hero_right = st.columns([1.15, 1], gap="large", vertical_alignment="center")

    with hero_left:
        st.html(
            """
            <div class="xray-hero-left">
              <div class="xray-eyebrow">STATIC ANDROID SECURITY ENGINE</div>
              <h1>Inspect every APK before it runs.</h1>
              <p class="xray-hero-subtitle">Static analysis for hardcoded secrets, manifest misconfigurations, risky permissions, and embedded tracker SDKs.</p>
              <div class="xray-trust-row">
                <div class="xray-trust-item">
                  <span class="xray-trust-val">100% Local &middot; Offline</span>
                  <span class="xray-trust-sub">On-device static engine</span>
                </div>
                <div class="xray-trust-item">
                  <span class="xray-trust-val">0 Bytes Uploaded</span>
                  <span class="xray-trust-sub">Temp file auto-deleted</span>
                </div>
                <div class="xray-trust-item">
                  <span class="xray-trust-val">JSON &amp; HTML Reports</span>
                  <span class="xray-trust-sub">Instant audit export</span>
                </div>
              </div>
            </div>
            """
        )

    with hero_right:
        with st.container(key="hero_upload_card"):
            st.html(
                """
                <div class="xray-upload-head">
                  <div>
                    <div class="xray-upload-head-title">Scan an Android package</div>
                    <div class="xray-upload-head-sub">Drag and drop or select a signed or unsigned build</div>
                  </div>
                  <span class="xray-upload-ext">.APK</span>
                </div>
                """
            )
            uploaded_file = st.file_uploader(
                "Drop an Android APK file to run static analysis",
                type=["apk"],
                label_visibility="collapsed",
                help="Temporary APK files are analyzed locally and removed immediately after scanning.",
                key=f"apk_uploader_{st.session_state.uploader_nonce}",
            )
            scan_status_slot = st.empty()
            st.html(
                """
                <div class="xray-upload-foot">
                  <span>Analyzes DEX, XML, JSON, ARSC &amp; manifest</span>
                  <span class="mono">Max 200MB</span>
                </div>
                """
            )

    if uploaded_file is not None:
        file_bytes = uploaded_file.getvalue()
        file_hash = hashlib.sha256(file_bytes).hexdigest()

        if st.session_state.xray_hash != file_hash:
            scan_status_slot.html(
                """
                <div class="xray-scan-progress" role="status" aria-live="polite">
                  <div class="xray-scan-progress-head">
                    <span class="xray-scan-progress-label">
                      <span class="xray-scan-dot"></span>
                      Unpacking &amp; X-Raying APK...
                    </span>
                    <span class="mono" style="font-size:0.72rem;color:#52525B;">Local static engine</span>
                  </div>
                  <div class="xray-scan-rail"><div class="xray-scan-bar"></div></div>
                </div>
                """
            )
            try:
                st.session_state.xray_results = _scan_apk_cached(
                    file_hash, file_bytes, uploaded_file.name
                )
                st.session_state.xray_hash = file_hash
                scan_status_slot.empty()
                st.rerun()
            except Exception as exc:
                scan_status_slot.empty()
                st.session_state.xray_results = None
                st.session_state.xray_hash = None
                st.error(
                    f"Could not analyze `{uploaded_file.name}`: {exc}",
                    title="Scan failed",
                )

    st.html(
        """
        <section class="xray-cap-grid" aria-label="Inspection capabilities">
          <div class="xray-cap-card">
            <span class="xray-cap-icon-box"><span class="xray-ico ico-manifest" aria-hidden="true"></span></span>
            <h3 class="xray-cap-title">Manifest &amp; Signing</h3>
            <p class="xray-cap-desc">v1&ndash;v3 schemes, debuggable, cleartext, backup</p>
          </div>
          <div class="xray-cap-card">
            <span class="xray-cap-icon-box"><span class="xray-ico ico-key" aria-hidden="true"></span></span>
            <h3 class="xray-cap-title">Secret Scanning</h3>
            <p class="xray-cap-desc">10 regex rules across DEX, XML, JSON, ARSC</p>
          </div>
          <div class="xray-cap-card">
            <span class="xray-cap-icon-box"><span class="xray-ico ico-lock" aria-hidden="true"></span></span>
            <h3 class="xray-cap-title">Permissions</h3>
            <p class="xray-cap-desc">27 high-risk Android capability checks</p>
          </div>
          <div class="xray-cap-card">
            <span class="xray-cap-icon-box"><span class="xray-ico ico-radar" aria-hidden="true"></span></span>
            <h3 class="xray-cap-title">Tracker SDKs</h3>
            <p class="xray-cap-desc">10 ad, attribution &amp; analytics signatures</p>
          </div>
        </section>
        """
    )
    _render_footer()
    st.stop()

# ---------------------------------------------------------------------------
# Post-Scan Report View (Full-Width 1280px Enterprise Dashboard)
# ---------------------------------------------------------------------------
meta = results["metadata"]
summary = results["summary"]
score = int(results["score"])
grade = str(results["grade"]).upper()
bar_hex, grade_tag_cls = GRADE_COLORS.get(grade, ("#0A0A0A", "xtag-medium"))

active_hash = str(st.session_state.xray_hash or meta.get("sha256") or "current_apk")
base_name = _safe_filename(meta.get("package_name") or meta.get("file_name", "report"))
json_payload, html_payload = _build_reports_cached(active_hash, results)

# App Identity Bar
with st.container(key="identity_bar"):
    id_left, id_right = st.columns([3, 2], vertical_alignment="center")
    signing_badge = (
        _tag_html(meta["signing_status"], "low")
        if meta.get("is_signed")
        else _tag_html("Unsigned", "critical")
    )
    id_left.html(
        f"""
        <div>
          <div class="xray-id-title-row">
            <span class="xray-id-name">{_esc(meta.get("app_name", "Unknown App"))}</span>
            {signing_badge}
            <span class="xtag {grade_tag_cls}">Grade {_esc(grade)}</span>
          </div>
          <div class="xray-id-sub">
            <span>{_esc(meta.get("package_name", "Unknown"))}</span>
            <span class="xray-sep">/</span>
            <span>v{_esc(meta.get("version_name", "N/A"))} ({_esc(meta.get("version_code", "N/A"))})</span>
            <span class="xray-sep">/</span>
            <span>{meta.get("file_size_mb", 0):.2f} MB</span>
            <span class="xray-sep">/</span>
            <span>Scanned {_esc(summary.get("scanned_at", ""))} ({_esc(summary.get("scan_duration_sec", 0))}s)</span>
          </div>
        </div>
        """
    )
    with id_right:
        with st.container(horizontal=True, horizontal_alignment="right", vertical_alignment="center"):
            st.download_button(
                "Export JSON",
                data=json_payload,
                file_name=f"{base_name}_xray.json",
                mime="application/json",
                key="dl_json_top",
            )
            st.download_button(
                "Export HTML",
                data=html_payload,
                file_name=f"{base_name}_xray.html",
                mime="text/html",
                type="secondary",
                key="dl_html_top",
            )
            if st.button("New scan", key="clear_scan_btn"):
                st.session_state.xray_results = None
                st.session_state.xray_hash = None
                st.session_state.uploader_nonce += 1
                st.rerun()

# 5-column KPI Strip
with st.container(key="kpi_strip"):
    k1, k2, k3, k4, k5 = st.columns(5)
    k1.metric(
        "Security score",
        f"{score}/100",
        delta=f"Grade {grade}",
        delta_color="off",
        help="Weighted 0-100 score starting at 100 with capped deductions for secrets, manifest issues, dangerous permissions, and trackers.",
    )
    k2.metric(
        "Secrets",
        summary["secrets_count"],
        delta=f"{summary['critical_secrets']} critical" if summary["critical_secrets"] else "0 critical",
        delta_color="off",
        help=f"{summary['critical_secrets']} critical, {summary['high_secrets']} high, {summary['medium_secrets']} medium.",
    )
    k3.metric(
        "Risky permissions",
        summary["risky_permissions_count"],
        delta=f"of {summary['total_permissions_count']} declared",
        delta_color="off",
    )
    k4.metric(
        "Misconfigs",
        summary["misconfigurations_count"],
        delta="Manifest & sign",
        delta_color="off",
    )
    k5.metric(
        "Trackers",
        summary["trackers_count"],
        delta="SDK signatures",
        delta_color="off",
    )

# Underline tabs
tab_overview, tab_secrets, tab_perms, tab_trackers = st.tabs(
    [
        "Overview",
        f"Secrets ({summary['secrets_count']})",
        f"Permissions & Manifest ({summary['risky_permissions_count']} / {summary['misconfigurations_count']})",
        f"Trackers ({summary['trackers_count']})",
    ]
)

# Tab 1: Overview
with tab_overview:
    col_meta, col_score = st.columns([3, 2], gap="large")

    with col_meta:
        meta_rows = [
            ("App Name", _esc(meta.get("app_name", "Unknown")), False),
            ("Package Name", _esc(meta.get("package_name", "Unknown")), True),
            ("File Name", _esc(meta.get("file_name", "Unknown")), True),
            ("Version", f"{_esc(meta.get('version_name', 'N/A'))} (code {_esc(meta.get('version_code', 'N/A'))})", True),
            ("SDK Targets", f"Min API {_esc(meta.get('min_sdk', 'N/A'))}  /  Target API {_esc(meta.get('target_sdk', 'N/A'))}", True),
            ("Archive Size", f"{meta.get('file_size_mb', 0):.2f} MB", True),
            ("Signing", signing_badge, False),
            ("Main Activity", _esc(meta.get("main_activity", "N/A")), True),
            (
                "Components",
                f"{meta.get('activities_count', 0)} activities, {meta.get('services_count', 0)} services, "
                f"{meta.get('receivers_count', 0)} receivers, {meta.get('providers_count', 0)} providers",
                False,
            ),
            ("Files Scanned", f"{summary.get('files_scanned', 0)} / {summary.get('total_files', 0)} ({meta.get('dex_count', 0)} DEX)", True),
            ("SHA-256", _esc(meta.get("sha256", "N/A")), True),
        ]
        rows_html = "".join(
            f'<div class="xray-kv-row">'
            f'<div class="xray-kv-key">{_esc(label)}</div>'
            f'<div class="xray-kv-val{" mono" if is_mono else ""}">{val}</div>'
            f'</div>'
            for label, val, is_mono in meta_rows
        )
        st.html(
            f"""
            <div class="xray-panel">
              <div class="xray-panel-header">
                <span class="xray-panel-title">Application Metadata</span>
                <span class="xray-panel-count">{_esc(meta.get("dex_count", 0))} DEX</span>
              </div>
              {rows_html}
            </div>
            """
        )

    with col_score:
        breakdown = results.get("score_breakdown", [])
        if breakdown:
            deduction_html = "".join(
                f'<div class="xray-ded-row">'
                f'<div><span class="xray-ded-cat">{_esc(b.get("category"))}</span>'
                f'<span style="color:#52525B;">{_esc(b.get("detail"))}</span></div>'
                f'<div class="xray-ded-pts">{_esc(b.get("deduction"))}</div>'
                f'</div>'
                for b in breakdown
            )
        else:
            deduction_html = (
                '<div class="xray-clean-banner" style="margin-top:0.25rem;">'
                '<span class="xray-ico ico-check" aria-hidden="true"></span>'
                '<span>No deductions applied. Clean static posture.</span>'
                '</div>'
            )

        st.html(
            f"""
            <div class="xray-panel">
              <div class="xray-panel-header">
                <span class="xray-panel-title">Security Posture</span>
                <span class="xtag {grade_tag_cls}">Grade {_esc(grade)}</span>
              </div>
              <div class="xray-score-body">
                <div class="xray-score-top">
                  <div>
                    <span class="xray-score-num">{score}</span>
                    <span class="xray-score-denom"> / 100</span>
                  </div>
                  <div class="mono" style="color:#52525B;">
                    {summary['critical_secrets']}C &middot; {summary['high_secrets']}H &middot; {summary['medium_secrets']}M
                  </div>
                </div>
                <div class="xray-bar-track">
                  <div class="xray-bar-fill" style="width:{score}%;background:{bar_hex};"></div>
                </div>
                {deduction_html}
              </div>
            </div>
            """
        )

# Tab 2: Secrets
with tab_secrets:
    secrets = results.get("secrets", [])
    if not secrets:
        st.html(
            '<div class="xray-clean-banner"><span class="xray-ico ico-check" aria-hidden="true"></span>'
            '<span>No hardcoded API keys, private keys, tokens, or flagged cleartext endpoints were detected.</span></div>'
        )
    else:
        f_col, s_col = st.columns([2, 3], vertical_alignment="bottom")
        with f_col:
            selected_severities = st.pills(
                "Severity",
                ["Critical", "High", "Medium"],
                selection_mode="multi",
                default=["Critical", "High", "Medium"],
                key="secret_sev_filter",
            )
        with s_col:
            secret_query = st.text_input(
                "Search findings",
                placeholder="Filter by rule name, file path, masked token, or advice",
                key="secret_search",
            )

        active_sev = set(selected_severities) if selected_severities else set()
        query_norm = secret_query.strip().lower()
        filtered_secrets = [
            s
            for s in secrets
            if (not active_sev or s["severity"] in active_sev)
            and (
                not query_norm
                or query_norm in s["name"].lower()
                or query_norm in s["source_file"].lower()
                or query_norm in s["masked_match"].lower()
                or query_norm in s["advice"].lower()
            )
        ]

        if not filtered_secrets:
            st.html(
                '<div class="xray-panel" style="padding:1rem;color:#52525B;font-size:0.84rem;">'
                'No secret findings match the active filter criteria.</div>'
            )
        else:
            secret_rows_html = "".join(
                f'<div class="xray-row sev-{_sev_class(s.get("severity", "info"))}">'
                f'<div class="xray-row-top">'
                f'<div class="xray-row-title-wrap">'
                f'{_tag_html(s.get("severity", "Info"))}'
                f'<span class="xray-row-title">{_esc(s.get("name"))}</span>'
                f'</div>'
                f'<span class="xray-row-meta">{_esc(s.get("source_file"))}</span>'
                f'</div>'
                f'<div class="xray-match-box">{_esc(s.get("masked_match"))}</div>'
                f'<div class="xray-row-advice"><strong>Fix:</strong> {_esc(s.get("advice"))}</div>'
                f'</div>'
                for s in filtered_secrets
            )
            st.html(
                f"""
                <div class="xray-list">
                  <div class="xray-panel-header">
                    <span class="xray-panel-title">Detected Secrets &amp; Endpoints</span>
                    <span class="xray-panel-count">{len(filtered_secrets)} of {len(secrets)} shown &middot; tokens masked</span>
                  </div>
                  {secret_rows_html}
                </div>
                """
            )

# Tab 3: Permissions & Manifest
with tab_perms:
    misconfigs = results.get("misconfigurations", [])
    misconfig_rows_html = ""
    for m in misconfigs:
        status = m.get("status", "Info")
        if status == "Pass":
            row_sev = "low"
        elif status == "Vulnerable":
            row_sev = _sev_class(m.get("severity", "medium"))
        else:
            row_sev = "medium"
        sev_tag = _tag_html(m.get("severity", "Info")) if status == "Vulnerable" else ""
        advice_html = (
            f'<div class="xray-row-advice"><strong>Recommendation:</strong> {_esc(m.get("advice"))}</div>'
            if status != "Pass"
            else ""
        )
        misconfig_rows_html += (
            f'<div class="xray-row sev-{row_sev}">'
            f'<div class="xray-row-top">'
            f'<div class="xray-row-title-wrap">'
            f'{_tag_html(status)}{sev_tag}'
            f'<span class="xray-row-title">{_esc(m.get("title"))}</span>'
            f'</div>'
            f'<span class="xray-row-meta">{_esc(m.get("flag"))}</span>'
            f'</div>'
            f'<div class="xray-row-desc">{_esc(m.get("description"))}</div>'
            f'{advice_html}'
            f'</div>'
        )
    st.html(
        f"""
        <div class="xray-section-label">Manifest &amp; Signing Checks</div>
        <div class="xray-list">
          {misconfig_rows_html}
        </div>
        """
    )

    st.html('<div class="xray-section-label">Dangerous Permissions</div>')
    risky_perms = results.get("risky_permissions", [])
    if not risky_perms:
        st.html(
            '<div class="xray-clean-banner"><span class="xray-ico ico-check" aria-hidden="true"></span>'
            '<span>None of the 27 monitored high-risk permissions were requested in AndroidManifest.xml.</span></div>'
        )
    else:
        perm_sev_filter = st.pills(
            "Severity",
            ["Critical", "High", "Medium"],
            selection_mode="multi",
            default=["Critical", "High", "Medium"],
            key="perm_sev_filter",
        )
        allowed_perm_sev = set(perm_sev_filter) if perm_sev_filter else set()
        filtered_perms = [
            p for p in risky_perms if not allowed_perm_sev or p["severity"] in allowed_perm_sev
        ]

        if not filtered_perms:
            st.html(
                '<div class="xray-panel" style="padding:1rem;color:#52525B;font-size:0.84rem;">'
                'No permissions match the selected severity filter.</div>'
            )
        else:
            perm_rows_html = "".join(
                f'<div class="xray-row sev-{_sev_class(p.get("severity", "info"))}">'
                f'<div class="xray-row-top">'
                f'<div class="xray-row-title-wrap">'
                f'{_tag_html(p.get("severity", "Info"))}'
                f'<span class="xray-row-title">{_esc(p.get("label"))}</span>'
                f'{_tag_html(p.get("category", "General"), "neutral")}'
                f'</div>'
                f'<span class="xray-row-meta">{_esc(p.get("permission"))}</span>'
                f'</div>'
                f'<div class="xray-row-desc">{_esc(p.get("description"))}</div>'
                f'</div>'
                for p in filtered_perms
            )
            st.html(
                f"""
                <div class="xray-list">
                  <div class="xray-panel-header">
                    <span class="xray-panel-title">Requested High-Risk Permissions</span>
                    <span class="xray-panel-count">{len(filtered_perms)} of {len(risky_perms)} shown</span>
                  </div>
                  {perm_rows_html}
                </div>
                """
            )

    all_perms = results.get("all_permissions", [])
    with st.expander(f"All declared permissions ({len(all_perms)})"):
        if all_perms:
            st.code("\n".join(all_perms), language=None)
        else:
            st.caption("No permissions declared in AndroidManifest.xml.")

# Tab 4: Trackers
with tab_trackers:
    trackers = results.get("trackers", [])
    if not trackers:
        st.html(
            '<div class="xray-clean-banner"><span class="xray-ico ico-check" aria-hidden="true"></span>'
            '<span>No signatures from the 10 monitored ad, attribution, analytics, push, or crash-reporting SDKs were detected.</span></div>'
        )
    else:
        tracker_rows_html = ""
        for t in trackers:
            sig_chips = "".join(
                f'<span class="xray-sig-chip">{_esc(sig)}</span>'
                for sig in t.get("matched_signatures", [])
            )
            sample_list = t.get("source_files", [])[:5]
            extra = t.get("source_files_count", 0) - len(sample_list)
            sample_text = ", ".join(_esc(f) for f in sample_list)
            if extra > 0:
                sample_text += f" (+{extra} more)"

            tracker_rows_html += (
                f'<div class="xray-row sev-{_sev_class(t.get("privacy_impact", "low"))}">'
                f'<div class="xray-row-top">'
                f'<div class="xray-row-title-wrap">'
                f'{_tag_html(t.get("privacy_impact", "Low") + " impact")}'
                f'<span class="xray-row-title">{_esc(t.get("name"))}</span>'
                f'{_tag_html(t.get("category", "SDK"), "neutral")}'
                f'</div>'
                f'<span class="xray-row-meta">{_esc(t.get("source_files_count", 0))} file(s) matched</span>'
                f'</div>'
                f'<div class="xray-row-desc">{_esc(t.get("description"))}</div>'
                f'<div class="xray-sig-wrap">{sig_chips}</div>'
                f'<div class="xray-row-advice"><span class="mono" style="color:#52525B;">{sample_text}</span></div>'
                f'</div>'
            )

        st.html(
            f"""
            <div class="xray-list">
              <div class="xray-panel-header">
                <span class="xray-panel-title">Detected Third-Party SDKs</span>
                <span class="xray-panel-count">{len(trackers)} tracker(s)</span>
              </div>
              {tracker_rows_html}
            </div>
            """
        )

_render_footer()
