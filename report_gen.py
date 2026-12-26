"""JSON and standalone styled HTML X-Ray report exporters."""

from __future__ import annotations

import html
import json
from typing import Any


def _esc(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _severity_badge_html(label: str) -> str:
    norm = str(label).strip().lower()
    if norm in {"critical", "vulnerable"}:
        cls = "badge-critical"
    elif norm in {"high"}:
        cls = "badge-high"
    elif norm in {"medium", "default"}:
        cls = "badge-medium"
    elif norm in {"pass", "low"}:
        cls = "badge-low"
    else:
        cls = "badge-info"
    return f'<span class="badge {cls}">{_esc(label)}</span>'


def _grade_color(grade: str) -> str:
    return {
        "A": "#15803d",
        "B": "#1d4ed8",
        "C": "#b45309",
        "D": "#c2410c",
        "F": "#b91c1c",
    }.get(grade.upper(), "#1b365d")


def generate_json_report(results: dict[str, Any]) -> str:
    """Serialize scan results dictionary into a formatted JSON string."""
    return json.dumps(results, indent=2, ensure_ascii=False, default=str)


def generate_html_report(results: dict[str, Any]) -> str:
    """Render scan results into a standalone, styled HTML X-Ray report."""
    meta = results.get("metadata", {})
    summary = results.get("summary", {})
    secrets = results.get("secrets", [])
    risky_perms = results.get("risky_permissions", [])
    misconfigs = results.get("misconfigurations", [])
    trackers = results.get("trackers", [])
    breakdown = results.get("score_breakdown", [])

    score = int(results.get("score", 0))
    grade = str(results.get("grade", "N/A")).upper()
    grade_bg = _grade_color(grade)

    # Metadata rows
    metadata_pairs = [
        ("App Name", meta.get("app_name", "Unknown")),
        ("Package Name", meta.get("package_name", "Unknown")),
        ("Version", f"{meta.get('version_name', 'N/A')} (code {meta.get('version_code', 'N/A')})"),
        ("Min / Target SDK", f"API {meta.get('min_sdk', 'N/A')} / API {meta.get('target_sdk', 'N/A')}"),
        ("File Size", f"{meta.get('file_size_mb', 0):.2f} MB"),
        ("Signing Status", meta.get("signing_status", "Unknown")),
        ("Main Activity", meta.get("main_activity", "N/A")),
        ("Components", f"{meta.get('activities_count', 0)} activities, {meta.get('services_count', 0)} services, {meta.get('receivers_count', 0)} receivers, {meta.get('providers_count', 0)} providers"),
        ("Files Scanned", f"{summary.get('files_scanned', 0)} of {summary.get('total_files', 0)} ({meta.get('dex_count', 0)} DEX)"),
        ("SHA-256", meta.get("sha256", "N/A")),
    ]
    metadata_html = "".join(
        f'<div class="meta-item"><div class="meta-label">{_esc(k)}</div>'
        f'<div class="meta-value{" mono" if k in {"Package Name", "Main Activity", "SHA-256"} else ""}">{_esc(v)}</div></div>'
        for k, v in metadata_pairs
    )

    # Score breakdown rows
    if breakdown:
        breakdown_rows = "".join(
            f"<tr><td>{_esc(b.get('category'))}</td><td>{_esc(b.get('detail'))}</td>"
            f'<td class="num deduction">{_esc(b.get("deduction"))}</td></tr>'
            for b in breakdown
        )
        breakdown_html = (
            '<table><thead><tr><th>Category</th><th>Reason</th><th class="num">Points</th></tr></thead>'
            f"<tbody>{breakdown_rows}</tbody></table>"
        )
    else:
        breakdown_html = '<p class="empty-note">No security deductions were applied. Excellent hygiene.</p>'

    # Secrets table
    if secrets:
        secret_rows = "".join(
            f"<tr>"
            f"<td>{_severity_badge_html(s.get('severity', 'Info'))}</td>"
            f"<td><strong>{_esc(s.get('name'))}</strong></td>"
            f'<td class="mono break-all">{_esc(s.get("masked_match"))}</td>'
            f'<td class="mono break-all">{_esc(s.get("source_file"))}</td>'
            f"<td>{_esc(s.get('advice'))}</td>"
            f"</tr>"
            for s in secrets
        )
        secrets_html = (
            "<table><thead><tr>"
            "<th>Severity</th><th>Type</th><th>Masked Match</th><th>Source File</th><th>Recommended Fix</th>"
            f"</tr></thead><tbody>{secret_rows}</tbody></table>"
        )
    else:
        secrets_html = '<p class="empty-note">No hardcoded secrets or cleartext endpoints were detected.</p>'

    # Misconfigurations table
    misconfig_rows = "".join(
        f"<tr>"
        f"<td>{_severity_badge_html(m.get('status', 'Info'))}</td>"
        f"<td>{_severity_badge_html(m.get('severity', 'Info'))}</td>"
        f'<td class="mono">{_esc(m.get("flag"))}</td>'
        f"<td><strong>{_esc(m.get('title'))}</strong><br><span class=\"muted\">{_esc(m.get('description'))}</span></td>"
        f"<td>{_esc(m.get('advice'))}</td>"
        f"</tr>"
        for m in misconfigs
    )
    misconfigs_html = (
        "<table><thead><tr>"
        "<th>Status</th><th>Severity</th><th>Manifest / Check</th><th>Finding</th><th>Guidance</th>"
        f"</tr></thead><tbody>{misconfig_rows}</tbody></table>"
    )

    # Risky permissions table
    if risky_perms:
        perm_rows = "".join(
            f"<tr>"
            f"<td>{_severity_badge_html(p.get('severity', 'Info'))}</td>"
            f"<td><strong>{_esc(p.get('label'))}</strong><br><span class=\"mono muted\">{_esc(p.get('permission'))}</span></td>"
            f"<td>{_esc(p.get('category'))}</td>"
            f"<td>{_esc(p.get('description'))}</td>"
            f"</tr>"
            for p in risky_perms
        )
        perms_html = (
            "<table><thead><tr>"
            "<th>Severity</th><th>Permission</th><th>Category</th><th>Plain-English Impact</th>"
            f"</tr></thead><tbody>{perm_rows}</tbody></table>"
        )
    else:
        perms_html = '<p class="empty-note">No high-risk dangerous permissions were requested in AndroidManifest.xml.</p>'

    # Trackers table
    if trackers:
        tracker_rows = "".join(
            f"<tr>"
            f"<td>{_severity_badge_html(t.get('privacy_impact', 'Low'))}</td>"
            f"<td><strong>{_esc(t.get('name'))}</strong></td>"
            f"<td>{_esc(t.get('category'))}</td>"
            f"<td>{_esc(t.get('description'))}</td>"
            f'<td class="mono break-all">{_esc(", ".join(t.get("matched_signatures", [])))}</td>'
            f'<td class="num">{_esc(t.get("source_files_count", 0))}</td>'
            f"</tr>"
            for t in trackers
        )
        trackers_html = (
            "<table><thead><tr>"
            "<th>Impact</th><th>SDK Name</th><th>Category</th><th>Description</th><th>Matched Signatures</th><th class=\"num\">Files</th>"
            f"</tr></thead><tbody>{tracker_rows}</tbody></table>"
        )
    else:
        trackers_html = '<p class="empty-note">No known ad or analytics tracker SDK signatures were detected.</p>'

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>APK X-Ray Report — {_esc(meta.get('app_name', 'Android App'))}</title>
<style>
  :root {{
    --navy-900: #0c1b33;
    --navy-800: #132a4f;
    --navy-700: #1b3b6f;
    --slate-600: #475569;
    --slate-500: #64748b;
    --border: #dbe3ee;
    --bg-soft: #f4f7fb;
    --white: #ffffff;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
    background: var(--bg-soft);
    color: var(--navy-900);
    line-height: 1.5;
    padding: 24px;
  }}
  .report-wrap {{
    max-width: 1120px;
    margin: 0 auto;
    background: var(--white);
    border: 1px solid var(--border);
    border-radius: 12px;
    overflow: hidden;
    box-shadow: 0 8px 30px rgba(12, 27, 51, 0.08);
  }}
  .hero {{
    background: linear-gradient(135deg, var(--navy-900) 0%, var(--navy-700) 100%);
    color: var(--white);
    padding: 28px 32px;
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 20px;
    flex-wrap: wrap;
  }}
  .hero-kicker {{
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 0.12em;
    color: #b7cae6;
    font-weight: 700;
    margin-bottom: 6px;
  }}
  .hero h1 {{
    margin: 0 0 4px 0;
    font-size: 26px;
    letter-spacing: -0.02em;
  }}
  .hero-sub {{
    color: #d6e2f2;
    font-size: 14px;
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  }}
  .hero-meta {{
    margin-top: 8px;
    font-size: 12px;
    color: #b7cae6;
  }}
  .grade-box {{
    display: flex;
    align-items: center;
    gap: 16px;
    background: rgba(255, 255, 255, 0.1);
    border: 1px solid rgba(255, 255, 255, 0.22);
    border-radius: 12px;
    padding: 12px 20px;
  }}
  .grade-letter {{
    width: 56px;
    height: 56px;
    border-radius: 10px;
    background: {grade_bg};
    color: var(--white);
    display: flex;
    align-items: center;
    justify-content: center;
    font-size: 30px;
    font-weight: 800;
  }}
  .grade-score {{
    font-size: 28px;
    font-weight: 800;
    line-height: 1.1;
  }}
  .grade-caption {{
    font-size: 12px;
    color: #cbd5e1;
  }}
  .content {{
    padding: 28px 32px;
  }}
  .kpi-grid {{
    display: grid;
    grid-template-columns: repeat(5, minmax(0, 1fr));
    gap: 12px;
    margin-bottom: 28px;
  }}
  .kpi {{
    background: var(--bg-soft);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 14px 16px;
  }}
  .kpi-label {{
    font-size: 12px;
    color: var(--slate-600);
    font-weight: 600;
  }}
  .kpi-val {{
    font-size: 24px;
    font-weight: 800;
    color: var(--navy-900);
    margin-top: 4px;
  }}
  section {{
    margin-bottom: 30px;
  }}
  h2 {{
    margin: 0 0 12px 0;
    font-size: 18px;
    color: var(--navy-800);
    border-bottom: 2px solid var(--navy-800);
    padding-bottom: 6px;
  }}
  h3 {{
    margin: 18px 0 8px 0;
    font-size: 14px;
    color: var(--navy-700);
    text-transform: uppercase;
    letter-spacing: 0.04em;
  }}
  .meta-grid {{
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 10px;
  }}
  .meta-item {{
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 10px 14px;
    background: #fbfcfe;
  }}
  .meta-label {{
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: var(--slate-500);
    font-weight: 700;
  }}
  .meta-value {{
    font-size: 13.5px;
    color: var(--navy-900);
    margin-top: 2px;
    word-break: break-word;
  }}
  table {{
    width: 100%;
    border-collapse: collapse;
    font-size: 13px;
    border: 1px solid var(--border);
    border-radius: 8px;
    overflow: hidden;
  }}
  th {{
    background: var(--navy-800);
    color: var(--white);
    text-align: left;
    padding: 10px 12px;
    font-weight: 600;
    font-size: 12px;
    letter-spacing: 0.02em;
  }}
  td {{
    padding: 10px 12px;
    border-top: 1px solid var(--border);
    vertical-align: top;
  }}
  tbody tr:nth-child(even) {{
    background: #f8fafd;
  }}
  .num {{
    text-align: right;
    white-space: nowrap;
  }}
  .deduction {{
    color: #b91c1c;
    font-weight: 700;
  }}
  .mono {{
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    font-size: 12px;
  }}
  .break-all {{
    word-break: break-all;
  }}
  .muted {{
    color: var(--slate-600);
    font-size: 12px;
  }}
  .badge {{
    display: inline-block;
    padding: 2px 8px;
    border-radius: 999px;
    font-size: 11px;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.03em;
    white-space: nowrap;
  }}
  .badge-critical {{ background: #fee2e2; color: #991b1b; border: 1px solid #fecaca; }}
  .badge-high {{ background: #ffedd5; color: #9a3412; border: 1px solid #fed7aa; }}
  .badge-medium {{ background: #fef3c7; color: #92400e; border: 1px solid #fde68a; }}
  .badge-low {{ background: #dcfce7; color: #166534; border: 1px solid #bbf7d0; }}
  .badge-info {{ background: #e2e8f0; color: #334155; border: 1px solid #cbd5e1; }}
  .empty-note {{
    padding: 12px 16px;
    background: #f0fdf4;
    border: 1px solid #bbf7d0;
    color: #166534;
    border-radius: 8px;
    font-size: 13px;
    margin: 0;
  }}
  .footer {{
    border-top: 1px solid var(--border);
    background: var(--bg-soft);
    padding: 14px 32px;
    font-size: 12px;
    color: var(--slate-500);
    display: flex;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 8px;
  }}
  @media (max-width: 820px) {{
    .kpi-grid {{ grid-template-columns: repeat(2, minmax(0, 1fr)); }}
    .meta-grid {{ grid-template-columns: 1fr; }}
    body {{ padding: 10px; }}
    .hero, .content {{ padding: 20px; }}
  }}
  @media print {{
    body {{ background: #fff; padding: 0; }}
    .report-wrap {{ border: none; box-shadow: none; }}
  }}
</style>
</head>
<body>
  <div class="report-wrap">
    <div class="hero">
      <div>
        <div class="hero-kicker">Android APK Privacy &amp; Secret X-Ray</div>
        <h1>{_esc(meta.get('app_name', 'Unknown App'))}</h1>
        <div class="hero-sub">{_esc(meta.get('package_name', 'Unknown'))}</div>
        <div class="hero-meta">Scanned {_esc(summary.get('scanned_at', ''))} &bull; Duration {_esc(summary.get('scan_duration_sec', 0))}s &bull; File {_esc(meta.get('file_name', ''))}</div>
      </div>
      <div class="grade-box">
        <div class="grade-letter">{_esc(grade)}</div>
        <div>
          <div class="grade-score">{score}/100</div>
          <div class="grade-caption">Privacy &amp; Security Score</div>
        </div>
      </div>
    </div>

    <div class="content">
      <div class="kpi-grid">
        <div class="kpi"><div class="kpi-label">Security Score</div><div class="kpi-val">{score}/100</div></div>
        <div class="kpi"><div class="kpi-label">Grade</div><div class="kpi-val" style="color:{grade_bg}">{_esc(grade)}</div></div>
        <div class="kpi"><div class="kpi-label">Secrets Found</div><div class="kpi-val">{summary.get('secrets_count', 0)}</div></div>
        <div class="kpi"><div class="kpi-label">Risky Permissions</div><div class="kpi-val">{summary.get('risky_permissions_count', 0)}</div></div>
        <div class="kpi"><div class="kpi-label">Trackers Detected</div><div class="kpi-val">{summary.get('trackers_count', 0)}</div></div>
      </div>

      <section>
        <h2>1. App Metadata &amp; Score Breakdown</h2>
        <div class="meta-grid">{metadata_html}</div>
        <h3>Score Deductions</h3>
        {breakdown_html}
      </section>

      <section>
        <h2>2. Leaked Secrets ({len(secrets)})</h2>
        {secrets_html}
      </section>

      <section>
        <h2>3. Manifest Misconfigurations &amp; Risky Permissions</h2>
        <h3>Security Configuration Checks</h3>
        {misconfigs_html}
        <h3>Dangerous Permissions ({len(risky_perms)} of {summary.get('total_permissions_count', 0)} requested)</h3>
        {perms_html}
      </section>

      <section>
        <h2>4. Trackers Detected ({len(trackers)})</h2>
        {trackers_html}
      </section>
    </div>

    <div class="footer">
      <span>Generated by Android APK Privacy &amp; Secret X-Ray (Static Analysis)</span>
      <span>Sensitive tokens are partially masked in this report.</span>
    </div>
  </div>
</body>
</html>
"""
