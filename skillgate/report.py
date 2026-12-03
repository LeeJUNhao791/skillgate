"""Deterministic JSON, Markdown, zero-script static HTML, and SVG badge rendering."""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any


def _esc(value: Any) -> str:
    return html.escape(str(value), quote=True)


def _md_cell(value: Any) -> str:
    return html.escape(str(value)).replace("|", "&#124;").replace("\n", " ")


def render_json(report: dict[str, Any]) -> str:
    """Render deterministic ASCII-escaped JSON report."""
    return json.dumps(report, indent=2, ensure_ascii=True) + "\n"


def render_markdown(report: dict[str, Any]) -> str:
    """Render deterministic Markdown audit summary."""
    summary = report["summary"]
    lines = [
        f"# SkillGate Audit: `{_md_cell(report['target_name'])}`",
        "",
        f"- Status: **{report['status'].upper()}** (exit `{report['exit_code']}`)",
        f"- Package SHA-256: `{report['package_sha256']}`",
        f"- Files inventoried: `{report['file_count']}`",
        f"- Findings: `{summary['errors']}` error(s), `{summary['warnings']}` warning(s)",
        "",
        "## Gates",
        "",
        "| Gate | Status |",
        "| --- | --- |",
    ]
    for gate_name in ("pack", "poison", "host", "trial", "provenance"):
        lines.append(f"| {gate_name} | `{summary['gates'][gate_name]}` |")

    lines.extend(["", "## Findings", ""])
    if not report["findings"]:
        lines.append("None.")
    else:
        lines.extend(
            [
                "| Gate | Severity | Code | Source | Line | Target | Detail |",
                "| --- | --- | --- | --- | --- | --- | --- |",
            ]
        )
        for item in report["findings"]:
            row = (
                _md_cell(item["gate"]),
                _md_cell(item["severity"]),
                _md_cell(item["code"]),
                _md_cell(item["source"]),
                _md_cell(item["line"]),
                _md_cell(item["target"]),
                _md_cell(item["detail"]),
            )
            lines.append("| " + " | ".join(row) + " |")

    lines.extend(["", "## Not checked", ""])
    if not report["not_checked"]:
        lines.append("None.")
    else:
        lines.extend(
            [
                "| Gate | Code | Source | Line | Target | Detail |",
                "| --- | --- | --- | --- | --- | --- |",
            ]
        )
        for item in report["not_checked"]:
            row = (
                _md_cell(item["gate"]),
                _md_cell(item["code"]),
                _md_cell(item["source"]),
                _md_cell(item["line"]),
                _md_cell(item["target"]),
                _md_cell(item["detail"]),
            )
            lines.append("| " + " | ".join(row) + " |")

    lines.extend(["", "## Scope & Limitations", ""])
    for note in report["limitations"]:
        lines.append(f"- {note}")

    return "\n".join(lines) + "\n"


def render_html(report: dict[str, Any]) -> str:
    """Render deterministic zero-script static HTML5 report (no external assets)."""
    summary = report["summary"]
    passed = report["status"] == "pass"
    badge_bg = "#064e3b" if passed else "#7f1d1d"
    badge_fg = "#a7f3d0" if passed else "#fecaca"
    badge_border = "#10b981" if passed else "#ef4444"
    status_label = "PASS" if passed else "FAIL"
    if passed and summary["warnings"] > 0:
        status_label = "PASS (WITH WARNINGS)"

    gate_cards = []
    for gate_name in ("pack", "poison", "host", "trial", "provenance"):
        gate_status = summary["gates"][gate_name]
        pill_cls = "ok" if gate_status in {"pass", "passed", "verified_locally", "bytes_match"} else (
            "warn" if gate_status in {"warn", "skipped_untrusted"} else (
                "muted" if gate_status == "not_run" else "fail"
            )
        )
        gate_cards.append(
            f'<div class="card"><div class="card-title">{_esc(gate_name.upper())}</div>'
            f'<span class="pill {pill_cls}">{_esc(gate_status)}</span></div>'
        )

    if report["findings"]:
        finding_rows = "\n".join(
            "<tr>"
            f"<td>{_esc(f['gate'])}</td>"
            f"<td><span class=\"sev {_esc(f['severity'])}\">{_esc(f['severity'])}</span></td>"
            f"<td><code>{_esc(f['code'])}</code></td>"
            f"<td><code>{_esc(f['source'])}</code></td>"
            f"<td>{_esc(f['line'])}</td>"
            f"<td><code>{_esc(f['target'])}</code></td>"
            f"<td>{_esc(f['detail'])}</td>"
            "</tr>"
            for f in report["findings"]
        )
        findings_html = (
            "<table><thead><tr><th>Gate</th><th>Severity</th><th>Code</th>"
            "<th>Source</th><th>Line</th><th>Target</th><th>Detail</th></tr></thead>"
            f"<tbody>{finding_rows}</tbody></table>"
        )
    else:
        findings_html = '<p class="empty">No findings reported.</p>'

    if report["not_checked"]:
        nc_rows = "\n".join(
            "<tr>"
            f"<td>{_esc(n['gate'])}</td>"
            f"<td><code>{_esc(n['code'])}</code></td>"
            f"<td><code>{_esc(n['source'])}</code></td>"
            f"<td>{_esc(n['line'])}</td>"
            f"<td><code>{_esc(n['target'])}</code></td>"
            f"<td>{_esc(n['detail'])}</td>"
            "</tr>"
            for n in report["not_checked"]
        )
        not_checked_html = (
            "<table><thead><tr><th>Gate</th><th>Code</th><th>Source</th>"
            "<th>Line</th><th>Target</th><th>Detail</th></tr></thead>"
            f"<tbody>{nc_rows}</tbody></table>"
        )
    else:
        not_checked_html = '<p class="empty">None.</p>'

    lim_items = "\n".join(f"<li>{_esc(item)}</li>" for item in report["limitations"])
    skill_name = report["metadata"].get("name", "-")
    skill_desc = report["metadata"].get("description", "-")

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SkillGate Audit - {_esc(report['target_name'])}</title>
<style>
  body {{ font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; margin: 0; background: #0f172a; color: #e2e8f0; line-height: 1.5; }}
  .wrap {{ max-width: 1080px; margin: 0 auto; padding: 24px; }}
  .hero {{ background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 20px 24px; display: flex; justify-content: space-between; align-items: center; gap: 16px; flex-wrap: wrap; }}
  .hero h1 {{ margin: 0 0 6px 0; font-size: 22px; color: #f8fafc; }}
  .meta {{ font-size: 13px; color: #94a3b8; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }}
  .status-badge {{ padding: 8px 16px; border-radius: 999px; font-weight: 700; font-size: 14px; background: {badge_bg}; color: {badge_fg}; border: 1.5px solid {badge_border}; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; margin: 20px 0; }}
  .card {{ background: #111827; border: 1px solid #334155; border-radius: 10px; padding: 14px; }}
  .card-title {{ font-size: 12px; color: #94a3b8; font-weight: 700; margin-bottom: 8px; letter-spacing: 0.04em; }}
  .pill {{ display: inline-block; padding: 3px 10px; border-radius: 999px; font-size: 12px; font-weight: 700; font-family: ui-monospace, monospace; }}
  .pill.ok {{ background: #064e3b; color: #a7f3d0; }}
  .pill.warn {{ background: #78350f; color: #fde68a; }}
  .pill.fail {{ background: #7f1d1d; color: #fecaca; }}
  .pill.muted {{ background: #1e293b; color: #94a3b8; }}
  section {{ background: #111827; border: 1px solid #1e293b; border-radius: 10px; padding: 18px 20px; margin-bottom: 18px; }}
  h2 {{ margin: 0 0 12px 0; font-size: 16px; color: #f8fafc; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid #1e293b; vertical-align: top; word-break: break-word; }}
  th {{ color: #94a3b8; font-size: 12px; text-transform: uppercase; }}
  code {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; color: #7dd3fc; }}
  .sev {{ font-weight: 700; text-transform: uppercase; font-size: 11px; padding: 2px 6px; border-radius: 4px; }}
  .sev.error {{ background: #7f1d1d; color: #fecaca; }}
  .sev.warning {{ background: #78350f; color: #fde68a; }}
  .empty {{ color: #94a3b8; margin: 0; }}
  ul {{ margin: 0; padding-left: 20px; color: #cbd5e1; font-size: 13px; }}
</style>
</head>
<body>
<div class="wrap">
  <div class="hero">
    <div>
      <h1>SkillGate Audit &middot; {_esc(report['target_name'])}</h1>
      <div class="meta">skill={_esc(skill_name)} &middot; sha256={_esc(report['package_sha256'])}</div>
      <div class="meta">files={_esc(report['file_count'])} &middot; errors={_esc(summary['errors'])} &middot; warnings={_esc(summary['warnings'])} &middot; description={_esc(skill_desc)}</div>
    </div>
    <div class="status-badge">{_esc(status_label)} (EXIT {_esc(report['exit_code'])})</div>
  </div>

  <div class="grid">
    {''.join(gate_cards)}
  </div>

  <section>
    <h2>Findings</h2>
    {findings_html}
  </section>

  <section>
    <h2>Not Checked</h2>
    {not_checked_html}
  </section>

  <section>
    <h2>Scope &amp; Limitations</h2>
    <ul>{lim_items}</ul>
  </section>
</div>
</body>
</html>
"""


def _chip_colors(gate_status: str) -> tuple[str, str, str]:
    if gate_status in {"pass", "passed", "verified_locally", "bytes_match"}:
        return "#052e16", "#16a34a", "#86efac"
    if gate_status in {"warn", "skipped_untrusted"}:
        return "#422006", "#d97706", "#fde68a"
    if gate_status == "not_run":
        return "#1e293b", "#475569", "#94a3b8"
    return "#450a0a", "#dc2626", "#fca5a5"


def render_badge_svg(report: dict[str, Any]) -> str:
    """Render deterministic PASS/FAIL readiness SVG badge with SHA-256 summary."""
    summary = report["summary"]
    passed = report["status"] == "pass"
    warnings = summary["warnings"]
    errors = summary["errors"]

    if passed and warnings > 0:
        status_text = "PASS (WARN)"
        pill_fill, pill_stroke, pill_fg = "#422006", "#d97706", "#fde68a"
        accent = "#f59e0b"
    elif passed:
        status_text = "PASS"
        pill_fill, pill_stroke, pill_fg = "#052e16", "#16a34a", "#86efac"
        accent = "#22c55e"
    else:
        status_text = "FAIL"
        pill_fill, pill_stroke, pill_fg = "#450a0a", "#dc2626", "#fca5a5"
        accent = "#ef4444"

    target_name = str(report["target_name"])[:36]
    pkg_sha = str(report["package_sha256"])
    short_sha = pkg_sha[:16]

    chips_svg = []
    gate_labels = [
        ("Pack", summary["gates"]["pack"]),
        ("Poison", summary["gates"]["poison"]),
        ("Host", summary["gates"]["host"]),
        ("Trial", summary["gates"]["trial"]),
        ("Prov", summary["gates"]["provenance"]),
    ]
    x = 24
    for label, g_status in gate_labels:
        bg, stroke, fg = _chip_colors(g_status)
        short_status = {
            "pass": "PASS",
            "passed": "PASS",
            "verified_locally": "LOCAL",
            "bytes_match": "MATCH",
            "warn": "WARN",
            "skipped_untrusted": "SKIP",
            "not_run": "N/A",
            "fail": "FAIL",
            "failed": "FAIL",
        }.get(g_status, g_status.upper()[:5])
        chips_svg.append(
            f'<g transform="translate({x} 82)">'
            f'<rect width="114" height="34" rx="6" fill="{bg}" stroke="{stroke}" stroke-width="1"/>'
            f'<text x="10" y="21" font-family="ui-sans-serif, system-ui, sans-serif" font-size="11.5" font-weight="700" fill="#e2e8f0">{_esc(label)}</text>'
            f'<text x="104" y="21" text-anchor="end" font-family="ui-monospace, Menlo, Consolas, monospace" font-size="11" font-weight="700" fill="{fg}">{_esc(short_status)}</text>'
            "</g>"
        )
        x += 124

    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="664" height="168" viewBox="0 0 664 168" role="img" aria-labelledby="sg-title sg-desc">
  <title id="sg-title">SkillGate Readiness Badge: {_esc(target_name)} ({_esc(status_text)})</title>
  <desc id="sg-desc">Skill {_esc(target_name)} audit status {_esc(status_text)}; package SHA-256 {_esc(pkg_sha)}; errors={_esc(errors)}, warnings={_esc(warnings)}.</desc>
  <rect width="664" height="168" rx="12" fill="#0f172a"/>
  <rect x="6" y="6" width="652" height="156" rx="10" fill="#111827" stroke="#1e293b" stroke-width="1.5"/>
  <rect x="6" y="6" width="6" height="156" rx="3" fill="{accent}"/>

  <text x="24" y="34" font-family="ui-sans-serif, system-ui, sans-serif" font-size="17" font-weight="700" fill="#f8fafc">SkillGate</text>
  <text x="112" y="34" font-family="ui-monospace, Menlo, Consolas, monospace" font-size="13" fill="#7dd3fc">{_esc(target_name)}</text>
  <text x="24" y="58" font-family="ui-monospace, Menlo, Consolas, monospace" font-size="11.5" fill="#94a3b8">v{_esc(report['tool_version'])} &#183; errors={_esc(errors)} &#183; warnings={_esc(warnings)} &#183; sha256:{_esc(short_sha)}</text>

  <rect x="514" y="20" width="126" height="36" rx="18" fill="{pill_fill}" stroke="{pill_stroke}" stroke-width="1.5"/>
  <text x="577" y="43" text-anchor="middle" font-family="ui-monospace, Menlo, Consolas, monospace" font-size="13" font-weight="700" fill="{pill_fg}">{_esc(status_text)}</text>

  {''.join(chips_svg)}

  <text x="24" y="144" font-family="ui-monospace, Menlo, Consolas, monospace" font-size="10.5" fill="#64748b">sha256: {_esc(pkg_sha)}</text>
</svg>
"""


def write_report_bundle(out_dir: Path, report: dict[str, Any]) -> dict[str, str]:
    """Write report.json, report.md, report.html, and skillgate-badge.svg inside new `out_dir`."""
    outputs = {
        "json": out_dir / "report.json",
        "markdown": out_dir / "report.md",
        "html": out_dir / "report.html",
        "svg_badge": out_dir / "skillgate-badge.svg",
    }
    outputs["json"].write_bytes(render_json(report).encode("utf-8"))
    outputs["markdown"].write_bytes(render_markdown(report).encode("utf-8"))
    outputs["html"].write_bytes(render_html(report).encode("utf-8"))
    outputs["svg_badge"].write_bytes(render_badge_svg(report).encode("utf-8"))
    return {key: path.name for key, path in outputs.items()}
