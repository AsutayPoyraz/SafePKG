"""SafePKG rapor üreticileri: JSON, Markdown, CSV, HTML ve düz metin.

Tüm çıktılar deterministiktir. Kullanıcıdan gelen her metin düz metin olarak
kaçışlanır; HTML raporu script, harici kaynak veya satır içi olay işleyicisi
içermez. CSV hücreleri formül enjeksiyonuna karşı etkisizleştirilir.
"""

from __future__ import annotations

import csv
import html
import io
import json
import re
import urllib.parse
import uuid
from pathlib import Path

from .schemas import (
    DECISION_LABELS_TR,
    SEVERITIES,
    SEVERITY_LABELS_TR,
    DiffPackage,
    PackageCheck,
    ReportDiff,
    ScanReport,
    TOOL_NAME,
    TOOL_VERSION,
)

# HTML raporları için önerilen HTTP başlığı. default-src 'none' tüm ağ, script,
# çerçeve ve form hedeflerini kapatır; yalnızca raporun kendi gömülü stiline izin verilir.
HTML_CSP = (
    "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; "
    "form-action 'none'; frame-ancestors 'none'"
)

REPORT_FORMATS = ("text", "json", "markdown", "csv", "html", "cyclonedx")

_EXTENSION_FORMATS = {
    ".json": "json",
    ".md": "markdown",
    ".markdown": "markdown",
    ".csv": "csv",
    ".html": "html",
    ".htm": "html",
    ".txt": "text",
    ".text": "text",
    ".cdx": "cyclonedx",
}
# ".cdx.json" / ".cyclonedx.json" gibi bileşik uzantılar Path.suffix ile tek
# parça görünür; bu yüzden tam dosya adı sonuna bakılır.
_CYCLONEDX_SUFFIXES = (".cdx.json", ".cyclonedx.json")


# ---------------------------------------------------------------------------
# JSON
# ---------------------------------------------------------------------------

def render_json(report: ScanReport, *, indent: int | None = 2) -> str:
    """Raporu deterministik, UTF-8 dostu JSON metnine çevirir."""
    return json.dumps(report.to_dict(), ensure_ascii=False, indent=indent)


# ---------------------------------------------------------------------------
# CSV (formül enjeksiyonu korumalı)
# ---------------------------------------------------------------------------

_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def sanitize_csv_cell(value: object) -> str:
    """CSV hücresini formül enjeksiyonuna (CSV injection) karşı etkisizleştirir.

    Baştaki boşluklar atlandıktan sonra ``= + - @``, sekme veya satır başı
    karakteriyle başlayan hücrelerin önüne tek tırnak eklenir. Böylece Excel,
    LibreOffice Calc ve Google Sheets hücreyi formül olarak yorumlamaz.
    """
    text = "" if value is None else str(value)
    text = text.replace("\x00", "")
    stripped = text.lstrip(" ")
    if stripped.startswith(_CSV_FORMULA_PREFIXES) or stripped[:1] in ("\t", "\r"):
        return "'" + text
    return text


def render_csv(report: ScanReport) -> str:
    """Bulguları ve bağımlılıkları tek CSV tablosunda döndürür."""
    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer, lineterminator="\n", quoting=csv.QUOTE_MINIMAL)
    headers = [
        "kayit_turu", "seviye", "kod", "baslik", "paket", "dosya", "satir",
        "mesaj", "kanit", "oneri", "surum", "kaynak", "bolum",
    ]
    writer.writerow(headers)

    for finding in report.findings:
        row = [
            "bulgu",
            SEVERITY_LABELS_TR.get(finding.severity, finding.severity),
            finding.code,
            finding.title,
            finding.package or "",
            finding.file,
            finding.line if finding.line is not None else "",
            finding.message,
            finding.evidence or "",
            finding.recommendation or "",
            "",
            "",
            finding.category,
        ]
        writer.writerow([sanitize_csv_cell(cell) for cell in row])

    for dep in report.dependencies:
        row = [
            "bagimlilik",
            dep.risk_label,
            ", ".join(dep.risk_codes),
            "",
            dep.name,
            report.filename,
            dep.line if dep.line is not None else "",
            "",
            "",
            "",
            dep.version,
            dep.source_label,
            dep.section,
        ]
        writer.writerow([sanitize_csv_cell(cell) for cell in row])

    return buffer.getvalue()


# ---------------------------------------------------------------------------
# Düz metin
# ---------------------------------------------------------------------------

def _format_table(headers: list[str], rows: list[list[str]]) -> list[str]:
    widths = [len(header) for header in headers]
    for row in rows:
        for index, cell in enumerate(row):
            widths[index] = max(widths[index], len(cell))
    lines = ["  ".join(header.ljust(widths[i]) for i, header in enumerate(headers)).rstrip()]
    lines.append("  ".join("-" * widths[i] for i in range(len(headers))))
    for row in rows:
        lines.append("  ".join(cell.ljust(widths[i]) for i, cell in enumerate(row)).rstrip())
    return lines


def render_text(report: ScanReport) -> str:
    """İnsan tarafından okunabilir Türkçe konsol raporu."""
    lines: list[str] = []
    line = "=" * 72
    lines.append(line)
    lines.append(f"{report.tool} v{report.version} — Paket Güvenlik Raporu")
    lines.append(line)
    lines.append(f"Dosya        : {report.filename}")
    lines.append(f"Manifest     : {report.manifest_label} ({report.ecosystem})")
    lines.append(f"Risk skoru   : {report.risk_score}/100 ({report.risk_label})")
    lines.append(f"Karar        : {report.decision_label}")
    lines.append(
        "Şiddet       : "
        + ", ".join(
            f"{SEVERITY_LABELS_TR[sev]}: {report.severity_counts.get(sev, 0)}" for sev in SEVERITIES
        )
    )
    lines.append(f"Bağımlılık   : {report.total_dependencies}   Bulgu: {report.total_findings}")
    lines.append("")
    lines.append("Özet")
    lines.append(f"  {report.summary}")
    lines.append("")

    lines.append(f"Bulgular ({report.total_findings})")
    if not report.findings:
        lines.append("  Risk bulgusu yok.")
    else:
        for finding in report.findings:
            location = finding.file + (f":{finding.line}" if finding.line is not None else "")
            lines.append(
                f"  [{finding.id}] {SEVERITY_LABELS_TR.get(finding.severity, finding.severity).upper()} "
                f"· {finding.code} · {finding.title}"
            )
            lines.append(f"    Konum     : {location}" + (f" · Paket: {finding.package}" if finding.package else ""))
            lines.append(f"    Açıklama  : {finding.message}")
            if finding.evidence:
                lines.append(f"    Kanıt     : {finding.evidence}")
            if finding.recommendation:
                lines.append(f"    Öneri     : {finding.recommendation}")
            lines.append("")

    lines.append(f"Bağımlılıklar ({report.total_dependencies})")
    if not report.dependencies:
        lines.append("  Bağımlılık bulunamadı.")
    else:
        rows = [
            [dep.name, dep.version, dep.source_label, dep.risk_label]
            for dep in report.dependencies
        ]
        lines.extend("  " + item for item in _format_table(["Paket", "Sürüm", "Kaynak", "Risk"], rows))

    if report.scripts:
        lines.append("")
        lines.append(f"Kurulum Script'leri ({len(report.scripts)})")
        for script in report.scripts:
            status = "ŞÜPHELİ" if script.suspicious else "temiz"
            indicators = f" [{', '.join(script.indicators)}]" if script.indicators else ""
            lines.append(f"  {script.hook} ({status}){indicators}")
            lines.append(f"    {script.command}")

    if report.score_breakdown:
        lines.append("")
        lines.append("Skor Katkısı")
        for item in report.score_breakdown:
            lines.append(
                f"  {item.code}: {item.count} bulgu × {SEVERITY_LABELS_TR.get(item.severity, item.severity)} "
                f"= {item.points:g} puan"
            )

    lines.append("")
    lines.append(line)
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Markdown
# ---------------------------------------------------------------------------

def _md_cell(value: object) -> str:
    text = "" if value is None else str(value)
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    text = text.replace('"', "&quot;").replace("|", "\\|").replace("\r", " ").replace("\n", " ")
    return text


def render_markdown(report: ScanReport) -> str:
    """Tabloları ve özeti içeren Türkçe Markdown raporu."""
    lines: list[str] = []
    lines.append(f"# {report.tool} Güvenlik Raporu — {_md_cell(report.filename)}")
    lines.append("")
    lines.append(f"**Özet:** {_md_cell(report.summary)}")
    lines.append("")
    lines.append("| Alan | Değer |")
    lines.append("| --- | --- |")
    lines.append(f"| Dosya | {_md_cell(report.filename)} |")
    lines.append(f"| Manifest | {_md_cell(report.manifest_label)} (`{_md_cell(report.ecosystem)}`) |")
    lines.append(f"| Risk skoru | **{report.risk_score}/100** ({_md_cell(report.risk_label)}) |")
    lines.append(f"| Karar | **{_md_cell(report.decision_label)}** |")
    lines.append(f"| Bağımlılık | {report.total_dependencies} |")
    lines.append(f"| Bulgu | {report.total_findings} |")
    lines.append("")
    lines.append("## Şiddet Dağılımı")
    lines.append("")
    lines.append("| Şiddet | Adet |")
    lines.append("| --- | ---: |")
    for severity in SEVERITIES:
        lines.append(f"| {SEVERITY_LABELS_TR[severity]} | {report.severity_counts.get(severity, 0)} |")
    lines.append("")

    lines.append(f"## Bulgular ({report.total_findings})")
    lines.append("")
    if not report.findings:
        lines.append("Risk bulgusu bulunmadı.")
        lines.append("")
    else:
        lines.append("| ID | Şiddet | Kod | Başlık | Paket | Satır | Açıklama |")
        lines.append("| --- | --- | --- | --- | --- | ---: | --- |")
        for finding in report.findings:
            lines.append(
                "| {id} | {sev} | `{code}` | {title} | {package} | {line} | {message} |".format(
                    id=_md_cell(finding.id),
                    sev=_md_cell(SEVERITY_LABELS_TR.get(finding.severity, finding.severity)),
                    code=_md_cell(finding.code),
                    title=_md_cell(finding.title),
                    package=_md_cell(finding.package or "—"),
                    line=_md_cell(finding.line if finding.line is not None else "—"),
                    message=_md_cell(finding.message),
                )
            )
        lines.append("")
        lines.append("### Bulgu Ayrıntıları")
        lines.append("")
        for finding in report.findings:
            lines.append(f"#### {finding.id} — {_md_cell(finding.title)}")
            lines.append("")
            lines.append(f"- **Şiddet:** {_md_cell(SEVERITY_LABELS_TR.get(finding.severity, finding.severity))} (`{_md_cell(finding.code)}`)")
            lines.append(f"- **Konum:** {_md_cell(finding.file)}" + (f":{finding.line}" if finding.line is not None else ""))
            if finding.package:
                lines.append(f"- **Paket:** {_md_cell(finding.package)}")
            lines.append(f"- **Açıklama:** {_md_cell(finding.message)}")
            if finding.evidence:
                lines.append(f"- **Kanıt:** `{_md_cell(finding.evidence)}`")
            if finding.recommendation:
                lines.append(f"- **Öneri:** {_md_cell(finding.recommendation)}")
            lines.append("")

    lines.append(f"## Bağımlılıklar ({report.total_dependencies})")
    lines.append("")
    if not report.dependencies:
        lines.append("Bağımlılık bulunamadı.")
        lines.append("")
    else:
        lines.append("| Paket | Sürüm | Kaynak | Risk | Kodlar |")
        lines.append("| --- | --- | --- | --- | --- |")
        for dep in report.dependencies:
            lines.append(
                f"| {_md_cell(dep.name)} | {_md_cell(dep.version)} | {_md_cell(dep.source_label)} "
                f"| {_md_cell(dep.risk_label)} | {_md_cell(', '.join(dep.risk_codes) or '—')} |"
            )
        lines.append("")

    if report.scripts:
        lines.append(f"## Kurulum Script'leri ({len(report.scripts)})")
        lines.append("")
        lines.append("| Kanca | Durum | Belirtiler | Komut |")
        lines.append("| --- | --- | --- | --- |")
        for script in report.scripts:
            lines.append(
                f"| {_md_cell(script.hook)} | {'Şüpheli' if script.suspicious else 'Temiz'} "
                f"| {_md_cell(', '.join(script.indicators) or '—')} | `{_md_cell(script.command)}` |"
            )
        lines.append("")

    if report.score_breakdown:
        lines.append("## Skor Katkısı")
        lines.append("")
        lines.append("| Kural | Şiddet | Adet | Puan |")
        lines.append("| --- | --- | ---: | ---: |")
        for item in report.score_breakdown:
            lines.append(
                f"| `{_md_cell(item.code)}` | {_md_cell(SEVERITY_LABELS_TR.get(item.severity, item.severity))} "
                f"| {item.count} | {item.points:g} |"
            )
        lines.append("")

    if report.parse_errors:
        lines.append("## Ayrıştırma Hataları")
        lines.append("")
        for error in report.parse_errors:
            lines.append(f"- {_md_cell(error)}")
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


# ---------------------------------------------------------------------------
# HTML (tamamen kaçışlanmış, script'siz, CSP meta etiketli)
# ---------------------------------------------------------------------------

def _esc(value: object) -> str:
    return html.escape("" if value is None else str(value), quote=True)


_HTML_STYLE = """
:root{color-scheme:light;--ink:#101828;--muted:#5f6b7a;--line:#dfe4ec;--bg:#f4f6fa;--card:#ffffff;--brand:#173f7a;--ok:#147a5a;--low:#2f7d5a;--med:#a86400;--high:#b54708;--crit:#b42318;}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.55 "Segoe UI",system-ui,-apple-system,sans-serif}
.wrap{max-width:1040px;margin:0 auto;padding:28px 20px 48px}
header.hero{background:linear-gradient(135deg,#0d2242,#173f7a);color:#fff;border-radius:16px;padding:26px 28px;margin-bottom:18px}
header.hero h1{margin:0 0 4px;font-size:26px;letter-spacing:-.02em}header.hero p{margin:0;color:#cfdcf2;font-size:14px}
.badge{display:inline-block;border-radius:999px;padding:3px 10px;font-size:12px;font-weight:700;letter-spacing:.02em}
.b-ok{background:#e7f6ef;color:#0f684d}.b-low{background:#eaf5ef;color:#256448}.b-med{background:#fff4dc;color:#8a5200}.b-high{background:#ffead5;color:#9a3c06}.b-crit{background:#fde8e7;color:#991b1b}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin:14px 0}
.stat{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:12px 14px}.stat .k{font-size:12px;color:var(--muted);text-transform:uppercase;letter-spacing:.04em}.stat .v{font-size:22px;font-weight:750;margin-top:2px}
.card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:18px 20px;margin:14px 0}
h2{font-size:18px;margin:0 0 10px;letter-spacing:-.01em}h3{font-size:15px;margin:0 0 6px}
.scorebar{height:10px;background:#e8edf5;border-radius:999px;overflow:hidden;margin:10px 0 14px}.scorebar>span{display:block;height:100%;border-radius:999px;background:var(--brand)}
.summary{margin:0;color:#344054}
.finding{border:1px solid var(--line);border-left:5px solid #98a2b3;border-radius:10px;padding:12px 14px;margin:10px 0;background:#fcfcfd}
.finding.critical{border-left-color:#b42318}.finding.high{border-left-color:#d45b13}.finding.medium{border-left-color:#c98a12}.finding.low{border-left-color:#3b82a0}.finding.info{border-left-color:#667085}
.finding .top{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:6px}.finding .meta{color:var(--muted);font-size:12px;margin-left:auto}
.finding p{margin:5px 0}.finding .reco{color:#344054;background:#f2f5f9;border-radius:8px;padding:7px 10px;margin-top:8px}
code,.mono{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:12.5px}code{background:#eef2f7;border-radius:5px;padding:1px 5px;overflow-wrap:anywhere}
pre{margin:6px 0 0;background:#0f1c2e;color:#e6edf7;border-radius:8px;padding:10px 12px;white-space:pre-wrap;overflow-wrap:anywhere;font:12.5px/1.5 ui-monospace,SFMono-Regular,Consolas,monospace}
table{width:100%;border-collapse:collapse;font-size:13.5px}th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:top;overflow-wrap:anywhere}th{font-size:12px;color:var(--muted);text-transform:uppercase;letter-spacing:.03em;background:#f8fafc}
.tablewrap{overflow-x:auto}.empty{color:var(--muted);margin:4px 0}
.script{border:1px solid var(--line);border-radius:10px;padding:12px 14px;margin:10px 0}.script.suspicious{border-color:#f0b4ae;background:#fff8f7}
footer{color:var(--muted);font-size:12.5px;text-align:center;margin-top:20px}
@media print{body{background:#fff}.wrap{padding:0}.card,header.hero{break-inside:avoid}}
"""

_RISK_BADGE_CLASS = {
    "clean": "b-ok",
    "low": "b-low",
    "medium": "b-med",
    "high": "b-high",
    "critical": "b-crit",
}


def render_html(report: ScanReport) -> str:
    """Tek dosyalık, tamamen kendi kendine yeten ve kaçışlanmış HTML raporu.

    Çıktı hiçbir script, harici stil, görsel, font veya bağlantı içermez.
    Kaydedilen dosyada da etkin olması için CSP hem ``<meta>`` etiketiyle
    hem de :data:`HTML_CSP` HTTP başlığıyla yayınlanabilir.
    """
    counts = report.severity_counts
    badge_class = _RISK_BADGE_CLASS.get(report.risk_level, "b-ok")
    score = max(0, min(100, int(report.risk_score)))

    stat_cards = [
        ("Risk skoru", f"{score}/100"),
        ("Karar", report.decision_label),
        ("Bağımlılık", str(report.total_dependencies)),
        ("Bulgu", str(report.total_findings)),
        ("Kritik", str(counts.get("critical", 0))),
        ("Yüksek", str(counts.get("high", 0))),
        ("Orta", str(counts.get("medium", 0))),
        ("Düşük", str(counts.get("low", 0))),
    ]
    stats_html = "".join(
        f'<div class="stat"><div class="k">{_esc(key)}</div><div class="v">{_esc(value)}</div></div>'
        for key, value in stat_cards
    )

    if report.findings:
        finding_blocks: list[str] = []
        for finding in report.findings:
            location = _esc(finding.file) + (f":{finding.line}" if finding.line is not None else "")
            package = f'<span class="badge b-low">Paket: {_esc(finding.package)}</span>' if finding.package else ""
            evidence = f"<pre>{_esc(finding.evidence)}</pre>" if finding.evidence else ""
            reco = f'<p class="reco"><strong>Öneri:</strong> {_esc(finding.recommendation)}</p>' if finding.recommendation else ""
            finding_blocks.append(
                f'<article class="finding {_esc(finding.severity)}">'
                f'<div class="top"><span class="badge {_RISK_BADGE_CLASS.get(finding.severity, "b-low")}">{_esc(SEVERITY_LABELS_TR.get(finding.severity, finding.severity))}</span>'
                f'<strong>{_esc(finding.title)}</strong>{package}'
                f'<span class="meta">{_esc(finding.id)} · <code>{_esc(finding.code)}</code> · {location}</span></div>'
                f'<p>{_esc(finding.message)}</p>{evidence}{reco}</article>'
            )
        findings_html = "".join(finding_blocks)
    else:
        findings_html = '<p class="empty">Herhangi bir risk bulgusu bulunmadı.</p>'

    if report.dependencies:
        dep_rows = "".join(
            "<tr>"
            f"<td><code>{_esc(dep.name)}</code></td>"
            f"<td>{_esc(dep.version)}</td>"
            f"<td>{_esc(dep.source_label)}</td>"
            f'<td><span class="badge {_RISK_BADGE_CLASS.get(dep.risk, "b-ok")}">{_esc(dep.risk_label)}</span></td>'
            f"<td>{_esc(', '.join(dep.risk_codes) or '—')}</td>"
            "</tr>"
            for dep in report.dependencies
        )
        deps_html = (
            '<div class="tablewrap"><table><thead><tr><th>Paket</th><th>Sürüm</th><th>Kaynak</th>'
            f"<th>Risk</th><th>Kodlar</th></tr></thead><tbody>{dep_rows}</tbody></table></div>"
        )
    else:
        deps_html = '<p class="empty">Bağımlılık bulunamadı.</p>'

    if report.scripts:
        script_blocks = []
        for script in report.scripts:
            status_class = "suspicious" if script.suspicious else ""
            status_label = "Şüpheli" if script.suspicious else "Temiz"
            status_badge = "b-crit" if script.suspicious else "b-ok"
            indicators = (
                f" · Belirtiler: {_esc(', '.join(script.indicators))}" if script.indicators else ""
            )
            script_blocks.append(
                f'<div class="script {status_class}"><div class="top"><h3>{_esc(script.hook)}</h3>'
                f'<span class="badge {status_badge}">{status_label}</span>'
                f'<span class="meta">{indicators.lstrip(" ·")}</span></div><pre>{_esc(script.command)}</pre></div>'
            )
        scripts_heading = _esc("Kurulum Script'leri")
        scripts_section = (
            f'<section class="card"><h2>{scripts_heading} ({len(report.scripts)})</h2>'
            + "".join(script_blocks)
            + "</section>"
        )
    else:
        scripts_section = ""

    if report.score_breakdown:
        breakdown_rows = "".join(
            f"<tr><td><code>{_esc(item.code)}</code></td><td>{_esc(item.title)}</td>"
            f"<td>{_esc(SEVERITY_LABELS_TR.get(item.severity, item.severity))}</td>"
            f"<td>{item.count}</td><td>{item.points:g}</td></tr>"
            for item in report.score_breakdown
        )
        breakdown_section = (
            '<section class="card"><h2>Skor Katkısı</h2><div class="tablewrap"><table><thead><tr>'
            "<th>Kural</th><th>Başlık</th><th>Şiddet</th><th>Adet</th><th>Puan</th></tr></thead>"
            f"<tbody>{breakdown_rows}</tbody></table></div></section>"
        )
    else:
        breakdown_section = ""

    parse_errors_section = ""
    if report.parse_errors:
        items = "".join(f"<li>{_esc(error)}</li>" for error in report.parse_errors)
        parse_errors_section = f'<section class="card"><h2>Ayrıştırma Hataları</h2><ul>{items}</ul></section>'

    return (
        "<!DOCTYPE html>\n"
        '<html lang="tr">\n<head>\n<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f'<meta http-equiv="Content-Security-Policy" content="{_esc(HTML_CSP)}">\n'
        f"<title>{_esc(report.tool)} Güvenlik Raporu — {_esc(report.filename)}</title>\n"
        f"<style>{_HTML_STYLE}</style>\n</head>\n<body>\n<div class=\"wrap\">\n"
        f'<header class="hero"><h1>{_esc(report.tool)} Güvenlik Raporu</h1>'
        f"<p>{_esc(report.filename)} · {_esc(report.manifest_label)} · {_esc(report.ecosystem)}</p></header>\n"
        f'<section class="card"><div class="top"><span class="badge {badge_class}">{_esc(report.risk_label)} risk</span> '
        f'<span class="badge {badge_class}">{_esc(report.decision_label)}</span></div>'
        f'<div class="scorebar"><span style="width:{score}%"></span></div>'
        f'<p class="summary">{_esc(report.summary)}</p><div class="grid">{stats_html}</div></section>\n'
        f'<section class="card"><h2>Bulgular ({report.total_findings})</h2>{findings_html}</section>\n'
        f'<section class="card"><h2>Bağımlılıklar ({report.total_dependencies})</h2>{deps_html}</section>\n'
        f"{scripts_section}\n{breakdown_section}\n{parse_errors_section}\n"
        f'<footer>{_esc(report.tool)} v{_esc(report.version)} · Çevrimdışı ve durumsuz analiz · '
        f"Bu rapor {_esc(report.tool)} tarafından otomatik üretildi.</footer>\n"
        "</div>\n</body>\n</html>\n"
    )


# ---------------------------------------------------------------------------
# Biçim seçimi
# ---------------------------------------------------------------------------

def format_from_output_path(output_path: str) -> str:
    """Çıktı dosyası uzantısından rapor biçimini seçer.

    ``.cdx.json`` / ``.cyclonedx.json`` / ``.cdx`` uzantıları CycloneDX SBOM
    biçimini seçer; diğer .json dosyaları normal JSON raporudur.
    """
    path = Path(output_path)
    lowered_name = path.name.lower()
    if lowered_name.endswith(_CYCLONEDX_SUFFIXES):
        return "cyclonedx"
    suffix = path.suffix.lower()
    return _EXTENSION_FORMATS.get(suffix, "text")


# ---------------------------------------------------------------------------
# CycloneDX 1.5 JSON (SBOM)
# ---------------------------------------------------------------------------

_PURL_VERSION_RE = re.compile(r"^[0-9][A-Za-z0-9._+-]*$")
_LEADING_V_RE = re.compile(r"^v(?=[0-9])")


def _sbom_version(dep) -> str:
    """Bildirilen sürüm ifadesini CycloneDX ``version`` alanı için sadeleştirir."""
    raw = (dep.version or "").strip()
    if raw.startswith("==="):
        cleaned = raw[3:].strip()
    elif raw.startswith("=="):
        cleaned = raw[2:].strip()
    elif raw.startswith("="):
        cleaned = raw[1:].strip()
    else:
        cleaned = raw
    if not cleaned or cleaned in ("belirtilmemiş", "bilinmiyor"):
        return "0.0.0"
    return cleaned


def _sbom_purl(dep, version: str) -> str:
    """Paket için purl (Package URL) üretir.

    Kapsamlı npm adlarında ``@`` percent-encoded edilir (``pkg:npm/%40scope/name``).
    Sürüm yalnızca somut bir sürüm belirtimi ise purl'a eklenir; aralıklar
    (``^4.19.2``, ``>=1.0``, ``*``) ve URL'ler için sürüm purl dışında bırakılır.
    """
    ecosystem = "pypi" if getattr(dep, "ecosystem", "") == "pypi" else "npm"
    raw_name = (dep.name or "").strip()
    if ecosystem == "pypi":
        name = raw_name.lower().replace("_", "-")
    else:
        name = raw_name.lower()
    encoded_name = urllib.parse.quote(name, safe="/")
    base = f"pkg:{ecosystem}/{encoded_name}"
    declared = (getattr(dep, "version", "") or "").strip()
    if not declared or declared in ("belirtilmemiş", "bilinmiyor"):
        # Sürüm hiç belirtilmemişse purl sürümsüz kalır (0.0.0 yer tutucusu eklenmez).
        return base
    candidate = _LEADING_V_RE.sub("", version)
    if _PURL_VERSION_RE.match(candidate):
        return f"{base}@{candidate}"
    return base


def _sbom_component(dep, bom_ref: str) -> dict:
    version = _sbom_version(dep)
    purl = _sbom_purl(dep, version)
    ecosystem = "pypi" if getattr(dep, "ecosystem", "") == "pypi" else "npm"
    properties = [
        {"name": "safepkg:ecosystem", "value": ecosystem},
        {"name": "safepkg:risk", "value": dep.risk},
        {"name": "safepkg:source", "value": dep.source},
        {"name": "safepkg:section", "value": dep.section},
    ]
    if dep.risk_codes:
        properties.append({"name": "safepkg:risk_codes", "value": ", ".join(dep.risk_codes)})
    declared = (dep.version or "").strip()
    if declared and declared != version:
        properties.append({"name": "safepkg:declared_version", "value": declared})
    return {
        "type": "library",
        "bom-ref": bom_ref,
        "name": (dep.name or "").strip(),
        "version": version,
        "purl": purl,
        "properties": properties,
    }


def render_cyclonedx(report: ScanReport) -> str:
    """Raporu minimal CycloneDX 1.5 JSON (SBOM) biçimine dönüştürür.

    - ``serialNumber`` rapor içeriğinden türetilen deterministik bir UUID'dir.
    - ``metadata.timestamp`` bilinçli olarak eklenmez; böylece aynı rapor her
      seferinde bit düzeyinde aynı çıktıyı üretir (deterministik test edilebilir).
    - Her bağımlılık için ``components`` altında ad, sürüm ve ``purl`` bulunur;
      aynı purl + sürüm + kaynak kombinasyonu tek kez listelenir.
    """
    components: list[dict] = []
    used_refs: set[str] = set()
    seen_components: set[tuple[str, str, str, str, str]] = set()
    for dep in report.dependencies:
        version = _sbom_version(dep)
        purl = _sbom_purl(dep, version)
        dedupe_key = (purl, version, dep.source, dep.name.strip().lower(), dep.section)
        if dedupe_key in seen_components:
            continue
        seen_components.add(dedupe_key)
        bom_ref = purl
        suffix = 2
        while bom_ref in used_refs:
            bom_ref = f"{purl}#{suffix}"
            suffix += 1
        used_refs.add(bom_ref)
        components.append(_sbom_component(dep, bom_ref))

    metadata_component = {
        "type": "application",
        "bom-ref": "safepkg:manifest",
        "name": report.filename,
        "version": report.version,
        "properties": [
            {"name": "safepkg:manifest_type", "value": report.manifest_type},
            {"name": "safepkg:risk_score", "value": str(report.risk_score)},
            {"name": "safepkg:risk_level", "value": report.risk_level},
            {"name": "safepkg:decision", "value": report.decision},
            {"name": "safepkg:finding_count", "value": str(report.total_findings)},
        ],
    }

    seed_parts = [
        report.tool,
        report.version,
        report.filename,
        report.manifest_type,
        str(report.risk_score),
        report.decision,
    ]
    seed_parts.extend(f"{item['purl']}|{item['version']}|{item['bom-ref']}" for item in components)
    serial_seed = "safepkg:" + "|".join(seed_parts)
    serial_number = f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, serial_seed)}"

    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": serial_number,
        "version": 1,
        "metadata": {
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": report.tool,
                        "version": report.version,
                    }
                ]
            },
            "component": metadata_component,
        },
        "components": components,
    }
    return json.dumps(bom, ensure_ascii=False, indent=2)


# ---------------------------------------------------------------------------
# Manifest karşılaştırma (diff) çıktıları
# ---------------------------------------------------------------------------

def render_diff_json(diff: ReportDiff, *, indent: int | None = 2) -> str:
    """Diff sonucunu deterministik, UTF-8 dostu JSON metnine çevirir."""
    return json.dumps(diff.to_dict(), ensure_ascii=False, indent=indent)


def _diff_package_line(pkg: DiffPackage, *, prefix: str) -> str:
    codes = f" [{', '.join(pkg.risk_codes)}]" if pkg.risk_codes else ""
    return f"  {prefix} {pkg.name} ({pkg.version}) — risk: {pkg.risk_label}{codes}"


def render_diff_text(diff: ReportDiff) -> str:
    """İnsan tarafından okunabilir Türkçe manifest karşılaştırma raporu."""
    line = "=" * 72
    lines: list[str] = []
    lines.append(line)
    lines.append(f"{diff.tool} v{diff.version} — Manifest Karşılaştırması (Diff)")
    lines.append(line)
    lines.append(f"Eski manifest : {diff.old_filename} ({diff.old_ecosystem})")
    lines.append(f"Yeni manifest : {diff.new_filename} ({diff.new_ecosystem})")
    delta_text = f"{diff.score_delta:+d}"
    if diff.score_delta > 0:
        trend = "risk arttı"
    elif diff.score_delta < 0:
        trend = "risk azaldı"
    else:
        trend = "risk değişmedi"
    lines.append(
        f"Risk skoru    : {diff.old_risk_score} → {diff.new_risk_score} ({delta_text}) — {trend}"
    )
    lines.append(
        f"Risk seviyesi : {diff.old_risk_label} → {diff.new_risk_label}"
        + (f"   Karar: {diff.old_decision_label} → {diff.new_decision_label}" if diff.decision_changed else f"   Karar: {diff.new_decision_label} (değişmedi)")
    )
    lines.append("")
    lines.append("Özet")
    lines.append(f"  {diff.summary}")
    lines.append("")

    lines.append(f"Eklenen paketler ({len(diff.added)})")
    if not diff.added:
        lines.append("  Eklenen paket yok.")
    else:
        for pkg in diff.added:
            lines.append(_diff_package_line(pkg, prefix="+"))
    lines.append("")

    lines.append(f"Kaldırılan paketler ({len(diff.removed)})")
    if not diff.removed:
        lines.append("  Kaldırılan paket yok.")
    else:
        for pkg in diff.removed:
            lines.append(_diff_package_line(pkg, prefix="-"))
    lines.append("")

    lines.append(f"Sürümü değişen paketler ({len(diff.changed)})")
    if not diff.changed:
        lines.append("  Sürümü değişen paket yok.")
    else:
        for pkg in diff.changed:
            codes = f" [{', '.join(pkg.risk_codes)}]" if pkg.risk_codes else ""
            lines.append(
                f"  ~ {pkg.name}: {pkg.old_version} → {pkg.version} — risk: {pkg.risk_label}{codes}"
            )
    lines.append("")

    lines.append(f"Yeni ortaya çıkan bulgular ({len(diff.new_findings)})")
    if not diff.new_findings:
        lines.append("  Yeni bulgu yok.")
    else:
        for finding in diff.new_findings:
            location = finding.file + (f":{finding.line}" if finding.line is not None else "")
            lines.append(
                f"  [{finding.id}] {SEVERITY_LABELS_TR.get(finding.severity, finding.severity).upper()} "
                f"· {finding.code} · {finding.title}"
            )
            lines.append(
                f"    Konum     : {location}" + (f" · Paket: {finding.package}" if finding.package else "")
            )
            lines.append(f"    Açıklama  : {finding.message}")
            if finding.evidence:
                lines.append(f"    Kanıt     : {finding.evidence}")
            lines.append("")

    lines.append(f"Değişmeyen paket sayısı: {diff.unchanged_count}")
    lines.append("")
    lines.append(line)
    return "\n".join(lines)


def render_diff_report(diff: ReportDiff, report_format: str = "text") -> str:
    """Diff sonucunu seçilen biçimde (text veya json) üretir."""
    if report_format == "json":
        return render_diff_json(diff) + "\n"
    if report_format == "text":
        return render_diff_text(diff) + "\n"
    raise ValueError(f"Diff için bilinmeyen rapor biçimi: {report_format}")


def render_check_text(result: PackageCheck) -> str:
    """`safepkg check` için Türkçe dry-run kontrol çıktısı."""
    line = "=" * 72
    lines: list[str] = []
    lines.append(line)
    lines.append(f"{TOOL_NAME} v{TOOL_VERSION} — Paket Kontrolü (dry-run)")
    lines.append(line)
    lines.append(f"Paket            : {result.package}")
    lines.append(f"Ekosistem        : {result.ecosystem}")
    lines.append(f"Risk skoru       : {result.risk_score}/100 ({result.risk_label})")
    lines.append(f"Karar            : {result.decision_label}")
    if result.blocked:
        status = "ENGELLENDİ — kurulum önerilmez"
    elif result.safe_to_install:
        status = "GÜVENLİ — kurulum komutu önerilebilir"
    elif result.decision == "review":
        status = "RİSKLİ — kurulumdan önce inceleme gerekli"
    else:
        status = "ENGELLENDİ — kurulum önerilmez"
    lines.append(f"Durum            : {status}")
    if result.typosquatting:
        distance = (
            f" (düzenleme mesafesi: {result.typosquatting_distance})"
            if result.typosquatting_distance is not None
            else ""
        )
        lines.append(
            f"Typosquatting    : EVET — popüler '{result.suggested_package}' paketine benziyor{distance}"
        )
    elif result.suggested_package:
        lines.append(
            f"Typosquatting    : Hayır (izinli listede; popüler '{result.suggested_package}' paketine benziyor)"
        )
    else:
        lines.append("Typosquatting    : Hayır")
    if result.suggested_package:
        lines.append(f"Benzer popüler paket : {result.suggested_package}")
        lines.append(f"Benzer paket komutu  : {result.suggested_command}")
    if result.blocked:
        lines.append("Engel nedeni     : blocked_packages (özel kural seti)")
    if result.allowlisted:
        lines.append("İzinli liste     : EVET — typosquatting/sürüm uyarıları bu pakete uygulanmaz")
    if result.install_command:
        lines.append(f"Kurulum komutu   : {result.install_command}")
    else:
        lines.append("Kurulum komutu   : (önerilmiyor)")
    lines.append("")
    lines.append("Özet")
    lines.append(f"  {result.summary}")
    if result.findings:
        lines.append("")
        lines.append(f"Bulgular ({len(result.findings)})")
        for finding in result.findings:
            lines.append(
                f"  [{finding.id}] {SEVERITY_LABELS_TR.get(finding.severity, finding.severity).upper()} "
                f"· {finding.code} · {finding.title}"
            )
            lines.append(f"    Açıklama  : {finding.message}")
            if finding.evidence:
                lines.append(f"    Kanıt     : {finding.evidence}")
    lines.append("")
    lines.append(
        "Not: Bu kontrol hiçbir paket indirmez, kurmaz veya komut çalıştırmaz; yalnızca yerel "
        "popüler paket listelerini ve varsa özel kural setinizi kullanır."
    )
    lines.append(line)
    return "\n".join(lines)


def render_report(report: ScanReport, report_format: str = "text") -> str:
    """Seçilen biçimde rapor metni üretir."""
    if report_format == "json":
        return render_json(report) + "\n"
    if report_format == "markdown":
        return render_markdown(report)
    if report_format == "csv":
        return render_csv(report)
    if report_format == "html":
        return render_html(report)
    if report_format == "cyclonedx":
        return render_cyclonedx(report) + "\n"
    if report_format == "text":
        return render_text(report) + "\n"
    raise ValueError(f"Bilinmeyen rapor biçimi: {report_format}")
