"""İki ScanReport'un deterministik karşılaştırması (diff).

Yalnızca Python standart kütüphanesi kullanılır. Karşılaştırma; eklenen,
kaldırılan ve sürümü değişen paketleri, risk skoru farkını ve yeni ortaya
çıkan bulguları listeler. Hiçbir ağ çağrısı, dosya yazımı veya komut
çalıştırma yapılmaz.
"""

from __future__ import annotations

from .schemas import (
    RISK_LABELS_TR,
    SEVERITY_RANK,
    SOURCE_LABELS_TR,
    TOOL_NAME,
    TOOL_VERSION,
    Dependency,
    DiffPackage,
    Finding,
    ReportDiff,
    ScanReport,
)
from .rules import canonical_package_name


def _risk_rank(risk: str) -> int:
    if risk == "clean":
        return 99
    return SEVERITY_RANK.get(risk, 99)


def _join_versions(deps: list[Dependency]) -> str:
    """Bir adın benzersiz sürümlerini deterministik biçimde birleştirir."""
    unique: list[str] = []
    for dep in deps:
        version = dep.version if dep.version else "belirtilmemiş"
        if version not in unique:
            unique.append(version)
    return ", ".join(sorted(unique))


def _group_dependencies(report: ScanReport) -> dict[str, list[Dependency]]:
    groups: dict[str, list[Dependency]] = {}
    for dep in report.dependencies:
        groups.setdefault(canonical_package_name(dep.name), []).append(dep)
    return groups


def _make_diff_package(deps: list[Dependency], *, old_version: str | None = None) -> DiffPackage:
    """Aynı ada sahip bağımlılık kayıtlarından tek bir diff öğesi üretir."""
    # En yüksek riskli kayıt temsilci seçilir (eşitlikte ilk kayıt).
    representative = deps[0]
    for dep in deps[1:]:
        if _risk_rank(dep.risk) < _risk_rank(representative.risk):
            representative = dep
    codes: list[str] = []
    for dep in deps:
        for code in dep.risk_codes:
            if code not in codes:
                codes.append(code)
    risk = representative.risk
    source = representative.source
    return DiffPackage(
        name=representative.name,
        version=_join_versions(deps),
        old_version=old_version,
        risk=risk,
        risk_label=RISK_LABELS_TR.get(risk, representative.risk_label),
        risk_codes=codes,
        source=source,
        source_label=SOURCE_LABELS_TR.get(source, representative.source_label),
    )


def _finding_fingerprint(finding: Finding) -> tuple[str, str, str, str]:
    """Satır numarasından bağımsız bulgu kimliği (yeni bulguları ayırmak için)."""
    package = canonical_package_name(finding.package) if finding.package else ""
    return (finding.code, package, finding.message, finding.evidence or "")


def _new_findings(old: ScanReport, new: ScanReport) -> list[Finding]:
    """Yeni raporda olup eski raporda karşılığı bulunmayan bulgular.

    Aynı parmak izine sahip bulgular çoklu küme (multiset) olarak sayılır:
    eski raporda 1 aynı bulgu varsa yenideki ikinci kopya "yeni" sayılır.
    """
    remaining: dict[tuple[str, str, str, str], int] = {}
    for finding in old.findings:
        key = _finding_fingerprint(finding)
        remaining[key] = remaining.get(key, 0) + 1
    result: list[Finding] = []
    for finding in new.findings:
        key = _finding_fingerprint(finding)
        if remaining.get(key, 0) > 0:
            remaining[key] -= 1
        else:
            result.append(finding)
    return result


def compare_reports(old: ScanReport, new: ScanReport) -> ReportDiff:
    """İki ``ScanReport``'u karşılaştırır ve ``ReportDiff`` döndürür.

    - ``added``: yeni manifestte olup eskide olmayan paket adları
    - ``removed``: eski manifestte olup yenide olmayan paket adları
    - ``changed``: iki manifestte de bulunan ancak sürüm kümesi farklı olan adlar
    - ``new_findings``: yeni manifestte ortaya çıkan bulgular
    - ``score_delta``: ``new.risk_score - old.risk_score`` (pozitif = risk arttı)
    """
    if not isinstance(old, ScanReport) or not isinstance(new, ScanReport):
        raise TypeError("compare_reports yalnızca ScanReport nesneleriyle çalışır.")

    old_groups = _group_dependencies(old)
    new_groups = _group_dependencies(new)

    added: list[DiffPackage] = []
    removed: list[DiffPackage] = []
    changed: list[DiffPackage] = []
    unchanged_count = 0

    for key in sorted(set(old_groups) | set(new_groups)):
        old_deps = old_groups.get(key)
        new_deps = new_groups.get(key)
        if old_deps is None and new_deps is not None:
            added.append(_make_diff_package(new_deps))
        elif new_deps is None and old_deps is not None:
            removed.append(_make_diff_package(old_deps))
        elif old_deps is not None and new_deps is not None:
            old_versions = _join_versions(old_deps)
            new_versions = _join_versions(new_deps)
            if old_versions != new_versions:
                changed.append(_make_diff_package(new_deps, old_version=old_versions))
            else:
                unchanged_count += 1

    new_findings = _new_findings(old, new)
    score_delta = new.risk_score - old.risk_score
    decision_changed = old.decision != new.decision

    if score_delta > 0:
        trend = "risk arttı"
    elif score_delta < 0:
        trend = "risk azaldı"
    else:
        trend = "risk değişmedi"

    summary = (
        f"{old.filename} → {new.filename}: {len(added)} paket eklendi, {len(removed)} paket kaldırıldı, "
        f"{len(changed)} paketin sürümü değişti. Risk skoru {old.risk_score} → {new.risk_score} "
        f"({score_delta:+d}); {trend}. {len(new_findings)} yeni bulgu."
    )
    if decision_changed:
        summary += f" Karar: {old.decision_label} → {new.decision_label}."

    return ReportDiff(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        old_filename=old.filename,
        new_filename=new.filename,
        old_manifest_label=old.manifest_label,
        new_manifest_label=new.manifest_label,
        old_ecosystem=old.ecosystem,
        new_ecosystem=new.ecosystem,
        old_risk_score=old.risk_score,
        new_risk_score=new.risk_score,
        score_delta=score_delta,
        old_risk_level=old.risk_level,
        new_risk_level=new.risk_level,
        old_risk_label=old.risk_label,
        new_risk_label=new.risk_label,
        old_decision=old.decision,
        new_decision=new.decision,
        old_decision_label=old.decision_label,
        new_decision_label=new.decision_label,
        decision_changed=decision_changed,
        added=added,
        removed=removed,
        changed=changed,
        new_findings=new_findings,
        unchanged_count=unchanged_count,
        summary=summary,
    )
