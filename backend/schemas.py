"""SafePKG için ortak veri şemaları.

Bu modül yalnızca Python standart kütüphanesini kullanır. API katmanı
FastAPI üzerinden bu dataclass'ları doğrudan JSON'a çevirebilir.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

TOOL_NAME = "SafePKG"
TOOL_VERSION = "1.0.0"

SEVERITIES = ("critical", "high", "medium", "low", "info")
SEVERITY_RANK = {name: index for index, name in enumerate(SEVERITIES)}

SEVERITY_LABELS_TR = {
    "critical": "Kritik",
    "high": "Yüksek",
    "medium": "Orta",
    "low": "Düşük",
    "info": "Bilgi",
}

# Risk skoru ağırlıkları. Aynı kural kodu birden fazla kez tetiklendiğinde
# ilk bulgu tam, sonrakiler REPEAT_FACTOR oranında katkı verir.
SEVERITY_WEIGHTS = {
    "critical": 55.0,
    "high": 28.0,
    "medium": 12.0,
    "low": 5.0,
    "info": 0.0,
}
REPEAT_FACTOR = 0.25

RISK_LABELS_TR = {
    "clean": "Temiz",
    "low": "Düşük",
    "medium": "Orta",
    "high": "Yüksek",
    "critical": "Kritik",
}

DECISION_LABELS_TR = {
    "pass": "Geçti",
    "review": "İnceleme gerekli",
    "block": "Engellendi",
}

MANIFEST_LABELS_TR = {
    "requirements": "requirements.txt",
    "pyproject": "pyproject.toml",
    "package_json": "package.json",
    "package_lock": "package-lock.json",
    "unknown": "Bilinmeyen manifest",
}

SOURCE_LABELS_TR = {
    "registry": "Kayıt defteri",
    "locked": "Kilit dosyası",
    "git": "Git",
    "url": "Doğrudan URL",
    "file": "Yerel dosya",
    "unknown": "Bilinmiyor",
}

CATEGORY_LABELS_TR = {
    "typosquatting": "Typosquatting",
    "install_script": "Kurulum script'i",
    "version_pinning": "Sürüm sabitleme",
    "dependency_source": "Bağımlılık kaynağı",
    "registry_integrity": "İndeks ve bütünlük",
    "manifest": "Manifest",
    "custom_rules": "Özel kurallar",
}

# Karar eşikleri: skor bu değerlere ulaştığında ilgili seviyeye çıkar.
THRESHOLD_MEDIUM = 25
THRESHOLD_HIGH = 50
THRESHOLD_CRITICAL = 85


@dataclass
class Finding:
    """Tek bir güvenlik bulgusu."""

    id: str
    code: str
    title: str
    severity: str
    category: str
    message: str
    file: str
    line: int | None = None
    package: str | None = None
    evidence: str | None = None
    recommendation: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Dependency:
    """Manifestten çıkarılan tek bir bağımlılık kaydı."""

    name: str
    version: str
    source: str
    source_label: str
    ecosystem: str
    section: str
    line: int | None = None
    risk: str = "clean"
    risk_label: str = "Temiz"
    risk_codes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ScriptPreview:
    """package.json yaşam döngüsü kancası önizlemesi."""

    hook: str
    command: str
    suspicious: bool
    indicators: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ScoreContribution:
    """Risk skoruna katkı veren kural özeti."""

    code: str
    title: str
    severity: str
    count: int
    points: float

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ScanReport:
    """Bir manifest taramasının tam ve deterministik sonucu."""

    tool: str
    version: str
    filename: str
    manifest_type: str
    manifest_label: str
    ecosystem: str
    risk_score: int
    risk_level: str
    risk_label: str
    decision: str
    decision_label: str
    summary: str
    severity_counts: dict[str, int]
    findings: list[Finding] = field(default_factory=list)
    dependencies: list[Dependency] = field(default_factory=list)
    scripts: list[ScriptPreview] = field(default_factory=list)
    score_breakdown: list[ScoreContribution] = field(default_factory=list)
    parse_errors: list[str] = field(default_factory=list)
    total_dependencies: int = 0
    total_findings: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class SampleInfo:
    """Whitelist'teki sentetik örnek bilgisi."""

    name: str
    title: str
    description: str
    manifest_type: str
    ecosystem: str
    size_bytes: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


# ---------------------------------------------------------------------------
# v1.0 içi geliştirmeler: manifest karşılaştırma (diff), paket kontrolü (check)
# ---------------------------------------------------------------------------


@dataclass
class DiffPackage:
    """İki manifest arasında eklenen, kaldırılan veya sürümü değişen paket."""

    name: str
    version: str
    old_version: str | None = None
    risk: str = "clean"
    risk_label: str = "Temiz"
    risk_codes: list[str] = field(default_factory=list)
    source: str = "registry"
    source_label: str = "Kayıt defteri"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ReportDiff:
    """İki tarama raporunun deterministik karşılaştırma sonucu."""

    tool: str
    version: str
    old_filename: str
    new_filename: str
    old_manifest_label: str
    new_manifest_label: str
    old_ecosystem: str
    new_ecosystem: str
    old_risk_score: int
    new_risk_score: int
    score_delta: int
    old_risk_level: str
    new_risk_level: str
    old_risk_label: str
    new_risk_label: str
    old_decision: str
    new_decision: str
    old_decision_label: str
    new_decision_label: str
    decision_changed: bool
    added: list[DiffPackage] = field(default_factory=list)
    removed: list[DiffPackage] = field(default_factory=list)
    changed: list[DiffPackage] = field(default_factory=list)
    new_findings: list[Finding] = field(default_factory=list)
    unchanged_count: int = 0
    summary: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class PackageCheck:
    """Tekil paket adı için çevrimdışı, dry-run kontrol sonucu."""

    package: str
    ecosystem: str
    risk_score: int
    risk_level: str
    risk_label: str
    decision: str
    decision_label: str
    safe_to_install: bool
    typosquatting: bool
    typosquatting_distance: int | None
    suggested_package: str | None
    suggested_command: str | None
    install_command: str | None
    blocked: bool
    allowlisted: bool
    summary: str
    findings: list[Finding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ExportFile:
    """Arayüzün indirebileceği hazır rapor dosyası (içerik bellekte üretilir)."""

    format: str
    filename: str
    media_type: str
    content: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
