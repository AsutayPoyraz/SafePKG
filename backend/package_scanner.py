"""SafePKG çekirdek tarayıcısı.

Tamamen çevrimdışı ve durumsuzdur: hiçbir ağ çağrısı yapmaz, hiçbir paket
kurmaz, hiçbir script çalıştırmaz ve hiçbir dosyayı diske yazmaz. Girdi
yalnızca bellekteki manifest metnidir.

Yalnızca Python standart kütüphanesi kullanılır.
"""

from __future__ import annotations

import json
import re
import tomllib
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Iterable

from .schemas import (
    CATEGORY_LABELS_TR,
    DECISION_LABELS_TR,
    MANIFEST_LABELS_TR,
    REPEAT_FACTOR,
    RISK_LABELS_TR,
    SEVERITIES,
    SEVERITY_LABELS_TR,
    SEVERITY_RANK,
    SEVERITY_WEIGHTS,
    SOURCE_LABELS_TR,
    THRESHOLD_CRITICAL,
    THRESHOLD_HIGH,
    THRESHOLD_MEDIUM,
    TOOL_NAME,
    TOOL_VERSION,
    Dependency,
    Finding,
    ScanReport,
    ScoreContribution,
    ScriptPreview,
    PackageCheck,
)
from .rules import RuleSet, parse_rules

MAX_MANIFEST_BYTES = 10 * 1024 * 1024
MAX_EVIDENCE_LENGTH = 500
MAX_SCRIPT_LENGTH = 4000


class ScanError(Exception):
    """Tarama hatalarının taban sınıfı."""


class UnsupportedManifestError(ScanError):
    """Dosya adı ve içerikten manifest türü belirlenemediğinde fırlatılır."""


class ManifestTooLargeError(ScanError):
    """Manifest 10 MB sınırını aştığında fırlatılır."""


class InvalidPackageNameError(ScanError):
    """`safepkg check` için geçersiz paket adı verildiğinde fırlatılır."""


# ---------------------------------------------------------------------------
# Popüler paket listeleri (typosquatting karşılaştırması için sabit veri)
# ---------------------------------------------------------------------------

POPULAR_PYPI: tuple[str, ...] = (
    "aiohttp", "alembic", "anthropic", "apscheduler", "asyncpg", "attrs",
    "bcrypt", "beautifulsoup4", "black", "boto3", "botocore", "build",
    "celery", "certifi", "chardet", "click", "colorama", "coverage",
    "cryptography", "django", "djangorestframework", "fastapi", "flake8",
    "flask", "flask-cors", "gensim", "gradio", "grpcio", "gunicorn",
    "httpx", "idna", "ipython", "isort", "jinja2", "kafka-python", "loguru",
    "lxml", "marshmallow", "matplotlib", "mypy", "networkx", "nltk",
    "notebook", "nox", "numpy", "openai", "opencv-python", "packaging",
    "pandas", "paramiko", "passlib", "pillow", "pip", "pipenv", "plotly",
    "poetry", "protobuf", "psutil", "psycopg2-binary", "pyjwt", "pymongo",
    "pytest", "python-dateutil", "python-dotenv", "pyyaml", "redis",
    "requests", "rich", "ruff", "scikit-image", "scikit-learn", "scipy",
    "scrapy", "seaborn", "selenium", "setuptools", "six", "spacy",
    "sqlalchemy", "starlette", "statsmodels", "streamlit", "sympy",
    "tensorflow", "tomli", "tornado", "tqdm", "transformers", "twine",
    "typer", "tzdata", "urllib3", "uvicorn", "virtualenv", "werkzeug",
    "wheel", "xgboost", "zope-interface",
)

POPULAR_NPM: tuple[str, ...] = (
    "ajv", "angular", "autoprefixer", "axios", "babel", "bcryptjs",
    "body-parser", "bootstrap", "chai", "chalk", "chart.js", "cheerio",
    "classnames", "clsx", "commander", "cookie-parser", "core-js", "cors",
    "cypress", "d3", "dayjs", "debug", "dotenv", "esbuild", "eslint",
    "express", "fs-extra", "glob", "globby", "helmet", "immer", "ioredis",
    "is-odd", "jest", "jimp", "joi", "jquery", "jsonwebtoken", "knex",
    "langchain", "left-pad", "lodash", "minimist", "mocha", "moment",
    "mongoose", "morgan", "multer", "mysql2", "next", "nodemailer",
    "nodemon", "npm", "openai", "parcel", "passport", "pg", "playwright",
    "postcss", "prettier", "prisma", "puppeteer", "ramda", "react",
    "react-dom", "react-redux", "react-router", "react-router-dom", "redis",
    "redux", "rimraf", "rollup", "rxjs", "sass", "semver", "sequelize",
    "sharp", "socket.io", "stripe", "tailwindcss", "three", "ts-node",
    "tslib", "tsx", "typescript", "underscore", "uuid", "vite", "vitest",
    "vue", "webpack", "ws", "yargs", "yup", "zod",
    # Yaygın kapsamlı (scoped) paketler
    "@angular/cli", "@angular/common", "@angular/core", "@babel/core",
    "@babel/cli", "@babel/preset-env", "@types/express", "@types/jest",
    "@types/node", "@types/react", "@types/react-dom", "@vitejs/plugin-react",
    "@vue/cli",
)

# Popüler bir pakete tek harf uzaklıkta olan fakat meşru kabul edilen adlar.
BENIGN_NEAR_NAMES_PYPI = frozenset({"request"})
BENIGN_NEAR_NAMES_NPM = frozenset({"preact", "socketio", "reactjs"})

_POPULAR_INDEX: dict[str, tuple[tuple[str, str], ...]] = {}


def _normalize_popular(name: str) -> str:
    return name.strip().lower().replace("_", "-")


for _ecosystem, _names in (("pypi", POPULAR_PYPI), ("npm", POPULAR_NPM)):
    _POPULAR_INDEX[_ecosystem] = tuple(
        sorted({(_normalize_popular(n), n) for n in _names})
    )


def _canonical_name(name: str) -> str:
    """Paket adını karşılaştırma için normalize eder (-/_ eşdeğer, küçük harf)."""
    return name.strip().lower().replace("_", "-")


def _leet_name(name: str) -> str:
    """0/o ve 1/l görsel benzerliklerini tek forma indirger."""
    return (
        name.replace("0", "o")
        .replace("1", "l")
        .replace("|", "l")
    )


def damerau_levenshtein(a: str, b: str, max_distance: int = 3) -> int:
    """Optimal string alignment (Damerau-Levenshtein) mesafesi.

    Komşu iki karakterin yer değiştirmesi tek düzenleme sayılır; böylece
    ``reqeusts`` -> ``requests`` mesafesi 1 olur. Hesaplama ``max_distance``
    üstüne çıkınca erken durur.
    """
    if a == b:
        return 0
    if abs(len(a) - len(b)) > max_distance:
        return max_distance + 1
    if not a:
        return len(b)
    if not b:
        return len(a)

    previous_previous: list[int] | None = None
    previous = list(range(len(b) + 1))

    for i, char_a in enumerate(a, start=1):
        current = [i] + [0] * len(b)
        row_min = current[0]
        for j, char_b in enumerate(b, start=1):
            cost = 0 if char_a == char_b else 1
            value = min(
                previous[j] + 1,          # silme
                current[j - 1] + 1,       # ekleme
                previous[j - 1] + cost,   # değiştirme
            )
            if (
                previous_previous is not None
                and i > 1
                and j > 1
                and char_a == b[j - 2]
                and a[i - 2] == char_b
            ):
                value = min(value, previous_previous[j - 2] + 1)
            current[j] = value
            if value < row_min:
                row_min = value
        if row_min > max_distance:
            return max_distance + 1
        previous_previous, previous = previous, current

    return previous[-1]


def detect_typosquatting(name: str, ecosystem: str) -> tuple[str, int, bool] | None:
    """Popüler bir pakete benzeyen adı döndürür: (hedef, mesafe, leet_mi)."""
    if ecosystem not in _POPULAR_INDEX:
        return None
    canonical = _canonical_name(name)
    if not canonical:
        return None
    leet = _leet_name(canonical)
    benign = BENIGN_NEAR_NAMES_PYPI if ecosystem == "pypi" else BENIGN_NEAR_NAMES_NPM
    if canonical in benign:
        return None

    best: tuple[int, int, str, bool] | None = None  # (mesafe, uzunluk, hedef, leet)
    for popular_canonical, popular_original in _POPULAR_INDEX[ecosystem]:
        if canonical == popular_canonical:
            # -/_ eşdeğerliği (ör. flask_cors == flask-cors) ve doğru yazılmış
            # popüler adlar meşrudur; taklit yalnızca ham ad farklıysa söz konusudur.
            return None

        popular_leet = _leet_name(popular_canonical)
        leet_exact = leet == popular_leet and canonical != popular_canonical

        raw_distance = damerau_levenshtein(canonical, popular_canonical, 2)
        leet_distance = damerau_levenshtein(leet, popular_leet, 2)
        distance = 0 if leet_exact else min(raw_distance, leet_distance)

        length = len(popular_canonical)
        limit = 1 if length >= 4 else 0
        if length >= 8:
            limit = 2
        if distance > limit:
            continue
        candidate = (distance, length, popular_original, leet_exact or leet_distance < raw_distance)
        if best is None or candidate[:2] < best[:2] or (
            candidate[:2] == best[:2] and candidate[2] < best[2]
        ):
            best = candidate

    if best is None:
        return None
    return best[2], best[0], best[3]


# ---------------------------------------------------------------------------
# Bulgu ve bağımlılık toplama bağlamı
# ---------------------------------------------------------------------------

@dataclass
class _RawFinding:
    code: str
    title: str
    severity: str
    category: str
    message: str
    line: int | None = None
    package: str | None = None
    evidence: str | None = None
    recommendation: str | None = None


@dataclass
class _Context:
    filename: str
    ecosystem: str = "unknown"
    findings: list[_RawFinding] = field(default_factory=list)
    dependencies: list[Dependency] = field(default_factory=list)
    scripts: list[ScriptPreview] = field(default_factory=list)
    parse_errors: list[str] = field(default_factory=list)
    seen_typo_names: set[str] = field(default_factory=set)
    rules: RuleSet = field(default_factory=RuleSet)

    def add_finding(
        self,
        code: str,
        title: str,
        severity: str,
        category: str,
        message: str,
        *,
        line: int | None = None,
        package: str | None = None,
        evidence: str | None = None,
        recommendation: str | None = None,
    ) -> None:
        self.findings.append(
            _RawFinding(
                code=code,
                title=title,
                severity=severity,
                category=category,
                message=message,
                line=line,
                package=package,
                evidence=_shorten(evidence, MAX_EVIDENCE_LENGTH) if evidence else None,
                recommendation=recommendation,
            )
        )

    def add_dependency(self, dependency: Dependency) -> Dependency:
        self.dependencies.append(dependency)
        return dependency

    def mark_dependency(
        self,
        package: str | None,
        *,
        line: int | None = None,
        section: str | None = None,
        risk: str,
        code: str,
        target: Dependency | None = None,
    ) -> None:
        """Bir bulguyu ilgili bağımlılık satırlarına risk etiketi olarak işler.

        ``target`` verilmişse yalnızca o bağımlılık kaydı işaretlenir; aynı ad ve
        bölümde birden fazla kayıt (ör. Poetry çoklu sürüm kısıtları) varsa bu
        sayede bulgu diğer kayıtlara yayılmaz.
        """
        if target is not None:
            if _risk_rank(risk) < _risk_rank(target.risk):
                target.risk = risk
                target.risk_label = SEVERITY_LABELS_TR[risk]
            if code not in target.risk_codes:
                target.risk_codes.append(code)
            return
        if not package:
            return
        package_key = package.lower()
        matched = False
        for dep in self.dependencies:
            if dep.name.lower() != package_key:
                continue
            if line is not None and dep.line != line:
                continue
            if line is None and section is not None and dep.section != section:
                continue
            matched = True
            if _risk_rank(risk) < _risk_rank(dep.risk):
                dep.risk = risk
                dep.risk_label = SEVERITY_LABELS_TR[risk]
            if code not in dep.risk_codes:
                dep.risk_codes.append(code)
        if not matched and line is None and section is None:
            for dep in self.dependencies:
                if dep.name.lower() == package_key and code not in dep.risk_codes:
                    if _risk_rank(risk) < _risk_rank(dep.risk):
                        dep.risk = risk
                        dep.risk_label = SEVERITY_LABELS_TR[risk]
                    dep.risk_codes.append(code)


def _risk_rank(risk: str) -> int:
    """Bağımlılık risk etiketi sıralaması; 'clean' en düşük önceliklidir."""
    if risk == "clean":
        return 99
    return SEVERITY_RANK.get(risk, 99)


def _shorten(text: str | None, limit: int) -> str:
    if text is None:
        return ""
    clean = str(text).replace("\r", " ").replace("\n", " ")
    if len(clean) <= limit:
        return clean
    return clean[: max(0, limit - 1)] + "…"


def _safe_text(value: Any, limit: int = 200) -> str:
    return _shorten(str(value), limit)


# ---------------------------------------------------------------------------
# URL, sürüm ve isim yardımcıları
# ---------------------------------------------------------------------------

_VCS_PREFIXES = ("git+", "hg+", "svn+", "bzr+")
_GIT_SHORTHAND_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:#.*)?$")
# Not: .whl bir tekerlek (wheel) dağıtımıdır; kaynak arşivi sayılmaz ve
# URL_DEPENDENCY olarak sınıflandırılır.
_ARCHIVE_SUFFIXES = (".zip", ".tar.gz", ".tgz", ".tar.bz2", ".tar.xz", ".tar")
_RAW_IPV4_RE = re.compile(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$")
_SCP_GIT_RE = re.compile(r"^[^@\s]+@([^:\s]+):")
_VERSION_CHARS = r"[A-Za-z0-9][A-Za-z0-9._+!-]*"
_EXACT_PIP_RE = re.compile(rf"^===?\s*({_VERSION_CHARS}(?:\s*,\s*===?\s*{_VERSION_CHARS})*)$")
_WILDCARD_RE = re.compile(r"(?:^|[.\s])(?:\*|x|X)(?:$|[.\s])")


def _is_raw_ip(host: str | None) -> bool:
    if not host:
        return False
    host = host.strip("[]")
    match = _RAW_IPV4_RE.match(host)
    if match and all(0 <= int(part) <= 255 for part in match.groups()):
        return True
    return ":" in host and all(ch in "0123456789abcdefABCDEF:." for ch in host)


def _redact_url(url: str) -> str:
    """Kimlik bilgilerini ve sorgu değerlerini rapordan gizler."""
    candidate = url.strip()
    # Kimlik bilgisi veya sorgu dizesi yoksa ham referansı bozmadan koru
    # (file:../x, github:user/repo gibi kısa biçimler urlunsplit ile değişmesin).
    if "@" not in candidate and "?" not in candidate:
        return _shorten(candidate, 300)
    try:
        parts = urllib.parse.urlsplit(candidate)
    except ValueError:
        return _shorten(candidate, 200)
    if not parts.scheme and not parts.netloc:
        return _shorten(candidate, 200)
    netloc = parts.netloc
    if "@" in netloc:
        netloc = "***@" + netloc.rsplit("@", 1)[1]
    query = parts.query
    if query:
        pairs = urllib.parse.parse_qsl(query, keep_blank_values=True)
        query = "&".join(f"{k}=***" for k, _ in pairs) if pairs else "***"
    redacted = urllib.parse.urlunsplit((parts.scheme, netloc, parts.path, query, parts.fragment))
    return _shorten(redacted, 300)


def _url_host(raw: str) -> str | None:
    candidate = raw.strip()
    for prefix in _VCS_PREFIXES:
        if candidate.lower().startswith(prefix):
            candidate = candidate[len(prefix):]
            break
    scp = _SCP_GIT_RE.match(candidate)
    if scp:
        return scp.group(1)
    try:
        parts = urllib.parse.urlsplit(candidate)
        return parts.hostname
    except ValueError:
        return None


def _is_ip_url(raw: str) -> bool:
    return _is_raw_ip(_url_host(raw))


def _is_archive_reference(raw: str) -> bool:
    path = raw.split("#", 1)[0].split("?", 1)[0].lower()
    return path.endswith(_ARCHIVE_SUFFIXES)


def _looks_like_direct_source(value: str) -> bool:
    lower = value.strip().lower()
    if not lower:
        return False
    if lower.startswith(
        ("git+", "hg+", "svn+", "bzr+", "git://", "http://", "https://", "file:",
         "link:", "portal:", "workspace:", "github:", "gitlab:", "bitbucket:")
    ):
        return True
    if lower.startswith(("./", "../", "/", "~/", ".\\", "..\\")):
        return True
    if re.match(r"^[a-z]:[\\/]", lower):
        return True
    if _SCP_GIT_RE.match(value.strip()):
        return True
    if _GIT_SHORTHAND_RE.match(value.strip()):
        return True
    return False


def _source_for_reference(raw: str) -> str:
    lower = raw.strip().lower()
    if lower.startswith(("file:", "link:", "portal:", "workspace:")):
        return "file"
    if lower.startswith(("./", "../", "/", "~/", ".\\", "..\\")) or re.match(r"^[a-z]:[\\/]", lower):
        return "file"
    if lower.startswith(("git+", "git://", "github:", "gitlab:", "bitbucket:")):
        return "git"
    if _SCP_GIT_RE.match(raw.strip()) or _GIT_SHORTHAND_RE.match(raw.strip()):
        return "git"
    if lower.startswith(("http://", "https://")):
        return "url"
    return "unknown"


def _source_finding(raw: str) -> tuple[str, str, str, str, str]:
    """Doğrudan bağımlılık kaynağı için (kod, başlık, şiddet, mesaj, öneri)."""
    lower = raw.strip().lower()
    display = _redact_url(raw.strip())
    is_git = lower.startswith(("git+", "git://", "github:", "gitlab:", "bitbucket:")) or bool(
        _SCP_GIT_RE.match(raw.strip()) or _GIT_SHORTHAND_RE.match(raw.strip())
    )
    is_file = lower.startswith(("file:", "link:", "portal:", "workspace:")) or lower.startswith(
        ("./", "../", "/", "~/", ".\\", "..\\")
    ) or bool(re.match(r"^[a-z]:[\\/]", lower))

    if _is_ip_url(raw):
        return (
            "RAW_IP_DEPENDENCY",
            "Ham IP adresli bağımlılık",
            "high",
            f"Bağımlılık doğrudan bir IP adresinden çekiliyor: {display}. Kaynak kimliği doğrulanamaz ve TLS sertifika doğrulaması güvenilir değildir.",
            "Bağımlılığı alan adına sahip, HTTPS kullanan resmî bir kaynaktan veya sürüm arşivinden alın.",
        )
    if lower.startswith(("http://", "git://")) or (is_git and "http://" in lower):
        return (
            "INSECURE_DEPENDENCY_URL",
            "Şifresiz HTTP bağımlılığı",
            "high",
            f"Bağımlılık şifresiz bir protokolle (HTTP/Git) indiriliyor: {display}. Aktarım sırasında kurcalanabilir.",
            "HTTPS veya SSH tabanlı, bütünlüğü doğrulanan bir kaynak kullanın.",
        )
    if is_file:
        return (
            "FILE_DEPENDENCY",
            "Yerel dosya bağımlılığı",
            "medium",
            f"Bağımlılık yerel dosya sistemine veya çalışma alanına işaret ediyor: {display}. Kaynak, taranan makineden farklı olabilir.",
            "Üretim ortamında sürümü sabitlenmiş kayıt defteri paketleri kullanın.",
        )
    if is_git:
        return (
            "GIT_DEPENDENCY",
            "Doğrudan Git bağımlılığı",
            "medium",
            f"Bağımlılık bir Git deposundan doğrudan çekiliyor: {display}. Dal veya etiket sonradan değiştirilebilir.",
            "Mümkünse sürümü sabitlenmiş kayıt defteri paketini tercih edin; aksi halde değişmez bir commit SHA'sına sabitleyin.",
        )
    if _is_archive_reference(raw):
        return (
            "ARCHIVE_DEPENDENCY",
            "Arşiv URL'siyle bağımlılık",
            "medium",
            f"Bağımlılık bir arşiv dosyasından indiriliyor: {display}. Arşiv içeriği kayıt defteri kurallarıyla denetlenmez.",
            "Paketi güvenilir bir kayıt defterinden sürüm sabitleyerek yükleyin.",
        )
    return (
        "URL_DEPENDENCY",
        "Doğrudan URL bağımlılığı",
        "medium",
        f"Bağımlılık bir URL'den doğrudan çekiliyor: {display}. Kaynak ve bütünlük kayıt defteri tarafından doğrulanmaz.",
        "Sürümü sabitlenmiş kayıt defteri paketini tercih edin veya hash doğrulaması ekleyin.",
    )


def _name_from_url(raw: str) -> str:
    egg = re.search(r"[#&]egg=([^&]+)", raw)
    if egg:
        name = urllib.parse.unquote(egg.group(1)).split("[", 1)[0].strip()
        if name:
            return name
    try:
        parts = urllib.parse.urlsplit(re.sub(r"^(?:git|hg|svn|bzr)\+", "", raw))
        path = parts.path.rstrip("/")
    except ValueError:
        path = raw.rstrip("/")
    segment = path.rsplit("/", 1)[-1]
    lower = segment.lower()
    for suffix in (".tar.gz", ".tar.bz2", ".tar.xz", ".tgz", ".zip", ".whl", ".tar", ".git"):
        if lower.endswith(suffix):
            segment = segment[: -len(suffix)]
            lower = lower[: -len(suffix)]
            break
    segment = re.sub(r"[-_]v?\d.*$", "", segment).strip("-_.")
    if segment:
        return segment
    host = _url_host(raw)
    return host or "bilinmeyen"


def _describe_typosquatting(name: str, target: str, distance: int, leet: bool) -> str:
    if leet and distance == 0:
        return (
            f"'{name}' paketi, popüler '{target}' paketinin karakter benzerlikleriyle "
            "(0/o, 1/l) yazılmış taklidi gibi görünüyor."
        )
    return (
        f"'{name}' paketi, popüler '{target}' paketine çok benziyor "
        f"(düzenleme mesafesi: {distance}). Bu bir typosquatting (isim taklidi) olabilir."
    )


def _flag_typosquatting(
    ctx: _Context,
    name: str,
    line: int | None,
    section: str,
    *,
    dep_target: Dependency | None = None,
) -> None:
    if ctx.ecosystem not in ("pypi", "npm"):
        return
    # İzinli liste (allowed_packages): bu paket için typosquatting uyarısı üretilmez.
    if ctx.rules.is_allowed(name):
        return
    result = detect_typosquatting(name, ctx.ecosystem)
    if result is None:
        return
    target, distance, leet = result
    seen_key = f"{_canonical_name(name)}->{_canonical_name(target)}"
    if seen_key not in ctx.seen_typo_names:
        ctx.seen_typo_names.add(seen_key)
        ctx.add_finding(
            "TYPOSQUATTING",
            "Olası typosquatting",
            "high",
            "typosquatting",
            _describe_typosquatting(name, target, distance, leet),
            line=line,
            package=name,
            evidence=f"{name} ≈ {target}",
            recommendation=(
                f"Paket adını doğrulayın. Muhtemelen kastettiğiniz paket '{target}' olabilir; "
                "yazım hatası yoksa bu paketi kullanmadan önce kaynağını inceleyin."
            ),
        )
    ctx.mark_dependency(
        name, line=line, section=section, risk="high", code="TYPOSQUATTING", target=dep_target
    )


def _version_reason(version: str, ecosystem: str) -> str | None:
    """Sürüm belirtimi sabitlenmemişse Türkçe gerekçe, değilse None döndürür."""
    spec = version.strip()
    lower = spec.lower()

    if not spec:
        return "sürüm belirtilmemiş"
    if lower in ("latest", "next", "beta", "alpha", "canary", "*", "x"):
        return f"'{spec}' sabit bir sürüm belirtmiyor"
    if re.fullmatch(r"[a-z][a-z0-9._-]*", lower) and not re.search(r"\d", lower):
        return f"'{spec}' bir dağıtım etiketi (tag); sabit sürüm değil"

    if ecosystem == "pypi":
        cleaned = spec.strip()
        if cleaned.startswith("(") and cleaned.endswith(")"):
            cleaned = cleaned[1:-1].strip()
        if _EXACT_PIP_RE.match(cleaned) and "*" not in cleaned:
            return None
        if re.search(r"(?:===?|!=|>=|<=|~=|>|<|\^)\s*[^\s,]*\*", cleaned) or re.search(r"\.\*", cleaned):
            return f"joker karakter içeren sürüm aralığı ({spec})"
        if "^0.0.0" in cleaned.replace(" ", ""):
            return f"aşırı geniş sürüm aralığı ({spec})"
        if cleaned.startswith((">=", ">", "~=")) or "," in cleaned:
            return f"sabitlenmemiş sürüm aralığı ({spec})"
        if cleaned.startswith(("^", "~")):
            return f"sabitlenmemiş sürüm aralığı ({spec})"
        if re.search(r"\s", cleaned):
            return f"sabitlenmemiş sürüm aralığı ({spec})"
        return f"sabitlenmemiş sürüm belirtimi ({spec})"

    # npm / Poetry tarzı semver
    alternatives = [part.strip() for part in spec.split("||")]
    for alt in alternatives:
        alt_lower = alt.lower()
        if not alt:
            return "boş sürüm aralığı"
        if "*" in alt or re.search(r"(^|\.)[xX]($|\.)", alt) or re.search(r"\.x\b", alt_lower):
            return f"joker karakter içeren sürüm aralığı ({spec})"
        compact = alt_lower.replace(" ", "")
        if compact.startswith("^0.0.0") or compact.startswith("^0.0") or compact == "^0":
            return f"aşırı geniş sürüm aralığı ({spec})"
        if re.match(r"^(>=|>)", alt):
            if "<" not in alt and "≤" not in alt:
                return f"üst sınırı olmayan sürüm aralığı ({spec})"
        if re.fullmatch(r"[a-z][a-z0-9._-]*", alt_lower) and not re.search(r"\d", alt_lower):
            return f"'{alt}' bir dağıtım etiketi (tag); sabit sürüm değil"
        if alt_lower in ("", "x", "x.x", "x.x.x"):
            return f"joker sürüm aralığı ({spec})"
    return None


def _flag_unpinned(
    ctx: _Context,
    name: str,
    version: str,
    line: int | None,
    section: str,
    *,
    version_style: str | None = None,
    target: Dependency | None = None,
) -> None:
    # İzinli liste (allowed_packages): sabitlenmemiş sürüm uyarısı bastırılır.
    if ctx.rules.is_allowed(name):
        return
    reason = _version_reason(version, version_style or ctx.ecosystem)
    if reason is None:
        return
    ctx.add_finding(
        "UNPINNED_VERSION",
        "Sabitlenmemiş sürüm",
        "medium",
        "version_pinning",
        f"'{name}' bağımlılığı için {reason}. Kurulumlar arasında farklı sürümler çekilebilir.",
        line=line,
        package=name,
        evidence=f"{name}: {version if version.strip() else '(boş)'}",
        recommendation=(
            "Sürümü kesin bir değere sabitleyin (ör. PyPI için '==1.2.3', npm için '1.2.3') "
            "ve kilit dosyasını sürüm kontrolünde tutun."
        ),
    )
    ctx.mark_dependency(name, line=line, section=section, risk="medium", code="UNPINNED_VERSION", target=target)


def _register_direct_dependency(
    ctx: _Context,
    name: str,
    reference: str,
    line: int | None,
    section: str,
    *,
    editable: bool = False,
) -> None:
    code, title, severity, message, recommendation = _source_finding(reference)
    source = _source_for_reference(reference)
    display_reference = _redact_url(reference.strip())
    dep = ctx.add_dependency(
        Dependency(
            name=name,
            version=_shorten(display_reference, 120),
            source=source,
            source_label=SOURCE_LABELS_TR.get(source, source),
            ecosystem=ctx.ecosystem,
            section=section,
            line=line,
        )
    )
    ctx.add_finding(
        code,
        title,
        severity,
        "dependency_source",
        message,
        line=line,
        package=name,
        evidence=display_reference,
        recommendation=recommendation,
    )
    ctx.mark_dependency(name, line=line, section=section, risk=severity, code=code, target=dep)
    if editable:
        ctx.add_finding(
            "EDITABLE_DEPENDENCY",
            "Düzenlenebilir (editable) bağımlılık",
            "low",
            "dependency_source",
            f"'{name}' bağımlılığı editable modda kuruluyor. Kaynak kodu kurulum sırasında değişebilir ve üretim ortamına uygun değildir.",
            line=line,
            package=name,
            evidence=f"-e {display_reference}",
            recommendation="Editable kurulumu yalnızca yerel geliştirmede kullanın; dağıtımda sabitlenmiş paket tercih edin.",
        )
        ctx.mark_dependency(name, line=line, section=section, risk="low", code="EDITABLE_DEPENDENCY", target=dep)
    _flag_typosquatting(ctx, name, line, section, dep_target=dep)


# ---------------------------------------------------------------------------
# requirements.txt / PEP 508 ayrıştırma
# ---------------------------------------------------------------------------

_PEP508_NAME_RE = re.compile(
    r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[([^\]]*)\])?\s*(.*)$", re.DOTALL
)
_PEP508_DIRECT_RE = re.compile(
    r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[([^\]]*)\])?\s*@\s*(\S+)\s*$", re.DOTALL
)
_INDEX_OPTION_RE = re.compile(
    r"^--(index-url|extra-index-url|trusted-host)(?:=|\s+)(.+)$", re.IGNORECASE
)
_SHORT_INDEX_RE = re.compile(r"^-i(?:\s+|=)?(\S+)$")
_INCLUDE_OPTION_RE = re.compile(r"^(?:-r|--requirement|-c|--constraint)(?:=|\s+)(\S+.*)$")
_EDITABLE_RE = re.compile(r"^(?:-e|--editable)(?:=|\s+)(.+)$")


def _logical_lines(text: str) -> list[tuple[int, str]]:
    """Satır devamlarını (ters bölü) birleştirir ve başlangıç satırını korur."""
    result: list[tuple[int, str]] = []
    buffer = ""
    start: int | None = None
    for number, raw in enumerate(text.splitlines(), start=1):
        if start is None:
            start = number
        stripped_right = raw.rstrip()
        if stripped_right.endswith("\\"):
            buffer += stripped_right[:-1] + " "
            continue
        buffer += raw
        result.append((start, buffer.strip()))
        buffer = ""
        start = None
    if start is not None and buffer.strip():
        result.append((start, buffer.strip()))
    return result


def _strip_comment(line: str) -> str:
    return re.sub(r"(^|\s)#.*$", "", line).strip()


def _split_marker(line: str) -> str:
    """Ortam işaretleyicisini (; python_version...) güvenli biçimde ayırır."""
    if "://" in line:
        # URL içindeki noktalı virgülleri bölmemek için yalnızca boşlukla
        # ayrılmış işaretleyiciyi dikkate al.
        return re.split(r"\s+;\s*", line, maxsplit=1)[0].strip()
    return line.split(";", 1)[0].strip()


def _normalize_requirement_spec(spec: str) -> str:
    spec = spec.strip()
    if spec.startswith("(") and spec.endswith(")"):
        spec = spec[1:-1].strip()
    spec = re.split(r"\s+--", spec, maxsplit=1)[0].strip()
    return spec


def _parse_pep508(ctx: _Context, text: str, line: int | None, section: str, *, editable: bool = False) -> None:
    raw = _split_marker(_strip_comment(text))
    if not raw:
        return

    direct = _PEP508_DIRECT_RE.match(raw)
    if direct:
        name, _extras, reference = direct.groups()
        _register_direct_dependency(ctx, name, reference.strip(), line, section, editable=editable)
        return

    # URL / yol ile başlayan isimsiz doğrudan bağımlılıklar
    if (raw in (".", "..") or _looks_like_direct_source(raw)) and not re.match(
        r"^[A-Za-z0-9][A-Za-z0-9._-]*\s*(?:\[[^\]]*\])?\s*(?:$|[<>=!~^])", raw
    ):
        reference = raw.split(" ", 1)[0]
        name = _name_from_url(reference)
        _register_direct_dependency(ctx, name, reference, line, section, editable=editable)
        return

    # PEP 508: ad[extras] [specifier]
    name_match = _PEP508_NAME_RE.match(raw)
    if not name_match:
        ctx.add_finding(
            "INVALID_REQUIREMENT",
            "Ayrıştırılamayan gereksinim satırı",
            "low",
            "manifest",
            "Bu satır geçerli bir PEP 508 gereksinimine benzemiyor ve bağımlılık olarak değerlendirilemedi.",
            line=line,
            evidence=raw,
            recommendation="Satırı 'paket==sürüm' veya 'paket @ https://...' biçiminde düzeltin.",
        )
        return

    name, _extras, rest = name_match.groups()
    rest = rest.strip()
    if rest.startswith("@"):
        reference = rest[1:].strip().split(" ", 1)[0]
        if reference:
            _register_direct_dependency(ctx, name, reference, line, section, editable=editable)
            return

    spec = _normalize_requirement_spec(rest)
    if _looks_like_direct_source(spec):
        _register_direct_dependency(ctx, name, spec.split(" ", 1)[0], line, section, editable=editable)
        return

    dep = ctx.add_dependency(
        Dependency(
            name=name,
            version=spec if spec else "belirtilmemiş",
            source="registry",
            source_label=SOURCE_LABELS_TR["registry"],
            ecosystem=ctx.ecosystem,
            section=section,
            line=line,
        )
    )
    _flag_typosquatting(ctx, name, line, section, dep_target=dep)
    _flag_unpinned(ctx, name, spec, line, section, target=dep)


def _scan_requirements(ctx: _Context, text: str) -> None:
    ctx.ecosystem = "pypi"
    for line_no, logical in _logical_lines(text):
        line = _strip_comment(logical)
        if not line:
            continue

        if line.startswith(("-", "--")):
            include = _INCLUDE_OPTION_RE.match(line)
            if include:
                target = include.group(1).strip()
                ctx.add_finding(
                    "REQUIREMENTS_INCLUDE",
                    "Dahil edilen gereksinim dosyası",
                    "medium",
                    "manifest",
                    f"Başka bir gereksinim dosyası içe aktarılıyor: {_redact_url(target)}. SafePKG durumsuz çalıştığı için bu dosyanın içeriği taranmadı.",
                    line=line_no,
                    evidence=line,
                    recommendation="Tüm bağımlılıkları tek manifestte açıkça listeleyin veya dahil edilen dosyayı ayrıca tarayın.",
                )
                continue

            editable = _EDITABLE_RE.match(line)
            if editable:
                _parse_pep508(ctx, editable.group(1).strip(), line_no, "requirements", editable=True)
                continue

            index_match = _INDEX_OPTION_RE.match(line)
            if index_match:
                option, value = index_match.group(1).lower(), index_match.group(2).strip()
                value = value.split()[0]
                display = _redact_url(value)
                if option == "trusted-host":
                    ctx.add_finding(
                        "TRUSTED_HOST",
                        "Güvenilen ana makine (trusted-host)",
                        "medium",
                        "registry_integrity",
                        f"'{display}' ana makinesi için TLS sertifika doğrulaması devre dışı bırakılıyor. Araya girme ve sahte paket riski artar.",
                        line=line_no,
                        evidence=f"--{option} {display}",
                        recommendation="--trusted-host kullanımını kaldırın; ana makinenin geçerli bir TLS sertifikası olmasını sağlayın.",
                    )
                elif option == "extra-index-url":
                    ctx.add_finding(
                        "EXTRA_INDEX_URL",
                        "Ek paket indeksi (--extra-index-url)",
                        "high",
                        "registry_integrity",
                        f"Ek bir paket indeksi tanımlanmış: {display}. Aynı ada sahip sahte paketlerin bu indeksten çekilmesi (dependency confusion) mümkündür.",
                        line=line_no,
                        evidence=f"--extra-index-url {display}",
                        recommendation="Ek indeksi kaldırın veya yalnızca güvendiğiniz özel indeksleri paket adı kapsamıyla (scope) sınırlandırın.",
                    )
                else:
                    insecure_note = " Adres şifresiz HTTP kullanıyor." if value.lower().startswith("http://") else ""
                    ctx.add_finding(
                        "INDEX_URL",
                        "Özel paket indeksi (--index-url)",
                        "high",
                        "registry_integrity",
                        f"Paketler varsayılan PyPI yerine özel bir indeksten çekiliyor: {display}.{insecure_note}",
                        line=line_no,
                        evidence=f"--{option} {display}",
                        recommendation="İndeks adresini ve sahipliğini doğrulayın; mümkünse HTTPS ve bütünlük hash'leri kullanın.",
                    )
                continue

            short_index = _SHORT_INDEX_RE.match(line)
            if short_index:
                value = short_index.group(1)
                display = _redact_url(value)
                ctx.add_finding(
                    "INDEX_URL",
                    "Özel paket indeksi (--index-url)",
                    "high",
                    "registry_integrity",
                    f"Paketler varsayılan PyPI yerine özel bir indeksten çekiliyor: {display}.",
                    line=line_no,
                    evidence=f"-i {display}",
                    recommendation="İndeks adresini ve sahipliğini doğrulayın; mümkünse HTTPS ve bütünlük hash'leri kullanın.",
                )
                continue

            # --hash, --no-index, --find-links, --pre gibi diğer seçenekler
            # güvenlik bulgusu üretmeden atlanır.
            continue

        _parse_pep508(ctx, line, line_no, "requirements")


# ---------------------------------------------------------------------------
# pyproject.toml
# ---------------------------------------------------------------------------

def _scan_pyproject(ctx: _Context, text: str) -> None:
    ctx.ecosystem = "pypi"
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        message = f"pyproject.toml TOML sözdizimi hatası içeriyor: {exc}"
        ctx.parse_errors.append(message)
        ctx.add_finding(
            "MANIFEST_PARSE_ERROR",
            "Bozuk TOML",
            "high",
            "manifest",
            message + " Dosya analiz edilemedi.",
            evidence=_shorten(str(exc), 250),
            recommendation="TOML sözdizimini düzeltin (tırnaklar, köşeli parantezler, virgüller) ve taramayı tekrarlayın.",
        )
        return

    if not isinstance(data, dict):
        _add_structure_error(ctx, "pyproject.toml kökü bir TOML tablosu değil.")
        return

    project = data.get("project")
    if isinstance(project, dict):
        if isinstance(project.get("dynamic"), list) and "dependencies" in project["dynamic"]:
            ctx.add_finding(
                "DYNAMIC_DEPENDENCIES",
                "Dinamik bağımlılıklar",
                "medium",
                "manifest",
                "Bağımlılıklar 'project.dynamic' içinde dinamik olarak tanımlanmış; statik manifestten doğrulanamıyor.",
                evidence="project.dynamic = [..., \"dependencies\", ...]",
                recommendation="Bağımlılıkları statik olarak 'project.dependencies' altında listeleyin.",
            )
        deps = project.get("dependencies")
        if deps is not None:
            _scan_dependency_list(ctx, deps, "project.dependencies", "project.dependencies")
        optional = project.get("optional-dependencies")
        if isinstance(optional, dict):
            for extra_name, extra_deps in sorted(optional.items()):
                _scan_dependency_list(
                    ctx, extra_deps, f"project.optional-dependencies.{extra_name}",
                    f"optional:{extra_name}",
                )
        elif optional is not None:
            _add_entry_error(ctx, "project.optional-dependencies bir tablo olmalıdır.", "project.optional-dependencies")

    groups = data.get("dependency-groups")
    if isinstance(groups, dict):
        for group_name, group_deps in sorted(groups.items()):
            if isinstance(group_deps, list):
                for index, item in enumerate(group_deps):
                    if isinstance(item, str):
                        _parse_pep508(ctx, item, None, f"dependency-groups.{group_name}")
                    elif (
                        isinstance(item, dict)
                        and set(item.keys()) == {"include-group"}
                        and isinstance(item.get("include-group"), str)
                    ):
                        # {include-group = "..."} kayıtları statik olarak çözülemez; atlanır.
                        continue
                    else:
                        _add_entry_error(
                            ctx,
                            f"'dependency-groups.{group_name}' listesindeki {index + 1}. öğe "
                            "geçerli bir bağımlılık metni veya include-group kaydı değil; taranamadı.",
                            _shorten(repr(item), 120),
                        )
            else:
                _add_entry_error(ctx, f"dependency-groups.{group_name} bir liste olmalıdır.", f"dependency-groups.{group_name}")

    tool = data.get("tool")
    poetry = tool.get("poetry") if isinstance(tool, dict) else None
    if isinstance(poetry, dict):
        _scan_poetry_table(ctx, poetry.get("dependencies"), "tool.poetry.dependencies")
        _scan_poetry_table(ctx, poetry.get("dev-dependencies"), "tool.poetry.dev-dependencies")
        poetry_groups = poetry.get("group")
        if isinstance(poetry_groups, dict):
            for group_name, group_body in sorted(poetry_groups.items()):
                if isinstance(group_body, dict):
                    _scan_poetry_table(
                        ctx, group_body.get("dependencies"),
                        f"tool.poetry.group.{group_name}.dependencies",
                    )


def _add_structure_error(ctx: _Context, message: str) -> None:
    ctx.parse_errors.append(message)
    ctx.add_finding(
        "MANIFEST_PARSE_ERROR",
        "Geçersiz manifest yapısı",
        "high",
        "manifest",
        message + " Dosya analiz edilemedi.",
        evidence=_shorten(message, 250),
        recommendation="Manifestin kök yapısını ve alan türlerini belirtime uygun hale getirin.",
    )


def _add_entry_error(ctx: _Context, message: str, evidence: str, line: int | None = None) -> None:
    ctx.add_finding(
        "INVALID_DEPENDENCY_ENTRY",
        "Geçersiz bağımlılık kaydı",
        "medium",
        "manifest",
        message,
        line=line,
        evidence=evidence,
        recommendation="Bağımlılık kaydını beklenen veri türüne (metin veya tablo) dönüştürün.",
    )


def _scan_dependency_list(ctx: _Context, deps: Any, section: str, dep_section: str) -> None:
    if not isinstance(deps, list):
        _add_entry_error(ctx, f"'{section}' bir liste olmalıdır.", section)
        return
    for index, item in enumerate(deps):
        if isinstance(item, str):
            _parse_pep508(ctx, item, None, dep_section)
        else:
            _add_entry_error(
                ctx,
                f"'{section}' listesindeki {index + 1}. öğe metin değil; taranamadı.",
                _shorten(repr(item), 120),
            )


def _scan_poetry_table(ctx: _Context, table: Any, section: str) -> None:
    if table is None:
        return
    if not isinstance(table, dict):
        _add_entry_error(ctx, f"'{section}' bir tablo olmalıdır.", section)
        return
    for raw_name, raw_value in table.items():
        name = str(raw_name)
        if name.lower() == "python":
            continue
        entries = raw_value if isinstance(raw_value, list) else [raw_value]
        for entry in entries:
            version = ""
            reference: str | None = None
            if isinstance(entry, str):
                version = entry.strip()
            elif isinstance(entry, dict):
                version_value = entry.get("version", "")
                version = version_value.strip() if isinstance(version_value, str) else ""
                if isinstance(entry.get("git"), str):
                    git_value = entry["git"].strip()
                    # Poetry'de git = "https://..." biçimi yaygındır; kaynak
                    # denetiminin Git olarak sınıflandırılması için ön ek ekle.
                    reference = git_value if git_value.lower().startswith(("git+", "git://")) else "git+" + git_value
                elif isinstance(entry.get("url"), str):
                    reference = entry["url"].strip()
                elif isinstance(entry.get("path"), str):
                    reference = "file:" + entry["path"].strip()
            else:
                _add_entry_error(ctx, f"'{section}.{name}' geçersiz bir sürüm kaydı içeriyor.", f"{section}.{name}")
                continue
            if reference:
                _register_direct_dependency(ctx, name, reference, None, section)
            else:
                dep = ctx.add_dependency(
                    Dependency(
                        name=name,
                        version=version if version else "belirtilmemiş",
                        source="registry",
                        source_label=SOURCE_LABELS_TR["registry"],
                        ecosystem="pypi",
                        section=section,
                    )
                )
                _flag_typosquatting(ctx, name, None, section, dep_target=dep)
                _flag_unpinned(
                    ctx, name, version, None, section, version_style="npm", target=dep
                )


# ---------------------------------------------------------------------------
# package.json
# ---------------------------------------------------------------------------

_NPM_NAME_RE = re.compile(r"^(?:@[a-z0-9-~][a-z0-9-._~]*/)?[a-z0-9-~][a-z0-9-._~]*$")

_SCRIPT_HOOKS = ("preinstall", "install", "postinstall", "prepare")

_SCRIPT_INDICATOR_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("curl", re.compile(r"\bcurl(?:\.exe)?\b", re.IGNORECASE)),
    ("wget", re.compile(r"\bwget(?:\.exe)?\b", re.IGNORECASE)),
    ("invoke-webrequest", re.compile(r"\bInvoke-WebRequest\b", re.IGNORECASE)),
    ("sh -c", re.compile(r"\b(?:ba|z|da|k)?sh\s+-c\b", re.IGNORECASE)),
    ("cmd /c", re.compile(r"\bcmd(?:\.exe)?\s+/c\b", re.IGNORECASE)),
    ("powershell", re.compile(r"\b(?:powershell|pwsh)(?:\.exe)?\b", re.IGNORECASE)),
    ("base64", re.compile(
        r"(?:base64\s+(?:-d|--decode|-D)\b|FromBase64String\b|atob\s*\(|"
        r"Buffer\.from\s*\([^)]*['\"]base64['\"]|\bbase64\s+-d)",
        re.IGNORECASE,
    )),
    ("eval", re.compile(r"\beval\s*\(|\bnew\s+Function\s*\(", re.IGNORECASE)),
    ("remote-url", re.compile(r"https?://[^\s'\"`]+", re.IGNORECASE)),
)


def _script_indicators(command: str) -> list[str]:
    return [name for name, pattern in _SCRIPT_INDICATOR_PATTERNS if pattern.search(command)]


def _scan_package_json(ctx: _Context, text: str) -> None:
    ctx.ecosystem = "npm"
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        message = f"package.json JSON sözdizimi hatası içeriyor: {exc.msg} (satır {exc.lineno}, sütun {exc.colno})."
        ctx.parse_errors.append(message)
        ctx.add_finding(
            "MANIFEST_PARSE_ERROR",
            "Bozuk JSON",
            "high",
            "manifest",
            message + " Dosya analiz edilemedi.",
            line=exc.lineno,
            evidence=_shorten(exc.doc.splitlines()[exc.lineno - 1] if 0 < exc.lineno <= len(exc.doc.splitlines()) else exc.msg, 200),
            recommendation="JSON sözdizimini düzeltin (tırnaklar, virgüller, süslü parantezler) ve taramayı tekrarlayın.",
        )
        return

    if not isinstance(data, dict):
        _add_structure_error(ctx, "package.json kökü bir JSON nesnesi değil.")
        return

    _scan_npm_scripts(ctx, data.get("scripts"))

    for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        table = data.get(section)
        if table is None:
            continue
        if not isinstance(table, dict):
            _add_entry_error(ctx, f"'{section}' bir nesne olmalıdır.", section)
            continue
        for raw_name, raw_version in table.items():
            name = str(raw_name)
            invalid_name = not _NPM_NAME_RE.match(name.lower())
            if invalid_name:
                ctx.add_finding(
                    "INVALID_PACKAGE_NAME",
                    "Geçersiz npm paket adı",
                    "low",
                    "manifest",
                    f"'{_safe_text(name, 80)}' geçerli bir npm paket adı biçiminde değil.",
                    package=name,
                    evidence=_safe_text(name, 120),
                    recommendation="Paket adını npm adlandırma kurallarına uygun hale getirin.",
                )
            if not isinstance(raw_version, str):
                _add_entry_error(
                    ctx,
                    f"'{section}.{name}' sürüm değeri metin değil; taranamadı.",
                    _shorten(repr(raw_version), 120),
                )
                continue

            spec = raw_version.strip()
            if _looks_like_direct_source(spec):
                _register_direct_dependency(ctx, name, spec, None, section)
                continue

            display_version = spec if spec else "belirtilmemiş"
            ctx.add_dependency(
                Dependency(
                    name=name,
                    version=display_version,
                    source="registry",
                    source_label=SOURCE_LABELS_TR["registry"],
                    ecosystem="npm",
                    section=section,
                )
            )
            if invalid_name:
                ctx.mark_dependency(name, section=section, risk="low", code="INVALID_PACKAGE_NAME")
            _flag_typosquatting(ctx, name, None, section)
            _flag_unpinned(ctx, name, spec, None, section)


def _scan_npm_scripts(ctx: _Context, scripts: Any) -> None:
    if scripts is None:
        return
    if not isinstance(scripts, dict):
        _add_entry_error(ctx, "'scripts' bir nesne olmalıdır.", "scripts")
        return
    for hook in _SCRIPT_HOOKS:
        if hook not in scripts:
            continue
        command = scripts[hook]
        if not isinstance(command, str):
            ctx.add_finding(
                "INVALID_INSTALL_SCRIPT",
                "Geçersiz kurulum script'i",
                "medium",
                "install_script",
                f"'{hook}' kancası metin bir komut içermiyor; güvenliği değerlendirilemedi.",
                evidence=f"scripts.{hook} = {_shorten(repr(command), 120)}",
                recommendation=f"'{hook}' kancasını metin bir komut olarak tanımlayın veya kaldırın.",
            )
            continue
        indicators = _script_indicators(command)
        suspicious = bool(indicators)
        ctx.scripts.append(
            ScriptPreview(
                hook=hook,
                command=_shorten_keep(command, MAX_SCRIPT_LENGTH),
                suspicious=suspicious,
                indicators=indicators,
            )
        )
        if suspicious:
            indicator_text = ", ".join(indicators)
            ctx.add_finding(
                "SUSPICIOUS_INSTALL_SCRIPT",
                f"Şüpheli kurulum script'i: {hook}",
                "critical",
                "install_script",
                f"'{hook}' kancası indirme, kabuk çalıştırma veya gizleme belirtileri içeriyor ({indicator_text}). Paket kurulurken bu komut çalışır.",
                evidence=_shorten(command, MAX_EVIDENCE_LENGTH),
                recommendation=(
                    f"'{hook}' kancasını kaldırın veya komutu inceleyin. Kurulum script'lerini yalnızca "
                    "güvendiğiniz ve kaynağını doğruladığınız paketlerde çalıştırın (ör. --ignore-scripts)."
                ),
            )


def _shorten_keep(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    return text[: max(0, limit - 1)] + "…"


# ---------------------------------------------------------------------------
# package-lock.json
# ---------------------------------------------------------------------------

def _scan_package_lock(ctx: _Context, text: str) -> None:
    ctx.ecosystem = "npm"
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        message = f"package-lock.json JSON sözdizimi hatası içeriyor: {exc.msg} (satır {exc.lineno}, sütun {exc.colno})."
        ctx.parse_errors.append(message)
        ctx.add_finding(
            "MANIFEST_PARSE_ERROR",
            "Bozuk JSON",
            "high",
            "manifest",
            message + " Dosya analiz edilemedi.",
            line=exc.lineno,
            evidence=_shorten(exc.msg, 200),
            recommendation="JSON sözdizimini düzeltin ve taramayı tekrarlayın.",
        )
        return

    if not isinstance(data, dict):
        _add_structure_error(ctx, "package-lock.json kökü bir JSON nesnesi değil.")
        return

    packages = data.get("packages")
    legacy_dependencies = data.get("dependencies")
    if isinstance(packages, dict):
        _scan_lock_packages(ctx, packages)
    elif isinstance(legacy_dependencies, dict):
        _scan_lock_v1_dependencies(ctx, legacy_dependencies, section="dependencies")
    elif packages is not None or legacy_dependencies is not None:
        _add_structure_error(ctx, "package-lock.json içindeki 'packages' veya 'dependencies' alanı beklenen yapıda değil.")
    else:
        ctx.add_finding(
            "UNSUPPORTED_LOCKFILE",
            "Desteklenmeyen kilit dosyası yapısı",
            "medium",
            "manifest",
            "package-lock.json içinde 'packages' veya 'dependencies' alanı bulunamadı; kilit kayıtları taranamadı.",
            evidence="lockfileVersion=" + _safe_text(data.get("lockfileVersion", "?"), 20),
            recommendation="npm 7+ ile oluşturulmuş güncel bir package-lock.json kullanın.",
        )


def _lock_name_from_key(key: str, entry: dict[str, Any]) -> str | None:
    if "node_modules/" in key:
        derived = key.rsplit("node_modules/", 1)[1]
    elif key == "":
        return None
    else:
        # Çalışma alanı (workspace) paketleri: kök veya link kayıtları
        derived = str(entry.get("name") or "").strip()
        if not derived:
            return None
    explicit_name = entry.get("name")
    if isinstance(explicit_name, str) and explicit_name.strip():
        return explicit_name.strip()
    return derived or None


def _lock_dependency_source(resolved: Any) -> str:
    if isinstance(resolved, str):
        lower = resolved.lower()
        if lower.startswith(("git+", "git://")):
            return "git"
        if lower.startswith("file:"):
            return "file"
    return "locked"


def _add_lock_dependency(
    ctx: _Context,
    name: str,
    entry: dict[str, Any],
    section: str,
) -> None:
    version = entry.get("version")
    version_text = version.strip() if isinstance(version, str) and version.strip() else "bilinmiyor"
    resolved = entry.get("resolved")
    resolved_text = resolved if isinstance(resolved, str) else ""
    source = _lock_dependency_source(resolved_text)
    dep = ctx.add_dependency(
        Dependency(
            name=name,
            version=version_text,
            source=source,
            source_label=SOURCE_LABELS_TR.get(source, source),
            ecosystem="npm",
            section=section,
        )
    )

    # Typosquatting bulgusu aynı ad için yalnızca bir kez üretilir
    # (_Context.seen_typo_names); ancak aynı adın her kilit kaydı işaretlenir.
    _flag_typosquatting(ctx, name, None, section, dep_target=dep)

    integrity = entry.get("integrity")
    if not isinstance(integrity, str) or not integrity.strip():
        ctx.add_finding(
            "MISSING_INTEGRITY",
            "Eksik bütünlük özeti (integrity)",
            "medium",
            "registry_integrity",
            f"'{name}@{version_text}' kilit kaydında integrity (bütünlük hash'i) yok. İndirilen paketin kurcalanmadığı doğrulanamaz.",
            package=name,
            evidence=f"{name}@{version_text}",
            recommendation="Kilit dosyasını güvenilir bir kayıt defteri üzerinden yeniden oluşturun; integrity alanı boş kalan paketleri kabul etmeyin.",
        )
        ctx.mark_dependency(name, risk="medium", code="MISSING_INTEGRITY", target=dep)

    if resolved_text and (
        resolved_text.lower().startswith(("http://", "git+http://", "git://"))
        or " http://" in resolved_text.lower()
    ):
        display = _redact_url(resolved_text)
        ctx.add_finding(
            "INSECURE_RESOLVED_URL",
            "Şifresiz HTTP çözümleme adresi",
            "high",
            "registry_integrity",
            f"'{name}@{version_text}' paketi şifresiz HTTP üzerinden çözümleniyor: {display}. Paket indirilirken kurcalanabilir.",
            package=name,
            evidence=display,
            recommendation="Tüm 'resolved' adreslerinin HTTPS kullandığından emin olun ve kilit dosyasını güvenilir bir kayıt defterinden yeniden üretin.",
        )
        ctx.mark_dependency(name, risk="high", code="INSECURE_RESOLVED_URL", target=dep)


def _scan_lock_packages(ctx: _Context, packages: dict[str, Any]) -> None:
    for key in sorted(packages.keys(), key=str):
        entry = packages.get(key)
        if not isinstance(entry, dict):
            continue
        if key == "":
            continue
        if "node_modules/" not in str(key):
            # Çalışma alanı / kök kayıtları kurulabilir dış paket değildir.
            continue
        if entry.get("link") is True:
            continue
        name = _lock_name_from_key(str(key), entry)
        if not name:
            continue
        _add_lock_dependency(ctx, name, entry, section="packages")


def _scan_lock_v1_dependencies(ctx: _Context, dependencies: dict[str, Any], section: str) -> None:
    def visit(table: dict[str, Any], current_section: str) -> None:
        # Önce aynı seviyedeki tüm kayıtlar (alfabetik), ardından iç içe
        # bağımlılıklar — böylece çıktı sırası deterministik ve genişlik
        # öncelikli (BFS) olur.
        nested_tables: list[dict[str, Any]] = []
        for raw_name in sorted(table.keys(), key=str):
            entry = table.get(raw_name)
            if not isinstance(entry, dict):
                continue
            name = str(raw_name)
            _add_lock_dependency(ctx, name, entry, section=current_section)
            nested = entry.get("dependencies")
            if isinstance(nested, dict):
                nested_tables.append(nested)
        for nested in nested_tables:
            visit(nested, f"{current_section}.dependencies")

    visit(dependencies, section)


# ---------------------------------------------------------------------------
# Tür tespiti, skorlama ve genel giriş noktası
# ---------------------------------------------------------------------------

def normalize_filename(filename: str | None) -> str:
    """Görüntülenecek dosya adını yol bileşenlerinden ve kontrol karakterlerinden arındırır."""
    raw = str(filename or "")
    raw = re.split(r"[\\/]", raw)[-1]
    raw = "".join(ch for ch in raw if ch >= " " and ch != "\x7f").strip()
    if not raw:
        return "manifest"
    return raw[:200]


def detect_manifest_type(filename: str, content: str) -> str:
    """Dosya adı ve içerikten manifest türünü belirler."""
    base = normalize_filename(filename).lower()
    if base == "package-lock.json":
        return "package_lock"
    if base == "package.json":
        return "package_json"
    if base == "pyproject.toml":
        return "pyproject"
    if base == "requirements.txt" or ("requirements" in base and base.endswith(".txt")):
        return "requirements"

    # İçerik koklaması (bilinmeyen dosya adları için)
    stripped = content.lstrip("\ufeff \t\r\n")
    if stripped.startswith("{"):
        try:
            data = json.loads(content)
        except (json.JSONDecodeError, ValueError):
            data = None
        if isinstance(data, dict):
            if "lockfileVersion" in data or ("packages" in data and "dependencies" not in data):
                return "package_lock"
            return "package_json"
        # Bozuk JSON: uzantıya göre sınıflandır.
        return "package_lock" if "lock" in base else "package_json"
    if "[" in stripped or "=" in stripped:
        try:
            data = tomllib.loads(content)
        except (tomllib.TOMLDecodeError, ValueError):
            data = None
        if isinstance(data, dict) and ("project" in data or "tool" in data and "poetry" in data.get("tool", {})):
            return "pyproject"

    if base.endswith(".json"):
        return "package_lock" if "lock" in base else "package_json"
    if base.endswith(".toml"):
        return "pyproject"
    if base.endswith(".txt"):
        return "requirements"

    # Son çare: satırlar gereksinim dosyasına benziyor mu?
    for line in stripped.splitlines()[:30]:
        candidate = _strip_comment(line)
        if not candidate:
            continue
        if candidate.startswith(("--index-url", "--extra-index-url", "--trusted-host", "-r ", "--requirement")):
            return "requirements"
        if re.match(r"^[A-Za-z0-9][A-Za-z0-9._-]*(\[[^\]]+\])?\s*(?:@|[<>=!~^])", candidate):
            return "requirements"
    raise UnsupportedManifestError(
        "Desteklenmeyen manifest türü. Desteklenenler: requirements.txt, pyproject.toml, package.json, package-lock.json."
    )


def _decode_content(content: bytes | str) -> tuple[str | None, str | None]:
    if isinstance(content, str):
        # Metin olarak verilen içerikte de olası UTF-8 BOM'unu kaldır.
        return (content[1:] if content.startswith("\ufeff") else content), None
    if not isinstance(content, (bytes, bytearray)):
        raise TypeError("content yalnızca str veya bytes olabilir")
    try:
        return bytes(content).decode("utf-8-sig"), None
    except UnicodeDecodeError as exc:
        return None, f"Manifest UTF-8 olarak çözümlenemedi (geçersiz bayt konumu: {exc.start})."


def _apply_blocked_packages(ctx: _Context) -> list[str]:
    """Özel kural setindeki blocked_packages adlarını bağımlılıklara uygular.

    Her engelli paket adı için tek bir ``BLOCKED_PACKAGE`` bulgusu (high)
    üretilir; aynı adın tüm bağımlılık kayıtları yüksek riskli işaretlenir.
    Engellenen benzersiz paket adlarının listesini döndürür.
    """
    blocked_names: list[str] = []
    seen: set[str] = set()
    for dep in ctx.dependencies:
        if not ctx.rules.is_blocked(dep.name):
            continue
        ctx.mark_dependency(dep.name, risk="high", code="BLOCKED_PACKAGE", target=dep)
        key = _canonical_name(dep.name)
        if key in seen:
            continue
        seen.add(key)
        blocked_names.append(dep.name)
        ctx.add_finding(
            "BLOCKED_PACKAGE",
            "Özel kural setiyle engellenen paket",
            "high",
            "custom_rules",
            f"'{dep.name}' paketi özel kural setindeki blocked_packages listesinde yer alıyor; bu paketin kullanılması engellendi.",
            line=dep.line,
            package=dep.name,
            evidence=f"blocked_packages: {dep.name}",
            recommendation=(
                "Paketi manifestten kaldırın veya kural setini gözden geçirin. Paket gerçekten "
                "gerekliyse blocked_packages listesinden çıkarıp riskini ayrıca değerlendirin."
            ),
        )
    return blocked_names


def _finalize_context(ctx: _Context, manifest_type: str) -> ScanReport:
    # Özel kural seti: blocked_packages bulguları sıralamadan önce eklenir.
    blocked_names = _apply_blocked_packages(ctx)

    # Altıncı faz: bulguları şiddet ve konuma göre deterministik sırala.
    raw_findings = sorted(
        ctx.findings,
        key=lambda item: (
            SEVERITY_RANK.get(item.severity, 99),
            item.line if item.line is not None else 10**9,
            item.code,
            item.package or "",
            item.message,
        ),
    )
    findings: list[Finding] = []
    for index, item in enumerate(raw_findings, start=1):
        findings.append(
            Finding(
                id=f"F-{index:03d}",
                code=item.code,
                title=item.title,
                severity=item.severity,
                category=item.category,
                message=item.message,
                file=ctx.filename,
                line=item.line,
                package=item.package,
                evidence=item.evidence,
                recommendation=item.recommendation,
            )
        )

    severity_counts = {name: 0 for name in SEVERITIES}
    for finding in findings:
        severity_counts[finding.severity] = severity_counts.get(finding.severity, 0) + 1

    # Skor: her kural kodunun ilk bulgusu tam, sonrakiler azalan katkı verir.
    points_by_code: dict[str, float] = {}
    counts_by_code: dict[str, int] = {}
    title_by_code: dict[str, str] = {}
    severity_by_code: dict[str, str] = {}
    for finding in raw_findings:
        count = counts_by_code.get(finding.code, 0)
        weight = SEVERITY_WEIGHTS.get(finding.severity, 0.0)
        points_by_code[finding.code] = points_by_code.get(finding.code, 0.0) + weight * (REPEAT_FACTOR ** count)
        counts_by_code[finding.code] = count + 1
        title_by_code.setdefault(finding.code, finding.title.split(":")[0])
        severity_by_code.setdefault(finding.code, finding.severity)

    breakdown = [
        ScoreContribution(
            code=code,
            title=title_by_code[code],
            severity=severity_by_code[code],
            count=counts_by_code[code],
            points=round(points_by_code[code], 2),
        )
        for code in sorted(
            points_by_code,
            key=lambda c: (-points_by_code[c], c),
        )
    ]
    raw_score = sum(points_by_code.values())
    risk_score = min(100, int(raw_score + 0.5)) if raw_findings else 0

    if risk_score == 0 and not raw_findings:
        risk_level = "clean"
    elif risk_score >= THRESHOLD_CRITICAL:
        risk_level = "critical"
    elif risk_score >= THRESHOLD_HIGH:
        risk_level = "high"
    elif risk_score >= THRESHOLD_MEDIUM:
        risk_level = "medium"
    else:
        risk_level = "low"

    decision = "pass"
    if risk_level == "medium":
        decision = "review"
    elif risk_level in ("high", "critical"):
        decision = "block"
    # blocked_packages bir politika kararıdır: skor bandı ne olursa olsun engeller.
    policy_block = bool(blocked_names)
    if policy_block:
        decision = "block"

    risk_label = RISK_LABELS_TR[risk_level]
    decision_label = DECISION_LABELS_TR[decision]
    manifest_label = MANIFEST_LABELS_TR.get(manifest_type, manifest_type)
    dep_count = len(ctx.dependencies)
    finding_count = len(findings)

    if ctx.parse_errors:
        summary = (
            f"{ctx.filename} analiz edilemedi: {_shorten(ctx.parse_errors[0], 180)} "
            f"Risk skoru {risk_score}/100 ({risk_label}); karar: {decision_label}."
        )
    elif policy_block:
        summary = (
            f"{ctx.filename} için {dep_count} bağımlılık tarandı ve {finding_count} bulgu tespit edildi "
            f"({severity_counts['critical']} kritik, {severity_counts['high']} yüksek, "
            f"{severity_counts['medium']} orta, {severity_counts['low']} düşük). "
            f"Özel kural setindeki blocked_packages listesinde {len(blocked_names)} paket var; "
            f"Risk skoru {risk_score}/100 ({risk_label}); karar: {decision_label}."
        )
    elif finding_count == 0:
        if dep_count == 0:
            summary = (
                f"{ctx.filename} içinde taranabilir bağımlılık bulunamadı. "
                "Risk skoru 0/100 (Temiz); karar: Geçti."
            )
        else:
            summary = (
                f"{ctx.filename} temiz görünüyor. {dep_count} bağımlılık tarandı ve risk bulgusu bulunmadı. "
                "Risk skoru 0/100 (Temiz); karar: Geçti."
            )
    else:
        summary = (
            f"{ctx.filename} için {dep_count} bağımlılık tarandı ve {finding_count} bulgu tespit edildi "
            f"({severity_counts['critical']} kritik, {severity_counts['high']} yüksek, "
            f"{severity_counts['medium']} orta, {severity_counts['low']} düşük). "
            f"Risk skoru {risk_score}/100 ({risk_label}); karar: {decision_label}."
        )

    return ScanReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        filename=ctx.filename,
        manifest_type=manifest_type,
        manifest_label=manifest_label,
        ecosystem=ctx.ecosystem,
        risk_score=risk_score,
        risk_level=risk_level,
        risk_label=risk_label,
        decision=decision,
        decision_label=decision_label,
        summary=summary,
        severity_counts=severity_counts,
        findings=findings,
        dependencies=ctx.dependencies,
        scripts=ctx.scripts,
        score_breakdown=breakdown,
        parse_errors=ctx.parse_errors,
        total_dependencies=dep_count,
        total_findings=finding_count,
    )


def scan_manifest(
    content: bytes | str,
    filename: str = "manifest",
    rules: "RuleSet | str | bytes | dict | None" = None,
) -> ScanReport:
    """Bir manifesti tarar ve deterministik bir ScanReport döndürür.

    Girdi bellekte işlenir; dosya sistemi, ağ veya alt süreç kullanılmaz.
    ``rules`` isteğe bağlı özel kural setidir (RuleSet, JSON metni, bayt dizisi
    veya sözlük). Bozuk/geçersiz kural seti :class:`~backend.rules.RulesError`
    (ValueError alt sınıfı) fırlatır; bu hata bulguya dönüştürülmez.
    """
    rule_set = parse_rules(rules)
    if isinstance(content, (bytes, bytearray)) and len(content) > MAX_MANIFEST_BYTES:
        raise ManifestTooLargeError("Manifest 10 MB yükleme sınırını aşıyor.")
    if isinstance(content, str) and len(content.encode("utf-8")) > MAX_MANIFEST_BYTES:
        raise ManifestTooLargeError("Manifest 10 MB yükleme sınırını aşıyor.")

    safe_filename = normalize_filename(filename)
    text, decode_error = _decode_content(content)

    # Kodlama hatasında bile tür tespiti için ham bir metin tahmini kullan.
    guess_text = text if text is not None else bytes(content).decode("latin-1", errors="replace")  # type: ignore[arg-type]
    manifest_type = detect_manifest_type(safe_filename, guess_text)

    ctx = _Context(filename=safe_filename, rules=rule_set)
    if text is None:
        ctx.ecosystem = {"requirements": "pypi", "pyproject": "pypi"}.get(manifest_type, "npm")
        ctx.parse_errors.append(decode_error or "Kodlama hatası")
        ctx.add_finding(
            "MANIFEST_ENCODING_ERROR",
            "Geçersiz karakter kodlaması",
            "high",
            "manifest",
            (decode_error or "Manifest UTF-8 olarak çözümlenemedi.") + " Dosya analiz edilemedi.",
            evidence="UTF-8 çözümleme hatası",
            recommendation="Dosyayı UTF-8 kodlamasıyla kaydedin ve taramayı tekrarlayın.",
        )
        return _finalize_context(ctx, manifest_type)

    try:
        if manifest_type == "requirements":
            _scan_requirements(ctx, text)
        elif manifest_type == "pyproject":
            _scan_pyproject(ctx, text)
        elif manifest_type == "package_json":
            _scan_package_json(ctx, text)
        elif manifest_type == "package_lock":
            _scan_package_lock(ctx, text)
        else:  # pragma: no cover - detect_manifest_type unknown döndürmez
            raise UnsupportedManifestError("Desteklenmeyen manifest türü.")
    except UnsupportedManifestError:
        raise
    except (ValueError, TypeError, KeyError, RecursionError) as exc:
        # Beklenmeyen yapısal girdiler taramayı çökertmez; bulguya dönüşür.
        message = f"Manifest beklenmeyen bir yapı içeriyor: {_safe_text(exc, 200)}"
        ctx.parse_errors.append(message)
        ctx.add_finding(
            "MANIFEST_PARSE_ERROR",
            "Manifest işlenemedi",
            "high",
            "manifest",
            message,
            recommendation="Manifest yapısını ilgili biçim belirtimine göre düzeltin.",
        )

    return _finalize_context(ctx, manifest_type)


def scan_file(path: str, rules: "RuleSet | str | bytes | dict | None" = None) -> ScanReport:
    """CLI kolaylığı: dosyayı belleğe okur ve tarar (dosyaya yazmaz)."""
    from pathlib import Path

    file_path = Path(path)
    size = file_path.stat().st_size
    if size > MAX_MANIFEST_BYTES:
        raise ManifestTooLargeError("Manifest 10 MB yükleme sınırını aşıyor.")
    data = file_path.read_bytes()
    return scan_manifest(data, file_path.name, rules=rules)


def severity_at_least(severity: str, threshold: str) -> bool:
    """--fail-on karşılaştırması için yardımcı."""
    return SEVERITY_RANK.get(severity, -1) <= SEVERITY_RANK.get(threshold, -1)


# ---------------------------------------------------------------------------
# Dry-run paket kontrolü (`safepkg check`)
# ---------------------------------------------------------------------------

CHECK_ECOSYSTEMS = ("pypi", "npm")
_CHECK_PYPI_NAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$")


def check_package(
    package_name: str,
    ecosystem: str = "pypi",
    rules: "RuleSet | str | bytes | dict | None" = None,
) -> PackageCheck:
    """Tekil bir paket adını yerel listeler ve kurallarla dry-run kontrol eder.

    Hiçbir şey indirilmez, kurulmaz veya çalıştırılmaz; alt süreç ya da ağ
    kullanılmaz. Paket adı sentetik, tek satırlık bir manifeste yerleştirilip
    mevcut tarama kuralları (typosquatting, blocked_packages, allowed_packages)
    ile değerlendirilir. Dönen ``install_command`` yalnızca paket güvenli
    göründüğünde doldurulur ve düz metin öneriden ibarettir.
    """
    rule_set = parse_rules(rules)
    eco = (ecosystem or "").strip().lower()
    if eco not in CHECK_ECOSYSTEMS:
        raise ValueError("Ekosistem 'pypi' veya 'npm' olmalıdır.")

    raw = (package_name or "").strip() if isinstance(package_name, str) else ""
    if not raw:
        raise InvalidPackageNameError("Paket adı boş olamaz.")
    if len(raw) > 214:
        raise InvalidPackageNameError("Paket adı çok uzun (en fazla 214 karakter olabilir).")
    if any(ord(ch) < 33 or ord(ch) == 127 for ch in raw):
        raise InvalidPackageNameError(
            f"'{_safe_text(raw, 80)}' geçerli bir paket adı değil (boşluk veya kontrol karakteri içeriyor)."
        )

    if eco == "pypi":
        if not _CHECK_PYPI_NAME_RE.match(raw):
            raise InvalidPackageNameError(f"'{_safe_text(raw, 80)}' geçerli bir PyPI paket adı değil.")
        display = raw
        content = f"{display}==1.0.0\n"
        filename = "requirements.txt"
    else:
        display = raw.lower()
        if not _NPM_NAME_RE.match(display):
            raise InvalidPackageNameError(f"'{_safe_text(raw, 80)}' geçerli bir npm paket adı değil.")
        content = json.dumps(
            {"name": "safepkg-check", "version": "1.0.0", "dependencies": {display: "1.0.0"}}
        )
        filename = "package.json"

    report = scan_manifest(content, filename, rules=rule_set)
    blocked = rule_set.is_blocked(display)
    allowlisted = rule_set.is_allowed(display)

    typo_finding = next((f for f in report.findings if f.code == "TYPOSQUATTING"), None)
    is_typo = typo_finding is not None
    suggested_package: str | None = None
    typo_distance: int | None = None
    if is_typo:
        detected = detect_typosquatting(display, eco)
        if detected is not None:
            suggested_package, typo_distance, _leet = detected
    elif allowlisted and eco in _POPULAR_INDEX and detect_typosquatting(display, eco) is not None:
        # İzinli listedeki bir ad typosquatting'e benziyorsa kullanıcıya bilgi ver
        # (uyarı bulgusu üretilmez, yalnızca öneri alanı doldurulur).
        detected = detect_typosquatting(display, eco)
        if detected is not None:
            suggested_package, typo_distance, _leet = detected

    tool_prefix = "pip install" if eco == "pypi" else "npm install"
    suggested_command = f"{tool_prefix} {suggested_package}" if suggested_package else None
    safe_to_install = report.decision == "pass" and report.total_findings == 0
    install_command = f"{tool_prefix} {display}" if safe_to_install else None

    if blocked:
        summary = (
            f"'{display}' paketi özel kural setindeki blocked_packages listesinde yer alıyor; "
            "kurulumu engellendi ve kurulum komutu önerilmiyor."
        )
    elif is_typo and suggested_package:
        summary = (
            f"'{display}' paketi popüler '{suggested_package}' paketine benziyor (typosquatting olabilir); "
            f"kurulumdan önce adı doğrulayın. Muhtemelen istediğiniz paket: '{suggested_package}'."
        )
    elif allowlisted:
        if suggested_package:
            summary = (
                f"'{display}' paketi allowed_packages (izinli liste) içinde olduğu için typosquatting uyarısı "
                f"bastırıldı; yine de popüler '{suggested_package}' paketiyle karıştırılmadığından emin olun."
            )
        else:
            summary = (
                f"'{display}' paketi allowed_packages (izinli liste) içinde; bu paket için typosquatting ve "
                "sabitlenmemiş sürüm uyarıları uygulanmaz. Risk skoru 0/100 (Temiz)."
            )
    else:
        summary = (
            f"'{display}' paketi yerel popüler paket listelerine göre bilinen bir typosquatting "
            "benzerliği taşımıyor ve engel listesinde değil. Risk skoru 0/100 (Temiz); kurulum komutu önerilebilir."
        )

    return PackageCheck(
        package=display,
        ecosystem=eco,
        risk_score=report.risk_score,
        risk_level=report.risk_level,
        risk_label=report.risk_label,
        decision=report.decision,
        decision_label=report.decision_label,
        safe_to_install=safe_to_install,
        typosquatting=is_typo,
        typosquatting_distance=typo_distance,
        suggested_package=suggested_package if (is_typo or allowlisted) else None,
        suggested_command=suggested_command if (is_typo or allowlisted) else None,
        install_command=install_command,
        blocked=blocked,
        allowlisted=allowlisted,
        summary=summary,
        findings=list(report.findings),
    )
