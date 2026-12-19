"""SafePKG FastAPI uygulaması.

API tamamen durumsuzdur: yüklenen dosyalar diske yazılmaz, geçici dosya
oluşturulmaz, dış ağ çağrısı yapılmaz. Yalnızca FastAPI (ve beraberindeki
Pydantic/Starlette) kullanılır; multipart ayrıştırma standart kütüphaneyle
yapılır, böylece python-multipart gibi ek bir bağımlılık gerekmez.
"""

from __future__ import annotations

import json
import re
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.concurrency import run_in_threadpool

from .diff import compare_reports
from .package_scanner import (
    MAX_MANIFEST_BYTES,
    ManifestTooLargeError,
    UnsupportedManifestError,
    normalize_filename,
    scan_manifest,
)
from .reporters import render_csv, render_cyclonedx
from .rules import RulesError, parse_rules
from .schemas import (
    CATEGORY_LABELS_TR,
    MANIFEST_LABELS_TR,
    SOURCE_LABELS_TR,
    TOOL_NAME,
    TOOL_VERSION,
    Dependency,
    ExportFile,
    Finding,
    ReportDiff,
    SampleInfo,
    ScanReport,
)

MAX_UPLOAD_BYTES = MAX_MANIFEST_BYTES  # 10 MB
MAX_MULTIPART_OVERHEAD_BYTES = 1024 * 1024
MAX_MULTIPART_BODY_BYTES = MAX_UPLOAD_BYTES + MAX_MULTIPART_OVERHEAD_BYTES
# JSON gövdesinde kaçış karakterleri (\", \n, \uXXXX) içerik boyutunu büyütebilir;
# 10 MB'lık bir metnin JSON ile temsil edilebilmesi için gövdeye ayrılan üst sınır.
MAX_JSON_BODY_BYTES = 64 * 1024 * 1024
# /api/diff iki taraf içerir: her taraf en fazla 10 MB, multipart ek yükü 1 MB.
MAX_DIFF_MULTIPART_BODY_BYTES = 2 * MAX_UPLOAD_BYTES + MAX_MULTIPART_OVERHEAD_BYTES
MAX_DIFF_JSON_BODY_BYTES = 2 * MAX_JSON_BODY_BYTES
MAX_FILENAME_LENGTH = 512
MAX_MULTIPART_PARTS = 32
EXPORT_FORMATS = ("csv", "cyclonedx")
_EXPORT_SUFFIXES = {"csv": ".csv", "cyclonedx": ".cdx.json"}
_EXPORT_MEDIA_TYPES = {"csv": "text/csv", "cyclonedx": "application/json"}

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SAMPLES_DIR = PROJECT_ROOT / "samples"


@dataclass(frozen=True)
class _SampleSpec:
    name: str
    title: str
    description: str
    manifest_type: str
    ecosystem: str


# Güvenlik açısından kritik: örnek adı whitelist anahtarıdır; kullanıcıdan gelen
# değer hiçbir zaman dosya yoluna doğrudan eklenmez.
_SAMPLE_SPECS: dict[str, _SampleSpec] = {
    "01_temiz_requirements.txt": _SampleSpec(
        name="01_temiz_requirements.txt",
        title="Temiz requirements.txt",
        description="Tamamen sabitlenmiş, güvenli Python bağımlılıkları. Risk skoru 0 beklenir.",
        manifest_type="requirements",
        ecosystem="pypi",
    ),
    "02_supheli_package.json": _SampleSpec(
        name="02_supheli_package.json",
        title="Şüpheli package.json",
        description="Typosquatting (lodas, axois), şüpheli postinstall/prepare script'leri, latest/* sürümleri ve Git bağımlılığı.",
        manifest_type="package_json",
        ecosystem="npm",
    ),
    "03_karisik_requirements.txt": _SampleSpec(
        name="03_karisik_requirements.txt",
        title="Karışık requirements.txt",
        description="--extra-index-url, --trusted-host, reqeusts typosquatting'i ve sabitlenmemiş sürümler.",
        manifest_type="requirements",
        ecosystem="pypi",
    ),
}

app = FastAPI(
    title="SafePKG API",
    description=(
        "Çevrimdışı, durumsuz paket/bağımlılık güvenlik tarayıcısı. "
        "Yüklenen dosyalar diske yazılmaz; hiçbir paket kurulmaz veya script çalıştırılmaz."
    ),
    version=TOOL_VERSION,
    docs_url=None,
    redoc_url=None,
    openapi_url="/api/openapi.json",
)


# ---------------------------------------------------------------------------
# İstek gövdesi okuma ve multipart ayrıştırma (ek bağımlılık olmadan)
# ---------------------------------------------------------------------------

def _payload_too_large() -> HTTPException:
    return HTTPException(
        status_code=413,
        detail="Yükleme 10 MB sınırını aşıyor. Lütfen daha küçük bir manifest deneyin.",
    )


async def _read_limited(request: Request, limit: int) -> bytes:
    """İstek gövdesini en fazla ``limit`` bayt okuyarak bellekte biriktirir."""
    declared = request.headers.get("content-length")
    if declared:
        try:
            if int(declared) > limit:
                raise _payload_too_large()
        except ValueError:
            pass
    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > limit:
            raise _payload_too_large()
        chunks.append(chunk)
    return b"".join(chunks)


def _header_param(header_value: str, key: str) -> str | None:
    """Content-Type / Content-Disposition başlığından parametre ayıklar."""
    if not header_value:
        return None
    pattern = re.compile(
        r"(?:^|;)\s*" + re.escape(key) + r"\s*=\s*(?:\"((?:\\.|[^\"\\])*)\"|([^;]*))",
        re.IGNORECASE,
    )
    match = pattern.search(header_value)
    if not match:
        return None
    if match.group(1) is not None:
        return re.sub(r"\\(.)", r"\1", match.group(1)).strip()
    return match.group(2).strip()


def _decode_header_filename(value: str) -> str:
    """Tarayıcıların UTF-8 baytlarını latin-1 olarak taşıdığı dosya adlarını düzeltir."""
    try:
        repaired = value.encode("latin-1").decode("utf-8")
        return repaired
    except (UnicodeEncodeError, UnicodeDecodeError):
        return value


def _parse_multipart(body: bytes, boundary: str) -> list[tuple[str, str | None, bytes]]:
    """Basit ve sıkı bir multipart/form-data ayrıştırıcı.

    Dönen liste: (alan_adı, dosya_adı veya None, veri). Girdi zaten boyut
    sınırıyla okunmuştur; yine de parça sayısı sınırlandırılır.
    """
    try:
        delimiter = b"--" + boundary.encode("latin-1")
    except UnicodeEncodeError as exc:
        raise HTTPException(status_code=400, detail="Geçersiz multipart boundary değeri.") from exc
    if not boundary or len(delimiter) > 202 or any(ord(ch) < 32 for ch in boundary):
        raise HTTPException(status_code=400, detail="Geçersiz multipart boundary değeri.")

    segments = body.split(delimiter)
    if len(segments) < 3:
        raise HTTPException(status_code=400, detail="Multipart gövdesi geçerli bir form içermiyor.")

    parts: list[tuple[str, str | None, bytes]] = []
    for segment in segments[1:]:
        if segment.startswith(b"--"):
            break  # Kapanış sınırı: --boundary--
        if segment.startswith(b"\r\n"):
            segment = segment[2:]
        elif segment.startswith(b"\n"):
            segment = segment[1:]
        else:
            continue
        header_blob, separator, data = segment.partition(b"\r\n\r\n")
        if not separator:
            header_blob, separator, data = segment.partition(b"\n\n")
        if not separator:
            raise HTTPException(status_code=400, detail="Multipart parçası başlık bölümü içermiyor.")
        if data.endswith(b"\r\n"):
            data = data[:-2]
        elif data.endswith(b"\n"):
            data = data[:-1]

        headers: dict[str, str] = {}
        for raw_header in header_blob.decode("latin-1", errors="replace").splitlines():
            if ":" in raw_header:
                key, value = raw_header.split(":", 1)
                headers[key.strip().lower()] = value.strip()

        disposition = headers.get("content-disposition", "")
        if not disposition.lower().startswith("form-data"):
            continue
        name = _header_param(disposition, "name")
        if not name:
            continue
        filename = _header_param(disposition, "filename")
        if filename is not None:
            filename = _decode_header_filename(filename)
            # RFC 5987: filename*=UTF-8''...
            extended = _header_param(disposition, "filename*")
            if extended:
                try:
                    charset, _sep, encoded = extended.partition("''")
                    filename = urllib.parse.unquote(encoded, encoding=charset or "utf-8", errors="replace")
                except (LookupError, ValueError):
                    pass
        parts.append((name, filename, data))
        if len(parts) > MAX_MULTIPART_PARTS:
            raise HTTPException(status_code=400, detail="Multipart formu çok fazla alan içeriyor.")
    return parts


def _validate_filename(filename: str) -> str:
    cleaned = "".join(ch for ch in filename if ch >= " " and ch != "\x7f").strip()
    if not cleaned:
        raise HTTPException(status_code=422, detail="Dosya adı boş olamaz. 'filename' alanını gönderin.")
    if len(cleaned) > MAX_FILENAME_LENGTH:
        raise HTTPException(status_code=422, detail="Dosya adı çok uzun.")
    return cleaned


def _ensure_upload_size(data: bytes) -> None:
    if len(data) > MAX_UPLOAD_BYTES:
        raise _payload_too_large()


async def _parse_scan_request(request: Request) -> tuple[str, bytes, Any]:
    """JSON, multipart veya düz metin gövdesinden (dosya adı, içerik, kurallar) üretir.

    Üçüncü öğe isteğe bağlı özel kural setidir: JSON metni/baytları, sözlük
    veya ``None``. Kural setinin doğrulanması çağıran tarafından yapılır.
    """
    content_type = request.headers.get("content-type", "")
    media_type = content_type.split(";", 1)[0].strip().lower()

    if media_type == "application/json":
        body = await _read_limited(request, MAX_JSON_BODY_BYTES)
        try:
            payload: Any = json.loads(body.decode("utf-8-sig"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise HTTPException(status_code=400, detail="İstek gövdesi geçerli bir JSON değil.") from exc
        if not isinstance(payload, dict):
            raise HTTPException(status_code=422, detail="JSON gövdesi bir nesne olmalıdır: {\"filename\": ..., \"content\": ...}.")
        filename_value = None
        for key in ("filename", "file_name", "name"):
            if isinstance(payload.get(key), str) and payload[key].strip():
                filename_value = payload[key]
                break
        if filename_value is None:
            raise HTTPException(status_code=422, detail="'filename' alanı zorunludur.")
        content_key = None
        for key in ("content", "text"):
            if key in payload:
                content_key = key
                break
        if content_key is None:
            raise HTTPException(status_code=422, detail="'content' alanı zorunludur.")
        content_value = payload[content_key]
        if not isinstance(content_value, str):
            raise HTTPException(status_code=422, detail="'content' alanı metin olmalıdır.")
        data = content_value.encode("utf-8")
        _ensure_upload_size(data)
        rules_value: Any = None
        if "rules" in payload and payload["rules"] is not None:
            rules_value = payload["rules"]
            if not isinstance(rules_value, (str, dict)):
                raise HTTPException(
                    status_code=422,
                    detail="'rules' alanı JSON metni (string) veya JSON nesnesi olmalıdır.",
                )
        return _validate_filename(filename_value), data, rules_value

    if media_type == "multipart/form-data":
        boundary = _header_param(content_type, "boundary")
        if not boundary:
            raise HTTPException(status_code=400, detail="multipart/form-data isteği boundary parametresi içermelidir.")
        body = await _read_limited(request, MAX_MULTIPART_BODY_BYTES)
        parts = _parse_multipart(body, boundary)

        file_part = next((part for part in parts if part[0] == "file" and part[1]), None)
        if file_part is not None:
            _name, raw_filename, data = file_part
            filename = raw_filename or ""
        else:
            content_part = next((part for part in parts if part[0] == "content"), None)
            filename_part = next((part for part in parts if part[0] == "filename"), None)
            if content_part is None:
                raise HTTPException(
                    status_code=422,
                    detail="'file' veya 'content' + 'filename' alanlarından biri zorunludur.",
                )
            data = content_part[2]
            if filename_part is not None:
                try:
                    filename = filename_part[2].decode("utf-8-sig")
                except UnicodeDecodeError as exc:
                    raise HTTPException(status_code=422, detail="'filename' alanı UTF-8 metin olmalıdır.") from exc
            else:
                filename = content_part[1] or ""

        _ensure_upload_size(data)
        rules_raw: Any = None
        rules_part = next((part for part in parts if part[0] == "rules" and not part[1]), None)
        if rules_part is not None and rules_part[2]:
            rules_raw = rules_part[2]
        return _validate_filename(filename), data, rules_raw

    if media_type in ("", "text/plain", "application/toml", "application/x-toml", "application/octet-stream"):
        body = await _read_limited(request, MAX_UPLOAD_BYTES)
        filename = request.headers.get("x-filename", "")
        if not filename.strip():
            raise HTTPException(
                status_code=422,
                detail="Düz metin isteklerinde 'X-Filename' başlığı zorunludur. Alternatif olarak JSON veya multipart kullanın.",
            )
        return _validate_filename(filename), body, None

    raise HTTPException(
        status_code=415,
        detail="Desteklenmeyen içerik türü. application/json, multipart/form-data veya text/plain kullanın.",
    )


# ---------------------------------------------------------------------------
# Uç noktalar
# ---------------------------------------------------------------------------

def _sample_info(spec: _SampleSpec) -> SampleInfo | None:
    # Yol yalnızca whitelist'teki sabit dosya adıyla kurulur.
    candidate = SAMPLES_DIR / _SAMPLE_SPECS[spec.name].name
    try:
        if not candidate.is_file():
            return None
        size = candidate.stat().st_size
    except OSError:
        return None
    return SampleInfo(
        name=spec.name,
        title=spec.title,
        description=spec.description,
        manifest_type=spec.manifest_type,
        ecosystem=spec.ecosystem,
        size_bytes=size,
    )


@app.get("/api/health", tags=["sistem"])
async def health() -> dict[str, str]:
    return {"status": "ok", "service": TOOL_NAME, "version": TOOL_VERSION, "mode": "offline"}


@app.get("/api/meta", tags=["sistem"])
async def meta() -> dict[str, Any]:
    """Arayüzün etiketleri API ile aynı kaynaktan alsın diye yardımcı bilgiler."""
    return {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "max_upload_bytes": MAX_UPLOAD_BYTES,
        "manifest_labels": MANIFEST_LABELS_TR,
        "source_labels": SOURCE_LABELS_TR,
        "category_labels": CATEGORY_LABELS_TR,
    }


@app.get("/api/samples", response_model=list[SampleInfo], tags=["örnekler"])
async def list_samples() -> list[SampleInfo]:
    samples: list[SampleInfo] = []
    for spec in _SAMPLE_SPECS.values():
        info = _sample_info(spec)
        if info is not None:
            samples.append(info)
    return samples


def _read_whitelisted_sample(sample_name: str, *, purpose: str = "taranabilir") -> tuple[str, bytes]:
    """Whitelist'teki sentetik örneği belleğe okur.

    Yol yalnızca whitelist anahtarından kurulur; kullanıcı girdisi hiçbir
    zaman dosya yoluna eklenmez. Whitelist dışı her değer 404 alır.
    """
    spec = _SAMPLE_SPECS.get(sample_name)
    if spec is None:
        raise HTTPException(
            status_code=404,
            detail=f"Örnek bulunamadı. Yalnızca whitelist'teki sentetik örnekler {purpose}.",
        )
    candidate = SAMPLES_DIR / spec.name
    try:
        if not candidate.is_file():
            raise HTTPException(status_code=404, detail="Örnek dosyası sunucuda bulunamadı.")
        data = candidate.read_bytes()
    except OSError as exc:
        raise HTTPException(status_code=500, detail="Örnek dosyası okunamadı.") from exc
    if len(data) > MAX_UPLOAD_BYTES:
        raise _payload_too_large()
    return spec.name, data


@app.post("/api/samples/{sample_name}", response_model=ScanReport, tags=["örnekler"])
async def scan_sample(sample_name: str) -> ScanReport:
    # Whitelist dışındaki her değer (../, %2f, mutlak yollar dahil) 404 alır.
    filename, data = _read_whitelisted_sample(sample_name, purpose="taranabilir")
    try:
        return await run_in_threadpool(scan_manifest, data, filename)
    except UnsupportedManifestError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


def _rules_from_payload(raw: Any):
    """İstekten gelen kural setini doğrular; geçersizse Türkçe 400 döndürür."""
    if raw is None:
        return None
    try:
        return parse_rules(raw)
    except RulesError as exc:
        raise HTTPException(status_code=400, detail=f"Geçersiz kural seti: {exc}") from exc


@app.post("/api/scan", response_model=ScanReport, tags=["tarama"])
async def scan(request: Request) -> ScanReport:
    """Dosya yüklemesi (multipart), ham metin + dosya adı (JSON) veya düz metin tarar.

    - ``multipart/form-data``: ``file`` alanı ya da ``content`` + ``filename`` alanları;
      isteğe bağlı ``rules`` alanı (JSON metni)
    - ``application/json``: ``{"filename": "requirements.txt", "content": "...", "rules": {...}}``
      (``rules`` isteğe bağlıdır; JSON metni veya nesne olarak verilebilir)
    - ``text/plain``: gövde manifest metni, ``X-Filename`` başlığı dosya adı

    Yüklenen içerik en fazla 10 MB olabilir. Hiçbir veri diske yazılmaz.
    """
    filename, data, rules_raw = await _parse_scan_request(request)
    rule_set = _rules_from_payload(rules_raw)
    try:
        return await run_in_threadpool(scan_manifest, data, filename, rule_set)
    except ManifestTooLargeError as exc:
        raise _payload_too_large() from exc
    except UnsupportedManifestError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


# ---------------------------------------------------------------------------
# POST /api/diff — iki manifest karşılaştırması
# ---------------------------------------------------------------------------

def _unprocessable(detail: str) -> HTTPException:
    return HTTPException(status_code=422, detail=detail)


def _diff_side_from_json(payload: dict[str, Any], side: str) -> tuple[str, bytes]:
    """JSON gövdesindeki bir tarafı (eski/yeni) çözer.

    Kabul edilen biçimler::

        {"old": {"sample": "01_temiz_requirements.txt"}, "new": {...}}
        {"old": {"filename": "requirements.txt", "content": "..."}, ...}
        {"old_sample": "...", "new_filename": "...", "new_content": "..."}
    """
    side_label = "Eski" if side == "old" else "Yeni"
    nested = payload.get(side)
    sample_name: str | None = None
    filename: str | None = None
    content_value: Any = None
    has_content = False

    if isinstance(nested, str) and nested.strip():
        sample_name = nested
    elif isinstance(nested, dict):
        raw_sample = nested.get("sample")
        if isinstance(raw_sample, str) and raw_sample.strip():
            sample_name = raw_sample
        else:
            for key in ("filename", "file_name", "name"):
                if isinstance(nested.get(key), str) and nested[key].strip():
                    filename = nested[key]
                    break
            for key in ("content", "text"):
                if key in nested:
                    content_value = nested[key]
                    has_content = True
                    break
    elif nested is not None:
        raise _unprocessable(
            f"'{side}' alanı bir nesne ({{'filename', 'content'}} veya {{'sample'}}) ya da örnek adı metni olmalıdır."
        )

    if sample_name is None and not has_content and filename is None:
        # Düz (flat) alanlar: old_sample / old_filename + old_content
        raw_sample = payload.get(f"{side}_sample")
        if isinstance(raw_sample, str) and raw_sample.strip():
            sample_name = raw_sample
        else:
            if raw_sample is not None:
                raise _unprocessable(f"'{side}_sample' bir örnek adı metni olmalıdır.")
            for key in (f"{side}_filename", f"{side}_file_name", f"{side}_name"):
                if isinstance(payload.get(key), str) and payload[key].strip():
                    filename = payload[key]
                    break
            for key in (f"{side}_content", f"{side}_text"):
                if key in payload:
                    content_value = payload[key]
                    has_content = True
                    break

    if sample_name is None and has_content and filename is None:
        raise _unprocessable(f"{side_label} manifest için 'filename' alanı zorunludur.")

    if sample_name is not None:
        sample_filename, sample_bytes = _read_whitelisted_sample(
            sample_name, purpose="karşılaştırılabilir"
        )
        return sample_filename, sample_bytes

    if not has_content or filename is None:
        raise _unprocessable(
            f"{side_label} manifest eksik. '{side}' için {{'sample': '<örnek>'}} veya "
            f"{{'filename': '...', 'content': '...'}} gönderin."
        )
    if not isinstance(content_value, str):
        raise _unprocessable(f"{side_label} manifestin 'content' alanı metin olmalıdır.")
    data = content_value.encode("utf-8")
    _ensure_upload_size(data)
    return _validate_filename(filename), data


def _diff_side_from_parts(parts: list[tuple[str, str | None, bytes]], side: str) -> tuple[str, bytes]:
    """Multipart parçalarından bir tarafı (eski/yeni) çözer."""
    side_label = "Eski" if side == "old" else "Yeni"
    file_part = next(
        (part for part in parts if part[0] in (f"{side}_file", side) and part[1]), None
    )
    if file_part is not None:
        _name, raw_filename, data = file_part
        _ensure_upload_size(data)
        return _validate_filename(raw_filename or ""), data

    sample_part = next((part for part in parts if part[0] == f"{side}_sample"), None)
    if sample_part is not None:
        try:
            sample_name = sample_part[2].decode("utf-8-sig").strip()
        except UnicodeDecodeError as exc:
            raise _unprocessable(f"'{side}_sample' alanı UTF-8 metin olmalıdır.") from exc
        if not sample_name:
            raise _unprocessable(f"'{side}_sample' alanı boş olamaz.")
        return _read_whitelisted_sample(sample_name, purpose="karşılaştırılabilir")

    content_part = next(
        (part for part in parts if part[0] in (f"{side}_content", f"{side}_text")), None
    )
    if content_part is None:
        raise _unprocessable(
            f"{side_label} manifest eksik. '{side}_file' dosyası, '{side}_sample' örnek adı veya "
            f"'{side}_filename' + '{side}_content' alanlarını gönderin."
        )
    filename_part = next((part for part in parts if part[0] == f"{side}_filename"), None)
    if filename_part is not None:
        try:
            filename = filename_part[2].decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise _unprocessable(f"'{side}_filename' alanı UTF-8 metin olmalıdır.") from exc
    else:
        filename = content_part[1] or ""
    data = content_part[2]
    _ensure_upload_size(data)
    return _validate_filename(filename), data


async def _parse_diff_request(request: Request) -> tuple[tuple[str, bytes], tuple[str, bytes]]:
    """JSON veya multipart gövdesinden iki manifest (eski, yeni) üretir."""
    content_type = request.headers.get("content-type", "")
    media_type = content_type.split(";", 1)[0].strip().lower()

    if media_type == "application/json":
        body = await _read_limited(request, MAX_DIFF_JSON_BODY_BYTES)
        try:
            payload: Any = json.loads(body.decode("utf-8-sig"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise HTTPException(status_code=400, detail="İstek gövdesi geçerli bir JSON değil.") from exc
        if not isinstance(payload, dict):
            raise _unprocessable(
                "JSON gövdesi bir nesne olmalıdır: {\"old\": {...}, \"new\": {...}}."
            )
        old_side = _diff_side_from_json(payload, "old")
        new_side = _diff_side_from_json(payload, "new")
        return old_side, new_side

    if media_type == "multipart/form-data":
        boundary = _header_param(content_type, "boundary")
        if not boundary:
            raise HTTPException(
                status_code=400,
                detail="multipart/form-data isteği boundary parametresi içermelidir.",
            )
        body = await _read_limited(request, MAX_DIFF_MULTIPART_BODY_BYTES)
        parts = _parse_multipart(body, boundary)
        return _diff_side_from_parts(parts, "old"), _diff_side_from_parts(parts, "new")

    raise HTTPException(
        status_code=415,
        detail="Desteklenmeyen içerik türü. /api/diff için application/json veya multipart/form-data kullanın.",
    )


@app.post("/api/diff", response_model=ReportDiff, tags=["karşılaştırma"])
async def diff_manifests(request: Request) -> ReportDiff:
    """İki manifesti tarar ve karşılaştırır (eklenen/kaldırılan/değişen paketler, skor farkı, yeni bulgular).

    - ``multipart/form-data``: her taraf için ``old_file``/``new_file`` dosyası,
      ``old_sample``/``new_sample`` (whitelist'teki örnek adı) veya
      ``old_filename`` + ``old_content`` / ``new_filename`` + ``new_content``
    - ``application/json``: ``{"old": {"sample": "..."}, "new": {"filename": "...", "content": "..."}}``
      veya düz ``old_sample``/``new_sample``, ``old_filename``/``old_content`` alanları

    Her iki taraf da en fazla 10 MB olabilir. Hiçbir veri diske yazılmaz.
    """
    (old_filename, old_data), (new_filename, new_data) = await _parse_diff_request(request)

    try:
        old_report = await run_in_threadpool(scan_manifest, old_data, old_filename)
    except ManifestTooLargeError as exc:
        raise _payload_too_large() from exc
    except UnsupportedManifestError as exc:
        raise HTTPException(status_code=400, detail=f"Eski manifest taranamadı: {exc}") from exc
    try:
        new_report = await run_in_threadpool(scan_manifest, new_data, new_filename)
    except ManifestTooLargeError as exc:
        raise _payload_too_large() from exc
    except UnsupportedManifestError as exc:
        raise HTTPException(status_code=400, detail=f"Yeni manifest taranamadı: {exc}") from exc

    return await run_in_threadpool(compare_reports, old_report, new_report)


# ---------------------------------------------------------------------------
# POST /api/export/{format} — hazır rapor dosyası (CSV / CycloneDX) üretimi
# ---------------------------------------------------------------------------

def _as_text(value: Any, default: str = "") -> str:
    return value if isinstance(value, str) else default


def _as_optional_text(value: Any) -> str | None:
    return value if isinstance(value, str) else None


def _as_line(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    return value if isinstance(value, int) and value >= 0 else None


def _report_from_payload(data: Any) -> ScanReport:
    """İstemcinin gönderdiği rapor JSON'undan güvenli bir ScanReport kurar.

    Dışa aktarım uçları yalnızca CSV ve CycloneDX üretir; burada amaç daha önce
    üretilmiş bir tarama raporunu yeniden çizmektir. Eksik/yanlış türler Türkçe
    422 hatasına dönüşür; metin alanları daha sonra mevcut kaçışlayıcılardan geçer.
    """
    if not isinstance(data, dict):
        raise ValueError("'report' alanı bir nesne olmalıdır.")

    raw_findings = data.get("findings", [])
    if not isinstance(raw_findings, list):
        raise ValueError("'report.findings' bir liste olmalıdır.")
    findings: list[Finding] = []
    for item in raw_findings:
        if not isinstance(item, dict):
            raise ValueError("'report.findings' öğeleri nesne olmalıdır.")
        findings.append(
            Finding(
                id=_as_text(item.get("id")),
                code=_as_text(item.get("code")),
                title=_as_text(item.get("title")),
                severity=_as_text(item.get("severity"), "info"),
                category=_as_text(item.get("category"), "manifest"),
                message=_as_text(item.get("message")),
                file=_as_text(item.get("file")),
                line=_as_line(item.get("line")),
                package=_as_optional_text(item.get("package")),
                evidence=_as_optional_text(item.get("evidence")),
                recommendation=_as_optional_text(item.get("recommendation")),
            )
        )

    raw_dependencies = data.get("dependencies", [])
    if not isinstance(raw_dependencies, list):
        raise ValueError("'report.dependencies' bir liste olmalıdır.")
    dependencies: list[Dependency] = []
    for item in raw_dependencies:
        if not isinstance(item, dict) or not isinstance(item.get("name"), str):
            raise ValueError("'report.dependencies' öğeleri 'name' alanı metin olan nesneler olmalıdır.")
        raw_codes = item.get("risk_codes", [])
        codes = [code for code in raw_codes if isinstance(code, str)] if isinstance(raw_codes, list) else []
        dependencies.append(
            Dependency(
                name=item["name"],
                version=_as_text(item.get("version")),
                source=_as_text(item.get("source"), "registry"),
                source_label=_as_text(item.get("source_label")),
                ecosystem=_as_text(item.get("ecosystem"), "pypi"),
                section=_as_text(item.get("section")),
                line=_as_line(item.get("line")),
                risk=_as_text(item.get("risk"), "clean"),
                risk_label=_as_text(item.get("risk_label")),
                risk_codes=codes,
            )
        )

    raw_score = data.get("risk_score", 0)
    risk_score = raw_score if isinstance(raw_score, int) and not isinstance(raw_score, bool) else 0
    risk_score = max(0, min(100, risk_score))

    severity_counts: dict[str, int] = {name: 0 for name in ("critical", "high", "medium", "low", "info")}
    for finding in findings:
        if finding.severity in severity_counts:
            severity_counts[finding.severity] += 1

    return ScanReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        filename=normalize_filename(_as_text(data.get("filename"), "manifest")),
        manifest_type=_as_text(data.get("manifest_type"), "unknown"),
        manifest_label=_as_text(data.get("manifest_label")),
        ecosystem=_as_text(data.get("ecosystem"), "pypi"),
        risk_score=risk_score,
        risk_level=_as_text(data.get("risk_level"), "clean"),
        risk_label=_as_text(data.get("risk_label")),
        decision=_as_text(data.get("decision"), "pass"),
        decision_label=_as_text(data.get("decision_label")),
        summary=_as_text(data.get("summary")),
        severity_counts=severity_counts,
        findings=findings,
        dependencies=dependencies,
        total_dependencies=len(dependencies),
        total_findings=len(findings),
    )


def _export_filename(report_filename: str, suffix: str) -> str:
    """İndirilecek dosya için güvenli, yol bileşeni içermeyen ad üretir."""
    stem = report_filename.rsplit(".", 1)[0] if "." in report_filename.strip(".") else report_filename
    safe_stem = re.sub(r"[^A-Za-z0-9._-]+", "-", stem).strip("-._")
    if not safe_stem:
        safe_stem = "safepkg"
    return f"{safe_stem[:60]}{suffix}"


@app.post("/api/export/{export_format}", response_model=ExportFile, tags=["dışa aktarım"])
async def export_report(export_format: str, request: Request) -> ExportFile:
    """Daha önce üretilmiş bir tarama raporundan indirilebilir dosya içeriği üretir.

    Desteklenen biçimler: ``csv`` (formül enjeksiyonuna karşı etkisizleştirilmiş)
    ve ``cyclonedx`` (CycloneDX 1.5 JSON SBOM). Gövde: ``{"report": {<ScanReport>}}``.
    İçerik yalnızca bellekte üretilir; diske yazılmaz.
    """
    fmt = export_format.strip().lower()
    if fmt not in EXPORT_FORMATS:
        raise HTTPException(
            status_code=404,
            detail="Desteklenmeyen dışa aktarım biçimi. Desteklenenler: csv, cyclonedx.",
        )
    body = await _read_limited(request, MAX_JSON_BODY_BYTES)
    try:
        payload: Any = json.loads(body.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(status_code=400, detail="İstek gövdesi geçerli bir JSON değil.") from exc
    if not isinstance(payload, dict) or "report" not in payload:
        raise _unprocessable("JSON gövdesi {\"report\": {...}} biçiminde bir nesne olmalıdır.")
    try:
        report = _report_from_payload(payload["report"])
    except (ValueError, TypeError, KeyError) as exc:
        raise HTTPException(status_code=422, detail=f"Rapor verisi geçersiz: {exc}") from exc

    if fmt == "csv":
        content = render_csv(report)
    else:
        content = render_cyclonedx(report)
    return ExportFile(
        format=fmt,
        filename=_export_filename(report.filename, _EXPORT_SUFFIXES[fmt]),
        media_type=_EXPORT_MEDIA_TYPES[fmt],
        content=content,
    )
