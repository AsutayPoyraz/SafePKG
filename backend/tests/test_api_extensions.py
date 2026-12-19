"""v1.0 içi API geliştirmeleri: /api/scan `rules`, /api/diff ve /api/export/{format}."""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path

import pytest

from backend import main as main_module
from backend.main import (
    MAX_DIFF_JSON_BODY_BYTES,
    MAX_DIFF_MULTIPART_BODY_BYTES,
    MAX_UPLOAD_BYTES,
)
from backend.reporters import render_csv, render_cyclonedx
from backend.package_scanner import scan_manifest

SAMPLES = Path(__file__).resolve().parents[2] / "samples"
SAMPLE_NAMES = [
    "01_temiz_requirements.txt",
    "02_supheli_package.json",
    "03_karisik_requirements.txt",
]
CLEAN = "01_temiz_requirements.txt"
SUSPICIOUS = "02_supheli_package.json"
MIXED = "03_karisik_requirements.txt"


# ---------------------------------------------------------------------------
# Sistem / OpenAPI
# ---------------------------------------------------------------------------

def test_openapi_exposes_new_routes(client) -> None:
    schema = client.get("/api/openapi.json")
    assert schema.status_code == 200
    paths = schema.json()["paths"]
    for path in ("/api/scan", "/api/diff", "/api/export/{export_format}", "/api/samples/{sample_name}"):
        assert path in paths, path
    assert "post" in paths["/api/diff"]
    assert "post" in paths["/api/export/{export_format}"]


def test_existing_endpoints_still_behave(client) -> None:
    assert client.get("/api/health").json()["version"] == "1.0.0"
    assert client.get("/api/meta").json()["max_upload_bytes"] == 10 * 1024 * 1024
    assert len(client.get("/api/samples").json()) == 3


# ---------------------------------------------------------------------------
# POST /api/scan — opsiyonel `rules`
# ---------------------------------------------------------------------------

def test_scan_json_rules_as_json_text_blocks_package(client) -> None:
    rules_text = json.dumps({"blocked_packages": ["evil-pkg"]})
    response = client.post(
        "/api/scan",
        json={
            "filename": "requirements.txt",
            "content": "requests==2.32.3\nevil-pkg==1.0.0\n",
            "rules": rules_text,
        },
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["risk_score"] == 28
    assert payload["risk_level"] == "medium"
    assert payload["decision"] == "block"
    assert payload["decision_label"] == "Engellendi"
    finding = payload["findings"][0]
    assert finding["code"] == "BLOCKED_PACKAGE"
    assert finding["category"] == "custom_rules"
    assert finding["package"] == "evil-pkg"
    deps = {dep["name"]: dep for dep in payload["dependencies"]}
    assert deps["evil-pkg"]["risk"] == "high"
    assert deps["requests"]["risk"] == "clean"
    assert "Engellendi" in payload["summary"]


def test_scan_json_rules_as_object_allowlists_package(client) -> None:
    response = client.post(
        "/api/scan",
        json={
            "filename": "package.json",
            "content": json.dumps({"dependencies": {"lodas": "latest", "express": "*"}}),
            "rules": {"allowed_packages": ["lodas"]},
        },
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["risk_score"] == 12  # yalnızca express'in UNPINNED_VERSION'ı
    assert [(f["code"], f["package"]) for f in payload["findings"]] == [("UNPINNED_VERSION", "express")]
    deps = {dep["name"]: dep for dep in payload["dependencies"]}
    assert deps["lodas"]["risk"] == "clean" and deps["lodas"]["risk_codes"] == []
    assert deps["express"]["risk"] == "medium"


def test_scan_json_without_rules_is_unchanged(client) -> None:
    base = client.post(
        "/api/scan", json={"filename": "requirements.txt", "content": "reqeusts==2.32.3\n"}
    )
    explicit_none = client.post(
        "/api/scan",
        json={"filename": "requirements.txt", "content": "reqeusts==2.32.3\n", "rules": None},
    )
    assert base.status_code == explicit_none.status_code == 200
    assert base.json() == explicit_none.json()
    assert base.json()["risk_score"] == 28
    assert client.post("/api/scan", json={"filename": "requirements.txt", "content": "reqeusts==2.32.3\n", "rules": {}}).json() == base.json()


def test_scan_json_malformed_rules_returns_turkish_400(client) -> None:
    response = client.post(
        "/api/scan",
        json={"filename": "requirements.txt", "content": "flask==3.0.3\n", "rules": "{bozuk"},
    )
    assert response.status_code == 400
    detail = response.json()["detail"]
    assert "Geçersiz kural seti" in detail and "JSON" in detail and "satır" in detail


@pytest.mark.parametrize(
    ("rules", "fragment"),
    [
        ("[]", "JSON nesnesi"),
        ('{"blocked_package": ["evil"]}', "bilinmeyen alan"),
        ('{"blocked_packages": "evil"}', "JSON listesi olmalıdır"),
        ('{"allowed_packages": ["iyi", ""]}', "boş olamaz"),
        ('{"blocked_packages": ["evil;rm"], "allowed_packages": []}', "paket adı değil"),
        ('{"blocked_packages": ["evil"], "allowed_packages": ["EVIL"]}', "hem blocked_packages hem allowed_packages"),
        ('{"name": 5}', "metin olmalıdır"),
    ],
)
def test_scan_json_invalid_rules_content_returns_400(client, rules: str, fragment: str) -> None:
    response = client.post(
        "/api/scan",
        json={"filename": "requirements.txt", "content": "flask==3.0.3\n", "rules": rules},
    )
    assert response.status_code == 400
    detail = response.json()["detail"]
    assert "Geçersiz kural seti" in detail
    assert fragment in detail


def test_scan_json_rules_wrong_type_returns_422(client) -> None:
    for bad in (5, True, ["evil"]):
        response = client.post(
            "/api/scan",
            json={"filename": "requirements.txt", "content": "flask==3.0.3\n", "rules": bad},
        )
        assert response.status_code == 422
        assert "rules" in response.json()["detail"]


def test_scan_json_rules_oversized_returns_400(client) -> None:
    huge = json.dumps({"description": "x" * (1024 * 1024 + 10)})
    response = client.post(
        "/api/scan",
        json={"filename": "requirements.txt", "content": "flask==3.0.3\n", "rules": huge},
    )
    assert response.status_code == 400
    assert "çok büyük" in response.json()["detail"]


def test_scan_multipart_rules_field_is_applied(client) -> None:
    rules_text = json.dumps({"blocked_packages": ["evil-pkg"], "allowed_packages": ["reqeusts"]})
    response = client.post(
        "/api/scan",
        files={
            "file": ("requirements.txt", b"reqeusts==2.32.3\nevil-pkg==1.0.0\n", "text/plain"),
            "rules": (None, rules_text),
        },
    )
    assert response.status_code == 200
    payload = response.json()
    assert [f["code"] for f in payload["findings"]] == ["BLOCKED_PACKAGE"]
    assert payload["decision"] == "block"
    assert payload["risk_score"] == 28


def test_scan_multipart_rules_with_content_and_filename_fields(client) -> None:
    response = client.post(
        "/api/scan",
        files={
            "filename": (None, "package.json"),
            "content": (None, json.dumps({"dependencies": {"lodas": "latest"}})),
            "rules": (None, json.dumps({"allowed_packages": ["lodas"]})),
        },
    )
    assert response.status_code == 200
    assert response.json()["risk_score"] == 0
    assert response.json()["findings"] == []


def test_scan_multipart_invalid_rules_returns_turkish_400(client) -> None:
    response = client.post(
        "/api/scan",
        files={
            "file": ("requirements.txt", b"flask==3.0.3\n", "text/plain"),
            "rules": (None, "{bozuk json"),
        },
    )
    assert response.status_code == 400
    detail = response.json()["detail"]
    assert "Geçersiz kural seti" in detail and "JSON" in detail


def test_scan_multipart_without_rules_is_unchanged(client) -> None:
    response = client.post(
        "/api/scan", files={"file": ("requirements.txt", b"reqeusts==2.32.3\n", "text/plain")}
    )
    assert response.status_code == 200
    assert response.json()["risk_score"] == 28


def test_scan_rules_do_not_bypass_upload_limit(client) -> None:
    content = "# " + ("a" * (MAX_UPLOAD_BYTES - 1))  # 10 MB + 1 bayt
    response = client.post(
        "/api/scan",
        json={"filename": "requirements.txt", "content": content, "rules": {"blocked_packages": ["evil"]}},
    )
    assert response.status_code == 413


# ---------------------------------------------------------------------------
# POST /api/diff — JSON gövde
# ---------------------------------------------------------------------------

def test_diff_json_two_samples(client) -> None:
    response = client.post(
        "/api/diff", json={"old": {"sample": CLEAN}, "new": {"sample": MIXED}}
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["old_filename"] == CLEAN and payload["new_filename"] == MIXED
    assert (payload["old_risk_score"], payload["new_risk_score"], payload["score_delta"]) == (0, 83, 83)
    assert (payload["old_decision"], payload["new_decision"], payload["decision_changed"]) == ("pass", "block", True)
    assert [p["name"] for p in payload["added"]] == ["django", "PyYAML", "reqeusts"]
    assert [p["name"] for p in payload["removed"]] == ["pydantic", "requests", "SQLAlchemy"]
    assert [(p["name"], p["old_version"], p["version"]) for p in payload["changed"]] == [
        ("flask", "==3.0.3", "belirtilmemiş")
    ]
    assert len(payload["new_findings"]) == 5
    assert payload["new_findings"][0]["code"] == "EXTRA_INDEX_URL"
    assert "risk arttı" in payload["summary"]
    assert payload["unchanged_count"] == 0


def test_diff_json_sample_name_shorthand_and_identical_samples(client) -> None:
    response = client.post("/api/diff", json={"old": CLEAN, "new": CLEAN})
    assert response.status_code == 200
    payload = response.json()
    assert payload["added"] == [] and payload["removed"] == [] and payload["changed"] == []
    assert payload["new_findings"] == []
    assert payload["score_delta"] == 0 and payload["decision_changed"] is False
    assert payload["unchanged_count"] == 4


def test_diff_json_flat_fields(client) -> None:
    response = client.post(
        "/api/diff",
        json={
            "old_filename": "requirements.txt",
            "old_content": "flask==3.0.3\n",
            "new_filename": "requirements.txt",
            "new_text": "flask>=3.0\nrequests==2.32.3\n",
        },
    )
    assert response.status_code == 200
    payload = response.json()
    assert [p["name"] for p in payload["added"]] == ["requests"]
    assert [(p["name"], p["old_version"], p["version"], p["risk"]) for p in payload["changed"]] == [
        ("flask", "==3.0.3", ">=3.0", "medium")
    ]
    assert [f["code"] for f in payload["new_findings"]] == ["UNPINNED_VERSION"]
    assert payload["score_delta"] == 12


def test_diff_json_nested_content_and_mixed_sample(client) -> None:
    response = client.post(
        "/api/diff",
        json={
            "old": {"sample": CLEAN},
            "new": {"filename": "requirements.txt", "content": "requests==2.32.3\nflask==3.0.3\n"},
        },
    )
    assert response.status_code == 200
    payload = response.json()
    assert [p["name"] for p in payload["removed"]] == ["pydantic", "SQLAlchemy"]
    assert [p["name"] for p in payload["added"]] == []
    assert payload["unchanged_count"] == 2
    assert payload["new_findings"] == []
    assert payload["score_delta"] == 0
    assert payload["new_filename"] == "requirements.txt"


def test_diff_json_path_is_sanitized_in_response(client) -> None:
    response = client.post(
        "/api/diff",
        json={
            "old": {"filename": "C:\\gizli\\requirements.txt", "content": "flask==3.0.3\n"},
            "new": {"filename": "../../etc/requirements.txt", "content": "flask==3.0.3\n"},
        },
    )
    assert response.status_code == 200
    assert response.json()["old_filename"] == "requirements.txt"
    assert response.json()["new_filename"] == "requirements.txt"


def test_diff_json_unsupported_manifest_reports_which_side(client) -> None:
    notes = {"filename": "notlar.bin", "content": "bu bir manifest değil"}
    response = client.post(
        "/api/diff", json={"old": notes, "new": {"sample": CLEAN}}
    )
    assert response.status_code == 400
    assert "Eski manifest taranamadı" in response.json()["detail"]

    response = client.post(
        "/api/diff", json={"old": {"sample": CLEAN}, "new": notes}
    )
    assert response.status_code == 400
    assert "Yeni manifest taranamadı" in response.json()["detail"]


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"old": {"sample": CLEAN}},
        {"new": {"sample": CLEAN}},
        {"old": {"filename": "requirements.txt"}, "new": {"sample": CLEAN}},
        {"old": {"content": "flask==3.0.3\n"}, "new": {"sample": CLEAN}},
        {"old": {"filename": "requirements.txt", "content": 5}, "new": {"sample": CLEAN}},
        {"old": {"filename": 5, "content": "flask==3.0.3\n"}, "new": {"sample": CLEAN}},
        {"old": {"filename": "requirements.txt", "content": "flask==3.0.3\n", "extra": "x"}, "new": {}},
        {"old_sample": 5, "new_sample": CLEAN},
        {"old_sample": "", "new": {"sample": CLEAN}},
    ],
)
def test_diff_json_missing_or_invalid_sides_return_422(client, payload) -> None:
    response = client.post("/api/diff", json=payload)
    assert response.status_code == 422, response.text
    assert isinstance(response.json()["detail"], str)
    assert response.json()["detail"]


def test_diff_json_empty_content_is_allowed_and_clean(client) -> None:
    response = client.post(
        "/api/diff",
        json={
            "old": {"filename": "requirements.txt", "content": "flask==3.0.3\n"},
            "new": {"filename": "requirements.txt", "content": ""},
        },
    )
    assert response.status_code == 200
    payload = response.json()
    assert [p["name"] for p in payload["removed"]] == ["flask"]
    assert payload["new_risk_score"] == 0
    assert "taranabilir bağımlılık bulunamadı" in payload["summary"] or payload["new_risk_score"] == 0


@pytest.mark.parametrize("side_value", [[1, 2], 5, True])
def test_diff_json_wrong_side_type_returns_422(client, side_value) -> None:
    response = client.post("/api/diff", json={"old": side_value, "new": {"sample": CLEAN}})
    assert response.status_code == 422
    assert "'old'" in response.json()["detail"]


def test_diff_json_invalid_body_errors(client) -> None:
    bad_json = client.post("/api/diff", content=b"{bozuk", headers={"Content-Type": "application/json"})
    assert bad_json.status_code == 400
    assert "JSON" in bad_json.json()["detail"]

    non_object = client.post("/api/diff", json=["old", "new"])
    assert non_object.status_code == 422
    assert "nesne" in non_object.json()["detail"]

    empty = client.post("/api/diff", content=b"", headers={"Content-Type": "application/json"})
    assert empty.status_code == 400


@pytest.mark.parametrize(
    "bad_sample",
    [
        "../backend/main.py",
        "..%2Fbackend%2Fmain.py",
        "01_temiz_requirements.txt/../../backend/main.py",
        "C:\\Windows\\win.ini",
        "/etc/passwd",
        "unknown.txt",
        "01_TEMIZ_REQUIREMENTS.TXT",
        "01_temiz_requirements.txt\x00",
    ],
)
def test_diff_json_sample_traversal_is_rejected(client, bad_sample: str) -> None:
    for payload in (
        {"old": {"sample": bad_sample}, "new": {"sample": CLEAN}},
        {"old": {"sample": CLEAN}, "new": {"sample": bad_sample}},
        {"old_sample": bad_sample, "new": {"sample": CLEAN}},
        {"old": {"sample": CLEAN}, "new_sample": bad_sample},
    ):
        response = client.post("/api/diff", json=payload)
        assert response.status_code == 404, (payload, response.text)
        assert "risk_score" not in response.text
        assert "ScanReport" not in response.text
        assert "def scan_manifest" not in response.text


def test_diff_sample_traversal_via_url_encoded_body(client) -> None:
    # JSON gövdesinde URL kodlaması çözülmez; yine de whitelist dışıdır.
    response = client.post(
        "/api/diff",
        json={"old": {"sample": "..%2F..%2Fbackend%2Fschemas.py"}, "new": {"sample": CLEAN}},
    )
    assert response.status_code == 404


# ---------------------------------------------------------------------------
# POST /api/diff — multipart
# ---------------------------------------------------------------------------

def test_diff_multipart_two_files(client) -> None:
    response = client.post(
        "/api/diff",
        files={
            "old_file": ("requirements.txt", b"flask==3.0.3\nrequests==2.32.3\n", "text/plain"),
            "new_file": ("requirements.txt", b"flask>=3.0\nrequests==2.32.3\nreqeusts==2.32.3\n", "text/plain"),
        },
    )
    assert response.status_code == 200
    payload = response.json()
    assert [p["name"] for p in payload["added"]] == ["reqeusts"]
    assert [(p["name"], p["old_version"], p["version"]) for p in payload["changed"]] == [
        ("flask", "==3.0.3", ">=3.0")
    ]
    assert [f["code"] for f in payload["new_findings"]] == ["TYPOSQUATTING", "UNPINNED_VERSION"]
    assert payload["score_delta"] == 40
    assert payload["decision_changed"] is True  # 0 -> 40 (Orta / İnceleme gerekli)


def test_diff_multipart_file_aliases_old_and_new(client) -> None:
    response = client.post(
        "/api/diff",
        files={
            "old": ("requirements.txt", b"flask==3.0.3\n", "text/plain"),
            "new": ("requirements.txt", b"flask==3.0.4\n", "text/plain"),
        },
    )
    assert response.status_code == 200
    assert response.json()["changed"][0]["name"] == "flask"


def test_diff_multipart_sample_and_file_mix(client) -> None:
    response = client.post(
        "/api/diff",
        files={
            "old_sample": (None, CLEAN),
            "new_sample": (None, MIXED),
        },
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["old_filename"] == CLEAN and payload["new_filename"] == MIXED
    assert payload["score_delta"] == 83

    mixed = client.post(
        "/api/diff",
        files={
            "old_sample": (None, MIXED),
            "new_file": ("requirements.txt", b"requests==2.32.3\nflask==3.0.3\n", "text/plain"),
        },
    )
    assert mixed.status_code == 200
    assert mixed.json()["new_filename"] == "requirements.txt"
    assert mixed.json()["score_delta"] == -83
    assert len(mixed.json()["removed"]) == 3


def test_diff_multipart_content_and_filename_fields(client) -> None:
    response = client.post(
        "/api/diff",
        files={
            "old_filename": (None, "requirements.txt"),
            "old_content": (None, "flask==3.0.3\n"),
            "new_filename": (None, "gereksinimler-ğ.txt"),
            "new_content": (None, "flask==3.0.3\nrequests==2.32.3\n"),
        },
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["new_filename"] == "gereksinimler-ğ.txt"
    assert [p["name"] for p in payload["added"]] == ["requests"]


def test_diff_multipart_package_json_and_pyproject_cross_ecosystem(client) -> None:
    response = client.post(
        "/api/diff",
        files={
            "old_file": ("pyproject.toml", b'[project]\nname = "demo"\ndependencies = ["requests==2.32.3"]\n', "application/toml"),
            "new_file": ("package.json", b'{"dependencies": {"express": "4.19.2"}}', "application/json"),
        },
    )
    assert response.status_code == 200
    payload = response.json()
    assert (payload["old_ecosystem"], payload["new_ecosystem"]) == ("pypi", "npm")
    assert payload["old_manifest_label"] == "pyproject.toml"
    assert payload["new_manifest_label"] == "package.json"
    assert [p["name"] for p in payload["added"]] == ["express"]
    assert [p["name"] for p in payload["removed"]] == ["requests"]


def test_diff_multipart_sample_traversal_is_rejected(client) -> None:
    for bad in ("../backend/main.py", "..\\backend\\main.py", "C:\\Windows\\win.ini", "01_temiz_requirements.txt%00", "unknown.txt"):
        response = client.post(
            "/api/diff",
            files={"old_sample": (None, bad), "new_sample": (None, CLEAN)},
        )
        assert response.status_code == 404, (bad, response.text)
        assert "risk_score" not in response.text


def test_diff_multipart_validation_errors(client) -> None:
    # Yeni taraf eksik
    missing_new = client.post(
        "/api/diff", files={"old_file": ("requirements.txt", b"flask==3.0.3\n", "text/plain")}
    )
    assert missing_new.status_code == 422
    assert "Yeni manifest eksik" in missing_new.json()["detail"]

    # Eski taraf eksik
    missing_old = client.post(
        "/api/diff", files={"new_file": ("requirements.txt", b"flask==3.0.3\n", "text/plain")}
    )
    assert missing_old.status_code == 422
    assert "Eski manifest eksik" in missing_old.json()["detail"]

    # İçerik var ama dosya adı yok
    no_name = client.post(
        "/api/diff",
        files={
            "old_content": (None, "flask==3.0.3\n"),
            "new_sample": (None, CLEAN),
        },
    )
    assert no_name.status_code == 422
    assert "filename" in no_name.json()["detail"]

    # Boş örnek adı
    empty_sample = client.post(
        "/api/diff", files={"old_sample": (None, "   "), "new_sample": (None, CLEAN)}
    )
    assert empty_sample.status_code == 422
    assert "boş olamaz" in empty_sample.json()["detail"]

    # Geçersiz UTF-8 örnek adı
    bad_utf8 = client.post(
        "/api/diff", files={"old_sample": (None, b"\xff\xfe"), "new_sample": (None, CLEAN)}
    )
    assert bad_utf8.status_code == 422
    assert "UTF-8" in bad_utf8.json()["detail"]

    # Geçersiz UTF-8 dosya adı alanı
    bad_name_utf8 = client.post(
        "/api/diff",
        files={
            "old_content": (None, "flask==3.0.3\n"),
            "old_filename": (None, b"\xff\xfe"),
            "new_sample": (None, CLEAN),
        },
    )
    assert bad_name_utf8.status_code == 422
    assert "UTF-8" in bad_name_utf8.json()["detail"]


def test_diff_multipart_boundary_and_media_type_errors(client) -> None:
    no_boundary = client.post(
        "/api/diff", content=b"--x--", headers={"Content-Type": "multipart/form-data"}
    )
    assert no_boundary.status_code == 400
    assert "boundary" in no_boundary.json()["detail"]

    wrong_type = client.post(
        "/api/diff", content=b"abc", headers={"Content-Type": "image/png"}
    )
    assert wrong_type.status_code == 415
    assert "application/json" in wrong_type.json()["detail"]

    plain_text = client.post(
        "/api/diff", content=b"flask==3.0.3\n", headers={"Content-Type": "text/plain"}
    )
    assert plain_text.status_code == 415


def test_diff_multipart_unsupported_manifest_returns_400(client) -> None:
    response = client.post(
        "/api/diff",
        files={
            "old_sample": (None, CLEAN),
            "new_file": ("notlar.bin", "bu bir manifest değil".encode("utf-8"), "application/octet-stream"),
        },
    )
    assert response.status_code == 400
    assert "Yeni manifest taranamadı" in response.json()["detail"]


def test_diff_multipart_empty_file_is_handled(client) -> None:
    response = client.post(
        "/api/diff",
        files={
            "old_file": ("requirements.txt", b"flask==3.0.3\n", "text/plain"),
            "new_file": ("requirements.txt", b"", "text/plain"),
        },
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["new_risk_score"] == 0
    assert [p["name"] for p in payload["removed"]] == ["flask"]


def test_diff_json_exactly_10_mb_per_side_is_accepted(client) -> None:
    clean_10mb = "# " + ("a" * (MAX_UPLOAD_BYTES - 2))
    response = client.post(
        "/api/diff",
        json={
            "old": {"filename": "requirements.txt", "content": clean_10mb},
            "new": {"filename": "requirements.txt", "content": clean_10mb},
        },
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["score_delta"] == 0
    assert payload["added"] == [] and payload["removed"] == []


def test_diff_json_over_10_mb_on_one_side_is_rejected_with_413(client) -> None:
    oversized = "# " + ("a" * (MAX_UPLOAD_BYTES - 1))  # 10 MB + 1 bayt
    response = client.post(
        "/api/diff",
        json={
            "old": {"filename": "requirements.txt", "content": "flask==3.0.3\n"},
            "new": {"filename": "requirements.txt", "content": oversized},
        },
    )
    assert response.status_code == 413
    assert "10 MB" in response.json()["detail"]


def test_diff_multipart_over_10_mb_file_is_rejected_with_413(client) -> None:
    oversized = b"# " + (b"a" * (MAX_UPLOAD_BYTES - 1))
    response = client.post(
        "/api/diff",
        files={
            "old_file": ("requirements.txt", b"flask==3.0.3\n", "text/plain"),
            "new_file": ("requirements.txt", oversized, "text/plain"),
        },
    )
    assert response.status_code == 413
    assert "10 MB" in response.json()["detail"]


def test_diff_multipart_total_body_over_limit_is_rejected_with_413(client) -> None:
    # Her dosya kendi başına 10 MB sınırının altında olsa bile toplam gövde
    # 2 × 10 MB + 1 MB ek yük sınırını aşarsa istek reddedilir.
    chunk = b"a" * (MAX_UPLOAD_BYTES + 600 * 1024)  # ~10.6 MB
    assert 2 * len(chunk) > MAX_DIFF_MULTIPART_BODY_BYTES
    response = client.post(
        "/api/diff",
        files={
            "old_file": ("requirements.txt", chunk, "text/plain"),
            "new_file": ("requirements.txt", chunk, "text/plain"),
        },
    )
    assert response.status_code == 413


def test_diff_limit_constants() -> None:
    assert MAX_UPLOAD_BYTES == 10 * 1024 * 1024 == main_module.MAX_UPLOAD_BYTES
    assert MAX_DIFF_MULTIPART_BODY_BYTES == 21 * 1024 * 1024
    assert MAX_DIFF_JSON_BODY_BYTES == 128 * 1024 * 1024


def test_diff_does_not_modify_samples_and_is_deterministic(client) -> None:
    before = {name: (SAMPLES / name).read_bytes() for name in SAMPLE_NAMES}
    payload = {"old": {"sample": CLEAN}, "new": {"sample": SUSPICIOUS}}
    first = client.post("/api/diff", json=payload)
    second = client.post("/api/diff", json=payload)
    assert first.status_code == second.status_code == 200
    assert first.json() == second.json()
    after = {name: (SAMPLES / name).read_bytes() for name in SAMPLE_NAMES}
    assert before == after


def test_diff_rejects_non_post_methods(client) -> None:
    assert client.get("/api/diff").status_code == 405
    assert client.put("/api/diff").status_code == 405


# ---------------------------------------------------------------------------
# POST /api/export/{format}
# ---------------------------------------------------------------------------

@pytest.fixture()
def scanned_mixed(client):
    response = client.post(f"/api/samples/{MIXED}")
    assert response.status_code == 200
    return response.json()


def test_export_cyclonedx_round_trips_scan_report(client, scanned_mixed) -> None:
    response = client.post("/api/export/cyclonedx", json={"report": scanned_mixed})
    assert response.status_code == 200
    payload = response.json()
    assert payload["format"] == "cyclonedx"
    assert payload["filename"] == "03_karisik_requirements.cdx.json"
    assert payload["media_type"] == "application/json"
    bom = json.loads(payload["content"])
    assert bom["bomFormat"] == "CycloneDX" and bom["specVersion"] == "1.5"
    assert [c["purl"] for c in bom["components"]] == [
        "pkg:pypi/reqeusts",
        "pkg:pypi/flask",
        "pkg:pypi/django@5.0.6",
        "pkg:pypi/pyyaml@6.0.1",
    ]
    expected = render_cyclonedx(scan_manifest((SAMPLES / MIXED).read_bytes(), MIXED))
    assert payload["content"] == expected  # sunucu tarafı SBOM üreticisiyle birebir aynı


def test_export_csv_round_trips_scan_report(client, scanned_mixed) -> None:
    response = client.post("/api/export/csv", json={"report": scanned_mixed})
    assert response.status_code == 200
    payload = response.json()
    assert payload["format"] == "csv"
    assert payload["filename"] == "03_karisik_requirements.csv"
    assert payload["media_type"] == "text/csv"
    expected = render_csv(scan_manifest((SAMPLES / MIXED).read_bytes(), MIXED))
    assert payload["content"] == expected
    rows = list(csv.reader(io.StringIO(payload["content"])))
    assert rows[0][:4] == ["kayit_turu", "seviye", "kod", "baslik"]
    assert len(rows) == 1 + 5 + 4


def test_export_format_is_case_insensitive(client, scanned_mixed) -> None:
    assert client.post("/api/export/CSV", json={"report": scanned_mixed}).status_code == 200
    assert client.post("/api/export/CycloneDX", json={"report": scanned_mixed}).status_code == 200


def test_export_unknown_format_returns_404(client, scanned_mixed) -> None:
    for fmt in ("pdf", "html", "json", "exe"):
        response = client.post(f"/api/export/{fmt}", json={"report": scanned_mixed})
        assert response.status_code == 404
        assert "Desteklenmeyen dışa aktarım biçimi" in response.json()["detail"]
        assert "csv, cyclonedx" in response.json()["detail"]


def test_export_csv_neutralizes_formula_injection_from_report_payload(client) -> None:
    report = {
        "filename": "rapor-demo.json",
        "manifest_type": "package_json",
        "ecosystem": "npm",
        "risk_score": 55,
        "risk_level": "high",
        "risk_label": "Yüksek",
        "decision": "block",
        "decision_label": "Engellendi",
        "summary": "=cmd|' /C calc'!A0",
        "findings": [
            {
                "id": "F-001",
                "code": "SUSPICIOUS_INSTALL_SCRIPT",
                "title": "=HYPERLINK(\"http://evil.invalid\",\"tıkla\")",
                "severity": "critical",
                "category": "install_script",
                "message": "+SUM(A1:A2)",
                "file": "rapor-demo.json",
                "line": 1,
                "package": "@SUM(1,2)",
                "evidence": "-2+3",
                "recommendation": "  =cmd|' /C calc'!A0",
            }
        ],
        "dependencies": [
            {
                "name": "=1+1",
                "version": "+2+3",
                "source": "registry",
                "source_label": "-Kaynak",
                "ecosystem": "npm",
                "section": "\t=1+1",
                "risk": "high",
                "risk_label": "@Risk",
                "risk_codes": ["=KOD"],
            }
        ],
    }
    response = client.post("/api/export/csv", json={"report": report})
    assert response.status_code == 200
    rows = list(csv.reader(io.StringIO(response.json()["content"])))
    assert len(rows) == 3
    for row in rows[1:]:
        assert len(row) == len(rows[0])
        for cell in row:
            stripped = cell.lstrip(" ")
            assert not stripped.startswith(("=", "+", "-", "@", "\t", "\r")), repr(cell)
    risky = [cell for row in rows[1:] for cell in row if cell.lstrip(" ").startswith("'")]
    assert any("HYPERLINK" in cell for cell in risky)
    assert any("cmd|" in cell for cell in risky)
    assert any("SUM(A1:A2)" in cell for cell in risky)
    assert any("=1+1" in cell for cell in risky)


def test_export_cyclonedx_does_not_include_scripts_or_untrusted_summary(client, scanned_mixed) -> None:
    response = client.post("/api/export/cyclonedx", json={"report": scanned_mixed})
    content = response.json()["content"]
    assert "postinstall" not in content and "prepare" not in content
    assert "curl" not in content
    assert "extra-index-url" not in content


def test_export_filename_is_sanitized(client) -> None:
    report = {
        "filename": "../../etc/kötü<ad>.txt",
        "findings": [],
        "dependencies": [],
    }
    for fmt, suffix in (("csv", ".csv"), ("cyclonedx", ".cdx.json")):
        response = client.post(f"/api/export/{fmt}", json={"report": report})
        assert response.status_code == 200
        name = response.json()["filename"]
        assert name.endswith(suffix)
        assert "/" not in name and "\\" not in name and "<" not in name and ">" not in name
        assert ".." not in name
        assert not name.startswith(".")
        assert " " not in name
        assert len(name) <= 60 + len(suffix)

    # Yalnızca sembollerden oluşan adlar "safepkg" ile değiştirilir.
    weird = client.post(
        "/api/export/csv", json={"report": {"filename": "***", "findings": [], "dependencies": []}}
    )
    assert weird.json()["filename"] == "safepkg.csv"


def test_export_minimal_report_and_unknown_values_are_tolerated(client) -> None:
    report = {
        "filename": "asgari.json",
        "risk_score": 999,
        "risk_level": "bilinmeyen",
        "decision": "belirsiz",
        "findings": [
            {
                "id": "X",
                "code": "X",
                "title": "Başlık",
                "severity": "weird",
                "category": "weird",
                "message": "Mesaj",
                "file": "asgari.json",
            }
        ],
        "dependencies": [
            {"name": "paket", "version": "1.0.0", "ecosystem": "pypi", "risk": "weird", "risk_codes": [1, "X", None]}
        ],
    }
    csv_response = client.post("/api/export/csv", json={"report": report})
    assert csv_response.status_code == 200
    rows = list(csv.reader(io.StringIO(csv_response.json()["content"])))
    assert len(rows) == 3

    bom_response = client.post("/api/export/cyclonedx", json={"report": report})
    assert bom_response.status_code == 200
    bom = json.loads(bom_response.json()["content"])
    props = {p["name"]: p["value"] for p in bom["metadata"]["component"]["properties"]}
    assert props["safepkg:risk_score"] == "100"  # 0-100 aralığına sıkıştırılır
    assert props["safepkg:risk_level"] == "bilinmeyen"
    assert bom["components"][0]["purl"] == "pkg:pypi/paket@1.0.0"


@pytest.mark.parametrize(
    "body",
    [
        {"report": {"findings": "x"}},
        {"report": {"findings": {}, "dependencies": []}},
        {"report": {"findings": ["x"]}},
        {"report": {"findings": [], "dependencies": "x"}},
        {"report": {"findings": [], "dependencies": ["x"]}},
        {"report": {"findings": [], "dependencies": [{"version": "1.0.0"}]}},
        {"report": {"findings": [], "dependencies": [{"name": 5}]}},
        {"report": []},
        {"report": "metin"},
        {"report": None},
    ],
)
def test_export_invalid_report_returns_422(client, body) -> None:
    for fmt in ("csv", "cyclonedx"):
        response = client.post(f"/api/export/{fmt}", json=body)
        assert response.status_code == 422, (fmt, body, response.text)
        assert "Rapor verisi geçersiz" in response.json()["detail"]


def test_export_request_body_validation(client) -> None:
    bad_json = client.post("/api/export/csv", content=b"{bozuk", headers={"Content-Type": "application/json"})
    assert bad_json.status_code == 400
    assert "JSON" in bad_json.json()["detail"]

    missing_report = client.post("/api/export/csv", json={"rapor": {}})
    assert missing_report.status_code == 422
    assert "report" in missing_report.json()["detail"]

    non_object = client.post("/api/export/csv", json=["rapor"])
    assert non_object.status_code == 422

    # Biçim kontrolü gövde ayrıştırmasından önce yapılır.
    unknown = client.post("/api/export/pdf", content=b"bozuk", headers={"Content-Type": "application/json"})
    assert unknown.status_code == 404


def test_export_rejects_non_post_methods(client, scanned_mixed) -> None:
    assert client.get("/api/export/csv").status_code == 405
    assert client.put("/api/export/csv", json={"report": scanned_mixed}).status_code == 405


def test_export_does_not_modify_samples(client) -> None:
    before = {name: (SAMPLES / name).read_bytes() for name in SAMPLE_NAMES}
    report = client.post(f"/api/samples/{SUSPICIOUS}").json()
    for fmt in ("csv", "cyclonedx"):
        assert client.post(f"/api/export/{fmt}", json={"report": report}).status_code == 200
    after = {name: (SAMPLES / name).read_bytes() for name in SAMPLE_NAMES}
    assert before == after
