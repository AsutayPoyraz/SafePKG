"""CycloneDX 1.5 JSON (SBOM) dışa aktarımı ve CLI --format cyclonedx testleri."""

from __future__ import annotations

import json
import uuid
from pathlib import Path

import pytest

from backend import cli
from backend.package_scanner import scan_manifest
from backend.reporters import (
    REPORT_FORMATS,
    format_from_output_path,
    render_cyclonedx,
    render_report,
)

SAMPLES = Path(__file__).resolve().parents[2] / "samples"
CLEAN = SAMPLES / "01_temiz_requirements.txt"
SUSPICIOUS = SAMPLES / "02_supheli_package.json"
MIXED = SAMPLES / "03_karisik_requirements.txt"


def _scan(path: Path):
    return scan_manifest(path.read_bytes(), path.name)


def _bom(path: Path) -> dict:
    return json.loads(render_cyclonedx(_scan(path)))


def _components_by_name(bom: dict, name: str) -> list[dict]:
    return [c for c in bom["components"] if c["name"] == name]


# ---------------------------------------------------------------------------
# CycloneDX yapısı
# ---------------------------------------------------------------------------

def test_cyclonedx_top_level_structure_for_clean_sample() -> None:
    bom = _bom(CLEAN)
    assert list(bom.keys()) == ["bomFormat", "specVersion", "serialNumber", "version", "metadata", "components"]
    assert bom["bomFormat"] == "CycloneDX"
    assert bom["specVersion"] == "1.5"
    assert bom["version"] == 1
    assert bom["serialNumber"].startswith("urn:uuid:")
    uuid.UUID(bom["serialNumber"][len("urn:uuid:"):])  # geçerli UUID

    metadata = bom["metadata"]
    # Determinizm için timestamp bilinçli olarak yoktur.
    assert "timestamp" not in metadata
    tools = metadata["tools"]["components"]
    assert tools == [{"type": "application", "name": "SafePKG", "version": "1.0.0"}]
    component = metadata["component"]
    assert component["type"] == "application"
    assert component["name"] == "01_temiz_requirements.txt"
    props = {item["name"]: item["value"] for item in component["properties"]}
    assert props["safepkg:manifest_type"] == "requirements"
    assert props["safepkg:risk_score"] == "0"
    assert props["safepkg:risk_level"] == "clean"
    assert props["safepkg:decision"] == "pass"
    assert props["safepkg:finding_count"] == "0"
    assert "style" not in bom and "vulnerabilities" not in bom  # minimal SBOM


def test_cyclonedx_components_for_clean_pypi_sample() -> None:
    bom = _bom(CLEAN)
    assert len(bom["components"]) == 4
    assert [(c["name"], c["version"], c["purl"]) for c in bom["components"]] == [
        ("requests", "2.32.3", "pkg:pypi/requests@2.32.3"),
        ("flask", "3.0.3", "pkg:pypi/flask@3.0.3"),
        ("SQLAlchemy", "2.0.31", "pkg:pypi/sqlalchemy@2.0.31"),
        ("pydantic", "2.7.4", "pkg:pypi/pydantic@2.7.4"),
    ]
    for component in bom["components"]:
        assert component["type"] == "library"
        assert component["bom-ref"] == component["purl"]
        props = {item["name"]: item["value"] for item in component["properties"]}
        assert props["safepkg:ecosystem"] == "pypi"
        assert props["safepkg:risk"] == "clean"
        assert props["safepkg:source"] == "registry"
        assert props["safepkg:section"] == "requirements"
        assert props["safepkg:declared_version"].startswith("==")
        assert "safepkg:risk_codes" not in props
    # Tüm bom-ref değerleri benzersizdir.
    refs = [c["bom-ref"] for c in bom["components"]]
    assert len(refs) == len(set(refs))


def test_cyclonedx_sample_02_components_and_risk_properties() -> None:
    bom = _bom(SUSPICIOUS)
    assert len(bom["components"]) == 5
    names = [c["name"] for c in bom["components"]]
    assert names == ["lodas", "axois", "express", "helmet", "typescript"]

    lodas = _components_by_name(bom, "lodas")[0]
    assert lodas["version"] == "latest"
    assert lodas["purl"] == "pkg:npm/lodas"  # somut olmayan sürüm purl'a eklenmez
    lodas_props = {item["name"]: item["value"] for item in lodas["properties"]}
    assert lodas_props["safepkg:ecosystem"] == "npm"
    assert lodas_props["safepkg:risk"] == "high"
    assert lodas_props["safepkg:risk_codes"] == "TYPOSQUATTING, UNPINNED_VERSION"
    assert lodas_props["safepkg:section"] == "dependencies"

    express = _components_by_name(bom, "express")[0]
    assert express["version"] == "^4.19.2"
    assert express["purl"] == "pkg:npm/express"

    helmet = _components_by_name(bom, "helmet")[0]
    assert helmet["version"].startswith("git+https://github.com/helmetjs/helmet.git")
    assert helmet["purl"] == "pkg:npm/helmet"
    helmet_props = {item["name"]: item["value"] for item in helmet["properties"]}
    assert helmet_props["safepkg:source"] == "git"
    assert helmet_props["safepkg:risk_codes"] == "GIT_DEPENDENCY"

    typescript = _components_by_name(bom, "typescript")[0]
    assert typescript["version"] == "5.5.4"
    assert typescript["purl"] == "pkg:npm/typescript@5.5.4"
    typescript_props = {item["name"]: item["value"] for item in typescript["properties"]}
    assert typescript_props["safepkg:section"] == "devDependencies"
    assert "safepkg:declared_version" not in typescript_props  # bildirilen sürüm zaten sade
    assert "safepkg:risk_codes" not in typescript_props

    meta_props = {item["name"]: item["value"] for item in bom["metadata"]["component"]["properties"]}
    assert meta_props["safepkg:risk_score"] == "100"
    assert meta_props["safepkg:decision"] == "block"
    assert meta_props["safepkg:finding_count"] == "7"


def test_cyclonedx_sample_03_purls_and_turkish_characters() -> None:
    bom = _bom(MIXED)
    assert [(c["name"], c["purl"]) for c in bom["components"]] == [
        ("reqeusts", "pkg:pypi/reqeusts"),
        ("flask", "pkg:pypi/flask"),
        ("django", "pkg:pypi/django@5.0.6"),
        ("PyYAML", "pkg:pypi/pyyaml@6.0.1"),
    ]
    rendered = render_cyclonedx(_scan(MIXED))
    assert "Yüksek" not in rendered  # SBOM içinde Türkçe risk etiketi yok, makine kodları var
    assert '"safepkg:risk": "high"' in rendered or '"value": "high"' in rendered


def test_scoped_npm_names_and_v_prefix_encoding() -> None:
    report = scan_manifest(
        json.dumps(
            {
                "dependencies": {
                    "@types/node": "20.14.0",
                    "@types/react": "^18.3.0",
                    "lodash": "v4.17.21",
                }
            }
        ),
        "package.json",
    )
    bom = json.loads(render_cyclonedx(report))
    assert [(c["name"], c["version"], c["purl"]) for c in bom["components"]] == [
        ("@types/node", "20.14.0", "pkg:npm/%40types/node@20.14.0"),
        ("@types/react", "^18.3.0", "pkg:npm/%40types/react"),
        ("lodash", "v4.17.21", "pkg:npm/lodash@4.17.21"),
    ]


@pytest.mark.parametrize(
    ("content", "filename", "expected_version", "expected_purl"),
    [
        ("requests===2.32.3\n", "requirements.txt", "2.32.3", "pkg:pypi/requests@2.32.3"),
        ("flask==3.0.3\n", "requirements.txt", "3.0.3", "pkg:pypi/flask@3.0.3"),
        ("flask\n", "requirements.txt", "0.0.0", "pkg:pypi/flask"),
        ("flask>=1.0\n", "requirements.txt", ">=1.0", "pkg:pypi/flask"),
        ("flask==3.0.*\n", "requirements.txt", "3.0.*", "pkg:pypi/flask"),
        ('{"dependencies": {"express": "*"}}', "package.json", "*", "pkg:npm/express"),
        ('{"dependencies": {"express": "1.2.3-beta.1"}}', "package.json", "1.2.3-beta.1", "pkg:npm/express@1.2.3-beta.1"),
        ('{"dependencies": {"express": "1.2.3+build.5"}}', "package.json", "1.2.3+build.5", "pkg:npm/express@1.2.3+build.5"),
        ('{"dependencies": {"express": "workspace:*"}}', "package.json", "workspace:*", "pkg:npm/express"),
    ],
)
def test_sbom_version_and_purl_handling(
    content: str, filename: str, expected_version: str, expected_purl: str
) -> None:
    bom = json.loads(render_cyclonedx(scan_manifest(content, filename)))
    assert len(bom["components"]) == 1
    component = bom["components"][0]
    assert component["version"] == expected_version
    assert component["purl"] == expected_purl


def test_pypi_missing_version_placeholder_and_underscore_canonicalization() -> None:
    bom = json.loads(render_cyclonedx(scan_manifest("flask_cors\n", "requirements.txt")))
    component = bom["components"][0]
    assert component["name"] == "flask_cors"
    # Sürüm belirtilmemişse CycloneDX'in zorunlu "version" alanı için 0.0.0 yer tutucusu
    # kullanılır; purl sürüm içermez.
    assert component["version"] == "0.0.0"
    assert component["purl"] == "pkg:pypi/flask-cors"
    props = {item["name"]: item["value"] for item in component["properties"]}
    assert props["safepkg:declared_version"] == "belirtilmemiş"


def test_poetry_components_in_sbom() -> None:
    content = """
[tool.poetry.dependencies]
python = "^3.11"
requests = "2.32.3"
localpkg = { path = "../localpkg" }
"""
    bom = json.loads(render_cyclonedx(scan_manifest(content, "pyproject.toml")))
    assert [(c["name"], c["version"], c["purl"]) for c in bom["components"]] == [
        ("requests", "2.32.3", "pkg:pypi/requests@2.32.3"),
        ("localpkg", "file:../localpkg", "pkg:pypi/localpkg"),
    ]
    props = {item["name"]: item["value"] for item in bom["components"][1]["properties"]}
    assert props["safepkg:source"] == "file"


def test_identical_lockfile_entries_are_deduplicated_and_refs_stay_unique() -> None:
    packages = {
        "node_modules/a/node_modules/lodas": {
            "name": "lodas",
            "version": "4.17.21",
            "resolved": "https://registry.npmjs.org/lodas/-/lodas-4.17.21.tgz",
            "integrity": "sha512-a",
        },
        "node_modules/lodas": {
            "name": "lodas",
            "version": "4.17.21",
            "resolved": "https://registry.npmjs.org/lodas/-/lodas-4.17.21.tgz",
            "integrity": "sha512-b",
        },
        "node_modules/b/node_modules/lodas": {
            "name": "lodas",
            "version": "4.17.20",
            "resolved": "https://registry.npmjs.org/lodas/-/lodas-4.17.20.tgz",
            "integrity": "sha512-c",
        },
    }
    report = scan_manifest(json.dumps({"lockfileVersion": 3, "packages": packages}), "package-lock.json")
    assert report.total_dependencies == 3
    bom = json.loads(render_cyclonedx(report))
    assert [(c["version"], c["purl"]) for c in bom["components"]] == [
        ("4.17.21", "pkg:npm/lodas@4.17.21"),
        ("4.17.20", "pkg:npm/lodas@4.17.20"),
    ]
    assert len({c["bom-ref"] for c in bom["components"]}) == 2


def test_same_package_in_two_sections_gets_unique_bom_refs() -> None:
    content = json.dumps(
        {"dependencies": {"express": "4.19.2"}, "devDependencies": {"express": "4.19.2"}}
    )
    bom = json.loads(render_cyclonedx(scan_manifest(content, "package.json")))
    assert [(c["bom-ref"], c["purl"]) for c in bom["components"]] == [
        ("pkg:npm/express@4.19.2", "pkg:npm/express@4.19.2"),
        ("pkg:npm/express@4.19.2#2", "pkg:npm/express@4.19.2"),
    ]
    sections = [{p["name"]: p["value"] for p in c["properties"]}["safepkg:section"] for c in bom["components"]]
    assert sections == ["dependencies", "devDependencies"]


def test_empty_manifest_produces_valid_empty_bom() -> None:
    bom = json.loads(render_cyclonedx(scan_manifest("# yalnızca yorum\n", "requirements.txt")))
    assert bom["bomFormat"] == "CycloneDX" and bom["components"] == []


def test_cyclonedx_output_is_deterministic() -> None:
    report = _scan(SUSPICIOUS)
    first = render_cyclonedx(report)
    second = render_cyclonedx(report)
    assert first == second
    # Aynı içerikten üretilen yeni rapor nesnesi de aynı SBOM'u ve serialNumber'ı verir.
    assert render_cyclonedx(_scan(SUSPICIOUS)) == first
    # Farklı içerik farklı serialNumber üretir.
    assert _bom(SUSPICIOUS)["serialNumber"] != _bom(MIXED)["serialNumber"]
    # Geçerli UTF-8 JSON, kaçışlanmamış Türkçe yok ama ASCII dışı da güvenle çözülür.
    json.loads(first)


def test_cyclonedx_keeps_untrusted_names_as_json_data_not_html() -> None:
    content = json.dumps(
        {
            "dependencies": {"<script>alert(1)</script>": "1.0.0"},
            "scripts": {"postinstall": "</script><img src=x onerror=alert(1)>"},
        }
    )
    report = scan_manifest(content, "package.json")
    rendered = render_cyclonedx(report)
    # Çıktı bir JSON belgesidir; HTML belgesi veya etiket bağlamı oluşmaz.
    assert rendered.lstrip().startswith("{")
    assert "<!DOCTYPE" not in rendered and "<html" not in rendered.lower()
    bom = json.loads(rendered)
    component = bom["components"][0]
    # Ad JSON içinde düz veri olarak kalır; purl'da özel karakterler yüzde kodlanır.
    assert component["name"] == "<script>alert(1)</script>"
    assert component["purl"] == "pkg:npm/%3Cscript%3Ealert%281%29%3C/script%3E@1.0.0"
    # Script komutu SBOM'a hiç girmez (yalnızca bağımlılıklar ve risk özeti aktarılır).
    assert "onerror" not in rendered and "postinstall" not in rendered


# ---------------------------------------------------------------------------
# Biçim seçimi
# ---------------------------------------------------------------------------

def test_report_formats_include_cyclonedx() -> None:
    assert "cyclonedx" in REPORT_FORMATS
    report = _scan(CLEAN)
    rendered = render_report(report, "cyclonedx")
    assert rendered.endswith("\n")
    assert json.loads(rendered)["specVersion"] == "1.5"
    assert render_report(report, "cyclonedx") == render_cyclonedx(report) + "\n"


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("sbom.json", "json"),
        ("sbom.cdx.json", "cyclonedx"),
        ("SBOM.CDX.JSON", "cyclonedx"),
        ("sbom.cyclonedx.json", "cyclonedx"),
        ("sbom.cdx", "cyclonedx"),
        ("rapor.md", "markdown"),
        ("rapor.csv", "csv"),
        ("rapor.html", "html"),
        ("rapor.txt", "text"),
        ("rapor.bilinmeyen", "text"),
    ],
)
def test_format_from_output_path_cyclonedx_extensions(path: str, expected: str) -> None:
    assert format_from_output_path(path) == expected


# ---------------------------------------------------------------------------
# CLI: --format cyclonedx
# ---------------------------------------------------------------------------

def test_cli_scan_format_cyclonedx_with_output(tmp_path: Path, capsys) -> None:
    target = tmp_path / "sbom.json"
    assert cli.main(["scan", str(MIXED), "--format", "cyclonedx", "--output", str(target)]) == cli.EXIT_OK
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "Rapor yazıldı" in captured.err
    assert "sbom.json (cyclonedx)" in captured.err
    bom = json.loads(target.read_text(encoding="utf-8"))
    assert bom["bomFormat"] == "CycloneDX" and bom["specVersion"] == "1.5"
    assert [c["purl"] for c in bom["components"]] == [
        "pkg:pypi/reqeusts",
        "pkg:pypi/flask",
        "pkg:pypi/django@5.0.6",
        "pkg:pypi/pyyaml@6.0.1",
    ]
    assert [c["version"] for c in bom["components"]] == [">=2.31.0", "0.0.0", "5.0.6", "6.0.1"]


def test_cli_scan_format_cyclonedx_to_stdout_is_pure_json(capsys) -> None:
    assert cli.main(["scan", str(CLEAN), "--format", "cyclonedx"]) == cli.EXIT_OK
    captured = capsys.readouterr()
    assert captured.err == ""
    bom = json.loads(captured.out)
    assert bom["specVersion"] == "1.5"
    assert len(bom["components"]) == 4


def test_cli_scan_output_cdx_json_selects_cyclonedx_without_format_flag(tmp_path: Path, capsys) -> None:
    target = tmp_path / "sbom.cdx.json"
    assert cli.main(["scan", str(CLEAN), "--output", str(target)]) == cli.EXIT_OK
    assert "(cyclonedx)" in capsys.readouterr().err
    bom = json.loads(target.read_text(encoding="utf-8"))
    assert bom["bomFormat"] == "CycloneDX"


def test_cli_scan_explicit_format_overrides_extension(tmp_path: Path, capsys) -> None:
    target = tmp_path / "rapor.cdx.json"
    assert cli.main(["scan", str(CLEAN), "--format", "json", "--output", str(target)]) == cli.EXIT_OK
    assert "(json)" in capsys.readouterr().err
    payload = json.loads(target.read_text(encoding="utf-8"))
    assert payload["tool"] == "SafePKG" and payload["risk_score"] == 0  # ScanReport JSON, SBOM değil
    assert "bomFormat" not in payload


def test_cli_scan_format_and_json_flag_are_mutually_exclusive(capsys) -> None:
    with pytest.raises(SystemExit) as excinfo:
        cli.main(["scan", str(CLEAN), "--json", "--format", "cyclonedx"])
    assert excinfo.value.code == 2
    assert "not allowed with argument" in capsys.readouterr().err


def test_cli_scan_rejects_unknown_format(capsys) -> None:
    with pytest.raises(SystemExit) as excinfo:
        cli.main(["scan", str(CLEAN), "--format", "pdf"])
    assert excinfo.value.code == 2
    err = capsys.readouterr().err
    assert "invalid choice" in err and "cyclonedx" in err


def test_cli_scan_format_cyclonedx_with_rules_and_fail_threshold(tmp_path: Path, capsys) -> None:
    rules = tmp_path / "rules.json"
    rules.write_text(json.dumps({"allowed_packages": ["reqeusts"]}), encoding="utf-8")
    target = tmp_path / "sbom.json"
    assert (
        cli.main(
            ["scan", str(MIXED), "--format", "cyclonedx", "--rules", str(rules), "--output", str(target), "--fail-on-score", "40"]
        )
        == cli.EXIT_THRESHOLD
    )
    captured = capsys.readouterr()
    assert "Rapor yazıldı" in captured.err
    assert "Eşik aşıldı" in captured.err
    bom = json.loads(target.read_text(encoding="utf-8"))
    meta = {p["name"]: p["value"] for p in bom["metadata"]["component"]["properties"]}
    # İzinli liste sonrası: EXTRA_INDEX_URL 28 + TRUSTED_HOST 12 + UNPINNED (flask) 12 = 52 -> Engellendi
    assert meta["safepkg:risk_score"] == "52"
    assert meta["safepkg:decision"] == "block"
    reqeusts = next(c for c in bom["components"] if c["name"] == "reqeusts")
    props = {p["name"]: p["value"] for p in reqeusts["properties"]}
    assert props["safepkg:risk"] == "clean"
    assert "safepkg:risk_codes" not in props


def test_cli_scan_existing_formats_unchanged_with_format_flag(tmp_path: Path, capsys) -> None:
    target_md = tmp_path / "rapor.md"
    assert cli.main(["scan", str(CLEAN), "--format", "markdown", "--output", str(target_md)]) == cli.EXIT_OK
    assert "(markdown)" in capsys.readouterr().err
    assert target_md.read_text(encoding="utf-8").startswith("# SafePKG")

    target_html = tmp_path / "rapor.html"
    assert cli.main(["scan", str(SUSPICIOUS), "--format", "html", "--output", str(target_html)]) == cli.EXIT_OK
    assert "(html)" in capsys.readouterr().err
    html_text = target_html.read_text(encoding="utf-8")
    assert "Content-Security-Policy" in html_text and "<script" not in html_text.lower()

    target_csv = tmp_path / "rapor.csv"
    assert cli.main(["scan", str(CLEAN), "--format", "csv", "--output", str(target_csv)]) == cli.EXIT_OK
    assert target_csv.read_text(encoding="utf-8").startswith("kayit_turu,")

    assert cli.main(["scan", str(CLEAN), "--format", "text"]) == cli.EXIT_OK
    assert "SafePKG v1.0.0" in capsys.readouterr().out
