"""Manifest karşılaştırma (diff): compare_reports, çıktı biçimleri ve CLI testleri."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from backend import cli
from backend.diff import compare_reports
from backend.package_scanner import scan_manifest
from backend.reporters import (
    render_diff_json,
    render_diff_report,
    render_diff_text,
    render_report,
)

SAMPLES = Path(__file__).resolve().parents[2] / "samples"
CLEAN = SAMPLES / "01_temiz_requirements.txt"
SUSPICIOUS = SAMPLES / "02_supheli_package.json"
MIXED = SAMPLES / "03_karisik_requirements.txt"


def _scan(path: Path):
    return scan_manifest(path.read_bytes(), path.name)


@pytest.fixture(scope="module")
def clean_to_mixed():
    return compare_reports(_scan(CLEAN), _scan(MIXED))


def _req(text: str):
    return scan_manifest(text, "requirements.txt")


# ---------------------------------------------------------------------------
# compare_reports — temel senaryolar
# ---------------------------------------------------------------------------

def test_clean_to_mixed_lists_added_removed_changed_and_new_findings(clean_to_mixed) -> None:
    diff = clean_to_mixed
    assert diff.tool == "SafePKG" and diff.version == "1.0.0"
    assert diff.old_filename == "01_temiz_requirements.txt"
    assert diff.new_filename == "03_karisik_requirements.txt"
    assert diff.old_manifest_label == "requirements.txt"
    assert diff.new_manifest_label == "requirements.txt"
    assert (diff.old_ecosystem, diff.new_ecosystem) == ("pypi", "pypi")

    assert [(p.name, p.version, p.risk) for p in diff.added] == [
        ("django", "==5.0.6", "clean"),
        ("PyYAML", "==6.0.1", "clean"),
        ("reqeusts", ">=2.31.0", "high"),
    ]
    assert all(p.old_version is None for p in diff.added)
    reqeusts = next(p for p in diff.added if p.name == "reqeusts")
    assert reqeusts.risk_codes == ["TYPOSQUATTING", "UNPINNED_VERSION"]
    assert reqeusts.risk_label == "Yüksek"
    assert reqeusts.source == "registry" and reqeusts.source_label == "Kayıt defteri"
    django = next(p for p in diff.added if p.name == "django")
    assert django.risk_label == "Temiz" and django.risk_codes == []

    assert [(p.name, p.version, p.risk) for p in diff.removed] == [
        ("pydantic", "==2.7.4", "clean"),
        ("requests", "==2.32.3", "clean"),
        ("SQLAlchemy", "==2.0.31", "clean"),
    ]

    assert len(diff.changed) == 1
    flask = diff.changed[0]
    assert flask.name == "flask"
    assert flask.old_version == "==3.0.3"
    assert flask.version == "belirtilmemiş"
    assert flask.risk == "medium" and flask.risk_label == "Orta"
    assert flask.risk_codes == ["UNPINNED_VERSION"]

    assert diff.unchanged_count == 0

    # Risk skoru farkı
    assert (diff.old_risk_score, diff.new_risk_score, diff.score_delta) == (0, 83, 83)
    assert (diff.old_risk_level, diff.new_risk_level) == ("clean", "high")
    assert (diff.old_risk_label, diff.new_risk_label) == ("Temiz", "Yüksek")
    assert (diff.old_decision, diff.new_decision) == ("pass", "block")
    assert (diff.old_decision_label, diff.new_decision_label) == ("Geçti", "Engellendi")
    assert diff.decision_changed is True

    # Yeni ortaya çıkan bulgular: örnek 03'ün 5 bulgusunun tamamı yeni.
    assert [f.id for f in diff.new_findings] == ["F-001", "F-002", "F-003", "F-004", "F-005"]
    assert [f.code for f in diff.new_findings] == [
        "EXTRA_INDEX_URL",
        "TYPOSQUATTING",
        "TRUSTED_HOST",
        "UNPINNED_VERSION",
        "UNPINNED_VERSION",
    ]
    assert all(f.file == "03_karisik_requirements.txt" for f in diff.new_findings)

    assert "3 paket eklendi" in diff.summary
    assert "3 paket kaldırıldı" in diff.summary
    assert "1 paketin sürümü değişti" in diff.summary
    assert "0 → 83 (+83)" in diff.summary
    assert "risk arttı" in diff.summary
    assert "5 yeni bulgu" in diff.summary
    assert "Geçti → Engellendi" in diff.summary


def test_reverse_comparison_improves_and_swaps_lists(clean_to_mixed) -> None:
    reverse = compare_reports(_scan(MIXED), _scan(CLEAN))
    forward = clean_to_mixed
    assert [p.name for p in reverse.added] == [p.name for p in forward.removed]
    assert [p.name for p in reverse.removed] == [p.name for p in forward.added]
    assert [(p.name, p.old_version, p.version) for p in reverse.changed] == [
        ("flask", "belirtilmemiş", "==3.0.3")
    ]
    assert reverse.score_delta == -83
    assert "risk azaldı" in reverse.summary
    assert "-83" in reverse.summary
    assert reverse.new_findings == []  # temiz raporda yeni bulgu yok
    assert reverse.decision_changed is True
    assert reverse.old_risk_score == 83 and reverse.new_risk_score == 0


def test_identical_reports_produce_empty_diff() -> None:
    diff = compare_reports(_scan(SUSPICIOUS), _scan(SUSPICIOUS))
    assert diff.added == [] and diff.removed == [] and diff.changed == []
    assert diff.new_findings == []
    assert diff.unchanged_count == 5
    assert diff.score_delta == 0
    assert diff.decision_changed is False
    assert "0 paket eklendi, 0 paket kaldırıldı, 0 paketin sürümü değişti" in diff.summary
    assert "(+0)" in diff.summary and "risk değişmedi" in diff.summary
    assert "0 yeni bulgu" in diff.summary
    assert "Karar:" not in diff.summary


def test_identical_clean_reports() -> None:
    diff = compare_reports(_scan(CLEAN), _scan(CLEAN))
    assert diff.unchanged_count == 4
    assert diff.score_delta == 0
    assert diff.new_findings == []
    assert diff.old_risk_score == 0 and diff.new_risk_score == 0


def test_npm_version_change_is_detected() -> None:
    old = scan_manifest(
        json.dumps({"dependencies": {"express": "4.19.2", "lodash": "4.17.20", "helmet": "7.1.0"}}),
        "package.json",
    )
    new = scan_manifest(
        json.dumps({"dependencies": {"express": "^4.19.2", "lodash": "4.17.21", "helmet": "7.1.0"}}),
        "package.json",
    )
    diff = compare_reports(old, new)
    assert [(p.name, p.old_version, p.version) for p in diff.changed] == [
        ("express", "4.19.2", "^4.19.2"),
        ("lodash", "4.17.20", "4.17.21"),
    ]
    # express'in yeni aralığı sabitlenmemiş sayılmaz (^4.19.2), lodash da sabit.
    assert all(p.risk == "clean" for p in diff.changed)
    assert diff.added == [] and diff.removed == []
    assert diff.unchanged_count == 1  # helmet
    assert diff.score_delta == 0
    assert diff.new_findings == []


def test_new_risk_version_change_carries_new_finding() -> None:
    old = _req("flask==3.0.3\n")
    new = _req("flask\n")
    diff = compare_reports(old, new)
    assert diff.changed[0].risk == "medium"
    assert [f.code for f in diff.new_findings] == ["UNPINNED_VERSION"]
    assert diff.score_delta == 12
    assert diff.new_risk_score == 12 and diff.new_risk_level == "low"
    assert diff.decision_changed is False  # 12 puan hâlâ "Geçti" bandında
    assert "Geçti →" not in diff.summary


def test_decision_change_pass_to_review_from_new_manifest_level_finding() -> None:
    old = _req("flask\n")  # 12 puan -> Geçti
    new = _req("flask\n--trusted-host pypi.example.invalid\n")  # 12 + 12 = 24 -> hâlâ Geçti
    assert compare_reports(old, new).decision_changed is False
    new2 = _req("flask\n--trusted-host pypi.example.invalid\n--index-url https://pypi.example.invalid/simple\n")
    diff = compare_reports(old, new2)  # 12 + 12 + 28 = 52 -> Engellendi
    assert diff.score_delta == 40
    assert diff.old_decision_label == "Geçti" and diff.new_decision_label == "Engellendi"
    assert diff.decision_changed is True
    assert "Geçti → Engellendi" in diff.summary


def test_new_findings_are_multiset_and_ignore_line_shifts() -> None:
    old = _req("flask\nrequests\n")
    shifted = _req("# yorum\n\nflask\nrequests\n")
    diff = compare_reports(old, shifted)
    assert diff.new_findings == []  # satırlar kaydı ama bulgular aynı
    assert diff.score_delta == 0

    pinned = _req("flask==3.0.3\nrequests==2.32.3\nrich\n")
    more = _req("flask\nrequests\nrich\n")
    diff2 = compare_reports(pinned, more)
    assert sorted(f.package for f in diff2.new_findings) == ["flask", "requests"]
    assert {f.code for f in diff2.new_findings} == {"UNPINNED_VERSION"}


def test_new_finding_for_different_package_is_reported() -> None:
    old = _req("reqeusts==2.32.3\n")
    new = _req("reqeusts==2.32.3\ndjang0==5.0.6\n")
    diff = compare_reports(old, new)
    typos = [f for f in diff.new_findings if f.code == "TYPOSQUATTING"]
    assert [f.package for f in typos] == ["djang0"]
    # reqeusts bulgusu hâlâ var; yeniden "yeni" sayılmaz.
    assert all(f.package != "reqeusts" for f in diff.new_findings)
    assert [p.name for p in diff.added] == ["djang0"]
    assert diff.added[0].risk == "high"


def test_manifest_level_findings_use_multiset_counts() -> None:
    old = _req("--extra-index-url https://a.example.invalid/simple\nflask==3.0.3\n")
    new = _req(
        "--extra-index-url https://a.example.invalid/simple\n"
        "--extra-index-url https://b.example.invalid/simple\n"
        "flask==3.0.3\n"
    )
    diff = compare_reports(old, new)
    new_extras = [f for f in diff.new_findings if f.code == "EXTRA_INDEX_URL"]
    assert len(new_extras) == 1
    assert "b.example.invalid" in (new_extras[0].evidence or "")
    assert len(diff.new_findings) == 1


def test_pypi_underscore_dash_and_case_are_the_same_package() -> None:
    old = _req("flask_cors==3.0.10\nRequests==2.32.3\n")
    new = _req("Flask-Cors==3.0.10\nrequests==2.32.3\n")
    diff = compare_reports(old, new)
    assert diff.added == [] and diff.removed == [] and diff.changed == []
    assert diff.unchanged_count == 2
    assert diff.new_findings == []


def test_duplicate_names_in_lockfile_versions_are_joined_deterministically() -> None:
    def lock(versions: dict[str, str]) -> str:
        packages = {f"node_modules/lodas-{key}": {"version": v, "integrity": "sha512-x", "name": "lodas"} for key, v in versions.items()}
        return json.dumps({"lockfileVersion": 3, "packages": packages})

    old = scan_manifest(lock({"a": "4.17.20"}), "package-lock.json")
    new = scan_manifest(lock({"a": "4.17.20", "b": "4.17.21"}), "package-lock.json")
    diff = compare_reports(old, new)
    assert len(diff.changed) == 1
    assert diff.changed[0].name == "lodas"
    assert diff.changed[0].old_version == "4.17.20"
    assert diff.changed[0].version == "4.17.20, 4.17.21"
    # Aynı sürüm kümesi (farklı sırada eklense bile) değişmemiş sayılır.
    same = scan_manifest(lock({"a": "4.17.20", "b": "4.17.21", "c": "4.17.21"}), "package-lock.json")
    assert compare_reports(new, same).changed == []
    assert compare_reports(new, same).unchanged_count == 1


def test_diff_with_rules_affected_reports() -> None:
    old = scan_manifest("reqeusts==2.32.3\n", "requirements.txt")
    new = scan_manifest(
        "reqeusts==2.32.3\nevil-pkg==1.0.0\n", "requirements.txt", rules={"blocked_packages": ["evil-pkg"]}
    )
    diff = compare_reports(old, new)
    assert [p.name for p in diff.added] == ["evil-pkg"]
    assert diff.added[0].risk == "high"
    assert [f.code for f in diff.new_findings] == ["BLOCKED_PACKAGE"]
    assert diff.new_decision == "block"
    # Eski skor 28 (TYPOSQUATTING), yeni skor 28 + 28 = 56 (TYPOSQUATTING + BLOCKED_PACKAGE).
    assert (diff.old_risk_score, diff.new_risk_score, diff.score_delta) == (28, 56, 28)


def test_compare_reports_requires_scan_reports() -> None:
    report = _scan(CLEAN)
    with pytest.raises(TypeError):
        compare_reports(report, {"risk_score": 0})  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        compare_reports("x", report)  # type: ignore[arg-type]


def test_compare_reports_is_deterministic(clean_to_mixed) -> None:
    first = compare_reports(_scan(CLEAN), _scan(MIXED)).to_dict()
    second = compare_reports(_scan(CLEAN), _scan(MIXED)).to_dict()
    assert first == second
    assert first == clean_to_mixed.to_dict()


# ---------------------------------------------------------------------------
# Diff çıktı biçimleri
# ---------------------------------------------------------------------------

def test_render_diff_json_round_trips(clean_to_mixed) -> None:
    rendered = render_diff_json(clean_to_mixed)
    payload = json.loads(rendered)
    assert payload == clean_to_mixed.to_dict()
    assert "Yüksek" in rendered and "\\u" not in rendered
    assert payload["score_delta"] == 83


def test_render_diff_text_sections(clean_to_mixed) -> None:
    text = render_diff_text(clean_to_mixed)
    for fragment in (
        "SafePKG v1.0.0 — Manifest Karşılaştırması (Diff)",
        "Eski manifest : 01_temiz_requirements.txt",
        "Yeni manifest : 03_karisik_requirements.txt",
        "Risk skoru    : 0 → 83 (+83) — risk arttı",
        "Eklenen paketler (3)",
        "Kaldırılan paketler (3)",
        "Sürümü değişen paketler (1)",
        "Yeni ortaya çıkan bulgular (5)",
        "+ reqeusts (>=2.31.0) — risk: Yüksek [TYPOSQUATTING, UNPINNED_VERSION]",
        "- requests (==2.32.3) — risk: Temiz",
        "~ flask: ==3.0.3 → belirtilmemiş — risk: Orta [UNPINNED_VERSION]",
        "Değişmeyen paket sayısı: 0",
        "EXTRA_INDEX_URL",
    ):
        assert fragment in text, fragment
    assert text.rstrip().endswith("=" * 72)


def test_render_diff_text_empty_states() -> None:
    diff = compare_reports(_scan(CLEAN), _scan(CLEAN))
    text = render_diff_text(diff)
    assert "Eklenen paket yok." in text
    assert "Kaldırılan paket yok." in text
    assert "Sürümü değişen paket yok." in text
    assert "Yeni bulgu yok." in text
    assert "(+0) — risk değişmedi" in text


def test_render_diff_report_formats(clean_to_mixed) -> None:
    assert render_diff_report(clean_to_mixed, "text") == render_diff_text(clean_to_mixed) + "\n"
    assert render_diff_report(clean_to_mixed, "json") == render_diff_json(clean_to_mixed) + "\n"
    assert json.loads(render_diff_report(clean_to_mixed, "json"))["new_risk_score"] == 83
    with pytest.raises(ValueError):
        render_diff_report(clean_to_mixed, "csv")
    # Normal tarama raporu render_report ile "diff" biçimi desteklemez; ayrı fonksiyon kullanılır.
    with pytest.raises(ValueError):
        render_report(_scan(CLEAN), "diff")


def test_diff_text_does_not_leak_credentials_in_evidence() -> None:
    old = _req("flask==3.0.3\n")
    new = scan_manifest(
        "--extra-index-url https://user:gizli-sifre@packages.example.invalid/simple?token=gizli-token\nflask==3.0.3\n",
        "requirements.txt",
    )
    diff = compare_reports(old, new)
    rendered = render_diff_text(diff) + render_diff_json(diff)
    assert "gizli-sifre" not in rendered
    assert "gizli-token" not in rendered
    assert "***@" in rendered


# ---------------------------------------------------------------------------
# CLI: safepkg diff
# ---------------------------------------------------------------------------

def test_cli_diff_default_text_output(capsys) -> None:
    assert cli.main(["diff", str(CLEAN), str(MIXED)]) == cli.EXIT_OK
    captured = capsys.readouterr()
    assert captured.err == ""
    assert "SafePKG v1.0.0 — Manifest Karşılaştırması (Diff)" in captured.out
    assert "Risk skoru    : 0 → 83 (+83)" in captured.out
    assert "Yeni ortaya çıkan bulgular (5)" in captured.out


def test_cli_diff_json_flag(capsys) -> None:
    assert cli.main(["diff", str(CLEAN), str(SUSPICIOUS), "--json"]) == cli.EXIT_OK
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert payload["old_filename"] == "01_temiz_requirements.txt"
    assert payload["new_filename"] == "02_supheli_package.json"
    assert payload["old_ecosystem"] == "pypi" and payload["new_ecosystem"] == "npm"
    assert payload["new_risk_score"] == 100
    assert payload["score_delta"] == 100
    assert len(payload["added"]) == 5 and len(payload["removed"]) == 4
    assert len(payload["new_findings"]) == 7


def test_cli_diff_output_json_by_extension(tmp_path: Path, capsys) -> None:
    target = tmp_path / "karsilastirma.json"
    assert cli.main(["diff", str(CLEAN), str(MIXED), "--output", str(target)]) == cli.EXIT_OK
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "Karşılaştırma raporu yazıldı" in captured.err
    assert "karsilastirma.json (json)" in captured.err
    payload = json.loads(target.read_text(encoding="utf-8"))
    assert payload["score_delta"] == 83


def test_cli_diff_output_text_by_extension_and_short_flag(tmp_path: Path, capsys) -> None:
    target = tmp_path / "karsilastirma.txt"
    assert cli.main(["diff", str(MIXED), str(CLEAN), "-o", str(target)]) == cli.EXIT_OK
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "Karşılaştırma raporu yazıldı" in captured.err
    assert "(text)" in captured.err
    text = target.read_text(encoding="utf-8")
    assert text.startswith("=" * 72) and "risk azaldı" in text


def test_cli_diff_json_overrides_output_extension(tmp_path: Path, capsys) -> None:
    target = tmp_path / "karsilastirma.txt"
    assert cli.main(["diff", str(CLEAN), str(MIXED), "--json", f"--output={target}"]) == cli.EXIT_OK
    assert capsys.readouterr().out == ""
    assert json.loads(target.read_text(encoding="utf-8"))["new_risk_score"] == 83


def test_cli_diff_with_rules_file(tmp_path: Path, capsys) -> None:
    rules = tmp_path / "rules.json"
    rules.write_text(
        json.dumps({"allowed_packages": ["reqeusts"], "blocked_packages": ["flask"]}), encoding="utf-8"
    )
    old = tmp_path / "eski.txt"
    new = tmp_path / "yeni.txt"
    old.write_text("reqeusts==2.32.3\nflask==3.0.3\n", encoding="utf-8")
    new.write_text("reqeusts==2.32.3\nflask==3.0.4\n", encoding="utf-8")

    assert cli.main(["diff", str(old), str(new), "--rules", str(rules), "--json"]) == cli.EXIT_OK
    payload = json.loads(capsys.readouterr().out)
    assert payload["old_risk_score"] == 28  # eski: yalnızca TYPOSQUATTING (reqeusts) -> izinli; flask blocked -> 28
    assert [f["code"] for f in payload["new_findings"]] == []  # flask her iki tarafta da engelli
    assert payload["changed"][0]["name"] == "flask"
    assert payload["changed"][0]["risk"] == "high"
    assert payload["changed"][0]["risk_codes"] == ["BLOCKED_PACKAGE"]
    assert payload["old_decision"] == "block" and payload["new_decision"] == "block"


def test_cli_diff_missing_files_return_error_exit_code(tmp_path: Path, capsys) -> None:
    missing = str(tmp_path / "yok.txt")
    assert cli.main(["diff", missing, str(CLEAN)]) == cli.EXIT_ERROR
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "Hata: Eski manifest: Dosya bulunamadı:" in captured.err

    assert cli.main(["diff", str(CLEAN), missing]) == cli.EXIT_ERROR
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "Hata: Yeni manifest: Dosya bulunamadı:" in captured.err


def test_cli_diff_directory_and_unsupported_manifest_errors(tmp_path: Path, capsys) -> None:
    assert cli.main(["diff", str(tmp_path), str(CLEAN)]) == cli.EXIT_ERROR
    assert "Eski manifest: Belirtilen yol bir dosya değil" in capsys.readouterr().err

    notes = tmp_path / "notlar.bin"
    notes.write_text("bu bir manifest değil", encoding="utf-8")
    assert cli.main(["diff", str(CLEAN), str(notes)]) == cli.EXIT_ERROR
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "Yeni manifest: Desteklenmeyen manifest" in captured.err


def test_cli_diff_invalid_or_missing_rules(tmp_path: Path, capsys) -> None:
    broken = tmp_path / "bozuk.json"
    broken.write_text("{bozuk", encoding="utf-8")
    assert cli.main(["diff", str(CLEAN), str(MIXED), "--rules", str(broken)]) == cli.EXIT_ERROR
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "Hata: Geçersiz kural seti" in captured.err
    assert "JSON" in captured.err

    assert cli.main(["diff", str(CLEAN), str(MIXED), "--rules", str(tmp_path / "yok.json")]) == cli.EXIT_ERROR
    assert "Kural dosyası bulunamadı" in capsys.readouterr().err


def test_cli_diff_unwritable_output(tmp_path: Path, capsys) -> None:
    target = tmp_path / "olmayan-klasor" / "diff.json"
    assert cli.main(["diff", str(CLEAN), str(MIXED), "--output", str(target)]) == cli.EXIT_ERROR
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "Rapor yazılamadı" in captured.err


def test_cli_diff_rejects_over_10_mb_input(tmp_path: Path, capsys) -> None:
    from backend.package_scanner import MAX_MANIFEST_BYTES

    big = tmp_path / "buyuk.txt"
    big.write_bytes(b"a" * (MAX_MANIFEST_BYTES + 1))
    assert cli.main(["diff", str(big), str(CLEAN)]) == cli.EXIT_ERROR
    captured = capsys.readouterr()
    assert "10 MB" in captured.err
    assert "Eski manifest" in captured.err


def test_cli_diff_does_not_modify_inputs(tmp_path: Path) -> None:
    before = {path.name: path.read_bytes() for path in (CLEAN, MIXED)}
    assert cli.main(["diff", str(CLEAN), str(MIXED), "--json", "--output", str(tmp_path / "d.json")]) == 0
    after = {path.name: path.read_bytes() for path in (CLEAN, MIXED)}
    assert before == after
