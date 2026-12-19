"""CLI testleri: çıkış kodları, eşikler, çıktı biçimleri ve hata durumları."""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path

import pytest

from backend import cli
from backend.package_scanner import MAX_MANIFEST_BYTES

SAMPLES = Path(__file__).resolve().parents[2] / "samples"
CLEAN = str(SAMPLES / "01_temiz_requirements.txt")
SUSPICIOUS = str(SAMPLES / "02_supheli_package.json")
MIXED = str(SAMPLES / "03_karisik_requirements.txt")


def test_cli_json_output_for_clean_sample(capsys) -> None:
    assert cli.main(["scan", CLEAN, "--json"]) == cli.EXIT_OK
    payload = json.loads(capsys.readouterr().out)
    assert payload["filename"] == "01_temiz_requirements.txt"
    assert payload["risk_score"] == 0
    assert payload["risk_level"] == "clean"
    assert payload["decision"] == "pass"
    assert payload["total_dependencies"] == 4
    assert payload["findings"] == []


def test_cli_default_text_output(capsys) -> None:
    assert cli.main(["scan", MIXED]) == cli.EXIT_OK
    out = capsys.readouterr().out
    assert "SafePKG v1.0.0 — Paket Güvenlik Raporu" in out
    assert "Risk skoru   : 83/100 (Yüksek)" in out
    assert "Karar        : Engellendi" in out
    assert "EXTRA_INDEX_URL" in out
    assert "reqeusts" in out


@pytest.mark.parametrize(
    ("sample", "extra_args", "expected_exit"),
    [
        (CLEAN, ["--fail-on", "low"], 0),
        (CLEAN, ["--fail-on", "info"], 0),
        (CLEAN, ["--fail-on-score", "0"], 1),
        (CLEAN, ["--fail-on-score", "1"], 0),
        (CLEAN, ["--fail-on-score", "50"], 0),
        (MIXED, ["--fail-on", "critical"], 0),
        (MIXED, ["--fail-on", "high"], 1),
        (MIXED, ["--fail-on", "medium"], 1),
        (MIXED, ["--fail-on", "low"], 1),
        (MIXED, ["--fail-on-score", "83"], 1),
        (MIXED, ["--fail-on-score", "84"], 0),
        (MIXED, ["--fail-on-score", "50"], 1),
        (MIXED, ["--fail-on", "critical", "--fail-on-score", "84"], 0),
        (MIXED, ["--fail-on", "critical", "--fail-on-score", "83"], 1),
        (SUSPICIOUS, ["--fail-on", "critical"], 1),
        (SUSPICIOUS, ["--fail-on-score", "100"], 1),
        (SUSPICIOUS, ["--json", "--fail-on", "high"], 1),
    ],
)
def test_cli_fail_thresholds(sample: str, extra_args: list[str], expected_exit: int, capsys) -> None:
    assert cli.main(["scan", sample, *extra_args]) == expected_exit
    captured = capsys.readouterr()
    if expected_exit == 1:
        assert "Eşik aşıldı" in captured.err
    else:
        assert "Eşik aşıldı" not in captured.err


def test_cli_fail_on_score_still_prints_report(capsys) -> None:
    assert cli.main(["scan", MIXED, "--json", "--fail-on-score", "80"]) == 1
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert payload["risk_score"] == 83
    assert "Eşik aşıldı" in captured.err


@pytest.mark.parametrize(
    ("output_name", "checker"),
    [
        ("rapor.json", lambda text: json.loads(text)["risk_score"] == 100),
        ("rapor.md", lambda text: text.startswith("# SafePKG Güvenlik Raporu")),
        ("rapor.csv", lambda text: next(csv.reader(io.StringIO(text)))[0] == "kayit_turu"),
        ("rapor.html", lambda text: "default-src &#x27;none&#x27;" in text and "<script" not in text.lower()),
        ("rapor.txt", lambda text: "SafePKG v1.0.0" in text),
        ("rapor.cikti", lambda text: "SafePKG v1.0.0" in text),
    ],
)
def test_cli_output_format_selected_by_extension(tmp_path: Path, output_name: str, checker, capsys) -> None:
    target = tmp_path / output_name
    assert cli.main(["scan", SUSPICIOUS, "--output", str(target)]) == 0
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "Rapor yazıldı" in captured.err
    text = target.read_text(encoding="utf-8")
    assert checker(text)


def test_cli_json_flag_overrides_output_extension(tmp_path: Path, capsys) -> None:
    target = tmp_path / "rapor.txt"
    assert cli.main(["scan", MIXED, "--json", "--output", str(target)]) == 0
    payload = json.loads(target.read_text(encoding="utf-8"))
    assert payload["risk_score"] == 83
    assert capsys.readouterr().out == ""


def test_cli_output_written_even_when_threshold_fails(tmp_path: Path, capsys) -> None:
    target = tmp_path / "rapor.json"
    assert cli.main(["scan", SUSPICIOUS, "--output", str(target), "--fail-on-score", "90"]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "Rapor yazıldı" in captured.err
    assert "Eşik aşıldı" in captured.err
    assert json.loads(target.read_text(encoding="utf-8"))["risk_score"] == 100


def test_cli_short_output_flag_and_equals_forms(tmp_path: Path) -> None:
    target = tmp_path / "kisa.md"
    assert cli.main(["scan", CLEAN, f"--output={target}"]) == 0
    assert target.read_text(encoding="utf-8").startswith("# SafePKG")
    assert cli.main(["scan", CLEAN, "--fail-on-score=10"]) == 0
    assert cli.main(["scan", MIXED, "-o", str(tmp_path / "x.json"), "--fail-on-score=83"]) == 1
    assert (tmp_path / "x.json").is_file()


def test_cli_missing_file_returns_error_exit_code(capsys) -> None:
    assert cli.main(["scan", "olmayan-dosya.txt"]) == cli.EXIT_ERROR
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "Dosya bulunamadı" in captured.err


def test_cli_directory_path_returns_error_exit_code(tmp_path: Path, capsys) -> None:
    assert cli.main(["scan", str(tmp_path)]) == cli.EXIT_ERROR
    assert "dosya değil" in capsys.readouterr().err


def test_cli_unsupported_manifest_returns_error_exit_code(tmp_path: Path, capsys) -> None:
    target = tmp_path / "notlar.bin"
    target.write_text("bu bir manifest değil", encoding="utf-8")
    assert cli.main(["scan", str(target)]) == cli.EXIT_ERROR
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "Desteklenmeyen manifest" in captured.err


def test_cli_rejects_file_over_10_mb(tmp_path: Path, capsys) -> None:
    target = tmp_path / "buyuk.txt"
    target.write_bytes(b"a" * (MAX_MANIFEST_BYTES + 1))
    assert cli.main(["scan", str(target)]) == cli.EXIT_ERROR
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "10 MB" in captured.err


def test_cli_unwritable_output_returns_error_exit_code(tmp_path: Path, capsys) -> None:
    missing_dir = tmp_path / "olmayan-klasor" / "rapor.json"
    assert cli.main(["scan", CLEAN, "--output", str(missing_dir)]) == cli.EXIT_ERROR
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "Rapor yazılamadı" in captured.err


@pytest.mark.parametrize("bad_score", ["101", "-1", "abc", "50.5"])
def test_cli_rejects_invalid_fail_on_score(bad_score: str, capsys) -> None:
    with pytest.raises(SystemExit) as excinfo:
        cli.main(["scan", CLEAN, "--fail-on-score", bad_score])
    assert excinfo.value.code == 2
    assert "--fail-on-score" in capsys.readouterr().err


def test_cli_rejects_unknown_severity(capsys) -> None:
    with pytest.raises(SystemExit) as excinfo:
        cli.main(["scan", CLEAN, "--fail-on", "yuksek"])
    assert excinfo.value.code == 2
    _ = capsys.readouterr()


def test_cli_version_flag(capsys) -> None:
    with pytest.raises(SystemExit) as excinfo:
        cli.main(["--version"])
    assert excinfo.value.code == 0
    assert "SafePKG 1.0.0" in capsys.readouterr().out


def test_cli_requires_scan_subcommand(capsys) -> None:
    with pytest.raises(SystemExit) as excinfo:
        cli.main([])
    assert excinfo.value.code == 2
    _ = capsys.readouterr()


def test_cli_direct_script_entrypoint_imports() -> None:
    assert callable(cli.scan_file)
    assert callable(cli.main)
