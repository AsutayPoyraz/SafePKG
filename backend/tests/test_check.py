"""`safepkg check` — dry-run paket adı kontrolü (çekirdek + CLI) testleri."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from backend import cli
from backend.package_scanner import InvalidPackageNameError, check_package
from backend.reporters import render_check_text
from backend.rules import RulesError


# ---------------------------------------------------------------------------
# Çekirdek: check_package
# ---------------------------------------------------------------------------

def test_clean_pypi_package_recommends_pip_install() -> None:
    result = check_package("requests")
    assert result.package == "requests"
    assert result.ecosystem == "pypi"
    assert (result.risk_score, result.risk_level, result.risk_label) == (0, "clean", "Temiz")
    assert (result.decision, result.decision_label) == ("pass", "Geçti")
    assert result.safe_to_install is True
    assert result.typosquatting is False
    assert result.typosquatting_distance is None
    assert result.suggested_package is None and result.suggested_command is None
    assert result.install_command == "pip install requests"
    assert result.blocked is False and result.allowlisted is False
    assert result.findings == []
    assert "pip install" not in result.summary  # özet komut yerine durumu anlatır
    assert "Temiz" in result.summary
    payload = result.to_dict()
    assert payload["install_command"] == "pip install requests"
    assert payload["findings"] == []


@pytest.mark.parametrize(
    ("name", "target", "distance"),
    [
        ("reqeusts", "requests", 1),
        ("djang0", "django", 0),  # 0/o benzerliği
        ("flaskk", "flask", 1),
        ("numppy", "numpy", 1),
    ],
)
def test_pypi_typosquatting_suggests_popular_package(name: str, target: str, distance: int) -> None:
    result = check_package(name, "pypi")
    assert result.typosquatting is True
    assert result.suggested_package == target
    assert result.suggested_command == f"pip install {target}"
    assert result.typosquatting_distance is not None and result.typosquatting_distance <= 2
    assert result.safe_to_install is False
    assert result.install_command is None
    assert result.decision == "review"  # tek yüksek bulgu: 28 puan -> Orta / İnceleme gerekli
    assert result.risk_score == 28
    assert [f.code for f in result.findings] == ["TYPOSQUATTING"]
    assert target in result.summary and name in result.summary
    assert "doğrulayın" in result.summary


def test_exact_popular_name_is_clean_not_typosquatting() -> None:
    for name in ("requests", "flask", "django", "numpy", "flask_cors", "Flask-Cors", "request"):
        result = check_package(name)
        assert result.typosquatting is False, name
        assert result.safe_to_install is True, name
        assert result.install_command == f"pip install {name}", name


@pytest.mark.parametrize(
    ("name", "target", "distance", "expected_command"),
    [
        ("lodas", "lodash", 1, "npm install lodash"),
        ("axois", "axios", 1, "npm install axios"),
        ("expres", "express", 1, "npm install express"),
        ("typescipt", "typescript", 1, "npm install typescript"),
        ("@typs/node", "@types/node", 1, "npm install @types/node"),
    ],
)
def test_npm_typosquatting_suggests_correct_install_command(
    name: str, target: str, distance: int, expected_command: str
) -> None:
    result = check_package(name, "npm")
    assert result.typosquatting is True
    assert result.suggested_package == target
    assert result.typosquatting_distance == distance
    assert result.suggested_command == expected_command
    assert result.install_command is None
    assert result.decision == "review"
    assert result.risk_score == 28
    assert result.findings[0].code == "TYPOSQUATTING"
    assert result.findings[0].severity == "high"


def test_npm_leet_typosquatting_is_detected() -> None:
    result = check_package("1odash", "npm")
    assert result.typosquatting is True
    assert result.suggested_package == "lodash"
    assert result.typosquatting_distance == 0
    assert result.suggested_command == "npm install lodash"
    assert result.install_command is None


def test_clean_npm_packages_recommend_npm_install() -> None:
    for name, expected in (
        ("lodash", "npm install lodash"),
        ("express", "npm install express"),
        ("@types/node", "npm install @types/node"),
        ("@types/react", "npm install @types/react"),
        ("react", "npm install react"),
    ):
        result = check_package(name, "npm")
        assert result.typosquatting is False, name
        assert result.safe_to_install is True, name
        assert result.install_command == expected, name
        assert result.findings == [], name
        assert result.summary


def test_npm_names_are_lowercased_and_uppercase_input_still_works() -> None:
    result = check_package("  LODAS  ", "npm")
    assert result.package == "lodas"
    assert result.typosquatting is True
    assert result.suggested_package == "lodash"
    assert result.install_command is None

    clean = check_package("Express", "npm")
    assert clean.package == "express"
    assert clean.install_command == "npm install express"


def test_default_ecosystem_is_pypi() -> None:
    # "lodas" PyPI popüler listesinde lodash olmadığı için PyPI'da işaretlenmez.
    pypi = check_package("lodas")
    assert pypi.ecosystem == "pypi"
    assert pypi.typosquatting is False
    assert pypi.install_command == "pip install lodas"

    npm = check_package("lodas", "npm")
    assert npm.ecosystem == "npm"
    assert npm.typosquatting is True
    assert npm.install_command is None


def test_ecosystem_is_case_insensitive() -> None:
    assert check_package("requests", "PyPI").ecosystem == "pypi"
    assert check_package("express", "NPM").ecosystem == "npm"


def test_allowlisted_typosquatting_name_is_clean_and_gets_install_command() -> None:
    result = check_package("reqeusts", "pypi", rules={"allowed_packages": ["Reqeusts"]})
    assert result.allowlisted is True
    assert result.blocked is False
    assert result.typosquatting is False
    assert result.findings == []
    assert (result.risk_score, result.decision) == (0, "pass")
    assert result.safe_to_install is True
    assert result.install_command == "pip install reqeusts"
    # Bilgilendirme amaçlı benzer popüler paket yine de raporlanır.
    assert result.suggested_package == "requests"
    assert result.suggested_command == "pip install requests"
    assert "allowed_packages" in result.summary
    assert "reqeusts" in result.summary and "requests" in result.summary


def test_allowlisted_clean_package_has_allowlist_note() -> None:
    result = check_package("express", "npm", rules={"allowed_packages": ["express"]})
    assert result.allowlisted is True
    assert result.typosquatting is False
    assert result.findings == []
    assert result.safe_to_install is True
    assert result.install_command == "npm install express"
    assert result.suggested_package is None
    assert "allowed_packages" in result.summary


def test_blocked_package_is_never_recommended_even_if_popular() -> None:
    result = check_package("requests", "pypi", rules={"blocked_packages": ["Requests"]})
    assert result.blocked is True
    assert result.allowlisted is False
    assert result.decision == "block"
    assert result.decision_label == "Engellendi"
    assert result.safe_to_install is False
    assert result.install_command is None
    assert result.suggested_command is None
    assert result.risk_score == 28
    assert result.risk_label == "Orta"
    assert [f.code for f in result.findings] == ["BLOCKED_PACKAGE"]
    assert result.findings[0].category == "custom_rules"
    assert "engellendi" in result.summary
    assert "blocked_packages" in result.summary


def test_blocked_non_popular_package() -> None:
    result = check_package("internal-tool", "pypi", rules={"blocked_packages": ["internal-tool"]})
    assert result.blocked is True
    assert result.decision == "block"
    assert result.install_command is None
    assert result.typosquatting is False
    assert [f.code for f in result.findings] == ["BLOCKED_PACKAGE"]


def test_blocked_and_typosquatting_together_counts_both_findings() -> None:
    result = check_package("axois", "npm", rules={"blocked_packages": ["axois"]})
    assert result.blocked is True and result.typosquatting is True
    assert result.decision == "block"
    assert result.risk_score == 56  # 28 + 28
    assert {f.code for f in result.findings} == {"BLOCKED_PACKAGE", "TYPOSQUATTING"}
    assert result.suggested_package == "axios"
    assert result.suggested_command == "npm install axios"
    assert result.install_command is None


def test_check_accepts_rules_as_json_text_bytes_or_dict() -> None:
    payload = {"allowed_packages": ["lodas"]}
    for raw in (json.dumps(payload), json.dumps(payload).encode("utf-8"), payload):
        result = check_package("lodas", "npm", rules=raw)
        assert result.allowlisted is True
        assert result.install_command == "npm install lodas"
        assert result.findings == []


def test_check_rejects_invalid_rules() -> None:
    with pytest.raises(RulesError):
        check_package("requests", rules="{bozuk")
    with pytest.raises(RulesError):
        check_package("requests", rules={"blocked_packages": "requests"})


@pytest.mark.parametrize(
    "bad_name",
    [
        "",
        "   ",
        "bad name",
        "pkg;rm -rf /",
        "pkg && echo pwned",
        "pkg\nflask",
        "pkg\tname",
        "a" * 215,
        "-leading",
        "requests==2.32.3",
        "requests@1.0",
        "pkg/evil",
        "pkg\\evil",
        "pkg$(whoami)",
        "pkg`id`",
        "pkg|cat",
        "@scope",
        "@scope/",
        "@scope/../evil",
    ],
)
def test_invalid_pypi_package_names_are_rejected(bad_name: str) -> None:
    with pytest.raises(InvalidPackageNameError):
        check_package(bad_name, "pypi")


@pytest.mark.parametrize(
    "bad_name",
    ["", "   ", "bad name", "@scope", "@scope/", "@scope/a b", "pkg;id", "pkg\tname", "a" * 215, ".hidden", "_x", "pkg/evil"],
)
def test_invalid_npm_package_names_are_rejected(bad_name: str) -> None:
    with pytest.raises(InvalidPackageNameError):
        check_package(bad_name, "npm")


def test_invalid_ecosystem_raises_value_error() -> None:
    with pytest.raises(ValueError):
        check_package("requests", "maven")
    with pytest.raises(ValueError):
        check_package("requests", "")


def test_invalid_package_name_is_a_scan_error() -> None:
    from backend.package_scanner import ScanError

    assert issubclass(InvalidPackageNameError, ScanError)


def test_check_is_deterministic() -> None:
    rules = {"allowed_packages": ["reqeusts"], "blocked_packages": ["evil"]}
    first = check_package("reqeusts", "pypi", rules=rules).to_dict()
    second = check_package("reqeusts", "pypi", rules=rules).to_dict()
    assert first == second
    assert check_package("lodas", "npm").to_dict() == check_package("lodas", "npm").to_dict()


# ---------------------------------------------------------------------------
# Metin çıktısı
# ---------------------------------------------------------------------------

def test_render_check_text_clean() -> None:
    text = render_check_text(check_package("requests"))
    assert "SafePKG v1.0.0 — Paket Kontrolü (dry-run)" in text
    assert "Paket            : requests" in text
    assert "Ekosistem        : pypi" in text
    assert "Risk skoru       : 0/100 (Temiz)" in text
    assert "Karar            : Geçti" in text
    assert "Durum            : GÜVENLİ" in text
    assert "Typosquatting    : Hayır" in text
    assert "Kurulum komutu   : pip install requests" in text
    assert "hiçbir paket indirmez" in text


def test_render_check_text_typo_and_blocked() -> None:
    typo = render_check_text(check_package("lodas", "npm"))
    assert "Typosquatting    : EVET — popüler 'lodash' paketine benziyor (düzenleme mesafesi: 1)" in typo
    assert "Benzer popüler paket : lodash" in typo
    assert "Benzer paket komutu  : npm install lodash" in typo
    assert "Kurulum komutu   : (önerilmiyor)" in typo
    assert "Durum            : RİSKLİ" in typo
    assert "Bulgular (1)" in typo and "TYPOSQUATTING" in typo

    blocked = render_check_text(check_package("evil", "pypi", rules={"blocked_packages": ["evil"]}))
    assert "Durum            : ENGELLENDİ" in blocked
    assert "Engel nedeni     : blocked_packages" in blocked
    assert "Kurulum komutu   : (önerilmiyor)" in blocked

    allowed = render_check_text(check_package("lodas", "npm", rules={"allowed_packages": ["lodas"]}))
    assert "İzinli liste     : EVET" in allowed
    assert "Kurulum komutu   : npm install lodas" in allowed
    assert "Durum            : GÜVENLİ" in allowed
    assert "izinli listede; popüler 'lodash'" in allowed


# ---------------------------------------------------------------------------
# CLI: safepkg check
# ---------------------------------------------------------------------------

def test_cli_check_clean_exit_zero_and_prints_install_hint(capsys) -> None:
    assert cli.main(["check", "requests"]) == cli.EXIT_OK
    captured = capsys.readouterr()
    assert captured.err == ""
    assert "SafePKG v1.0.0 — Paket Kontrolü (dry-run)" in captured.out
    assert "Kurulum komutu   : pip install requests" in captured.out
    assert "Durum            : GÜVENLİ" in captured.out


def test_cli_check_npm_clean(capsys) -> None:
    assert cli.main(["check", "express", "--ecosystem", "npm"]) == cli.EXIT_OK
    out = capsys.readouterr().out
    assert "Ekosistem        : npm" in out
    assert "Kurulum komutu   : npm install express" in out


@pytest.mark.parametrize(
    ("args", "expected_fragments"),
    [
        (["reqeusts"], ["Typosquatting    : EVET", "Benzer paket komutu  : pip install requests", "Kurulum komutu   : (önerilmiyor)"]),
        (["lodas", "--ecosystem", "npm"], ["popüler 'lodash'", "npm install lodash", "RİSKLİ"]),
        (["axois", "--ecosystem", "npm"], ["popüler 'axios'", "npm install axios", "Kurulum komutu   : (önerilmiyor)"]),
    ],
)
def test_cli_check_risky_exit_one(args: list[str], expected_fragments: list[str], capsys) -> None:
    assert cli.main(["check", *args]) == cli.EXIT_THRESHOLD
    captured = capsys.readouterr()
    assert captured.err == ""
    for fragment in expected_fragments:
        assert fragment in captured.out, fragment


def test_cli_check_json_output(capsys) -> None:
    assert cli.main(["check", "djang0", "--json"]) == cli.EXIT_THRESHOLD
    payload = json.loads(capsys.readouterr().out)
    assert payload["package"] == "djang0"
    assert payload["ecosystem"] == "pypi"
    assert payload["typosquatting"] is True
    assert payload["suggested_package"] == "django"
    assert payload["suggested_command"] == "pip install django"
    assert payload["install_command"] is None
    assert payload["safe_to_install"] is False
    assert payload["findings"][0]["code"] == "TYPOSQUATTING"

    assert cli.main(["check", "lodash", "--ecosystem", "npm", "--json"]) == cli.EXIT_OK
    clean = json.loads(capsys.readouterr().out)
    assert clean["install_command"] == "npm install lodash"
    assert clean["safe_to_install"] is True


def test_cli_check_with_rules(tmp_path: Path, capsys) -> None:
    rules = tmp_path / "kurallar.json"
    rules.write_text(
        json.dumps({"allowed_packages": ["reqeusts"], "blocked_packages": ["evil-pkg"]}), encoding="utf-8"
    )

    assert cli.main(["check", "reqeusts", "--rules", str(rules)]) == cli.EXIT_OK
    out = capsys.readouterr().out
    assert "Kurulum komutu   : pip install reqeusts" in out
    assert "İzinli liste     : EVET" in out

    assert cli.main(["check", "evil-pkg", "--rules", str(rules)]) == cli.EXIT_THRESHOLD
    out = capsys.readouterr().out
    assert "Durum            : ENGELLENDİ" in out
    assert "Kurulum komutu   : (önerilmiyor)" in out
    assert "BLOCKED_PACKAGE" in out


def test_cli_check_invalid_package_name_exit_two(capsys) -> None:
    for bad in ("bad name!", "pkg;rm -rf /", ".hidden", "a/b"):
        assert cli.main(["check", bad]) == cli.EXIT_ERROR
        captured = capsys.readouterr()
        assert captured.out == ""
        assert captured.err.startswith("Hata: ")
        assert "geçerli bir" in captured.err or "boş olamaz" in captured.err


def test_cli_check_invalid_or_missing_rules_exit_two(tmp_path: Path, capsys) -> None:
    broken = tmp_path / "bozuk.json"
    broken.write_text("[]", encoding="utf-8")
    assert cli.main(["check", "requests", "--rules", str(broken)]) == cli.EXIT_ERROR
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "Hata: Geçersiz kural seti" in captured.err
    assert "JSON nesnesi" in captured.err

    assert cli.main(["check", "requests", "--rules", str(tmp_path / "yok.json")]) == cli.EXIT_ERROR
    assert "Kural dosyası bulunamadı" in capsys.readouterr().err


def test_cli_check_invalid_ecosystem_is_argparse_error(capsys) -> None:
    with pytest.raises(SystemExit) as excinfo:
        cli.main(["check", "requests", "--ecosystem", "maven"])
    assert excinfo.value.code == 2
    assert "--ecosystem" in capsys.readouterr().err
