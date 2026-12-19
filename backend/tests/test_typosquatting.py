"""Typosquatting tespiti: normalizasyon, Damerau-Levenshtein ve entegrasyon."""

from __future__ import annotations

import pytest

from backend.package_scanner import (
    damerau_levenshtein,
    detect_typosquatting,
    scan_manifest,
)


def test_damerau_levenshtein_transposition_is_one_edit() -> None:
    assert damerau_levenshtein("reqeusts", "requests") == 1
    assert damerau_levenshtein("axois", "axios") == 1
    assert damerau_levenshtein("lodas", "lodash") == 1
    assert damerau_levenshtein("requests", "requests") == 0
    assert damerau_levenshtein("flask", "django", max_distance=2) > 2


@pytest.mark.parametrize(
    ("candidate", "ecosystem", "expected"),
    [
        ("reqeusts", "pypi", "requests"),
        ("requets", "pypi", "requests"),
        ("lodas", "npm", "lodash"),
        ("axois", "npm", "axios"),
        ("expres", "npm", "express"),
        ("typescipt", "npm", "typescript"),
        ("djang0", "pypi", "django"),
        ("l0dash", "npm", "lodash"),
        ("1odash", "npm", "lodash"),
        ("@typs/node", "npm", "@types/node"),
    ],
)
def test_typosquatting_detects_common_imitations(candidate: str, ecosystem: str, expected: str) -> None:
    result = detect_typosquatting(candidate, ecosystem)
    assert result is not None
    target, distance, _leet = result
    assert target == expected
    assert distance <= 2


def test_leet_exact_match_is_flagged_with_zero_distance() -> None:
    result = detect_typosquatting("1odash", "npm")
    assert result is not None
    target, distance, leet = result
    assert (target, distance, leet) == ("lodash", 0, True)


@pytest.mark.parametrize(
    ("name", "ecosystem"),
    [
        ("requests", "pypi"),
        ("flask_cors", "pypi"),
        ("Flask-Cors", "pypi"),
        ("request", "pypi"),  # gerçek ve meşru komşu paket
        ("axios", "npm"),
        ("lodash", "npm"),
        ("preact", "npm"),
        ("socketio", "npm"),
        ("@types/react", "npm"),
        ("@vitejs/plugin-react", "npm"),
    ],
)
def test_legitimate_names_are_not_flagged(name: str, ecosystem: str) -> None:
    assert detect_typosquatting(name, ecosystem) is None


def test_typosquatting_in_requirements_reports_finding_and_marks_dependency() -> None:
    report = scan_manifest("reqeusts==2.32.3\n", "requirements.txt")
    assert report.total_findings == 1
    finding = report.findings[0]
    assert finding.code == "TYPOSQUATTING"
    assert finding.severity == "high"
    assert finding.category == "typosquatting"
    assert finding.package == "reqeusts"
    assert finding.line == 1
    assert "requests" in finding.message
    assert "reqeusts" in finding.evidence

    dep = report.dependencies[0]
    assert dep.name == "reqeusts"
    assert dep.risk == "high"
    assert dep.risk_label == "Yüksek"
    assert dep.risk_codes == ["TYPOSQUATTING"]
    # Tek başına yüksek bulgu: 28 puan -> Orta risk, inceleme gerekli.
    assert report.risk_score == 28
    assert report.risk_level == "medium"
    assert report.decision == "review"


def test_typosquatting_in_package_json_for_lodas_and_axois() -> None:
    content = '{"dependencies": {"lodas": "4.17.21", "axois": "1.7.7", "express": "4.19.2"}}'
    report = scan_manifest(content, "package.json")
    typo_findings = [f for f in report.findings if f.code == "TYPOSQUATTING"]
    assert {f.package: f.severity for f in typo_findings} == {"lodas": "high", "axois": "high"}
    messages = " ".join(f.message for f in typo_findings)
    assert "lodash" in messages and "axios" in messages
    risks = {dep.name: dep.risk for dep in report.dependencies}
    assert risks == {"lodas": "high", "axois": "high", "express": "clean"}


def test_pypi_dash_underscore_equivalence_is_not_typosquatting() -> None:
    report = scan_manifest("flask_cors==3.0.10\n", "requirements.txt")
    assert report.findings == []
    assert report.risk_score == 0


def test_typosquatting_is_not_duplicated_for_same_package() -> None:
    duplicate_typo = scan_manifest("reqeusts==2.0.0\nreqeusts==2.0.1\n", "requirements.txt")
    typos = [f for f in duplicate_typo.findings if f.code == "TYPOSQUATTING"]
    assert len(typos) == 1
    assert all(dep.risk == "high" for dep in duplicate_typo.dependencies)
