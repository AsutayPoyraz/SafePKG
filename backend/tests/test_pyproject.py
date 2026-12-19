"""pyproject.toml: PEP 621, PEP 735, Poetry ve bozuk TOML davranışları."""

from __future__ import annotations

from backend.package_scanner import scan_manifest


def test_pep621_dependencies_optional_and_dependency_groups_are_scanned() -> None:
    content = """
[project]
name = "demo"
version = "1.0.0"
dependencies = [
    "requests==2.32.3",
    "flask>=3.0.0",
]
[project.optional-dependencies]
dev = ["pytest==8.3.4", "ruff"]
docs = ["sphinx==7.4.7"]
[dependency-groups]
test = ["coverage==7.6.0", {include-group = "lint"}]
lint = ["mypy==1.11.1"]
"""
    report = scan_manifest(content, "pyproject.toml")
    assert report.manifest_type == "pyproject"
    assert report.ecosystem == "pypi"
    assert [(d.name, d.version, d.section) for d in report.dependencies] == [
        ("requests", "==2.32.3", "project.dependencies"),
        ("flask", ">=3.0.0", "project.dependencies"),
        ("pytest", "==8.3.4", "optional:dev"),
        ("ruff", "belirtilmemiş", "optional:dev"),
        ("sphinx", "==7.4.7", "optional:docs"),
        # Gruplar deterministik olarak alfabetik işlenir: lint, sonra test.
        ("mypy", "==1.11.1", "dependency-groups.lint"),
        ("coverage", "==7.6.0", "dependency-groups.test"),
    ]
    unpinned = [f for f in report.findings if f.code == "UNPINNED_VERSION"]
    assert {f.package for f in unpinned} == {"flask", "ruff"}
    assert all(f.severity == "medium" for f in unpinned)
    risks = {d.name: d.risk for d in report.dependencies}
    assert risks["flask"] == "medium" and risks["ruff"] == "medium"
    assert risks["requests"] == "clean" and risks["mypy"] == "clean"


def test_pep621_direct_url_and_typosquatting() -> None:
    content = """
[project]
name = "demo"
dependencies = [
    "reqeusts==2.32.3",
    "internal @ https://203.0.113.20/internal-1.0.0.whl",
    "archive @ https://example.invalid/demo-1.0.0.tar.gz",
]
"""
    report = scan_manifest(content, "pyproject.toml")
    codes = {f.code for f in report.findings}
    assert codes == {"TYPOSQUATTING", "RAW_IP_DEPENDENCY", "ARCHIVE_DEPENDENCY"}
    deps = {d.name: d for d in report.dependencies}
    assert deps["internal"].source == "url" and deps["internal"].risk == "high"
    assert deps["archive"].source == "url" and deps["archive"].risk == "medium"
    assert deps["reqeusts"].risk == "high"


def test_dynamic_dependencies_finding() -> None:
    content = """
[project]
name = "demo"
dynamic = ["version", "dependencies"]
"""
    report = scan_manifest(content, "pyproject.toml")
    assert [f.code for f in report.findings] == ["DYNAMIC_DEPENDENCIES"]
    assert report.findings[0].severity == "medium"
    assert report.dependencies == []


def test_poetry_dependencies_groups_and_sources() -> None:
    content = """
[tool.poetry]
name = "demo"
version = "1.0.0"

[tool.poetry.dependencies]
python = "^3.11"
requests = "^2.32.0"
star = "*"
oldstyle = ">=1.0"
localpkg = { path = "../localpkg" }
gitpkg = { git = "https://github.com/example/gitpkg.git", rev = "abc123" }
urlpkg = { url = "http://198.51.100.4/urlpkg-1.0.0.tar.gz" }
multi = [{ version = "1.0.0", python = "<3.10" }, { version = "*", python = ">=3.10" }]

[tool.poetry.dev-dependencies]
pytest = "^8.3.0"

[tool.poetry.group.docs.dependencies]
sphinx = "7.4.7"
"""
    report = scan_manifest(content, "pyproject.toml")
    names = [d.name for d in report.dependencies]
    assert "python" not in names
    assert names == [
        "requests",
        "star",
        "oldstyle",
        "localpkg",
        "gitpkg",
        "urlpkg",
        "multi",
        "multi",
        "pytest",
        "sphinx",
    ]
    deps = report.dependencies
    assert deps[0].version == "^2.32.0" and deps[0].risk == "clean"  # Poetry caret aralığı kabul edilir
    assert deps[1].risk == "medium"  # *
    assert deps[2].risk == "medium"  # >=1.0 üst sınırsız
    assert deps[3].source == "file" and "FILE_DEPENDENCY" in deps[3].risk_codes
    assert deps[4].source == "git" and "GIT_DEPENDENCY" in deps[4].risk_codes
    assert deps[5].source == "url" and "RAW_IP_DEPENDENCY" in deps[5].risk_codes
    assert deps[5].risk == "high"
    assert deps[6].risk == "clean" and deps[7].risk == "medium"
    assert deps[8].section == "tool.poetry.dev-dependencies" and deps[8].risk == "clean"
    assert deps[9].section == "tool.poetry.group.docs.dependencies" and deps[9].risk == "clean"

    codes = {f.code for f in report.findings}
    assert {"UNPINNED_VERSION", "FILE_DEPENDENCY", "GIT_DEPENDENCY", "RAW_IP_DEPENDENCY"} <= codes
    git_finding = next(f for f in report.findings if f.code == "GIT_DEPENDENCY")
    assert git_finding.package == "gitpkg"
    assert git_finding.evidence.startswith("git+https://")


def test_poetry_invalid_entries_do_not_crash() -> None:
    content = """
[tool.poetry.dependencies]
python = "^3.11"
bad = 123
ok = "1.2.3"

[tool.poetry.group.broken]
dependencies = "not-a-table"
"""
    report = scan_manifest(content, "pyproject.toml")
    assert [d.name for d in report.dependencies] == ["ok"]
    assert any(f.code == "INVALID_DEPENDENCY_ENTRY" for f in report.findings)


def test_invalid_field_types_are_reported() -> None:
    content = """
[project]
name = "demo"
dependencies = "requests==2.32.3"
optional-dependencies = ["pytest==8.3.4"]
[dependency-groups]
test = "coverage==7.6.0"
"""
    report = scan_manifest(content, "pyproject.toml")
    invalid = [f for f in report.findings if f.code == "INVALID_DEPENDENCY_ENTRY"]
    assert len(invalid) == 3
    assert report.dependencies == []
    # 12 + 3 + 0.75 = 15.75 -> 16
    assert report.risk_score == 16


def test_non_string_items_in_dependency_lists_are_reported() -> None:
    content = """
[project]
dependencies = ["requests==2.32.3", 42]
optional-dependencies = { dev = ["pytest==8.3.4", ["nested"]] }
[dependency-groups]
test = ["coverage==7.6.0", {include-group = "lint"}, 99]
"""
    report = scan_manifest(content, "pyproject.toml")
    assert [d.name for d in report.dependencies] == ["requests", "pytest", "coverage"]
    invalid = [f for f in report.findings if f.code == "INVALID_DEPENDENCY_ENTRY"]
    assert len(invalid) == 3


def test_malformed_toml_is_graceful() -> None:
    content = """
[project
name = "demo"
dependencies = ["requests==2.32.3"
"""
    report = scan_manifest(content, "pyproject.toml")
    assert [f.code for f in report.findings] == ["MANIFEST_PARSE_ERROR"]
    assert report.findings[0].severity == "high"
    assert report.parse_errors and "TOML" in report.parse_errors[0]
    assert report.dependencies == []
    assert report.risk_score == 28
    assert report.risk_level == "medium"
    assert report.decision == "review"


def test_toml_with_non_manifest_content_is_clean_but_reports_no_dependencies() -> None:
    report = scan_manifest('[tool.other]\nkey = "value"\n', "pyproject.toml")
    assert report.findings == []
    assert report.dependencies == []
    assert report.risk_score == 0
    assert "taranabilir bağımlılık bulunamadı" in report.summary
