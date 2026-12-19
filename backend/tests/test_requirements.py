"""requirements.txt ayrıştırma, sürüm sabitleme, kaynak ve indeks kontrolleri."""

from __future__ import annotations

import pytest

from backend.package_scanner import scan_manifest


def _codes(report) -> list[str]:
    return [finding.code for finding in report.findings]


def test_clean_pinned_requirements_with_comments_extras_markers_and_hashes() -> None:
    content = (
        "# yorum satırı\n"
        "\n"
        'requests[security]==2.32.3 ; python_version >= "3.9"\n'
        "flask==3.0.3 \\\n"
        "    --hash=sha256:deadbeef\n"
        "SQLAlchemy==2.0.31  # satır sonu yorumu\n"
    )
    report = scan_manifest(content, "requirements.txt")
    assert report.findings == []
    assert report.risk_score == 0
    assert report.risk_level == "clean"
    assert report.decision == "pass"
    assert [(d.name, d.version, d.line) for d in report.dependencies] == [
        ("requests", "==2.32.3", 3),
        ("flask", "==3.0.3", 4),
        ("SQLAlchemy", "==2.0.31", 6),
    ]
    assert all(d.source == "registry" and d.risk == "clean" for d in report.dependencies)
    assert "temiz görünüyor" in report.summary
    assert "3 bağımlılık" in report.summary


def test_utf8_bom_bytes_are_supported() -> None:
    report = scan_manifest(b"\xef\xbb\xbfrequests==2.32.3\r\nflask==3.0.3\r\n", "requirements.txt")
    assert report.findings == []
    assert [d.name for d in report.dependencies] == ["requests", "flask"]


def test_utf8_bom_string_is_supported() -> None:
    report = scan_manifest("\ufeffrequests==2.32.3\n", "requirements.txt")
    assert report.findings == []
    assert report.risk_score == 0


@pytest.mark.parametrize(
    ("line", "reason_fragment"),
    [
        ("flask", "sürüm belirtilmemiş"),
        ("flask>=1.0", "sabitlenmemiş sürüm aralığı"),
        ("flask>=1.0,<2.0", "sabitlenmemiş sürüm aralığı"),
        ("flask~=3.0", "sabitlenmemiş sürüm aralığı"),
        ("flask==3.0.*", "joker"),
        ("flask==*", "joker"),
        ("flask^0.0.0", "aşırı geniş"),
        ("flask===3.0.3,!=3.0.2", "sabitlenmemiş"),
    ],
)
def test_unpinned_python_versions_are_flagged(line: str, reason_fragment: str) -> None:
    report = scan_manifest(line + "\n", "requirements.txt")
    unpinned = [f for f in report.findings if f.code == "UNPINNED_VERSION"]
    assert len(unpinned) == 1
    finding = unpinned[0]
    assert finding.severity == "medium"
    assert finding.category == "version_pinning"
    assert finding.package == "flask"
    assert reason_fragment in finding.message
    assert report.dependencies[0].risk == "medium"
    assert report.dependencies[0].risk_codes == ["UNPINNED_VERSION"]


@pytest.mark.parametrize("line", ["flask==3.0.3", "flask === 3.0.3", "flask==3.0.3 ; os_name == 'nt'"])
def test_exact_pins_are_accepted(line: str) -> None:
    report = scan_manifest(line + "\n", "requirements.txt")
    assert [f for f in report.findings if f.code == "UNPINNED_VERSION"] == []


def test_extra_index_url_is_high_and_credentials_are_redacted() -> None:
    content = (
        "--extra-index-url=https://user:super-secret@packages.example.invalid/simple?token=abc123\n"
        "flask==3.0.3\n"
    )
    report = scan_manifest(content, "requirements.txt")
    finding = next(f for f in report.findings if f.code == "EXTRA_INDEX_URL")
    assert finding.severity == "high"
    assert finding.line == 1
    assert "packages.example.invalid" in finding.evidence
    assert "***@" in finding.evidence
    assert "super-secret" not in finding.evidence
    assert "abc123" not in finding.evidence
    assert "abc123" not in finding.message
    assert "dependency confusion" in finding.message.lower()


def test_index_url_with_insecure_http_and_trusted_host() -> None:
    content = (
        "--index-url http://pypi.example.invalid/simple\n"
        "--trusted-host pypi.example.invalid\n"
        "requests==2.32.3\n"
    )
    report = scan_manifest(content, "requirements.txt")
    by_code = {f.code: f for f in report.findings}
    assert set(by_code) == {"INDEX_URL", "TRUSTED_HOST"}
    assert by_code["INDEX_URL"].severity == "high"
    assert "şifresiz HTTP" in by_code["INDEX_URL"].message
    assert by_code["TRUSTED_HOST"].severity == "medium"
    assert by_code["TRUSTED_HOST"].line == 2
    assert by_code["TRUSTED_HOST"].category == "registry_integrity"


def test_short_index_option_and_option_equals_forms() -> None:
    report = scan_manifest(
        "-i https://pypi.example.invalid/simple\n"
        "--trusted-host=mirror.example.invalid\n"
        "--extra-index-url https://extra.example.invalid/simple\n",
        "requirements.txt",
    )
    assert [f.code for f in report.findings] == ["INDEX_URL", "EXTRA_INDEX_URL", "TRUSTED_HOST"]
    assert all(not d.name.startswith("-") for d in report.dependencies)


def test_requirements_include_is_flagged_but_not_followed() -> None:
    report = scan_manifest("-r base-requirements.txt\n--requirement=extra.txt\nflask==3.0.3\n", "requirements.txt")
    includes = [f for f in report.findings if f.code == "REQUIREMENTS_INCLUDE"]
    assert len(includes) == 2
    assert all(f.severity == "medium" for f in includes)
    assert "base-requirements.txt" in includes[0].evidence
    assert [d.name for d in report.dependencies] == ["flask"]


@pytest.mark.parametrize(
    ("requirement", "expected_name", "expected_code", "expected_source", "expected_severity"),
    [
        ("demo @ git+https://github.com/example/demo.git@v1.2.3", "demo", "GIT_DEPENDENCY", "git", "medium"),
        ("git+https://github.com/example/demo.git#egg=demo", "demo", "GIT_DEPENDENCY", "git", "medium"),
        ("demo @ git+ssh://git@github.com/example/demo.git", "demo", "GIT_DEPENDENCY", "git", "medium"),
        ("pkg @ https://example.invalid/pkg-1.0.tar.gz", "pkg", "ARCHIVE_DEPENDENCY", "url", "medium"),
        ("pkg @ https://example.invalid/pkg.zip", "pkg", "ARCHIVE_DEPENDENCY", "url", "medium"),
        ("pkg @ https://example.invalid/pkg-1.0.whl", "pkg", "URL_DEPENDENCY", "url", "medium"),
        ("pkg @ http://example.invalid/pkg-1.0.whl", "pkg", "INSECURE_DEPENDENCY_URL", "url", "high"),
        ("pkg @ git://github.com/example/pkg.git", "pkg", "INSECURE_DEPENDENCY_URL", "git", "high"),
        ("pkg @ https://203.0.113.10/pkg-1.0.tar.gz", "pkg", "RAW_IP_DEPENDENCY", "url", "high"),
        ("pkg @ https://[2001:db8::1]/pkg-1.0.whl", "pkg", "RAW_IP_DEPENDENCY", "url", "high"),
        ("pkg @ file:../local-pkg", "pkg", "FILE_DEPENDENCY", "file", "medium"),
        ("./vendor/local-pkg", "local-pkg", "FILE_DEPENDENCY", "file", "medium"),
    ],
)
def test_direct_url_git_ip_and_file_dependencies(
    requirement: str,
    expected_name: str,
    expected_code: str,
    expected_source: str,
    expected_severity: str,
) -> None:
    report = scan_manifest(requirement + "\n", "requirements.txt")
    source_findings = [f for f in report.findings if f.category == "dependency_source"]
    assert len(source_findings) == 1
    finding = source_findings[0]
    assert (finding.code, finding.severity) == (expected_code, expected_severity)
    assert finding.package == expected_name
    dep = report.dependencies[0]
    assert dep.name == expected_name
    assert dep.source == expected_source
    assert dep.risk == expected_severity
    assert expected_code in dep.risk_codes
    # Doğrudan kaynaklar ayrıca "sabitlenmemiş sürüm" olarak işaretlenmez.
    assert "UNPINNED_VERSION" not in _codes(report)


def test_archive_url_without_name_derives_name() -> None:
    report = scan_manifest("https://example.invalid/downloads/demo-package-1.2.3.tar.gz\n", "requirements.txt")
    assert report.dependencies[0].name == "demo-package"
    assert report.findings[0].code == "ARCHIVE_DEPENDENCY"


def test_editable_git_dependency_gets_editable_finding_too() -> None:
    report = scan_manifest("-e git+https://github.com/example/edit.git#egg=editpkg\n", "requirements.txt")
    codes = set(_codes(report))
    assert {"GIT_DEPENDENCY", "EDITABLE_DEPENDENCY"} <= codes
    editable = next(f for f in report.findings if f.code == "EDITABLE_DEPENDENCY")
    assert editable.severity == "low"
    dep = report.dependencies[0]
    assert dep.name == "editpkg"
    assert dep.risk == "medium"  # GIT_DEPENDENCY > EDITABLE_DEPENDENCY
    assert set(dep.risk_codes) == {"GIT_DEPENDENCY", "EDITABLE_DEPENDENCY"}


def test_invalid_requirement_line_produces_low_finding() -> None:
    report = scan_manifest("!!! bu-gecerli-bir-gereksinim-degil\nflask==3.0.3\n", "requirements.txt")
    invalid = [f for f in report.findings if f.code == "INVALID_REQUIREMENT"]
    assert len(invalid) == 1
    assert invalid[0].severity == "low"
    assert invalid[0].line == 1
    assert [d.name for d in report.dependencies] == ["flask"]


def test_environment_marker_on_direct_url_is_stripped() -> None:
    content = 'demo @ https://example.invalid/demo-1.0.whl ; python_version >= "3.10"\n'
    report = scan_manifest(content, "requirements.txt")
    assert report.dependencies[0].name == "demo"
    assert report.dependencies[0].version == "https://example.invalid/demo-1.0.whl"
    assert report.findings[0].code == "URL_DEPENDENCY"


def test_empty_requirements_file_is_clean() -> None:
    report = scan_manifest("# yalnızca yorum\n\n", "requirements.txt")
    assert report.findings == []
    assert report.dependencies == []
    assert report.risk_score == 0
    assert report.risk_level == "clean"
    assert "taranabilir bağımlılık bulunamadı" in report.summary
