"""package-lock.json: integrity, resolved URL, v1/v2/v3 yapıları ve typosquatting."""

from __future__ import annotations

import json

from backend.package_scanner import scan_manifest

REGISTRY = "https://registry.npmjs.org"


def _lock_v3(packages: dict, **extra) -> str:
    return json.dumps({"name": "demo", "version": "1.0.0", "lockfileVersion": 3, "packages": packages, **extra})


def test_clean_lockfile_v3_has_no_findings() -> None:
    packages = {
        "": {"name": "demo", "version": "1.0.0", "dependencies": {"express": "^4.19.2"}},
        "node_modules/express": {
            "version": "4.19.2",
            "resolved": f"{REGISTRY}/express/-/express-4.19.2.tgz",
            "integrity": "sha512-abc",
        },
        "node_modules/lodash": {
            "version": "4.17.21",
            "resolved": f"{REGISTRY}/lodash/-/lodash-4.17.21.tgz",
            "integrity": "sha512-def",
        },
    }
    report = scan_manifest(_lock_v3(packages), "package-lock.json")
    assert report.findings == []
    assert report.risk_score == 0
    assert report.manifest_type == "package_lock"
    assert report.ecosystem == "npm"
    assert [d.name for d in report.dependencies] == ["express", "lodash"]
    assert all(d.source == "locked" and d.section == "packages" and d.risk == "clean" for d in report.dependencies)


def test_missing_integrity_is_medium_finding_and_marks_dependency() -> None:
    packages = {
        "": {},
        "node_modules/express": {
            "version": "4.19.2",
            "resolved": f"{REGISTRY}/express/-/express-4.19.2.tgz",
        },
    }
    report = scan_manifest(_lock_v3(packages), "package-lock.json")
    finding = next(f for f in report.findings if f.code == "MISSING_INTEGRITY")
    assert finding.severity == "medium"
    assert finding.category == "registry_integrity"
    assert finding.package == "express"
    assert "express@4.19.2" in finding.evidence
    dep = report.dependencies[0]
    assert dep.risk == "medium"
    assert dep.risk_codes == ["MISSING_INTEGRITY"]
    assert report.risk_score == 12
    assert report.risk_level == "low"
    assert report.decision == "pass"


def test_empty_or_non_string_integrity_is_treated_as_missing() -> None:
    packages = {
        "node_modules/a": {"version": "1.0.0", "integrity": "   "},
        "node_modules/b": {"version": "1.0.0", "integrity": None},
        "node_modules/c": {"version": "1.0.0", "integrity": 123},
    }
    report = scan_manifest(_lock_v3(packages), "package-lock.json")
    missing = [f for f in report.findings if f.code == "MISSING_INTEGRITY"]
    assert {f.package for f in missing} == {"a", "b", "c"}


def test_http_resolved_url_is_high_and_https_is_not() -> None:
    packages = {
        "node_modules/evil": {
            "version": "1.0.0",
            "resolved": "http://registry.example.invalid/evil/-/evil-1.0.0.tgz",
            "integrity": "sha512-abc",
        },
        "node_modules/good": {
            "version": "1.0.0",
            "resolved": f"{REGISTRY}/good/-/good-1.0.0.tgz",
            "integrity": "sha512-def",
        },
        "node_modules/gitdep": {
            "version": "1.0.0",
            "resolved": "git+http://git.example.invalid/repo.git#abc",
            "integrity": "sha512-ghi",
        },
    }
    report = scan_manifest(_lock_v3(packages), "package-lock.json")
    insecure = [f for f in report.findings if f.code == "INSECURE_RESOLVED_URL"]
    assert {f.package for f in insecure} == {"evil", "gitdep"}
    assert all(f.severity == "high" for f in insecure)
    assert "http://" in insecure[0].evidence
    deps = {d.name: d for d in report.dependencies}
    assert deps["evil"].risk == "high"
    assert deps["gitdep"].risk == "high"
    assert deps["good"].risk == "clean"


def test_missing_integrity_and_insecure_resolved_both_reported_for_same_package() -> None:
    packages = {
        "node_modules/both": {
            "version": "2.0.0",
            "resolved": "http://user:secret@registry.example.invalid/both-2.0.0.tgz?token=abc",
        }
    }
    report = scan_manifest(_lock_v3(packages), "package-lock.json")
    codes = {f.code for f in report.findings}
    assert codes == {"MISSING_INTEGRITY", "INSECURE_RESOLVED_URL"}
    insecure = next(f for f in report.findings if f.code == "INSECURE_RESOLVED_URL")
    assert "secret" not in insecure.evidence
    assert "abc" not in insecure.evidence
    assert "***@" in insecure.evidence
    dep = report.dependencies[0]
    assert dep.risk == "high"
    assert set(dep.risk_codes) == codes


def test_lockfile_v1_nested_dependencies_are_scanned_recursively() -> None:
    content = json.dumps(
        {
            "name": "demo",
            "version": "1.0.0",
            "lockfileVersion": 1,
            "dependencies": {
                "good": {
                    "version": "1.0.0",
                    "resolved": f"{REGISTRY}/good/-/good-1.0.0.tgz",
                    "integrity": "sha512-good",
                },
                "bad": {
                    "version": "2.0.0",
                    "resolved": "http://example.invalid/bad-2.0.0.tgz",
                    "dependencies": {
                        "nested": {"version": "3.0.0"},
                        "nestedgood": {
                            "version": "1.0.0",
                            "resolved": f"{REGISTRY}/nestedgood/-/nestedgood-1.0.0.tgz",
                            "integrity": "sha512-nested",
                        },
                    },
                },
            },
        }
    )
    report = scan_manifest(content, "package-lock.json")
    # Deterministik tarama: her seviyede adlar alfabetik, üst seviye önce.
    assert [(d.name, d.section, d.version) for d in report.dependencies] == [
        ("bad", "dependencies", "2.0.0"),
        ("good", "dependencies", "1.0.0"),
        ("nested", "dependencies.dependencies", "3.0.0"),
        ("nestedgood", "dependencies.dependencies", "1.0.0"),
    ]
    assert {f.code for f in report.findings} == {"MISSING_INTEGRITY", "INSECURE_RESOLVED_URL"}
    assert {f.package for f in report.findings if f.code == "MISSING_INTEGRITY"} == {"bad", "nested"}
    assert "MISSING_INTEGRITY" not in {code for d in report.dependencies if d.name == "good" for code in d.risk_codes}


def test_lockfile_v2_uses_packages_map_without_double_counting_legacy_dependencies() -> None:
    content = json.dumps(
        {
            "name": "demo",
            "version": "1.0.0",
            "lockfileVersion": 2,
            "packages": {
                "": {"name": "demo"},
                "node_modules/express": {
                    "version": "4.19.2",
                    "resolved": f"{REGISTRY}/express/-/express-4.19.2.tgz",
                    "integrity": "sha512-x",
                },
            },
            "dependencies": {
                "express": {
                    "version": "4.19.2",
                    "resolved": f"{REGISTRY}/express/-/express-4.19.2.tgz",
                    "integrity": "sha512-x",
                }
            },
        }
    )
    report = scan_manifest(content, "package-lock.json")
    assert len(report.dependencies) == 1
    assert report.dependencies[0].name == "express"
    assert report.findings == []


def test_workspace_and_link_entries_are_skipped() -> None:
    packages = {
        "": {"name": "root", "workspaces": ["packages/*"]},
        "packages/app": {"name": "app", "version": "1.0.0"},
        "node_modules/app": {"resolved": "packages/app", "link": True},
        "node_modules/real": {
            "version": "1.0.0",
            "resolved": f"{REGISTRY}/real/-/real-1.0.0.tgz",
            "integrity": "sha512-real",
        },
    }
    report = scan_manifest(_lock_v3(packages), "package-lock.json")
    assert [d.name for d in report.dependencies] == ["real"]
    assert report.findings == []


def test_typosquatting_in_lockfile_is_reported_once_per_name() -> None:
    packages = {
        "node_modules/lodas": {
            "version": "4.17.21",
            "resolved": f"{REGISTRY}/lodas/-/lodas-4.17.21.tgz",
            "integrity": "sha512-a",
        },
        "node_modules/express/node_modules/lodas": {
            "version": "4.17.20",
            "resolved": f"{REGISTRY}/lodas/-/lodas-4.17.20.tgz",
            "integrity": "sha512-b",
        },
        "node_modules/lodash": {
            "version": "4.17.21",
            "resolved": f"{REGISTRY}/lodash/-/lodash-4.17.21.tgz",
            "integrity": "sha512-c",
        },
    }
    report = scan_manifest(_lock_v3(packages), "package-lock.json")
    typos = [f for f in report.findings if f.code == "TYPOSQUATTING"]
    assert len(typos) == 1
    assert typos[0].package == "lodas"
    lodas_deps = [d for d in report.dependencies if d.name == "lodas"]
    assert len(lodas_deps) == 2
    assert all(d.risk == "high" for d in lodas_deps)
    assert all("TYPOSQUATTING" in d.risk_codes for d in lodas_deps)


def test_malformed_lockfile_json_is_graceful() -> None:
    report = scan_manifest('{"lockfileVersion": 3, "packages": {', "package-lock.json")
    assert [f.code for f in report.findings] == ["MANIFEST_PARSE_ERROR"]
    assert report.risk_score == 28
    assert report.parse_errors
    assert report.dependencies == []


def test_unsupported_lockfile_structure_is_reported() -> None:
    report = scan_manifest('{"name": "demo", "lockfileVersion": 3}', "package-lock.json")
    assert [f.code for f in report.findings] == ["UNSUPPORTED_LOCKFILE"]
    assert report.findings[0].severity == "medium"
    assert report.risk_score == 12

    broken = scan_manifest('{"packages": ["not-an-object"]}', "package-lock.json")
    assert [f.code for f in broken.findings] == ["MANIFEST_PARSE_ERROR"]
    assert broken.findings[0].severity == "high"


def test_lock_root_array_is_parse_error() -> None:
    report = scan_manifest("[]", "package-lock.json")
    assert [f.code for f in report.findings] == ["MANIFEST_PARSE_ERROR"]
    assert report.risk_score == 28
