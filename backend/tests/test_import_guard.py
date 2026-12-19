"""Yasaklı import ve çağrı muhafızı; çevrimdışı/durumsuz mimariyi statik olarak doğrular."""

from __future__ import annotations

import ast
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

PRODUCTION_FILES = sorted(
    [path for path in (ROOT / "backend").glob("*.py")]
    + [path for path in (ROOT / "scripts").glob("*.py")]
)

FORBIDDEN_MODULES = {
    "requests",
    "httpx",
    "socket",
    "subprocess",
    "urllib.request",
    "urllib.error",
    "urllib.robotparser",
    "aiohttp",
    "urllib3",
    "pycurl",
    "telnetlib",
    "ftplib",
    "smtplib",
    "xmlrpc",
}
FORBIDDEN_CALL_NAMES = {"eval", "exec", "__import__", "compile"}


def _imported_modules(tree: ast.AST) -> set[str]:
    modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                modules.add(alias.name)
        elif isinstance(node, ast.ImportFrom):
            if node.level == 0 and node.module:
                modules.add(node.module)
                for alias in node.names:
                    modules.add(f"{node.module}.{alias.name}")
    return modules


def test_production_file_list_is_not_empty() -> None:
    names = {path.name for path in PRODUCTION_FILES}
    assert {
        "package_scanner.py",
        "schemas.py",
        "reporters.py",
        "cli.py",
        "main.py",
        "rules.py",
        "diff.py",
        "hooks.py",
    } <= names
    assert "generate_samples.py" in names


def test_v1_extension_modules_do_not_touch_filesystem_or_execute_anything() -> None:
    # Kurallar, diff ve kanca modülleri yalnızca bellekte çalışır; dosya yazmaz,
    # ağ çağrısı yapmaz ve alt süreç başlatmaz.
    banned_fragments = (
        "subprocess",
        "socket",
        "urllib.request",
        "requests",
        "httpx",
        "os.system",
        "os.popen",
        "eval(",
        "exec(",
        "open(",
        "write_text",
        "write_bytes",
        "mkdir",
        "unlink",
        "shutil",
    )
    for name in ("rules.py", "diff.py", "hooks.py"):
        source = (ROOT / "backend" / name).read_text(encoding="utf-8")
        for fragment in banned_fragments:
            assert fragment not in source, f"{name} içinde beklenmeyen kalıp: {fragment}"


def test_extension_modules_only_import_allowed_stdlib_or_relative_modules() -> None:
    allowed_roots = {"__future__", "json", "re", "dataclasses", "pathlib", "typing"}
    for name in ("rules.py", "diff.py", "hooks.py"):
        tree = ast.parse((ROOT / "backend" / name).read_text(encoding="utf-8"))
        for module in _imported_modules(tree):
            parts = module.split(".")
            # "from .rules import ..." gibi göreli importlar _imported_modules'a girmez.
            if parts[0] in {"backend"}:
                continue
            assert parts[0] in allowed_roots, f"{name}: {module}"


def test_no_production_code_uses_os_system_or_popen() -> None:
    for path in PRODUCTION_FILES:
        source = path.read_text(encoding="utf-8")
        for fragment in ("os.system", "os.popen", "shutil.", "tempfile", "sqlite3", "pickle.loads", "marshal.loads"):
            assert fragment not in source, f"{path.name} içinde beklenmeyen kalıp: {fragment}"


def test_no_forbidden_imports_in_production_code() -> None:
    offenders: list[str] = []
    for path in PRODUCTION_FILES:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for module in _imported_modules(tree):
            if module in FORBIDDEN_MODULES or module.split(".")[0] in FORBIDDEN_MODULES:
                offenders.append(f"{path.name}: {module}")
            if module == "urllib" or module.startswith("urllib.") and not (
                module == "urllib.parse" or module.startswith("urllib.parse.")
            ):
                offenders.append(f"{path.name}: {module}")
    assert offenders == []


def test_no_eval_exec_or_dynamic_import_calls_in_production_code() -> None:
    offenders: list[str] = []
    for path in PRODUCTION_FILES:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                func = node.func
                if isinstance(func, ast.Name):
                    # Çıplak yerleşik çağrılar: eval(...), exec(...), compile(...), __import__(...)
                    if func.id in FORBIDDEN_CALL_NAMES:
                        offenders.append(f"{path.name}:{getattr(node, 'lineno', '?')}: {func.id}()")
                elif isinstance(func, ast.Attribute):
                    # re.compile gibi meşru yöntem çağrıları hariç; eval/exec/__import__
                    # öznitelik üzerinden çağrılıyorsa (ör. builtins.eval) yine yakala.
                    if func.attr in {"eval", "exec", "__import__"}:
                        offenders.append(
                            f"{path.name}:{getattr(node, 'lineno', '?')}: .{func.attr}()"
                        )
    assert offenders == []


def test_scanner_uses_only_stdlib_and_relative_imports() -> None:
    path = ROOT / "backend" / "package_scanner.py"
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    allowed_roots = {"__future__", "json", "re", "tomllib", "urllib", "dataclasses", "typing", "pathlib"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name.split(".")[0] in allowed_roots, alias.name
                if alias.name.startswith("urllib"):
                    assert alias.name == "urllib.parse", alias.name
        elif isinstance(node, ast.ImportFrom):
            if node.level == 0:
                assert node.module, "bağıl olmayan isimsiz import"
                assert node.module.split(".")[0] in allowed_roots, node.module
                if node.module.startswith("urllib"):
                    assert node.module == "urllib.parse", node.module


def test_scanner_never_writes_files_or_opens_handles_itself() -> None:
    source = (ROOT / "backend" / "package_scanner.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    forbidden_calls: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            name = func.id if isinstance(func, ast.Name) else func.attr if isinstance(func, ast.Attribute) else ""
            if name in {"open", "write", "write_text", "write_bytes", "mkdir", "makedirs", "unlink", "remove", "rmdir", "rename", "replace", "system", "popen"}:
                # Metin işleme yöntemleri (str.replace) ile pathlib çağrılarını ayırt et:
                # yasak yalnızca dosya sistemi çağrılarıdır; burada ad tabanlı kaba kontrol
                # yerine yalnızca open/write_text/write_bytes/ mkdir/unlink hedeflenir.
                if name in {"open", "write_text", "write_bytes", "mkdir", "makedirs", "unlink", "rmdir", "system", "popen"}:
                    forbidden_calls.append(f"{getattr(node, 'lineno', '?')}: {name}")
    assert forbidden_calls == []
    assert "open(" not in source
    assert "write_text" not in source and "write_bytes" not in source


def test_reporter_html_csp_constant_has_default_src_none() -> None:
    from backend.reporters import HTML_CSP

    assert HTML_CSP.startswith("default-src 'none'")
    for directive in ("base-uri 'none'", "form-action 'none'", "frame-ancestors 'none'"):
        assert directive in HTML_CSP
    assert "script-src" not in HTML_CSP
    assert "connect-src" not in HTML_CSP


def test_api_and_cli_do_not_import_network_clients() -> None:
    for name in ("main.py", "cli.py", "reporters.py", "schemas.py"):
        tree = ast.parse((ROOT / "backend" / name).read_text(encoding="utf-8"))
        modules = _imported_modules(tree)
        assert not any(module.split(".")[0] in {"requests", "httpx", "socket", "subprocess", "aiohttp"} for module in modules), name


def _frontend_sources() -> list[Path]:
    src = ROOT / "frontend" / "src"
    return sorted(path for path in src.rglob("*") if path.suffix in {".ts", ".tsx", ".css"})


def test_frontend_has_no_dangerously_set_inner_html_or_dom_injection() -> None:
    sources = _frontend_sources()
    assert len(sources) >= 8
    banned = ["dangerouslySetInnerHTML", "innerHTML", "outerHTML", "document.write", "eval(", "new Function("]
    for path in sources:
        text = path.read_text(encoding="utf-8")
        for token in banned:
            assert token not in text, f"{path.name} içinde yasaklı kalıp: {token}"


def test_frontend_has_no_external_network_references() -> None:
    for path in _frontend_sources():
        text = path.read_text(encoding="utf-8")
        assert not re.search(r"https?://", text), f"{path.name} harici URL içeriyor"
    html = (ROOT / "frontend" / "index.html").read_text(encoding="utf-8")
    # Yalnızca tek bir yerel modül script'i olmalı; harici script/stil/kaynak yok.
    assert html.count("<script") == 1
    assert 'src="/src/main.tsx"' in html
    assert not re.search(r"https?://", html)
    assert "@import" not in "".join(path.read_text(encoding="utf-8") for path in _frontend_sources())


def test_frontend_source_has_no_form_action_or_external_links() -> None:
    for path in _frontend_sources():
        text = path.read_text(encoding="utf-8")
        assert "action=" not in text
        assert "<a " not in text or 'href="#top"' in text or path.name == "App.tsx"
        assert 'target="_blank"' not in text
