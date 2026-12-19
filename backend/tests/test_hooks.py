"""`safepkg init-hook` — Git pre-commit kanca şablonu testleri (metin üretimi, çalıştırma yok)."""

from __future__ import annotations

from pathlib import Path

import pytest

from backend import cli
from backend.hooks import (
    DEFAULT_COMMAND,
    DEFAULT_FAIL_ON,
    DEFAULT_FAIL_ON_SCORE,
    HOOK_MARKER,
    PRE_COMMIT_HOOK,
    build_pre_commit_hook,
)


# ---------------------------------------------------------------------------
# Şablon içeriği
# ---------------------------------------------------------------------------

def test_template_is_posix_shell_text_with_lf_newlines() -> None:
    template = build_pre_commit_hook()
    assert template.startswith("#!/bin/sh\n")
    assert template.endswith("\n") and not template.endswith("\n\n")
    assert "\r" not in template
    assert HOOK_MARKER in template
    assert template.encode("utf-8").decode("utf-8") == template
    assert isinstance(PRE_COMMIT_HOOK, str) and "{" in PRE_COMMIT_HOOK  # ham şablon biçim yer tutucuları içerir
    assert "{marker}" in PRE_COMMIT_HOOK and HOOK_MARKER in template


def test_template_scans_only_staged_manifest_files() -> None:
    template = build_pre_commit_hook()
    for fragment in (
        "git diff --cached --name-only --diff-filter=ACMR",
        "'requirements*.txt' '*/requirements*.txt'",
        "'pyproject.toml' '*/pyproject.toml'",
        "'package.json' '*/package.json'",
        "'package-lock.json' '*/package-lock.json'",
        'while IFS= read -r FILE; do',
        'if [ -z "$FILES" ]; then',
        "exit 0",
    ):
        assert fragment in template, fragment


def test_template_calls_safepkg_scan_with_thresholds_and_supports_env_overrides() -> None:
    template = build_pre_commit_hook()
    assert f'SAFEPKG_CMD="${{SAFEPKG_CMD:-{DEFAULT_COMMAND}}}"' in template
    assert f'FAIL_ON="${{SAFEPKG_FAIL_ON:-{DEFAULT_FAIL_ON}}}"' in template
    assert f'FAIL_ON_SCORE="${{SAFEPKG_FAIL_ON_SCORE:-{DEFAULT_FAIL_ON_SCORE}}}"' in template
    assert 'scan "$FILE" --fail-on "$FAIL_ON" --fail-on-score "$FAIL_ON_SCORE"' in template
    assert "git commit --no-verify" in template
    assert 'exit "$STATUS"' in template
    # Kanca SafePKG'yi çalışma ağacındaki dosya için çağırır; hiçbir paket kurmaz.
    assert "$SAFEPKG_CMD scan" in template
    assert "pip install" not in template and "npm install" not in template


def test_template_contains_no_download_or_eval_primitives() -> None:
    template = build_pre_commit_hook()
    lowered = template.lower()
    for token in ("curl ", "wget ", "invoke-webrequest", "base64", "eval(", "exec(", "powershell", "cmd /c"):
        assert token not in lowered, token
    # Şablon yalnızca metindir; dosya sistemi dışında hiçbir şeye dokunmaz.
    assert "pre-commit" in template and "chmod +x" in template


def test_hook_marker_and_defaults() -> None:
    assert HOOK_MARKER == "safepkg-pre-commit-hook"
    assert DEFAULT_COMMAND == "safepkg"
    assert DEFAULT_FAIL_ON == "high"
    assert DEFAULT_FAIL_ON_SCORE == 50


def test_template_customization() -> None:
    template = build_pre_commit_hook(command="python -m backend.cli", fail_on="critical", fail_on_score=80)
    assert 'SAFEPKG_CMD="${SAFEPKG_CMD:-python -m backend.cli}"' in template
    assert 'FAIL_ON="${SAFEPKG_FAIL_ON:-critical}"' in template
    assert 'FAIL_ON_SCORE="${SAFEPKG_FAIL_ON_SCORE:-80}"' in template
    assert "\r" not in template


def test_template_is_deterministic() -> None:
    assert build_pre_commit_hook() == build_pre_commit_hook()
    assert build_pre_commit_hook() == build_pre_commit_hook().replace("\r\n", "\n")


@pytest.mark.parametrize(
    ("kwargs", "fragment"),
    [
        ({"command": ""}, "command boş olamaz"),
        ({"command": "   "}, "command boş olamaz"),
        ({"command": "safepkg\nrm -rf /"}, "command geçersiz karakter"),
        ({"command": 'safepkg "x"'}, "command geçersiz karakter"),
        ({"command": "safepkg $(id)"}, "command geçersiz karakter"),
        ({"command": "safepkg `id`"}, "command geçersiz karakter"),
        ({"fail_on": ""}, "fail_on boş olamaz"),
        ({"fail_on": "high;rm"}, "fail_on şu değerlerden biri olmalıdır"),
        ({"fail_on": "yuksek"}, "fail_on şu değerlerden biri olmalıdır"),
        ({"fail_on_score": 101}, "0 ile 100 arasında"),
        ({"fail_on_score": -1}, "0 ile 100 arasında"),
        ({"fail_on_score": "50"}, "0 ile 100 arasında"),  # type: ignore[dict-item]
        ({"fail_on_score": True}, "0 ile 100 arasında"),
    ],
)
def test_template_builder_rejects_unsafe_parameters(kwargs: dict, fragment: str) -> None:
    with pytest.raises(ValueError) as excinfo:
        build_pre_commit_hook(**kwargs)
    assert fragment in str(excinfo.value)


# ---------------------------------------------------------------------------
# CLI: safepkg init-hook
# ---------------------------------------------------------------------------

def test_cli_init_hook_prints_template_to_stdout(capsys) -> None:
    assert cli.main(["init-hook"]) == cli.EXIT_OK
    captured = capsys.readouterr()
    assert captured.err == ""
    assert captured.out == build_pre_commit_hook()
    assert "\r" not in captured.out


def test_cli_init_hook_writes_output_file(tmp_path: Path, capsys) -> None:
    target = tmp_path / "pre-commit"
    assert cli.main(["init-hook", "--output", str(target)]) == cli.EXIT_OK
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "Kanca şablonu yazıldı" in captured.err
    assert "SafePKG bu dosyayı çalıştırmadı" in captured.err
    assert "chmod +x" in captured.err
    assert target.read_bytes() == build_pre_commit_hook().encode("utf-8")
    assert b"\r\n" not in target.read_bytes()
    # Disk. aynı içerikle ikinci kez yazılmaz; içerik değişmedi.
    assert target.read_text(encoding="utf-8") == build_pre_commit_hook()


def test_cli_init_hook_short_and_equals_output_forms(tmp_path: Path, capsys) -> None:
    first = tmp_path / "a"
    second = tmp_path / "b"
    assert cli.main(["init-hook", "-o", str(first)]) == cli.EXIT_OK
    assert cli.main(["init-hook", f"--output={second}"]) == cli.EXIT_OK
    assert first.read_text(encoding="utf-8") == second.read_text(encoding="utf-8") == build_pre_commit_hook()
    capsys.readouterr()


def test_cli_init_hook_refuses_to_overwrite_without_force(tmp_path: Path, capsys) -> None:
    target = tmp_path / "pre-commit"
    target.write_text("#!/bin/sh\necho mevcut kanca\n", encoding="utf-8")
    original = target.read_bytes()

    assert cli.main(["init-hook", "--output", str(target)]) == cli.EXIT_REFUSED == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "zaten var" in captured.err
    assert "üzerine yazılmadı" in captured.err
    assert "--force" in captured.err
    assert target.read_bytes() == original  # mevcut içerik korunur


def test_cli_init_hook_force_overwrites_existing_file(tmp_path: Path, capsys) -> None:
    target = tmp_path / "pre-commit"
    target.write_text("#!/bin/sh\necho eski\n", encoding="utf-8")
    assert cli.main(["init-hook", "--output", str(target), "--force"]) == cli.EXIT_OK
    captured = capsys.readouterr()
    assert "Kanca şablonu yazıldı" in captured.err
    assert target.read_text(encoding="utf-8") == build_pre_commit_hook()


def test_cli_init_hook_refuses_existing_directory_and_missing_parent(tmp_path: Path, capsys) -> None:
    directory = tmp_path / "bir-dizin"
    directory.mkdir()
    assert cli.main(["init-hook", "--output", str(directory)]) == cli.EXIT_ERROR
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "Hata: Hedef yol bir dizin" in captured.err

    missing_parent = tmp_path / "olmayan" / "hooks" / "pre-commit"
    assert cli.main(["init-hook", "--output", str(missing_parent)]) == cli.EXIT_ERROR
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "Hata: Kanca şablonu yazılamadı" in captured.err
    assert not missing_parent.exists() and not missing_parent.parent.exists()


def test_cli_init_hook_force_without_output_just_prints(capsys) -> None:
    assert cli.main(["init-hook", "--force"]) == cli.EXIT_OK
    captured = capsys.readouterr()
    assert captured.out == build_pre_commit_hook()


def test_cli_init_hook_never_executes_git(capsys) -> None:
    # init-hook, git'e veya herhangi bir alt sürece dokunmadan yalnızca metin üretir.
    assert cli.main(["init-hook"]) == cli.EXIT_OK
    output = capsys.readouterr().out
    assert "git diff --cached" in output  # şablonun içinde gelecekteki kullanım için geçer
    assert str(build_pre_commit_hook()) == output
