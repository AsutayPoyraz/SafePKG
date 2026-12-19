"""SafePKG komut satırı arayüzü (yalnızca standart kütüphane).

Komutlar:
    safepkg scan <dosya> [--json] [--output <yol>] [--format <biçim>]
                         [--rules <kurallar.json>]
                         [--fail-on <seviye>] [--fail-on-score <0-100>]
    safepkg diff <eski_dosya> <yeni_dosya> [--json] [--output <yol>] [--rules <kurallar.json>]
    safepkg check <paket_adi> [--ecosystem pypi|npm] [--rules <kurallar.json>] [--json]
    safepkg init-hook [--output <yol>] [--force]
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

if __package__ in (None, ""):  # Doğrudan `python backend/cli.py` ile çalıştırma desteği
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from backend.diff import compare_reports  # type: ignore[no-redef]
    from backend.hooks import build_pre_commit_hook  # type: ignore[no-redef]
    from backend.package_scanner import (  # type: ignore[no-redef]
        CHECK_ECOSYSTEMS,
        InvalidPackageNameError,
        ManifestTooLargeError,
        UnsupportedManifestError,
        check_package,
        scan_file,
        severity_at_least,
    )
    from backend.reporters import (  # type: ignore[no-redef]
        REPORT_FORMATS,
        format_from_output_path,
        render_check_text,
        render_diff_report,
        render_report,
    )
    from backend.rules import RulesError, RuleSet, load_rules_file  # type: ignore[no-redef]
    from backend.schemas import SEVERITIES, TOOL_NAME, TOOL_VERSION  # type: ignore[no-redef]
else:
    from .diff import compare_reports
    from .hooks import build_pre_commit_hook
    from .package_scanner import (
        CHECK_ECOSYSTEMS,
        InvalidPackageNameError,
        ManifestTooLargeError,
        UnsupportedManifestError,
        check_package,
        scan_file,
        severity_at_least,
    )
    from .reporters import (
        REPORT_FORMATS,
        format_from_output_path,
        render_check_text,
        render_diff_report,
        render_report,
    )
    from .rules import RulesError, RuleSet, load_rules_file
    from .schemas import SEVERITIES, TOOL_NAME, TOOL_VERSION

EXIT_OK = 0
EXIT_THRESHOLD = 1
EXIT_ERROR = 2
# init-hook: hedef dosya zaten var ve --force verilmedi (üzerine yazılmadı).
EXIT_REFUSED = 1


class _CliFailure(Exception):
    """Kullanıcıya Türkçe mesajla gösterilecek ve EXIT_ERROR ile sonlanacak hata."""


def _score_type(value: str) -> int:
    try:
        score = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("--fail-on-score 0 ile 100 arasında bir tam sayı olmalıdır.") from exc
    if not 0 <= score <= 100:
        raise argparse.ArgumentTypeError("--fail-on-score 0 ile 100 arasında olmalıdır.")
    return score


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="safepkg",
        description="SafePKG — tamamen çevrimdışı paket/bağımlılık güvenlik tarayıcısı.",
    )
    parser.add_argument("--version", action="version", version=f"{TOOL_NAME} {TOOL_VERSION}")
    subparsers = parser.add_subparsers(dest="command", required=True, metavar="komut")

    # ------------------------------------------------------------------ scan
    scan = subparsers.add_parser(
        "scan",
        help="Bir manifest dosyasını tarar",
        description=(
            "requirements.txt, pyproject.toml, package.json veya package-lock.json dosyasını "
            "çevrimdışı olarak tarar. Hiçbir paket kurmaz ve hiçbir script çalıştırmaz."
        ),
    )
    scan.add_argument("file", help="Taranacak manifest dosyasının yolu")
    scan_format = scan.add_mutually_exclusive_group()
    scan_format.add_argument(
        "--json",
        action="store_true",
        help="Çıktıyı JSON olarak üret (--output uzantısından bağımsız)",
    )
    scan_format.add_argument(
        "--format",
        choices=REPORT_FORMATS,
        metavar="BICIM",
        help=(
            "Rapor biçimini açıkça seç: text, json, markdown, csv, html, cyclonedx "
            "(CycloneDX 1.5 JSON SBOM). --json bayrağıyla birlikte kullanılamaz."
        ),
    )
    scan.add_argument(
        "--output",
        "-o",
        metavar="YOL",
        help=(
            "Raporu dosyaya yaz. Biçim --format/--json verilmediyse uzantıdan seçilir: .json, .md, "
            ".csv, .html, .cdx.json; diğer uzantılar düz metin."
        ),
    )
    scan.add_argument(
        "--rules",
        metavar="KURALLAR_JSON",
        help=(
            "Özel kural seti dosyası (JSON): blocked_packages (engellenecek paketler) ve "
            "allowed_packages (typosquatting/sabitlenmemiş sürüm uyarılarından muaf paketler)."
        ),
    )
    scan.add_argument(
        "--fail-on",
        choices=SEVERITIES,
        metavar="SEVIYE",
        help="Bu şiddet veya üzerinde bulgu varsa 1 koduyla çık: critical, high, medium, low, info",
    )
    scan.add_argument(
        "--fail-on-score",
        type=_score_type,
        metavar="0-100",
        help="Risk skoru bu değere eşit veya büyükse 1 koduyla çık",
    )

    # ------------------------------------------------------------------ diff
    diff = subparsers.add_parser(
        "diff",
        help="İki manifesti karşılaştırır (eklenen/kaldırılan/değişen paketler, skor farkı, yeni bulgular)",
        description=(
            "İki manifesti çevrimdışı olarak tarar ve karşılaştırır. Yalnızca eklenen, kaldırılan "
            "ve sürümü değişen paketler, risk skoru farkı ve yeni ortaya çıkan bulgular listelenir."
        ),
    )
    diff.add_argument("old", help="Eski (referans) manifest dosyasının yolu")
    diff.add_argument("new", help="Yeni manifest dosyasının yolu")
    diff.add_argument(
        "--json",
        action="store_true",
        help="Karşılaştırma sonucunu JSON olarak üret (--output uzantısından bağımsız)",
    )
    diff.add_argument(
        "--output",
        "-o",
        metavar="YOL",
        help="Sonucu dosyaya yaz. .json uzantısı JSON, diğer uzantılar düz metin üretir.",
    )
    diff.add_argument(
        "--rules",
        metavar="KURALLAR_JSON",
        help="Her iki manifest için de uygulanacak özel kural seti dosyası (JSON)",
    )

    # ----------------------------------------------------------------- check
    check = subparsers.add_parser(
        "check",
        help="Tekil bir paket adını dry-run kontrol eder (hiçbir şey kurmaz veya çalıştırmaz)",
        description=(
            "Paket adını yalnızca yerel popüler paket listeleri, typosquatting kuralları ve varsa "
            "özel kural setiyle kontrol eder. Ağ çağrısı yapmaz, paket indirmez, komut çalıştırmaz; "
            "güvenli görünüyorsa önerilen pip/npm install komutunu düz metin olarak yazdırır."
        ),
    )
    check.add_argument("package", help="Kontrol edilecek paket adı (ör. requests, lodash, @types/node)")
    check.add_argument(
        "--ecosystem",
        choices=CHECK_ECOSYSTEMS,
        default="pypi",
        metavar="pypi|npm",
        help="Paket ekosistemi: pypi (varsayılan) veya npm",
    )
    check.add_argument(
        "--rules",
        metavar="KURALLAR_JSON",
        help="Özel kural seti dosyası (JSON): blocked_packages ve allowed_packages",
    )
    check.add_argument("--json", action="store_true", help="Sonucu JSON olarak üret")

    # ------------------------------------------------------------- init-hook
    init_hook = subparsers.add_parser(
        "init-hook",
        help="Git pre-commit kanca şablonu üretir (dosya çalıştırmaz, yalnızca metin)",
        description=(
            "Git pre-commit kancası için düz metin şablon üretir. Şablonu ekrana basar veya "
            "--output ile bir dosyaya yazar; hiçbir komut çalıştırmaz, kancayı etkinleştirmez. "
            "Hedef dosya zaten varsa --force verilmedikçe üzerine yazmaz."
        ),
    )
    init_hook.add_argument(
        "--output",
        "-o",
        metavar="YOL",
        help="Şablonun yazılacağı dosya (ör. .git/hooks/pre-commit). Verilmezse ekrana basılır.",
    )
    init_hook.add_argument(
        "--force",
        action="store_true",
        help="Hedef dosya zaten varsa üzerine yaz",
    )
    return parser


def _configure_streams() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
        except (AttributeError, OSError, ValueError):
            pass


def _threshold_exceeded(args: argparse.Namespace, report) -> bool:
    if args.fail_on:
        for finding in report.findings:
            if severity_at_least(finding.severity, args.fail_on):
                return True
    if args.fail_on_score is not None and report.risk_score >= args.fail_on_score:
        return True
    return False


def _load_rules_or_fail(path: str | None) -> RuleSet | None:
    """--rules dosyasını okur; hatalıysa Türkçe mesajlı _CliFailure fırlatır."""
    if not path:
        return None
    rules_path = Path(path)
    if rules_path.is_dir():
        raise _CliFailure(f"Kural yolu bir dosya değil: {path}")
    try:
        return load_rules_file(rules_path)
    except FileNotFoundError as exc:
        raise _CliFailure(f"Kural dosyası bulunamadı: {path}") from exc
    except IsADirectoryError as exc:
        raise _CliFailure(f"Kural yolu bir dosya değil: {path}") from exc
    except PermissionError as exc:
        raise _CliFailure(f"Kural dosyası okunamadı (izin yok): {path}") from exc
    except RulesError as exc:
        raise _CliFailure(f"Geçersiz kural seti ({path}): {exc}") from exc
    except OSError as exc:
        raise _CliFailure(f"Kural dosyası okunamadı: {exc}") from exc


def _scan_path_or_fail(path: str, rules: RuleSet | None = None, label: str | None = None):
    """Manifest dosyasını tarar; dosya hatalarını Türkçe _CliFailure'a çevirir."""
    prefix = f"{label}: " if label else ""
    # Windows'ta bir dizini okumak IsADirectoryError yerine PermissionError
    # üretebildiği için dizin hedefini platformdan bağımsız olarak reddet.
    if Path(path).is_dir():
        raise _CliFailure(f"{prefix}Belirtilen yol bir dosya değil: {path}")
    try:
        return scan_file(path, rules=rules)
    except FileNotFoundError as exc:
        raise _CliFailure(f"{prefix}Dosya bulunamadı: {path}") from exc
    except IsADirectoryError as exc:
        raise _CliFailure(f"{prefix}Belirtilen yol bir dosya değil: {path}") from exc
    except PermissionError as exc:
        raise _CliFailure(f"{prefix}Dosya okunamadı (izin yok): {path}") from exc
    except ManifestTooLargeError as exc:
        raise _CliFailure(f"{prefix}{exc}") from exc
    except UnsupportedManifestError as exc:
        raise _CliFailure(f"{prefix}{exc}") from exc
    except OSError as exc:
        raise _CliFailure(f"{prefix}Girdi dosyası okunamadı: {exc}") from exc


def _write_output_or_fail(output: str, rendered: str, ok_message: str) -> None:
    output_path = Path(output)
    try:
        output_path.write_text(rendered, encoding="utf-8", newline="\n")
    except OSError as exc:
        raise _CliFailure(f"Rapor yazılamadı ({output}): {exc}") from exc
    print(ok_message.format(path=output_path), file=sys.stderr)


def _run_scan(args: argparse.Namespace) -> int:
    rules = _load_rules_or_fail(args.rules)
    report = _scan_path_or_fail(args.file, rules)

    if args.format:
        report_format = args.format
    elif args.json:
        report_format = "json"
    elif args.output:
        report_format = format_from_output_path(args.output)
    else:
        report_format = "text"

    rendered = render_report(report, report_format)

    if args.output:
        _write_output_or_fail(
            args.output, rendered, "Rapor yazıldı: {path} (" + report_format + ")"
        )
    else:
        sys.stdout.write(rendered)
        if not rendered.endswith("\n"):
            sys.stdout.write("\n")

    if _threshold_exceeded(args, report):
        print(
            f"Eşik aşıldı: risk skoru {report.risk_score}/100, karar: {report.decision_label}.",
            file=sys.stderr,
        )
        return EXIT_THRESHOLD
    return EXIT_OK


def _run_diff(args: argparse.Namespace) -> int:
    rules = _load_rules_or_fail(args.rules)
    old_report = _scan_path_or_fail(args.old, rules, label="Eski manifest")
    new_report = _scan_path_or_fail(args.new, rules, label="Yeni manifest")
    comparison = compare_reports(old_report, new_report)

    if args.json:
        diff_format = "json"
    elif args.output:
        diff_format = "json" if format_from_output_path(args.output) == "json" else "text"
    else:
        diff_format = "text"

    rendered = render_diff_report(comparison, diff_format)

    if args.output:
        _write_output_or_fail(
            args.output, rendered, "Karşılaştırma raporu yazıldı: {path} (" + diff_format + ")"
        )
    else:
        sys.stdout.write(rendered)
        if not rendered.endswith("\n"):
            sys.stdout.write("\n")
    return EXIT_OK


def _run_check(args: argparse.Namespace) -> int:
    rules = _load_rules_or_fail(args.rules)
    try:
        result = check_package(args.package, args.ecosystem, rules=rules)
    except InvalidPackageNameError as exc:
        raise _CliFailure(str(exc)) from exc
    except ValueError as exc:
        raise _CliFailure(str(exc)) from exc

    if args.json:
        sys.stdout.write(json.dumps(result.to_dict(), ensure_ascii=False, indent=2) + "\n")
    else:
        sys.stdout.write(render_check_text(result) + "\n")
    # 0: güvenli (Geçti), 1: riskli/engelli (kurulum önerilmez), 2: hata
    return EXIT_OK if result.decision == "pass" else EXIT_THRESHOLD


def _run_init_hook(args: argparse.Namespace) -> int:
    try:
        template = build_pre_commit_hook()
    except ValueError as exc:  # pragma: no cover - varsayılan şablon her zaman geçerli
        raise _CliFailure(f"Kanca şablonu üretilemedi: {exc}") from exc

    if not args.output:
        sys.stdout.write(template)
        return EXIT_OK

    target = Path(args.output)
    if target.exists() or target.is_symlink():
        if target.is_dir():
            raise _CliFailure(f"Hedef yol bir dizin, dosya bekleniyordu: {args.output}")
        if not args.force:
            print(
                f"Uyarı: '{args.output}' zaten var; üzerine yazılmadı. "
                "Mevcut dosyayı değiştirmek için --force kullanın.",
                file=sys.stderr,
            )
            return EXIT_REFUSED
    try:
        target.write_text(template, encoding="utf-8", newline="\n")
    except OSError as exc:
        raise _CliFailure(f"Kanca şablonu yazılamadı ({args.output}): {exc}") from exc

    print(f"Kanca şablonu yazıldı: {target}", file=sys.stderr)
    print(
        "Not: SafePKG bu dosyayı çalıştırmadı ve kancayı etkinleştirmedi. Kullanmadan önce "
        "dosyayı inceleyin; Git Bash/Linux/macOS ortamında çalıştırılabilir izin verin: "
        f"chmod +x {args.output}",
        file=sys.stderr,
    )
    return EXIT_OK


_HANDLERS = {
    "scan": _run_scan,
    "diff": _run_diff,
    "check": _run_check,
    "init-hook": _run_init_hook,
}


def main(argv: list[str] | None = None) -> int:
    _configure_streams()
    parser = build_parser()
    args = parser.parse_args(argv)

    handler = _HANDLERS.get(args.command)
    if handler is None:  # pragma: no cover - argparse diğer komutları reddeder
        parser.print_help(sys.stderr)
        return EXIT_ERROR

    try:
        return handler(args)
    except _CliFailure as exc:
        print(f"Hata: {exc}", file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
