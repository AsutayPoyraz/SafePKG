"""SafePKG özel kural seti (blocked_packages / allowed_packages).

Kural seti, kullanıcının yerel bir JSON dosyasından veya API isteğinden
sağladığı isteğe bağlı bir yapılandırmadır::

    {
      "blocked_packages": ["evil-pkg", "badi-package"],
      "allowed_packages": ["reqeusts", "lodas"]
    }

- ``blocked_packages``: manifestte geçtiğinde yüksek şiddetli ``BLOCKED_PACKAGE``
  bulgusu üretilir ve karar her durumda ``block`` (Engellendi) olur.
- ``allowed_packages``: adı geçen paketler için typosquatting ve sabitlenmemiş
  sürüm uyarıları bastırılır (izinli liste).

Yalnızca Python standart kütüphanesi kullanılır; hiçbir dosya çalıştırılmaz,
hiçbir ağ çağrısı yapılmaz. Kural dosyası yalnızca belleğe okunur.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

MAX_RULES_BYTES = 1024 * 1024  # 1 MB
MAX_RULES_ENTRIES = 5000
MAX_RULE_NAME_LENGTH = 214

RULE_LIST_KEYS = ("blocked_packages", "allowed_packages")
_METADATA_KEYS = ("name", "description", "version")
_KNOWN_KEYS = frozenset(RULE_LIST_KEYS + _METADATA_KEYS)
_MAX_METADATA_LENGTH = 200

# PyPI adları ve kapsamlı (scoped) npm adları için ortak, sıkı ad deseni.
_RULE_NAME_RE = re.compile(r"^(?:@[A-Za-z0-9][A-Za-z0-9._-]*/)?[A-Za-z0-9][A-Za-z0-9._-]*$")


class RulesError(ValueError):
    """Kural seti JSON'u bozuk veya geçersiz olduğunda fırlatılır."""


def canonical_package_name(name: str) -> str:
    """Kural karşılaştırması için paket adını normalize eder.

    Tarayıcıdaki ``_canonical_name`` ile aynı kural: küçük harf ve ``_`` -> ``-``.
    """
    return str(name).strip().lower().replace("_", "-")


@dataclass(frozen=True)
class RuleSet:
    """Doğrulanmış, değişmez (immutable) özel kural seti."""

    blocked_packages: tuple[str, ...] = ()
    allowed_packages: tuple[str, ...] = ()
    name: str | None = None
    blocked_set: frozenset[str] = field(default=frozenset(), init=False, repr=False, compare=False)
    allowed_set: frozenset[str] = field(default=frozenset(), init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "blocked_set", frozenset(canonical_package_name(n) for n in self.blocked_packages)
        )
        object.__setattr__(
            self, "allowed_set", frozenset(canonical_package_name(n) for n in self.allowed_packages)
        )

    def is_blocked(self, name: str | None) -> bool:
        return bool(name) and canonical_package_name(name) in self.blocked_set  # type: ignore[arg-type]

    def is_allowed(self, name: str | None) -> bool:
        if not name:
            return False
        canonical = canonical_package_name(name)
        return canonical in self.allowed_set and canonical not in self.blocked_set

    @property
    def is_empty(self) -> bool:
        return not self.blocked_set and not self.allowed_set

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "blocked_packages": list(self.blocked_packages),
            "allowed_packages": list(self.allowed_packages),
        }


EMPTY_RULES = RuleSet()


def _validate_entries(key: str, items: list[Any]) -> tuple[str, ...]:
    if len(items) > MAX_RULES_ENTRIES:
        raise RulesError(
            f"'{key}' en fazla {MAX_RULES_ENTRIES} paket adı içerebilir (verilen: {len(items)})."
        )
    result: list[str] = []
    seen: set[str] = set()
    for index, raw in enumerate(items, start=1):
        if not isinstance(raw, str):
            raise RulesError(f"'{key}' listesindeki {index}. öğe metin olmalıdır.")
        name = raw.strip()
        if not name:
            raise RulesError(f"'{key}' listesindeki {index}. öğe boş olamaz.")
        if len(name) > MAX_RULE_NAME_LENGTH:
            raise RulesError(
                f"'{key}' listesindeki {index}. paket adı çok uzun (en fazla {MAX_RULE_NAME_LENGTH} karakter)."
            )
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in name):
            raise RulesError(f"'{key}' listesindeki {index}. öğe kontrol karakteri içeriyor.")
        if not _RULE_NAME_RE.match(name):
            raise RulesError(
                f"'{key}' listesindeki {index}. öğe geçerli bir paket adı değil: '{name[:80]}'."
            )
        canonical = canonical_package_name(name)
        if canonical in seen:
            continue
        seen.add(canonical)
        result.append(name)
    return tuple(result)


def parse_rules(
    raw: "RuleSet | str | bytes | bytearray | dict[str, Any] | None",
) -> RuleSet:
    """Kural setini JSON metni, bayt dizisi, sözlük veya RuleSet'ten üretir.

    ``None`` boş bir kural seti döndürür. Bozuk JSON, yanlış türler, bilinmeyen
    alanlar ve çakışan adlar Türkçe mesajlı :class:`RulesError` fırlatır.
    """
    if raw is None:
        return EMPTY_RULES
    if isinstance(raw, RuleSet):
        return raw

    if isinstance(raw, (bytes, bytearray)):
        blob = bytes(raw)
        if len(blob) > MAX_RULES_BYTES:
            raise RulesError(
                f"Kural seti çok büyük ({len(blob)} bayt); en fazla {MAX_RULES_BYTES // 1024} KB olabilir."
            )
        try:
            text = blob.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise RulesError("Kural seti UTF-8 olarak çözümlenemedi.") from exc
    elif isinstance(raw, str):
        text = raw[1:] if raw.startswith("\ufeff") else raw
        if len(text.encode("utf-8", errors="replace")) > MAX_RULES_BYTES:
            raise RulesError(
                f"Kural seti çok büyük; en fazla {MAX_RULES_BYTES // 1024} KB olabilir."
            )
    elif isinstance(raw, dict):
        payload: Any = raw
        text = None  # type: ignore[assignment]
    else:
        raise RulesError(
            "Kural seti bir JSON nesnesi olmalıdır (ör. {\"blocked_packages\": [...], \"allowed_packages\": [...]})."
        )

    if not isinstance(raw, dict):
        try:
            payload = json.loads(text)
        except json.JSONDecodeError as exc:
            raise RulesError(
                f"Kural seti geçerli bir JSON değil: {exc.msg} (satır {exc.lineno}, sütun {exc.colno})."
            ) from exc
        except (ValueError, RecursionError) as exc:
            raise RulesError("Kural seti geçerli bir JSON değil.") from exc

    if not isinstance(payload, dict):
        raise RulesError(
            "Kural seti bir JSON nesnesi olmalıdır (ör. {\"blocked_packages\": [...], \"allowed_packages\": [...]})."
        )

    unknown = sorted(str(key) for key in payload.keys() if key not in _KNOWN_KEYS)
    if unknown:
        raise RulesError(
            "Kural setinde bilinmeyen alan var: "
            + ", ".join(f"'{key}'" for key in unknown)
            + ". Desteklenen alanlar: blocked_packages, allowed_packages, name, description, version."
        )

    meta: dict[str, str | None] = {}
    for key in _METADATA_KEYS:
        if key not in payload or payload[key] is None:
            meta[key] = None
            continue
        value = payload[key]
        if not isinstance(value, str):
            raise RulesError(f"'{key}' alanı metin olmalıdır.")
        if len(value) > _MAX_METADATA_LENGTH:
            raise RulesError(f"'{key}' alanı en fazla {_MAX_METADATA_LENGTH} karakter olabilir.")
        meta[key] = value.strip()

    lists: dict[str, tuple[str, ...]] = {}
    for key in RULE_LIST_KEYS:
        value = payload.get(key)
        if value is None:
            lists[key] = ()
            continue
        if not isinstance(value, list):
            raise RulesError(
                f"'{key}' bir JSON listesi olmalıdır (ör. \"{key}\": [\"paket-adi\"])."
            )
        lists[key] = _validate_entries(key, value)

    conflict = sorted(
        {canonical_package_name(n) for n in lists["blocked_packages"]}
        & {canonical_package_name(n) for n in lists["allowed_packages"]}
    )
    if conflict:
        raise RulesError(
            "Aynı paket hem blocked_packages hem allowed_packages içinde olamaz: "
            + ", ".join(conflict)
            + "."
        )

    return RuleSet(
        blocked_packages=lists["blocked_packages"],
        allowed_packages=lists["allowed_packages"],
        name=meta.get("name"),
    )


def load_rules_file(path: "str | Path") -> RuleSet:
    """Yerel kural dosyasını belleğe okur ve doğrular.

    Dosya sistemi hataları (FileNotFoundError, PermissionError, OSError)
    çağırana iletilir; içerik hataları :class:`RulesError` fırlatır.
    """
    rules_path = Path(path)
    if rules_path.is_dir():
        raise IsADirectoryError(str(rules_path))
    size = rules_path.stat().st_size
    if size > MAX_RULES_BYTES:
        raise RulesError(
            f"Kural dosyası çok büyük ({size} bayt); en fazla {MAX_RULES_BYTES // 1024} KB olabilir."
        )
    data = rules_path.read_bytes()
    return parse_rules(data)
