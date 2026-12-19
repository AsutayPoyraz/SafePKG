"""SafePKG Git pre-commit kanca şablonu.

`safepkg init-hook` komutu yalnızca bu metin şablonunu üretir; şablonu
çalıştırmaz, Git deposuna kurmaz ve hiçbir komut çalıştırmaz. Kullanıcı
şablonu isterse bir dosyaya yazar ve gözden geçirdikten sonra kendisi
etkinleştirir.
"""

from __future__ import annotations

import re

HOOK_MARKER = "safepkg-pre-commit-hook"
_SAFE_COMMAND_RE = re.compile(r"^[A-Za-z0-9_./ -]+$")
_ALLOWED_FAIL_ON = ("critical", "high", "medium", "low", "info")
DEFAULT_COMMAND = "safepkg"
DEFAULT_FAIL_ON = "high"
DEFAULT_FAIL_ON_SCORE = 50

# Şablon POSIX sh (Git Bash, Linux, macOS) içindir. Git kancası çalışırken
# dizindeki (staged) değil, çalışma ağacındaki dosya taranır; kullanıcı bunu
# bilerek kullanmalıdır.
PRE_COMMIT_HOOK = """#!/bin/sh
# {marker} — SafePKG pre-commit kancası (metin şablonu)
# Bu dosya `safepkg init-hook` tarafından üretildi. SafePKG bu şablonu
# oluştururken hiçbir komut çalıştırmadı ve kancayı kendisi etkinleştirmedi.
#
# Ne yapar?
#   Commit'e giren (staged) manifest dosyalarını bulur ve her birini SafePKG
#   ile çevrimdışı olarak tarar. Risk eşiği aşılırsa commit'i engeller.
#
# Kurulum (kendi sorumluluğunuzda):
#   1. Bu dosyayı .git/hooks/pre-commit olarak kaydedin.
#   2. Gerekiyorsa çalıştırılabilir izin verin: chmod +x .git/hooks/pre-commit
#   3. Aşağıdaki değişkenleri ortamınıza göre ayarlayın veya dışarıdan verin:
#        SAFEPKG_CMD        SafePKG komutu (varsayılan: {command})
#        SAFEPKG_FAIL_ON    Eşik şiddeti: critical, high, medium, low, info
#        SAFEPKG_FAIL_ON_SCORE  Eşik risk skoru (0-100)
#   SafePKG deposunun kökünden çağırmıyorsanız:
#        SAFEPKG_CMD="python -m backend.cli"
#
# Notlar:
#   - Kanca, çalışma ağacındaki dosyayı tarar; dizindeki (staged) içerikle
#     aynı olduğundan emin olun.
#   - SafePKG hiçbir paket kurmaz ve hiçbir script çalıştırmaz.
#   - Bilerek devam etmek için: git commit --no-verify

SAFEPKG_CMD="${{SAFEPKG_CMD:-{command}}}"
FAIL_ON="${{SAFEPKG_FAIL_ON:-{fail_on}}}"
FAIL_ON_SCORE="${{SAFEPKG_FAIL_ON_SCORE:-{fail_on_score}}}"
STATUS=0

FILES=$(git diff --cached --name-only --diff-filter=ACMR -- \\
  'requirements*.txt' '*/requirements*.txt' \\
  'pyproject.toml' '*/pyproject.toml' \\
  'package.json' '*/package.json' \\
  'package-lock.json' '*/package-lock.json' 2>/dev/null)

if [ -z "$FILES" ]; then
  exit 0
fi

echo "SafePKG: değişen manifestler taranıyor..."
while IFS= read -r FILE; do
  [ -n "$FILE" ] || continue
  [ -f "$FILE" ] || continue
  if $SAFEPKG_CMD scan "$FILE" --fail-on "$FAIL_ON" --fail-on-score "$FAIL_ON_SCORE" >/dev/null; then
    echo "  TEMİZ  $FILE"
  else
    echo "  RİSKLİ $FILE — commit engellendi. Ayrıntılar için: $SAFEPKG_CMD scan \\"$FILE\\"" >&2
    STATUS=1
  fi
done <<EOF
$FILES
EOF

if [ "$STATUS" -ne 0 ]; then
  echo "SafePKG: bir veya daha fazla manifest risk eşiğini aştı (--fail-on $FAIL_ON, --fail-on-score $FAIL_ON_SCORE)." >&2
  echo "Bilerek devam etmek için: git commit --no-verify" >&2
fi
exit "$STATUS"
"""


def build_pre_commit_hook(
    *,
    command: str = DEFAULT_COMMAND,
    fail_on: str = DEFAULT_FAIL_ON,
    fail_on_score: int = DEFAULT_FAIL_ON_SCORE,
) -> str:
    """Pre-commit kanca şablonunu düz metin olarak üretir (LF satır sonları)."""
    if not isinstance(command, str) or not command.strip():
        raise ValueError("command boş olamaz.")
    # Kabuk metakarakterleri kabul edilmez; komut yalnızca harf, rakam, boşluk,
    # nokta, eğik çizgi, tire ve alt çizgi içerebilir (ör. "python -m backend.cli").
    if not _SAFE_COMMAND_RE.match(command.strip()):
        raise ValueError("command geçersiz karakter içeriyor.")
    if not isinstance(fail_on, str) or not fail_on.strip():
        raise ValueError("fail_on boş olamaz.")
    if fail_on.strip() not in _ALLOWED_FAIL_ON:
        raise ValueError(
            "fail_on şu değerlerden biri olmalıdır: " + ", ".join(_ALLOWED_FAIL_ON) + "."
        )
    if not isinstance(fail_on_score, int) or isinstance(fail_on_score, bool) or not 0 <= fail_on_score <= 100:
        raise ValueError("fail_on_score 0 ile 100 arasında bir tam sayı olmalıdır.")
    rendered = PRE_COMMIT_HOOK.format(
        marker=HOOK_MARKER,
        command=command.strip(),
        fail_on=fail_on.strip(),
        fail_on_score=fail_on_score,
    )
    return rendered.replace("\r\n", "\n").replace("\r", "\n")
