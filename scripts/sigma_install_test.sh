#!/usr/bin/env bash
# argus rules sigma ставит набор без unzip и пишет на языке установки. curl подменён, сети нет.
set -euo pipefail
cd "$(dirname "$0")/.."
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin" "$tmp/repo/scripts" "$tmp/repo/rules.d"
cp scripts/argus "$tmp/repo/scripts/argus"
python3 -I -c 'import sys, zipfile
with zipfile.ZipFile(sys.argv[1], "w") as z:
    z.writestr("rules/windows/a.yml", "title: a\n")
    z.writestr("rules/linux/b.yml", "title: b\n")
    z.writestr("README.md", "not a rule\n")
    z.writestr("../../outside.yml", "title: outside\n")' "$tmp/set.zip"
cat >"$tmp/bin/curl" <<'STUB'
#!/bin/sh
while [ $# -gt 0 ]; do [ "$1" = -o ] && cp "$SET_ZIP" "$2"; shift; done
STUB
printf '#!/bin/sh\necho "unzip must not be used" >&2\nexit 127\n' >"$tmp/bin/unzip"
chmod +x "$tmp/bin/curl" "$tmp/bin/unzip"
export PATH="$tmp/bin:$PATH" SET_ZIP="$tmp/set.zip" SIGMA_VERSION=test
unset ARGUS_LANG ARGUS_USER_RULES_DIR
SIGMA_SHA256="$(python3 -I -c 'import hashlib,sys;print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$SET_ZIP")"
export SIGMA_SHA256

out=""
run() { out="$(bash "$tmp/repo/scripts/argus" rules sigma all 2>&1)"; }
fail() { printf '%s\n%s\n' "$1" "$out" >&2; exit 1; }
dir="$tmp/repo/rules.d/sigma"

echo 'ARGUS_LANG=en' >"$tmp/repo/.env"
run || fail "набор не поставлен"
[ -f "$dir/rules/windows/a.yml" ] && [ -f "$dir/rules/linux/b.yml" ] || fail "правил нет на месте"
[ ! -e "$dir/README.md" ] || fail "распаковано лишнее"
[ -z "$(find "$tmp" -name outside.yml ! -path "$dir/*")" ] || fail "файл вышел за пределы каталога"
grep -q ' rules in ' <<<"$out" || fail "сообщение не на английском"

echo 'ARGUS_LANG=ru' >"$tmp/repo/.env"
run || fail "повторная установка не прошла"
grep -q 'правил в' <<<"$out" || fail "сообщение не на русском"

echo 'ARGUS_LANG=en' >"$tmp/repo/.env"
if SIGMA_SHA256=0 run; then fail "принята чужая контрольная сумма"; fi
grep -q 'checksum mismatch' <<<"$out" || fail "нет сообщения о контрольной сумме"
[ -f "$dir/rules/windows/a.yml" ] || fail "прежний набор потерян"
[ -z "$(find "$tmp/repo" -maxdepth 1 -name 'rules.d.sigma.*')" ] || fail "остался временный каталог"
echo "PASS sigma"
