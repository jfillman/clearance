#!/usr/bin/env bash
# Tracked-binary check: fails when a tracked file is larger than 5 MB, or is an executable binary (ELF, Mach-O or PE
# magic bytes), anywhere outside a testdata/ directory. A `go build` run inside a package directory leaves its binary
# there; this keeps one from being committed. Usage: tools/trackedbins/check.sh   (run inside the repository).
# Exit 0 = clean, 1 = at least one offender, 2 = git error. Bash 3.2 safe.
set -u
max=$((5 * 1024 * 1024))
bad=0
checked=0
git ls-files >/dev/null || { echo "trackedbins: git ls-files failed" >&2; exit 2; }
while IFS= read -r -d '' f; do
  case "/$f" in */testdata/*) continue ;; esac
  [ -f "$f" ] && [ ! -L "$f" ] || continue
  checked=$((checked + 1))
  size=$(wc -c < "$f" | tr -d ' ')
  if [ "$size" -gt "$max" ]; then
    echo "TOO LARGE ($size bytes, limit $max): $f"
    bad=$((bad + 1))
  fi
  magic=$(head -c 4 "$f" | od -An -tx1 | tr -d ' \n')
  kind=
  case "$magic" in
    7f454c46) kind=ELF ;;
    feedface | feedfacf | cefaedfe | cffaedfe | cafebabe | bebafeca | cafebabf | bfbafeca) kind=Mach-O ;;
    4d5a*) kind=PE ;;
  esac
  if [ -n "$kind" ]; then
    echo "EXECUTABLE BINARY ($kind): $f"
    bad=$((bad + 1))
  fi
done < <(git ls-files -z)
if [ "$checked" -eq 0 ]; then
  echo "trackedbins: no tracked files checked" >&2
  exit 2
fi
if [ "$bad" -ne 0 ]; then
  echo "trackedbins: $bad offender(s); remove them or move test fixtures under testdata/" >&2
  exit 1
fi
echo "trackedbins: $checked tracked files, none over 5 MB or executable outside testdata"
