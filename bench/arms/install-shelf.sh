#!/usr/bin/env bash
# Install the shelf in bench/arms/shelf.txt and record what actually arrived.
#
# Every arm calls this, so the tool set is the same for all of them. It never
# fails the job: a name that will not install is written as "absent" with the
# reason, because a row has to be able to say which tools it had.
#
#   ./bench/arms/install-shelf.sh out/shelf-versions.txt
set -uo pipefail

OUT=${1:-out/shelf-versions.txt}
SHELF=${SHELF:-$(dirname "$0")/shelf.txt}
mkdir -p "$(dirname "$OUT")"
: >"$OUT"

if [ ! -f "$SHELF" ]; then
  echo "shelf: no list at $SHELF" | tee -a "$OUT"
  exit 0
fi

sudo apt-get update -qq >/dev/null 2>&1 || true

# go install is the fallback for the ProjectDiscovery tools; the module path is
# not always the package name, so the mapping is explicit.
go_module() {
  case "$1" in
    nuclei) echo "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest" ;;
    httpx)  echo "github.com/projectdiscovery/httpx/cmd/httpx@latest" ;;
    ffuf)   echo "github.com/ffuf/ffuf/v2@latest" ;;
    *)      echo "" ;;
  esac
}

while read -r name; do
  case "$name" in ''|\#*) continue ;; esac
  if command -v "$name" >/dev/null 2>&1; then
    echo "$name present-before $(command -v "$name")" >>"$OUT"
    continue
  fi
  if sudo apt-get install -y -qq "$name" >/dev/null 2>&1 && command -v "$name" >/dev/null 2>&1; then
    echo "$name apt $(command -v "$name")" >>"$OUT"
    continue
  fi
  mod=$(go_module "$name")
  if [ -n "$mod" ] && command -v go >/dev/null 2>&1; then
    if GOBIN=/usr/local/bin go install "$mod" >/dev/null 2>&1 && command -v "$name" >/dev/null 2>&1; then
      echo "$name go-install $(command -v "$name")" >>"$OUT"
      continue
    fi
  fi
  echo "$name absent no apt package and no go module mapping" >>"$OUT"
done <"$SHELF"

# The versions, from the tools themselves, so the artifact says what ran.
while read -r name; do
  case "$name" in ''|\#*) continue ;; esac
  if command -v "$name" >/dev/null 2>&1; then
    v=$("$name" --version 2>&1 | head -1 | cut -c1-120)
    echo "$name version $v" >>"$OUT"
  fi
done <"$SHELF"

echo "shelf: $(grep -c ' version ' "$OUT" || true) of $(grep -vc '^#' "$SHELF") tools present"
cat "$OUT"
