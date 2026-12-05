#!/usr/bin/env bash
# verify-release.sh TAG FILE... : every FILE must be on release TAG, byte for byte; a missing
# or different one is uploaded again (up to 4 tries). A run on 2026-12 failed uploading the
# arm64 build and left the release without it.
set -uo pipefail
TAG=$1; shift
FILES=("$@")
check() {
  local got bad="" f n
  got=$(mktemp -d)
  for f in "${FILES[@]}"; do
    n=$(basename "$f")
    if ! timeout 300 gh release download "$TAG" -p "$n" -D "$got" --clobber >/dev/null 2>&1 || ! cmp -s "$f" "$got/$n"; then
      bad="$bad $f"
    fi
  done
  rm -rf "$got"
  echo "$bad"
}
for try in 1 2 3 4; do
  bad=$(check)
  if [ -z "$bad" ]; then
    echo "release $TAG: all ${#FILES[@]} assets present and identical"
    (cd "$(dirname "${FILES[0]}")" && sha256sum $(for f in "${FILES[@]}"; do basename "$f"; done))
    exit 0
  fi
  echo "try $try: missing or different on $TAG:$bad — uploading again"
  timeout 600 gh release upload "$TAG" $bad --clobber || echo "upload failed"
  sleep $((try * 15))
done
echo "release $TAG is still missing or has different:$(check)"
exit 1
