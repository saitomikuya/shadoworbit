#!/bin/sh
# Build-time downloads are restricted to the exact URLs pinned in the repo.
set -eu
url=$1
out=$2
sum=$(awk -v url="$url" '$2 == url {print $1}' /tmp/kernel-sums)
if [ "${#sum}" -ne 64 ]; then
  printf 'No SHA-256 pin for %s\n' "$url" >&2
  exit 1
fi
curl -fsSL --proto '=https' --proto-redir '=https' --connect-timeout 15 --max-time 300 --retry 3 "$url" -o "$out"
printf '%s  %s\n' "$sum" "$out" | sha256sum --check -
