#!/bin/sh
# sh scripts/install.sh [v0.2.0] [--cn | --from-source]
# SHILU_MIRROR is an HTTPS prefix prepended to the full GitHub archive URL.
set -eu
tag=v0.2.0
repo=https://github.com/shilu-rs/shilu
mirror=${SHILU_MIRROR:-}
source_build=no
while [ "$#" -gt 0 ]; do
    case "$1" in
        --cn) mirror=${mirror:-https://ghfast.top} ;;
        v*) tag=$1 ;;
        --tag) shift; tag=${1:?missing tag} ;;
        --from-source) source_build=yes ;;
        *) echo "Unknown option: $1" >&2; exit 2 ;;
    esac
    shift
done
case "$tag" in *[!v0-9.]*) exit 2 ;; esac
printf '%s\n' "$tag" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+$' || exit 2
prefix="$HOME/.local"
if [ "$source_build" = yes ]; then
    exec cargo install --locked --git "$repo" --tag "$tag" --root "$prefix" shilu
fi

case "$(uname -s)-$(uname -m)" in
    Darwin-arm64|Darwin-aarch64) target=aarch64-apple-darwin ;;
    Darwin-x86_64) target=x86_64-apple-darwin ;;
    Linux-aarch64|Linux-arm64) target=aarch64-unknown-linux-gnu ;;
    Linux-x86_64) target=x86_64-unknown-linux-gnu ;;
    MINGW*-x86_64|MSYS*-x86_64|CYGWIN*-x86_64) target=x86_64-pc-windows-msvc ;;
    *) echo "Unsupported target. Try --from-source." >&2; exit 1 ;;
esac
name="shilu-$tag-$target"
case "$target" in
    *-windows-*) archive="$name.zip"; exe=shilu.exe ;;
    *) archive="$name.tar.gz"; exe=shilu ;;
esac
release="$repo/releases/download/$tag"
url="$release/$archive"
case "$mirror" in
    '') ;;
    https://?*) url="${mirror%/}/$url" ;;
    *) echo 'SHILU_MIRROR must be an HTTPS prefix' >&2; exit 2 ;;
esac

umask 077
mkdir -p "$prefix/bin"
tmp=$(mktemp -d "$prefix/bin/.shilu.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT
trap 'exit 1' HUP INT TERM
fetch() {
    curl -q -fsSL --proto '=https' --proto-redir '=https' -o "$2" "$1"
}
fetch "$release/SHA256SUMS.txt" "$tmp/sums"
expected=$(awk -v file="$archive" 'NF == 2 && $2 == file { print $1 }' "$tmp/sums")
case "$expected" in *[!a-f0-9]*) exit 1 ;; esac
[ "${#expected}" = 64 ] || { echo 'Missing or invalid SHA-256' >&2; exit 1; }
fetch "$url" "$tmp/$archive"
if command -v sha256sum >/dev/null; then
    digest=$(sha256sum < "$tmp/$archive")
else
    digest=$(shasum -a 256 < "$tmp/$archive")
fi
[ "${digest%% *}" = "$expected" ] || { echo 'SHA-256 mismatch' >&2; exit 1; }
case "$archive" in
    *.zip) unzip -q "$tmp/$archive" "$name/$exe" -d "$tmp" ;;
    *) tar -xzf "$tmp/$archive" -C "$tmp" "$name/$exe" ;;
esac
chmod 755 "$tmp/$name/$exe"
mv -f "$tmp/$name/$exe" "$prefix/bin/$exe"
echo "Installed $tag at $prefix/bin/$exe"
