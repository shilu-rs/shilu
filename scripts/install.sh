#!/bin/sh
# sh scripts/install.sh [--tag vX.Y.Z] [--mirror HTTPS-URL] [--from-source] [--with-cli]
# SHILU_MIRROR is an HTTPS prefix prepended to the full GitHub archive URL.
set -eu
tag=
repo=https://github.com/shilu-rs/shilu
mirror=${SHILU_MIRROR:-}
source_build=no
with_cli=no
while [ "$#" -gt 0 ]; do
    case "$1" in
        --with-cli) with_cli=yes ;;
        --mirror) shift; mirror=${1:?missing mirror} ;;
        v*) tag=$1 ;;
        --tag) shift; tag=${1:?missing tag} ;;
        --from-source) source_build=yes ;;
        *) echo "Unknown option: $1" >&2; exit 2 ;;
    esac
    shift
done
case "$mirror" in
    ''|https://?*) ;;
    *) echo 'Mirror must be an HTTPS prefix' >&2; exit 2 ;;
esac
fetch() {
    curl -fsSL --proto '=https' --proto-redir '=https' "$@"
}
if [ -z "$tag" ]; then
    latest=$(fetch -o /dev/null -w '%{url_effective}' "$repo/releases/latest")
    case "$latest" in
        "$repo/releases/tag/"*) tag=${latest#"$repo/releases/tag/"} ;;
        *) echo 'Cannot resolve latest release. Specify --tag vX.Y.Z.' >&2; exit 1 ;;
    esac
fi
case "$tag" in *[!v0-9.]*) exit 2 ;; esac
printf '%s\n' "$tag" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+$' || exit 2
prefix="$HOME/.local"
if [ "$with_cli" = yes ]; then
    if ! detected=$(python3 -c 'import sys; print(sys.version.split()[0]); sys.exit(sys.version_info < (3, 11))' 2>/dev/null); then
        echo "WARNING: python3 ${detected:-unavailable}. Rust shilu works standalone with no Python dependency." >&2
        echo 'shilu-cli requires Python 3.11+. Try brew install python@3.12 or uv and ensure python3 is on PATH.' >&2
        echo 'Retry without --with-cli for the standalone binary.' >&2
        exit 1
    fi
fi
umask 077
mkdir -p "$prefix/bin"
tmp=$(mktemp -d "$prefix/bin/.shilu.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT
trap 'exit 1' HUP INT TERM
share="$prefix/share/shilu"
helpers="skills/shilu-memory/SKILL.md skills/shilu-setup/SKILL.md docs/SETUP.md docs/recipes/G5_GATEHOOKS.md"
if [ "$source_build" = yes ]; then
    name=source
    git clone --quiet --depth 1 --branch "$tag" "$repo" "$tmp/$name"
    cargo install --locked --path "$tmp/$name/crates/shilu" --root "$tmp"
    exe=shilu
    [ -f "$tmp/bin/$exe" ] || exe=shilu.exe
    mv "$tmp/bin/$exe" "$tmp/$name/$exe"
else
    case "$(uname -s)-$(uname -m)" in
        Darwin-arm64|Darwin-aarch64) target=aarch64-apple-darwin ;;
        Darwin-x86_64) target=x86_64-apple-darwin ;;
        Linux-aarch64|Linux-arm64) target=aarch64-unknown-linux-musl ;;
        Linux-x86_64) target=x86_64-unknown-linux-musl ;;
        MINGW*-aarch64|MSYS*-aarch64|CYGWIN*-aarch64) target=aarch64-pc-windows-msvc ;;
        MINGW*-x86_64|MSYS*-x86_64|CYGWIN*-x86_64) target=x86_64-pc-windows-msvc ;;
        *) echo "Unsupported target. Try --from-source." >&2; exit 1 ;;
    esac
    name="shilu-$tag-$target"
    case "$target" in
        *-windows-*) archive="$name.zip"; exe=shilu.exe ;;
        *) archive="$name.tar.gz"; exe=shilu ;;
    esac
    release="$repo/releases/download/$tag"
    fetch -o "$tmp/sums" "$release/SHA256SUMS.txt"
    verified_asset() {
        url="$release/$1"
        if [ -n "$mirror" ]; then url="${mirror%/}/$url"; fi
        expected=$(awk -v file="$1" 'NF == 2 && $2 == file { print $1 }' "$tmp/sums")
        case "$expected" in *[!a-f0-9]*) exit 1 ;; esac
        [ "${#expected}" = 64 ] || { echo 'Missing or invalid SHA-256' >&2; exit 1; }
        fetch -o "$tmp/$1" "$url"
        if command -v sha256sum >/dev/null; then
            digest=$(sha256sum < "$tmp/$1")
        else
            digest=$(shasum -a 256 < "$tmp/$1")
        fi
        [ "${digest%% *}" = "$expected" ] || { echo 'SHA-256 mismatch' >&2; exit 1; }
    }
    verified_asset "$archive"
    if [ "$with_cli" = yes ]; then verified_asset shilu-cli.pyz; fi
    set -- "$name/$exe" "$name/LICENSE"
    for file in $helpers; do set -- "$@" "$name/$file"; done
    case "$archive" in
        *.zip) unzip -q "$tmp/$archive" "$@" -d "$tmp" ;;
        *) tar -xzf "$tmp/$archive" -C "$tmp" "$@" ;;
    esac
    chmod 755 "$tmp/$name/$exe"
fi
binary="$tmp/$name/$exe"
actual=$("$binary" --version)
[ "$actual" = "shilu ${tag#v}" ] || { echo "Native version mismatch" >&2; exit 1; }
[ -s "$tmp/$name/LICENSE" ] || exit 1
if [ "$with_cli" = yes ]; then
    if [ "$source_build" = yes ]; then
        python3 "$tmp/$name/scripts/package_cli.py" "$tmp/shilu-cli.pyz"
    fi
    [ "$(python3 "$tmp/shilu-cli.pyz" --version)" = "shilu-cli ${tag#v}" ] || {
        echo "CLI version mismatch" >&2
        exit 1
    }
    python3 "$tmp/shilu-cli.pyz" demo --binary "$binary" >/dev/null
fi
mkdir -p "$share"
mv -f "$binary" "$prefix/bin/$exe"
mv -f "$tmp/$name/LICENSE" "$share/LICENSE"
echo "$repo/tree/$tag" > "$share/SOURCE"
if [ -f "$tmp/shilu-cli.pyz" ]; then
    chmod 755 "$tmp/shilu-cli.pyz"
    mv -f "$tmp/shilu-cli.pyz" "$prefix/bin/shilu-cli"
    echo "Installed shilu-cli $tag (Python 3.11+). Try ~/.local/bin/shilu-cli demo"
elif [ -e "$prefix/bin/shilu-cli" ]; then
    echo "Retained existing shilu-cli. Version and compatibility unverified."
fi
for file in $helpers; do
    mkdir -p "$share/${file%/*}"
    mv -f "$tmp/$name/$file" "$share/$file"
done
echo "Installed Shilu $tag in $prefix/bin"
case ":${PATH:-}:" in
    *":$prefix/bin:"*) ;;
    *) echo 'Add to PATH: export PATH="$HOME/.local/bin:$PATH"' ;;
esac
echo 'Next: shilu onboard --dry-run'
echo 'Then: shilu onboard'
echo 'Check: shilu status'
