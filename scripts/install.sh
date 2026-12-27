#!/bin/sh
# sh scripts/install.sh [v0.3.2] [--cn | --from-source] [--with-cli]
# SHILU_MIRROR is an HTTPS prefix prepended to the full GitHub archive URL.
set -eu
tag=v0.3.2
repo=https://github.com/shilu-rs/shilu
mirror=${SHILU_MIRROR:-}
source_build=no
with_cli=no
while [ "$#" -gt 0 ]; do
    case "$1" in
        --with-cli) with_cli=yes ;;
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
umask 077
mkdir -p "$prefix/bin"
tmp=$(mktemp -d "$prefix/bin/.shilu.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT
trap 'exit 1' HUP INT TERM
share="$prefix/share/shilu"
helpers="scripts/connect.py scripts/import_sessions.py scripts/litmus_benchmark.py skills/shilu-memory/SKILL.md"
optional_helpers="skills/shilu-setup/SKILL.md docs/SETUP.md"
if [ "$tag" = v0.2.0 ]; then helpers=''; fi

if [ "$with_cli" = yes ]; then
    # Explicit checkout mode also works with old binary-only releases.
    scripts=$(dirname "$0")
    python3 "$scripts/package_cli.py" "$tmp/shilu-cli.pyz"
fi

if [ "$source_build" = yes ]; then
    name=source
    git clone --quiet --depth 1 --branch "$tag" "$repo" "$tmp/$name"
    cargo install --locked --path "$tmp/$name/crates/shilu" --root "$prefix"
else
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
    set -- "$name/$exe"
    for file in $helpers; do set -- "$@" "$name/$file"; done
    case "$archive" in
        *.zip)
            unzip -Z1 "$tmp/$archive" > "$tmp/members"
            for file in $optional_helpers shilu-cli.pyz; do
                if grep -Fxq "$name/$file" "$tmp/members"; then set -- "$@" "$name/$file"; fi
            done
            unzip -q "$tmp/$archive" "$@" -d "$tmp"
            ;;
        *)
            tar -tzf "$tmp/$archive" > "$tmp/members"
            for file in $optional_helpers shilu-cli.pyz; do
                if grep -Fxq "$name/$file" "$tmp/members"; then set -- "$@" "$name/$file"; fi
            done
            tar -xzf "$tmp/$archive" -C "$tmp" "$@"
            ;;
    esac
    chmod 755 "$tmp/$name/$exe"
    mv -f "$tmp/$name/$exe" "$prefix/bin/$exe"
fi
if [ "$with_cli" = yes ]; then
    cp "$scripts/connect.py" "$tmp/$name/scripts/connect.py"
elif [ -f "$tmp/$name/shilu-cli.pyz" ]; then
    mv "$tmp/$name/shilu-cli.pyz" "$tmp/shilu-cli.pyz"
elif [ "$source_build" = yes ] && [ -f "$tmp/$name/scripts/package_cli.py" ]; then
    python3 "$tmp/$name/scripts/package_cli.py" "$tmp/shilu-cli.pyz"
fi
if [ -f "$tmp/shilu-cli.pyz" ]; then
    chmod 755 "$tmp/shilu-cli.pyz"
    mv -f "$tmp/shilu-cli.pyz" "$prefix/bin/shilu-cli"
    echo 'Installed shilu-cli (Python 3.11+). Try ~/.local/bin/shilu-cli demo'
fi
for file in $helpers; do
    mkdir -p "$share/${file%/*}"
    mv -f "$tmp/$name/$file" "$share/$file"
done
for file in $optional_helpers; do
    if [ -f "$tmp/$name/$file" ]; then
        mkdir -p "$share/${file%/*}"
        mv -f "$tmp/$name/$file" "$share/$file"
    else
        rm -f "$share/$file"
    fi
done
echo "Installed Shilu $tag in $prefix/bin"
case ":${PATH:-}:" in
    *":$prefix/bin:"*) ;;
    *) echo 'Add to PATH: export PATH="$HOME/.local/bin:$PATH"' ;;
esac
if [ -n "$helpers" ]; then
    echo 'python3 ~/.local/share/shilu/scripts/connect.py --host codex --init --write'
    echo 'python3 ~/.local/share/shilu/scripts/connect.py --host codex --status'
    echo 'Other --host choices: workbuddy, claude-code, cursor, claude-desktop, windsurf. See --list-hosts for modes.'
fi
