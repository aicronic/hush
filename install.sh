#!/bin/sh
# Installs the hush binary from the latest GitHub release.
#   curl -fsSL https://raw.githubusercontent.com/aicronic/hush/main/install.sh | sh
# HUSH_INSTALL_DIR sets where it goes (default ~/.local/bin).
# HUSH_VERSION picks a release tag (default: latest).
set -eu

main() {
    repo="aicronic/hush"
    dir="${HUSH_INSTALL_DIR:-$HOME/.local/bin}"
    version="${HUSH_VERSION:-latest}"

    case "$(uname -s)" in
        Linux) os="unknown-linux-musl" ;;
        Darwin) os="apple-darwin" ;;
        *)
            echo "hush: no prebuilt binary for $(uname -s). On Windows, install inside WSL." >&2
            exit 1
            ;;
    esac
    case "$(uname -m)" in
        x86_64 | amd64) arch="x86_64" ;;
        arm64 | aarch64) arch="aarch64" ;;
        *)
            echo "hush: no prebuilt binary for $(uname -m). Build from source: cargo install --git https://github.com/$repo" >&2
            exit 1
            ;;
    esac
    name="hush-$arch-$os"

    if [ "$version" = "latest" ]; then
        base="https://github.com/$repo/releases/latest/download"
    else
        base="https://github.com/$repo/releases/download/$version"
    fi

    tmp=$(mktemp -d)
    trap 'rm -rf "$tmp"' EXIT

    echo "Downloading $name ($version)..."
    curl -fsSL "$base/$name.tar.gz" -o "$tmp/$name.tar.gz"
    curl -fsSL "$base/SHA256SUMS" -o "$tmp/SHA256SUMS"

    expected=$(grep " $name.tar.gz\$" "$tmp/SHA256SUMS" | cut -d' ' -f1)
    if command -v sha256sum >/dev/null 2>&1; then
        actual=$(sha256sum "$tmp/$name.tar.gz" | cut -d' ' -f1)
    else
        actual=$(shasum -a 256 "$tmp/$name.tar.gz" | cut -d' ' -f1)
    fi
    if [ -z "$expected" ] || [ "$expected" != "$actual" ]; then
        echo "hush: checksum mismatch for $name.tar.gz; nothing was installed." >&2
        exit 1
    fi

    tar -xzf "$tmp/$name.tar.gz" -C "$tmp"
    mkdir -p "$dir"
    cp "$tmp/$name/hush" "$dir/hush"
    chmod 755 "$dir/hush"

    echo "Installed $("$dir/hush" --version) to $dir/hush"
    case ":$PATH:" in
        *":$dir:"*) ;;
        *) echo "Add it to your PATH:  export PATH=\"$dir:\$PATH\"" ;;
    esac
    echo "Next:  hush install all   then   hush claude"
}

main "$@"
