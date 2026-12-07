#!/bin/sh
# Installs the tightlip binary from the latest GitHub release.
#   curl -fsSL https://raw.githubusercontent.com/aicronic/tightlip/main/install.sh | sh
# TIGHTLIP_INSTALL_DIR sets where it goes (default ~/.local/bin).
# TIGHTLIP_VERSION picks a release tag (default: latest).
set -eu

main() {
    repo="aicronic/tightlip"
    dir="${TIGHTLIP_INSTALL_DIR:-$HOME/.local/bin}"
    version="${TIGHTLIP_VERSION:-latest}"

    case "$(uname -s)" in
        Linux) os="unknown-linux-musl" ;;
        Darwin) os="apple-darwin" ;;
        *)
            echo "tightlip: no prebuilt binary for $(uname -s). On Windows, install inside WSL." >&2
            exit 1
            ;;
    esac
    case "$(uname -m)" in
        x86_64 | amd64) arch="x86_64" ;;
        arm64 | aarch64) arch="aarch64" ;;
        *)
            echo "tightlip: no prebuilt binary for $(uname -m). Build from source: cargo install --git https://github.com/$repo" >&2
            exit 1
            ;;
    esac
    name="tightlip-$arch-$os"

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
        echo "tightlip: checksum mismatch for $name.tar.gz; nothing was installed." >&2
        exit 1
    fi

    tar -xzf "$tmp/$name.tar.gz" -C "$tmp"
    mkdir -p "$dir"
    # Copy next to the target and rename over it: a running tightlip (an
    # agent's hook or MCP server) cannot be overwritten in place.
    cp "$tmp/$name/tightlip" "$dir/.tightlip.new"
    chmod 755 "$dir/.tightlip.new"
    mv -f "$dir/.tightlip.new" "$dir/tightlip"

    echo "Installed $("$dir/tightlip" --version) to $dir/tightlip"
    case ":$PATH:" in
        *":$dir:"*) ;;
        *) echo "Add it to your PATH:  export PATH=\"$dir:\$PATH\"" ;;
    esac
    echo "Next:  tightlip install all   then   tightlip claude"
}

main "$@"
