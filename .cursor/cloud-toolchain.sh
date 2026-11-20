#!/usr/bin/env bash
set -euo pipefail

# Match the Ubuntu 24.04 Swift release and Just version pinned by CI.
swift_version=6.1.3
just_version=1.58.0
case "$(uname -m)" in
    x86_64)
        swift_platform=ubuntu24.04
        swift_sha=f19a228960e1d8174db796dcea3defe6963b588af45fa3ddf0412adbe4b7bb84
        just_sha=4a5cc2f53e6f0f8c59092a6cc38291eb729d46a7dd95d3ae582008881b84931d
        ;;
    aarch64)
        swift_platform=ubuntu24.04-aarch64
        swift_sha=505a78ae4a53c68f5f546baa8791a9fc75dd2bcf2e0adb0cb50c164347586779
        just_sha=748237128c4c40cbdabc65e841d05ceba13cc23a91eaba395495894c1d9764df
        ;;
    *) printf 'Unsupported Cursor Cloud architecture: %s\n' "$(uname -m)" >&2; exit 1 ;;
esac

tool_cache="${XDG_CACHE_HOME:-$HOME/.cache}/brewmdm-protocol"
swift_home="$tool_cache/swift-$swift_version"
just_bin="$tool_cache/just-$just_version"
pnpm_bin="$tool_cache/corepack"

fetch_archive() {
    curl --fail --silent --show-error --location --retry 3 "$1" -o "$scratch/archive.tar.gz"
    printf '%s  %s\n' "$2" "$scratch/archive.tar.gz" | sha256sum --check
}

install_tools() (
    mkdir -p "$tool_cache" "$pnpm_bin" "$just_bin"
    flock 9
    scratch=$(mktemp -d "$tool_cache/download.XXXXXX")
    trap 'rm -rf -- "$scratch"' EXIT

    if [[ ! -x "$swift_home/usr/bin/swift" ]]; then
        release="swift-$swift_version-RELEASE"
        url="https://download.swift.org/swift-$swift_version-release/${swift_platform/./}/$release"
        fetch_archive "$url/$release-$swift_platform.tar.gz" "$swift_sha"
        mkdir "$scratch/swift"
        tar -xzf "$scratch/archive.tar.gz" -C "$scratch/swift" --strip-components=1
        mv -T "$scratch/swift" "$swift_home"
    fi
    if [[ ! -x "$just_bin/just" ]]; then
        asset="just-$just_version-$(uname -m)-unknown-linux-musl.tar.gz"
        fetch_archive "https://github.com/casey/just/releases/download/$just_version/$asset" "$just_sha"
        tar -xzf "$scratch/archive.tar.gz" -C "$scratch" just
        mv "$scratch/just" "$just_bin/just"
    fi
    corepack enable --install-directory "$pnpm_bin" pnpm
) 9>"$tool_cache/install.lock"

if [[ "$(node --version)" != "v$(cat .node-version)" ]]; then
    printf 'Cursor Cloud image must supply Node %s\n' "$(cat .node-version)" >&2
    exit 1
fi

export COREPACK_ENABLE_DOWNLOAD_PROMPT=0 GIT_TERMINAL_PROMPT=0
export GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org
go_version=$(awk '$1 == "go" { print $2; exit }' go/go.mod)
if [[ "$go_version" =~ ^[0-9]+\.[0-9]+$ ]]; then
    go_version+=.0
fi
go_root=$(cd go && GOTOOLCHAIN="go$go_version" go env GOROOT)
export GOTOOLCHAIN=local
export PATH="$go_root/bin:$swift_home/usr/bin:$just_bin:$pnpm_bin:$PATH"

if [[ "$1" == bootstrap ]]; then
    mkdir -p "$tool_cache"
    install_tools
    just setup
    just build
    mkdir -p .build/cloud-go
    (cd go && go test -mod=readonly -race -c -o ../.build/cloud-go/ ./...)
    swift build --force-resolved-versions --build-tests --jobs 2
else
    exec "$@"
fi
