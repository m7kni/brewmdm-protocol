set shell := ["bash", "-euo", "pipefail", "-c"]

# Show the available task recipes.
default:
    @just --list

# Install the pre-push hook and the locked pnpm workspace dependencies.
setup:
    if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then git config core.hooksPath .githooks; fi
    node scripts/install-dependencies.mjs

# Format repository sources and the justfile in place.
[group('check')]
fmt:
    just --fmt
    pnpm format
    gofmt -w go
    just swift-fmt

[no-exit-message]
[private]
[script('bash')]
_fmt-check-node-go:
    set -euo pipefail
    just --fmt --check
    pnpm format:check
    command -v gofmt >/dev/null || { echo "fmt-check: gofmt is not on PATH; install Go" >&2; exit 1; }
    out="$(gofmt -l go)"
    if [ -n "$out" ]; then echo "fmt-check: gofmt -l go lists unformatted files:" >&2; echo "$out" >&2; exit 1; fi

# Format hand-written Swift files in place, excluding both Generated directories.
[group('check')]
[no-exit-message]
[script('bash')]
swift-fmt:
    set -euo pipefail
    swift format --version >/dev/null 2>&1 || { echo "swift-fmt: swift format is not available; install Swift 6+" >&2; exit 1; }
    find Package.swift swift -path '*/Generated' -prune -o -path '*/.build' -prune -o -name '*.swift' -type f \
        -exec swift format format --in-place --parallel --configuration .swift-format {} +

# Verify Swift formatting and lint rules on hand-written files, excluding both Generated directories.
[group('check')]
[no-exit-message]
[script('bash')]
swift-fmt-check:
    set -euo pipefail
    swift format --version >/dev/null 2>&1 || { echo "swift-fmt-check: swift format is not available; install Swift 6+" >&2; exit 1; }
    find Package.swift swift -path '*/Generated' -prune -o -path '*/.build' -prune -o -name '*.swift' -type f \
        -exec swift format lint --strict --parallel --configuration .swift-format {} +

# Verify repository and justfile formatting without modifying files.
[group('check')]
[no-exit-message]
fmt-check: _fmt-check-node-go swift-fmt-check

[private]
_lint-node:
    pnpm lint

[private]
_go-vet:
    cd go && go vet ./...

[private]
_go-test:
    cd go && CGO_ENABLED=1 go test ./... -race

[private]
_test-schema:
    node --test schema/**/*.test.mjs

[private]
_test-swift:
    swift test

# Run static analysis across the Node, Go, and Swift sources.
[group('check')]
[no-exit-message]
lint: _lint-node _go-vet swift-fmt-check

# Type-check the TypeScript package without emitting output.
[group('check')]
[no-exit-message]
typecheck:
    cd typescript && pnpm typecheck

# Run schema, TypeScript, Swift, and Go tests; filter only the TypeScript Vitest leg.
[group('check')]
[no-exit-message]
[script('bash')]
test filter="": schema-check swift-check go-test
    if [ -n "{{ filter }}" ]; then
        (cd typescript && pnpm exec vitest run "{{ filter }}")
    else
        (cd typescript && pnpm test)
    fi

# Run repository policy tests.
[group('check')]
[no-exit-message]
policy-check:
    pnpm policy:test

# Sweep the lines this branch adds for identifiers that must not be published.
[group('check')]
[no-exit-message]
privacy:
    python3 .github/privacy/sweep

# Verify the Apache-2.0 licence files and manifest declarations.
[group('check')]
[no-exit-message]
license-check:
    pnpm license:check

# Scan the tracked sources for accidentally committed secrets.
[group('check')]
[no-exit-message]
secrets-check:
    pnpm secrets:check

# Validate the committed Homebrew catalogue availability vectors.
[group('check')]
[no-exit-message]
catalogue-check:
    node scripts/check-homebrew-catalogue-availability.mjs

# Verify the committed TypeScript package artifact reproduces byte-for-byte.
[group('check')]
[no-exit-message]
package-check:
    pnpm package:check

# Verify the committed release archive and checksum manifest reproduce byte-for-byte.
[group('check')]
[no-exit-message]
release-check:
    pnpm release:check

# Run the Node and Go formatting, lint, policy, licence, and secret checks used by CI.
[group('check')]
[no-exit-message]
node-quality: _fmt-check-node-go _lint-node policy-check license-check secrets-check

# Run the schema and vector conformance checks used by CI.
[group('check')]
[no-exit-message]
schema-check: _test-schema

# Run the complete TypeScript package conformance check used by CI.
[group('check')]
[no-exit-message]
typescript-check:
    cd typescript && pnpm check

# Exercise account-driven bounds across all three public language APIs.
[group('check')]
account-driven-check:
    cd typescript && pnpm exec vitest run test/account-driven-limits.test.ts
    cd go && CGO_ENABLED=1 go test ./accountdriven -race
    swift test --filter AccountDrivenLimitsTests

# Exercise access-control bounds across all three public language APIs.
[group('check')]
access-control-check:
    cd typescript && pnpm exec vitest run test/access-control-limits.test.ts
    cd go && CGO_ENABLED=1 go test ./accesscontrol -race
    swift test --filter AccessControlLimitsTests

# Run the host-platform Swift conformance checks used by CI.
[group('check')]
[no-exit-message]
swift-check: swift-fmt-check _test-swift

# Run the Go vet and race-enabled conformance checks used by CI.
[group('check')]
[no-exit-message]
go-check: _go-vet _go-test

# Run the Go race-enabled conformance tests used by the full test suite.
[group('check')]
[no-exit-message]
go-test: _go-test

# Run the Linux/amd64 Swift conformance check; requires a Docker daemon.
[group('check')]
[no-exit-message]
[script('bash')]
swift-linux:
    # The checkout goes in over stdin rather than a bind mount: on a CI fleet host the Docker daemon
    # is the host's, which would resolve "$(pwd)" on the host rather than in the runner.
    set -euo pipefail
    platform=linux/amd64
    digest=sha256:0d7fe11f21b21b0c5ee4100dea8b1c002ee80ef9768c8800a27ecb0fea6f7a95
    image="docker.io/library/swift:6.2@$digest"
    if ! docker image inspect "$image" >/dev/null 2>&1; then
        scripts/docker-pull-with-retry.sh "$platform" "$image"
    fi
    tar --exclude=./.build --exclude=./swift/.build --exclude=./node_modules -cf - . |
      docker run --pull=never --rm -i --platform "$platform" "$image" \
      sh -c 'mkdir -p /work && tar -xf - -C /work && cd /work &&
        find Package.swift swift -path "*/Generated" -prune -o -path "*/.build" -prune -o -name "*.swift" -type f \
          -exec swift format lint --strict --parallel --configuration .swift-format {} + &&
        swift build --product BrewMDMProtocol &&
        swift build --product BrewMDMProtocolTestTrust &&
        swift test'

# Run every language-toolchain check that does not require Docker.
[group('check')]
[no-exit-message]
check: fmt-check lint typecheck test gen-check policy-check license-check secrets-check catalogue-check package-check release-check

# The fast local tier run by the pre-push hook: format, lint, typecheck, schema, TypeScript and policy tests, and the catalogue vectors.
[group('check')]
[no-exit-message]
check-fast: fmt-check lint typecheck schema-check policy-check catalogue-check
    cd typescript && pnpm test

# Check the facts decoder on a Debian-family and a RHEL-family image on the Docker daemon's architecture.
[group('check')]
[no-exit-message]
[script('bash')]
linux-facts expected_architecture="native":
    set -euo pipefail
    expected_architecture={{ quote(expected_architecture) }}
    case "$(docker info --format '{{{{.Architecture}}')" in
        x86_64) go_arch=amd64 architecture=x86_64 ;;
        aarch64 | arm64) go_arch=arm64 architecture=arm64 ;;
        *) echo "linux-facts: unsupported Docker daemon architecture" >&2; exit 1 ;;
    esac
    if [ "$expected_architecture" != native ] && [ "$architecture" != "$expected_architecture" ]; then
        echo "linux-facts: expected a native $expected_architecture Docker daemon, got $architecture" >&2
        exit 1
    fi
    directory="$(mktemp -d)"
    trap 'rm -rf "$directory"' EXIT
    (cd go && CGO_ENABLED=0 GOOS=linux GOARCH="$go_arch" go build -trimpath -o "$directory/linuxfactscheck" ./internal/linuxfactscheck)
    for entry in \
        "debian library/debian@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0" \
        "almalinux library/almalinux@sha256:61a5d87b6ef31f1db8ac1a6f24fe99bc90e93ecc1234c56a61fc5caf980d8a3b"; do
        distribution="${entry%% *}"
        content="${entry#* }"
        image="docker.io/$content"
        echo "linux-facts: $distribution on $architecture"
        if ! docker image inspect "$image" >/dev/null 2>&1; then
            scripts/docker-pull-with-retry.sh "linux/$go_arch" "$image"
        fi
        # Stream the check in: the daemon may be on another host's filesystem.
        docker run --pull=never --rm -i --network none --user 65534:65534 --cap-drop ALL \
            --security-opt no-new-privileges --read-only --tmpfs /tmp:exec,nosuid,nodev,mode=1777 \
            --platform "linux/$go_arch" --entrypoint /bin/sh "$image" \
            -c 'cat >/tmp/linuxfactscheck && chmod 0700 /tmp/linuxfactscheck && /tmp/linuxfactscheck "$1" "$2"' sh \
            "$distribution" "$architecture" <"$directory/linuxfactscheck"
    done

# Run the CI superset, adding the Docker-backed Linux checks.
[group('check')]
[no-exit-message]
ci: check swift-linux linux-facts

# Build the TypeScript package.
[group('build')]
build:
    cd typescript && pnpm build

# Regenerate committed TypeScript, Swift, and device-inventory artifacts.
[group('gen')]
gen:
    cd typescript && pnpm generate
    swift swift/Scripts/generate-bindings.swift --write --repository-root .
    node scripts/generate-device-inventory.mjs

# Fail when generated artifacts would differ from tracked output.
[group('gen')]
[no-exit-message]
gen-check:
    pnpm generate:check

# Build the committed TypeScript package artifact into artifacts/.
[group('release')]
package-prepare: gen-check
    pnpm package:prepare

# Build the release archive and checksum manifest from committed inputs.
[group('release')]
release-prepare: package-prepare
    pnpm release:prepare

# Remove ignored local build output while retaining committed release artifacts.
[group('build')]
clean:
    rm -rf node_modules typescript/node_modules typescript/dist dist .build swift/.build

# GitHub issues and the m7kni Project; maintainers only (needs the tracker tools and credentials)
[group('tracker')]
[positional-arguments]
tracker *args:
    #!/usr/bin/env bash
    set -euo pipefail
    export TRACKER_REPO=m7kni/brewmdm-protocol TRACKER_PROJECT_OWNER=m7kni TRACKER_PROJECT=2
    export TRACKER_ISSUE_IDENTITY=app TRACKER_PROJECT_IDENTITY=user
    exec tracker-with-token "$@"

# print the issue a legacy board id (BMP-0001) became
[group('tracker')]
issue id:
    TRACKER_REPO=m7kni/brewmdm-protocol tracker legacy {{ quote(id) }}
