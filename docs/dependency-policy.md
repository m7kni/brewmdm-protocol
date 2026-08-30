# Dependency installation policy

`just setup` installs the workspace with pnpm's frozen-lockfile and supply-chain
verification enabled. It runs:

```text
pnpm install --frozen-lockfile --reporter=ndjson
```

The wrapper keeps pnpm's policy decisions and exit status intact, while turning
the machine-readable verification failure into a diagnostic that names each
package, version, policy rule, and violating value.

## Policy rejections

pnpm 11 applies a 1,440-minute (24-hour) `minimumReleaseAge` by default to all
dependencies, including transitive dependencies. A lockfile entry that is
newer than that cutoff is a policy rejection, not an install or network failure.

For a policy rejection:

1. Inspect the dependency and `pnpm-lock.yaml` change, including the package's
   publication time and the reported cutoff.
2. If the update is expected, wait until it matures past the cutoff and rerun
   `just setup`.
3. If an urgent, reviewed exception is required, add the exact package or
   package-version pattern to `minimumReleaseAgeExclude` in
   `pnpm-workspace.yaml`, then rerun `just setup` and review that configuration
   change.
4. If the lockfile is stale or was resolved under a different policy, first
   confirm `minimumReleaseAge` and `minimumReleaseAgeExclude` in
   `pnpm-workspace.yaml` are the intended strict policy. Then rebuild it
   deliberately with `pnpm clean --lockfile` followed by `pnpm install`, and
   review the resulting lockfile before committing it. Regeneration under a
   weakened or overridden age policy does not satisfy the gate.

Do not use `--trust-lockfile` to make CI accept an unverified lockfile. That
option disables the verification pass and removes the protection this gate is
intended to provide.

## Installation infrastructure failures

An exit without a recognized policy violation is reported as an infrastructure
failure. This includes a registry or network error and malformed reporter
output. It is not a supply-chain verdict; preserve the diagnostic, correct the
underlying environment, and rerun `just setup`.

## Renovate `tsx` update evidence

The failure investigated in BMP-0024 is reproducible on Renovate PR #36 at
head `600160a` (run `33284870870`). The only rejected entry was:

```text
tsx@4.23.13
rule=minimumReleaseAge
value=publishedAt=2026-08-30T00:44:58.000Z; cutoff=2026-08-29T01:06:58.468Z
```

The release was therefore less than 24 hours old at verification time. At that
time, the default branch remained on `tsx` 4.23.12; this was a release-age
policy block, not an upstream package or network defect. PR #36 was not
eligible to merge solely because the dependency was expected: its checks
needed to be rerun after the release matured, or the reviewed exact-version
exception path above needed to be used.
