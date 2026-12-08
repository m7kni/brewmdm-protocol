# Dependency installation policy

`just setup` installs the workspace with pnpm's frozen-lockfile and supply-chain
verification enabled. It runs:

```text
pnpm install --frozen-lockfile --reporter=ndjson
```

`pnpm-workspace.yaml` sets `minimumReleaseAge: 0` explicitly. This disables the
publication-age check for direct and transitive dependencies instead of
inheriting pnpm's 1,440-minute default. It does not change which versions the
frozen install uses or disable other supply-chain checks on the lockfile.

## Policy rejections

The wrapper reports recognised pnpm policy errors as rejections even if pnpm
exits with code 0. When pnpm provides entry details, the diagnostic names the
package, version, policy rule and violating value. It can still explain an age
violation, but the checked-in zero-delay policy should not produce one. If age
is reported, check which workspace policy was in effect before retrying.

Inspect the reported rule and the `pnpm-lock.yaml` change. If a reviewed change
requires replacing a stale lockfile, regenerate it deliberately under the
checked-in policy with `pnpm clean --lockfile` followed by `pnpm install`.
Review the result before committing it, then rerun `just setup`.

Do not use `--trust-lockfile` to make CI accept an unverified lockfile. That
option disables the verification pass and removes the protection this gate is
intended to provide.

## Installation infrastructure failures

With no recognised policy error, exit code 0 succeeds if the output parses as
ndjson. The wrapper also tolerates one non-JSON stderr line that reads
`Lockfile is up to date, resolution step is skipped` after trimming whitespace,
with no other malformed output. Exit code 1 is accepted only when that line is
present on stderr and there are no ndjson events or other non-blank lines on
either stream.

Other failed exits, and malformed output outside that exception, are reported
as infrastructure failures, not supply-chain verdicts. Preserve the diagnostic,
correct the underlying problem and rerun `just setup`.

## Historical Renovate `tsx` update

Before this workspace set a zero delay, Renovate PR #36 (tsx update) at head
`600160a` (run `33284870870`) was rejected by the default age policy:

```text
tsx@4.23.13
rule=minimumReleaseAge
value=publishedAt=2026-08-30T00:44:58.000Z; cutoff=2026-08-29T01:06:58.468Z
```

The release was less than 24 hours old at verification time. This was a
release-age rejection, not a package or network failure.
