---
id: doc-0002
title: BrewMDM wave operating model
type: guide
created_date: '2026-08-14 15:33'
updated_date: '2026-08-14 15:49'
---
This document carries what is true of **BrewMDM** and nothing that is true of campaigns in general.

The campaign model itself — run contract and run modes, the routing contract, authority and the
thread pool, the append-only-registry contention case, the child lane brief, external-contract
freezing, the structural failure patterns, the unattended blocker contract, the goal-file template
and the pre-flight checklist — lives in **Agent fan-out protocol (canonical)**, alongside this doc on
the same board. Read that first; this one assumes it.

**This document deliberately carries no model routing.** Roles resolve to concrete routes through the
protocol's Appendix A (Codex) or Appendix B (Claude Code). Duplicating a route here would mean a
Claude Code lane could read a Codex model name or `fork_turns` out of a BrewMDM doc, which is exactly
the failure the split exists to prevent.

**It replaces `prompting-codex-brewmdm.md`**, which lived at the org root — a directory that is not a
git repository, so the binding campaign model was unversioned, on one machine, backed up nowhere. It
was retired on 2026-08-14 when this doc and the protocol doc were imported. If a stale path or an old
transcript points at it, this pair is the successor.

---

## The three-repo lockstep

`protocol` is the shared contract and **both consumers pin it by SHA**. A protocol change is not done
until both are repinned and green.

- control-plane pins a **12-character pseudo-version** in `go.mod`.
- macos-agent pins the **full 40-character SHA**, currently in **14 files / 37 occurrences**. That
  number has been stale before — it read "12 files" for several waves — so **count it, never trust a
  written figure**: `rg --hidden -io -F <sha> . | wc -l`.

Two flags in that command are load-bearing and both have cost a half-landed repin:

- **`-i`.** A case-sensitive sweep returned **35 against the true 37** on 2026-08-14, leaving two pins
  stale while the repin looked complete.
- **`--hidden`.** `rg` skips dot-directories by default, and `.github/workflows/ci.yml` alone holds 11
  pins with `release-package.yml` holding 10 — 21 of the 37 are invisible without it.

Acceptance for any repin is that a `--hidden -i` search for the **old** SHA returns nothing in either
consumer and the new count equals the old.

**A repin proves both consumers compile against the new revision. It never proves either one reads a
changed field.** Say which contracts are proven *read* and which only proven *compiled*; a wave that
cut three contracts and repinned twice has usually proven the first and not the second.

Every numeric protocol bound lives in a `*-limits.v1.json` file and nowhere else. Window and view
dimensions are presentation, not protocol bounds, and never belong there.

---

## Standing constraints

True product invariants. Carry the ones a run can affect; an unrelated constraint is noise, not extra
safety.

- The root helper does **signing only**. No command execution, no Homebrew mutation, no new privilege
  path, no new mach service. Remote execution goes through the containment coordinator boundary.
- **Never attempt Secure Enclave.** No fallback path, no OS-version branch. **This is a correction,
  not an original design choice, and that is why it is absolute.** The earliest device-identity work
  shipped Secure-Enclave-preferred with an explicit software-Keychain fallback, reviewed and green.
  Wave 2 then found the real cause of blocked enrolment on macOS 27: *the service account has no
  unlockable keybag or default keychain under a non-login session, so CryptoKit key creation is
  denied before persistence.* The fallback is exactly what made the design look survivable while
  enrolment was failing, which is why the constraint forbids the branch as well as the primary path.
  A migrated `Done` task still describes the original SE-preferred design; it is history, and this
  supersedes it.
- The **companion is read-only**: no execution, no root helper, no new mach service.
- **Cask install and upgrade remain fail-closed.**
- Apple developer account, signing configuration and key custody: **touch nothing**.
- Secrets never in source, argv, logs, URLs or evidence. **Reference credentials by path only** — and
  mask by *key name*, never by matching inside a value, because a value-side mask fails open.
- `*-limits.v1.json` files are the only source of any numeric protocol bound.
- No backwards compatibility before v1. A developer database may be wiped and rebuilt at will. A
  staging or evidence-bearing database may not be, unless the run contract says so explicitly.
- Guard tests `TestDevelopmentAuthenticationRuntimeIsAbsentByDefault` and
  `TestDevelopmentAuthenticationRuntimeRefusesProductionIndicatorsBeforePublishing` must keep passing.
- **Never name a competing product** in code, comments, commits, docs, tests, fixtures, tasks or UI
  prose. One pre-existing exception stays and is **not extended**: external-manager detection keeps
  its concrete name in the protocol schema, the `workbrew_version` column, OpenAPI output and the
  device-detail badge.
- The root commits and pushes **straight to `main`**. Never a PR, never rewritten history, never a
  force-push. Children do neither unless their lane delegates that exact action.
- **These checkouts may be live.** A wave edits them directly, so re-check `git status` immediately
  before any commit and **never `git add -A`, `git add .` or `git commit -a`** — stage explicit paths.
  A blanket add once swept three lanes' in-flight work into an unrelated commit.
- Host fence: do not touch any host that is not the two lab VMs, the staging host or the signing Mac.
  **Never the operator's second Mac** — it hosts nothing in this system and reaching it is always a
  mistake. The aliases are in the ssh config; they are kept here because a fence written as "the
  operator's other laptop" cannot be obeyed.
- **Never claim a result the run did not prove.** Separate proven from not proven, explicitly, every
  time.

## Rob-owned — do not attempt

A lane that tries these burns hours or builds something thrown away.

- **Anything needing a signed, notarised or stapled package.** The protected release workflow builds,
  signs, notarises and staples on the self-hosted runner reading from the secret store. It is
  `workflow_dispatch` gated on the actor, so a codex lane cannot trigger it. The *assistant* can, and
  each dispatch notarises a real package with Apple — so ask first.
- **Anything requiring a GUI click.** The SSH/osascript path has no Accessibility or TCC authority,
  and querying the companion's accessibility tree hangs rather than failing.
- **The OpenBao signing path.** Explicitly forbid building a self-hosted workaround, transporting a
  key through repository secrets, changing the production trust root, or signing manifests. All four
  would be thrown away. Vault writes need a short-lived admin token the operator mints; script the
  whole onboarding and have him run it, which also keeps the token out of the transcript.
- **Production endpoint-update keypairs**, and revoking superseded third-party keys.
- **Deploys, host mutation and runner configuration.**

## Corrections — kept with their framing

A bare corrected fact loses the warning that the old belief was *attractive*, and the next session
re-derives the dead end. Each of these cost real investigation.

- "The catalogue identity bug caused the missing inventory" — **WRONG**; the daemon never reached that
  code.
- "The endpoint enrolled before the signing root existed" — **WRONG**; the root was created 10 ms
  earlier.
- "Admission fencing caused the 401 storm" — **WRONG**; the fence had one failure and had expired.
- "The 60 s cadence is the daemon" — **WRONG**; it was the crash-looping containment executor.
- "`ssh` to the lab VMs needs a nested ProxyJump because only the signing Mac holds their host keys" —
  **WRONG since 2026-08-10**; the ssh config now uses `ProxyJump` with `HostKeyAlias` and the real
  host keys were scanned in, so direct `ssh` works, and a wave runs on that same machine. The nested
  form still works and remains the fallback for a host whose `known_hosts` lacks the VM keys.
- "`rg -r` means recursive" — **WRONG**; it is `--replace`, and `rg -rn pattern` silently rewrites
  every match to the literal text, producing mangled output that reads as real source.
- "Endpoint logs are not persisted" — **WRONG**; `log` is a **zsh builtin**, so a bare `log show` over
  ssh hits the builtin and errors. Use `/usr/bin/log`.
- "A literal `nm | grep <TypeName>` proves a binary does not use that type" — **WRONG**; Swift symbols
  are mangled, so demangle before concluding anything.

## False-pass traps in this codebase

Naming these is the highest-value thing any goal does. Every one has already bitten.

- **The defect class behind four consecutive tap review blocks:** a test exercises a double that is
  more permissive than its production counterpart. The question to carry into every lane is *for each
  test double, what rule does the real counterpart enforce that this double does not?*
- **Byte equality of a fixture is not agreement between decoders.** Two fixtures hashing identically
  proved only that two tests read the same *incomplete* vectors; the production decoder was never in
  the path.
- `catalogue_metadata` containing a package name means policy **permits** it, not that it is
  installed. Asserting on it passes trivially. Assert on the observation id, `collected_at`, and a
  `device_homebrew_inventory_package_changes` row.
- **A daemon restart publishes inventory by itself** (the start trigger). An observation timestamped
  near a deploy proves nothing about a change trigger — which is why baseline observation ids must be
  recorded *before* any restart.
- **Installing a package that is already installed** proves nothing about an install path.
- **A schema that validates proves nothing about the bound being enforced.** Assert that the limits
  file's value is the value all three languages actually apply.
- **Correctness and reachability are different claims.** A lane can build a console surface, prove it
  against real data, pass every test and commit it green while nothing links to it. Where a lane
  builds something a user reaches, the acceptance check must name the entry point and require
  evidence that it resolves. A test navigating directly to a route proves the page exists, not that
  it is reachable.

---

## This repo is immutable per revision, and that changes how work is ordered

Both consumers pin this repository by SHA, so a change here is a change to two other codebases. **Cut
order matters and step 1 is not optional:**

1. **Write the batch document in `docs/` first** — what changes, why, the exact records, the bounds
   and where they live, the hash-revision consequences, and what is deliberately *not* in the batch.
   Freeze it before touching a schema file.
2. Schema and `*-limits.v1.json` files.
3. Regenerate all three language bindings.
4. Hand-written strict decoders.
5. Conformance tests and vectors.
6. `pnpm release:prepare`.

**A half-cut revision is the worst possible outcome.** When a wave cuts several contracts as one
revision, they land together or none do — never trim one for time, because the consumers repin once
and a partial cut is then frozen into both.

## Traps in this repo

- **A docs-only commit can fail CI.** The release archive covers `docs/`, so touching a doc file
  leaves the release `SHA256SUMS` stale. `format:check` and `secrets:check` both pass while this is
  broken — only the full `check:node` catches it. Run `pnpm release:prepare`.
- **A schema that validates proves nothing about the bound being enforced.** Assert that the limits
  file's value is the value all three languages actually apply.
- **A generated-artifact check that only runs against already-current output proves nothing.** A
  mutant making `--check` silently repair-and-write still exits 0. Prove the check *rejects* stale
  output without rewriting it.
- **A whole-output comparison hides a dropped field** when the output carries a fingerprint of the
  entire input object: the fingerprint changes, the comparison fails for the wrong reason, and the
  missing field is never noticed. Strip fingerprint lines before comparing, and mutate each numeric
  field individually.
- **Byte-identical generated output does not prove a value is read.** A hardcoded constant that
  happens to equal the authoritative value produces identical artifacts until the value changes.

## Shared-contract discipline

Changing an enum case, a field's meaning, a unit or a nullability changes a contract two repositories
consume. **Enumerate the consumers and give each an explicit disposition**: in scope this wave, or
re-validated and unaffected with the check that proves it. "Nobody edits that file" is not a
disposition — a repin proves both repos compile, not that either reads the changed field.

## Existing shape worth knowing

- `operation.v1.schema.json` carries 9 records; only `operationRequest` and `operationOffer` hold
  `operation`/`target`. The downstream 7 key off `operationId`, `deliveryAttemptId` and `offerDigest`.
- `$defs.commandRequest` / `$defs.commandOffer` mirror those with a closed 16-term `subcommand` enum —
  ten read-only, six mutating — bound by an `allOf`, and the strict decoder enforces
  `commands[subcommand] == mutating`. **An out-of-vocabulary subcommand therefore cannot be decoded at
  all, so it cannot be used to test agent-side refusal**; a valid `mutating: true` offer can.
- `agent-diagnostics-configuration.v1` is **unsigned on purpose** because it grants no authority. The
  endpoint reverts to the default on expiry, **on fetch failure and on decode failure** — that
  property is *why* it can be unsigned, so retaining a level through a failure breaks the argument,
  not merely the contract.

## Waves

Goal files, launch prompts and run reports for the whole programme live in the control-plane repo's
gitignored `codex/`, because a wave spans all three repositories. The assistant's side of the cycle —
what to verify in a report and what reports here are reliably wrong about — is in that repo's copy of
this document.
## What adopting the tracker changed, and what it did not

The fan-out protocol doc is harness-generic and predates this board, so it describes a goal file that
enumerates the work. Three things changed when this project moved onto Backlog.md, and **only** these
three:

1. **The goal file stops enumerating the work.** The queue is
   `backlog task list --plain -m <wave> -s "To Do"`, run in each repository the wave touches. One
   source of truth for what is left, and it survives the run instead of sitting in a file nobody
   opens again.
2. **Acceptance criteria move into the task.** The goal stops restating them; a lane reads its own
   contract with `backlog task view <id> --plain`.
3. **The run-end report stops being a file.** Task state is the record. The run's closing message is
   a short covering note to the terminal.

**The goal file itself does not go away, and it is still a file rather than a chat message.** It
carries everything that is about *this run* rather than about a work item, none of which belongs on a
task: the run contract and mode, the independently verified starting state with exact heads and CI
run ids, the lane table with routing and **file ownership**, lane dependencies, seams frozen for this
run only, the cut order under time pressure, and the stop rules. The reason it must be a file is
unchanged by the tracker — **the agent re-reads it after every compaction, and it cannot re-read a
chat prompt.**

## Run-end against this tracker

The tracker is the record, so the run-end report is not a file any more.

- Landed work is `Done` with the SHA in its final summary. Finalize in **one call** —
  `backlog task edit <id> --check-ac 1 --check-ac 2 -s Done` — so an interrupted run cannot leave
  finished work looking unfinished.
- Parked work is `Parked` with a **concrete resume boundary**. "Blocked" without one is a stop
  condition wearing a safety label.
- Untouched work is self-evidently still `To Do`. Discovered work is a new task.
- The run's closing message is a covering note: **what did this run learn that no single task
  captures**. Nothing durable may live only there.
- **Never use bare `--notes` or `--plan`** — they silently replace the whole section and destroy
  another session's writes at exit 0. Use `--append-notes` and `--append-plan`. The `PreToolUse` hook
  in `.claude/hooks/` denies the unsafe forms rather than trusting anyone to remember.
- **Never hand-edit task, draft, doc, decision or milestone markdown.** Section boundaries are
  HTML-comment markers; break one and the section is silently dropped at exit 0, still in the file but
  invisible to the CLI, until the next write destroys it for real. There is no repair command.
  `backlog/config.yml` is the one file edited by hand.
- Waves span three repositories, so a wave is a **milestone of the same name on each board**. The
  queue is `backlog task list --plain -m <wave> -s "To Do"` in each repo, not one query.

### The decisions block has a required shape

Every decision the run needs from the operator gets: a number, the concrete options, **a
recommendation**, and **what happens if he does not answer**. Close the block with a single
copy-pasteable line so the whole set can be answered in one message:

```text
W3 park; W6 park; 63 park; 64 park; 67 materialized; 70 keep partial; 69 park remediation
```

Without that line he answers in prose and something gets missed. **A decision you were able to take
yourself is not a decision needed from him** — padding the block with choices the goal's design
authority already covered makes the two real ones harder to find.

### Two report rules that exist because reports got them wrong

- **Enumerate side effects by counting, not by recalling.** A run reports what it *meant* to create
  and silently omits what it actually created. One run reported two enrolled devices; the database
  held four.
- **Disclose every occurrence, not the notable one.** One report named a single red CI run on `main`;
  six commits had failed during that wave. Nothing was hidden deliberately and everything was fixed
  forward within minutes — but the operator finished reading believing something false, and had to
  re-derive the truth himself. State the full set and let its size speak for itself.
