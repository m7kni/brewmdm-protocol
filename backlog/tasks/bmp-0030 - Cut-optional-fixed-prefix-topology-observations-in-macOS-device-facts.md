---
id: BMP-0030
title: Cut optional fixed prefix-topology observations in macOS device facts
status: In Progress
assignee:
  - '@loop190'
created_date: '2026-10-20 00:55'
updated_date: '2026-10-20 01:19'
labels:
  - protocol
  - device-facts
dependencies: []
references:
  - >-
    /Users/rob/repos/brewmdm/brewmdm-control-plane/codex/loop190/PREFIX-CONTRACT/return.md
  - >-
    /Users/rob/repos/brewmdm/brewmdm-control-plane/codex/loop190/PREFIX-CONTRACT-REVIEW/return.md
priority: medium
type: feature
ordinal: 36000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
The delivered nonroot P-I topology probe has no immutable wire member, so authenticated facts and lifecycle consumers cannot report observed dual-prefix drift. Cut only the independently reviewed optional observation pair for BMC-0103 (lifecycle deadlines and prefix drift), without installation/ownership/execution authority. Product consumer delivery still requires protocol to validated immutable shared-core to matching agent pins; this protocol source cut does not grant a core release or deliver those consumers.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Optional homebrewPrefixObservations contains exactly required optHomebrew and usrLocal closed present/absent/undetermined states; Go Swift and TypeScript strict raw-byte decoders agree, reject malformed/duplicate/null cases, and legacy omission remains omitted.
- [ ] #2 Existing numeric limits, record identity/hash-revision semantics and all historical valid vectors remain unchanged; conformance tests witness the new-member rejection on base and acceptance on final source across all three languages.
- [ ] #3 Frozen batch consumer dispositions, generated binding and release-archive parity, independent guarded source review, CodeRabbit and full root protocol just ci gate qualify the exact pushed source; protocol source only, not collector or consumer acceptance.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 just check
- [ ] #2 just release-prepare (mandatory if anything under docs/ or release/ changed; fmt-check and secrets-check both pass while SHA256SUMS is stale)
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Freeze reviewed wire batch; extend schema and regenerate bindings; change only three handwritten facts decoders and discriminating shared conformance vectors/tests; preserve old documents/limits; release-prepare, focused RED/GREEN, guarded review/CodeRabbit, then root full sibling gate and exact source push. No consumer pins/core/agent/Linux source or workflow edits.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Loop190 cumulative source1e3d2796 at isolated tree basedcaeb6ab: actual base unknown-member RED in schema/Go/Swift/TS; closed optional pair all-language GREEN. Package exact vector entry/export closure has actual package RED then Node24.18 schema/package12+TS8/typecheck/generator/package/release GREEN, archive/shared/mirror vector byte parity and unchanged historical vectors/limits. Guarded source reviewer2c00ba59 active, no verdict yet; initial CodeRabbit rate_limit10/hour wait4m54 with0files reviewed, finalsame-route review root-owned after native verdict/cooldown. Full root justci not attempted, Q190-5 compatible installedNode24.18 process-local gate selection pending owner; no globalconfig/install or unsupportedNode substitution. No consumer/core/product acceptance. Evidence /Users/rob/repos/brewmdm/brewmdm-control-plane/codex/loop190/PREFIX-PROTOCOL/return-r2.md.

Final CodeRabbit4542e253 COMPLETE18textpaths+1excludedbinary,4emitted major findings, NOTclean. Guarded native2c00ba59 SOURCE PASS included actual package/archive inspection but did not close exact schema-ID policy conflict. Root static evidence contradicts historical-checksum restore, explicitnull and wrong-current-package-digest findings: preceding exactObjectOptional rejects rawnull; actualpackage496dd275 and sourcearchive91b30600 bothmatch manifest; check-release reconstructs current inputs. Schema-ID finding potentiallyVALID versus current compatibility policy despite olderoptionalprecedent. Same reviewer3aed3f2d adversarially adjudicates; candidate1e3d2796 heldUNCHANGED, no fullgate/commit/push or policyoverride. D190-22 convergence newapproach is contractre-freeze only after normativeadjudication, not blindrepair; preserveattemptlineage. Q190-5 declaredNode gatepermission still independent. Evidence /Users/rob/repos/brewmdm/brewmdm-control-plane/codex/loop190/PREFIX-PROTOCOL/coderabbit-final.log.
<!-- SECTION:NOTES:END -->
