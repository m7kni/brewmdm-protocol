---
id: BMP-0030
title: Cut macOS facts v2 with optional fixed prefix-topology observations
status: Parked
assignee:
  - '@loop193'
created_date: 2026-10-20 00:55
updated_date: '2026-10-24T04:22:00Z'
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
- [ ] #1 A distinct macOS-only device-facts v2 schema ID and hashRevision, DeviceFactsV2 APIs and three strict raw decoders carry the optional closed optHomebrew/usrLocal present/absent/undetermined pair; v1 remains its exact currently consumed contract and rejects the new wire.
- [ ] #2 Existing sole device-facts numeric limits and old v1 schema/decoder/vector/API encoding semantics remain unchanged; new v2 conformance witnesses intended base rejection then acceptance, revision separation, omission/null/partial/unknown/raw-duplicate failures and actual package/export parity.
- [ ] #3 Corrected frozen batch and exact consumer revision-dispatch/deployment dispositions, generated/release parity, independent guarded review, valid CodeRabbit majors resolved and exact root protocol just ci qualify pushed source only; no core/product/collector/consumer or Linux acceptance inferred.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 just check
- [ ] #2 just release-prepare (mandatory if anything under docs/ or release/ changed; fmt-check and secrets-check both pass while SHA256SUMS is stale)
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Freeze reviewed wire batch; extend schema and regenerate bindings; change only three handwritten facts decoders and discriminating shared conformance vectors/tests; preserve old documents/limits; release-prepare, focused RED/GREEN, guarded review/CodeRabbit, then root full sibling gate and exact source push. No consumer pins/core/agent/Linux source or workflow edits.

D190-23 supersedes same-ID extension plan: preserve rejected1e3d2796 and attempts, re-freeze distinct urn:brewmdm:protocol:device-facts:v2 with brewmdm.device-facts/v2 and explicit new DeviceFactsV2 APIs alongside unchanged currentv1. No policyexception or Linuxwork. Senior correctionpacket then independent contractdelta review precedes newtree/source; reuse existing solelimits, freeze CPversiondispatch/API/readers/producer ordering. Exact review-only oldcandidateanchor enables correctiondelta review; full gate/Q190-5 Node selection remains required.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Loop190 cumulative source1e3d2796 at isolated tree basedcaeb6ab: actual base unknown-member RED in schema/Go/Swift/TS; closed optional pair all-language GREEN. Package exact vector entry/export closure has actual package RED then Node24.18 schema/package12+TS8/typecheck/generator/package/release GREEN, archive/shared/mirror vector byte parity and unchanged historical vectors/limits. Guarded source reviewer2c00ba59 active, no verdict yet; initial CodeRabbit rate_limit10/hour wait4m54 with0files reviewed, finalsame-route review root-owned after native verdict/cooldown. Full root justci not attempted, Q190-5 compatible installedNode24.18 process-local gate selection pending owner; no globalconfig/install or unsupportedNode substitution. No consumer/core/product acceptance. Evidence /Users/rob/repos/brewmdm/brewmdm-control-plane/codex/loop190/PREFIX-PROTOCOL/return-r2.md.

Final CodeRabbit4542e253 COMPLETE18textpaths+1excludedbinary,4emitted major findings, NOTclean. Guarded native2c00ba59 SOURCE PASS included actual package/archive inspection but did not close exact schema-ID policy conflict. Root static evidence contradicts historical-checksum restore, explicitnull and wrong-current-package-digest findings: preceding exactObjectOptional rejects rawnull; actualpackage496dd275 and sourcearchive91b30600 bothmatch manifest; check-release reconstructs current inputs. Schema-ID finding potentiallyVALID versus current compatibility policy despite olderoptionalprecedent. Same reviewer3aed3f2d adversarially adjudicates; candidate1e3d2796 heldUNCHANGED, no fullgate/commit/push or policyoverride. D190-22 convergence newapproach is contractre-freeze only after normativeadjudication, not blindrepair; preserveattemptlineage. Q190-5 declaredNode gatepermission still independent. Evidence /Users/rob/repos/brewmdm/brewmdm-control-plane/codex/loop190/PREFIX-PROTOCOL/coderabbit-final.log.

Adversarial3aed3f2d FINAL disposition:CR1invalid/CR2invalid/CR3VALIDmajor/CR4stale-invalid. Prior overallPASS superseded; unchanged rejectedcandidate1e3d2796 NEVERlands. Normative schema-ID rule predates first facts and conflictingSeptemberprecedent. Root safeengineering newIDallocation D190-23 is macOS-only, no reservedLinuxfacts-v2wireID found. Contract senior d2b97782 active, no newsourcewriter or furthergate. No ownerpolicywaiver sought. Evidence /Users/rob/repos/brewmdm/brewmdm-control-plane/codex/loop190/PREFIX-CR-ADJUDICATION/return.md.

Corrected V2 contractpacket1e727d55 independentdeltaPASS b49630eb. Root NEWcleansource tree /Users/rob/repos/brewmdm/worktrees/loop190-PREFIX-V2 fromce19536; correctedbatch frozenFIRST SHA256f1534819 then bounded worker0f007d25 active. Rejected1e3d2796 tree untouched/NEVERlands; originalattempts/00:56:16 taskclock retained. CurrentV1immutability, exactdistinctV2coordinates/solelimits, installed-package V2accept+V1refuse and receiver-before-producer dispositions mandatory. No CR/fullgate/consumer/core/pin/board/commit/push to writer; root native/corrective-deltaCR then exactfullgate later, Q190-5 stillheld. Review-only oldcandidate anchoref44f2c0 is never sourceancestry. Evidence /Users/rob/repos/brewmdm/brewmdm-control-plane/codex/loop190/PREFIX-V2-CONTRACT-REVIEW/return.md.

CorrectiveCodeRabbit9399ae0c COMPLETE/findings0,23textpaths (includes correctivereverts/tracker)+1excludedbinary independentlyinspected; exactsourcef6723c4d and native58d1SOURCEPASS. Allchangedcurrenttext covered; oldsame-IDcandidate1e remainsrejected, V1restoration andnewV2identity explicit. Source/focused/packagequalification complete, NOTfullgate/landing/productacceptance. Remaining blocker ONLYownerQ190-5 compatible installedNode24.18 selection for ROOTfixedprotocoljustci. DoNOTsilentlyprefixwrapper/useunsupported24.11or26/proxycomponentproof, no sourcepush. Pureownerblocked interval begins at rootreceipt3:05Z (exactcurrentrecord governs), taskclockexcludesonlythisrecordedinterval untilowneranswer. Q190-3core graph separatelyholds laterproductpins. Evidence /Users/rob/repos/brewmdm/brewmdm-control-plane/codex/loop190/PREFIX-V2/coderabbit-corrective-retry3.log.

Timestamp correction: pure owner-only gate block starts2026-10-20T03:09:21Z, observedUTC at root status mutation; earlier3:05 approximation superseded and mustnot count. Source/focused/native/correctiveCRqualified, no fullgate attempted or sourcepush. Original00:56:16 taskclock is notreset; excludeonlyrecordedowner interval untilresolved.

Original04:56:16fourhourwake reconciled04:56:31Z: RULINGkeepParkedOWNER Q190-5, no sourcewriter/repair/fullgate sinceexact03:09:21pureownerblock. Original00:56:16preblock2h13m05, remaining1h46m55 unchanged; timerfiringduringownerwait doesNOTconsumeit orresetattempts. Onactualowneranswerclosepreciseinterval/rearmONLYremainingbudget, notnew4h. CompatibleprocesslocalinstalledNode24.18gatechoice stillUNGRANTED; no unsupportedNode/wrapper/partialproof/substitution. Currentf6723c4d/native58d1/correctiveCR9399componentqualification retained, noAC/Done/sourcepush. Earlierapproximate03:05 superseded by exact03:09:21.

Loop190drain: Q5compatibleNode24.18fixedfullgatechoice stillunanswered; exactfactsV2source/native/correctiveCRqualifiedNOTfullgate/sourcepublish/ACDone. Ownerblock03:09:21/original00:56:16 consumed2:13:05/remainder1:46:55 preserved, originalwakehandledD42/notfresh4h. No runtime/globaltool/node_modules guessedrollback. Resumeonlyexactownergrant+declaredrootfixedgate, preserveV1/solelimits/distinctV2. Finalcloseout /Users/rob/repos/brewmdm/brewmdm-control-plane/codex/closeout-2026-10-19-loop190.md.

Loop192 Q191-2 grant verified but exact root watch_start env PATH=/Users/rob/.local/share/mise/installs/node/24.18.0/bin:$PATH loop-gate-lock protocol was classifier-denied: declared gate requires direct name-only wrapper invocation; context-changing prefixes refused. No gate process, alternate route, globaltool change or source push. Q192-1 unanswered at20:46Z, authority park. Resume only owner clearance for that exact action and declared fixed gate; reconcile original owner interval at launch and subsequent new denial from native receipts before scheduling remaining original budget (last verified upper bound1:46:55, never fresh4h). Exact f6723c4d bytes retained; existing graph delivery is not facts-v2 acceptance.

Loop193 Q192-1 corrected protocol PATH row landed in control-plane d88342d5 after exact composedgate90bece7b. Retained sourcef6723c4d unchanged. Exact clock reconciliation: loop192 ownerlaunch20:07:19.005 to denial20:10:17.574 consumes2:58.569; remainder1:43:56.431 at loop193launch2026-10-21T20:44:41.037Z, original convergence deadline22:28:37.468Z, not reset. Root preparing one source-frozen declared bare fullgate; any red/new finding parks, no source repair.

Loop193 bare fullgate582e8dcb on cleanf8129b1d exited1 at22:16:23.803Z beforeprojectchecks: Node24.18.0 correct, pnpmformatcheck cannotload /Users/rob/.cache/node/corepack/v1/pnpm/12.5.1/bin/pnpm.cjs (MODULE_NOT_FOUND). Existing packageManagerpnpm@12.5.1 unchanged. No fullgate/LinuxSwift/sourceacceptance. Preservedclean tree and exact20sourcebytes; NOtool/cache/globalconfig/PATHchange or retry. ParkdefectD193-20/Q193-3: resume exactownergrantforpinnedcacheprerequisite thenonenewbarefullgate, originalclock/historyretained, no fresh4h. Receipt /Users/rob/.loop-pi-personal/loop-wait/01a16035-7306-7788-b2d0-d187cab5b9c0/receipts/582e8dcb-7eb8-46a0-9d0e-e55eff562ab3.json.

D193-22 exact conservative owner-only hold begins2026-10-21T22:21:36.371684Z after cache-restoration question; remaining ORIGINAL budget421.096seconds. Earlier1:43:56.431 was at loop193launch, NOTcurrentremainder. Exclude only this recorded owner interval until exactanswer; no new4h/sourceclock reset or toolrepair authority.

Owner-directed loop193 closeout: facts-v2 f8129b1d retained clean/unpushed, bare protocol gate stopped before project checks on missing pinned pnpm12.5.1 Corepack cache despite correct Node24.18. Q193-3 exact nonglobal cache restoration/one bare full gate unanswered; no alternate route/retry/tool change. Original owner-only interval start2026-10-21T22:21:36.371684Z/421.096seconds remaining, no fresh4h. Preserve source/reviews/full Linux-Swift requirement; no wire publication or consumer repin accepted.

Loop194 root restored ONLY pnpm12.5.1 Corepack cache through non-global project install after current documentation; old entry archived, global LastKnownGood SHA unchanged. Declared protocol gate with redirection was classifier-denied before starting; no alternate invocation, source publish, release or consumer pin. Owner clearance for exact bare declared action remains unanswered. Original421.096-second history at hold preserved, no fresh4h. Facts-v2f8129b1d retained clean at fixed gate tree; resume only exact authority and declared full gate including Linux Swift. Control-plane closeout /Users/rob/repos/brewmdm/brewmdm-control-plane/codex/closeout-2026-10-22-loop194.md .

Loop195 Q195-3 exact bare protocol gate on clean f8129b1d ran54.631s and exited1, no deadline hit: TypeScript packaging expected export roster lacks new prefix-observations vector (generator.test.ts:1482),544other TS tests passed; Node98, Swift162+32 and Go race passed, Linux Swift unreached. No source fix/retry/publication/pin. Any-red park preserved. Original421.096s is task time, not gate runtime; no positive remaining allowance asserted after root receipt, no clock reset. Q195-10 asks explicit narrow expectation correction plus bounded additional qualification authority, otherwise remain parked. Evidence /Users/rob/repos/brewmdm/brewmdm-control-plane/codex/loop195/ROOT/protocol-gate.log SHA256946a9c4eaec12193646b170fbf1a94fdaacc0a6accf0e9a4c43853728e0ad07c.

Loop195 closeout: exact bare protocol gate on clean f8129b1d RED1/54.631s, TS expected export roster omits intended prefix-observations vector;544otherTS/98Node/Swift162+32/Go-race pass, LinuxSwift unreached. No repair/retry/publication/tag/receiverpin. Earlier366.465s remainder explicitly withdrawn: original421.096s is task/convergence time, not gate-runtime budget. Q195-10 requires intended-export correction AND explicit bounded additional qualification allowance; no automatic clock reset. Evidence /Users/rob/repos/brewmdm/brewmdm-control-plane/codex/loop195/ROOT/protocol-gate.log.
<!-- SECTION:NOTES:END -->
