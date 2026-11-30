# Protocol batch: Linux root-key custody and the enrolment successor records

## Status

The design and the cut of the enrolment records for
[protocol #61](https://github.com/m7kni/brewmdm-protocol/issues/61) (platform-discriminated device
identity custody). The owner rewrote that issue's criteria on 2026-11-28: the Linux literal names a
root-owned 0600 key file used by a root signer, and the separate signer account, the eight-cell
matrix gate and the extra security pass are dropped. The owner's revision goes no further than that.
This batch applies it to the [November 26 design](protocol-batch-2026-11-26-linux-custody-and-security-facts.md):

- it replaces the Linux custody literal and the account rules of that design's section 2;
- it cuts the records of section 3, with the clarifications below.

**One decision here is the owner's, and the proof rules are the run's (the agent run of 2026-11-30):** landing the cut before the Linux signer exists is the owner's decision. The proof rules and which sections it supersedes are the run's (section 3).

**Owner decision, 2026-11-30.** Asked "May the schema cut land now, before the Linux signer exists?", the owner answered "Cut, but don't pin or release", with the option text "Merge to protocol main only, with no consumer pinned, so it can still be superseded by a later cut."

**Run note, not the owner's words.** That answer sets aside the 2026-11-25 hold (no schema cut until the design and consumer responsibilities are agreed). It implements, and does not set aside, the 2026-11-28 custody ruling. Gate 1 of the November 26 design (independent design review) is not met: no design review was held. A fresh reviewer read the cut, which does not satisfy the gate. Consumer pins and releases stay held until the owner confirms; this restates the answer for the run.

Everything else in the November 26 design stands, including section 5 (device facts v3), which
[protocol #60](https://github.com/m7kni/brewmdm-protocol/issues/60) owns and this batch does not touch.

**This cut makes shapes decodable. It admits nothing.** The control plane keeps its code-level
refusal of every platform but macOS at the consumption challenge and at completion, and must add it
at v3 initiation, because earlier initiations carry no platform. No migration, default or repin
manufactures custody for an existing row.

## 1. Custody vocabulary

The table is closed. Values are compared as exact bytes: no trimming, case folding, alias, default
or unknown fallback.

| `platform` | `deviceIdentityCustody` | `homebrewPrefix` | `deviceIdentityCustodyClass` |
| --- | --- | --- | --- |
| `macos` | `system-keychain-root-helper/v1` (unchanged) | `/opt/homebrew` | `software-unattested` |
| `linux` | `root-key-file-root-signer/v1` (new) | `/home/linuxbrew/.linuxbrew` | `software-unattested` |

`root-key-file-root-signer/v1` follows the macOS pattern of store, then custodian. It names one
mechanism: a P-256 private key in a regular file owned by root with mode exactly 0600, used only by
a signer that runs as root. It is the Linux counterpart of the macOS root helper.

`state-file-signer-service/v1`, the literal in the November 26 design, named a separate unprivileged
signer account that the owner dropped. It never left that design, so it is not a historical value:
every decoder refuses it, and it must not be reused.

The literal is the agent's declaration and the class says what the server verified, which is
possession of the key only. Neither proves where the key lives. There is no hardware class.

## 2. The Linux mechanism

Read section 2 of the November 26 design with these replacements. A rule not listed here stands.

| November 26 rule | Now |
| --- | --- |
| Three system accounts, with `brewmdm-identity` running the signer and holding the key | Two: `brewmdm` runs the daemon and `linuxbrew` runs Homebrew and the coordinator. There is no signer account. |
| Nothing runs as root at runtime | Only the signer runs as root. It signs the closed purposes and does nothing else: no command execution, no file operation outside its own state and socket, no Homebrew access and no network. |
| Signer unit confinement | Kept, with `User=root`: an empty capability bounding set, `NoNewPrivileges=yes`, `PrivateNetwork=yes`, `RestrictAddressFamilies=AF_UNIX`, `ProtectSystem=strict`, `ProtectHome=yes` and no core dumps. The signer needs no capability, because root owns its state directory and key. |
| State directory and key owned by `brewmdm-identity` | Both owned by root. Directory mode exactly 0700, key and marker mode exactly 0600, regular files, one link, opened with `O_NOFOLLOW`. Any other owner, mode, type or link count is a refusal. |
| Socket directory `brewmdm-identity:brewmdm` mode 0750, socket mode 0660 | `root:brewmdm` with the same modes. The signer still binds the socket itself. |
| The daemon requires the server's uid to be `brewmdm-identity` | It requires uid 0 **and** the signer unit's exact cgroup. Uid 0 alone is not enough: a socket-activated listener reports the system manager's credentials, so the cgroup check is what refuses it. |
| The signer admits only uid `brewmdm` in the daemon unit's cgroup | Unchanged. A `linuxbrew` peer and a root peer are both refused. |
| The reset removes the signer's state and the daemon's binding | Unchanged. It was already a root-run step. |

**Why the launch checks stay with the signer.** The November 26 text gave the no-root rule as one
reason for not using a root `ExecStartPre=+` check. The other reasons still hold: the daemon unit has
no start helpers, and the signer already decides on every connection whether a daemon gets
signatures.

**What this does not claim.** Root and the kernel are outside the boundary, as they are for the macOS
root helper. Homebrew, the coordinator and the network-facing daemon still cannot read the key. A
compromised daemon can still ask for a signature over any well-formed message of a closed purpose,
but it cannot copy the identity to another machine.

The kernel-enforced start-up protection, peer proof, purposes, persistent-backing rule, atomic
creation order, recovery and container refusal are unchanged.

## 3. Gates

The owner dropped the eight-cell matrix, the separate signer account and the extra security pass for
#61. That removes section 4 gate 3 and gate 5 for custody. It does not say when the cut may happen.

**The owner decided that the cut may land before the signer exists. The proof rules below are the run's (the agent run of 2026-11-30):** the remaining section 4 custody proofs gate
lifting the Linux refusal, not this cut. They are the Linux agent's own tests, run against the
replaced account layout. For custody only, this supersedes gate 2 of that section (gate 1, design review, is not met and is not superseded by a reviewer's reading of the cut) and its opening sentence on
when a cut may happen, the closing Status sentence on the same point, and the order of section 9
steps 1 to 4. Steps 5 to 8 (repins) are held until the owner confirms. The reason: an immutable revision that can name a custody literal
grants no authority while the server refuses the platform, and the agent needs the literal to build
against.

Lifting the refusal stays a separate control-plane pull request, after the Linux agent ships the
signer and its proofs. It has no environment variable, configuration key or operator switch.

If the implementation cannot meet section 2 exactly, a new literal replaces this one in a new batch.
The meaning of `root-key-file-root-signer/v1` never changes.

## 4. Records

All records are closed. Every member this batch adds is required and non-null. A member inherited
from a predecessor keeps its meaning: initiation v3's `proposedPlacement` stays required and
nullable, so an explicit `null` is accepted and an omitted member is refused.

| Schema ID (`urn:brewmdm:protocol:` prefix) | Shape |
| --- | --- |
| `device-enrollment:v3` | Interactive claim initiation only: the v2 members with `protocolVersion` 3, plus `platform` and `deviceIdentityCustody` from one row. The body digest is SHA-256 of the original bytes. |
| `device-enrollment-platform-prefix-proposal:v2` | `platform`, `deviceIdentityCustody` and `homebrewPrefix` from one row. The body digest is SHA-256 of the original bytes. |
| `device-enrollment-commitment:v2` | Challenge and submission with `protocolVersion` 2 and `deviceIdentityCustody`. The signed input has 18 frames: one length-prefixed UTF-8 custody frame sits between the `platform` and `homebrewPrefix` frames. The signing domain, method and route stay. |
| `device-enrollment-record:v2` | `platform`, `deviceIdentityCustody` and `deviceIdentityCustodyClass` from one row. |

**Record v2 is a typed server value (owner ruling, 2026-11-27).** The server builds it from the
platform and custody of a verified v2 commitment and stores it. No party sends it and it has no byte
form, so the protocol gives it no decoder and no byte bound. The protocol gives a builder that takes
the pair and returns the row's class, and a read-back check that refuses a stored record unless it is
exactly a row. The read-back check is mandatory on every read, because a typed value can be filled
without it. It never replaces a stored class with the one the pair would give.
Carrying record v2 as bytes is a new boundary and needs its own batch first.

**Dispatch.** Select the decoder from the held claim's revision. There is no fallback in either
direction: a v3 initiation, v2 proposal or v2 proof never retries as its predecessor.

## 5. Equality

The claim, proposal, commitment and completion receipt must carry the same platform and custody, and
each triple must be exactly one row. Decoding alone does not prove that, because a Linux proposal and
a macOS commitment are each valid by themselves. So the protocol gives one function in Go, Swift and
TypeScript (`RequireEqualCustodyV2`, `requireEqualCustody` and `requireEqualCustodyV2`). It takes the
retained claim pair and the triples presented so far and refuses an empty list, a triple that is not
a row, and a triple that differs from the claim. It cannot see a record that was
not passed: the caller must pass every record its boundary names. The shared `equality` vectors hold
every case.

| Boundary | Triples to pass | Who runs it |
| --- | --- | --- |
| Proposal, before a challenge is allocated | proposal | control plane |
| Challenge, before it is signed | proposal, challenge | agent |
| Submission and completion, before the challenge is consumed or state changes | proposal, challenge, submission | control plane |
| Receipt and its replay, before the receipt is written or returned | proposal, commitment, receipt | control plane |
| Receipt, before the signed local binding is written | proposal, commitment, receipt | agent |

The completion receipt and the local binding are consumer records. The receipt's triple comes from
the immutable completion row. The equality check runs under the existing claim lock, and it does not
replace the request fingerprint, device, key and revision checks or the duplicate-key refusal in the
November 26 design. No equality failure is retried with another revision.

## 6. Bounds

`schema/device-enrollment-commitment-v2-limits.v1.json` is new: `signedFrames` 18 and
`deviceIdentityCustodyUtf8Bytes` 64. The custody table is closed, so no value
over the bound can match a row: the generator is the enforcement point, and it refuses a table
literal longer than the bound. The commitment and proposal decoders repeat the check before the row
comparison, but no input can tell that check from a row mismatch. Every other commitment and proposal bound is read
from `schema/device-enrollment-commitment-limits.v1.json`, and initiation v3 keeps the enrolment
ingress bound in `schema/device-authentication-limits.v2.json`. Both files are unchanged.

## 7. Hash and version consequences

Only new schema IDs. The commitment v2 signed input differs from v1 in its version frame and its
custody frame, so v1 and v2 proofs never verify as each other. The proposal v2 and initiation v3
digests cover the new members. Every existing schema, limits file, canonical byte, digest, signature
and vector stays as it is. This is an additive minor change under the
[compatibility policy](compatibility.md).

## 8. Consumer dispositions

| Consumer | Disposition |
| --- | --- |
| Protocol | This cut. |
| Control plane | In scope, not in this cut. Reads initiation v3, proposal v2 and commitment v2 behind revision dispatch, runs the equality checks in section 5, builds record v2 only from a verified v2 commitment and shows `unknown` for every other endpoint. A repin alone proves compilation; the reading proof is a completed macOS v2 enrolment and a Linux refusal before any allocation. |
| macOS agent | In scope, not in this cut. Its mechanism, key and literal are unchanged. It sends its existing literal in the new records and adds `device-enrollment-commitment-v2` to the root helper's closed purpose enum. Until then it keeps sending the v1 and v2 records. A repin alone proves compilation. |
| Linux agent | In scope, not in this cut. Builds the section 2 signer and its enrolment client against these records. It refuses enrolment in a container. |
| Agent core | Re-validated by compilation and by reading back its compiled protocol revision. It has no enrolment code. |

## 9. Deliberately out

Device facts v3, any hardware class, TPM or Secure Enclave use, key rotation and re-enrolment on
Linux, Linux preauthorised enrolment, the receipt and local binding wire shapes, and any change that
lets a Linux endpoint enrol.
