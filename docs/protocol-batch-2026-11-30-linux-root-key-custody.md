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

**Cut order.** The owner first authorised a cut before the signer exists, without a release or
consumer repins. Later run authority permits the cut, release and repins only after the full
review cycle, including independent design review. That review raised open design findings on
the previous revision. This repair does not supply a passing verdict or authorise a release or
repin. Section 3 separates the cut gates from the shipping proofs.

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

Read section 2 of the November 26 design with these replacements. This section governs wherever
the accounts, containment, start order, peer checks or recovery differ.

| November 26 rule | Now |
| --- | --- |
| Three system accounts, with `brewmdm-identity` running the signer and holding the key | Two: `brewmdm` runs the daemon and `linuxbrew` runs Homebrew and the coordinator. There is no signer account. |
| Nothing runs as root at runtime | Only the signer runs as root. No new capability, set-ID file, privileged start helper or service account. |
| State directory and key owned by `brewmdm-identity` | Both owned by root. Directory mode exactly 0700, key and marker mode exactly 0600, regular files, one link, opened with `O_NOFOLLOW`. Any other owner, mode, type or link count is a refusal. |
| Socket directory `brewmdm-identity:brewmdm` mode 0750, socket mode 0660 | `root:brewmdm` with the same modes. The signer still binds the socket itself. |
| The daemon requires the server's uid to be `brewmdm-identity` | It requires uid 0 **and** the signer unit's exact cgroup. Uid 0 alone is not enough: a socket-activated listener reports the system manager's credentials, so the cgroup check is what refuses it. |
| The signer admits only uid `brewmdm` in the daemon unit's cgroup | Unchanged. A `linuxbrew` peer and a root peer are both refused. |
| The reset removes the signer's state and the daemon's binding | Unchanged. It was already a root-run step. |

### Signing-only containment

The shipping service must enforce a deny-by-default boundary outside the signer's request code,
for the root signer as it actually runs. Keep the existing systemd settings: an empty capability
bounding set, `NoNewPrivileges=yes`, `PrivateNetwork=yes`, `RestrictAddressFamilies=AF_UNIX`,
`ProtectSystem=strict`, `ProtectHome=yes` and no core dumps. These are not the allowlist. Root
ownership still confers file access without capabilities. The [systemd execution manual](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html)
notes that a private network namespace leaves filesystem Unix sockets accessible, and read-only
paths do not block Unix socket connections. The packaged policy must enforce all of the following:

- **Read and inspect:** only the signer's key state and socket metadata; the immutable signer image,
  necessary immutable runtime inputs and trusted launch configuration; metadata of the configured
  daemon executable and its parent paths; backing and mount metadata needed for custody checks;
  and the specific real-procfs reads needed for boot settings, `fs.suid_dumpable`, the signer's
  namespace and mount view, and the live daemon peer's cgroup and status. Verification is
  read-only. It does not grant a general host or procfs read, access to peer memory, executable
  contents or other process data, or access to Homebrew. The file checked is the configured,
  packaged launch path, not `/proc/<pid>/exe`.
- **Write:** only the signer's key, marker and the temporary files needed to publish them inside
  its state directory, and its own path socket inside its runtime directory. No writes to daemon
  state, unit files or host configuration. The root-run reset remains separate.
- **Execute:** the service manager launches the trusted signer image with only its required
  immutable runtime code. The signer cannot launch another program or helper, including from
  its writable state, on any thread. The daemon's existing launch and execution rules stay in force.
- **Communicate:** only the signer-bound path listener and replies on its authenticated daemon
  connections, plus a fixed, manager-owned readiness channel if needed and the manager's
  write-only diagnostic stream. No other host IPC, service-manager control, outbound network,
  arbitrary Unix socket connections or inherited handles that bypass the boundary. Diagnostics
  carry fixed, secret-free errors, not request data or key bytes.

The Linux agent must qualify a restricted filesystem view or mandatory access policy for the file
allowlist, a process-wide OS execution restriction, and OS mediation of Unix IPC by endpoint, not
just by address family. The package must show which effective controls and read exceptions enforce
each limit. If the system cannot enforce the allowlist and provide the trusted inspection view at
the same time, it cannot become ready. The trusted signer code still owns key validation and
publication, peer and lifetime checks, and the closed signing purposes. The socket API offers
only the public key and signatures, never private bytes, file
operations or command execution. A compromised daemon can still get signatures on well-formed
messages of admitted purposes; the signer cannot tell a genuine server challenge from another
well-formed message. Host root and the kernel remain outside the threat boundary. This is not
attestation or at-rest protection.

### Readiness, live authentication and lifetime invalidation

1. **Not ready.** The signer proves its own confinement and inspection view, checks the trusted
   daemon launch configuration and executable metadata and `fs.suid_dumpable`, verifies persistent
   backing and the key state (a valid durable pair or verified clean first-use state), and binds
   the protected listener itself. It does not inspect a live daemon at this stage. Failure leaves
   it not ready and the daemon must not be launched through the service composition.
2. **Ready, not authorised.** Only the current signer can signal readiness to the service manager.
   The effective unit ordering must wait for that signal, not just process creation or the
   existence of a socket. Readiness permits a daemon launch, not signing or public-key access.
   The daemon must pass its own early startup gate before contacting the signer.
3. **Live pair.** Before returning a public key or signing, authenticate both peers using the
   expected uid and exact, non-delegated unit cgroup and a live pidfd in the trusted PID and cgroup
   view. The signer must also verify that the daemon was launched after this signer's readiness
   under the checked launch prerequisites. Evidence of ordered launch must come from the trusted
   service composition and OS, not from the daemon's own report. Current executable metadata and
   the live status check alone do not prove what held at launch. Recheck the applicable
   prerequisites, including the live daemon status (zero capability sets and `NoNewPrivs` set),
   before authorising any request. A match on numeric PID, uid, unit name or cgroup alone cannot
   prove a process lifetime. The daemon must authenticate the current signer before sending even
   a public-key request.
4. **Invalidated.** Approval is for that pair of process lifetimes only. Stop, exit, crash,
   restart, a failed prerequisite or loss of proof invalidates the pair. Close its exchanges and
   discard pending results; neither side may carry approval across reconnections or lifetimes.
   Recheck before releasing or accepting a result and fail closed when the current pair cannot be
   proved. A replacement signer starts not ready and refuses a daemon from before its readiness,
   even if the same uid and cgroup survive or the manager restarted the signer automatically.
   Service recovery must replace that daemon before signing can resume. A daemon-only restart
   requires fresh approval under the still-ready signer; a failed custody or launch prerequisite
   latches refusal until the signer and daemon have both been replaced after correction. Reopening
   a socket or restoring a setting cannot clear that refusal.

The signer owns the external launch checks, not a privileged daemon start helper. The November 26
kernel-enforced daemon startup gate, peer proof, purposes, persistent-backing rule, atomic key
creation, key reset and container refusal otherwise stand.

## 3. Gates

**Cut, release and repins.** Require green hosted protocol CI, the hosted security verdict and a
fresh independent design review pass on the exact candidate. A code-only review of the cut is not
that design review. The signer need not ship to make the shapes decodable. For custody only, this
sequence supersedes the cut order in sections 4 and 9 of the November 26 design, not the requirement
to prove the shipping service before admission.

**Linux admission.** Lifting the refusal is a separate control-plane pull request, after the Linux
agent ships the signer and the proofs below. There is no environment variable, configuration key
or operator switch. The old eight-cell matrix and extra review gate are not reinstated. Require
hosted qualification with the packaged service under real systemd on supported hosts or full VMs.
Protocol CI, containers and unit fixtures alone cannot prove these properties:

- The effective policy allows the named verification reads, key state and authenticated replies,
  and denies unrelated reads and writes, helper execution, Homebrew access, unrelated filesystem
  Unix sockets and other host IPC. Record the effective installed controls and where the kernel
  refuses access, not only that the signer did not try. Include refusal when a required control
  or trusted inspection view is missing.
- Show signer preflight failing before readiness and daemon launch, and show valid readiness without
  any public key or signature until both peers pass the live checks. Refuse a wrong peer, an
  unverified launch even if the daemon's own gate succeeds, or invalid peer status, including on
  a public-key request.
- Observe both process lifetimes through daemon replacement, explicit signer restart and unexpected
  signer exit with automatic recovery. Old connections and outstanding results must not survive
  invalidation. Show that a surviving old daemon cannot bind to the new signer, that correcting a
  latched failure alone does not restore service, and that a newly launched pair can authenticate.
- Carry forward the November 26 custody evidence for daemon launch hardening, peer and coordinator
  isolation, closed signing purposes, container refusal, durable storage, the same key after
  reboot, crash-safe creation, refusal to replace incomplete state and no private-byte exposure.
  Apply it to the root signer and the lifecycle above; the old account-specific checks and
  startup timing do not qualify this service.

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

**Dispatch.** On interactive initiation, no claim exists yet. Read the request's `protocolVersion`
from the bounded original body with duplicate-member checks, select exactly that supported
initiation decoder, then strictly decode the same original bytes. Reject missing, malformed,
duplicate or unsupported versions; do not guess from the member set. Retain the verified revision
with the claim and original body digest only after successful validation and admission checks.

On later messages, the held claim and commitment context determine the allowed revision: a v3
claim uses proposal v2 and commitment v2. The proposal has no version field; decode it against the
held claim's exact shape. A challenge or submission's explicit commitment version must match the
expected one. Verify receipts, replays and local bindings in their original context. Do not treat
the numbers of different message families as interchangeable. There is no fallback in either
direction, no mixed-revision completion and no implicit upgrade of a held legacy claim.
Claim-created, status, approval, preapproval proof and consumption-challenge reference messages
keep their existing shapes, versions and checks. This batch does not change preauthorised enrolment.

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
| Control plane | Future adoption must drive the real routes and database: a macOS v3 initiation through commitment v2 and exact receipt replay, legacy claim and receipt continuity, and rejection of mixed revisions or custody mismatches under the claim lock before mutation or replay. Reject invalid initiation versions before allocation, without trying another decoder. Prove Linux refusal before v3 allocation, uniqueness against concurrent duplicate-key claims, and `unknown` for legacy custody on read without backfill. Build record v2 only from a verified v2 commitment. |
| macOS agent | Mechanism, key and literal stay unchanged. When adopting the records and adding `device-enrollment-commitment-v2` to the root helper's closed purpose enum, prove real interactive successor enrolment with the existing backing, receipt and signed local binding read-back, subsequent authentication, and continuity of existing claims and bindings. |
| Linux agent | The future shipping service and enrolment client owe section 3's real-system evidence. Refuse container enrolment; qualifying the service does not enable Linux admission on the control plane. |
| Agent core | No enrolment code. On repin, read back its compiled protocol revision and revalidate unchanged inventory behaviour. |

Read back the compiled revision from each adopting executable. A repin proves compilation, not
that the real path decodes, compares or persists the new field.

## 9. Deliberately out

Device facts v3, any hardware class, TPM or Secure Enclave use, key rotation and re-enrolment on
Linux, Linux preauthorised enrolment, the receipt and local binding wire shapes, and any change that
lets a Linux endpoint enrol.
