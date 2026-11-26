# Protocol batch design: Linux device identity custody and security facts

## Status and cut boundary

**Frozen design, no schema yet.** This batch settles the two Linux shapes that earlier designs
held open: device identity custody for
[protocol #61 (platform-discriminated custody, BMP-0012)](https://github.com/m7kni/brewmdm-protocol/issues/61)
and the Linux security branch of device facts for
[protocol #60 (platform-keyed security facts, BMP-0010)](https://github.com/m7kni/brewmdm-protocol/issues/60).
It supersedes sections 1 and 2 of the
[November 25 batch](protocol-batch-2026-11-25-linux-platform-and-mirror-planning.md) where they
disagree, and keeps that batch's sections 3 to 5 (mirror manifest, attestation configuration, read
proofs) unchanged. The historical
[August assessment](protocol-batch-2026-08-21-linux-device-security-and-custody.md) stays as it is.
An unlanded draft from the previous run, which held both shapes open pending an eight-cell host
matrix, is not landed; this document replaces it.

The earlier designs refused to name a Linux custody or security vocabulary until a full host or
VM matrix existed. That condition was set by an earlier run, not by an owner ruling or a
standing constraint. This batch settles both shapes the way established endpoint management
does: name what a Linux agent can truthfully claim, mark that claim's strength explicitly on the
wire, and keep Linux completion refused until the implementation behind the claim passes its
proofs. Three things carry over unchanged: Linux completion stays denied until custody is proven,
platform and custody are compared for exact equality, and unknown is said explicitly. Secure
Enclave stays out of every path.

No schema, limits file, generated code, decoder, vector, consumer pin or enrolment admission
changes in this commit. The cut follows section 9.

## Evidence

| Source | What it shows | What it does not show |
| --- | --- | --- |
| macOS agent `docs/device-identity.md` and `Launchd/uk.brewmdm.daemon.plist` on its main branch | One custody path, `system-keychain-root-helper/v1`: the root helper holds one P-256 key in the System keychain; the daemon runs as the non-root `brewmdm` account and only asks for the public key or a signature over XPC. No assurance field exists. | Any hardware binding. The key is a software key behind an account boundary. |
| Control plane `internal/endpoint/initiation.go`, `consumption_challenge.go` and `completion.go` on main | The server assigns the custody constant at claim time; the agent never declares it. Linux is refused at the consumption challenge and at completion. | That any enrolled Mac declared its custody. |
| Linux agent at `917f4b2` | A dependency manifest and policy checks; no product target, key store, enrolment client or facts collector. | Anything about custody. |
| One native aarch64 VM with an Ubuntu-family kernel `7.0` and systemd `259`, read as uid 1000 (the lane workstation, 2026-11-26) | As a non-root user these are readable: `/sys/firmware/efi/efivars/SecureBoot-*` (mode 0644), `/sys/kernel/security/lsm` (0444), `/sys/kernel/security/lockdown` (0644), `/sys/module/apparmor/parameters/enabled` (0444), `/sys/class/dmi/id/product_name` (0444) and `/proc/self/mountinfo`. `/sys/class/dmi/id/product_serial` (0400) is not. `/sys/kernel/security/apparmor/profiles` refuses a read despite mode 0444. Reading the nftables ruleset fails with "Operation not permitted". The VM has no TPM device. | Product evidence. It is one cell and shows only which sources a non-root service can read. SELinux sources were not present on it. |
| Established practice (public documentation, no product named) | Device-trust signals report a key's trust level as hardware or software (OS) in a separate, explicit field. Enterprise certificate issuance with TPM key attestation grades trust by what the issuer verified: an endorsement-key allowlist, an endorsement-key certificate chain, or trust in the caller's credentials alone, which proves nothing about where the key lives. Linux compliance checks for device encryption recognise dm-crypt. Linux configuration and endpoint agents keep identity private keys in files owned by the service account, and privilege-separated signers (OpenSSH privilege separation, agent sockets with peer-credential checks) keep keys out of the network-facing process. | A design for this protocol. These set the norms the decisions below follow. |

Sources: [Homebrew on Linux](https://docs.brew.sh/Homebrew-on-Linux) (default prefix and bottles),
[efivarfs](https://www.kernel.org/doc/html/latest/filesystems/efivarfs.html) (four attribute
bytes, then data),
[TCG TPM 2.0 keys for device identity and attestation](https://trustedcomputinggroup.org/wp-content/uploads/TPM-2p0-Keys-for-Device-Identity-and-Attestation_v1_r12_pub10082021.pdf)
(`fixedTPM`, `fixedParent`, `sensitiveDataOrigin`) and
[TPM key attestation](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/component-updates/tpm-key-attestation)
(graded attestation levels).

## 1. What a Linux agent can attest

A signature proves that the caller can use the key. It does not prove where the key lives. A key's
location can be **attested** only by hardware key attestation: on Linux, a TPM 2.0 attestation key
whose endorsement key chains to a manufacturer root the server pins, and a certification of the
signing key showing it was generated inside the TPM and cannot leave it. Unless the server verifies
that chain, a key that really is in a TPM looks exactly like a key in a file. Every other custody
statement is a **declaration** by the agent.

So the protocol carries a custody class that says how much the server verified, not how secure the
agent says it is.

| Class | Meaning | Status in this batch |
| --- | --- | --- |
| `software-unattested` | Software P-256 key behind an operating-system account boundary, unreadable by the network-facing process. The server verified possession only. | The only admitted class. Both rows of the pair table use it. |
| `hardware-attested` | The server verified a hardware attestation chain for this exact key. | Reserved by name for a later batch. Not in any enum of this cut. |

There is no "hardware but unattested" class, now or later. A TPM claim the server cannot verify is
a declaration, and a class for it would let a declaration read as secure custody. A future
`hardware-attested` row needs its own custody literal, an attestation evidence record in the claim,
a server-side verifier with a pinned manufacturer root set, and its own security review.

**TPM in this batch: none.** Many Linux hosts and VMs have no TPM (the evidence VM has none), so
"TPM where present" would make custody a per-device runtime branch hidden behind one literal.
Sealing the file key with a TPM would add a distinction the server cannot see. The agent has one
mechanism, the same on every host. Disk encryption, reported through facts, protects the key file
at rest.

**Pair table.** The table is closed and is the only source of a class. Decoded values are compared
exactly: no trimming, case folding, aliases or defaults.

| `platform` | `deviceIdentityCustody` | `deviceIdentityCustodyClass` |
| --- | --- | --- |
| `macos` | `system-keychain-root-helper/v1` (unchanged) | `software-unattested` |
| `linux` | `state-file-signer-service/v1` (new) | `software-unattested` |

Every decoder refuses any other combination, including a crossed pair, an empty string, `null` or
`unknown`.

## 2. The Linux mechanism: `state-file-signer-service/v1`

The literal follows the macOS pattern (store, then custodian) and commits the Linux agent to these
properties. They are what the custody proofs in section 4 test and what the security review checks.

- **Two accounts, neither of them root.** The network-facing daemon runs as a `brewmdm` system
  account. A separate signer service runs as its own `brewmdm-identity` system account with no
  login shell. The package's install scripts create both accounts. Nothing runs as root at runtime,
  and no capability, setuid file or new privilege path is added.
- **The signer holds the key; the daemon never does.** The signer is a systemd service with
  `StateDirectory=brewmdm-identity` and `StateDirectoryMode=0700`, no network
  (`PrivateNetwork=yes`, `RestrictAddressFamilies=AF_UNIX`), `NoNewPrivileges=yes`, an empty
  capability bounding set, `ProtectSystem=strict`, `ProtectHome=yes` and no core dumps. It listens
  on one Unix socket and serves a peer only when that peer's `SO_PEERCRED` uid is the daemon
  account. Its closed purpose set is the same set of protocol signing domains the macOS root helper
  accepts. It takes no caller-chosen key, path, algorithm or purpose. It exports only the
  uncompressed X9.63 public key and low-S IEEE P1363 signatures, which it verifies before release.
- **One key file, written safely.** The signer creates one P-256 private key with
  `O_CREAT | O_EXCL | O_NOFOLLOW` and mode 0600 under a temporary name, calls `fsync` on the file,
  renames it into place and calls `fsync` on the directory.
- **Fail closed on open.** The key file must be a regular file opened with `O_NOFOLLOW`, owned by
  the signer account, mode exactly 0600, with one link, in a directory with the exact owner and
  mode. It must not be on `tmpfs` or `ramfs` (an identity must outlive a reboot), and it must decode
  to a valid P-256 key whose public point equals the stored public key. Any failure is a fixed,
  secret-free error.
- **No silent replacement.** The signer generates a key only when there is no key and no enrolment
  binding. A missing, corrupt or substituted key on an enrolled host means a new device identity,
  which needs a new claim and owner approval, as the macOS recovery path already does.
- **No secret exposure.** No private bytes in argv, the environment, logs, the journal or a core
  dump.

**What the class does not claim.** It does not protect against root or a kernel compromise. It does
not protect the key against disk theft without disk encryption, and it has no hardware binding.
That is the same assurance as the macOS root helper: a software key that the network-facing process
cannot read. One class means one thing on both platforms.

**Why a separate signer, not a key file in the daemon's own account.** The daemon parses untrusted
input (control-plane responses, Homebrew JSON). If it held the key file, an attacker who
compromised it could copy the identity to another machine. With the signer, the attacker gets only
a signing oracle for closed purposes, which is the macOS boundary. A dedicated unprivileged account
gives that isolation without root.

**The agent does not enrol inside a container.** A container namespace is not a managed host. The
Linux agent refuses enrolment when systemd reports a container environment. This rule lives in the
Linux agent; the protocol carries no field for it.

## 3. Enrolment wire shapes

The successor inventory from the November batch stands, with these settled additions. All records
are closed, every named member is required and non-null, and every existing schema, limits file,
signed byte and vector stays as it is.

| Record | Change |
| --- | --- |
| `device-enrollment:v3`, `$defs.interactiveClaimInitiation` | `protocolVersion: 3`, adds `platform` and `deviceIdentityCustody`. The agent declares the pair from its actual key backing. Before it allocates a pending claim or a preapproval challenge, the server checks the pair against the pair table and against the control plane's Linux refusal (section 4). It keeps the exact pair with the raw claim `bodyDigest`. |
| `device-enrollment-record:v2` | Required `platform`, `deviceIdentityCustody` and `deviceIdentityCustodyClass`. The schema is a `oneOf` of the exact pair-table rows, so a class can only be the one its row gives. The server builds this record from the table; the agent never sends a class. |
| `device-enrollment-platform-prefix-proposal:v2` | Required `platform`, `deviceIdentityCustody` and `homebrewPrefix`, with the pair equal to the retained claim pair. macOS keeps `/opt/homebrew`. **Linux is now exactly `/home/linuxbrew/.linuxbrew`**, Homebrew's default Linux prefix and the one its bottles are built for. This replaces v1's "anything but `/opt/homebrew`". |
| `device-enrollment-commitment:v2`, `challenge` and `submission` | `protocolVersion: 2`. Adds `deviceIdentityCustody` to both key sets. One length-prefixed UTF-8 custody frame sits between the `platform` and `homebrewPrefix` frames; the other frames keep their relative order. The signed domain, method and route stay. A v2 proof is never retried as v1. |
| Completion receipt and `enrollment-binding.v5` | As in the November batch: the receipt repeats `platform`, `homebrewPrefix` and `deviceIdentityCustody` from the immutable completion row, including on replay. The agent compares it with its retained context before it writes the signed local binding. |

Equality runs at every boundary the November batch names: initiation, proposal, challenge,
submission, completion, receipt and replay. Each check runs under the existing claim lock, before
any challenge is consumed and before any endpoint or receipt state changes. A replay returns the
stored receipt only when the request fingerprint, claim, device, key, revision and triple all match.

**Explicit unknown in the control plane's read model.** Every endpoint read surface (API, OpenAPI,
console, exports) carries `deviceIdentityCustodyClass` as a required, non-null value from the closed
set `software-unattested | unknown`. It is `unknown` for every endpoint whose custody did not arrive
through a v2 commitment: legacy claims where the server assigned the constant, the
migration-classified macOS cohort, and preauthorised enrolment. It is never derived from platform,
agent version, facts or a migration default, and existing rows are not backfilled. Nothing in this
batch can produce `hardware-attested`, so no read surface, group or compliance rule may treat any
device as having a hardware-bound identity.

**Preauthorised enrolment** keeps its macOS-only custody constant. Linux preauthorised enrolment
stays refused and is out of this batch.

## 4. Linux completion stays denied until custody is proven

The cut makes the Linux pair decodable. It does not admit Linux enrolment. The control plane keeps
a code-level refusal of `platform: linux` at initiation, at the consumption challenge and at
completion, before any allocation or mutation. There is no environment variable, configuration
key or operator switch for it, because a switch would let a default stand in for proven custody.

Lifting the refusal is its own control-plane pull request, and it cites all of these:

1. The Linux agent's signer, enrolment client and facts collector are on its main branch.
2. The custody proofs below pass on a native amd64 and a native arm64 Linux CI venue, under real
   systemd, with both service accounts. Each proof must fail on code that lacks the property:
   - the same public key after both services restart;
   - refusal of a key file with the wrong owner, mode 0640 or 0644, a symlink, a second hard link
     or a non-regular file;
   - refusal of a truncated key, and of a key whose public point does not match the stored one;
   - refusal to create a key when the state directory is on `tmpfs`;
   - no accepted partial key after a crash between write and rename;
   - refusal of a peer whose uid is not the daemon account, and of a purpose outside the closed set;
   - no key generation when an enrolment binding exists;
   - no private bytes in the journal, argv or environment.
3. A fresh independent security review passes on the exact Linux agent commit.

This replaces the eight-cell host and full-VM matrix as the custody bar. The mechanism's properties
rest on POSIX file semantics, account separation and systemd, which are the same on every supported
distribution. Which distributions the agent supports is a packaging question for the Linux agent's
own matrix. A reboot proof adds nothing that the non-volatile filesystem check does not already
enforce, so it is not required.

## 5. Device facts v3

`urn:brewmdm:protocol:device-facts:v3`, `hashRevision: brewmdm.device-facts/v3`. Facts v1 and v2
keep their bytes, digests and readers, and v2 stays macOS-only through its `operatingSystem.name`
constant.

**One discriminator for the whole record.** v3 adds a required top-level `platform`
(`macos | linux`) that selects a closed branch for every member. This replaces the November batch's
`security.platform`: the Linux branch differs in `operatingSystem`, `security` and the top-level
optional members, so one top-level discriminator lets each decoder pick the branch before it reads
anything else. `operatingSystem.name` must be `macOS` with `macos` and `Linux` with `linux`. A
crossed pair, an unknown platform or a member from the other branch refuses the whole report. After
strict decoding and session authentication, the report's `platform` must equal the endpoint's
immutable platform of record before insert or replay. That is the signed platform where one exists.
For the legacy macOS cohort it is the approved `macos` classification, which can only ever admit a
macOS report; a Linux report needs a signed `linux` platform.

**macOS branch.** The v2 members, types and null meanings are unchanged, plus `platform: "macos"`. A
macOS `null` still means applicable but not collected. `daemonPrivacyGrants`,
`configurationProfiles` and `homebrewPrefixObservations` stay macOS-only.

**Linux branch, common members.**

| Member | Linux value |
| --- | --- |
| `operatingSystem` | `{name: "Linux", distributionId, version, kernelRelease}`. `distributionId` is os-release `ID` and matches `^[a-z0-9._-]+$`. `version` is os-release `VERSION_ID`, or `null` when the file has none. `kernelRelease` is the exact `uname` release. There is no `build` member: nothing stands in for a macOS build. |
| `hardware` | The v2 keys and types. `architecture` maps `x86_64` to `x86_64` and `aarch64` to `arm64`; any other machine is refused. `modelIdentifier` is DMI `product_name`, `chip` is the CPU model name where the kernel gives one, and memory and storage come from the kernel and the root filesystem. `marketingName` is `null`. `serialNumber` is `null`: the DMI serial is root-only and this batch adds no privileged read. |
| `runtime` | The v2 keys and types: uptime and boot time from `/proc`, the system locale without codeset or modifier, and the IANA zone that the `/etc/localtime` link names. Each is `null` when it cannot be resolved. |

**Linux branch, security.** Each member is required and is a closed string. None is nullable: an
explicit `unknown` takes the place of null, so not applicable, not collected and off can never be
confused.

| Member | Values | Positive rule (any other outcome is `unknown`) |
| --- | --- | --- |
| `uefiSecureBoot` | `enabled`, `disabled`, `not-uefi`, `unknown` | The single data byte after the four attribute bytes of the 5-byte `SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c` file in efivarfs: `1` is `enabled`, `0` is `disabled`. `not-uefi` only when `/sys/firmware` is present, `/sys/firmware/efi` is absent and the host is not a container. |
| `kernelLockdown` | `none`, `integrity`, `confidentiality`, `unknown` | The bracketed mode in `/sys/kernel/security/lockdown`. Also `none` when securityfs is mounted and `/sys/kernel/security/lsm` is readable and lacks `lockdown`. An unmounted or unreadable securityfs is `unknown`. |
| `selinux` | `enforcing`, `permissive`, `not-active`, `unknown` | With `selinux` in the readable LSM list, `/sys/fs/selinux/enforce` reads `1` or `0`. `not-active` when the readable LSM list lacks it. |
| `appArmor` | `enabled`, `not-active`, `unknown` | `enabled` when the LSM list has `apparmor` and `/sys/module/apparmor/parameters/enabled` is `Y`. This says the module is active, not that any profile enforces: a non-root read of the profile list is refused. |
| `rootVolumeEncryption` | `dm-crypt`, `none`, `unknown` | Find the root filesystem's backing block devices: the device number in `/proc/self/mountinfo`, or for btrfs, whose device number is anonymous, its members under `/sys/fs/btrfs/<fsid>/devices`. Walk each through the sysfs `slaves` links. `dm-crypt` only when every chain includes a device-mapper node whose `dm/uuid` starts with `CRYPT-`. `none` only when every chain reaches physical devices without one. A partly encrypted set, a root on ZFS, overlay, network or loop storage, or any unreadable link is `unknown`. |

**Not in the Linux branch, and why.** A firewall fact is out: reading the effective nftables or
iptables ruleset needs `CAP_NET_ADMIN`, which the non-root daemon does not have and this batch does
not add. AppArmor profile enforcement is out for the reason in the table. TPM presence is out:
presence says nothing about custody, and a field for it invites the inference the custody class
forbids. Inside a container namespace every Linux security member is `unknown`, because the
sources describe the host rather than the managed environment.

**What unknown means to consumers.** `unknown` covers a source that is missing, unreadable,
unrecognised, failed or in the wrong scope. The reason belongs in agent diagnostics, not in
posture, so there is one value. Unknown never meets a requirement: compliance treats it as not met,
and a dynamic group matches it only when the rule names `unknown`. The console shows "Unknown" and
exports write the literal `unknown`, never a blank or `false`. A new report replaces the whole head;
no older report fills in a member.

## 6. Limits

| File | Bounds |
| --- | --- |
| `schema/device-enrollment-commitment-v2-limits.v1.json` (new) | `signedFrames: 18` and `deviceIdentityCustodyUtf8Bytes: 64`. Every other frame, prefix and ingress bound is read from `schema/device-enrollment-commitment-limits.v1.json`, which is unchanged. |
| `schema/device-facts-v3-limits.v1.json` (new) | `distributionIdUtf8Bytes: 64` and `kernelReleaseUtf8Bytes: 64` (the kernel's release field holds at most 64 bytes). Linux `version` uses the existing `osVersionUtf8Bytes`. Every other bound, including ingress, depth, nodes and future skew, is read from `schema/device-facts-limits.v1.json`, which is unchanged. |

Initiation v3, record v2 and proposal v2 add no numeric bound: custody is a closed enum, and the
prefix bound stays where it is. All three languages must apply each value from its limits file,
proved at the maximum and at one past it.

## 7. Hash and version consequences

Only new schema IDs change. The commitment v2 signature input differs in its version frame and its
custody frame, so v1 and v2 proofs can never verify as each other. The proposal v2 digest covers the
new member. Facts v3 canonical bytes include `platform`, so a v3 digest never equals a v2 digest for
the same Mac, by design. The control plane's observation identity stays the SHA-256 of the original
HTTP bytes. Existing v1 and v2 vectors must still pass unchanged.

## 8. Vectors the cut must add

- **Enrolment.** A valid case for each pair-table row in initiation v3, record v2, proposal v2, and
  commitment v2 challenge and submission. Refusals: a crossed pair, a missing custody, `null`,
  `unknown`, an empty string, a case variant, a class supplied in initiation, a wrong Linux prefix,
  `hardware-attested` in the record, protocol version 1 with a custody member and version 2 without
  one. Fixed commitment v2 signed bytes and a real P1363 signature per platform, and a v1 signature
  that fails against v2 bytes. The frame count at 18 and at 19.
- **Facts.** One full macOS v3 record and one full Linux v3 record, each with canonical bytes and
  digest. For every Linux security member: every value, `null`, a missing member and a value outside
  the set. A macOS-only member on Linux, a Linux member on macOS, a crossed `operatingSystem.name`,
  a missing `platform` and a Linux `build`. `distributionId` and `kernelRelease` at 64 bytes and at
  65, and a `distributionId` with a character outside its pattern.

## 9. Consumers and the cut sequence

| Consumer | Disposition |
| --- | --- |
| Protocol | Schemas, both limits files, generated Go, Swift and TypeScript, hand-written strict decoders that refuse every case in section 8, signed-byte builders and `just release-prepare`. |
| Agent core | Behaviour unaffected: it holds inventory and build metadata, with no enrolment or facts code. Repin, then read back `compiledProtocolRevision` against the pin and run the inventory fixtures. |
| macOS agent | Mechanism unchanged; no root-helper change. When it adopts initiation v3, proposal v2 and commitment v2 it sends its existing literal. Facts v3 adds only `platform: "macos"`. Until it adopts them, the control plane keeps reading its v2 reports. A repin alone proves compilation, not reading. |
| Linux agent | Builds the two-account signer service, the enrolment client on initiation v3 and the collector for the Linux v3 branch, with the section 4 proofs. It refuses enrolment in a container. |
| Control plane | Decodes by revision with no fallback. Applies the pair table and the Linux refusal before allocation. Persists the exact triple, and shows the class or `unknown` on every read surface. Dispatches facts v3 with the platform equality check before insert and replay. Switches console detail panels, exports, groups, fleet summaries and compliance rules on `platform`, tested with mixed-platform fixtures. Never renders a macOS-only row for Linux, and never exports `unknown` as `false`. |

1. Land this document, then get an independent design and security review of it.
2. Cut the protocol in one pull request, in the order the protocol's `AGENTS.md` sets out, giving
   one immutable SHA.
3. Repin agent core and read back its revision. The root tags that core release.
4. Repin the macOS and Linux agents to the core tag and the same protocol SHA. Then repin the
   control plane, counting every pin site as its `AGENTS.md` describes.
5. Consumer pull requests read the new shapes behind the revision dispatch. Linux stays refused.
6. The Linux agent's implementation and proofs land and its security review passes. Then the
   control-plane pull request in section 4 lifts the refusal.

## Out of this batch

Hardware-attested custody and any use of a TPM, Secure Enclave, a firewall fact, AppArmor profile
enforcement, the hardware serial on Linux, Linux preauthorised enrolment, Linux Homebrew prefix
observations, container enrolment, and any authority derived from facts. Sections 3 and 4 of the
November batch (offline mirror manifest and attestation configuration) are unchanged and are not
part of this cut.
