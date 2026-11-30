# Protocol batch design: Linux device identity custody and security facts

## Current decisions (2026-11-28)

The owner decided these on 2026-11-28, as recorded on
[protocol #61](https://github.com/m7kni/brewmdm-protocol/issues/61) and
[protocol #60](https://github.com/m7kni/brewmdm-protocol/issues/60). They come before the design
below. Where the design disagrees, these win, and the conflicting text is marked historical.

- **Custody (#61).** Linux device identity uses a root-owned key file at mode 0600, used by a root
  signer. There is no separate `brewmdm-identity` signer account. macOS keeps
  `system-keychain-root-helper/v1`. Claim, proposal, commitment and receipt still require exact
  platform and custody equality. #61 drops the eight-cell matrix gate and the extra security pass.
  Section 2's literal, `state-file-signer-service/v1`, and its account, socket, peer-check and
  start-up rules were written for the separate signer account. They need revising for the
  root-owned key before the cut.
- **Security facts (#60).** Facts v3 has a closed platform enum, and the strict decoders refuse an
  unknown platform. A decoder test proves that a macOS-only member cannot appear on a Linux record.
  The Linux security members are those in section 5, each with an explicit `unknown`.
- **Qualification scope (#60).** CI checks collectability on four images: one Debian-family and one
  RHEL-family image on each of x86_64 (amd64) and aarch64 (arm64). This replaces the native host or
  full-VM matrix in Status and section 4. If those runs use containers, section 5 makes every Linux
  security member `unknown`, so they prove decoding and the unknown path, not the positive rules.
- **Three stages stay separate.** A contract cut makes the Linux shapes decodable in protocol. A
  consuming executable is a Linux agent or control-plane build that reads those shapes behind the
  revision dispatch. A reported device is a real Linux host whose enrolment the control plane
  completes and whose facts it stores. One does not prove the next. Today the control plane
  completes enrolment only for the macOS custody and prefix binding (`internal/endpoint/completion.go`
  in the control plane), so no Linux device can be reported yet.

**November 30 batch.** The
[November 30 batch](protocol-batch-2026-11-30-linux-root-key-custody.md) makes that revision: it
replaces the literal with `root-key-file-root-signer/v1` and revises section 2's rules for the
root-owned key. The owner decided on 2026-11-30 that the section 3 enrolment records may be cut
before the Linux signer exists ("Cut, but don't pin or release"), merging to protocol main only. The
run (the agent run of 2026-11-30) set the proof rules: for custody only, the cut supersedes
section 4 gate 2 and its opening sentence on when a cut may happen, the closing Status sentence on
the same point, and the order of section 9 steps 1 to 4. Gate 1 (independent design review) is not
met and is not superseded. Steps 5 to 8 (repins) are held for custody until the owner confirms. It
says nothing about #60.

## Status and cut boundary

**Frozen design, no schema yet.** This batch designs the two Linux shapes that earlier designs held
open: device identity custody for
[protocol #61 (platform-discriminated custody, BMP-0012)](https://github.com/m7kni/brewmdm-protocol/issues/61)
and the Linux security branch of device facts for
[protocol #60 (platform-keyed security facts, BMP-0010)](https://github.com/m7kni/brewmdm-protocol/issues/60).
It supersedes sections 1 and 2 of the
[November 25 batch](protocol-batch-2026-11-25-linux-platform-and-mirror-planning.md) where they
disagree, and keeps that batch's sections 3 to 5 (mirror manifest, attestation configuration, read
proofs) unchanged. The historical
[August assessment](protocol-batch-2026-08-21-linux-device-security-and-custody.md) stays as it is.
An unlanded draft from the previous run, which held both shapes open, is not landed; this document
replaces it. The [startup custody design review follow-up, #162](https://github.com/m7kni/brewmdm-protocol/issues/162)
sharpens the Linux host contract and its proof requirements. It does not change the proposed wire
shapes, versions, bounds or hashes.

**Earlier owner gates (2026-09-09), historical.** Current decisions above replace both gates. This
document freezes a design only. As first written:

1. **#61 custody gate (owner, 2026-09-09).** Linux custody stays parked until a reboot-persistent
   Linux custody implementation passes the native host or full-VM matrix and receives a fresh
   independent review.
2. **#60 security-union gate (owner, 2026-09-09).** The Linux security facts stay parked until
   native host or full-VM evidence supports the truthful Linux security union. #60 AC4 requires
   the union to be designed from what is collectable on the D4 distro matrix. The section 5 branch
   comes from one aarch64 cell, which had no SELinux sources, so it is a candidate until that
   evidence exists.

**Signer account ruling (owner, 2026-11-27), superseded.** The owner first approved a distinct
unprivileged `brewmdm-identity` custodian. #61 replaced it on 2026-11-28 with the root-owned 0600
key file in Current decisions.

The root recommended narrowing gates 1 and 2 to the proofs in section 4 on native amd64 and arm64
venues. The owner ruled on 2026-11-28, and the qualification scope in Current decisions applies.

Three properties carry over unchanged: Linux completion stays denied until custody is proven,
platform and custody are compared for exact equality, and unknown is said explicitly. Secure
Enclave stays out of every path.

No schema, limits file, generated code, decoder, vector, consumer pin or enrolment admission
changes in this commit. The cut still waits for the section 4 proofs that apply under Current
decisions, and for the sequence in section 9. (Superseded for custody only by the run decision
recorded in the November 30 custody batch.)

## Evidence

| Source | What it shows | What it does not show |
| --- | --- | --- |
| macOS agent `docs/device-identity.md`, `Sources/BrewMDMXPC/RootHelperXPC.swift` and both launchd plists on its main branch | One custody path, `system-keychain-root-helper/v1`: the root helper holds one P-256 key in the System keychain. The daemon and the containment coordinator both run as the non-root `brewmdm` account, and the helper admits a caller only when it has both the signed same-team identity and that uid. Its purpose enum is closed; the helper signs any non-empty, bounded message whatever the purpose. No assurance field exists. | Any hardware binding. The key is a software key behind an account boundary. |
| Control plane `internal/endpoint/initiation.go`, `consumption_challenge.go` and `completion.go` on main | The server assigns the custody constant at claim time; the agent never declares it. Any platform other than macOS is refused at the consumption challenge and at completion. | That any enrolled Mac declared its custody. |
| Linux agent at `917f4b2` | A dependency manifest and policy checks; no product target, key store, enrolment client or facts collector. | Anything about custody. |
| One native aarch64 VM with an Ubuntu-family kernel `7.0` and systemd `259`, read as uid 1000 (the lane workstation, 2026-11-26) | As a non-root user these are readable: `/sys/firmware/efi/efivars/SecureBoot-*` (mode 0644), `/sys/kernel/security/lsm` (0444), `/sys/kernel/security/lockdown` (0644), `/sys/module/apparmor/parameters/enabled` (0444), `/sys/class/dmi/id/product_name` (0444), `/proc/self/mountinfo` and another uid's `/proc/<pid>/cgroup` (0444). `/sys/class/dmi/id/product_serial` (0400) is not, nor is another uid's `/proc/<pid>/exe`. `/sys/kernel/security/apparmor/profiles` refuses a read despite mode 0444. Reading the nftables ruleset fails with "Operation not permitted". The VM has no TPM device. | Product evidence. It is one cell and shows only which sources a non-root service can read. SELinux sources were not present on it. |
| Established practice (public documentation, no product named) | Device-trust signals report a key's trust level as hardware or software (OS) in a separate, explicit field. Enterprise certificate issuance with TPM key attestation grades trust by what the issuer verified: an endorsement-key allowlist, an endorsement-key certificate chain, or trust in the caller's credentials alone, which proves nothing about where the key lives. Linux compliance checks for device encryption recognise dm-crypt. Privilege-separated signers (OpenSSH privilege separation, agent sockets with peer-credential checks) keep keys out of the network-facing process. Privileged processes get start-up custody from the kernel at `execve` (a set-ID program or a credential change makes the process non-dumpable before its first instruction); an in-process `prctl` at start is the fallback, and OpenSSH's agent source marks its call as the path for Linux installs without the set-group-ID bit. | A design for this protocol. These set the norms the decisions below follow. |

Sources: [Homebrew on Linux](https://docs.brew.sh/Homebrew-on-Linux) (default prefix and bottles),
[efivarfs](https://www.kernel.org/doc/html/latest/filesystems/efivarfs.html) (four attribute
bytes, then data),
[TCG TPM 2.0 keys for device identity and attestation](https://trustedcomputinggroup.org/wp-content/uploads/TPM-2p0-Keys-for-Device-Identity-and-Attestation_v1_r12_pub10082021.pdf)
(`fixedTPM`, `fixedParent`, `sensitiveDataOrigin`),
[TPM key attestation](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/component-updates/tpm-key-attestation)
(graded attestation levels) and cryptsetup's device-mapper uuid format (`CRYPT-<type>-...` for
every type, including `VERITY` and `INTEGRITY`). The
[systemd fstab generator manual](https://www.freedesktop.org/software/systemd/man/latest/systemd-fstab-generator.html#systemd.volatile=)
defines `systemd.volatile` as a Boolean with additional volatile modes. The
[systemd syntax manual](https://www.freedesktop.org/software/systemd/man/latest/systemd.syntax.html)
lists `0`, `no`, `false` and `off` as equivalent negative settings, and the parser the generator
uses for this option,
[`parse_boolean`](https://github.com/systemd/systemd/blob/main/src/basic/parse-util.c), also reads
`n` and `f` as false and compares without regard to letter case. The kernel's
[`fs.suid_dumpable` documentation](https://www.kernel.org/doc/html/latest/admin-guide/sysctl/fs.html#suid-dumpable)
says a process that "has changed privilege levels or is execute only" is not dumpable, and
[ptrace(2)](https://man7.org/linux/man-pages/man2/ptrace.2.html) denies access without
`CAP_SYS_PTRACE` to a target whose dumpable attribute is not 1. The
[procfs documentation](https://www.kernel.org/doc/html/latest/filesystems/proc.html) defines the
`hidepid` values, and [chown(2)](https://man7.org/linux/man-pages/man2/chown.2.html) lets a non-root
owner change a file's group only to a group it belongs to.
[Homebrew's installer](https://github.com/Homebrew/install/blob/HEAD/install.sh) gives the Linux
prefix's directories group read, write and execute for the installing account's primary group.
[proc_pid_status(5)](https://man7.org/linux/man-pages/man5/proc_pid_status.5.html) defines
`TracerPid`, and the [systemd unit execution manual](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html)
defines the procfs and cgroup namespace options.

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
mechanism, the same on every host. **No at-rest protection of the key file is asserted.** The
encryption fact in section 5 describes the root volume only, not the volume that holds the key.

**Pair table.** The table is closed. Decoded values are compared exactly: no trimming, case folding,
aliases or defaults.

| `platform` | `deviceIdentityCustody` | `deviceIdentityCustodyClass` |
| --- | --- | --- |
| `macos` | `system-keychain-root-helper/v1` (unchanged) | `software-unattested` |
| `linux` | `state-file-signer-service/v1` (new) | `software-unattested` |

The Linux literal in this table is superseded by `root-key-file-root-signer/v1` (November 30 batch).

Every decoder refuses any other combination, including a crossed pair, an empty string, `null` or
`unknown`. A class is written **only** from a completed v2 commitment, through this table. It is
never derived from a literal the server assigned, from a migration or from any other record.

**The literal is a declaration too.** The agent declares its platform and literal; the server checks
only that they form a row. A modified agent could declare a row it does not implement, for example a
Linux host declaring `macos` with the root-helper literal. Its class would still be
`software-unattested`, but the stored literal would be false. The owner's approval of the claim is
the real gate on which hosts enrol. Neither the literal nor the class is evidence of the mechanism.

## 2. The Linux mechanism: `state-file-signer-service/v1`

The literal follows the macOS pattern (store, then custodian) and commits the Linux agent to the
properties below. Each has a proof in section 4. This section was written for a separate signer
account, which #61 replaced on 2026-11-28 with a root-owned 0600 key file and a root signer (see
Current decisions). Read its account and signer-service rules as historical until they are revised.

**Accounts.** Three system accounts, none of them root, none with a login shell:

| Account | Runs | Admitted by the signer |
| --- | --- | --- |
| `brewmdm` | The network-facing daemon unit only. | Yes, and only from the daemon unit (below). |
| `brewmdm-identity` | The signer service only. It holds the key. | Not applicable. |
| `linuxbrew` | Homebrew, the containment coordinator unit and every Homebrew child, including formula `post_install`. It owns `/home/linuxbrew/.linuxbrew` and is not a member of group `brewmdm`. | No. |

The package's install scripts create the accounts. Nothing runs as root at runtime, and no
capability or setuid file is added. On macOS Homebrew and the coordinator run as `brewmdm`; on Linux
they must not share the daemon's uid, because that would remove the account boundary with untrusted
Homebrew code.

**Coordinator to daemon.** The daemon unit runs with `User=brewmdm`, `Group=brewmdm` and
`SupplementaryGroups=linuxbrew`. Its root-owned unit supplies the supplementary group only to that
service; the package does not add the `brewmdm` account to `linuxbrew` in the account database.
The daemon needs the group for one thing: a non-root owner can give a file only a group it belongs
to, and the daemon itself sets group `linuxbrew` on its coordinator runtime directory and socket.
That directory is `brewmdm:linuxbrew`, mode 0750, and the sole group-accessible entry is the
daemon-bound path socket, `brewmdm:linuxbrew`, mode 0660. The group permits directory listing and
traversal and connection to that socket, not creating, renaming or removing entries. It gives
`linuxbrew` no access to the signer's socket or state, nor to daemon state, unit files or
binaries. No capability, setuid helper or other privilege is added for socket creation or access.

**What the group would let the daemon write.** The Linux Homebrew prefix is
`/home/linuxbrew/.linuxbrew`, owned and operated by `linuxbrew` through the coordinator and its
children. Membership of `linuxbrew` gives the daemon the group permission bits of every
`linuxbrew`-group file. Homebrew's installer leaves the prefix directories (`bin`, `lib`, `Cellar`
and the rest) group-writable for the installing account's primary group, so on a stock prefix the
group alone would let the daemon create, replace or remove files that Homebrew later runs as
`linuxbrew`, and read and execute everything there. Prefix modes cannot bound this, because
`linuxbrew` controls them. The daemon unit removes the reach instead: `ProtectHome=yes` makes
`/home`, and so the prefix and the `linuxbrew` home, inaccessible (`read-only` is not enough: it
still allows reading and executing); `PrivateTmp=yes` hides shared temporary files; and
`ProtectSystem=strict` leaves only the daemon's own state and runtime directories writable. With
those, the only place the group lets the daemon write is its own coordinator runtime directory. The signer has no `linuxbrew` membership and its
unit already has `ProtectHome=yes`. Neither the daemon nor the signer may read, write or execute
from the prefix, even if `linuxbrew` makes it world-writable.

The daemon requires the `linuxbrew` peer uid and the coordinator unit's exact cgroup. A
`post_install` runs in the same account and cgroup, so it can impersonate the coordinator.
Everything arriving on this channel is therefore untrusted, Homebrew-influenced observation. The
daemon validates it against the protocol and builds every framed byte itself. A signature over a
receipt or log batch attests that this device's daemon reported it, not that the content is true.
This matches macOS, where Homebrew and the coordinator share `brewmdm`.

**Peer proof, two parts in each direction.** macOS admits a caller on signed code identity and uid.
Linux has no code signature a non-root process can check. The signer checks the daemon on every
request, the daemon independently checks the signer before sending any request, and the daemon
checks the coordinator on its separate channel. Each verifier requires both:

1. **Uid.** The connected peer's `SO_PEERCRED` uid is the expected service account.
2. **Unit membership.** The verifier obtains the connected peer's `SO_PEERPIDFD` and reads
   `/proc/<pid>/cgroup` for that peer in the same PID view. It verifies the pidfd still denotes a
   live peer after the read and compares the full unified cgroup v2 path to the exact path of the
   expected system unit. The expected paths come from trusted system-unit configuration, not from
   the peer. The relevant unit cgroups are not delegated. A missing pidfd, dead peer, unreadable or
   ambiguous membership, non-unified hierarchy or path mismatch refuses the exchange. No numeric
   PID, uid-only or path-suffix fallback is allowed.

**Inspection prerequisites on both ends.** Every verifier, the caller and the server alike, must
run in the initial cgroup namespace and the initial PID namespace of the managed host or full VM,
with real procfs and visibility of the other service uid's cgroup record. This applies to the daemon
checking the signer as well as the signer checking the daemon, and to the daemon checking the
coordinator. Root-owned system units must preserve that view:

- Neither the daemon unit nor the signer unit sets `ProtectProc=` to `noaccess`, `invisible` or
  `ptraceable`, and the procfs each sees carries no `hidepid` mount option other than `off`,
  whatever its `gid=` says. Each of those values hides another uid's `/proc/<pid>` from the
  verifier; `ptraceable` hides every peer, because neither service can trace the other.
- Both keep `ProcSubset=all`: the signer reads the kernel command line and the daemon's collector
  reads `/proc` uptime.
- Neither private nor strict `ProtectControlGroups` is acceptable, because those modes change the
  cgroup namespace. A read-only cgroup mount with `ProtectControlGroups=yes` is compatible if it
  preserves the initial view.

Unit configuration is not proof, because a host-wide mount option or a drop-in can change the view.
Before its first peer check, each verifier checks its own view: `/proc` is procfs by `statfs` magic,
the `/proc` entry in `/proc/self/mountinfo` shows no `hidepid` option (the kernel omits it only when
it is `off`), and the `/proc/self/ns/cgroup` and `/proc/self/ns/pid` links name the kernel's fixed
initial namespace inodes (`0xEFFFFFFB` and `0xEFFFFFFC`). An unavailable or unproven view is a
refusal, not permission to weaken peer authentication, turn off dumpability protection or add
inspection privilege. No process memory or executable access is required.

The daemon unit keeps that cgroup to the daemon binary alone:

- it has no `ExecStartPre=`, `ExecStartPost=`, `ExecReload=`, `ExecStop=` or `ExecStopPost=`, and
  sets `KillMode=control-group`, so no helper process or surviving child shares the cgroup;
- the daemon installs a seccomp filter refusing `execve` and `execveat` with
  `SECCOMP_FILTER_FLAG_TSYNC`, so it covers every thread, before it reads any request input;
- the unit file is root-owned and not writable by any of the three accounts, and the daemon binary
  is root-owned with mode 0711: executable by `brewmdm`, readable and writable by none of the
  three (see the start-up gate below). The daemon never opens its own executable.

**Start-up attach window.** `execve` normally leaves a process dumpable by its own uid, and a
non-root process of the same uid may then attach with `ptrace`, write `/proc/<pid>/mem` or use
`process_vm_writev` until the process disables dumpability. For the daemon that is a window between
`execve` and its first `prctl`: a same-uid process can kill the daemon, wait for the restart and
attach inside it, then detach before the gate reads `TracerPid`. No check the daemon makes after
it starts running can see that, so the window is closed in the kernel at `execve`:

- The service manager changes the child from root to `brewmdm` before `execve`. The kernel resets
  dumpability to `fs.suid_dumpable` on that credential change, and root cannot be traced by a
  non-root process before it.
- The binary is execute-only for `brewmdm` (mode 0711 above). When a process executes a program it
  cannot read, the kernel again sets dumpability to `fs.suid_dumpable` instead of making it
  dumpable by its owner.
- So, unless `fs.suid_dumpable` is 1 or the daemon holds a capability that lets it read the
  binary, the daemon is never owner-dumpable from the uid change onwards, and the kernel refuses
  every same-uid non-root attach or memory access whatever Yama says.

This is how privileged processes get start-up custody (Evidence): from the kernel at `execve`,
with an in-process `prctl` only as the fallback. A set-ID bit or file capability would also do it,
but this design adds neither, and an execute-only file grants nothing.

**Launch prerequisites, checked outside the daemon.** The kernel's protection holds only if the
launch was safe, and the daemon cannot prove that about itself: on an unsafe launch a same-uid
process can attach before the gate, rewrite the daemon, run `PR_SET_DUMPABLE(0)` in it and detach,
and every later in-process check then passes. So the signer, which the daemon account cannot
modify, checks the launch prerequisites, and an unsafe launch never gets a signature:

1. The daemon binary, at the path the daemon unit's `ExecStart=` names in the signer's trusted
   configuration, is a regular file owned by root with mode exactly 0711 and one link, and every
   directory from `/` down to it is owned by root and not writable by group or other.
2. `/proc/sys/fs/suid_dumpable` reads `0` or `2`. Both leave the daemon not owner-dumpable, which
   is what `ptrace` checks; `2` is a common distribution default for crash reporting, so refusing
   it would refuse stock hosts for no gain. `1` or an unreadable value refuses.
3. The daemon peer's `/proc/<pid>/status` shows `CapInh`, `CapPrm`, `CapEff`, `CapBnd` and `CapAmb`
   all zero and `NoNewPrivs` 1. With `CAP_DAC_READ_SEARCH` or `CAP_DAC_OVERRIDE` a process can read
   the 0711 binary, so `execve` would leave it owner-dumpable. A process can only drop
   capabilities, so this read shows the present; the daemon unit's empty `CapabilityBoundingSet=`,
   absent `AmbientCapabilities=` and `NoNewPrivileges=yes` are what make it true at launch.

The signer checks these when it starts, and fails its own start if any is false. The daemon unit
has `Requires=` and `After=` on the signer unit, so systemd does not start the daemon when the
signer fails, and restarts the daemon whenever the signer is explicitly restarted. The signer checks
them again before it answers each new daemon connection. A failure there refuses that connection
and every later one until the signer is restarted, which also restarts the daemon, so a daemon
launched during a misconfiguration is never served after the fix.

Why the signer, not a root `ExecStartPre=+` check in the daemon unit: the owner's signer ruling
permits no root or extra privilege at runtime, the daemon unit has no start helpers, and a
`brewmdm`-uid check could be attached to like the daemon itself. The signer already decides on
every connection whether a daemon gets signatures, as the macOS root helper does, so the check
sits at that decision. All three prerequisites can change only by root, so their state at
connection is their state at launch unless root changed them in between. Root changing them back
and forth while the signer runs, unseen by any connection, is outside this design's protection;
after fixing a prerequisite, restart the signer.

**Daemon startup gate.** Before starting workers, reading request input, opening its coordinator
listener or contacting the signer (even for the public key), the daemon runs an early gate in its
own single-threaded process, in this order:

1. `prctl(PR_GET_DUMPABLE)` must succeed and return a value other than 1. A value of 1 means the
   binary was readable, the daemon held a capability or `fs.suid_dumpable` is 1.
2. `prctl(PR_SET_DUMPABLE, 0)` must succeed, so neither tracing nor core dumps depend on
   `fs.suid_dumpable` from here on.
3. Only then it reads its own `/proc/self/status` from the trusted procfs view above. The one
   complete `TracerPid` field must be exactly zero as a parsed decimal PID.

A dumpable value of 1, a failed `prctl`, a nonzero `TracerPid`, a missing or duplicate field,
invalid or incomplete data, a failed read or an untrusted view aborts startup with a fixed error and
no access to signing. No earlier sample can satisfy step 3. The gate is defence in depth, not the
proof of a safe launch: a daemon already modified before the gate can make every step pass, which
is why the signer checks the launch prerequisites. Unmodified, step 1 stops a daemon launched
unsafely, and step 3 catches a tracer the kernel admitted anyway, which needs `CAP_SYS_PTRACE`:
root is outside this design's protection, but its tracer is refused, not trusted. Disabling
dumpability does not detach a tracer already present, so the read comes after step 2 and no tracer
can attach between the read and the hardening.

A same-uid process can still signal the daemon: killing or stopping it denies service but gives no
access to the key or the signer. `brewmdm` has no login and only the daemon unit runs as it, so
such a process already means root acted or a process left the daemon's cgroup. Section 4 requires
evidence for the launch prerequisites, the start-up race, the gate ordering and the post-hardening
boundary.

**Socket.** The signer binds and listens itself; there is no `.socket` unit. Peer credentials on
a Unix socket are those of the process that called `listen()`, so socket activation would give the
daemon the system manager's credentials (uid 0 and pid 1), not the signer's. The signer's unit has
`RuntimeDirectory=brewmdm-identity`. The signer makes that directory `brewmdm-identity:brewmdm`,
mode 0750 (its unit carries `SupplementaryGroups=brewmdm` for this alone). Neither `brewmdm` nor `linuxbrew` can write there. The signer unlinks any stale socket it
owns and binds one path socket, `/run/brewmdm-identity/signer.sock`, mode 0660, group `brewmdm`.
No abstract socket. The daemon checks the other end: before it sends any request, including the
enrolment public-key request, the server's `SO_PEERCRED` uid must be `brewmdm-identity` and its
`SO_PEERPIDFD` cgroup must be the signer unit's. It refuses anything else. So a process that
manages to listen somewhere cannot answer the public-key request with its own key.

**Purposes.** The closed purpose set is enumerated, not borrowed from another platform. The caller
names one purpose per request. The Linux signer signs only bytes that parse as that purpose's
protocol framing: the exact signing domain, the frame layout and the frame count named here.
Anything else is refused.

| Purpose | Frame count read from |
| --- | --- |
| `device-authentication-v2` | `schema/device-authentication-limits.v2.json`, `signedFrames` |
| `device-enrollment-commitment-v2` | `schema/device-enrollment-commitment-v2-limits.v1.json`, `signedFrames` |
| `endpoint-log-batch-v1` | `schema/endpoint-log-stream-limits.v1.json`, `signedEnvelopeFrames` |
| `version-lock-application-receipt-v1` | `schema/version-lock-visibility-limits.v1.json`, `signedFrames` |

`device-lifecycle-v1` is **not** admitted on Linux. Its proof kinds are key rotation and
re-enrolment, which need a second key, and this design has one key and no staging operation. Linux
v1 has no key rotation and no re-enrolment: the Linux signer refuses the purpose, and the control
plane refuses every rotation and re-enrolment request from a Linux endpoint before any mutation.

Even so, the signer is a **signing oracle for the admitted caller** within those
purposes: it cannot tell a genuine server challenge from a forged one. A compromised daemon can get
valid signatures for any well-formed message of those purposes, as on macOS. Unlike the macOS root
helper, which signs any bounded bytes, the Linux signer cannot be used to sign bytes outside the
purposes.

**Key file.**

- Under `StateDirectory=brewmdm-identity` with `StateDirectoryMode=0700`. The signer unit has no
  network (`PrivateNetwork=yes`, `RestrictAddressFamilies=AF_UNIX`), `NoNewPrivileges=yes`, an
  empty capability bounding set, `ProtectSystem=strict`, `ProtectHome=yes` and no core dumps.
- **Persistent backing only.** The state directory must be on an allowlisted persistent local
  filesystem (ext4, XFS or btrfs, by `statfs` magic). Before key use or creation, inspect the trusted
  kernel command line. `systemd.volatile` must be absent, or every occurrence must have a value
  that systemd's boolean parser reads as false: `0`, `no`, `n`, `false`, `f` or `off`, in any letter
  case. The manual lists four of these; the parser decides, and refusing a spelling it accepts
  would refuse a non-volatile host. Accepting one an older parser does not know is still safe,
  because systemd ignores an unparsable value and every other occurrence must be false too. Refuse
  bare, empty, unrecognised or volatile values and unreadable or ambiguous input. Also refuse other filesystems, including tmpfs,
  ramfs, overlayfs and squashfs. An allowed filesystem on volatile media (zram, a RAM disk or a
  loop file on tmpfs) can still pass this check; this is why the reboot proof is required.
- **Atomic order.** The signer is the sole writer. It may generate a key only in a verified clean
  state directory with neither a key nor a marker, and no interrupted-creation remnants. Generate
  in memory and durably publish the generation marker, which records the generated public point,
  **before** writing the private key file. For each publication, create an exclusive no-follow
  regular file at a temporary name with mode 0600, `fsync` the file, install its final name
  atomically without replacing anything and `fsync` the directory. Do not return a public key or
  sign until both objects are durable and validated. The two publications are not one atomic
  rename; an interruption can leave a durable marker with no key, which is a refusal.
- **Fail closed on open.** The key and marker must be regular files opened with `O_NOFOLLOW`, owned
  by the signer account, mode exactly 0600, with one link, in a directory with the exact owner and
  mode. Reject non-regular files without blocking on them. The key must decode to a valid P-256 key
  whose public point equals the one in the marker. A restart must verify and establish durability
  before using even a complete pair. An absent marker with a present key, an absent key with a
  present marker, invalid state or a mismatch is a fixed, secret-free error. Neither object is
  silently reconstructed or replaced. Because the marker is always durable before the key exists,
  the signer's own writes never leave a key without a marker. A key found with no marker is
  therefore foreign or damaged state: the signer refuses and never writes a marker for it, since
  that would adopt a key of unknown origin as its identity.
  If all signer state is lost, the signer cannot distinguish loss from first use. A surviving
  daemon binding must refuse a different public key, and a new identity never inherits the old
  enrolment.
- **Recovery.** The only recovery is a fresh identity. An administrator, as root, runs the Linux
  agent's documented reset, which removes the signer's state directory and the daemon's binding
  together. The owner retires the old endpoint, and the host enrols as a new device through a new
  claim and owner approval.
- **No secret exposure.** No private bytes in argv, the environment, logs, the journal or a core
  dump.

**What the class does not claim.** It does not protect against root or a kernel compromise, it says
nothing about the key at rest, and it has no hardware binding. Like the macOS root helper, it is a
software key that the network-facing process cannot read. One class means one thing on both
platforms.

**Why a separate signer.** The daemon parses untrusted input (control-plane responses, Homebrew
JSON). If it held the key file, an attacker who compromised it could copy the identity to another
machine. With the signer, the attacker gets only the oracle above.

**No enrolment inside a container.** A container namespace is not a managed host. The Linux agent
refuses enrolment when systemd reports a container environment. This rule lives in the Linux
agent; the protocol carries no field for it.

## 3. Enrolment wire shapes

The successor inventory from the November batch stands, with these additions. All records are
closed, every named member is required and non-null, and every existing schema, limits file, signed
byte and vector stays as it is.

| Record | Change |
| --- | --- |
| `device-enrollment:v3`, `$defs.interactiveClaimInitiation` | `protocolVersion: 3`, adds `platform` and `deviceIdentityCustody`. The agent declares the pair from its key backing. Before it allocates a pending claim or a preapproval challenge, the server checks the pair against the pair table, the Linux refusal (section 4) and the duplicate-key refusal below. It keeps the exact pair with the raw claim `bodyDigest`. |
| `device-enrollment-record:v2` | Required `platform`, `deviceIdentityCustody` and `deviceIdentityCustodyClass`. The schema is a `oneOf` of the exact pair-table rows, so a class can only be the one its row gives. The server builds this record from the table; the agent never sends a class. |
| `device-enrollment-platform-prefix-proposal:v2` | Required `platform`, `deviceIdentityCustody` and `homebrewPrefix`, with the pair equal to the retained claim pair. macOS keeps `/opt/homebrew`. **Linux is now exactly `/home/linuxbrew/.linuxbrew`**, Homebrew's default Linux prefix and the one its bottles are built for. This replaces v1's "anything but `/opt/homebrew`". |
| `device-enrollment-commitment:v2`, `challenge` and `submission` | `protocolVersion: 2`. Adds `deviceIdentityCustody` to both key sets. One length-prefixed UTF-8 custody frame sits between the `platform` and `homebrewPrefix` frames; the other frames keep their relative order. The signed domain, method and route stay. A v2 proof is never retried as v1. |
| Completion receipt and `enrollment-binding.v5` | As in the November batch: the receipt repeats `platform`, `homebrewPrefix` and `deviceIdentityCustody` from the immutable completion row, including on replay. The agent compares it with its retained context before it writes the signed local binding. |

Equality runs at every boundary the November batch names: initiation, proposal, challenge,
submission, completion, receipt and replay. Each check runs under the existing claim lock, before
any challenge is consumed and before any endpoint or receipt state changes. A replay returns the
stored receipt only when the request fingerprint, claim, device, key, revision and triple all match.

**Duplicate claim keys.** A VM image cloned before enrolment carries one key into every clone. The
server must refuse a new claim whose public key matches an enrolled endpoint or another pending or
approved claim, before allocation. The refusal is a uniqueness constraint on the key fingerprint
across endpoints and live claims (or a check under one lock that covers both), never check then
insert, so two clones racing cannot both get in. A device that re-initiates with its own key while
its claim is still live is refused too: it resumes that claim with the claim secret it holds, or,
if it lost the secret, waits until the claim expires or the owner rejects it. This is a new
control-plane obligation (section 9); this document does not claim that the current code already
does it.

**Explicit unknown in the control plane's read model.** Every endpoint read surface (API, OpenAPI,
console, exports) carries `deviceIdentityCustodyClass` as a required, non-null value from the closed
set `software-unattested | unknown`. It is `unknown` for every endpoint whose custody did not arrive
through a v2 commitment: legacy claims where the server assigned the constant, the
migration-classified macOS cohort, and preauthorised enrolment. It is never derived from platform,
literal, agent version, facts or a migration default, and existing rows are not backfilled. Nothing
in this batch can produce `hardware-attested`, so no read surface, group or compliance rule may
treat any device as having a hardware-bound identity.

**Preauthorised enrolment** keeps its macOS-only custody constant. Linux preauthorised enrolment
stays refused and is out of this batch.

## 4. Gates, proofs and the Linux refusal

Gates 3 to 5 below are historical. Current decisions replaces the matrix with the CI qualification
scope and drops the extra security pass. The custody proofs were written for the three-account
layout and need revising with section 2. The code-level Linux refusal still stands.

Nothing in this batch is cut before the two evidence gates in Status and the review below pass.
After the cut the Linux pair is decodable, but Linux enrolment is still not admitted. The control
plane keeps its code-level refusal of every platform but macOS at the consumption challenge and at
completion, and must add the same refusal at v3 initiation (earlier initiations carry no platform),
before any allocation or mutation. There is no environment variable, configuration key or operator
switch for it, because a switch would let a default stand in for proven custody.

**Before the cut**, all of these must exist:

1. Independent review of the amended design, before implementation work starts. (Not met: no
   design review was held. A reviewer's reading of the cut does not satisfy it.)
2. The Linux agent's signer and facts collector, built against that reviewed design. (The same for
   the signer; the collector is #60's.)
3. **#61 gate:** that reboot-persistent implementation passes the native host or full-VM matrix in
   the macOS agent's `docs/linux-device-security-and-custody-cell-specification.md`, including the
   same public key after a full guest reboot, and the custody proofs below, on every cell.
4. **#60 gate:** the collector's evidence bundles on the same matrix support every member and
   value in section 5, including an observed SELinux host. A member the evidence does not support
   is removed by a superseding document before the schema is written.
5. A fresh independent security review of the exact Linux agent commit and of this document as
   then amended.

**Lifting the refusal**, after the cut and the repins (held for custody until the owner confirms), is its own control-plane pull request. It
cites the evidence above and the control plane's own proofs from section 9.

**Custody proofs.** Except for the synthetic startup regression below, these run under real
systemd with all three accounts. Each must fail on code that lacks the property:

- **caller uid:** a `brewmdm-identity` or `linuxbrew` peer is refused by the signer, including a
  Homebrew `post_install`; socket permissions are not a substitute for that uid check;
- **caller unit:** a `brewmdm`-uid process outside the daemon unit is refused by the signer;
  the daemon's own `execve` after startup fails on every thread;
- **startup regression (synthetic):** drive the startup gate with a controlled earlier-observation
  event and a fixture that would report zero before hardening but a nonzero `TracerPid` after it.
  Assert that the earlier observation cannot satisfy the gate, the dumpable value is read before it
  is changed, dumpability is disabled before the authoritative read, and the nonzero result aborts
  before readiness, listener or signer access. A dumpable value of 1 at entry, missing, unreadable,
  malformed and duplicate values, untrusted procfs and a failed `prctl` must also abort. A valid
  non-1 entry value and a post-hardening zero are the positive control;
- **start-up race (live):** with `ptrace_scope` at 0, a `brewmdm`-uid process outside the daemon
  unit (the harness starts it as a separate transient unit) kills the daemon, waits for the
  restart and, from the first moment the new PID is visible, repeatedly tries `PTRACE_SEIZE`,
  `PTRACE_ATTACH`, opening `/proc/<pid>/mem` for writing and `process_vm_writev` until the daemon
  is ready. No attempt succeeds, each fails with the kernel's denial code for that operation, and
  the daemon starts normally: `EPERM` for `PTRACE_SEIZE`, `PTRACE_ATTACH` and `process_vm_writev`
  (which maps the memory-access refusal to `EPERM`), and `EACCES` for the `/proc/<pid>/mem` open.
  `ESRCH` counts only when the target has already exited, and ends that round. Run it with
  `fs.suid_dumpable` at 0 and at 2. Two controls show the harness can hit the window, so a pass is
  not a timing miss: with a test build that pauses before its gate, started without the signer,
  and the binary installed readable (0755), the same process must attach, and that daemon left
  unmodified must then abort at step 1; and on the correct install, a root tracer attached during
  the pause must make the daemon abort at the `TracerPid` read;
- **launch prerequisites:** under real systemd, each of these, made before boot and then again
  while both services run, must leave the daemon without a signature: the daemon binary mode 0755,
  0751 or 0715, owned by `brewmdm`, with a second hard link or under a directory writable by
  `brewmdm`; `fs.suid_dumpable` set to 1; and a drop-in giving the daemon
  `AmbientCapabilities=CAP_DAC_READ_SEARCH`. Before boot, the signer fails its start and systemd
  does not start the daemon. While running, the next daemon connection is refused, later ones stay
  refused after the setting is put right, and only a signer restart, which restarts the daemon,
  restores service. Include an attacker that attaches during an unsafe launch, sets the daemon
  non-dumpable and detaches: its gate passes, and the signer still refuses it;
- **post-hardening isolation:** separately prove that outside same-uid non-root tracing and
  process-memory writes are denied without relying on Yama restrictions (`ptrace_scope` is 0);
- **coordinator channel:** verify the daemon's service-only supplementary group and the exact
  directory and socket ownership and modes. The coordinator can connect but cannot change the
  directory. The same uid outside the coordinator unit is refused. Prove the daemon and signer
  cannot list, read, write or execute anything in the Homebrew prefix, on the installer's
  group-writable layout and after `linuxbrew` makes the prefix mode 0777, and that the daemon can
  write nowhere outside its own state and runtime directories. The coordinator cannot access
  signer or daemon state;
- **inspection and namespaces:** in both directions between daemon and signer, the shipping
  non-root units can read the peer's cgroup in the initial view, including the non-dumpable
  daemon. An unavailable pidfd, hidden or unreadable procfs, non-initial cgroup namespace,
  non-initial PID view or non-unified cgroup hierarchy causes refusal, including before the
  daemon sends its public-key request. Fixtures include `ProtectProc=noaccess`, `invisible` and
  `ptraceable` added by drop-in to the daemon unit and then to the signer unit, and a `/proc`
  remounted with `hidepid=invisible` and a `gid=` the verifier belongs to; each refuses at the
  verifier's own view check. Apply the same admission check to the coordinator channel;
- **socket directory:** the directory is `brewmdm-identity:brewmdm` mode 0750, and the `brewmdm`
  and `linuxbrew` accounts cannot create, unlink or rename anything in it; no abstract socket is
  opened;
- **server identity:** the daemon refuses a listener whose `SO_PEERCRED` uid is not
  `brewmdm-identity` or whose cgroup is not the signer unit's, including a listener started by a
  `.socket` unit (uid 0), and including for the enrolment public-key request; the genuine signer
  is accepted;
- **purposes:** each of the four admitted purposes signs its well-formed framed bytes; bytes with
  another purpose's domain, a wrong frame count or no framing are refused, as are
  `device-lifecycle-v1` and an unknown purpose;
- **persistence:** the same public key after both services restart and after a reboot;
- **backing:** refusal to use or create a key on tmpfs, ramfs, overlayfs or squashfs, or with
  a volatile, unknown or unreadable boot setting. On allowed backing, an absent `systemd.volatile`
  or any of `0`, `no`, `n`, `false`, `f` and `off`, including an upper-case spelling such as `NO`,
  passes this check; a bare entry, and a false entry alongside a volatile or unknown entry, do not;
- **file checks:** refusal of a key file with the wrong owner, mode 0640 or 0644, a symlink, a
  second hard link or a non-regular file, a truncated key, or a key whose public point does not
  match the stored one;
- **crash safety:** interrupt initial creation at each temporary write, file sync, name publish
  and directory sync for the marker and key. No key is published ahead of a durable marker; restart
  yields a complete verified pair, a clean pre-creation state, or a fixed refusal, never partial
  custody or a replacement key. No public key or signature is returned before both syncs complete;
- **no replacement:** delete just the key and then, in a separate fixture, just the marker. Each
  leaves the signer refusing and generating nothing. A malformed marker or one recording a
  different public point also refuses. Only the root-run reset restores a clean state;
- **no exposure:** no private bytes in the journal, argv or environment.

## 5. Device facts v3

`urn:brewmdm:protocol:device-facts:v3`, `hashRevision: brewmdm.device-facts/v3`. Facts v1 and v2
keep their bytes, digests and readers, and v2 stays macOS-only through its `operatingSystem.name`
constant.

**One discriminator for the whole record.** v3 adds a required top-level `platform`
(`macos | linux`) that selects a closed branch for every member. This replaces the November batch's
`security.platform`: the Linux branch differs in `operatingSystem`, `security` and the top-level
optional members, so one top-level discriminator lets each decoder pick the branch before it reads
anything else. `operatingSystem.name` must be `macOS` with `macos` and `Linux` with `linux`. A
crossed pair, an unknown platform or a member from the other branch refuses the whole report.

**Platform of record.** After strict decoding and session authentication, the report's `platform`
must equal the endpoint's immutable platform of record before insert or replay. That is the signed
platform where one exists. For the legacy macOS cohort it is the approved `macos` classification.
**This changes a November 25 rule**, which said the classification does not supply a platform for a
facts report. The change is deliberate: facts confer no authority, and the classification can only
say `macos`, so it admits only the branch v2 already admits. A Linux report needs a signed `linux`
platform. A v3 report from an endpoint with no platform of record is refused.

**macOS branch.** The v2 members, types and null meanings are unchanged, plus `platform: "macos"`. A
macOS `null` still means applicable but not collected. `daemonPrivacyGrants`,
`configurationProfiles` and `homebrewPrefixObservations` stay macOS-only.

**Linux branch, common members.** In these members `null` means the source was missing,
unreadable, malformed or over its byte bound. It is never a statement about the device. A source
value over its bound becomes `null`; it does not refuse the report.

| Member | Linux value |
| --- | --- |
| `operatingSystem` | `{name: "Linux", distributionId, version, kernelRelease}`. `distributionId` is os-release `ID` matching `^[a-z0-9._-]+$`, or `null`. `version` is os-release `VERSION_ID`, or `null`. `kernelRelease` is the exact `uname` release, required and non-null. There is no `build` member: nothing stands in for a macOS build. |
| `hardware` | The v2 keys and types. `architecture` maps `x86_64` to `x86_64` and `aarch64` to `arm64`; on any other machine the collector produces no report. `modelIdentifier` is DMI `product_name`, `chip` is the CPU model name where the kernel gives one, and memory and storage come from the kernel and the root filesystem. `marketingName` is `null`. `serialNumber` is `null`: the DMI serial is root-only and this batch adds no privileged read. |
| `runtime` | The v2 keys and types: uptime and boot time from `/proc`, the system locale without codeset or modifier, and the IANA zone that the `/etc/localtime` link names. |

**Linux branch, security.** Each member is required and is a closed string. None is nullable: an
explicit `unknown` takes the place of null, so not applicable, not collected and off can never be
confused.

| Member | Values | Positive rule (any other outcome is `unknown`) |
| --- | --- | --- |
| `uefiSecureBoot` | `enabled`, `disabled`, `not-uefi`, `unknown` | The single data byte after the four attribute bytes of the 5-byte `SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c` file in efivarfs: `1` is `enabled`, `0` is `disabled`. `not-uefi` only when `/sys/firmware` is present, `/sys/firmware/efi` is absent and the host is not a container. |
| `kernelLockdown` | `none`, `integrity`, `confidentiality`, `unknown` | The bracketed mode in `/sys/kernel/security/lockdown`. Also `none` when securityfs is mounted and `/sys/kernel/security/lsm` is readable and lacks `lockdown`. An unmounted or unreadable securityfs is `unknown`. |
| `selinux` | `enforcing`, `permissive`, `not-active`, `unknown` | With `selinux` in the readable LSM list, `/sys/fs/selinux/enforce` reads `1` or `0`. `not-active` when the readable LSM list lacks `selinux`. |
| `appArmor` | `enabled`, `not-active`, `unknown` | `enabled` when the readable LSM list has `apparmor` and `/sys/module/apparmor/parameters/enabled` is `Y`. `not-active` when the readable LSM list lacks `apparmor`. `enabled` says the module is active, not that any profile enforces: a non-root read of the profile list is refused. |
| `rootVolumeEncryption` | `dm-crypt`, `none`, `unknown` | Find the root filesystem's backing block devices: the device number in `/proc/self/mountinfo`, or for btrfs, whose device number is anonymous, the members under the one `/sys/fs/btrfs/<fsid>/devices` directory that contains the mount source device. If no directory or more than one matches, the result is `unknown`. Walk every device chain through the sysfs `slaves` links, including through md RAID. For device-mapper nodes, only `dm/uuid` prefixes `CRYPT-LUKS1-`, `CRYPT-LUKS2-`, `CRYPT-PLAIN-`, `CRYPT-BITLK-` and `CRYPT-TCRYPT-` count as encrypting. Only `CRYPT-VERITY-`, `CRYPT-INTEGRITY-`, `LVM-`, multipath `mpath-` and kpartx `part<N>-` pass through without counting. Any other prefix, including other `CRYPT-` types such as `CRYPT-LOOPAES-` or `CRYPT-FVAULT2-`, or an absent or unreadable UUID, makes the result `unknown`, even after finding an encrypting node. `dm-crypt` requires a complete recognised walk and an encrypting node on every chain. `none` requires every chain to reach physical devices without one. A partly encrypted set, a root on ZFS, overlay, network or loop storage, or any unreadable link is `unknown`. |

`rootVolumeEncryption` describes the root volume only. It says nothing about other mounts, such as a
separate `/var` that holds the signer's key, and nothing about unlock strength: a LUKS root that
unlocks without a passphrase still reads `dm-crypt`.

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
  65, a `distributionId` with a character outside its pattern, and a `null` `kernelRelease`.
- **Collector fixtures (Linux agent, not protocol vectors).** Sysfs trees for root on
  `CRYPT-LUKS2-` under LVM (`dm-crypt`), `CRYPT-VERITY-` (`none` when nothing beneath encrypts),
  `CRYPT-INTEGRITY-` under `CRYPT-LUKS2-` (`dm-crypt`), `CRYPT-INTEGRITY-` alone (`none`), a
  two-member btrfs with one encrypted member (`unknown`), an ambiguous btrfs mapping
  (`unknown`), a `CRYPT-LOOPAES-` node (`unknown`), a device-mapper node with no UUID (`unknown`),
  an unrecognised prefix below `CRYPT-LUKS2-` (`unknown`, not `dm-crypt`), an unrecognised prefix
  above a plain disk (`unknown`, not `none`), and `CRYPT-LUKS2-` over md RAID members (`dm-crypt`).

## 9. Consumers and the cut sequence

| Consumer | Disposition |
| --- | --- |
| Protocol | Schemas, both limits files, generated Go, Swift and TypeScript, hand-written strict decoders that refuse every case in section 8, signed-byte builders and `just release-prepare`. |
| Agent core | Behaviour unaffected: it holds inventory and build metadata, with no enrolment or facts code. Repin, then read back `compiledProtocolRevision` against the pin and run the inventory fixtures. |
| macOS agent | Custody mechanism and key unchanged. Adopting commitment v2 adds one value, `device-enrollment-commitment-v2`, to the root helper's closed purpose enum. That is a root-helper change, but it adds no capability, since the helper's signing behaviour stays the same. It sends its existing literal in initiation v3, proposal v2 and commitment v2. Facts v3 adds only `platform: "macos"`. Until it adopts them, the control plane keeps reading its v2 reports. A repin alone proves compilation, not reading. |
| Linux agent | After independent design review: the three-account layout, the signer service binding its own socket, the coordinator channel, the root-run reset, the enrolment client on initiation v3 and the collector for the Linux v3 branch, with the section 4 proofs, the collector fixtures and the matrix evidence. It refuses enrolment in a container and has no key rotation or re-enrolment. |
| Control plane | Decodes by revision with no fallback. Applies the pair table, the Linux refusal and a **new duplicate claim key refusal** (a uniqueness constraint) before allocation. Refuses every key rotation and re-enrolment request from a Linux endpoint. Persists the exact triple, and shows the class or `unknown` on every read surface, writing a class only from a v2 commitment. Dispatches facts v3 with the platform-of-record check before insert and replay, and refuses a report from an endpoint with none. Switches console detail panels, exports, groups, fleet summaries and compliance rules on `platform`, tested with mixed-platform fixtures. Never renders a macOS-only row for Linux, and never exports `unknown` as `false`. |

1. Freeze this amended design and get independent design and security review before
   implementation. The owner has since replaced the separate signer account with a root-owned 0600
   key file (Current decisions).
2. The Linux agent builds the signer and the collector against the frozen, reviewed design.
3. The qualification checks in Current decisions pass. If the evidence changes any member, a
   superseding document comes first.
4. Only then, cut the protocol in one pull request, in the order the protocol's `AGENTS.md` sets
   out, giving one immutable SHA.
5. (Held for custody until the owner confirms.) Repin agent core and read back its revision. The root tags that core release.
6. (Held, as step 5.) Repin the macOS and Linux agents to the core tag and the same protocol SHA. Then repin the
   control plane, counting every pin site as its `AGENTS.md` describes.
7. (Held, as step 5.) Consumer pull requests read the new shapes behind the revision dispatch. Linux stays refused.
8. (Held, as step 5.) The control-plane pull request that lifts the refusal lands last.

## Out of this batch

Hardware-attested custody and any use of a TPM, Secure Enclave, a firewall fact, AppArmor profile
enforcement, the hardware serial on Linux, Linux preauthorised enrolment, Linux Homebrew prefix
observations, container enrolment, and any authority derived from facts. Sections 3 and 4 of the
November batch (offline mirror manifest and attestation configuration) are unchanged and are not
part of this cut.
