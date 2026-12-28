# Ubuntu security updates in Linux device facts

Linux v5 adds a read-only Ubuntu security assessment to the existing
authenticated device facts report. It preserves the Linux v3 operating
system, hardware, runtime and security members, including their null rules.
The closed record uses `brewmdm.device-facts/v5`, platform `linux`,
distribution ID `ubuntu` and version `24.04`. V1 through v4 stay unchanged.
No other platform sends this revision.

## Assessment

The required `ubuntuSecurityUpdates` object has one of three shapes.

* `{"state":"stale"}` means the local security indexes or observation expired.
* `{"state":"unavailable"}` means the collector could not establish a
  complete answer. Neither of these states contains package rows.
* `state` of `complete` requires exactly `observedAt`, `indexExpiresAt`
  and `updates` alongside it. Only a fresh, complete, empty array means
  there were no updates. An older Linux v3 record means not reported.

All three timestamps in v5, including the outer `collectedAt`, are UTC
calendar times with second precision in the form `YYYY-MM-DDTHH:mm:ssZ`.
For complete assessments, `observedAt` is at or before `collectedAt`,
within the maximum assessment age. The index expires strictly after
collection and within the maximum index lifetime from observation.
Readers must recheck age and expiry when displaying a stored result.

Each update contains exactly `name`, `architecture`, `installed`, `candidate`
and `eligibility`. Package identities are unique pairs of binary package name
and Debian architecture. Architecture includes foreign architectures and
`all`. Never conflate it with the hardware architecture. Versions use Debian
syntax as bounded by the schema. Installed and candidate versions must
differ. The endpoint uses APT to select a newer security candidate before
reporting. Eligibility is `eligible`, `held` or `blocked` and grants no
execution or installation authority.

## Bounds and compatibility

`schema/device-facts-v5-limits.v1.json` owns ingress, depth, aggregate node,
row, string, age and lifetime limits for the new fields. V1 and v3 limits
still govern inherited fields. Reject duplicate members and malformed bytes
on original input. Never truncate a large assessment into a complete one.
Report unavailable instead. The server still hashes original request bytes
for replay. V5 canonical bytes include the revision and assessment.

Go, Swift and TypeScript consume the same vectors. Agent core projects a
bounded assessment onto validated Linux facts. The Linux product reads
cached APT evidence under an unprivileged account. A server which predates
v5 can still receive ordinary Linux facts. The control plane keeps the
existing authenticated session, platform check and owner permission.
The Mac agent keeps its current writer. This adds no package command,
refresh, operation capability, credential or new endpoint.
