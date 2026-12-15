# Version-lock reader advertisement

Version locks are advisory. A client may advertise the existing
`version-locking-visibility/v1` token only if it can read a signed effective
policy with or without the lock assignment. Reading the assignment locally
is not proof that the client authenticated with this capability.

The [tagged candidate v5 schema](../schema/reader-capability-candidate.v5.schema.json)
requires the lock token and allows the preceding candidate's vocabulary in the
same strictly increasing UTF-8 order, without duplicates. Older candidates
remain closed. The existing device-authentication ingress, depth, node and
set bounds still apply. Authentication v2 still signs the digest of the exact
candidate request bytes, including the tag. The set digest still hashes the
same framed vocabulary and domain; it does not include the tag or establish
authority. A server must separately admit the advertised set.

In [effective policy v3](../schema/effective-policy.v3.schema.json), an omitted
`versionLockAssignment` is the only valid encoding of absence. An explicit
null is malformed, not a clear. An assignment remains bound to the exact
revision, manifest digest and snapshot and needs the lock reader. Nothing in
this batch changes the signature preimage, grants package execution, selects
a group or activates a new client or server reader.
