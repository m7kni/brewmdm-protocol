# Security policy

## Supported versions

Until version 1.0, only the most recent released minor line receives security
fixes. Consumers should pin the full release commit and monitor repository
security advisories.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting for this repository. Do not open a
public issue containing an exploit, sensitive fleet data, credentials, or an
unreleased protocol weakness.

Include the affected schema ID and release commit, the observed and expected
behavior, a minimal reproducer, and any known impact. Maintainers will
coordinate disclosure through a GitHub security advisory. No response-time or
embargo promise is made until the project has a staffed security team.

## Protocol security boundary

These packages validate and canonicalize untrusted wire values; they do not
authenticate peers or grant application authority. Wire-ingress APIs enforce
encoded-byte, nesting-depth, aggregate-node, duplicate-member, scalar, and
semantic limits before returning a protocol value. Parsed-value APIs are not a
safe substitute for byte-oriented ingress validation.
