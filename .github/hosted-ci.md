# Before accepting public pull requests

Workflow labels are not an access control. A pull request can change its own workflow before any
check runs. Keep public contributions closed until you verify these settings:

- Allow the standard GitHub-hosted Ubuntu x64, Ubuntu arm64 and Apple silicon macOS images used by
  [CI](workflows/ci.yml), the pinned actions and the public shared workflows. Check the minutes budget
  while the repository is private. A waiting arm64 or Mac job is not a pass.
- Deny this repository general access to private runner groups, including repository runners.
  If documentation sync needs a runner, grant only its protected main workflow access through a
  selected-workflow restriction. If you cannot isolate it, keep access disabled. A runner label
  or an approval prompt cannot substitute for that restriction.
- Require approval for all outside collaborators. Keep fork tokens read-only, with no secrets or
  write access. Check that no deployment identity trusts pull request refs.
- Keep `ci-success` and `pr-metadata-success` required. Also require
  [Workflow policy](workflows/workflow-policy.yml) **by workflow** from a protected revision in an
  organisation ruleset for `main`. Select active enforcement, not evaluation. That workflow checks
  the merge tree as data with actionlint and zizmor, independently of the proposed checker and
  lint configuration. A required status name alone can be copied. If ruleset workflows are not
  available, arrange an equivalent independently controlled required gate before opening access.

Verify on a workflow-changing pull request. Check both native Linux facts jobs, both Swift jobs,
archive reproduction, source and binding checks, metadata and the enforced workflow on the same
head. Confirm the runner environments in the job logs. Repeat with an approved fork and confirm that
a lint error blocks merging even if the proposed workflow omits the check. Do not grant private
runner access to clear a queue.
