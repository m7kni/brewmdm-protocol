# Maintainer notes: tracking work

Maintainer-only. Kept outside `docs/` so the release archive does not change.

## Working an issue

Run these from a checkout with the tracker tools installed, in this order:

1. `just tracker queue` lists open issues at Status `Ready`.
2. `just tracker claim <n> --lane main` claims one (`main` for the interactive main thread).
3. Open the pull request with `Closes #<n>` and the Acceptance evidence table, then enable auto-merge
   with `gh pr merge <pr> --auto --squash --match-head-commit <sha>`.
4. After the merge, `just tracker close <n> --pr <pr>` checks the evidence and moves the Project item
   to Done.

`just issue BMP-0001` prints the issue a legacy board id became.
