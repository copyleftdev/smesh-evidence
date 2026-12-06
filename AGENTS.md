# SMESH Evidence agent working agreement

**The authoring agent owns its change through merge.** An agent may review and merge its own PR when three things hold: `make check` passes on the PR's current commit through `tools/merge-pr`, the change meets its stated acceptance criteria, and GitHub allows the protected merge. Human approval is optional for maintainer branches.

This repository is public. Anything committed, and anything written in an issue, PR or commit message, is published.

## Pick up work

1. Read the PRD, the relevant RFC, the SMEV requirement and the milestone exit. If they disagree, record the discrepancy in the issue and fix the affected contract in the same change.
2. Pick an issue. Assign yourself, and record the scope, the observable acceptance condition and the failure case (the designated mutation). Check for an existing branch or PR before you start another.
3. Fetch origin. Start from the current `origin/main` on a short-lived branch such as `spec/12-fetch-scope` or `witness/5-last-ticket`. Use a separate worktree for concurrent tasks, and leave uncommitted work and other agents' branches alone.

## Develop and open the PR

Keep one reviewable change per branch, with small commits. A new invariant needs a failing control (the named mutation, killed with its diagnostic) and a passing control. `make check` is the local CI entry point. Install `requirements.txt` into a local Python 3.11+ environment.

When a requirement's text changes, update the RFC and `requirements/smesh-evidence.json` together; S2 fails if they drift apart. Any new threshold needs a source tag in [docs/decisions/numbers.md](docs/decisions/numbers.md). Never invent a tuning number. Where no source exists, make the property binary, sweep the parameter, or defer it.

Open unfinished work as a draft. Fill in the PR template: scope, issue, commands, observed results and remaining gaps. Put `Closes #N` on its own line only when the PR completes the whole issue; otherwise use `Refs #N`. Name the SMEV ID or RFC where one applies.

## Public-repository rules

- Never commit credentials, tokens, private page content, personal data or private-repository material. Restate a private finding in your own words, as [docs/decisions/upstream.md](docs/decisions/upstream.md) does for KILO.
- Fixtures are synthetic (`*.example` origins) or public text whose license allows redistribution, with the license recorded beside it.
- No hosted workflows. `make check` fails if `.github/workflows` has any content.
- Run `tools/merge-pr` only on same-repository PRs from a trusted checkout. It refuses PRs from forks. A maintainer reads a contributor's diff before running any of its code, and moves acceptable work onto a maintainer branch.

## Review and merge

Read the full diff against current main, including changes to checks, schemas and fixtures. Confirm that each failing control still reaches the assertion it claims to test. If the branch is behind, merge `origin/main` into it, resolve conflicts, inspect the result and push. Do not rewrite shared history.

Run `tools/merge-pr NUMBER`. It checks the issue reference, runs `make check` on an archive of the PR head with GitHub tokens removed, publishes `smesh-evidence/local-ci` for that SHA and requests a protected squash merge. Do not bypass branch protection or post a status by hand. If the gate fails, fix it on the branch and run it again. A green status covers only the assertions that were exercised.

## Finish or hand off

Confirm the PR merged and the change reached main. Close the issue, or for partial work leave it open with the remaining acceptance criteria. Fast-forward local main and delete only the merged branch and worktrees this task owns. For a regression, open a linked issue and revert through a new gated PR.

If blocked, keep the branch. Record the commit, the failing command, the observed output and what is needed to resume. Live fetches, provider calls and credentials need explicit operator configuration and authorization; no gate depends on them.

## Claims

Label each result as specified, fixture-tested, simulated, replayed or live. Never report speed, accuracy, calibration or deployment beyond what a recorded run shows. Record failed experiments and superseded versions alongside the successful ones.
