# Workflows on the `dc34-ctf` fork

This is the DEF CON CTF fork of OWASP Juice Shop. The default branch was changed
from `master` to **`dc34-ctf`**, and the fork inherited all upstream GitHub
Actions workflows unchanged. Several of those fire on `dc34-ctf` pushes and on PRs
targeting it, which we do **not** want — a CTF PR should be scored only by the
separate `ctf-score.yml` workflow.

## Decision: removed (not branch-scoped)

The following inherited upstream workflows were **removed** from this branch rather
than guarded with `branches-ignore` / `paths` filters:

| Removed workflow      | Original trigger                                | Why it had to go            |
| --------------------- | ----------------------------------------------- | --------------------------- |
| `ci.yml`              | `push` (branches-ignore l10n_develop/gh-pages) + `pull_request` | full build/test on push + PR |
| `codeql-analysis.yml` | `push` + `pull_request` (all branches)          | CodeQL on push + PR         |
| `lint-fixer.yml`      | `push` (all branches)                           | lint autofix on push        |
| `pr-compliance.yml`   | `pull_request_target` (opened/edited/reopened)  | compliance gate on PRs      |

**Why removal over branch-scoping:**

1. `push` events use the workflow file *from the pushed branch*. A
   `branches-ignore: [dc34-ctf]` guard would still run CI/CodeQL/lint on every
   contributor feature branch cut from `dc34-ctf`. Removal propagates to all such
   branches, so there is no CI noise anywhere on the fork.
2. PR-triggered workflows run from the *base* branch's file; with these files
   gone from `dc34-ctf`, no per-base-branch filtering logic is needed.
3. A CTF fork does not want upstream build/test/CodeQL/PR-compliance gating at
   all — deleting is clearer than a guard a future maintainer has to reason about.

**Trade-off:** future merges from upstream may reintroduce these files. If that
happens, delete them again on `dc34-ctf`.

## Workflows intentionally kept

These were already out of the way (schedule / tag / release / comment driven, or
scoped to `master`/`develop`) and do **not** run on `dc34-ctf` pushes or PRs:

- `frontend-bundle-analysis.yml` — `push: tags v*` + manual dispatch
- `update-challenges-ebook.yml`, `update-challenges-www.yml`,
  `update-challenges-www-legacy.yml` — `push` to `master`/`develop` only
- `update-news-www.yml`, `update-news-www-legacy.yml` — `release: published`
- `zap_scan.yml`, `lock.yml`, `stale.yml` — cron
- `rebase.yml` — `issue_comment`
- `release.yml` — `push` tag `v*`

The only workflow that should run on a CTF PR is `ctf-score.yml` (added separately).
