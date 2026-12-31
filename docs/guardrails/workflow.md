# Workflow — issues, branches, commits, PRs

## Issues

1. The maintainers track their work in their own tracker. Its issue keys look like `ABC-12`.
2. External contributors use GitHub issues and pull requests. Security reports never go into a
   public issue: follow `SECURITY.md`.
3. Keep a PR to one logical change. Discuss a large change in an issue first.

## Branches

1. Never commit to `main`. Branch first.
2. Branch from `origin/main`, not from a local `main`: `git fetch` and
   `git checkout -b <branch> origin/main`.
3. Maintainers name the branch `<issue key in lower case>-<slug>`, for example `abc-12-pow-ramp`.
   Contributors may use any short kebab-case name.
4. Do not force-push a branch someone else works on. Do not use bare `git stash`; prefer a WIP
   commit.

## Commits and PR titles

The rules are the maintainers' shared convention (Conventional Commits 1.0.0 with fixed choices
for case and length). The shared test cases are vendored at `docs/guardrails/commit-vectors.json`
(53 cases). In short:

1. Header `type(scope)!: subject`, max 100 characters. Types: `feat fix perf refactor docs test
   build ci chore revert style deps release ops content ux seo`.
2. Scope is optional and lower case: `a-z 0-9 . _ / , -`. Several scopes: `fix(pow,proxy): ...`.
3. `!` before the colon marks a breaking change (or a `BREAKING CHANGE:` footer).
4. The subject is not empty, has no final `.`, and is not ALL CAPS. Any other case is fine, so a
   product name or acronym may come first. Write it in the imperative ("add", not "added").
5. One blank line before the body. Body lines have no length limit.
6. Maintainers put a `Refs: ABC-12` footer in a commit where they can (recommended, not enforced).
7. No AI attribution: no `Co-Authored-By:` naming an AI tool, no "Generated with ..." line.
   Co-author lines for real people are fine.
8. Always valid: git's own `Merge ...` and `Revert "..."` messages, `fixup!`, `squash!`, `amend!`.
9. PR title: a valid header, max 90 characters, so the squash commit (title + ` (#123)`) stays
   within 100.
10. **The issue key in the PR title is optional in this repo.** The shared rule asks for a
    trailing key, `feat(pow): add a ramp (ABC-12)`. This repo is public and external
    contributors have no key, so CI accepts a title without one. A trailing key, when present,
    must be well formed: `(ABC-12)` or `(ABC-1, ABC-2)`.

`scripts/guardrails/commit_convention.py` is the one checker: the commit-msg hook, the PR title
check (`pr-title-public` mode), the PR commit check and the main check all call it. The ADR suite
runs all 53 vectors through it (ADR 0008).

## Pull requests

1. Open the PR into `main` with `gh pr create` or the web UI. Use `.github/PULL_REQUEST_TEMPLATE.md`.
2. Write the body as short numbered points: Context, Change, Proof (commands and results), Not done.
3. Before you ask for review: `git diff --stat origin/main...HEAD` shows only the intended files,
   and every required check is green (`test`, `lint`, `vuln`, `codeql`, `guardrails`, `pr-title`,
   `image`, `release-dryrun`, plus `caddy`, `h2capture`, `jsprobe` when their paths change).
4. CI checks every commit of the PR (`merge-base(origin/main, HEAD)..HEAD`) and the PR title.
   Fix a bad commit message with `git rebase` and a force-push of your own branch.
5. A Dependabot PR title over 90 characters is shortened before merge with
   `gh pr edit <n> --title "<type>: <shorter subject>"`. The edit re-runs `pr-title`.

## Merging

1. **Squash merge only.** The commit on `main` is `<PR title> (#<n>)`. Maintainers keep the repo
   settings at squash only (no merge commits, no rebase merges), with the PR title as the squash
   commit title.
2. A push to `main` checks the landed headers (`check-main.sh`). A ` (#n)` suffix passes.
3. A maintainer merges after review. Agents never merge.
4. Tags `v*` build and publish a release. Read [release.md](release.md) first.
