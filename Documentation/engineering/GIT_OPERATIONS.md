# Git Operations

This guide sets the safe Git workflow for this repository. It favors inspection and small, reversible changes. It does not authorize a production change, branch merge, commit, push, or deployment.

## Branch and environment boundaries

| Branch or environment | Purpose | Safety rule |
|---|---|---|
| `dev` | Active .NET 10 and React/Vite development. Its Compose project defaults to `noc-ifc-dev`, stores data in `./data-dev`, and uses the development ports documented in [Deployment](../operations/DEPLOYMENT.md). | Start routine feature and documentation work here, then use a short-lived work branch. Check the worktree before switching or updating it. |
| `main` | Production release branch with a separate Compose configuration and `./data` storage. | Do not use it for routine development. Production actions belong to an authorized operator and an approved release procedure. Never point `dev` at `main` data or the reverse. |
| `architecture/monolith-to-decoupled` | Retained FastAPI runtime history. | Use only when a task explicitly targets that runtime. It is not the active `dev` runtime. |
| Legacy `dev-c` files | Historical, isolated development configuration. The filename `compose.dev-c.yaml` is retained in the current `dev` Compose setup. | Do not treat the retained filename as permission to combine `dev-c` data, ports, or Compose state with `dev` or `main`. |

The `.env` file can override Compose project, storage, and port values. Review the effective configuration before starting containers. See [Compose settings](../config/docker_compose.md) and [Deployment](../operations/DEPLOYMENT.md). Do not run production-only checks or commands unless authorized.

## Inspect before changing branches

Run these commands before switching, pulling, rebasing, merging, deleting a branch, or resolving a conflict:

```bash
git status --short --branch
git branch --show-current
git diff --stat
git diff --check
git diff --cached --stat
git ls-files --others --exclude-standard
```

Review tracked changes and untracked files. If you find work you did not make or do not understand, stop. Preserve it and ask its owner before changing or staging it. A clean `git status` does not make an untracked file safe to delete or ignore.

Do not use `git reset --hard`, `git checkout -- <path>`, or broad cleanup commands to solve an unclear worktree. These can discard work. Do not stage every file with `git add .` or `git add -A`.

## Start routine work

Start from a clean, current `dev` branch. Fetching updates remote-tracking references but does not change the checked-out files.

```bash
git status --short --branch
git fetch origin
git switch dev
git pull --ff-only origin dev
git switch -c docs/short-description
```

Use a name that states the change, such as `feature/fiber-map-filter`, `fix/webhook-validation`, or `docs/operations-guide`. If `dev` is not present locally, create it from `origin/dev` with `git switch --track origin/dev` before creating the work branch.

If the worktree is not clean, a switch or pull fails, or the branch has commits on both sides, stop and inspect the state. Do not discard changes or create an unplanned merge to make the command succeed. Compare the branch with its upstream:

```bash
git fetch origin
git status --short --branch
git log --oneline --left-right HEAD...@{upstream}
```

Ask the repository owner how to proceed when the branch has diverged or the intended base is unclear.

## Review and stage a change

Before staging, inspect the exact files and check for secrets, local databases, backups, generated output, and unrelated work:

```bash
git status --short
git diff -- path/to/file
git diff --check
```

Stage only files needed for the approved change:

```bash
git add -- path/to/first-file path/to/second-file
git diff --cached --stat
git diff --cached --check
git diff --cached
```

Do not stage `.env`, keys, tokens, local database files, production data, plaintext exports, backups, or generated files. If a change includes a file you did not create, confirm that it belongs in the change before staging it.

## Commit and push

Create a commit or push only when the repository owner or task explicitly authorizes it. Before a commit, check both the staged and unstaged work:

```bash
git status --short
git diff --check
git diff --cached --check
git diff --cached --stat
```

Use a short commit message that describes the change. Push only the intended work branch and set its upstream when needed:

```bash
git push -u origin docs/short-description
```

Do not push directly to `main` or a shared branch. Do not force-push. A history rewrite requires explicit approval and coordination with every affected contributor; `--force-with-lease` does not replace that approval.

## Authentication

Use the repository's configured remote and an approved GitHub authentication method. Confirm the host and project in the approved Git client. Do not print or share a remote URL that may contain credentials. To check GitHub CLI authentication, run:

```bash
gh auth status
```

For SSH, add only the public key to GitHub and keep the private key in its approved secure location. For HTTPS, use GitHub CLI or a credential manager. Never put a token in a remote URL, command, shell history, script, `.env`, or documentation. Do not share private keys or authentication output that contains secrets. If a remote URL contains a token, treat it as exposed and follow the secret-rotation procedure.

## Ignore rules and local files

`.gitignore` prevents matching untracked files from appearing in ordinary status output. It does not remove a tracked file or erase a file from repository history.

Check which rule applies before changing an ignore rule:

```bash
git check-ignore -v path/to/file
git status --short --ignored
```

Use `git rm --cached` only when removing a file from version control is an approved change. It removes the file from the index but leaves the local copy. Never use it to remove `.env`, keys, data, or exports without confirming the owner and retention requirements.

If a secret was committed, treat it as exposed. Revoke or rotate it first, notify the appropriate owner, and use the approved repository-history procedure. Deleting the current copy or adding an ignore rule does not remove old copies from Git history.

## Conflicts and recovery

When Git reports a conflict, inspect the status and conflict list before editing:

```bash
git status --short
git diff --name-only --diff-filter=U
```

Resolve only the intended files. Review each result, then run `git diff --check` and inspect the staged diff. If the operation is not safe to continue, stop and use the matching Git `--abort` command only after confirming which merge, rebase, or cherry-pick is active. Do not overwrite conflict files with another branch's version.

For investigation of a missing commit, inspect the reflog and commit before creating a recovery reference:

```bash
git reflog --date=local
git show --stat --oneline <commit-sha>
git switch -c recovery/describe-the-change <commit-sha>
```

Do not reset, delete a branch, or rewrite history while recovering work. Preserve the current branch and ask for review if the recovery point is uncertain.

## Releases and production changes

Only an authorized release operator may update `main`, create or push release tags, run production Compose commands, or change production data. Follow the approved release plan and [Maintenance](../operations/MAINTENANCE.md) and [Deployment](../operations/DEPLOYMENT.md) guides. Verify the backup and rollback path before any database or deployment operation.

A Git tag and a GitHub Release are separate records. Do not create or publish either unless the release owner has approved the version, commit, notes, and deployment window.

## Common pitfalls

- Pulling without `--ff-only` can create an unplanned merge commit.
- Fetching updates remote references; it does not make a local branch current.
- `git add .` and `git add -A` can include unrelated work, data, or secrets.
- `.gitignore` does not untrack files that are already committed.
- Switching branches can fail when local changes overlap; do not discard those changes to force a switch.
- Rebasing or force-pushing a shared branch changes history for other contributors.
- A successful push does not authorize a production deployment or database migration.
- Branch names and Compose filenames do not guarantee that `.env` points to the intended project or data directory.
