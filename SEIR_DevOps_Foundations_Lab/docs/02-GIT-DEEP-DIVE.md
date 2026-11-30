# 02 — Git explained deeply: learn the magic without fearing it

Git is not just a way to upload source files to GitHub. **Git is a distributed, content-addressed history of snapshots** that lets you reason about changes, review them, work independently, recover earlier versions, and collaborate.

## Git versus GitHub versus VS Code versus GitHub Actions

| Term | What it is | What it is NOT |
|---|---|---|
| Git | Distributed version control engine on your computer | GitHub website |
| GitHub | Remote hosting, pull requests, permissions, CI integration | The thing that creates local commits |
| VS Code | Editor with a graphical Git client | A replacement for Git's history |
| GitHub Actions | CI automation triggered by GitHub events | A service that automatically commits your local unsaved files |

**Analogy:** Your working tree is a messy desk, staging is the folder of pages ready for signing, a commit is a sealed dated snapshot, a branch is a movable bookmark on a chain of snapshots, and a remote is another computer with copies of some of those bookmarks. The analogy is imperfect: Git tracks trees/blobs and SHA identifiers, not literal paper copies.

## The four locations of a change

```text
WORKING TREE                     INDEX / STAGING
  app.py edited                  git add app.py
  (not yet in Git history) ----> (chosen next snapshot)
                                       |
                                       v
LOCAL REPOSITORY               git commit -m "..."
  commit object + tree + parent (immutable content-addressed objects)
                                       |
                                       v
REMOTE GITHUB                  git push origin main
  origin/main advances, triggering push webhook/event
                                       |
                                       v
GITHUB ACTIONS                 workflow checks out exact commit
  runner independently verifies tests
```

`git add` does NOT send changes to GitHub. `git commit` does NOT send changes to GitHub. `git push` does. **Saving a file doesn't commit or push.**

## A commit's anatomy

Each commit records a tree snapshot, parent commit(s), author, committer, message, and a content-based object ID (SHA). Two developers can have the same source text with different commit histories. `git log --oneline --graph --decorate --all` shows the ancestry graph. `HEAD` normally names the currently checked-out commit via the active branch. `main` is a local branch; `origin/main` is your local knowledge of the remote branch, updated by fetch/push. `origin` is just a conventional remote name, not a special built-in server.

## Practical command glossary

| Command | Meaning | Safety note |
|---|---|---|
| `git status` | See current branch, staged/unstaged/untracked changes | Safe, repeat often |
| `git diff` | Inspect unstaged tracked-file edits | Safe |
| `git diff --staged` | Inspect what the next commit will contain | Safe |
| `git add path` | Select a file's current content for commit | Check for secrets |
| `git add -p` | Stage selected hunks interactively | Useful for small reviews |
| `git commit -m "msg"` | Save indexed snapshot in local history | Does not push |
| `git log --oneline --graph --all` | Inspect commit history | Safe |
| `git show SHA` | Show exactly what a commit changed | Safe |
| `git branch -vv` | Inspect tracking branches | Safe |
| `git remote -v` | Show remote endpoints | Safe |
| `git fetch origin` | Download remote commits and update tracking refs | Does not modify working files |
| `git pull --ff-only` | Fetch then fast-forward local branch if possible | Stops on divergence; safe default |
| `git push -u origin name` | Publish local branch, remember upstream | Check target branch |
| `git switch -c feature/name` | Create and check out branch | Preserve uncommitted work |
| `git switch main` | Return to local main | May refuse incompatible changes |
| `git restore --source=HEAD -- path` | Discard unstaged edits to tracked file | Destructive to uncommitted edits |
| `git restore --staged path` | Unstage, keep working-tree file | Not history deletion |
| `git revert SHA` | Make a NEW commit that undoes specified change | Preferred for shared history |
| `git stash push -m "note"` | Temporarily store work-tree/index changes | Keep track of stashes |
| `git cherry-pick SHA` | Apply a commit onto current branch | Can conflict |
| `git rebase` | Rewrite local commit ancestry | Avoid on shared branch without guidance |
| `git reset --hard` | Reset current branch/index/worktree, losing uncommitted work | Instructor approval only |
| `git push --force` | Rewrite remote branch history | Forbidden for lab shared branches |

## Branches: the key to confident experimentation

A branch is a lightweight movable pointer to a commit. Create `feature/validation-demo` so mistakes stay isolated from `main`. Branch names do not have to match folder names. Switching branches changes which snapshot is checked out. A PR compares a head branch with a base branch; its checks run independently of your laptop. A PR is not automatically a deployment.

```bash
git status
git switch main
git pull --ff-only
git switch -c feature/validation-demo
# Make an edit.
git diff
git add app.py
git diff --staged
git commit -m "test: prepare validation demo"
git push -u origin feature/validation-demo
```

Then open a GitHub pull request with **base=main** and **compare=feature/validation-demo**. Read the Files Changed view. Get a reviewer; resolve feedback; merge. Afterwards update your local main, and remove only branches you no longer need.

## Git's strongest feature: inspect and safely recover

To inspect a historical snapshot without changing anything: `git show HEAD~1:app.py`. To compare commits: `git diff HEAD~1 HEAD -- app.py`. To undo a **shared commit**, prefer `git revert <SHA>`: a new commit documents the reversal and preserves history. For an uncommitted typo, inspect `git diff` and use targeted `git restore` only if you are willing to lose that edit. **Git cannot recover secrets that were pushed to a remote simply by deleting a line in a later commit.** Revoke/rotate exposed credentials and follow the incident process.

## Merge conflict: what really happened

A merge conflict means two histories made competing changes Git cannot safely reconcile. It is not proof the repository is damaged. You will see markers such as:

```text
<<<<<<< HEAD
expected = 60
=======
expected = 61
>>>>>>> feature/alternative
```

Inspect both sides, decide the correct final code, remove markers, run tests, stage the resolved file, finish the merge/rebase using the command Git instructs. Do not accept "ours" or "theirs" blindly. In VS Code's Merge Editor, inspect incoming/current/result and test the result. If stuck, `git status` will tell you what operation is in progress; ask for assistance before resetting.

## Detached HEAD

A detached HEAD means you checked out a commit rather than a branch. Useful for investigation; commits created there can become hard to find after you leave. `git switch -c investigation/my-change` protects any new commits. `git switch main` returns to the branch. No need to reinstall Git.

## Fetch, pull and push: three very different actions

`fetch` retrieves remote history without merging it into your working branch. `pull` fetches and integrates (merge/rebase/fast-forward depending configuration). `push` proposes updating the remote branch with your commits. `git pull --ff-only` is a good beginner setting because it refuses silent merges when histories diverge. GitHub's branch protections may reject direct pushes even if Git is correctly authenticated; use a PR.

## The source-control security promise

Review `git diff --staged` before every commit. `.gitignore` prevents *new, matching untracked files* from being included with routine `git add`, but does not erase an already tracked secret or purge history. Tokens, cloud keys, `.env`, Terraform state and personal data must never be committed. Use credential managers/OIDC; never paste tokens in chat, tickets, README screenshots or CI logs.

## Three practice drills

**A. Local-only commit:** edit a comment, stage, commit, run `git status` and `git log -1`. Verify your commit is not in the GitHub website yet; then push and verify the matching SHA.

**B. Branch and PR:** create feature branch, deliberately fail a pytest test, push branch, open PR; observe test failure; correct and push; observe new run and merge only after passing.

**C. Recovery:** add an uncommitted typo, inspect `git diff`, restore only that file with guidance; then revert a deliberate already-pushed change using a new commit. Explain why reverting is different from rewriting public history.

## Self-test

1. Does `git add` upload to GitHub? **No.**
2. Does `git commit` start a push-triggered pipeline? **Not until the commit is pushed.**
3. What does `origin/main` mean? **Your tracking reference for the remote's main branch.**
4. Can you view a previous version without changing working files? **Yes: `git show`.**
5. A PR is red: delete Git history? **No; inspect the failed check, fix, commit and push.**
6. Two people changed the same line: is Git broken? **No; conflict resolution is needed.**
7. A secret was committed: can `.gitignore` clean it? **No. Rotate the secret and follow incident response.**

Official tutorial: https://git-scm.com/book/en/v2 ; GitHub docs: https://docs.github.com/en/get-started/using-git
