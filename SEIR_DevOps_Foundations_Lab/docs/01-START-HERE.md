# 01 — Student onboarding: first successful pipeline

**Expected learning time:** 60–90 minutes (more if this is your first Git setup). **Cloud account not necessary to pass the first exercise.** No one should be blocked by AWS or Google IAM setup while learning Git.

## Learning objectives

You will describe a Git repository, identify `origin`, locate `main`, tell a local commit from a pushed commit, trigger a CI run from VS Code, observe a test failure, correct it, and locate the test's exact Git SHA.

## Preparation checklist

- [ ] A GitHub account you can sign into. If your organization requires SSO, authorize it.
- [ ] Git (`git --version`), Python 3.12 recommended (`python --version`), VS Code.
- [ ] VS Code extensions: built-in Git and Python support; GitHub Pull Requests extension optional.
- [ ] An authorized personal/classroom GitHub repository. If you use a template repository, click **Use this template**, otherwise clone the starter or create your own `seir-devops-lab`.
- [ ] Configure Git author identity ONCE on your computer, using your own details:

```bash
git config --global user.name "YOUR NAME"
git config --global user.email "YOUR-GITHUB-EMAIL"
git config --global --list
```

**These identity values label commits; they are not GitHub login credentials.** Signing into GitHub in VS Code uses a browser-based authorization flow. GitHub no longer accepts an account password as the authentication mechanism for HTTPS Git pushes; use the VS Code/GitHub credential flow, Git Credential Manager, or SSH authentication configured for your account.

## Start from a repository that exists on GitHub

In VS Code: `Ctrl/Cmd+Shift+P` → `Git: Clone` → paste your STUDENT repo URL → choose a local directory → **Open**.

Or the terminal:

```bash
git clone https://github.com/YOUR-OWNER/seir-devops-lab.git
cd seir-devops-lab
git remote -v
git branch --show-current
git status
```

If the repository is empty, copy the starter files into its root. The workflow location must be **.github/workflows/devops-foundations.yml**, not `github/.github/workflows/...` or `docs/.github/workflows/...`. On macOS/Linux, hidden folders beginning with a dot can be easy to miss.

## Run locally before involving GitHub

From the project root:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m pytest -v
```

PowerShell activation is `.venv\Scripts\Activate.ps1`; on Windows use `py -3.12 -m venv .venv` if Python's launcher is installed. If company policy restricts PowerShell script execution, use `.venv\Scripts\python.exe -m pytest -v` directly instead of changing policy.

Expect **5 passed**. `pytest` is a development/test dependency, not part of a cloud account.

## VS Code source-control walkthrough (the part students often miss)

1. Edit `app.py` and add a harmless comment. Press Save. **No commit has occurred yet.**
2. Select the Source Control branch icon on VS Code's left sidebar. A changed file appears under **Changes**.
3. Click that file to view the diff. Green lines were added, red lines removed; this is your review checkpoint.
4. Click `+` next to the file to **Stage** it. The staged version is now selected for the NEXT commit. You can stage only some changes.
5. Write a meaningful commit message, such as `docs: explain decimal arithmetic`, then click **Commit**. That creates a LOCAL Git snapshot only.
6. Click **Sync Changes** or **Push** and accept only the expected upload. THIS is when the commit is transferred to GitHub. VS Code may show an outgoing commit count before you push.
7. Open GitHub → your student repository → `Actions` → `SEIR DevOps Foundations`. The pipeline appears for a qualifying push to `main`; note the commit SHA shown in the run.
8. Expand the `test` job's steps: Checkout, Install Python, Compile, Install dependencies, Run tests. Expect **5 passed**.
9. In the runner log, identify the `GITHUB_SHA` and compare it with `git log -1 --oneline` locally. They should refer to the same commit for a push run.

**Important**: VS Code's **Sync Changes** normally performs pull AND push. If a conflict is reported, resolve it; do not force push to escape it. If you only commit, no remote `push` event occurs.

## Terminal equivalent

```bash
git status
git diff
git add app.py
git diff --staged
git commit -m "docs: explain decimal arithmetic"
git log -1 --oneline
git push origin main
```

If `git push` is rejected as non-fast-forward, someone else pushed first. Never blindly use `--force`. Read `docs/02-GIT-DEEP-DIVE.md` and inspect `git fetch` and `git pull --ff-only` before retrying.

## Your first pull request (safer than editing main)

```bash
git switch -c student/first-ci-change
# Make and save a small approved code or test edit.
git add .
git diff --staged
git commit -m "test: demonstrate pull request validation"
git push -u origin student/first-ci-change
```

Open a PR targeting `main` on GitHub. Because the workflow has `pull_request: branches: [main]`, Python tests run for the PR. Cloud identity jobs intentionally do not. Ask for review, merge after passing, then `git switch main && git pull --ff-only` to update your workstation.

## If nothing happens

Check `git status` (is your commit still unpushed?); `git remote -v` (correct repo?); `git branch --show-current` (main or a feature branch?); `.github/workflows/` at GitHub repository ROOT; Actions enabled in repository settings; run filters; and `Actions` run logs. No cloud credentials are needed for basic CI.

## Evidence to submit

Screenshot of local `git status`, diff/staged change, commit SHA, GitHub's corresponding commit, Actions run with 5 passing tests, and a three-sentence explanation of why Save, Commit, Push and Pipeline are four different events.
