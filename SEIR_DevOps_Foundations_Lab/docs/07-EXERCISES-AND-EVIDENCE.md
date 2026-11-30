# 07 — Student practice, independent-study guide and assessment

Students who missed class should complete the steps in order. Write down the exact command used and the observable result. Do not claim a skipped cloud job as an authentication pass. All changes use synthetic training files.

## Required core exercises (everyone)

**01. Git orientation:** Run Git version/status/branch/remote/log and explain each. Identify the local branch and remote tracking branch. Record your answers.

**02. Local-only experiment:** Edit a comment in `app.py`, save, stage, inspect `git diff --staged`, commit, and verify local log contains the commit. Before pushing, refresh the GitHub website: does the new commit exist there yet? Explain.

**03. Push triggers CI:** Push to main in a classroom repo where direct push is allowed, or merge a reviewed PR. Inspect the new GitHub Actions run; verify the SHA matches and 5 tests pass. Explain what the runner did. If on branch, create PR first.

**04. Deliberate failure:** On a new feature branch change expected test result 60 to 999. Run tests locally; commit, push; open PR to main; inspect the red CI output and failing assertion. DO NOT merge.

**05. Fix through Git:** Change 999 back to 60, commit and push the same branch; inspect the new green run. Review diff and merge only after approval. Do not erase history to hide the intentional failure.

**06. Git history recovery:** Find an earlier version of `tests/test_app.py` with `git show`. Create an instructor-approved reversible change, revert with `git revert SHA` on a practice branch. Explain why revert records a new commit instead of deleting history.

**07. Conflict drill (pair/instructor):** Two collaborators edit the same training line in different branches. Merge, examine conflict markers, choose correct final result, run pytest, and commit resolution. Document how you handled both changes.

**08. CI execution audit:** Find triggering event, runner, checkout SHA, Python version, test count, pass/fail status and optional cloud job skip status in Actions logs.

## Optional AWS track (after authorized setup)

**09.** Record AWS account ID/Region/IAM role name; configure keyless IAM OIDC trust with instructor; add Actions vars; set `ENABLE_AWS_OIDC=true`; make approved main push. Capture success with expected AWS account and assumed-role ARN. Explain trust policy versus permissions policy. Do not grant ECR/ECS or admin permissions.

## Optional GCP track (after authorized setup)

**10.** Record GCP project ID/project number, WIF pool/provider, service account; configure branch/repository restrictions with instructor; add Actions vars; set `ENABLE_GCP_WIF=true`; trigger main push. Capture success showing active identity, expected project and token exchange. Explain why no JSON key is required.

## Stretch challenges

**11.** Using a PR, demonstrate that a feature branch can run tests while cloud identity jobs are skipped. Explain security rationale.

**12.** Add a harmless approved test in `tests/test_app.py`; update a README explanation; use `git diff --staged` to ensure only intended files are committed.

**13.** Draw how one GitHub `push` event relates to `git commit`, `git push`, a workflow, runner, steps, cloud identity token and STS exchange.

**14.** Explain how this workflow could be translated to Azure Pipelines, Harness or Jenkins without changing the Python tests.

## Evidence packet

Provide a short markdown report, `student-evidence.md`, in your private/class-authorized submission location (not necessarily this public repo). Include your student repo URL, two commit SHAs (intentional fail and fix), successful Actions run URL, failed Actions run URL, screenshot of VS Code staged changes, screenshot of PR diff/checks, local `git status`, troubleshooting notes, cloud run evidence only for enrolled cloud tracks, and answers to the following:

1. Which exact action uploaded your local commit? **Push.**
2. Which file tells GitHub when and how to run CI? **Root `.github/workflows/devops-foundations.yml`.**
3. What does the red CI check prove? **At least one job failed; inspect why.**
4. Does a green Python test job prove AWS permissions? **No.**
5. Does AWS STS identity prove ECR permissions? **No.**
6. Does GCP token exchange mean Cloud Run deployment happened? **No.**
7. Why create a branch for experiments? **Isolation and review.**
8. Why is `git revert` preferred for published mistakes? **Preserves public history.**
9. What should you do after accidentally pushing a private key? **Revoke/rotate and escalate; history remains exposed.**
10. What will happen if you commit locally but never push? **No GitHub push event, no push-triggered Actions run.**

## Instructor scoring suggestion (100 points)

| Dimension | Points |
|---|---:|
| Git vocabulary and safe source-control operations | 25 |
| End-to-end VS Code to successful CI run | 25 |
| Failure diagnosis, correction and PR review | 20 |
| Git branch, history and conflict proficiency | 15 |
| Clear evidence, accurate explanations, security habits | 15 |

Cloud tracks are optional separate credit; students without cloud IAM admin access can still fully complete core lab.
