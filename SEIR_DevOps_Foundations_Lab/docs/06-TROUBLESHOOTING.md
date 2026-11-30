# 06 — Troubleshooting: do not panic, locate the boundary

**Method:** Observe symptom → identify boundary → gather evidence → change ONE variable → run local test → commit/push when appropriate → inspect new workflow run. An old green run does not validate a new commit.

| Symptom | Layer | What to check | Safe action |
|---|---|---|---|
| VS Code Source Control empty | Working tree | Did you save the file? Is folder a Git repo? | `git status`; verify correct workspace |
| "Not a git repository" | Git | `.git` missing or wrong folder | `pwd`, `git rev-parse --show-toplevel`, clone correct repo |
| Commit succeeds, Actions absent | Local vs remote | Did you PUSH? `git status -sb` | `git push`, verify GitHub commit SHA |
| VS Code Sync asks to merge | Git collaboration | Someone pushed to remote | `git fetch`, `git status`, `git pull --ff-only`; follow instructor if diverged |
| Authentication prompt on push | GitHub auth | HTTPS credential manager/SSO/SSH | Sign in through VS Code/Git Credential Manager; do not paste password in URL |
| Push rejected by branch protection | GitHub governance | Main requires PR | Push feature branch and open PR |
| Workflow YAML ignored | GitHub Actions discovery | Correct root `.github/workflows/*.yml`? | Move to exact location, commit and push |
| No run after feature-branch push | Event filters | `push` only main, `pull_request` targeting main | Open PR; do not change branch guard to `*` |
| Run says skipped AWS/GCP | Workflow opt-in | Variable missing or not literal `true`; PR event | Normal for CI-only; enable after cloud setup |
| Python import error | Runner workspace | Files committed at root? `app.py`, tests? | `git ls-files`, fix imports/layout, commit and push |
| Missing pytest | Build dependency | `requirements.txt` committed? | Re-run local venv, inspect install log |
| Expected 5, got 0 tests | Test discovery | Test folder paths/names | `python -m pytest -v` local and inspect CI checkout |
| Test assertion failed | Application logic | Compare actual vs expected | Fix code OR test according to spec; do not simply delete test |
| Action not found | Supply chain | Exact action name/tag, allowed Actions policy | Inspect trusted action release, repo policy |
| `AssumeRoleWithWebIdentity` denied | AWS trust | Provider issuer, `aud`, `sub`, repo, branch | Fix exact IAM conditions with admin approval |
| AWS account ID differs | AWS identity | Role ARN account vs expected | STOP; do not deploy |
| GCP `invalid_grant` | Google federation | Provider, issuer, CEL condition, branch | Verify GitHub identity claims and provider |
| GCP access-token denied | GCP IAM | WorkloadIdentityUser on target SA, project number | Correct narrow binding; allow propagation |
| Git conflict markers in tests | Git merge | `<<<<<<<`, `=======`, `>>>>>>>` | Resolve both sides, test, stage, finish merge |
| Secret accidentally committed | Security incident | History, GitHub scanning and access logs | Revoke/rotate immediately, notify instructor; do NOT assume gitignore fixes history |
| "Unable to resolve action" | Permissions/network | Actions policy or unsupported repo | Check policy, runner log, allowed versions |

## Standard diagnosis bundle (safe, avoid secrets)

```bash
pwd
git status -sb
git remote -v
git branch -vv
git log -3 --oneline --decorate
python --version
python -m pytest -v
```

Be careful when posting remote URLs: credential-bearing URLs must be redacted. Never paste `git config --list` unredacted if credentials or tokens may appear; share only relevant nonsecret settings.

## Different red signals mean different things

- Red `test`: commit's Python or dependency workflow failed.
- Red `aws-identity`: IAM or OIDC identity mismatch; no deployment attempted.
- Red `gcp-identity`: Google federation or target identity mismatch.
- Yellow/skipped cloud job: often correct because opt-in variable is off or run is a PR.
- Grey/cancelled: a newer commit superseded an older run due to concurrency settings.

## Incident rules

Never `git push --force`, delete `.git`, delete state, reset shared branches, enable administrator permissions, turn off branch protection, or commit cloud keys to "fix" CI. Preserve run URL/commit SHA/log lines, write down the observed condition and ask for review when crossing authorization boundaries.
