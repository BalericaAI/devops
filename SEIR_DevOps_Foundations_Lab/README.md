# Balerica AI — Reusable DevOps Foundations Lab

**Lab code:** DEV-FND-01 | **Initial pipeline:** GitHub Actions | **Cloud tracks:** AWS and GCP | **Future:** Azure DevOps, Harness, Jenkins

This lab is reusable across classes. It deliberately uses a tiny synthetic Python banking calculator so that Git, pipelines, tests and cloud identity—not application complexity—are the subject. No infrastructure deployment occurs. No real banking information is used.

## Start here (students, including anyone who missed live class)

1. Read [Student onboarding](docs/01-START-HERE.md) and install Git, Python, VS Code and the GitHub account authentication method.
2. Read [Git explained deeply](docs/02-GIT-DEEP-DIVE.md) *before* editing files. Practice local commits and branches.
3. Use **your own lab repository**, not the instructor's main repository. Copy this project into the root of that repository. The workflow MUST be located at `.github/workflows/devops-foundations.yml` **at the repository root**.
4. Run tests locally; make a small edit in VS Code; **commit**, then **push/sync** to GitHub. Your `push` to `main` triggers GitHub Actions automatically. Saving a file or committing locally does **not** push it automatically.
5. Observe GitHub → Actions → `SEIR DevOps Foundations`. Identify the exact commit SHA tested.
6. Read the [pipeline explanation](docs/03-PIPELINE-EXPLAINED.md); intentionally break and fix one test on a feature branch, then use a pull request.
7. Choose [AWS](docs/04-AWS-OIDC.md), [GCP](docs/05-GCP-WIF.md), or both for keyless identity verification. These are optional extensions after the baseline CI passes.
8. Use [troubleshooting](docs/06-TROUBLESHOOTING.md) and [assessment](docs/07-EXERCISES-AND-EVIDENCE.md) to prove proficiency.

## The mental model

```text
VS Code editor -> Git working tree -> git add (staging area)
-> git commit (LOCAL snapshot) -> git push (REMOTE branch on GitHub)
-> GitHub push event -> GitHub Actions runner -> checkout exact commit
-> install Python -> unit tests -> pass/fail logs
                                  |
                        Optional AWS OIDC job: identity check
                        Optional GCP WIF job: identity check
```

**Automatic part:** GitHub Actions starts after a qualifying push, once the workflow exists on the branch. **Not automatic by default:** pushing local files from VS Code; that requires clicking Sync/Push or running `git push`. Do not install a blind auto-push-on-save extension in a professional project.

## Structure

```text
.github/workflows/devops-foundations.yml  # Must be at GitHub repository ROOT
app.py                                    # Tiny synthetic Python application
requirements.txt                          # Pytest
 tests/test_app.py                        # Five unit tests
 docs/01-START-HERE.md                    # Complete first-time guide
 docs/02-GIT-DEEP-DIVE.md                 # Git, VS Code, branches, conflicts
 docs/03-PIPELINE-EXPLAINED.md            # YAML and execution mechanics
 docs/04-AWS-OIDC.md                      # AWS federation, read-only identity
 docs/05-GCP-WIF.md                       # GCP federation, read-only identity
 docs/06-TROUBLESHOOTING.md               # Symptom -> diagnosis -> repair
 docs/07-EXERCISES-AND-EVIDENCE.md        # Lab exercises and assessment
 docs/08-INSTRUCTOR-RUNBOOK.md            # Prep, safeguards, scoring, future tools
```

## One-minute local test

```bash
python3 -m venv .venv
source .venv/bin/activate                 # Windows PowerShell: .venv\\Scripts\\Activate.ps1
python -m pip install -r requirements.txt
python -m pytest -v
```

Expected: **5 passed**. The pipeline performs the same tests in a fresh GitHub-hosted runner.

## Cloud variables (GitHub repository → Settings → Secrets and variables → Actions → Variables)

| Variable | AWS or GCP | Description |
|---|---|---|
| `ENABLE_AWS_OIDC` | AWS | Set to `true` to enable job; omit/false for baseline |
| `AWS_ROLE_ARN` | AWS | Restricted IAM role ARN; not a long-lived key |
| `AWS_REGION` | AWS | Example `us-east-1` |
| `AWS_ACCOUNT_ID` | AWS | Expected 12-digit account ID |
| `ENABLE_GCP_WIF` | GCP | Set to `true` to enable job |
| `GCP_PROJECT_ID` | GCP | Target GCP project ID |
| `GCP_WORKLOAD_IDENTITY_PROVIDER` | GCP | Full resource path with **project number** |
| `GCP_SERVICE_ACCOUNT` | GCP | Dedicated identity-check service account email |

The workflow has **no cloud jobs on pull requests**, and both cloud jobs are off until explicitly enabled. In the initial lab AWS calls only STS `GetCallerIdentity`; GCP only checks CLI identity/project and access-token exchange. No ECR/ECS/Cloud Run/GKE deployment privileges are needed.

## Relationship to existing BalericaAI/devops repository

The current repository already has `github/AWS-PREREQUISITES.md`, `github/GCP-PREREQUISITES.md`, and `github/README (2).md`, plus `ado/`, `harnessai/`, `jenkins/`. Those older documents remain useful reference material. This independent foundations project adds a root workflow, a runnable test fixture, and a more extensive student-oriented sequence; it does not replace those platform introductions.

## Policy

- Never commit tokens, `.env`, credential JSONs, `.aws/`, private keys, Terraform state or production data.
- Cloud identities must be restricted to the right GitHub repository and approved branch/environment; ask an administrator to configure role/provider trust.
- Require pull request checks and human approval before any future deployment jobs.
- Never run CI commands supplied by an untrusted pull request with elevated cloud credentials.
- All student changes occur in student lab repos or approved branches; do not push experiments directly to the instructor repository.

**Official references:** https://docs.github.com/en/actions ; https://git-scm.com/book/en/v2 ; https://docs.github.com/en/authentication
