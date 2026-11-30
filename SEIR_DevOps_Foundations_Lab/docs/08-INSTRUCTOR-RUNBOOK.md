# 08 — Instructor runbook: reusable GitHub DevOps Lab

**Objective:** Teach Git confidence first, GitHub Actions CI second, cloud federation third. Do not conflate authentication with deployment. This is deliberately independent from SEIR Module 1 EC2/COBOL, SEIR-I GCP/Azure identity and any future Azure DevOps/Harness/Jenkins materials.

## One-time instructor preparation

1. Review this package before releasing; all cloud write operations are excluded. Run `python -m pytest -v` locally. Confirm students have repo read/clone and Actions usage rights.
2. Choose classroom distribution: GitHub template repository or pre-provisioned individual student repositories. **Do not have 100 students push personal exercises to one main branch.** Each learner should use a dedicated repo/branch with explicit permission boundaries.
3. Review `github/AWS-PREREQUISITES.md`, `github/GCP-PREREQUISITES.md`, and earlier `github/README (2).md`. This curriculum expands those foundations without replacing sibling ADO/Harness/Jenkins work.
4. Confirm GitHub Actions enabled and repository Actions policy permits checked-out action versions.
5. In the first class, demonstrate save → stage → commit → push → run; deliberately stop after commit to show no remote activity. Then push and watch the automatic job.
6. Ask each student to use a private teaching repo if feasible, but note account Actions billing/quotas, organizational controls, and required check availability can vary.
7. Provide authorized IAM/WIF cloud configuration only to the enrolled cloud-track students. Never distribute one shared static AWS access key or GCP service account JSON key.

## Proposed live pacing

| Block | Minutes | Activity |
|---|---:|---|
| 1 | 25 | Git mental model, GitHub vs Git vs VS Code |
| 2 | 30 | Local repo, stage/commit, view graph/history |
| 3 | 25 | Push to GitHub, automatic CI run and logs |
| 4 | 30 | Branch and PR, red test and green fix |
| 5 | 25 | Merge conflicts/revert/secret hygiene |
| 6 | 25 | Optional cloud federation demonstrations |
| 7 | 20 | Troubleshooting, submission and assessment |

Self-study students may require 4–8 hours. Prior Git experience and cloud IAM access vary.

## Instructor demo script

- Start `git status`; change `app.py`; show `git diff`; stage in VS Code; inspect staged diff; commit. Ask "Did GitHub see it?" (No.)
- Push to main where allowed, otherwise PR and merge; point to GitHub Actions and compare SHA.
- Feature branch: intentionally break `test_withdrawal`, push and PR; show red assertion; fix and push; show green.
- Show `git log --graph` and `git show` historical version.
- Cloud track: show role trust and WIF attribute conditions, then **identity only**. Teach `id-token: write` is permission to request a GitHub OIDC token, not automatic cloud privileges.
- End: students explain the pipeline with no teacher assistance.

## Default safety posture

Cloud jobs are opt-in with repo variables. No role assumption on PRs. GITHUB_TOKEN defaults to read-only. Test job has no cloud credentials. Cloud identity jobs grant read-only identity verification rather than deployment. For production, use reviewed immutable action SHA pins, protected branches/environments, organization-owned accounts, tighter issuer/claim constraints and independent policy enforcement. Avoid `pull_request_target` with checkout/execution of untrusted PR source code.

## Reuse strategy

The same Git and CI material can precede ANY student cloud lab. To extend to app CI, replace toy calculator with the application's tests while retaining workflow triggers, branch discipline and tests-first practice. To deploy: introduce a separate workflow/job on approved protected environment and branch, add least-privilege IAM/service account resource permissions, test artifacts/image signing, deployment health checks and rollback, and explicit human approval. Do not broaden the identity smoke-test role.

## Jira DEV suggested structure

- Epic: DEV-FND Git confidence and GitHub Actions Foundations.
- Story: Workstation/VSC/Git setup and mental model.
- Story: Local Git lifecycle, branches, PRs and conflicts.
- Story: Automated GitHub Actions Python CI.
- Story: AWS GitHub OIDC authentication.
- Story: GCP GitHub WIF authentication.
- Story: Student troubleshooting, self-study and assessment.
- Story (later): ADO translation.
- Story (later): Harness translation.
- Story (later): Jenkins translation.

## Validation checklist

- [ ] Python compiles and 5 local tests pass
- [ ] Workflow YAML parser accepts structure (`on` key); Actions engine must still validate on first push
- [ ] Workflow exists at repository root `.github/workflows`
- [ ] No IAM users or permanent cloud credentials needed
- [ ] No cloud jobs on PR events
- [ ] Cloud jobs disabled by default
- [ ] Documented expected repo paths and correct learner ownership
- [ ] Jira stories mapped if tracking is authorized
- [ ] GitHub PR review before merging into instructor main

## Known boundaries

No live AWS/GCP deployment or role-provisioning is performed by the lab. The cloud CLI identity checks require instructors to configure trust correctly. Newer GitHub repositories may customize OIDC `sub` claims; validate actual claims rather than blindly copying the legacy trust JSON. Action version/requirements compatibility can evolve, so periodically verify current vendor releases.
