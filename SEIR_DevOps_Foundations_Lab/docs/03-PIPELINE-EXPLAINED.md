# 03 — The pipeline, from push event to test report

The goal is not to memorize YAML. The goal is to answer: **What event caused my code to run, where did it run, what exact commit was tested, and what happens when it fails?**

## CI/CD vocabulary

**Continuous Integration (CI)** automatically builds and checks proposed code changes frequently. **Continuous Delivery (CD)** prepares a release that can be deployed after approval. **Continuous Deployment** releases automatically when policy gates pass. This lab implements CI plus optional authentication smoke tests—not an automatic cloud deployment.

| GitHub Actions element | Meaning | Here |
|---|---|---|
| Workflow | Automation defined as YAML | `.github/workflows/devops-foundations.yml` |
| Event | Trigger for a workflow | `push`, `pull_request`, `workflow_dispatch` |
| Job | Collection of steps on a runner | `test`, `aws-identity`, `gcp-identity` |
| Runner | Machine GitHub allocates | `ubuntu-latest` |
| Step | A single action or shell command | Checkout, setup Python, pytest |
| Action | Reusable prebuilt step | `actions/checkout` |
| Artifact | Saved output from job | Not used yet to avoid accidental data leaks |
| Permissions | GitHub token access + GitHub OIDC permission | `contents: read`; optional `id-token: write` |
| Secret/variable | Config injected into jobs | Nonsecret repository `vars`, no private keys |
| Check | Pass/fail result attached to commit/PR | Python CI job |

## Walk through the YAML from top to bottom

`name` is the label in GitHub Actions. `on.push.branches: [main]` means GitHub triggers on **new pushes** to main; `on.pull_request.branches: [main]` means PR activity targeting main also starts the workflow; `workflow_dispatch` exposes a manual Run workflow button. `permissions: contents: read` limits the workflow's default `GITHUB_TOKEN`; it does not let the runner push code to GitHub. `concurrency` cancels superseded runs for the same event/branch to save runner time. `jobs.test.runs-on: ubuntu-latest` requests an isolated hosted Linux runner.

The checkout Action retrieves the precise commit associated with the event. `setup-python` installs the selected Python interpreter on the runner. `compileall` verifies Python syntax. `pip install -r requirements.txt` installs only the test dependency. `python -m pytest -v` executes five tests. A failing test exits nonzero, making the step, job and workflow fail; red CI is **information**, not a reason to delete code or state.

`needs: [test]` ensures optional AWS/GCP identity tests occur only after Python tests succeed. The cloud jobs require TWO protections: a push/dispatch on main AND the relevant repository variable (`ENABLE_AWS_OIDC` or `ENABLE_GCP_WIF`) exactly equal to `true`. By default, they appear **skipped**; skipped cloud jobs are normal in the baseline lab. Both cloud jobs request `id-token: write` only within their specific job to obtain short-lived OIDC tokens.

## The flow and where failures are diagnosed

```text
Developer saves source in VS Code
        |  (NO workflow yet)
Developer stages and commits local snapshot
        |  (still NO push event)
Developer pushes local branch to GitHub
        |
        +--> Github push event, matching on.push.branches: [main]?
                | Yes
                v
             test job (hosted runner)
                | checkout exact commit
                | compile code
                | install pytest
                | run tests
                +-- fail --> red checks + logs; fix commit and push
                |
                +-- pass --> green checks
                               | optional AWS/GCP identity only, if enabled
```

If a student pushes to a **feature branch** and the YAML only has push for `main`, a direct feature-branch push does NOT start the `push` workflow. Open a PR targeting `main`: that triggers the `pull_request` event. After merging the PR, the merge/squash commit pushed to main triggers main's `push` workflow.

## Inspecting one real run

1. Open GitHub repository → Actions → workflow → latest run.
2. Identify the triggering event: push, pull_request or manual dispatch.
3. Note branch and commit SHA.
4. Expand `test` → inspect Checkout and Run tests. Identify the exact assertion.
5. Compare with `git log --oneline -3` on your laptop. If the SHAs differ, you may be looking at an old run or an unpushed local commit.
6. Inspect optional cloud jobs. "Skipped" is correct when opt-in variables are not enabled.

## Reading the expression syntax

`${{ github.ref }}` is a GitHub Actions expression, not Bash. `${{ vars.AWS_REGION }}` reads a **nonsecret** repository Actions variable. `$GITHUB_SHA` inside a shell `run` block is an environment variable. Be able to point to both syntaxes and explain why they differ.

## Local tests are a prerequisite, not a substitute

Run `python -m pytest -v` before pushing. CI repeats the test on a clean runner; this catches "works on my laptop" differences, missing dependencies, absent files, and uncommitted work. If you forget to commit `requirements.txt`, your local virtual environment may succeed while CI fails.

## Version and supply-chain controls

Examples use GitHub's maintained Actions by version tags for readability. In regulated production, prefer audited immutable commit SHA pins, review Action releases, limit `GITHUB_TOKEN` permissions, use branch protection/required checks, avoid invoking untrusted PR code with cloud credentials, and require approval for deployment environments. Hosted runner capacity and costs depend on account/repository plan and policies.

## CI versus cloud login versus deployment

A successful CI check proves that the **tests ran and passed** on that commit. A successful AWS STS or GCP WIF check proves that the workflow authenticated to the expected cloud identity. Neither demonstrates that cloud resources were created or that an application works in production. A later deployment lab must add specific permissions, changes, approvals, health checks, and rollback.

Official GitHub syntax: https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax
