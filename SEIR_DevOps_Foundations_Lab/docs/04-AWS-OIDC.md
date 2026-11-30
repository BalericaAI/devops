# 04 — AWS authentication: GitHub Actions to AWS without keys

**Goal:** After a qualifying push, a GitHub runner obtains short-lived STS credentials for a narrowly trusted AWS IAM role, verifies the account ID and assumed role, and does **not** deploy anything. This is an **optional** extension to baseline Python CI.

## The identity model

```text
GitHub Actions runner
  | requests short-lived OIDC JWT (needs id-token: write)
  v
AWS IAM OIDC provider (issuer token.actions.githubusercontent.com)
  | validates issuer, audience=sts.amazonaws.com, exact subject
  v
AWS IAM role trust policy (who may assume this role?)
  | sts:AssumeRoleWithWebIdentity
  v
Temporary role credentials (what may this role do?)
  | aws sts get-caller-identity
  v
Expected AWS Account and role ARN; no EC2/ECR changes
```

**Authentication** = recognizing the GitHub workload identity and granting a role session. **Authorization** = the assumed IAM role's permissions for AWS APIs. Trust and authorization are separate policies. A successful `GetCallerIdentity` doesn't prove permission to deploy.

## Instructor / AWS administrator setup once per student account

The student must know their AWS account ID, Region (e.g., `us-east-1`), GitHub OWNER/REPO, and default/protected branch. The instructor or authorized administrator performs IAM setup (students need not be given broad IAM privileges).

**A. IAM OIDC provider:** AWS Console → IAM → Identity providers → Add OpenID Connect provider:

- Provider URL: `https://token.actions.githubusercontent.com`
- Audience: `sts.amazonaws.com`
- Reuse an already-created provider for the account; never create duplicate providers.

**B. IAM role trust policy** (illustrative format; replace placeholders and verify the actual GitHub OIDC subject before using):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": {
        "Federated": "arn:aws:iam::<ACCOUNT_ID>:oidc-provider/token.actions.githubusercontent.com"
      },
      "Action": "sts:AssumeRoleWithWebIdentity",
      "Condition": {
        "StringEquals": {
          "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
          "token.actions.githubusercontent.com:sub": "repo:<OWNER>/<REPO>:ref:refs/heads/main"
        }
      }
    }
  ]
}
```

This **branch-specific subject** should match the actual token's subject. GitHub can customize OIDC subject format, and newer repositories/org policies may use immutable identifiers. Environments can change `sub` to an environment form; check issuer/claims against the account's actual GitHub configuration. Do not replace conditions with wildcards as a workaround. If creating in an organization, consider repository ID/owner ID, protected environments and deployment restrictions appropriate to actual claim configuration.

**C. Role permissions:** The baseline step runs `aws sts get-caller-identity`, which normally needs no explicit Allow permission. Do not give AdministratorAccess, ECR, ECS, CloudFormation or EC2 management privileges for this verification exercise. The role exists to prove identity. Follow existing `github/AWS-PREREQUISITES.md` for background and future deployment discussion.

## Student GitHub Actions Variables (NOT Secrets)

Go to student GitHub repo → Settings → Secrets and variables → Actions → Variables:

| Name | Sample | Description |
|---|---|---|
| `AWS_ROLE_ARN` | `arn:aws:iam::<ACCOUNT_ID>:role/SEIR-GitHubActions-ReadIdentity` | Exact approved role ARN |
| `AWS_REGION` | `us-east-1` | Region; STS identity is account-scoped |
| `AWS_ACCOUNT_ID` | `<ACCOUNT_ID>` | Expected account to validate |
| `ENABLE_AWS_OIDC` | `true` | Opts in AWS identity job |

The role ARN and AWS account ID are not credentials, but they are still operational identifiers. Never store access keys as repository variables. There is **no AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY** in this lab.

## Trigger and expected result

Commit a harmless source or test change to a protected branch according to your student repository workflow; when pushed to `main`, the Python CI job succeeds, then the AWS identity job executes. The job uses `aws-actions/configure-aws-credentials@v6` with `id-token: write` and performs `aws sts get-caller-identity`. It compares the returned account ID against `AWS_ACCOUNT_ID` and reports the assumed role ARN. It does **not** deploy cloud infrastructure.

If your repo requires PRs, first push to a feature branch, open and merge a passing PR. The cloud identity job runs on the resulting main push (not the PR), ensuring untrusted PR code cannot directly invoke the cloud identity step.

## Troubleshooting: follow the boundaries

- **Job skipped:** `ENABLE_AWS_OIDC` is missing/not exact `true`, or workflow ran on a PR, or branch is not `main`.
- **`id-token` failure:** confirm `id-token: write` on AWS job and GitHub Actions policy.
- **`AssumeRoleWithWebIdentity` denied:** inspect exact IAM OIDC provider, audience, role ARN, token subject, branch, and org OIDC subject policy. Never loosen to `*`.
- **STS returns wrong account:** AWS_ROLE_ARN points to wrong account; stop, correct variables and trust.
- **Identity succeeds but a deploy command fails:** that is an authorization gap outside this lab, not a reason to add full admin privileges.

## Evidence

Screenshot Actions run with green Python CI and AWS job; capture the expected AWS account/assumed role (mask organizational identifiers if required). Explain why no permanent IAM user access key was needed. Show the trust-policy `sub` restriction without revealing credentials.

## Official references

- https://docs.github.com/en/actions/how-tos/secure-your-work/security-harden-deployments/oidc-in-aws
- https://github.com/aws-actions/configure-aws-credentials
- https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_create_for-idp_oidc.html
