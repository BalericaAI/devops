# 05 — Google Cloud authentication: GitHub Actions to GCP without JSON keys

**Goal:** Authenticate a GitHub runner through Google Workload Identity Federation and a dedicated service account; verify the identity and target project. **No JSON private key**, no Cloud Run/GKE deployment, no resource write permissions in this first lab.

## How it works

```text
GitHub Actions runner
   | GitHub OIDC JWT (short-lived, id-token: write)
   v
Google Cloud Workload Identity Pool + OIDC Provider
   | checks issuer and attribute condition for EXACT repo/main branch
   v
Workload Identity User grant ON TARGET SERVICE ACCOUNT
   | impersonates service account; credential minting
   v
Google Cloud access token (short-lived)
   | gcloud auth + project check
   v
Expected GCP service account and project; no deployment
```

A **project ID** (e.g. `balerica-student-lab`) is a name; **project number** (numeric) appears in WIF pool paths. A **workload identity pool** contains providers; a **provider** establishes how GitHub identities are admitted; a **service account** is the target GCP execution identity. You don't need a new GCP account or JSON key for each CI platform.

## Administrator setup in Google Cloud Shell

This is an initial setup template, **not** blindly idempotent. Run in a classroom project only after confirming resources don't already exist. Replace placeholders, verify output and ensure authorized IAM scope. The script grants only service-account impersonation to a restricted GitHub repo/branch; it does not grant workload write access.

```bash
export PROJECT_ID="YOUR_GCP_PROJECT_ID"
export GH_OWNER="YOUR_GITHUB_OWNER"
export GH_REPO="YOUR_GITHUB_OWNER/YOUR_STUDENT_REPO"
export POOL_ID="seir-gh"
export PROVIDER_ID="github"
export SA_NAME="seir-gh-ci"

gcloud config set project "$PROJECT_ID"
export PROJECT_NUMBER="$(gcloud projects describe "$PROJECT_ID" --format='value(projectNumber)')"

gcloud services enable iam.googleapis.com iamcredentials.googleapis.com sts.googleapis.com cloudresourcemanager.googleapis.com

gcloud iam workload-identity-pools create "$POOL_ID" \
  --project="$PROJECT_ID" --location=global \
  --display-name="SEIR GitHub Actions Pool"

gcloud iam workload-identity-pools providers create-oidc "$PROVIDER_ID" \
  --project="$PROJECT_ID" --location=global \
  --workload-identity-pool="$POOL_ID" \
  --issuer-uri="https://token.actions.githubusercontent.com" \
  --attribute-mapping="google.subject=assertion.sub,attribute.repository=assertion.repository,attribute.repository_owner=assertion.repository_owner,attribute.ref=assertion.ref" \
  --attribute-condition="assertion.repository_owner=='${GH_OWNER}' && assertion.repository=='${GH_REPO}' && assertion.ref=='refs/heads/main'"

gcloud iam service-accounts create "$SA_NAME" \
  --project="$PROJECT_ID" --display-name="SEIR GitHub CI identity"

export SA_EMAIL="${SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"

gcloud iam service-accounts add-iam-policy-binding "$SA_EMAIL" \
  --project="$PROJECT_ID" \
  --role="roles/iam.workloadIdentityUser" \
  --member="principalSet://iam.googleapis.com/projects/${PROJECT_NUMBER}/locations/global/workloadIdentityPools/${POOL_ID}/attribute.repository/${GH_REPO}"
```

**Why both restrictions matter:** The provider attribute condition restricts admission to exactly the intended repository/main branch. The service account binding restricts which repository identity may impersonate that service account. The latter alone does not restrict the branch, so **keep the provider's branch condition** and additionally consider immutable repo IDs, protected environments and organization policy for enterprise use. Never remove restrictions to make authentication work. Provider setup may take a few minutes to propagate.

If the provider/SA/pool already exists, describe it (`gcloud iam workload-identity-pools ... describe`, `gcloud iam service-accounts describe`, `get-iam-policy`) and reuse only after verifying the exact configuration. In shared class projects, account/namespace collision and student isolation are important; instructors may preprovision student-specific providers or separate projects.

## Retrieve values

```bash
export PROVIDER_FULL_NAME="projects/${PROJECT_NUMBER}/locations/global/workloadIdentityPools/${POOL_ID}/providers/${PROVIDER_ID}"
echo "$PROVIDER_FULL_NAME"
echo "$SA_EMAIL"
```

Do NOT use the project ID where a provider path requires project NUMBER.

## Student GitHub Actions Variables

Repository → Settings → Secrets and variables → Actions → Variables:

| Name | Value |
|---|---|
| `GCP_PROJECT_ID` | GCP project ID (not project number) |
| `GCP_WORKLOAD_IDENTITY_PROVIDER` | `projects/PROJECT_NUMBER/locations/global/workloadIdentityPools/seir-gh/providers/github` |
| `GCP_SERVICE_ACCOUNT` | `seir-gh-ci@PROJECT_ID.iam.gserviceaccount.com` |
| `ENABLE_GCP_WIF` | `true` |

The workflow uses `google-github-actions/auth@v3`, followed by `google-github-actions/setup-gcloud@v3`. **Checkout comes before authentication**. A token is minted and discarded without printing it. The job verifies active account and project, and returns success only when token exchange works.

## What success proves—and does not prove

A passing GCP identity job proves the configured GitHub workload was admitted through WIF, impersonated the target service account, obtained an access token, and was pointed at the expected project. It does NOT prove permission to create GKE clusters or deploy Cloud Run. Those permissions belong to later approved lessons.

## Troubleshooting

- **Job skipped:** toggle false/missing, PR event, or not main.
- **`invalid_grant` or attribute condition failure:** issuer, repository owner/repo, branch, actual OIDC claims, audience, mapping.
- **`iam.serviceAccounts.getAccessToken` denied:** wrong service account or `roles/iam.workloadIdentityUser` binding, principalSet path/project NUMBER, or propagation delay.
- **Project number in the wrong place:** provider uses number; project selection uses ID.
- **`setup-gcloud` succeeds but token exchange fails:** auth config is invalid; installing gcloud is not proof of identity.
- **Target service rejects create operation:** expected in this lab; no deployment authorization granted.
- **Accidental JSON key stored in repo:** revoke/rotate, remove access, follow incident process; deleting the visible line is not enough.

## Evidence

Screenshot GCP project details (with approved identifiers), WIF provider issuer/condition, service account identity, successful GitHub Actions run, and one paragraph explaining why GitHub can authenticate without a service account JSON key.

## Official references

- https://docs.cloud.google.com/iam/docs/workload-identity-federation-with-deployment-pipelines
- https://github.com/google-github-actions/auth
- https://github.com/google-github-actions/setup-gcloud
