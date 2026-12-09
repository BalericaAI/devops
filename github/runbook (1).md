# Runbook: Your First CI/CD Pipeline — GitHub Actions + AWS + Terraform

> **Who this is for:** Students who have used Jenkins but have never built a pipeline in GitHub Actions.
> **Time needed:** About 90 minutes in class.
> **Don't panic:** Your instructor is in the room. Every command here is copy‑and‑paste. You will not break anything that can't be undone, and Part 9 removes everything at the end.

---

## Table of Contents

0. [Before You Start: The Big Picture](#part-0--before-you-start-the-big-picture)
1. [CLI Survival Guide (read this first!)](#part-1--cli-survival-guide-read-this-first)
2. [Set Up Your Variables](#part-2--set-up-your-variables)
3. [Create the OIDC "Trust Link" Between GitHub and AWS](#part-3--create-the-oidc-trust-link-between-github-and-aws)
4. [Create the Two IAM Roles](#part-4--create-the-two-iam-roles)
5. [Create the Terraform State Bucket](#part-5--create-the-terraform-state-bucket)
6. [Set Up the GitHub Repository](#part-6--set-up-the-github-repository)
7. [Add the Terraform Code and the Pipeline File](#part-7--add-the-terraform-code-and-the-pipeline-file)
8. [Push With Git and Watch the Pipeline Run](#part-8--push-with-git-and-watch-the-pipeline-run)
9. [Clean Up](#part-9--clean-up)
10. [Troubleshooting](#part-10--troubleshooting)

---

## Part 0 — Before You Start: The Big Picture

### What are we building?

A **pipeline** is a robot that runs your commands for you every time you change your code.
You've seen this in Jenkins. Today we build the same idea in **GitHub Actions**.

Here is the whole flow in plain English:

```
 You edit Terraform code on your laptop
            │
            ▼
 You "git push" it to GitHub on a new branch
            │
            ▼
 You open a Pull Request (PR)  ──►  Pipeline runs "terraform plan"
            │                         (shows what WOULD change, changes nothing)
            ▼
 You merge the PR into main    ──►  Pipeline waits for instructor approval
            │
            ▼
 Instructor clicks "Approve"   ──►  Pipeline runs "terraform apply"
                                      (actually builds it in AWS)
```

### Jenkins → GitHub Actions cheat sheet

You already know these ideas. They just have new names.

| In Jenkins you had...                  | In GitHub Actions it's called...                    |
|----------------------------------------|-----------------------------------------------------|
| `Jenkinsfile`                          | Workflow file (`.github/workflows/terraform.yml`)   |
| Jenkins server / agent                 | **Runner** (a temporary computer GitHub gives you)  |
| Stage                                  | **Job**                                             |
| Step (`sh 'command'`)                  | **Step** (`run: command`)                           |
| Plugin                                 | **Action** (`uses: something@v4`)                   |
| Credentials stored in Jenkins          | **OIDC role** — *no stored passwords at all!*       |
| "Build with Parameters" / input step   | **Environment** with required reviewers             |

### What is OIDC and why do we care?

In Jenkins, you probably saved an **AWS Access Key** inside Jenkins credentials.
That key is like a house key: it works forever until someone changes the lock, and if it leaks, anyone can use it.

**OIDC** works more like a hotel key card:

1. GitHub says to AWS: *"Hi, I'm the pipeline for repo `myorg/tf-demo`, here's my signed ID badge."*
2. AWS checks: *"Do I trust GitHub? Yes. Is this the repo I agreed to? Yes."*
3. AWS hands out a **temporary** key that expires in 1 hour.

No passwords are stored anywhere. Nothing to leak. That's the whole point.

### What you need before class

- [ ] An AWS account (your class sandbox account) with admin access
- [ ] A GitHub account
- [ ] These tools installed (your instructor will help check):
  - `aws` (AWS CLI version 2)
  - `gh` (GitHub CLI)
  - `git`
  - `terraform` (version 1.10 or newer)

---

## Part 1 — CLI Survival Guide (read this first!)

The command line looks scary, but you only need to know **five things** for today.

### 1. Lines starting with `#` are comments

```bash
# This is a comment. The computer IGNORES it.
# It's just a note written for you, the human.
echo "hello"   # A comment can also go at the end of a line.
```

You can paste comments into the terminal safely — they do nothing.

### 2. A backslash `\` at the end means "this command continues on the next line"

```bash
# These two are EXACTLY the same command:
aws iam list-roles --max-items 5 --output table

aws iam list-roles \
  --max-items 5 \
  --output table
```

We split long commands this way so they're easier to read.
⚠️ Make sure there is **no space after** the `\`.

### 3. `$SOMETHING` is a variable (a saved value)

```bash
# Save a value into a variable called MY_NAME
export MY_NAME="Ana"

# Use it by putting $ in front
echo "Hello $MY_NAME"     # prints: Hello Ana
```

Variables save you from retyping long things like account numbers.
⚠️ Variables disappear if you **close the terminal**. If that happens, just re-run Part 2.

### 4. Copy one block at a time

Each grey box is one block. Copy it, paste it, press **Enter**, and **read the output** before moving on.
If something turns red or says `Error`, stop and raise your hand. 🙋

### 5. Checking your work

After most steps there's a **✅ Check** command. Run it. If the output looks like the example, you're good.

---

## Part 2 — Set Up Your Variables

We save the important values once, so we can reuse them in every later command.

```bash
# ---------------------------------------------------------------
# STEP 2.1 — Log in to AWS (if your instructor hasn't already)
# ---------------------------------------------------------------
# This opens a prompt asking for your access key, secret, and region.
# Your instructor will give you these for the sandbox account.
# (Yes — WE use a key on our laptop to SET THINGS UP. The PIPELINE will not.)
aws configure
```

```bash
# ---------------------------------------------------------------
# STEP 2.2 — Save your values into variables
# ---------------------------------------------------------------

# Ask AWS "what is my account number?" and save the answer.
# The part inside $( ... ) runs first, and its result is stored.
export AWS_ACCOUNT_ID=$(aws sts get-caller-identity --query Account --output text)

# The AWS region we'll build in. Keep this the same as your instructor's.
export AWS_REGION=us-east-1

# Your GitHub username (CHANGE THIS to your own!)
export GH_OWNER=your-github-username

# The name of the repo we'll create for this lab
export GH_REPO=tf-pipeline-lab

# The ID (ARN) of the OIDC trust link we will create in Part 3.
# An ARN is just AWS's "full address" for something.
export OIDC_ARN="arn:aws:iam::${AWS_ACCOUNT_ID}:oidc-provider/token.actions.githubusercontent.com"

# A unique name for our Terraform state bucket.
# S3 bucket names must be unique across ALL of AWS, so we add the account number.
export STATE_BUCKET="tfstate-${AWS_ACCOUNT_ID}"
```

✅ **Check** — print them all out:

```bash
# echo just prints text to the screen.
echo "Account: $AWS_ACCOUNT_ID"
echo "Region:  $AWS_REGION"
echo "GitHub:  $GH_OWNER/$GH_REPO"
echo "Bucket:  $STATE_BUCKET"
```

You should see a 12-digit account number and your GitHub name. If any line is blank, re-run Step 2.2.

---

## Part 3 — Create the OIDC "Trust Link" Between GitHub and AWS

This tells AWS: **"I trust ID badges signed by GitHub Actions."**
You only ever do this **once per AWS account**.

```bash
# ---------------------------------------------------------------
# STEP 3.1 — Create the OIDC identity provider
# ---------------------------------------------------------------
#   --url            = WHO signs the ID badges (GitHub's token service)
#   --client-id-list = WHO the badge is meant for (AWS's login service, "STS")
aws iam create-open-id-connect-provider \
  --url https://token.actions.githubusercontent.com \
  --client-id-list sts.amazonaws.com
```

> 💡 **If you get an error mentioning `thumbprint`:** your AWS CLI is older. Run this version instead:
>
> ```bash
> # Same command, plus GitHub's published certificate fingerprints.
> aws iam create-open-id-connect-provider \
>   --url https://token.actions.githubusercontent.com \
>   --client-id-list sts.amazonaws.com \
>   --thumbprint-list 6938fd4d98bab03faadb97b34396831e3780aea1 1c58a3a8518e8759bf075b76b750d4f2df264fcd
> ```

✅ **Check:**

```bash
# List all OIDC providers in this account. You should see one ending in
# "token.actions.githubusercontent.com".
aws iam list-open-id-connect-providers
```

---

## Part 4 — Create the Two IAM Roles

A **role** is a set of permissions that someone can "wear" temporarily — like putting on a staff badge.

We make **two** roles, on purpose:

| Role            | Who can wear it                         | What it can do                      |
|-----------------|-----------------------------------------|-------------------------------------|
| `gha-tf-plan`   | Pull Requests from your repo            | **Look** at AWS (read-only)         |
| `gha-tf-apply`  | Only the approved `prod` deployment     | **Build** things in AWS             |

Why two? So that someone opening a Pull Request **cannot** change anything in AWS. Only approved, merged code can.

### Step 4.1 — Write the "who can wear this role" files (trust policies)

```bash
# ---------------------------------------------------------------
# STEP 4.1a — Trust policy for the PLAN role
# ---------------------------------------------------------------
# "cat > file <<EOF ... EOF" means: write everything between the EOFs into a file.
# Your $VARIABLES get filled in automatically.
#
# The most important line is "sub" (subject). It says:
#   ONLY pull requests from MY repo may use this role.
cat > trust-plan.json <<EOF
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": { "Federated": "${OIDC_ARN}" },
    "Action": "sts:AssumeRoleWithWebIdentity",
    "Condition": {
      "StringEquals": {
        "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
        "token.actions.githubusercontent.com:sub": "repo:${GH_OWNER}/${GH_REPO}:pull_request"
      }
    }
  }]
}
EOF
```

```bash
# ---------------------------------------------------------------
# STEP 4.1b — Trust policy for the APPLY role
# ---------------------------------------------------------------
# Same idea, but now "sub" says:
#   ONLY jobs running in the "prod" environment of MY repo may use this role.
# (We create the "prod" environment in Part 6 — it's where the approval button lives.)
cat > trust-apply.json <<EOF
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": { "Federated": "${OIDC_ARN}" },
    "Action": "sts:AssumeRoleWithWebIdentity",
    "Condition": {
      "StringEquals": {
        "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
        "token.actions.githubusercontent.com:sub": "repo:${GH_OWNER}/${GH_REPO}:environment:prod"
      }
    }
  }]
}
EOF
```

✅ **Check** — look inside a file to make sure your values got filled in:

```bash
# You should see YOUR account number and YOUR GitHub name — not "${...}".
cat trust-plan.json
```

### Step 4.2 — Write the "what can this role do" files (permission policies)

```bash
# ---------------------------------------------------------------
# STEP 4.2a — Permission to use the Terraform state bucket
# ---------------------------------------------------------------
# BOTH roles need this. Terraform keeps its "memory" (state file) in S3,
# and it must be able to read it, write it, and create a lock file
# so two pipelines don't change things at the same time.
cat > state-access.json <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "s3:ListBucket",
      "Resource": "arn:aws:s3:::${STATE_BUCKET}"
    },
    {
      "Effect": "Allow",
      "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"],
      "Resource": "arn:aws:s3:::${STATE_BUCKET}/*"
    }
  ]
}
EOF
```

```bash
# ---------------------------------------------------------------
# STEP 4.2b — What the APPLY role is allowed to build
# ---------------------------------------------------------------
# In this lab, our Terraform only creates an S3 bucket whose name starts
# with "class-demo-". So we ONLY allow that. This is "least privilege":
# give the robot exactly what it needs and nothing more.
cat > apply-permissions.json <<EOF
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": "s3:*",
    "Resource": [
      "arn:aws:s3:::class-demo-*",
      "arn:aws:s3:::class-demo-*/*"
    ]
  }]
}
EOF
```

### Step 4.3 — Create the roles and attach the permissions

```bash
# ---------------------------------------------------------------
# STEP 4.3a — Create the PLAN role (read-only)
# ---------------------------------------------------------------
# Create the role and tell it who may wear it (the trust file).
# "file://" tells the AWS CLI to read from a file on your laptop.
aws iam create-role \
  --role-name gha-tf-plan \
  --assume-role-policy-document file://trust-plan.json

# Give it AWS's built-in "read-only" permission set.
aws iam attach-role-policy \
  --role-name gha-tf-plan \
  --policy-arn arn:aws:iam::aws:policy/ReadOnlyAccess

# Give it access to the state bucket.
aws iam put-role-policy \
  --role-name gha-tf-plan \
  --policy-name tf-state-access \
  --policy-document file://state-access.json
```

```bash
# ---------------------------------------------------------------
# STEP 4.3b — Create the APPLY role (can build things)
# ---------------------------------------------------------------
aws iam create-role \
  --role-name gha-tf-apply \
  --assume-role-policy-document file://trust-apply.json

# Allow it to build our class-demo bucket...
aws iam put-role-policy \
  --role-name gha-tf-apply \
  --policy-name tf-apply \
  --policy-document file://apply-permissions.json

# ...and to use the state bucket.
aws iam put-role-policy \
  --role-name gha-tf-apply \
  --policy-name tf-state-access \
  --policy-document file://state-access.json
```

✅ **Check:**

```bash
# Show both roles in a neat table. You should see gha-tf-plan and gha-tf-apply.
aws iam list-roles \
  --query "Roles[?starts_with(RoleName, 'gha-tf')].[RoleName,Arn]" \
  --output table
```

---

## Part 5 — Create the Terraform State Bucket

Terraform needs somewhere to remember what it built. On your laptop that's a local file,
but a pipeline runner is thrown away after every run — so we keep the memory in **S3**.

```bash
# ---------------------------------------------------------------
# STEP 5.1 — Create the bucket
# ---------------------------------------------------------------
# NOTE: This works as-is for us-east-1. If your instructor uses a different
# region, add this to the end:  --create-bucket-configuration LocationConstraint=$AWS_REGION
aws s3api create-bucket \
  --bucket "$STATE_BUCKET" \
  --region "$AWS_REGION"
```

```bash
# ---------------------------------------------------------------
# STEP 5.2 — Make the bucket safe
# ---------------------------------------------------------------

# Versioning = keep old copies. If the state file gets damaged, we can roll back.
aws s3api put-bucket-versioning \
  --bucket "$STATE_BUCKET" \
  --versioning-configuration Status=Enabled

# Encryption = scramble the data at rest. State files can contain secrets!
aws s3api put-bucket-encryption \
  --bucket "$STATE_BUCKET" \
  --server-side-encryption-configuration \
  '{"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"AES256"}}]}'

# Block public access = nobody on the internet can ever read this bucket.
aws s3api put-public-access-block \
  --bucket "$STATE_BUCKET" \
  --public-access-block-configuration \
  BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
```

✅ **Check:**

```bash
# Should print:  "Status": "Enabled"
aws s3api get-bucket-versioning --bucket "$STATE_BUCKET"
```

---

## Part 6 — Set Up the GitHub Repository

Now we switch from AWS to GitHub. We'll use the `gh` tool (GitHub CLI).

```bash
# ---------------------------------------------------------------
# STEP 6.1 — Log in to GitHub
# ---------------------------------------------------------------
# Follow the prompts. Choose: GitHub.com → HTTPS → Login with a web browser.
# It will show a code; paste it into the browser page that opens.
gh auth login
```

```bash
# ---------------------------------------------------------------
# STEP 6.2 — Create the repo and download it to your laptop
# ---------------------------------------------------------------
#   --private  = only you can see it
#   --clone    = also make a copy on your laptop
#   --add-readme = start with one file so "main" branch exists
gh repo create "$GH_OWNER/$GH_REPO" --private --clone --add-readme

# Move INTO the new folder. All the next steps happen inside it.
cd "$GH_REPO"
```

```bash
# ---------------------------------------------------------------
# STEP 6.3 — Tell the pipeline which roles to use
# ---------------------------------------------------------------
# These are "repository variables" — like Jenkins global properties.
# They're NOT secret: a role ARN is just an address, not a password.
gh variable set AWS_REGION         --body "$AWS_REGION"
gh variable set AWS_PLAN_ROLE_ARN  --body "arn:aws:iam::${AWS_ACCOUNT_ID}:role/gha-tf-plan"
gh variable set AWS_APPLY_ROLE_ARN --body "arn:aws:iam::${AWS_ACCOUNT_ID}:role/gha-tf-apply"
```

✅ **Check:**

```bash
# You should see all three variables listed.
gh variable list
```

```bash
# ---------------------------------------------------------------
# STEP 6.4 — Create the "prod" environment (the approval gate)
# ---------------------------------------------------------------
# An "environment" is a checkpoint. Any job that says "environment: prod"
# must pass its rules before it runs. This is like Jenkins' "input" step.

# First, look up your numeric GitHub user ID (GitHub needs the number, not the name).
export GH_USER_ID=$(gh api "users/$GH_OWNER" --jq .id)
echo "My GitHub ID is $GH_USER_ID"

# Create "prod", require YOU to approve before it runs,
# and only allow branches we pick (next command) to deploy.
gh api -X PUT "repos/$GH_OWNER/$GH_REPO/environments/prod" --input - <<EOF
{
  "reviewers": [ { "type": "User", "id": ${GH_USER_ID} } ],
  "deployment_branch_policy": {
    "protected_branches": false,
    "custom_branch_policies": true
  }
}
EOF

# Only the "main" branch is allowed to deploy to prod.
gh api -X POST "repos/$GH_OWNER/$GH_REPO/environments/prod/deployment-branch-policies" \
  -f name=main
```

> 💡 In a real company, the reviewer would be a team lead or the security team — not the same person who wrote the code. For class, you approve your own.

✅ **Check:** Open your repo in the browser and look at **Settings → Environments → prod**. You should see yourself as a required reviewer.

```bash
# Opens your repo's web page.
gh repo view --web
```

---

## Part 7 — Add the Terraform Code and the Pipeline File

Now we write two things:

1. **Terraform code** — *what* to build (one S3 bucket).
2. **Workflow file** — *how* the robot builds it (our "Jenkinsfile").

### Step 7.1 — The Terraform code

```bash
# ---------------------------------------------------------------
# STEP 7.1 — Create main.tf
# ---------------------------------------------------------------
cat > main.tf <<EOF
# ---- Terraform settings ----
terraform {
  required_version = ">= 1.10"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }

  # "backend" = where Terraform keeps its memory (state).
  # We point it at the S3 bucket from Part 5.
  backend "s3" {
    bucket       = "${STATE_BUCKET}"
    key          = "lab/terraform.tfstate"   # the file name inside the bucket
    region       = "${AWS_REGION}"
    encrypt      = true
    use_lockfile = true                      # prevents two runs at once
  }
}

# ---- Which cloud and region ----
provider "aws" {
  region = "${AWS_REGION}"
}

# ---- The thing we are building ----
# One S3 bucket. Its name MUST start with "class-demo-"
# because that's all our apply role is allowed to create.
resource "aws_s3_bucket" "demo" {
  bucket = "class-demo-${AWS_ACCOUNT_ID}"

  tags = {
    Owner   = "${GH_OWNER}"
    Purpose = "GitHub Actions pipeline lab"
  }
}
EOF
```

✅ **Check:**

```bash
# Look at the file. Your bucket name, region, and GitHub name should be filled in.
cat main.tf
```

### Step 7.2 — The pipeline (workflow) file

GitHub looks for pipelines in one special folder: `.github/workflows/`.

```bash
# ---------------------------------------------------------------
# STEP 7.2 — Create the workflow folder and file
# ---------------------------------------------------------------
# mkdir -p = make the folder (and any parent folders) if missing.
mkdir -p .github/workflows

# NOTE: This time we use 'EOF' in quotes. That tells the terminal
# "DON'T fill in variables" — because ${{ ... }} belongs to GitHub, not to us.
cat > .github/workflows/terraform.yml <<'EOF'
# ===============================================================
# This file is our "Jenkinsfile" for GitHub Actions.
# ===============================================================

name: terraform           # The name you'll see in the Actions tab.

# ---- WHEN does this pipeline run? (Jenkins: "Build Triggers") ----
on:
  pull_request:           # When someone opens/updates a PR...
    branches: [main]      # ...that targets the main branch.
  push:                   # When code lands on...
    branches: [main]      # ...the main branch (i.e., a PR was merged).

# ---- What is the pipeline allowed to do with GitHub itself? ----
permissions:
  id-token: write         # REQUIRED for OIDC: lets the job request its "ID badge".
  contents: read          # Lets the job download (check out) our code.

jobs:

  # ============================================================
  # JOB 1: PLAN — runs on Pull Requests. Changes NOTHING in AWS.
  # ============================================================
  plan:
    if: github.event_name == 'pull_request'   # Only run this job for PRs.
    runs-on: ubuntu-latest                    # Jenkins: "agent { label 'linux' }"

    steps:
      # Download our repo's code onto the runner.
      # (Jenkins: "checkout scm")
      - name: Check out code
        uses: actions/checkout@v4

      # Show GitHub's ID badge to AWS and get temporary keys
      # for the READ-ONLY plan role. No passwords stored anywhere!
      - name: Log in to AWS (plan role)
        uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: ${{ vars.AWS_PLAN_ROLE_ARN }}
          aws-region: ${{ vars.AWS_REGION }}

      # Install Terraform on the runner.
      - name: Install Terraform
        uses: hashicorp/setup-terraform@v3

      # Is the code neatly formatted? Fails if not.
      - name: Terraform fmt
        run: terraform fmt -check

      # Connect to the S3 state bucket and download the AWS provider.
      - name: Terraform init
        run: terraform init -input=false

      # Is the code valid Terraform? (catches typos)
      - name: Terraform validate
        run: terraform validate

      # Show what WOULD change. Read this output in the Actions tab!
      - name: Terraform plan
        run: terraform plan -input=false

  # ============================================================
  # JOB 2: APPLY — runs after merge to main. BUILDS things in AWS.
  # ============================================================
  apply:
    if: github.event_name == 'push' && github.ref == 'refs/heads/main'
    runs-on: ubuntu-latest

    # This line is the approval gate. The job PAUSES here until
    # a reviewer of the "prod" environment clicks Approve.
    environment: prod

    steps:
      - name: Check out code
        uses: actions/checkout@v4

      # Same login, but this time the APPLY role (can build things).
      # AWS only allows this because the job is in "environment: prod".
      - name: Log in to AWS (apply role)
        uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: ${{ vars.AWS_APPLY_ROLE_ARN }}
          aws-region: ${{ vars.AWS_REGION }}

      - name: Install Terraform
        uses: hashicorp/setup-terraform@v3

      - name: Terraform init
        run: terraform init -input=false

      # Actually build it. "-auto-approve" skips the "yes?" prompt,
      # because the HUMAN approval already happened at the environment gate.
      - name: Terraform apply
        run: terraform apply -input=false -auto-approve
EOF
```

> 💡 **Spacing matters in YAML!** It uses spaces (never tabs) to show what belongs to what — just like indentation in Python. If the pipeline says "invalid workflow file," it's almost always spacing.

### Step 7.3 — Tell Git which files to ignore

```bash
# ---------------------------------------------------------------
# STEP 7.3 — Create .gitignore
# ---------------------------------------------------------------
# Terraform makes some local junk files. We never want them in Git —
# especially state files, which can contain secrets.
cat > .gitignore <<'EOF'
.terraform/
*.tfstate
*.tfstate.*
*.tfplan
tfplan
EOF
```

---

## Part 8 — Push With Git and Watch the Pipeline Run

This is the moment it all comes together. 🎉

### Step 8.1 — Make a branch and push

```bash
# ---------------------------------------------------------------
# STEP 8.1 — Save your work to a new branch and send it to GitHub
# ---------------------------------------------------------------

# Make a new branch called "add-demo-bucket" and switch to it.
# (A branch = your own safe copy to work on, without touching main.)
git checkout -b add-demo-bucket

# Stage ALL new/changed files for the next save. The "." means "everything here".
git add .

# Save a snapshot with a message describing what you did.
git commit -m "Add demo S3 bucket and Terraform pipeline"

# Send your branch up to GitHub.
#   -u origin add-demo-bucket = "remember that this branch lives on GitHub"
git push -u origin add-demo-bucket
```

### Step 8.2 — Open a Pull Request (this triggers PLAN)

```bash
# ---------------------------------------------------------------
# STEP 8.2 — Open a Pull Request
# ---------------------------------------------------------------
# --fill = use your commit message as the PR title and description.
gh pr create --fill --base main
```

👀 **Watch it run:**

```bash
# Shows the pipeline running live in your terminal. Press Ctrl+C to stop watching
# (that only stops WATCHING — the pipeline keeps going).
gh run watch
```

Or open it in the browser — this is usually easier to read:

```bash
gh pr view --web
# Then click the "Checks" tab, or the "Actions" tab at the top of the repo.
```

✅ **What you should see:** the `plan` job turns green ✅. Click into the **Terraform plan** step and find this line:

```
Plan: 1 to add, 0 to change, 0 to destroy.
```

That means: *"If you approve this, I will create 1 bucket."* Nothing has been built yet!

### Step 8.3 — Merge the Pull Request (this triggers APPLY)

```bash
# ---------------------------------------------------------------
# STEP 8.3 — Merge the PR into main
# ---------------------------------------------------------------
#   --merge         = normal merge
#   --delete-branch = clean up the feature branch afterwards
gh pr merge --merge --delete-branch
```

### Step 8.4 — Approve the deployment

The `apply` job will now show **"Waiting for review"** ⏸️ — that's our approval gate working!

1. Go to your repo → **Actions** tab → click the newest run.
2. Click **Review deployments**.
3. Tick **prod** → click **Approve and deploy**.

```bash
# Shortcut to open the Actions page:
gh repo view --web
```

✅ **Check** — after the apply job turns green, ask AWS if your bucket exists:

```bash
# Should print your class-demo bucket name.
aws s3 ls | grep class-demo
```

🎉 **You just deployed infrastructure through a pipeline without storing a single AWS password in GitHub.**

### Step 8.5 — (Bonus) Make a change and do it again

```bash
# Go back to main and download the latest version.
git checkout main
git pull

# New branch for a new change.
git checkout -b add-tag
```

Open `main.tf` in any text editor and add a new line inside the `tags = { ... }` block, for example:

```hcl
    Class   = "Week 7"
```

Then:

```bash
git add main.tf
git commit -m "Add Class tag to demo bucket"
git push -u origin add-tag
gh pr create --fill --base main
```

This time the plan should say **`0 to add, 1 to change, 0 to destroy`**. Merge and approve as before.

---

## Part 9 — Clean Up

Always clean up your sandbox at the end of class. Run these **in order**.

```bash
# ---------------------------------------------------------------
# STEP 9.1 — Destroy what Terraform built (from your laptop)
# ---------------------------------------------------------------
# Make sure you're inside the repo folder and on the latest main.
git checkout main && git pull

# Connect to the same state bucket the pipeline used, then destroy.
# It will ask "Do you really want to destroy?" — type: yes
terraform init
terraform destroy
```

```bash
# ---------------------------------------------------------------
# STEP 9.2 — Empty and delete the state bucket
# ---------------------------------------------------------------
# Because versioning is ON, we must delete every old version too.
# This one-liner lists all versions and deletes them.
aws s3api delete-objects --bucket "$STATE_BUCKET" \
  --delete "$(aws s3api list-object-versions --bucket "$STATE_BUCKET" \
  --query '{Objects: [Versions[], DeleteMarkers[]][].{Key:Key,VersionId:VersionId}}' \
  --output json)"

aws s3api delete-bucket --bucket "$STATE_BUCKET"
```

```bash
# ---------------------------------------------------------------
# STEP 9.3 — Remove the IAM roles
# ---------------------------------------------------------------
# A role can't be deleted while permissions are still attached,
# so we remove the permissions first, then the role.

# Plan role
aws iam detach-role-policy --role-name gha-tf-plan \
  --policy-arn arn:aws:iam::aws:policy/ReadOnlyAccess
aws iam delete-role-policy --role-name gha-tf-plan --policy-name tf-state-access
aws iam delete-role --role-name gha-tf-plan

# Apply role
aws iam delete-role-policy --role-name gha-tf-apply --policy-name tf-apply
aws iam delete-role-policy --role-name gha-tf-apply --policy-name tf-state-access
aws iam delete-role --role-name gha-tf-apply
```

```bash
# ---------------------------------------------------------------
# STEP 9.4 — Remove the OIDC trust link
# ---------------------------------------------------------------
# ⚠️ Only do this in a SANDBOX account! In a shared account,
# other pipelines may be using it. Ask your instructor first.
aws iam delete-open-id-connect-provider --open-id-connect-provider-arn "$OIDC_ARN"
```

```bash
# ---------------------------------------------------------------
# STEP 9.5 — (Optional) Delete the GitHub repo
# ---------------------------------------------------------------
# First give gh permission to delete repos (it will open the browser).
gh auth refresh -s delete_repo
gh repo delete "$GH_OWNER/$GH_REPO" --yes
```

---

## Part 10 — Troubleshooting

| What you see | What it means | How to fix it |
|---|---|---|
| `Not authorized to perform sts:AssumeRoleWithWebIdentity` | AWS checked the ID badge and said **no**. The repo name, branch, or environment doesn't match the trust policy. | Run `cat trust-plan.json` / `cat trust-apply.json`. Is the GitHub username **exactly** right (case matters)? Is the repo name right? |
| `Could not load credentials from any providers` | The job never asked for an ID badge. | Check the workflow has `permissions:` → `id-token: write`. |
| `Invalid workflow file` | YAML spacing problem. | Look for tabs or misaligned lines. Compare with Step 7.2. |
| `AccessDenied` during `terraform plan` on the state bucket | The role can't read the state file. | Re-run Step 4.3 `put-role-policy ... tf-state-access` for that role. |
| `AccessDenied` creating the bucket during apply | The bucket name doesn't start with `class-demo-`. | Check the `bucket =` line in `main.tf`. |
| `BucketAlreadyExists` | S3 names are global; someone else has it. | Change the bucket name in `main.tf` (keep the `class-demo-` prefix). |
| `terraform fmt -check` fails | Your code isn't neatly formatted. | Run `terraform fmt` on your laptop, then commit and push again. |
| Apply job stuck on "Waiting" | That's the approval gate — it's working! | Actions tab → **Review deployments** → **Approve and deploy**. |
| Variables are empty (`echo $AWS_ACCOUNT_ID` prints nothing) | You opened a new terminal. | Re-run Part 2, Step 2.2. |
| `Error acquiring the state lock` | Another run is still going, or one crashed. | Wait a minute and re-run. If it persists, raise your hand. |

### 🧪 Try-it-yourself security experiment

Want to *see* OIDC protecting you? Ask your instructor first, then:

1. Edit `trust-plan.json` and change the repo name to something wrong (e.g. `wrong-repo`).
2. Update the role: `aws iam update-assume-role-policy --role-name gha-tf-plan --policy-document file://trust-plan.json`
3. Push a small change and open a PR.
4. Watch the plan job **fail** with `Not authorized`. That's AWS refusing a pipeline it doesn't trust.
5. Fix the name, update the role again, and re-run the job.

---

### Key takeaways

- **GitHub Actions** = Jenkins, but the pipeline file lives in your repo and GitHub supplies the runner.
- **OIDC** = no stored AWS keys. GitHub proves who it is; AWS hands out a 1-hour key.
- **Two roles** = PRs can only *look*; only approved, merged code can *build*.
- **Plan on PR, apply on merge** = every change is reviewed before it touches AWS.
- **Remote state in S3** = the pipeline's memory survives after the runner is thrown away.
