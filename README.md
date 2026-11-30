# Balerica AI — DevOps Teaching Materials

Reusable SEIR Foundations course material: one tiny synthetic Python banking
calculator, four CI/CD platforms, zero production deployments, zero real
banking data, and zero excuses for committing credentials.

## Where to go

| Folder | What it is |
|---|---|
| [`SEIR_DevOps_Foundations_Lab/`](SEIR_DevOps_Foundations_Lab/) | **Start here.** The full student lab: Git, GitHub Actions CI, optional keyless AWS OIDC / GCP WIF identity checks, docs 01–08. |
| [`github/`](github/) | GitHub Actions platform introduction plus AWS/GCP prerequisites. |
| [`ado/`](ado/) | Azure DevOps Pipelines introduction plus AWS/GCP prerequisites. |
| [`harnessai/`](harnessai/) | Harness CI introduction (with AI-assisted follow-up) plus AWS/GCP prerequisites. |
| [`jenkins/`](jenkins/) | Jenkins release-gate scripts: secrets/role gate, network/DB gate, roll-up, jq summarizer, and the Python release gate. Chewbacca enforces the policy. |

## Ground rules (students)

- Work in **your own lab repository**, never directly on the instructor's `main`.
- Never commit tokens, `.env` files, credential JSONs, `.aws/`, private keys,
  Terraform state, or anything that smells like production data. If you do it
  anyway: revoke, rotate, and tell the instructor. Deleting the line does not
  delete the history.
- Cloud identity is keyless (OIDC / Workload Identity Federation). If a lab
  step asks you to paste a long-lived access key, you are reading the wrong
  lab — or the wrong internet.

## Quick smoke test

```bash
cd SEIR_DevOps_Foundations_Lab
python3 -m venv .venv && source .venv/bin/activate
python -m pip install -r requirements.txt
python -m pytest -v        # expected: 5 passed
```
