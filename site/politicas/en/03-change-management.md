# Change management policy · [COMPANY]

> Template for SOC 2 readiness. Version 0.1 · Owner: [ROLE] · Review: yearly.

**TSC:** CC8.1 · **Technical evidence:** `config_grabando`, `cloudtrail_multirregion`, pull request history of the IaC

## 1. Purpose
Every change to production infrastructure and code is authorized, reviewed, tested and recorded.

## 2. Rules
1. Infrastructure is defined as code (OpenTofu/Terraform). Changes go through pull requests.
2. Each pull request is approved by at least one person other than its author; the main branch is protected.
3. The plan (`tofu plan`) is attached to the pull request before it is applied.
4. Emergency changes are documented and reviewed afterwards within [2] business days.
5. Non-IaC steps (deleting keys, retiring resources) need written approval and go into the change log.

## 3. Evidence
Reviewed pull requests, attached plans, AWS Config and CloudTrail change records.
