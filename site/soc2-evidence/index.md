---
title: "SOC 2 evidence on AWS for CPA firms | Jeiperd"
description: "Read-only tool that checks 25 AWS controls mapped to SOC 2 criteria, hardens with OpenTofu and writes dated evidence. See how subcontracting works."
url: "https://pp13-evidencias-soc2-aws.vercel.app/soc2-evidence/"
lang: "en"
updated: "2026-12-04"
---

## Who this is for

Small CPA firms and vCISO consultancies preparing a client for a SOC 2 audit. The firm keeps the client and the audit; I do the hands-on AWS work as a subcontractor, under the firm's brand, with a read-only role the client creates. Only the CPA firm issues the SOC 2 report.

[How the subcontracting works](https://n12-soc2-subcontratista.vercel.app/soc2-readiness/)

## What was seeded, and what was found

The lab account “Agenda Ceiba (demo)” was seeded with 18 misconfigurations and 3 good configurations (to catch false positives). Each seeded failure lists the controls that must catch it.

What was seeded, and what was found
| # | Seeded failure | Controls | Detected |
| S01 | Root user without MFA | `iam_root_mfa` | yes |
| S02 | No password policy | `iam_politica_contrasenas` | yes |
| S03 | Console user without MFA (ana.demo) | `iam_consola_mfa` | yes |
| S04 | 400-day-old access key (ci-deploy) | `iam_claves_rotadas_90d` | yes |
| S05 | “*:*” policy attached directly to a user | `iam_sin_politicas_admin_total` `iam_politicas_por_grupo` | yes |
| S06 | Bucket agenda-ceiba-adjuntos-demo public via policy and ACL | `s3_bucket_no_publico` | yes |
| S07 | Bucket agenda-ceiba-adjuntos-demo without encryption, TLS-only policy or versioning | `s3_cifrado_por_defecto` `s3_solo_tls` `s3_versionado` | yes |
| S08 | No account-level S3 Block Public Access | `s3_cuenta_bloqueo_publico` | yes |
| S09 | Security group with SSH and RDP open to 0.0.0.0/0 | `ec2_sg_sin_puertos_admin_abiertos` | yes |
| S10 | Default security group with rules | `ec2_sg_por_defecto_cerrado` | yes |
| S11 | EBS default encryption off in both regions | `ec2_ebs_cifrado_por_defecto` | yes |
| S12 | RDS unencrypted, public and without automated backups | `rds_cifrado` `rds_no_publico` `rds_copias_7_dias` | yes |
| S13 | KMS key without rotation | `kms_rotacion` | yes |
| S14 | No CloudTrail | `cloudtrail_multirregion` `cloudtrail_validacion_archivos` | yes |
| S15 | No GuardDuty | `guardduty_activo` | yes |
| S16 | No AWS Config | `config_grabando` | yes |
| S17 | No Security Hub | `securityhub_activo` | yes |
| S18 | No AWS Backup plan | `backup_plan` | yes |

### Good configurations (must not raise findings)

- B01 · Bucket agenda-ceiba-registros-demo private, encrypted, versioned, TLS-only: **no false positive**
- B02 · Web security group with 443 open, tagged publico-intencional=si: **no false positive**
- B03 · Root has no access keys: **no false positive**

## Explore the evidence

Filter by criterion and switch between before and after hardening. The numbers come from the same evidence files you can download below.

## How it works

- Seed: the simulated account starts with public buckets, no CloudTrail, no MFA, a 400-day-old key, SSH and RDP open to the Internet and an unencrypted public database.
- Collect “before”: 25 checks with a boto3 session that blocks any non-read call in code (Get/List/Describe only). 85 API calls, all read-only.
- Harden with OpenTofu: one module (account, two regions) applied by pull request. In the lab: 47 resources in state, 2 existing resources imported instead of recreated.
- Operations with written approval: delete the old key, retire the over-privileged user, the user enrolls MFA, retire the unencrypted database after cutover. Root MFA stays with the account owner.
- Collect “after” and hand over the folder: results per control, raw API data, quarterly access review CSV for the owner to sign, a CSV to upload as evidence to Vanta or Drata, a branded report and a SHA-256 manifest.

## Limits, said plainly

- Everything here ran against moto, a simulated AWS. A real account will show things the simulation can't: costs, latency, organization-level settings.
- Four steps the IaC does in a real account were applied with boto3 in the lab because the provider and moto don't get along (listed in the repo with the reason). The controls then checked the result the same way.
- Root MFA cannot be turned on by API; it stays failing until the owner does it in the console. That is why “after” is not 100%.
- The CSV export is a generic file to upload as evidence, not a native Vanta or Drata integration.
- Steampipe was not used: it has no native Windows build and its AWS plugin would need its own endpoint setup against moto. Documented in the repo.

- C1 · Account-level S3 Block Public Access (S3 Control uses the <account>.127.0.0.1 host, which doesn't resolve)
- C2 · Multi-region CloudTrail with validation (moto doesn't route the Go SDK header: 404)
- C3 · Security Hub in both regions (moto lacks UpdateSecurityHubConfiguration)
- C4 · Restore RDS from the encrypted copy the IaC created (the provider hangs waiting against moto)

Independent cross-check: prowlercloud/prowler:5.53.0 (official Docker image, soc2_aws framework) against the same simulation. Before: 11 PASS and 47 FAIL findings (19% PASS). After: 40 PASS and 33 FAIL (55% PASS). Prowler looks at more than this collector: the 28 checks still failing (CloudWatch alarms, open NACLs, S3 access logging, Object Lock…) are the backlog for the next iteration, not hidden.

## Running it against a real account (read-only)

- The client deploys iac/rol-auditor/rol-auditor.yaml: a role with the AWS-managed SecurityAudit and ViewOnlyAccess policies, an ExternalId and MFA required.
- Run: python -m evidencias.recolector --perfil client-auditor --firma "Firm name" --salida out/
- Weekly run: docs/ci/evidencias-semanales.yml (GitHub Actions with OIDC, no long-lived keys).

## Downloads

- [Sample branded report (after)](https://pp13-evidencias-soc2-aws.vercel.app/muestras/despues/informe-en.html)
- [Sample report (before)](https://pp13-evidencias-soc2-aws.vercel.app/muestras/antes/informe-en.html)
- [CSV for Vanta/Drata evidence upload](https://pp13-evidencias-soc2-aws.vercel.app/muestras/despues/export-plataforma.csv)
- [Quarterly access review (CSV)](https://pp13-evidencias-soc2-aws.vercel.app/muestras/despues/revision-accesos.csv)
- [SHA-256 manifest](https://pp13-evidencias-soc2-aws.vercel.app/muestras/despues/manifiesto.json)
- [Read-only auditor role (CloudFormation)](https://pp13-evidencias-soc2-aws.vercel.app/iac/rol-auditor.yaml)

### Policy templates (EN/ES), each linked to its controls

- [Access control](https://pp13-evidencias-soc2-aws.vercel.app/politicas/en/01-access-control.md)
- [Logging and monitoring](https://pp13-evidencias-soc2-aws.vercel.app/politicas/en/02-logging-and-monitoring.md)
- [Change management](https://pp13-evidencias-soc2-aws.vercel.app/politicas/en/03-change-management.md)
- [Backup and recovery](https://pp13-evidencias-soc2-aws.vercel.app/politicas/en/04-backup-and-recovery.md)
- [Encryption and network](https://pp13-evidencias-soc2-aws.vercel.app/politicas/en/05-encryption-and-network.md)

## For CPA firms and vCISO consultancies

I work as a subcontractor at a rate agreed with the firm. I don't sell to your clients directly.

[How the subcontracting works](https://n12-soc2-subcontratista.vercel.app/soc2-readiness/)[Book 15 minutes](https://cal.com/viralclip-studio/15min)

[jeremy@jeiperdservices.com](mailto:jeremy@jeiperdservices.com)

## Frequently asked questions

### Does the SOC 2 evidence collector make any changes to my client's AWS account?

No, the collector is read-only: its boto3 session blocks any non-read call in code (Get/List/Describe only). The client deploys a role with the AWS-managed SecurityAudit and ViewOnlyAccess policies, an ExternalId and MFA required.

### Which AWS controls does it check for the SOC 2 Trust Services Criteria?

25 checks mapped to criteria such as CC6.1, CC6.3, CC6.6, CC6.7, CC7.1, CC7.2 and A1.2, across IAM, S3, security groups, EBS, RDS, KMS, CloudTrail, GuardDuty, AWS Config, Security Hub and AWS Backup.

### What does the evidence folder include for the audit?

Results per control, raw API data, a quarterly access review CSV for the owner to sign, a CSV to upload as evidence to Vanta or Drata, a report under your firm's brand and a SHA-256 manifest.

### Does it integrate natively with Vanta or Drata?

No. The CSV export is a generic file to upload as evidence, not a native Vanta or Drata integration.

### Will you issue the SOC 2 report or sell directly to my clients?

No. I work as a subcontractor for CPA firms and vCISO consultancies, at a rate agreed with the firm and under its brand. Only the CPA firm issues the SOC 2 report, and I don't sell to your clients directly.

### Has it been tested on a real AWS account?

Not yet: everything ran against moto, a simulated AWS, where passing controls went from 4% to 96%. A real account will show things the simulation can't, such as costs, latency and organization-level settings.

### How does my client give the collector access to their AWS account?

The client deploys one CloudFormation stack from rol-auditor.yaml, entering the auditor's 12-digit account ID, an ExternalId of at least 16 characters agreed in writing and a session length.

### What is an ExternalId and why does the read-only role require it?

It is a shared secret value the role checks when it is assumed, which prevents the confused deputy problem, where a third party tricks a contractor into using its access on the wrong account.

### How long does a session with the auditor role last?

Between 15 and 60 minutes; the template defaults to the maximum of 3,600 seconds.

### What happens if the collector's code tries to make a write call?

The call is blocked in code with an error before it reaches AWS: only read-style operations such as Get, List, Describe, Head, Lookup, Search and BatchGet pass, and a test checks it.

### What command runs the evidence collector against a real account?

python -m evidencias.recolector --perfil client-auditor --firma "Firm name" --salida out/ , using the AWS profile that assumes the client's read-only role.

### How do I put my firm's name on the SOC 2 evidence report?

Pass the firm's name with the --firma option; the HTML report is generated under that brand.

### In which languages is the evidence report generated?

English and Spanish: each run produces both versions of the report.

### What is the SHA-256 manifest in the evidence folder for?

It lists the SHA-256 hash of every file in the folder, so anyone can later check that no evidence file was changed after collection.

### What does the quarterly access review CSV contain?

One row per IAM user with groups, direct policies, console access, MFA, key status and rotation and last console sign-in, plus empty keep or remove, approved by and date columns for the owner to sign.

### Which columns does the CSV for Vanta or Drata uploads have?

control_id, control, tsc, status, resource, detail, evidence_file and collected_at, one row per control and resource.

### What raw AWS data is saved with the evidence?

The raw API responses behind the checks, saved as JSON files per service, for example CloudTrail trails, security groups, IAM users and account summary, RDS instances and S3 buckets.

### Can the evidence be collected automatically every week?

Yes, a GitHub Actions workflow is ready to run every Monday at 07:00 Dominican Republic time and on demand. It is not active yet; it must be copied into the client's repository.

### Where should the weekly evidence workflow live?

In the client's private repository. Evidence is never published in a public repository.

### Why use OIDC instead of access keys for the weekly run?

OIDC gives GitHub Actions short-lived credentials, so no long-lived key is stored. The client's role trusts only that repository and the main branch.

### How long are the weekly evidence files kept?

The workflow uploads each run's folder as an artifact retained for 400 days.

### What does the OpenTofu hardening module change in the account?

Password policy, MFA by group, an OIDC role for CI, S3 Block Public Access, KMS with rotation, multi-region CloudTrail, GuardDuty, Config, Security Hub, EBS encryption, a closed default group, SSH only from VPN, encrypted RDS and AWS Backup.

### How are hardening changes reviewed before they reach the account?

They are applied as code through a pull request, so the firm and the client can read the plan before anything changes.

### Does the hardening recreate resources the client already has?

No. Existing resources are imported into the code instead of being recreated; in the lab 2 were imported.

### How is an unencrypted RDS database fixed without losing data?

A snapshot is copied with encryption and a new encrypted instance is restored from it. The old database is retired only after cutover, with written approval.

### Which operations need the client's written approval?

Deleting the old access key, retiring the over-privileged user, the user's MFA enrollment and retiring the unencrypted database after cutover.

### Who turns on MFA for the AWS root user?

The account owner, in the AWS console. It can't be done by API, so it stays with the owner and the control fails until they do it.

### How does the hardening handle SSH access to servers?

It replaces SSH and RDP open to the Internet with an admin security group that allows SSH only from the VPN's address range.

### What backup setup does the hardening module add?

An AWS Backup vault and a daily plan that selects resources by tag, besides RDS automated backups kept 7 days or more.

### Which SOC 2 policy templates are included?

Five, in English and Spanish: access control, logging and monitoring, change management, backup and recovery, and encryption and network.

### Can the policy templates be handed to a client as they are?

No. They are starting points that the client's leadership adapts and approves, the audit firm decides if they are sufficient, and a lawyer should review them first. This is not legal advice.

### How do the policy templates link to the technical controls?

Each template names its Trust Services Criteria and the collector controls that evidence it; for example, access control covers CC6.1 to CC6.3 with seven IAM checks.

### Can my client's team use Terraform instead of OpenTofu?

Yes. OpenTofu was chosen for its open MPL-2.0 license, but the same HCL works with Terraform using the hashicorp/aws provider.

### How does a CPA firm start working with you on a client's AWS?

Book a 15-minute call from the page or write by email; the linked page How the subcontracting works explains the arrangement.

### Does my client need to give you admin access to their AWS account?

No. Evidence is collected with the read-only role, changes go as reviewable code through a pull request, and sensitive operations need written approval.

### What do I need installed to run the collector myself?

Python 3.12 and the packages in requirements.txt, plus an AWS profile that can assume the client's read-only role.

### Can my firm run the collector itself without hiring you?

Yes, the code is MIT-licensed and the README has the commands. Hiring covers the hands-on AWS work: hardening, approved operations and the evidence handover.

### How are evidence folders organized between runs?

Each run writes a dated folder labelled by phase, such as before, after or weekly, so successive collections don't overwrite each other.

### What does the controls.json file record for each control?

The control ID and name, its Trust Services Criteria, PASS or FAIL, the resource checked and a short detail of what was found.

### What does the run summary show at a glance?

The account and regions, how many controls passed, the number of unintended public resources, the count of read-only API calls and the status of each control.

### Does the collector map findings to ISO 27001 or other frameworks?

No. The 25 controls are mapped only to the SOC 2 Trust Services Criteria.

### How can my client remove the collector's access when the work ends?

By deleting the CloudFormation stack, which removes the read-only role; without it the collector can no longer get in.

### What do the SecurityAudit and ViewOnlyAccess policies allow?

Both are AWS-managed read-only policies: SecurityAudit reads security configuration and ViewOnlyAccess lists and describes resources. Neither allows creating, changing or deleting anything.

### Does the collector read the files in S3 or the records in the databases?

No. The 25 controls look at configuration such as policies, encryption, public access and logging, not at the content stored inside buckets or databases.

### How does the hardening enforce MFA for developers?

Developers go in an IAM group with a policy that requires MFA, and each user enrolls a device as an approved operation.

### Which KMS keys does the hardening create?

Customer-managed KMS keys for data and for the application, with yearly rotation turned on.

### Where do the CloudTrail logs go after the hardening?

To a dedicated log bucket that is private, encrypted, versioned and TLS-only, fed by a multi-region trail with file validation.

### Could the hardening break my client's production without warning?

The plan is reviewed in a pull request before it applies, destructive operations need written approval, and in the lab a test required zero destroyed resources. A real account still needs its own review.

### Does it check every AWS region the client has?

Region-wide settings such as GuardDuty, AWS Config, Security Hub and EBS default encryption are checked per region; the lab covered two regions.

### How long does the daily AWS Backup plan keep recovery points?

The plan runs every day at 07:00 UTC and deletes each recovery point after 35 days, encrypted with the data KMS key.
