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

### What are the SOC 2 Trust Services Criteria?

They are the AICPA criteria a SOC 2 examination is measured against, grouped into security, availability, processing integrity, confidentiality and privacy. Security, the common criteria labelled CC, is always in scope.

### What does SOC 2 criterion CC6.1 cover on AWS?

CC6.1 is about logical access security. Here it is evidenced by root MFA and no root keys, a strong password policy, MFA for console users, key age, Block Public Access, private buckets, encryption by default and KMS rotation.

### What does CC6.6 mean for an AWS account?

CC6.6 covers protection against threats from outside the system boundary. The collector checks that SSH and RDP are not open to the Internet, the default security group has no rules, and RDS databases and buckets are not public.

### Which AWS checks support SOC 2 criterion CC7.2?

CC7.2 is about monitoring for anomalies and security events. The collector checks a multi-region CloudTrail that is logging, CloudTrail log file validation and GuardDuty enabled in every region.

### What does availability criterion A1.2 check in this collector?

A1.2 relates to backup and recovery. The collector checks S3 versioning, RDS automated backups kept 7 days or more, and that an AWS Backup plan exists.

### How is CC6.7 checked on S3 buckets?

CC6.7 concerns protecting data in transit. The collector checks that every bucket denies requests not made over TLS.

### Which AWS services provide evidence for CC7.1?

AWS Config recording and Security Hub enabled in every region, which help detect configuration changes and known weaknesses.

### Which controls map to CC8.1 and C1.1?

CC8.1, change management, is supported by multi-region CloudTrail and AWS Config. C1.1, confidentiality, is supported by default encryption on S3, EBS and RDS.

### What is the Agenda Ceiba (demo) lab account?

A fictitious company simulated in moto with a fake account ID and two regions, us-east-1 and us-west-2, seeded with 18 misconfigurations and 3 good configurations.

### What is moto and why was it used instead of a real AWS account?

Moto is an open-source Python library (Apache-2.0) that simulates AWS APIs locally. It made detection and hardening measurable and repeatable without creating an AWS account.

### How many of the seeded misconfigurations did the collector detect?

All 18 seeded failures were detected, and the 3 good configurations raised no false positive.

### Why seed good configurations into a SOC 2 test lab?

To catch false positives: a private, encrypted, versioned TLS-only bucket, a web security group with 443 open on purpose and a root user without keys must not raise findings.

### How does it treat a security group that is open to the Internet on purpose?

A web group with port 443 open and tagged publico-intencional=si raised no finding, while SSH or RDP open to 0.0.0.0/0 is always a finding.

### Why is the after score 96% and not 100%?

Root MFA cannot be turned on through the API. That control stays failing until the account owner enables it in the console, on purpose.

### How many controls passed before and after the hardening?

1 of 25 before (4%) and 24 of 25 after (96%), on the simulated account.

### How many unintended public resources were left after hardening?

None: unintended public resources went from 3 to 0 in the lab, while the intentionally public web group stayed as tagged.

### How did Prowler's SOC 2 scan compare on the same simulation?

Prowler 5.53.0, run from its official Docker image with the soc2_aws framework, went from 11 PASS and 47 FAIL (19%) to 40 PASS and 33 FAIL (55%).

### Why does Prowler still show failures after the hardening?

Prowler looks at more than these 25 controls. The 28 checks still failing, such as CloudWatch alarms, open network ACLs, S3 access logging and Object Lock, are the backlog for the next iteration, not hidden.

### Why did Prowler first report thousands of snapshot findings in the lab?

Moto's sample AMIs produced around 5,500 findings about snapshots that did not belong to the account. Turning off moto's default AMIs fixed the noise.

### Why wasn't Steampipe used in this SOC 2 evidence project?

It has no native Windows build, and its AWS plugin would need its own endpoint setup against moto. Prowler already provided the independent cross-check.

### Which steps were applied with boto3 instead of OpenTofu in the lab?

Four: account-level S3 Block Public Access, multi-region CloudTrail with validation, Security Hub in both regions, and restoring RDS from the encrypted copy, because the provider and moto don't get along. In a real account the IaC does them.

### How much does the AWS lab cost to run?

US$0, because it is simulated. The cost on a real account was not measured; services such as CloudTrail, GuardDuty, Config, Security Hub, KMS, AWS Backup and S3 storage are the ones that would generate charges.

### How many AWS API calls does one evidence collection make?

In the lab, 85 API calls per run, all of them read-only.

### Which IAM problems were seeded in the simulated account?

Root without MFA, no password policy, a console user without MFA, a 400-day-old access key, and a policy granting all actions on all resources attached directly to a user.

### Which S3 misconfigurations were planted in the lab?

A bucket made public through both its policy and its ACL, the same bucket without encryption, TLS-only policy or versioning, and no account-level Block Public Access.

### Which network and database issues were seeded?

A security group with SSH and RDP open to 0.0.0.0/0, a default security group with rules, EBS default encryption off in both regions, and an RDS database unencrypted, public and without automated backups.

### Which logging and monitoring services were missing at the start?

There was no CloudTrail, GuardDuty, AWS Config, Security Hub or AWS Backup plan, and a KMS key had no rotation.

### Who is this AWS SOC 2 evidence case study for?

Small CPA firms and vCISO consultancies preparing a client for a SOC 2 audit, who need hands-on AWS work done under their own brand.

### What is a vCISO?

A virtual or fractional CISO: an external security leader who works part-time for several companies, often guiding them through frameworks like SOC 2.

### What does SOC 2 readiness mean?

The preparation before the audit: finding gaps, fixing them and gathering evidence so the auditor can test the controls. It is not the audit itself.

### Can I filter the sample evidence by SOC 2 criterion on the page?

Yes. The evidence explorer filters by Trust Services Criterion and switches between before and after hardening, using the same files you can download.

### Which sample files can I download from the case study?

The branded after report, the before report, the CSV for Vanta or Drata upload, the quarterly access review CSV, the SHA-256 manifest, the read-only role template and five policy templates.

### What is the difference between SOC 2 Type 1 and Type 2?

A Type 1 report looks at whether controls are designed properly at a point in time; a Type 2 report also tests whether they operated effectively over a period.

### Why does SOC 2 evidence need to be collected repeatedly over time?

When an auditor tests controls over a period, dated evidence from several points shows the control kept working, not just that it was fixed once before the audit.

### Why does MFA on the AWS root user matter for SOC 2?

The root user has full control of the account, so a stolen root password without MFA is a total compromise. Good practice is root with hardware MFA, no access keys and no daily use.

### Why should AWS access keys be rotated within 90 days?

A long-lived key that leaks stays useful to an attacker until it changes. The collector flags active keys older than 90 days, and temporary roles via OIDC avoid long-lived keys altogether.

### Why is an IAM policy that allows all actions on all resources a problem?

It gives full admin power to whoever holds it, which breaks least privilege. The collector flags any attached custom policy granting all actions on all resources under CC6.3.

### What is account-level S3 Block Public Access?

A setting that overrides bucket policies and ACLs that would make data public, across every bucket in the account. It is one of the 25 controls.

### Why should S3 buckets deny requests that don't use TLS?

So data never travels unencrypted. A bucket policy that denies requests where secure transport is false enforces it for every client.

### What does CloudTrail log file validation do?

It creates signed digest files so you can later prove whether CloudTrail log files were changed or deleted after delivery.

### Why check GuardDuty in every region, even unused ones?

Attackers with stolen credentials can launch resources in regions you never use. The collector checks GuardDuty, Config, Security Hub and EBS encryption per region.

### Does the case study use any real client's AWS data?

No. Everything comes from the fictitious Agenda Ceiba lab on a fake account; no number comes from a real AWS account.

### Who built the SOC 2 evidence collector case study?

Jeremy López of Jeiperd Solutions, based in the Dominican Republic (UTC-4). The work is readiness only and does not issue SOC 2 reports.

### Is the SOC 2 evidence collector open source?

Yes, the repository is public on GitHub under the MIT license.

### How was the case study page itself tested?

13 of 13 automated tests pass, and the page had 0 axe accessibility violations in English and Spanish, in light and dark mode.

### Did the hardening destroy any resources in the lab?

No. The OpenTofu run imported 2 resources, added 40, changed 2 and destroyed 0, and a test requires that zero.

### Why did the first plan try to destroy an imported KMS key?

Moto doesn't return the key usage field, so the plan saw a difference and wanted to replace the key. Ignoring changes on those fields fixed it, because destroying a data key would be catastrophic.

### Does passing these 25 AWS controls mean my client will pass SOC 2?

No. They cover part of the technical AWS controls; SOC 2 also looks at policies, people, vendors and processes, and only the auditor decides whether controls are sufficient.

### Does the collector work with Azure or Google Cloud?

No. The collector, the hardening module and the read-only role are built for AWS only.

### Has it been run against AWS Organizations with several accounts?

No. The lab is a single simulated account, and organization-level settings are among the things the simulation cannot show.
