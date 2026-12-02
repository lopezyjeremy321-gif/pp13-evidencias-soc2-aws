# P13 · Read-only SOC 2 evidence collector for AWS + OpenTofu hardening

Technical case study for selling SOC 2 readiness **as a subcontractor to small CPA firms and vCISO consultancies** (business N12: https://n12-soc2-subcontratista.vercel.app/soc2-readiness/).

Page: https://pp13-evidencias-soc2-aws.vercel.app/soc2-evidence/ · Español: https://pp13-evidencias-soc2-aws.vercel.app/es/evidencias-soc2/

> **There is no AWS account.** Everything runs against **moto** (a local AWS simulation, fake account `123456789012`). No number comes from real AWS.

## What it does
1. **Lab "Agenda Ceiba (demo)"**: 18 seeded failures and 3 good configurations (to catch false positives).
2. **Read-only collector**: 25 controls mapped to the Trust Services Criteria. A guard in code blocks any non-read call (tested). Outputs a dated folder: per-control JSON, raw API data, quarterly access review CSV, a CSV to upload as evidence to Vanta/Drata (not a native integration), a branded EN/ES report and a SHA-256 manifest.
3. **Hardening as code** (OpenTofu module): password policy, MFA by group, OIDC role for CI, S3 Block Public Access, KMS with rotation, multi-region CloudTrail with validation, GuardDuty, Config, Security Hub, EBS encryption, closed default SG, SSH only from VPN, RDS moved to an encrypted copy, AWS Backup. Existing resources are imported, not recreated.
4. **Approved operations**: delete the old key, retire the `*:*` user, user MFA enrollment (simulated), retire the unencrypted RDS. Root MFA can't be enabled by API and stays pending on purpose.
5. **EN/ES policy templates**, each linked to its controls.

## Measured results
| Check | Result |
|---|---|
| Controls | 25 (2 regions) |
| Seeded failures detected | **18/18**; 3/3 good configurations with no false positive |
| Controls passing before → after | **1/25 (4%) → 24/25 (96%)**; only `iam_root_mfa` fails (needs the owner in the console) |
| Unintended public resources | **3 → 0** |
| OpenTofu 1.13.11 against moto | 2 imported, 40 added, 2 changed, **0 destroyed** |
| Prowler 5.53.0 (Docker, `soc2_aws`) on the same simulation | **11 PASS / 47 FAIL (19%) → 40 PASS / 33 FAIL (55%)**; 28 checks still fail (backlog, not hidden) |
| Accessibility (axe, EN/ES, light/dark) | 0 violations |
| Tests | 13/13 OK |
| Cost | US$0 (simulation); a real account's cost was not measured |

Not met: weekly automated evidence is a ready workflow (`docs/ci/evidencias-semanales.yml`, OIDC) but not active. Four steps were applied with boto3 in the lab because the Terraform provider and moto don't get along (listed in `verificacion/laboratorio.json`). Steampipe was not used (no native Windows build).

## Real account, read-only
Client deploys `iac/rol-auditor/rol-auditor.yaml` (SecurityAudit + ViewOnlyAccess, ExternalId, MFA), then:
`python -m evidencias.recolector --perfil client-auditor --firma "Firm name" --salida out/`

Only a CPA firm issues a SOC 2 report. Author: Jeremy López · Jeiperd Solutions · MIT License
