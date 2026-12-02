# Backup and recovery policy · [COMPANY]

> Template for SOC 2 readiness. Version 0.1 · Owner: [ROLE] · Review: yearly.

**TSC:** A1.2, A1.3 · **Technical controls:** `backup_plan`, `rds_copias_7_dias`, `s3_versionado`

## 1. Rules
1. Production databases have daily automated backups kept at least 7 days, plus the AWS Backup plan (35 days) for resources tagged `respaldo=si`.
2. Buckets holding customer data have versioning.
3. The backup vault is encrypted with a KMS key that rotates.
4. **Restore test:** at least [every 6 months] a backup is restored into an isolated environment, and the time and result are recorded.
5. Targets: RPO [24 h], RTO [8 h]. [COMPANY] adjusts them to what it promises its customers.

## 2. Evidence
Control results, backup job list and the restore test record.
