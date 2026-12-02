# Encryption and network protection policy · [COMPANY]

> Template for SOC 2 readiness. Version 0.1 · Owner: [ROLE] · Review: yearly.

**TSC:** CC6.1, CC6.6, CC6.7, C1.1 · **Technical controls:** `s3_cuenta_bloqueo_publico`, `s3_bucket_no_publico`, `s3_cifrado_por_defecto`, `s3_solo_tls`, `ec2_ebs_cifrado_por_defecto`, `rds_cifrado`, `rds_no_publico`, `kms_rotacion`, `ec2_sg_sin_puertos_admin_abiertos`, `ec2_sg_por_defecto_cerrado`

## 1. Rules
1. Data at rest is encrypted: S3, EBS and RDS, with KMS keys managed by [COMPANY] that rotate yearly.
2. Data in transit: TLS connections only; buckets deny non-TLS requests.
3. Nothing is public by default: S3 Block Public Access is on for the account. A public resource needs approval and the tag `publico-intencional=si`; the collector lists those separately.
4. Databases are not reachable from the Internet.
5. Admin ports (SSH, RDP) only accept the VPN; the default security group has no rules.

## 2. Evidence
Weekly control results and the list of intentional public resources with their approval.
