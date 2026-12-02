# DECISIONES · P13

| Fecha | Decisión | Por qué |
|---|---|---|
| 2026-12-02 | **Ajuste de la lista auditada:** el proyecto se presenta para firmas CPA pequeñas y consultoras vCISO (Jeremy como subcontratista), no para startups. El informe lleva la marca de la firma (`--firma`). | `LISTA-40-AUDITADA.md`, P13: «SOLO como subcontratista… nunca venta directa». El prompt PP14 ya apuntaba a ese canal. |
| 2026-12-02 | Slug `pp13-evidencias-soc2-aws` (el prompt decía `pp14-…`). | La numeración de la lista auditada (P13) manda; lo pidió así la tarea. |
| 2026-12-02 | Sin cuenta AWS: laboratorio con **moto 5.2.6** (PyPI, Apache-2.0) en servidor local 127.0.0.1:4631, cuenta ficticia. No se creó ninguna cuenta. | Prohibido crear cuentas; moto permite medir detección y endurecimiento de forma reproducible. |
| 2026-12-02 | Recolector propio de 25 controles (boto3) además de Prowler. | Controla qué se mide, cómo se mapea a TSC y garantiza solo lectura en el código; Prowler sirve de contraste independiente. |
| 2026-12-02 | **OpenTofu 1.13.11** (MPL-2.0, binario oficial de GitHub, 36 MB, en `D:\ClaudeBrain\apps\opentofu`) en vez de Terraform (licencia BUSL). Proveedor `hashicorp/aws ~> 5.90`. El mismo HCL sirve para Terraform. | Licencia abierta; permiso de instalaciones del 2026-12-02. |
| 2026-12-02 | 4 complementos con boto3 en la simulación (S3 PAB de cuenta, CloudTrail, Security Hub, restauración RDS), con `count = var.es_simulacion ? 0 : 1` en la IaC y el motivo en el código. `aws_backup_selection` se omite en la simulación (moto no implementa `CreateBackupSelection`). | Incompatibilidades reales proveedor ↔ moto, documentadas; en cuenta real lo hace la IaC. |
| 2026-12-02 | `ignore_changes` de `key_usage` y `customer_master_key_spec` en la clave KMS importada. | Sin eso el plan **destruía** la clave importada (moto no devuelve `key_usage`). Destruir una clave de datos sería catastrófico; un test exige «0 destroyed». |
| 2026-12-02 | **Prowler 5.53.0 en Docker** (`prowlercloud/prowler:5.53.0`, imagen oficial, 4,6 GB, Apache-2.0) contra moto vía `host.docker.internal`, con S3 por ruta y `MOTO_EC2_LOAD_DEFAULT_AMIS=false`. | La instalación con pip en Windows queda incompleta (rutas de más de 260 caracteres). Con las AMI de ejemplo de moto, Prowler daba 5.500 hallazgos de instantáneas que no son de la cuenta. |
| 2026-12-02 | **Steampipe no se usó.** | Sin versión nativa para Windows; su plugin de AWS necesitaría configurar endpoints contra moto en WSL o Docker. Prowler ya da el contraste independiente. |
| 2026-12-02 | Exportación para Vanta/Drata = CSV genérico para subir como evidencia, no integración nativa. | No se verificó ninguna API de esas plataformas; decir lo contrario sería falso. |
| 2026-12-02 | Costo mensual del laboratorio: **US$0** (simulado). Sin estimación en dólares de una cuenta real. **[inferencia pendiente]** | No se abrió la página de precios de AWS. Los servicios que generan costo en real: CloudTrail (eventos de datos), GuardDuty, Config, Security Hub, KMS, AWS Backup, almacenamiento S3. Jeremy debe aprobar cualquier cifra antes de publicarla. |
| 2026-12-02 | Fuentes: Familjen Grotesk 400/700 y Spline Sans Mono 400/600 (OFL-1.1, Fontsource 5.3 vía jsDelivr). | Combinación no usada en otros proyectos. |
| 2026-12-02 | Sin video de 60–90 s. | Prioridad a los resultados medidos; queda en PENDIENTES. |
