# Política de cifrado y protección de red · [EMPRESA]

> Plantilla para la preparación SOC 2. Versión 0.1 · Responsable: [CARGO] · Revisión: anual.

**Criterios TSC:** CC6.1, CC6.6, CC6.7, C1.1 · **Controles técnicos:** `s3_cuenta_bloqueo_publico`, `s3_bucket_no_publico`, `s3_cifrado_por_defecto`, `s3_solo_tls`, `ec2_ebs_cifrado_por_defecto`, `rds_cifrado`, `rds_no_publico`, `kms_rotacion`, `ec2_sg_sin_puertos_admin_abiertos`, `ec2_sg_por_defecto_cerrado`

## 1. Reglas
1. Datos en reposo cifrados: S3, EBS y RDS, con claves KMS gestionadas por [EMPRESA] y rotación anual.
2. Datos en tránsito: solo conexiones TLS; los buckets rechazan peticiones sin TLS.
3. Nada es público por defecto: el bloqueo de acceso público de S3 está activo en la cuenta. Un recurso público necesita aprobación y la etiqueta `publico-intencional=si`; el recolector los lista aparte.
4. Las bases de datos no son accesibles desde Internet.
5. Los puertos de administración (SSH, RDP) solo aceptan la VPN; el grupo de seguridad por defecto no tiene reglas.

## 2. Evidencia
Resultado semanal de los controles y la lista de recursos públicos intencionales con su aprobación.
