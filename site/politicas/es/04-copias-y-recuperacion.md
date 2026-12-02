# Política de copias de seguridad y recuperación · [EMPRESA]

> Plantilla para la preparación SOC 2. Versión 0.1 · Responsable: [CARGO] · Revisión: anual.

**Criterios TSC:** A1.2, A1.3 · **Controles técnicos:** `backup_plan`, `rds_copias_7_dias`, `s3_versionado`

## 1. Reglas
1. Las bases de datos de producción tienen copias automáticas diarias con al menos 7 días de retención, más el plan de AWS Backup (35 días) para los recursos etiquetados `respaldo=si`.
2. Los buckets con datos de clientes tienen versionado.
3. La bóveda de copias está cifrada con una clave KMS con rotación.
4. **Prueba de restauración:** al menos [cada 6 meses] se restaura una copia en un entorno aislado y se anota el tiempo y el resultado.
5. Objetivos: RPO [24 h], RTO [8 h]. [EMPRESA] los ajusta a lo que promete a sus clientes.

## 2. Evidencia
Resultado de los controles, lista de trabajos de copia y acta de la prueba de restauración.
