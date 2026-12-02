# Política de registro y monitoreo · [EMPRESA]

> Plantilla para la preparación SOC 2. Versión 0.1 · Responsable: [CARGO] · Revisión: anual.

**Criterios TSC:** CC7.1, CC7.2, CC7.3 · **Controles técnicos:** `cloudtrail_multirregion`, `cloudtrail_validacion_archivos`, `guardduty_activo`, `config_grabando`, `securityhub_activo`

## 1. Propósito
Detectar a tiempo actividad anómala y cambios de configuración, y conservar registros íntegros para investigarlos.

## 2. Reglas
1. CloudTrail registra todas las regiones, con validación de integridad de archivos, en un bucket dedicado, privado, cifrado y versionado.
2. GuardDuty y Security Hub están activos en cada región en uso. AWS Config graba los cambios de configuración.
3. Los registros se conservan al menos [12] meses.
4. Las alertas de severidad alta o crítica se revisan en [1] día hábil; las demás, cada semana. Cada revisión queda anotada (fecha, persona, decisión).
5. Nadie puede desactivar los registros sin un cambio aprobado (ver la política de gestión de cambios).

## 3. Evidencia
Resultado semanal de los controles listados; registro de alertas revisadas.
