# Política de gestión de cambios · [EMPRESA]

> Plantilla para la preparación SOC 2. Versión 0.1 · Responsable: [CARGO] · Revisión: anual.

**Criterios TSC:** CC8.1 · **Evidencia técnica:** `config_grabando`, `cloudtrail_multirregion`, historial de pull requests de la IaC

## 1. Propósito
Que todo cambio en la infraestructura y el código de producción esté autorizado, revisado, probado y registrado.

## 2. Reglas
1. La infraestructura se define como código (OpenTofu/Terraform). Los cambios entran por pull request.
2. Cada pull request lo aprueba al menos una persona distinta de su autor; la rama principal está protegida.
3. El plan (`tofu plan`) se adjunta al pull request antes de aplicarlo.
4. Los cambios urgentes se documentan y se revisan después en [2] días hábiles.
5. Los pasos que no son IaC (borrar claves, retirar recursos) necesitan aprobación escrita y quedan en el registro de cambios.

## 3. Evidencia
Pull requests con revisión, planes adjuntos, registro de cambios de AWS Config y CloudTrail.
