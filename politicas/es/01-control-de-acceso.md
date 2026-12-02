# Política de control de acceso · [EMPRESA]

> Plantilla para la preparación SOC 2. La adapta y aprueba la dirección de [EMPRESA]; la firma auditora decide si es suficiente. Versión 0.1 · Responsable: [CARGO] · Revisión: anual.

**Criterios TSC:** CC6.1, CC6.2, CC6.3 · **Controles técnicos que la evidencian:** `iam_root_mfa`, `iam_root_sin_claves`, `iam_politica_contrasenas`, `iam_consola_mfa`, `iam_claves_rotadas_90d`, `iam_sin_politicas_admin_total`, `iam_politicas_por_grupo`

## 1. Propósito
Que solo las personas y sistemas autorizados accedan a los sistemas de [EMPRESA], con el mínimo privilegio necesario.

## 2. Reglas
1. Cada persona usa una cuenta propia; no se comparten cuentas. El usuario root de AWS no se usa en el día a día, tiene MFA física y no tiene claves de acceso.
2. Todo acceso con consola o contraseña exige MFA.
3. Los permisos se asignan por grupo o rol según la función, nunca directamente al usuario. Ninguna política concede «todas las acciones sobre todos los recursos» salvo el rol de emergencia documentado.
4. Los sistemas (CI/CD) usan roles temporales (OIDC), no claves de larga duración. Si una clave es inevitable, se rota cada 90 días.
5. Contraseñas: mínimo 14 caracteres, sin reutilizar las 24 anteriores.
6. **Altas, cambios y bajas:** el responsable aprueba cada alta por escrito; las bajas se ejecutan el mismo día laboral de la salida.
7. **Revisión trimestral de accesos:** el responsable revisa `revision-accesos.csv` generado por el recolector, marca mantener o quitar en cada fila, y firma con fecha. Los cambios se aplican en 5 días hábiles.

## 3. Evidencia
Carpeta semanal de evidencias (`controles.json`, `revision-accesos.csv` firmado, `manifiesto.json`).

## 4. Excepciones
Por escrito, con fecha de caducidad y aprobación de [CARGO].
