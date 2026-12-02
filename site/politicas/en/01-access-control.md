# Access control policy · [COMPANY]

> Template for SOC 2 readiness. [COMPANY] leadership adapts and approves it; the audit firm decides whether it is sufficient. Version 0.1 · Owner: [ROLE] · Review: yearly.

**TSC:** CC6.1, CC6.2, CC6.3 · **Technical controls that evidence it:** `iam_root_mfa`, `iam_root_sin_claves`, `iam_politica_contrasenas`, `iam_consola_mfa`, `iam_claves_rotadas_90d`, `iam_sin_politicas_admin_total`, `iam_politicas_por_grupo`

## 1. Purpose
Only authorized people and systems access [COMPANY] systems, with the least privilege they need.

## 2. Rules
1. Everyone uses their own account; no shared accounts. The AWS root user is not used day to day, has a hardware MFA and no access keys.
2. Every console or password sign-in requires MFA.
3. Permissions are granted through groups or roles by job function, never directly to a user. No policy grants "all actions on all resources" except the documented break-glass role.
4. Systems (CI/CD) use temporary roles (OIDC), not long-lived keys. If a key is unavoidable, it is rotated every 90 days.
5. Passwords: at least 14 characters, none of the previous 24 reused.
6. **Joiners, movers, leavers:** the owner approves every new access in writing; leavers lose access the same business day.
7. **Quarterly access review:** the owner reviews the collector's `revision-accesos.csv`, marks keep or remove on each row, and signs with a date. Changes are applied within 5 business days.

## 3. Evidence
Weekly evidence folder (`controles.json`, signed `revision-accesos.csv`, `manifiesto.json`).

## 4. Exceptions
In writing, with an expiry date and approval from [ROLE].
