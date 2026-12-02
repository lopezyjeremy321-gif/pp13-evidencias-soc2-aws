# PENDIENTES · P13 (lo que necesita a Jeremy)

- [ ] **Cuenta AWS de laboratorio** (opcional): si Jeremy la crea, con presupuesto y alertas de costo, se puede repetir el laboratorio contra AWS real y medir el costo mensual. Hasta entonces todo es simulado y así se dice.
- [ ] Activar el flujo semanal: copiar `docs/ci/evidencias-semanales.yml` a `.github/workflows/` en el repo **privado** de cada cliente (el token actual no tiene el permiso `workflow`).
- [ ] Video de 60–90 s con el antes/después (capturas en `docs/capturas/`).
- [ ] Revisar con la primera firma si el CSV de `export-plataforma.csv` les sirve para su plataforma (Vanta/Drata) o prefieren otro formato.
- [ ] Revisar con un abogado las plantillas de políticas antes de entregarlas a un cliente.
- [ ] Siguiente iteración técnica: cubrir los 28 checks de Prowler que siguen fallando (alarmas de CloudWatch, NACL, registro de acceso a S3, Object Lock).
