# P13 · Recolector de evidencias SOC 2 en AWS (solo lectura) + endurecimiento con OpenTofu

Prueba técnica para vender preparación SOC 2 **como subcontratista de firmas CPA pequeñas y consultoras vCISO** (negocio N12: https://n12-soc2-subcontratista.vercel.app). Persona: la firma que tiene a un cliente en AWS (p. ej. «una startup de HR-tech de 14 personas que necesita el Type I en 6 meses») y necesita manos técnicas que trabajen con su marca.

Página: https://pp13-evidencias-soc2-aws.vercel.app/es/evidencias-soc2/ · English: https://pp13-evidencias-soc2-aws.vercel.app/soc2-evidence/

![Página, modo oscuro](docs/capturas/pagina-oscuro.png)
![Explorador de evidencias](docs/capturas/explorador.png)

> **No hay cuenta AWS.** Todo corre contra **moto** (AWS simulado en local, cuenta ficticia `123456789012`). Ninguna cifra viene de AWS real. Más abajo, cómo correrlo en solo lectura contra una cuenta real con un rol de auditor.

## Qué hace
1. **Laboratorio «Agenda Ceiba (demo)»** (`evidencias/laboratorio.py`): siembra 18 fallos (root sin MFA, buckets públicos, sin CloudTrail/GuardDuty/Config/Security Hub, clave de 400 días, política `*:*`, SSH/RDP abiertos, RDS público sin cifrar ni copias, KMS sin rotación…) y 3 configuraciones correctas para cazar falsos positivos.
2. **Recolector de solo lectura** (`evidencias/recolector.py`): 25 controles mapeados a los Trust Services Criteria (CC6.1, CC6.3, CC6.6, CC6.7, CC7.1, CC7.2, CC8.1, A1.2, C1.1). Un guardia en `evidencias/lectura.py` **bloquea en el código** cualquier llamada que no sea Get/List/Describe (probado en los tests). Genera una carpeta fechada: `controles.json`, datos crudos, `revision-accesos.csv` (revisión trimestral para que el dueño firme), `export-plataforma.csv` (para subir como evidencia a Vanta/Drata; no es integración nativa), informe HTML EN/ES con la marca de la firma y `manifiesto.json` con SHA-256.
3. **Endurecimiento como código** (`iac/linea-base`, OpenTofu): contraseñas, MFA por grupo, rol OIDC para el CI, bloqueo público de S3, cifrado KMS con rotación, CloudTrail multirregión con validación, GuardDuty, Config, Security Hub, EBS cifrado por defecto, grupo por defecto cerrado, SSH solo desde la VPN, RDS migrado a copia cifrada, AWS Backup. Recursos existentes se **importan**, no se recrean.
4. **Operaciones con aprobación** (`evidencias/operaciones.py`): borrar la clave vieja, retirar el usuario con `*:*`, la usuaria registra su MFA (simulado), retirar la RDS sin cifrar. La MFA del root no se puede activar por API: queda pendiente a propósito.
5. **Políticas EN/ES** (`politicas/`): acceso, registro y monitoreo, cambios, copias, cifrado y red; cada una enlazada a sus controles.

## Resultados medidos (`verificacion/resultados.json`, `verificacion/laboratorio.json`)
| Medición | Resultado |
|---|---|
| Controles comprobados | 25 (2 regiones) |
| Fallos sembrados detectados | **18/18**; 3/3 configuraciones correctas sin falso positivo |
| Controles aprobados antes → después | **1/25 (4 %) → 24/25 (96 %)**; falla solo `iam_root_mfa` (necesita al dueño en la consola) |
| Hallazgos aprobados antes → después | 8/37 (22 %) → 39/40 (98 %) |
| Recursos públicos no intencionados | **3 → 0** (el grupo web con 443, etiquetado `publico-intencional=si`, se lista aparte) |
| Llamadas a la API del recolector | 85 por pasada, todas de lectura |
| OpenTofu 1.13.11 contra moto | apply OK: 2 importados, 40 creados, 2 cambiados, **0 destruidos**; 47 recursos en el estado |
| Prowler 5.53.0 (Docker, marco `soc2_aws`) contra la misma simulación | **11 PASS / 47 FAIL (19 %) → 40 PASS / 33 FAIL (55 %)**; 28 checks siguen fallando (alarmas de CloudWatch, NACL, logs de acceso S3, Object Lock…): backlog real, no escondido |
| Accesibilidad (axe, EN/ES, claro y oscuro) | 0 violaciones |
| Explorador de la página = Python (5 casos) | sí |
| Móvil 390 px sin scroll horizontal | sí |
| Pruebas | 13/13 OK |
| Costo | US$0 (simulación). El de una cuenta real no se midió |

**Criterios que no se cumplen (y por qué):** `evidencia_semanal_automatica` = false: el flujo está en `docs/ci/evidencias-semanales.yml` (GitHub Actions + OIDC) pero no está activo (el token no tiene el permiso `workflow` y no hay cuenta real).

**Lo que la simulación obligó a hacer distinto** (4 «complementos», en `scripts/ejecutar_laboratorio.py` y en el JSON): bloqueo público de S3 de cuenta (S3 Control usa el host `<cuenta>.127.0.0.1`), CloudTrail (moto no enruta la cabecera del SDK de Go), Security Hub (moto no implementa `UpdateSecurityHubConfiguration`) y la restauración de RDS desde la copia cifrada (el proveedor se queda esperando). Se aplican con boto3 con los mismos parámetros; en una cuenta real los hace la IaC (`es_simulacion = false`). **Steampipe no se usó**: no tiene versión nativa para Windows y su plugin de AWS necesitaría otra configuración de endpoints contra moto.

## Cómo correrlo
```
uv venv .venv && uv pip install -r requirements.txt
python scripts/ejecutar_laboratorio.py --prowler     # moto en 127.0.0.1:4631; necesita D:\ClaudeBrain\apps\opentofu\tofu.exe (o TOFU=...) y Docker para Prowler
python -m unittest discover -s tests -t .
python scripts/build_site.py && python scripts/verify_site.py
```

## Contra una cuenta real, en solo lectura
1. El cliente despliega `iac/rol-auditor/rol-auditor.yaml` (CloudFormation): rol `auditor-soc2-lectura` con SecurityAudit + ViewOnlyAccess, ExternalId y MFA obligatoria.
2. Perfil de AWS CLI con `role_arn`, `external_id` y `mfa_serial`, y luego:
   `python -m evidencias.recolector --perfil cliente-auditor --firma "Nombre de la firma" --salida salida/`
3. El endurecimiento (`iac/cuenta-real`) va con un rol de despliegue **distinto**, por pull request con `tofu plan` adjunto y aprobación escrita del cliente y de la firma.

Nunca se promete un resultado de auditoría: solo una firma CPA emite el informe SOC 2.

Autor: Jeremy López · Jeiperd Solutions · English: [README.en.md](README.en.md) · Licencia MIT
