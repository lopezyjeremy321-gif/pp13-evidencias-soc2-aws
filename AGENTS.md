# AGENTS.md · P13 Evidencias SOC 2 en AWS

Prueba técnica de N12 (`n12-soc2-subcontratista`). Canal: SOLO subcontratista de firmas CPA pequeñas y consultoras vCISO (lista auditada).

| Qué | Dónde / comando |
|---|---|
| Controles y mapeo TSC (fuente única) | `evidencias/controles.py` |
| Guardia de solo lectura | `evidencias/lectura.py` (no relajar `PERMITIDAS` sin test) |
| Laboratorio simulado completo | `python scripts/ejecutar_laboratorio.py --prowler` → `verificacion/laboratorio.json`, `muestras/evidencias/` |
| IaC | `iac/linea-base` (módulo), `iac/simulacion` (moto), `iac/cuenta-real` (nunca aplicada), `iac/rol-auditor` |
| Página | `python scripts/build_site.py` → `site/` (Vercel `pp13-evidencias-soc2-aws`, Root Directory `site`) |
| Verificación | `python scripts/verify_site.py` → `verificacion/resultados.json` |
| Pruebas | `python -m unittest discover -s tests -t .` |

## Reglas
- **Nunca** apuntar el laboratorio, la IaC ni Prowler a AWS real desde este repo. Contra una cuenta real: solo el recolector con el rol de auditor del cliente, con autorización escrita.
- Puertos: 4631 (moto), 4633 (verificación). Rango del proyecto: 4630–4639.
- Las evidencias de clientes nunca van a un repo público (`clientes/` está en `.gitignore`).
- No decir «SOC 2 cumplido» ni prometer resultados: solo la firma CPA emite el informe.
