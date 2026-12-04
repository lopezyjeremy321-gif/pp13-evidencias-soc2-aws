"""Recolector de evidencias SOC 2 en AWS, en SOLO LECTURA.

Genera una carpeta fechada con: resultados por control (JSON), datos crudos de la API, revisión trimestral de accesos (CSV
para que el dueño apruebe), exportación CSV para subir como evidencia a Vanta/Drata, resumen e informe HTML con la marca
de la firma que contrata, y un manifiesto con el SHA-256 de cada archivo.

Cuenta real (rol de auditor de solo lectura entregado por el cliente):
    python -m evidencias.recolector --perfil cliente-auditor --firma "Nombre de la firma" --salida salida/
    python -m evidencias.recolector --rol arn:aws:iam::111122223333:role/auditor-soc2-lectura --id-externo XXXX --firma "..."
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import hashlib
import html
import json
from pathlib import Path

import boto3

from .controles import CONTROLES, PASA, TSC, informe_credenciales, recursos_publicos, recursos_publicos_intencionales
from .lectura import Lector

E = html.escape
CSS_INFORME = """body{font:15px/1.5 system-ui,sans-serif;margin:0;color:#14211c;background:#fff}main{max-width:1100px;margin:0 auto;padding:24px 16px}
h1{font-size:22px}table{border-collapse:collapse;width:100%;display:block;overflow-x:auto}td,th{border:1px solid #c9d3cf;padding:6px;text-align:left;vertical-align:top}
tr.fail td:nth-child(5),tr.error td:nth-child(5){color:#9b1c13;font-weight:700}tr.pass td:nth-child(5){color:#0f5d3a;font-weight:700}
.marca{font-weight:700;letter-spacing:.04em;text-transform:uppercase}
"""


def ejecutar_controles(lx: Lector, hoy=None) -> list[dict]:
    out = []
    for cid, fn, tsc, sev, t_es, t_en in CONTROLES:
        try:
            hall = fn(lx, hoy) if cid == "iam_claves_rotadas_90d" else fn(lx)
            estado = PASA if all(h["estado"] == PASA for h in hall) else "FAIL"
        except Exception as e:  # noqa: BLE001 — un control que no se puede evaluar se informa, no se oculta
            hall, estado = [{"recurso": "-", "estado": "ERROR", "detalle": f"{type(e).__name__}: {e}"}], "ERROR"
        out.append({"id": cid, "tsc": tsc, "severidad": sev, "titulo": {"es": t_es, "en": t_en}, "estado": estado, "hallazgos": hall})
    return out


def revision_accesos(lx: Lector) -> list[dict]:
    """Lista de usuarios y permisos para la revisión trimestral; las columnas de decisión las llena el dueño."""
    iam = lx.cliente("iam")
    cred = {r["user"]: r for r in informe_credenciales(lx)}
    filas = []
    for u in iam.list_users()["Users"]:
        n = u["UserName"]
        grupos = [g["GroupName"] for g in iam.list_groups_for_user(UserName=n)["Groups"]]
        directas = [p["PolicyName"] for p in iam.list_attached_user_policies(UserName=n)["AttachedPolicies"]]
        c = cred.get(n, {})
        filas.append({"usuario": n, "creado": u["CreateDate"].date().isoformat(), "grupos": ";".join(grupos), "politicas_directas": ";".join(directas),
                      "consola": c.get("password_enabled", ""), "mfa": c.get("mfa_active", ""), "clave1_activa": c.get("access_key_1_active", ""),
                      "clave1_rotada": c.get("access_key_1_last_rotated", ""), "ultimo_acceso_consola": c.get("password_last_used", ""),
                      "decision_mantener_o_quitar": "", "aprobado_por": "", "fecha_aprobacion": ""})
    return filas


def _crudo(lx: Lector) -> dict:
    iam, s3 = lx.cliente("iam"), lx.cliente("s3")
    return {
        "iam-resumen-cuenta.json": iam.get_account_summary()["SummaryMap"],
        "iam-usuarios.json": iam.list_users()["Users"],
        "s3-buckets.json": s3.list_buckets()["Buckets"],
        "ec2-grupos-seguridad.json": {r: lx.cliente("ec2", r).describe_security_groups()["SecurityGroups"] for r in lx.regiones},
        "cloudtrail-rastros.json": lx.cliente("cloudtrail").describe_trails()["trailList"],
        "rds-instancias.json": {r: lx.cliente("rds", r).describe_db_instances()["DBInstances"] for r in lx.regiones},
    }


def informe_html(meta: dict, controles: list[dict], firma: str, lang: str = "es") -> str:
    es = lang == "es"
    ok = sum(1 for c in controles if c["estado"] == PASA)
    filas = "".join(f'<tr class="{c["estado"].lower()}"><td>{E(c["id"])}</td><td>{E(c["titulo"][lang])}</td><td>{E(", ".join(c["tsc"]))}</td><td>{E(c["severidad"])}</td>'
                    f'<td>{c["estado"]}</td><td>{"<br>".join(E(h["recurso"] + ": " + h["detalle"]) for h in c["hallazgos"] if h["estado"] != PASA) or "—"}</td></tr>' for c in controles)
    tit = ("Evidencias técnicas AWS para la preparación SOC 2" if es else "AWS technical evidence for SOC 2 readiness")
    return f"""<!doctype html><html lang="{lang}"><head><meta charset="utf-8"><title>{E(tit)} · {E(firma)}</title>
<meta name="viewport" content="width=device-width, initial-scale=1"><link rel="stylesheet" href="informe.css"></head>
<body><main><p class="marca">{E(firma)}</p><h1>{E(tit)}</h1>
<p>{"Cuenta" if es else "Account"} {E(meta["cuenta"])} · {"regiones" if es else "regions"} {E(", ".join(meta["regiones"]))} · {E(meta["fecha"])} · {"fase" if es else "phase"}: {E(meta["fase"])}</p>
<p><strong>{ok}/{len(controles)}</strong> {"controles aprobados" if es else "controls passing"}. {"Recolectado con un rol de solo lectura; " if es else "Collected with a read-only role; "}{meta["llamadas_api"]} {"llamadas a la API, todas de lectura." if es else "API calls, all read-only."}</p>
<p>{"Esto es evidencia técnica para la preparación. Solo la firma CPA emite el informe SOC 2 y decide qué evidencia acepta." if es else "This is technical evidence for readiness. Only the CPA firm issues the SOC 2 report and decides which evidence it accepts."}</p>
<table tabindex="0" aria-label="{"Controles" if es else "Controls"}"><thead><tr><th>ID</th><th>{"Control" if es else "Control"}</th><th>TSC</th><th>{"Severidad" if es else "Severity"}</th><th>{"Estado" if es else "Status"}</th><th>{"Hallazgos" if es else "Findings"}</th></tr></thead><tbody>{filas}</tbody></table>
<p>{"Preparado por Jeremy López (contratista técnico)" if es else "Prepared by Jeremy López (technical subcontractor)"} {"para" if es else "for"} {E(firma)}.</p></main></body></html>"""


def recolectar(lx: Lector, fase: str, salida: Path, firma: str = "Firma CPA (demo)", hoy=None) -> dict:
    hoy = hoy or dt.datetime.now(dt.timezone.utc)
    carpeta = salida / f"{hoy:%Y-%m-%d}-{fase}"
    (carpeta / "crudo").mkdir(parents=True, exist_ok=True)
    antes = len(lx.llamadas)
    controles = ejecutar_controles(lx, hoy)
    accesos = revision_accesos(lx)
    publicos = recursos_publicos(lx)
    intencionales = recursos_publicos_intencionales(lx)
    for nombre, datos in _crudo(lx).items():
        (carpeta / "crudo" / nombre).write_text(json.dumps(datos, default=str, ensure_ascii=False, indent=1), encoding="utf-8")
    meta = {"fecha": hoy.isoformat(timespec="seconds"), "fase": fase, "cuenta": lx.cuenta, "regiones": lx.regiones, "llamadas_api": len(lx.llamadas) - antes,
            "operaciones": sorted({x.split(".", 1)[1] for x in lx.llamadas[antes:]})}
    res = {"meta": meta, "controles": controles, "recursos_publicos_no_intencionados": publicos, "recursos_publicos_intencionales": intencionales,
           "tsc": {k: {"es": v[0], "en": v[1]} for k, v in TSC.items()}}
    (carpeta / "controles.json").write_text(json.dumps(res, ensure_ascii=False, indent=1, default=str), encoding="utf-8")
    with open(carpeta / "revision-accesos.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(accesos[0]) if accesos else ["usuario"])
        w.writeheader()
        w.writerows(accesos)
    with open(carpeta / "export-plataforma.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["control_id", "control", "tsc", "status", "resource", "detail", "evidence_file", "collected_at"])
        for c in controles:
            for h in c["hallazgos"]:
                w.writerow([c["id"], c["titulo"]["en"], " ".join(c["tsc"]), h["estado"], h["recurso"], h["detalle"], "controles.json", meta["fecha"]])
    (carpeta / "informe.css").write_text(CSS_INFORME, encoding="utf-8")
    for lang in ("es", "en"):
        (carpeta / f"informe-{lang}.html").write_text(informe_html(meta, controles, firma, lang), encoding="utf-8")
    ok = sum(1 for c in controles if c["estado"] == PASA)
    (carpeta / "resumen.md").write_text(
        f"# Evidencias {fase} · {meta['fecha']}\n\n- Cuenta {meta['cuenta']}, regiones {', '.join(lx.regiones)}\n- Controles aprobados: {ok}/{len(controles)}\n"
        f"- Recursos públicos no intencionados: {len(publicos)}\n- Llamadas a la API (todas de lectura): {meta['llamadas_api']}\n\n"
        + "".join(f"- [{c['estado']}] {c['id']} ({', '.join(c['tsc'])}): {c['titulo']['es']}\n" for c in controles), encoding="utf-8")
    manifiesto = {p.relative_to(carpeta).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(carpeta.rglob("*")) if p.is_file() and p.name != "manifiesto.json"}
    (carpeta / "manifiesto.json").write_text(json.dumps(manifiesto, indent=1), encoding="utf-8")
    res["carpeta"] = carpeta.as_posix()
    return res


def main():
    ap = argparse.ArgumentParser(description="Recolector de evidencias SOC 2 en AWS (solo lectura)")
    ap.add_argument("--perfil", help="Perfil de AWS CLI con el rol de auditor")
    ap.add_argument("--rol", help="ARN del rol de solo lectura a asumir")
    ap.add_argument("--id-externo", help="ExternalId acordado con el cliente")
    ap.add_argument("--regiones", default="us-east-1,us-west-2")
    ap.add_argument("--firma", default="Firma CPA (demo)", help="Marca que aparece en el informe")
    ap.add_argument("--fase", default="semanal")
    ap.add_argument("--salida", default="salida")
    a = ap.parse_args()
    s = boto3.Session(profile_name=a.perfil) if a.perfil else boto3.Session()
    if a.rol:
        kw = {"RoleArn": a.rol, "RoleSessionName": "evidencias-soc2"}
        if a.id_externo:
            kw["ExternalId"] = a.id_externo
        cr = s.client("sts").assume_role(**kw)["Credentials"]  # asumir el rol no cambia nada en la cuenta
        s = boto3.Session(aws_access_key_id=cr["AccessKeyId"], aws_secret_access_key=cr["SecretAccessKey"], aws_session_token=cr["SessionToken"])
    r = recolectar(Lector(s, regiones=a.regiones.split(",")), a.fase, Path(a.salida), a.firma)
    ok = sum(1 for c in r["controles"] if c["estado"] == PASA)
    print(f"{ok}/{len(r['controles'])} controles aprobados · evidencias en {r['carpeta']}")


if __name__ == "__main__":
    main()
