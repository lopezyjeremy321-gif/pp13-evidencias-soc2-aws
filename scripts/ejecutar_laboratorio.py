"""Corre el laboratorio completo contra una cuenta AWS SIMULADA (servidor moto en 127.0.0.1:4631, nunca AWS real):

1. siembra «Agenda Ceiba (demo)» con fallos y configuraciones buenas
2. recolecta evidencias «antes» (solo lectura)
3. aplica la IaC de endurecimiento con OpenTofu (iac/simulacion → iac/linea-base)
4. ejecuta los pasos de operación aprobados (evidencias/operaciones.py)
5. recolecta evidencias «despues»
6. (opcional) corre Prowler contra el mismo servidor, antes y después
Salida: muestras/evidencias/<fecha>-antes|despues/ y verificacion/laboratorio.json

Uso: python scripts/ejecutar_laboratorio.py [--prowler]
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.environ.update(AWS_ACCESS_KEY_ID="simulacion", AWS_SECRET_ACCESS_KEY="simulacion", AWS_DEFAULT_REGION="us-east-1",
                  MOTO_IAM_LOAD_MANAGED_POLICIES="true",   # para adjuntar políticas administradas de AWS (ReadOnlyAccess, AWS_ConfigRole…)
                  MOTO_EC2_LOAD_DEFAULT_AMIS="false")      # sin las ~2.700 instantáneas públicas de ejemplo que moto crea por defecto
for v in ("AWS_PROFILE", "AWS_SESSION_TOKEN"):
    os.environ.pop(v, None)

import boto3  # noqa: E402
from moto.server import ThreadedMotoServer  # noqa: E402

from evidencias.controles import CONTROLES  # noqa: E402
from evidencias.laboratorio import BUCKET_BUENO, BUENAS, SEMBRADOS, sembrar  # noqa: E402
from evidencias.lectura import Lector, sin_prefijo_cuenta  # noqa: E402
from evidencias.operaciones import PASOS, operar  # noqa: E402
from evidencias.puntuacion import pct  # noqa: E402
from evidencias.recolector import recolectar  # noqa: E402

PUERTO = 4631
ENDPOINT = f"http://127.0.0.1:{PUERTO}"
TOFU = os.environ.get("TOFU", r"D:\ClaudeBrain\apps\opentofu\tofu.exe")
SALIDA = ROOT / "muestras" / "evidencias"


def tofu(*args) -> subprocess.CompletedProcess:
    env = {**os.environ, "TF_IN_AUTOMATION": "1"}
    return subprocess.run([TOFU, *args, "-no-color"], cwd=ROOT / "iac" / "simulacion", capture_output=True, text=True, env=env)


IMAGEN_PROWLER = "prowlercloud/prowler:5.53.0"
# Direccionamiento de S3 por ruta: los nombres de bucket como subdominio de host.docker.internal no resolverían.
CONFIG_AWS = """[default]
region = us-east-1
s3 =
    addressing_style = path
"""


def prowler(etiqueta: str) -> dict:
    """Prowler en su imagen oficial de Docker (en Windows, sus rutas superan los 260 caracteres y no instala completo).
    Desde el contenedor, el servidor moto se alcanza por host.docker.internal."""
    out = ROOT / "verificacion" / "prowler" / etiqueta
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    (out / "config").write_text(CONFIG_AWS, encoding="utf-8")
    t = time.time()
    cmd = ["docker", "run", "--rm", "--add-host=host.docker.internal:host-gateway", "-e", "AWS_ACCESS_KEY_ID=simulacion", "-e", "AWS_SECRET_ACCESS_KEY=simulacion",
           "-e", f"AWS_ENDPOINT_URL=http://host.docker.internal:{PUERTO}", "-e", "AWS_CONFIG_FILE=/salida/config", "-v", f"{out}:/salida", IMAGEN_PROWLER,
           "aws", "--region", "us-east-1", "us-west-2", "--output-formats", "json-ocsf", "--output-directory", "/salida", "--output-filename", "prowler",
           "--no-banner", "--ignore-exit-code-3", "--compliance", "soc2_aws"]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=3600)
    except (FileNotFoundError, subprocess.TimeoutExpired) as e:
        return {"ejecutado": False, "motivo": f"{type(e).__name__}: {e}"}
    (out / "prowler.log").write_text(p.stdout[-20000:] + p.stderr[-20000:], encoding="utf-8")
    res = {"ejecutado": True, "imagen": IMAGEN_PROWLER, "codigo_salida": p.returncode, "segundos": round(time.time() - t), "stderr_final": p.stderr[-1500:]}
    f = out / "prowler.ocsf.json"
    if f.exists():
        datos = json.loads(f.read_text(encoding="utf-8") or "[]")
        est = [d.get("status_code") for d in datos]
        res.update({"hallazgos": len(datos), "pass": est.count("PASS"), "fail": est.count("FAIL"), "manual": est.count("MANUAL"),
                    "checks": len({d.get("metadata", {}).get("event_code") for d in datos})})
        res["pct_pass"] = pct(res["pass"], res["pass"] + res["fail"])
        por = {}
        for x in datos:
            k = x.get("metadata", {}).get("event_code")
            por.setdefault(k, {"PASS": 0, "FAIL": 0, "MANUAL": 0})[x.get("status_code", "MANUAL")] += 1
        res["por_check"] = por
        res["checks_con_fail"] = sum(1 for v in por.values() if v["FAIL"])
    return res


COMPLEMENTOS = [
    ("C1", "Bloqueo de acceso público de S3 en la cuenta (S3 Control usa el host <cuenta>.127.0.0.1, que no resuelve)",
     "Account-level S3 Block Public Access (S3 Control uses the <account>.127.0.0.1 host, which doesn't resolve)"),
    ("C2", "CloudTrail multirregión con validación (moto no enruta la cabecera del SDK de Go: 404)", "Multi-region CloudTrail with validation (moto doesn't route the Go SDK header: 404)"),
    ("C3", "Security Hub en las dos regiones (moto no implementa UpdateSecurityHubConfiguration)", "Security Hub in both regions (moto lacks UpdateSecurityHubConfiguration)"),
    ("C4", "Restaurar RDS desde la copia cifrada que creó la IaC (el proveedor se queda esperando contra moto)",
     "Restore RDS from the encrypted copy the IaC created (the provider hangs waiting against moto)"),
]


def complementos(s) -> list[str]:
    """Lo que la IaC hace en una cuenta real pero el proveedor no puede hacer contra moto. Mismos parámetros que iac/linea-base."""
    c = lambda x, r="us-east-1": s.client(x, region_name=r, endpoint_url=ENDPOINT)  # noqa: E731
    sin_prefijo_cuenta(c("s3control"), ENDPOINT).put_public_access_block(AccountId="123456789012", PublicAccessBlockConfiguration={k: True for k in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")})
    ct = c("cloudtrail")
    ct.create_trail(Name="agenda-ceiba-rastro", S3BucketName="agenda-ceiba-registros-auditoria-123456789012", IsMultiRegionTrail=True, IncludeGlobalServiceEvents=True, EnableLogFileValidation=True)
    ct.start_logging(Name="agenda-ceiba-rastro")
    for r in ("us-east-1", "us-west-2"):
        c("securityhub", r).enable_security_hub(EnableDefaultStandards=True)
    c("rds").restore_db_instance_from_db_snapshot(DBInstanceIdentifier="agenda-ceiba-db-cifrada", DBSnapshotIdentifier="agenda-ceiba-db-cifrada", DBInstanceClass="db.t3.micro",
                                                  PubliclyAccessible=False, DeletionProtection=False, Tags=[{"Key": "respaldo", "Value": "si"}])
    c("rds").modify_db_instance(DBInstanceIdentifier="agenda-ceiba-db-cifrada", BackupRetentionPeriod=7, PubliclyAccessible=False, ApplyImmediately=True)
    return [x[0] for x in COMPLEMENTOS]


def resumen(r: dict) -> dict:
    ok = sum(1 for c in r["controles"] if c["estado"] == "PASS")
    h = [x for c in r["controles"] for x in c["hallazgos"]]
    hok = sum(1 for x in h if x["estado"] == "PASS")
    return {"controles_ok": ok, "controles_total": len(r["controles"]), "pct_controles": pct(ok, len(r["controles"])),
            "hallazgos_ok": hok, "hallazgos_total": len(h), "pct_hallazgos": pct(hok, len(h)),
            "errores": [c["id"] for c in r["controles"] if c["estado"] == "ERROR"],
            "fallan": [c["id"] for c in r["controles"] if c["estado"] == "FAIL"],
            "recursos_publicos_no_intencionados": len(r["recursos_publicos_no_intencionados"]),
            "recursos_publicos_intencionales": r["recursos_publicos_intencionales"], "llamadas_api_lectura": r["meta"]["llamadas_api"], "carpeta": r["carpeta"]}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--prowler", action="store_true")
    a = ap.parse_args()
    if SALIDA.exists():
        shutil.rmtree(SALIDA)
    for f in ("terraform.tfstate", "terraform.tfstate.backup"):
        (ROOT / "iac" / "simulacion" / f).unlink(missing_ok=True)
    srv = ThreadedMotoServer(ip_address="127.0.0.1", port=PUERTO, verbose=False)
    srv.start()
    t0 = time.time()
    try:
        escritor = boto3.Session()
        ids = sembrar(escritor, ENDPOINT)
        hoy = dt.datetime.now(dt.timezone.utc)
        r_antes = recolectar(Lector(boto3.Session(), ENDPOINT), "antes", SALIDA, "Firma CPA Ejemplo (demo)", hoy)
        pr_antes = prowler("antes") if a.prowler else {"ejecutado": False}

        ini = tofu("init", "-input=false")
        ap_ = tofu("apply", "-auto-approve", "-input=false", f"-var=sg_admin_id={ids['sg_admin']}", f"-var=kms_existente={ids['kms']}", f"-var=endpoint={ENDPOINT}")
        (ROOT / "verificacion").mkdir(exist_ok=True)
        (ROOT / "verificacion" / "tofu-apply.log").write_text(ap_.stdout + ap_.stderr, encoding="utf-8")
        estado = tofu("state", "list")
        recursos_iac = [x for x in estado.stdout.splitlines() if x.strip()]
        hechos_c = complementos(escritor) if ap_.returncode == 0 else []
        ops = operar(escritor, ENDPOINT, aprobado=True)

        r_despues = recolectar(Lector(boto3.Session(), ENDPOINT), "despues", SALIDA, "Firma CPA Ejemplo (demo)", hoy)
        pr_despues = prowler("despues") if a.prowler else {"ejecutado": False}
    finally:
        srv.stop()

    estado_antes = {c["id"]: c for c in r_antes["controles"]}
    deteccion = []
    for sid, d_es, d_en, ctrls in SEMBRADOS:
        det = all(estado_antes[c]["estado"] == "FAIL" for c in ctrls)
        deteccion.append({"id": sid, "es": d_es, "en": d_en, "controles": ctrls, "detectado": det})
    fallos_hallados = [x for c in r_antes["controles"] for x in c["hallazgos"] if x["estado"] == "FAIL"]
    falsos = {"B01": not any(BUCKET_BUENO in x["recurso"] for x in fallos_hallados),
              "B02": "us-east-1/agenda-ceiba-web" in r_antes["recursos_publicos_intencionales"] and not any("agenda-ceiba-web" in x["recurso"] for x in fallos_hallados),
              "B03": estado_antes["iam_root_sin_claves"]["estado"] == "PASS"}
    res = {
        "fecha": hoy.date().isoformat(), "simulacion": "moto " + __import__("moto").__version__ + " (servidor local, cuenta ficticia 123456789012)",
        "controles_comprobados": len(CONTROLES), "regiones": ["us-east-1", "us-west-2"],
        "sembrados": deteccion, "sembrados_total": len(SEMBRADOS), "sembrados_detectados": sum(d["detectado"] for d in deteccion),
        "buenas": [{"id": b[0], "es": b[1], "en": b[2], "sin_falso_positivo": falsos[b[0]]} for b in BUENAS],
        "antes": resumen(r_antes), "despues": resumen(r_despues),
        "iac": {"herramienta": "OpenTofu " + tofu("version").stdout.split()[1] if tofu("version").returncode == 0 else "?", "init_ok": ini.returncode == 0,
                "apply_ok": ap_.returncode == 0, "recursos_en_estado": len(recursos_iac), "apply_final": ap_.stdout[-600:] if ap_.returncode == 0 else ap_.stderr[-3000:]},
        "complementos_simulacion": [{"id": x[0], "es": x[1], "en": x[2], "hecho": x[0] in hechos_c} for x in COMPLEMENTOS],
        "operaciones": [{"id": p[0], "es": p[1], "en": p[2], **next((o for o in ops if o["paso"] == p[0]), {})} for p in PASOS],
        "prowler": {"antes": pr_antes, "despues": pr_despues},
        "segundos": round(time.time() - t0),
        "costo": {"laboratorio_simulado_usd": 0, "nota": "Cuenta simulada con moto: no hay factura. El costo de una cuenta real no se midió."},
    }
    # Controles con detalle por fase para la página (explorador)
    res["por_control"] = [{"id": c["id"], "tsc": c["tsc"], "severidad": c["severidad"], "titulo": c["titulo"],
                           "fases": {f: {"estado": r["estado"], "hallazgos_ok": sum(h["estado"] == "PASS" for h in r["hallazgos"]), "hallazgos_total": len(r["hallazgos"]),
                                         "fallos": [h["recurso"] + ": " + h["detalle"] for h in r["hallazgos"] if h["estado"] != "PASS"]}
                                     for f, r in (("antes", c), ("despues", {x["id"]: x for x in r_despues["controles"]}[c["id"]]))}}
                          for c in r_antes["controles"]]
    (ROOT / "verificacion").mkdir(exist_ok=True)
    (ROOT / "verificacion" / "laboratorio.json").write_text(json.dumps(res, ensure_ascii=False, indent=1, default=str), encoding="utf-8")
    print(json.dumps({k: res[k] for k in ("controles_comprobados", "sembrados_total", "sembrados_detectados", "antes", "despues", "iac", "prowler", "segundos")}, ensure_ascii=False, indent=1, default=str))


if __name__ == "__main__":
    main()
