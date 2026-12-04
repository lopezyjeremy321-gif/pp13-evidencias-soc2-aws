"""Pruebas de P13: modo solo lectura, detección de los fallos sembrados (en proceso, con mock_aws), coherencia de los
resultados del laboratorio, manifiesto SHA-256, puntuación JS = Python, contraste, palabras prohibidas y datos privados."""
import csv
import hashlib
import json
import os
import re
import shutil
import subprocess
import unittest
from pathlib import Path

os.environ.update(AWS_ACCESS_KEY_ID="simulacion", AWS_SECRET_ACCESS_KEY="simulacion", AWS_DEFAULT_REGION="us-east-1")
for _v in ("AWS_PROFILE", "AWS_SESSION_TOKEN"):
    os.environ.pop(_v, None)

import boto3  # noqa: E402
from moto import mock_aws  # noqa: E402

from evidencias.controles import CONTROLES  # noqa: E402
from evidencias.laboratorio import BUCKET_BUENO, SEMBRADOS, sembrar  # noqa: E402
from evidencias.lectura import EscrituraBloqueada, Lector, es_lectura  # noqa: E402
from evidencias.puntuacion import pct, resumir  # noqa: E402
from evidencias.recolector import ejecutar_controles  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
LAB = json.loads((ROOT / "verificacion" / "laboratorio.json").read_text(encoding="utf-8"))


def _lum(h):
    h = h.lstrip("#")
    c = [int(h[i:i + 2], 16) / 255 for i in (0, 2, 4)]
    c = [x / 12.92 if x <= 0.03928 else ((x + 0.055) / 1.055) ** 2.4 for x in c]
    return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2]


def ratio(a, b):
    la, lb = sorted((_lum(a), _lum(b)), reverse=True)
    return (la + 0.05) / (lb + 0.05)


PARES = {"texto": ("#1b1f24", "#f4f5f7"), "apagado": ("#4c5260", "#ffffff"), "apagado papel": ("#4c5260", "#f4f5f7"), "enlace": ("#1d4e89", "#f4f5f7"),
         "enlace tarjeta": ("#1d4e89", "#ffffff"), "pasa": ("#17633f", "#ffffff"), "falla": ("#a5281b", "#ffffff"), "código": ("#1b1f24", "#ece7d8"),
         "héroe": ("#f2efe6", "#14213d"), "héroe apagado": ("#c4cad8", "#14213d"), "mostaza": ("#e9b949", "#14213d"), "botón": ("#14213d", "#e9b949"),
         "tile texto": ("#f2efe6", "#1b2b4d"), "tile tsc": ("#e9b949", "#1b2b4d"), "tile pasa": ("#7ee0a6", "#1b2b4d"), "tile falla": ("#ff9d90", "#1b2b4d"),
         "tile apagado": ("#c4cad8", "#1b2b4d"), "oscuro texto": ("#eceae3", "#0f1218"), "oscuro tarjeta": ("#eceae3", "#171b23"), "oscuro apagado": ("#b9bfcc", "#171b23"),
         "oscuro enlace": ("#8fb7f0", "#0f1218"), "oscuro enlace tarjeta": ("#8fb7f0", "#171b23"), "oscuro pasa": ("#7ee0a6", "#171b23"), "oscuro falla": ("#ff9d90", "#171b23"),
         "oscuro código": ("#eceae3", "#1f2430"), "oscuro héroe": ("#f2efe6", "#0b1222"), "oscuro mostaza": ("#e9b949", "#0b1222")}
PROHIBIDAS = re.compile(r"\b(certificad[oa]s?|garantizad[oa]s?|certified|guaranteed)\b", re.I)
PRIVADOS = ("luisfeliz073", "lopezyjeremy321@gmail")


class Contraste(unittest.TestCase):
    def test_tokens(self):
        malos = {k: round(ratio(a, b), 2) for k, (a, b) in PARES.items() if ratio(a, b) < 4.5}
        self.assertFalse(malos, malos)


class SoloLectura(unittest.TestCase):
    def test_prefijos(self):
        for op in ("GetBucketPolicy", "ListUsers", "DescribeTrails", "GenerateCredentialReport", "HeadBucket"):
            self.assertTrue(es_lectura(op), op)
        for op in ("PutBucketPolicy", "DeleteUser", "CreateTrail", "AttachUserPolicy", "UpdateAccessKey", "Getaway", "StartLogging"):
            self.assertFalse(es_lectura(op), op)

    @mock_aws
    def test_bloquea_escrituras(self):
        lx = Lector(boto3.Session())
        with self.assertRaises(EscrituraBloqueada):
            lx.cliente("s3").create_bucket(Bucket="no-deberia-existir")
        with self.assertRaises(EscrituraBloqueada):
            lx.cliente("iam").create_user(UserName="intruso")
        self.assertEqual(boto3.client("s3").list_buckets()["Buckets"], [])


class Deteccion(unittest.TestCase):
    """Repite la siembra en proceso (mock_aws, sin servidor) y comprueba que cada fallo se detecta y lo bueno no."""

    @mock_aws
    def test_sembrados_detectados_y_sin_falsos_positivos(self):
        sembrar(boto3.Session(), None)
        res = {c["id"]: c for c in ejecutar_controles(Lector(boto3.Session()))}
        self.assertEqual(len(res), len(CONTROLES))
        for sid, _, _, ctrls in SEMBRADOS:
            for c in ctrls:
                self.assertEqual(res[c]["estado"], "FAIL", (sid, c))
        fallos = [h["recurso"] for c in res.values() for h in c["hallazgos"] if h["estado"] != "PASS"]
        self.assertFalse([f for f in fallos if BUCKET_BUENO in f or "agenda-ceiba-web" in f], fallos)
        self.assertEqual(res["iam_root_sin_claves"]["estado"], "PASS")
        self.assertFalse([c for c in res.values() if c["estado"] == "ERROR"])


class ResultadosLaboratorio(unittest.TestCase):
    def test_cifras(self):
        self.assertEqual(LAB["controles_comprobados"], len(CONTROLES))
        self.assertEqual(LAB["sembrados_detectados"], LAB["sembrados_total"])
        self.assertTrue(all(b["sin_falso_positivo"] for b in LAB["buenas"]))
        self.assertTrue(LAB["iac"]["apply_ok"])
        self.assertEqual(LAB["despues"]["fallan"], ["iam_root_mfa"])     # la MFA del root no se puede activar por API
        self.assertEqual(LAB["despues"]["recursos_publicos_no_intencionados"], 0)
        self.assertGreater(LAB["despues"]["pct_controles"], LAB["antes"]["pct_controles"])
        self.assertFalse(LAB["antes"]["errores"] + LAB["despues"]["errores"])

    def test_iac_no_destruye_nada(self):
        self.assertIn(", 0 destroyed", LAB["iac"]["apply_final"])

    def test_resumen_igual_que_por_control(self):
        for fase in ("antes", "despues"):
            r = resumir(LAB["por_control"], fase)
            self.assertEqual((r["ok"], r["pct"], r["hallazgos_total"]), (LAB[fase]["controles_ok"], LAB[fase]["pct_controles"], LAB[fase]["hallazgos_total"]))

    def test_manifiestos(self):
        for carpeta in (ROOT / "muestras" / "evidencias").iterdir():
            man = json.loads((carpeta / "manifiesto.json").read_text(encoding="utf-8"))
            self.assertGreaterEqual(len(man), 10)
            for rel, h in man.items():
                self.assertEqual(hashlib.sha256((carpeta / rel).read_bytes()).hexdigest(), h, rel)

    def test_export_y_revision_accesos(self):
        c = next((ROOT / "muestras" / "evidencias").glob("*-despues"))
        with open(c / "export-plataforma.csv", encoding="utf-8") as f:
            filas = list(csv.DictReader(f))
        self.assertEqual(list(filas[0]), ["control_id", "control", "tsc", "status", "resource", "detail", "evidence_file", "collected_at"])
        self.assertEqual({r["control_id"] for r in filas}, {x[0] for x in CONTROLES})
        with open(c / "revision-accesos.csv", encoding="utf-8") as f:
            acc = list(csv.DictReader(f))
        self.assertIn("decision_mantener_o_quitar", acc[0])
        self.assertEqual([r["usuario"] for r in acc], ["ana.demo"])          # ci-deploy se retiró


class Puntuacion(unittest.TestCase):
    def test_pct(self):
        self.assertEqual([pct(1, 25), pct(24, 25), pct(1, 2), pct(1, 3), pct(0, 0)], [4, 96, 50, 33, 0])

    def test_js_igual_que_python(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("node no instalado")
        casos = [(f, t) for f in ("antes", "despues") for t in ("todos", "CC6.1", "CC6.3", "CC6.6", "CC6.7", "CC7.1", "CC7.2", "CC8.1", "A1.2", "C1.1")]
        js = (f"const P=require({json.dumps(str(ROOT / 'web' / 'explorador.js'))});const c={json.dumps(LAB['por_control'])};"
              f"console.log(JSON.stringify({json.dumps(casos)}.map(([f,t])=>P.resumir(c,f,t))))")
        out = json.loads(subprocess.run([node, "-e", js], capture_output=True, text=True, check=True).stdout)
        self.assertEqual(out, [resumir(LAB["por_control"], f, t) for f, t in casos])


class Textos(unittest.TestCase):
    def archivos(self):
        for base in ("web", "scripts", "evidencias", "politicas", "iac", "docs"):
            for p in (ROOT / base).rglob("*"):
                if p.suffix in (".md", ".py", ".js", ".html", ".css", ".tf", ".yaml", ".yml") and ".terraform" not in p.parts:
                    yield p
        yield from (ROOT / x for x in ("README.md", "README.en.md", "AGENTS.md", "DECISIONES.md", "PENDIENTES.md") if (ROOT / x).exists())

    def test_sin_palabras_prohibidas(self):
        malos = [(p.name, m.group(0)) for p in self.archivos() for m in PROHIBIDAS.finditer(p.read_text(encoding="utf-8"))]
        self.assertFalse(malos, malos)

    def test_sin_correos_privados(self):
        for p in self.archivos():
            t = p.read_text(encoding="utf-8").lower()
            for x in PRIVADOS:
                self.assertNotIn(x, t, p.name)


if __name__ == "__main__":
    unittest.main()
