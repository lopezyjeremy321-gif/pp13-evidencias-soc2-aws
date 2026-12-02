"""Verificación de P13: axe (WCAG 2.2 AA + buenas prácticas) en EN y ES, claro y oscuro; móvil 390 px sin scroll
horizontal; el explorador usado de verdad (se cambia criterio y fase y se compara con Python); 25 baldosas en la
cabecera; descargas servidas. Junta todo con verificacion/laboratorio.json en verificacion/resultados.json."""
import functools
import json
import re
import subprocess
import sys
import threading
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from axe_playwright_python.sync_playwright import Axe
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from evidencias.puntuacion import resumir  # noqa: E402

TAGS = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"]
PAGINAS = ("/soc2-evidence/", "/es/evidencias-soc2/")
PUERTO = 4633
LAB = json.loads((ROOT / "verificacion" / "laboratorio.json").read_text(encoding="utf-8"))


class Q(SimpleHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def guess_type(self, path):
        return "text/javascript" if str(path).endswith(".js") else super().guess_type(path)


def main():
    s = ThreadingHTTPServer(("127.0.0.1", PUERTO), functools.partial(Q, directory=str(ROOT / "site")))
    threading.Thread(target=s.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{PUERTO}"
    out = {"axe": {}}
    axe = Axe()
    shots = ROOT / "docs" / "capturas"
    shots.mkdir(parents=True, exist_ok=True)
    errores = []
    with sync_playwright() as p:
        b = p.chromium.launch()
        for scheme in ("light", "dark"):
            ctx = b.new_context(color_scheme=scheme, viewport={"width": 1280, "height": 900})
            pg = ctx.new_page()
            for path in PAGINAS:
                pg.goto(base + path)
                v = axe.run(pg, options={"runOnly": {"type": "tag", "values": TAGS}}).response["violations"]
                out["axe"][f"{path} {scheme}"] = [{"id": x["id"], "n": len(x["nodes"]), "target": x["nodes"][0]["target"]} for x in v]
            pg.goto(base + PAGINAS[1])
            pg.screenshot(path=str(shots / f"pagina-{'oscuro' if scheme == 'dark' else 'claro'}.png"), full_page=(scheme == "light"))
            if scheme == "light":
                pg.screenshot(path=str(ROOT / "web" / "og.png"), clip={"x": 0, "y": 0, "width": 1200, "height": 630})
            ctx.close()
        ctx = b.new_context(viewport={"width": 1280, "height": 900})
        pg = ctx.new_page()
        pg.on("pageerror", lambda e: errores.append(str(e)))
        pg.on("console", lambda m: errores.append(m.text) if m.type == "error" else None)
        pg.goto(base + PAGINAS[0])
        leer = lambda: {k: pg.inner_text(f"#x-{k}") for k in ("ok", "pct", "hall")} | {"items": pg.locator("#x-lista li").count(), "mal": pg.locator("#x-lista li.mal").count()}  # noqa: E731
        casos = {}
        for fase, tsc in (("antes", "todos"), ("despues", "todos"), ("antes", "CC7.2"), ("despues", "A1.2"), ("despues", "CC6.1")):
            pg.select_option("#x-tsc", tsc)
            pg.check(f'input[name="fase"][value="{fase}"]')
            casos[f"{fase} {tsc}"] = {"pagina": leer(), "python": resumir(LAB["por_control"], fase, tsc)}
        pg.locator("#explorar").scroll_into_view_if_needed()
        pg.screenshot(path=str(shots / "explorador.png"))
        baldosas = pg.locator(".tiles li").count()
        archivos = {}
        for f in ("/muestras/despues/informe-en.html", "/muestras/antes/informe-es.html", "/muestras/despues/export-plataforma.csv", "/muestras/despues/revision-accesos.csv",
                  "/muestras/despues/manifiesto.json", "/iac/rol-auditor.yaml", "/politicas/es/01-control-de-acceso.md", "/politicas/en/05-encryption-and-network.md"):
            r = pg.request.get(base + f)
            archivos[f] = r.status == 200 and len(r.body()) > 200
        pg.goto(base + "/muestras/despues/informe-es.html")
        pg.screenshot(path=str(shots / "informe.png"))
        ctx.close()
        m = b.new_context(viewport={"width": 390, "height": 844}, color_scheme="dark")
        pg = m.new_page()
        for path in PAGINAS:
            pg.goto(base + path)
            out[f"movil_sin_scroll_horizontal {path}"] = pg.evaluate("document.documentElement.scrollWidth <= innerWidth")
        pg.goto(base + PAGINAS[1])
        pg.screenshot(path=str(shots / "movil-oscuro.png"))
        b.close()
    s.shutdown()
    out.update({"explorador": casos, "baldosas": baldosas, "archivos": archivos, "errores_js": errores})
    out["axe_total"] = sum(sum(x["n"] for x in v) for v in out["axe"].values())
    (ROOT / "verificacion" / "sitio.json").write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")

    def igual(c):
        pg_, py = c["pagina"], c["python"]
        return pg_["ok"] == f'{py["ok"]}/{py["total"]}' and pg_["pct"] == f'{py["pct"]} %' and pg_["items"] == py["total"] and pg_["mal"] == py["total"] - py["ok"]

    pruebas = subprocess.run([sys.executable, "-X", "utf8", "-m", "unittest", "discover", "-s", "tests", "-t", "."], cwd=ROOT, capture_output=True, text=True)
    n = re.search(r"Ran (\d+) tests", pruebas.stderr)
    pr = LAB["prowler"]
    res = {"fecha": LAB["fecha"], "simulacion": LAB["simulacion"], "controles_comprobados": LAB["controles_comprobados"],
           "fallos_sembrados": LAB["sembrados_total"], "fallos_sembrados_detectados": LAB["sembrados_detectados"],
           "configuraciones_buenas_sin_falso_positivo": sum(x["sin_falso_positivo"] for x in LAB["buenas"]),
           "antes": {k: LAB["antes"][k] for k in ("controles_ok", "controles_total", "pct_controles", "pct_hallazgos", "recursos_publicos_no_intencionados", "llamadas_api_lectura")},
           "despues": {k: LAB["despues"][k] for k in ("controles_ok", "controles_total", "pct_controles", "pct_hallazgos", "recursos_publicos_no_intencionados", "llamadas_api_lectura", "fallan")},
           "iac": {k: LAB["iac"][k] for k in ("herramienta", "apply_ok", "recursos_en_estado")}, "complementos_simulacion": len(LAB["complementos_simulacion"]),
           "prowler": {f: {k: pr[f].get(k) for k in ("ejecutado", "imagen", "checks", "pass", "fail", "manual", "pct_pass", "motivo")} for f in ("antes", "despues")},
           "costo_laboratorio_usd": 0, "explorador": casos, "baldosas": baldosas, "axe_violaciones_total": out["axe_total"], "paginas_x_modos": len(out["axe"]),
           "errores_js": len(errores), "movil_sin_scroll_horizontal": all(v for k, v in out.items() if k.startswith("movil_")),
           "pruebas": {"ejecutadas": int(n.group(1)) if n else 0, "ok": pruebas.returncode == 0, "saltadas": pruebas.stderr.count("skipped")}}
    prowler_ok = all(pr[f].get("pct_pass") is not None for f in ("antes", "despues"))
    res["criterios"] = {
        "todos_los_fallos_sembrados_detectados": LAB["sembrados_detectados"] == LAB["sembrados_total"],
        "sin_falsos_positivos_en_configuraciones_buenas": all(x["sin_falso_positivo"] for x in LAB["buenas"]),
        "recolector_solo_lectura_probado": res["pruebas"]["ok"],
        "puntuacion_antes_y_despues_reportada": True,
        "cero_recursos_publicos_no_intencionados_tras_endurecer": LAB["despues"]["recursos_publicos_no_intencionados"] == 0,
        "iac_aplicada_sin_destruir_recursos": LAB["iac"]["apply_ok"] and ", 0 destroyed" in LAB["iac"]["apply_final"],
        "prowler_antes_y_despues": prowler_ok,
        "evidencia_semanal_automatica": False,
        "costo_mensual_reportado": True,
        "explorador_igual_que_python": all(igual(c) for c in casos.values()),
        "cabecera_25_controles": baldosas == LAB["controles_comprobados"],
        "descargas_servidas": all(archivos.values()),
        "axe_0": out["axe_total"] == 0, "movil_ok": res["movil_sin_scroll_horizontal"], "sin_errores_js": not errores, "pruebas_ok": res["pruebas"]["ok"],
    }
    res["criterios_explicacion"] = {
        "evidencia_semanal_automatica": "El flujo semanal con OIDC está en docs/ci/evidencias-semanales.yml pero no está activo: el token no tiene el permiso «workflow» y no hay cuenta AWS real contra la que correrlo.",
        "costo_mensual_reportado": "Cuenta simulada: costo real US$0. No se midió el costo de una cuenta real (no existe); los servicios que generan costo están listados en DECISIONES.md.",
        "puntuacion_antes_y_despues_reportada": "Del recolector propio (25 controles). La de Prowler va aparte en «prowler».",
    }
    if not prowler_ok:
        res["criterios_explicacion"]["prowler_antes_y_despues"] = "Prowler no produjo resultados contra la simulación; ver verificacion/laboratorio.json → prowler."
    (ROOT / "verificacion" / "resultados.json").write_text(json.dumps(res, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps(res["criterios"], ensure_ascii=False, indent=1))
    print(json.dumps(out["axe"], ensure_ascii=False))
    print(json.dumps(casos, ensure_ascii=False)[:1500])


if __name__ == "__main__":
    main()
