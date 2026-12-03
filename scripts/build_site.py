"""Genera site/: EN en / y /soc2-evidence/, ES en /es/ y /es/evidencias-soc2/, con las cifras REALES de
verificacion/laboratorio.json (cuenta simulada con moto). Copia las evidencias de muestra, las políticas y la IaC del rol
de auditor. Uso: python scripts/build_site.py"""
from __future__ import annotations

import html
import json
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SITE = ROOT / "site"
URL = "https://pp13-evidencias-soc2-aws.vercel.app"
REPO = "https://github.com/lopezyjeremy321-gif/pp13-evidencias-soc2-aws"
N12 = "https://n12-soc2-subcontratista.vercel.app"
MAIL = "jeremy@jeiperdservices.com"
CAL = "https://cal.com/viralclip-studio/15min"
E = html.escape
LAB = json.loads((ROOT / "verificacion" / "laboratorio.json").read_text(encoding="utf-8"))
A, D = LAB["antes"], LAB["despues"]
TSC_ORDEN = ["CC6.1", "CC6.3", "CC6.6", "CC6.7", "CC7.1", "CC7.2", "CC8.1", "A1.2", "C1.1"]
POL = {"es": ["01-control-de-acceso", "02-registro-y-monitoreo", "03-gestion-de-cambios", "04-copias-y-recuperacion", "05-cifrado-y-red"],
       "en": ["01-access-control", "02-logging-and-monitoring", "03-change-management", "04-backup-and-recovery", "05-encryption-and-network"]}
POL_N = {"es": ["Control de acceso", "Registro y monitoreo", "Gestión de cambios", "Copias y recuperación", "Cifrado y red"],
         "en": ["Access control", "Logging and monitoring", "Change management", "Backup and recovery", "Encryption and network"]}


def prowler_txt(lang):
    p = LAB["prowler"]
    a, d = p["antes"], p["despues"]
    if not (a.get("pct_pass") is not None and d.get("pct_pass") is not None):
        return ("Prowler no produjo resultados contra la simulación." if lang == "es" else "Prowler produced no results against the simulation.")
    img = a.get("imagen", "Prowler")
    if lang == "es":
        return (f"Contraste independiente: {img} (imagen oficial de Docker, marco soc2_aws) contra la misma simulación. Antes: {a['pass']} hallazgos PASS y {a['fail']} FAIL "
                f"({a['pct_pass']} % PASS). Después: {d['pass']} PASS y {d['fail']} FAIL ({d['pct_pass']} % PASS). Prowler mira más cosas que este recolector: los {d['checks_con_fail']} "
                "checks que siguen fallando (alarmas de CloudWatch, NACL abiertas, registro de acceso a S3, Object Lock…) son la lista para la siguiente iteración, no se esconden.")
    return (f"Independent cross-check: {img} (official Docker image, soc2_aws framework) against the same simulation. Before: {a['pass']} PASS and {a['fail']} FAIL findings "
            f"({a['pct_pass']}% PASS). After: {d['pass']} PASS and {d['fail']} FAIL ({d['pct_pass']}% PASS). Prowler looks at more than this collector: the {d['checks_con_fail']} "
            "checks still failing (CloudWatch alarms, open NACLs, S3 access logging, Object Lock…) are the backlog for the next iteration, not hidden.")


T = {
    "en": {"path": "/soc2-evidence/", "other": "/es/evidencias-soc2/", "ol": "Español", "title": "SOC 2 evidence collector for AWS · read-only",
           "desc": f"Read-only collector that checks {LAB['controles_comprobados']} AWS controls mapped to SOC 2 Trust Services Criteria, hardens with OpenTofu and writes a dated evidence folder. Tested on a simulated account.",
           "skip": "Skip to content", "tag": "P13 · SOC 2 evidence on AWS", "kick": "Technical case for CPA firms and vCISO consultancies",
           "h1": "Your client's AWS evidence, collected read-only and mapped to the Trust Services Criteria",
           "hero": "A collector that never writes, hardening as reviewable code, and an evidence folder your firm can put its name on. Built and measured on a simulated AWS account with deliberately broken settings.",
           "m": ["controls checked", "seeded failures detected", "controls passing before → after", "unintended public resources before → after"],
           "sim": "Simulated account (moto). No real AWS account was used.",
           "tiles_h": "Every control, before and after", "antes": "before", "despues": "after", "pasa": "PASS", "falla": "FAIL",
           "who_h": "Who this is for", "who": "Small CPA firms and vCISO consultancies preparing a client for a SOC 2 audit. The firm keeps the client and the audit; I do the hands-on AWS work as a subcontractor, under the firm's brand, with a read-only role the client creates. Only the CPA firm issues the SOC 2 report.",
           "sem_h": "What was seeded, and what was found", "sem_p": "The lab account “Agenda Ceiba (demo)” was seeded with 18 misconfigurations and 3 good configurations (to catch false positives). Each seeded failure lists the controls that must catch it.",
           "th": ["#", "Seeded failure", "Controls", "Detected"], "si": "yes", "no": "no", "buenas_h": "Good configurations (must not raise findings)", "sinfp": "no false positive",
           "x_h": "Explore the evidence", "x_p": "Filter by criterion and switch between before and after hardening. The numbers come from the same evidence files you can download below.",
           "x_tsc": "Trust Services Criterion", "x_todos": "All criteria", "x_fase": "Phase", "x_ok": "Controls passing", "x_pct": "Score", "x_hall": "Findings passing",
           "how_h": "How it works", "how": [
               "Seed: the simulated account starts with public buckets, no CloudTrail, no MFA, a 400-day-old key, SSH and RDP open to the Internet and an unencrypted public database.",
               f"Collect “before”: {LAB['controles_comprobados']} checks with a boto3 session that blocks any non-read call in code (Get/List/Describe only). {A['llamadas_api_lectura']} API calls, all read-only.",
               f"Harden with OpenTofu: one module (account, two regions) applied by pull request. In the lab: {LAB['iac']['recursos_en_estado']} resources in state, 2 existing resources imported instead of recreated.",
               "Operations with written approval: delete the old key, retire the over-privileged user, the user enrolls MFA, retire the unencrypted database after cutover. Root MFA stays with the account owner.",
               "Collect “after” and hand over the folder: results per control, raw API data, quarterly access review CSV for the owner to sign, a CSV to upload as evidence to Vanta or Drata, a branded report and a SHA-256 manifest."],
           "lim_h": "Limits, said plainly", "lim": [
               "Everything here ran against moto, a simulated AWS. A real account will show things the simulation can't: costs, latency, organization-level settings.",
               "Four steps the IaC does in a real account were applied with boto3 in the lab because the provider and moto don't get along (listed in the repo with the reason). The controls then checked the result the same way.",
               "Root MFA cannot be turned on by API; it stays failing until the owner does it in the console. That is why “after” is not 100%.",
               "The CSV export is a generic file to upload as evidence, not a native Vanta or Drata integration.",
               "Steampipe was not used: it has no native Windows build and its AWS plugin would need its own endpoint setup against moto. Documented in the repo."],
           "real_h": "Running it against a real account (read-only)", "real": [
               "The client deploys iac/rol-auditor/rol-auditor.yaml: a role with the AWS-managed SecurityAudit and ViewOnlyAccess policies, an ExternalId and MFA required.",
               "Run: python -m evidencias.recolector --perfil client-auditor --firma \"Firm name\" --salida out/",
               "Weekly run: docs/ci/evidencias-semanales.yml (GitHub Actions with OIDC, no long-lived keys)."],
           "dl_h": "Downloads", "dl": [("muestras/despues/informe-en.html", "Sample branded report (after)"), ("muestras/antes/informe-en.html", "Sample report (before)"),
                                     ("muestras/despues/export-plataforma.csv", "CSV for Vanta/Drata evidence upload"), ("muestras/despues/revision-accesos.csv", "Quarterly access review (CSV)"),
                                     ("muestras/despues/manifiesto.json", "SHA-256 manifest"), ("iac/rol-auditor.yaml", "Read-only auditor role (CloudFormation)")],
           "pol_h": "Policy templates (EN/ES), each linked to its controls",
           "cta_h": "For CPA firms and vCISO consultancies", "cta_p": "I work as a subcontractor at a rate agreed with the firm. I don't sell to your clients directly.",
           "cta": "How the subcontracting works", "cta2": "Book 15 minutes",
           "foot": "Jeremy López · Jeiperd Solutions · Dominican Republic (UTC-4) · Readiness work only: it does not issue SOC 2 reports"},
    "es": {"path": "/es/evidencias-soc2/", "other": "/soc2-evidence/", "ol": "English", "title": "Recolector de evidencias SOC 2 en AWS · solo lectura",
           "desc": f"Recolector de solo lectura que comprueba {LAB['controles_comprobados']} controles de AWS mapeados a los Trust Services Criteria de SOC 2, endurece con OpenTofu y genera una carpeta de evidencias fechada. Probado en una cuenta simulada.",
           "skip": "Saltar al contenido", "tag": "P13 · Evidencias SOC 2 en AWS", "kick": "Caso técnico para firmas CPA y consultoras vCISO",
           "h1": "Las evidencias de AWS de su cliente, recogidas en solo lectura y mapeadas a los Trust Services Criteria",
           "hero": "Un recolector que nunca escribe, un endurecimiento como código revisable y una carpeta de evidencias que su firma puede firmar con su marca. Construido y medido en una cuenta AWS simulada con configuraciones rotas a propósito.",
           "m": ["controles comprobados", "fallos sembrados detectados", "controles aprobados antes → después", "recursos públicos no intencionados antes → después"],
           "sim": "Cuenta simulada (moto). No se usó ninguna cuenta AWS real.",
           "tiles_h": "Cada control, antes y después", "antes": "antes", "despues": "después", "pasa": "PASA", "falla": "FALLA",
           "who_h": "Para quién es", "who": "Firmas CPA pequeñas y consultoras vCISO que preparan a un cliente para la auditoría SOC 2. La firma conserva el cliente y la auditoría; yo hago el trabajo técnico en AWS como subcontratista, con la marca de la firma y un rol de solo lectura que crea el cliente. Solo la firma CPA emite el informe SOC 2.",
           "sem_h": "Qué se sembró y qué se encontró", "sem_p": "La cuenta de laboratorio «Agenda Ceiba (demo)» se sembró con 18 configuraciones erróneas y 3 correctas (para cazar falsos positivos). Cada fallo sembrado indica qué controles deben detectarlo.",
           "th": ["#", "Fallo sembrado", "Controles", "Detectado"], "si": "sí", "no": "no", "buenas_h": "Configuraciones correctas (no deben dar hallazgos)", "sinfp": "sin falso positivo",
           "x_h": "Explore las evidencias", "x_p": "Filtre por criterio y cambie entre antes y después del endurecimiento. Las cifras salen de los mismos archivos de evidencia que puede descargar abajo.",
           "x_tsc": "Criterio (Trust Services Criteria)", "x_todos": "Todos los criterios", "x_fase": "Fase", "x_ok": "Controles aprobados", "x_pct": "Puntuación", "x_hall": "Hallazgos aprobados",
           "how_h": "Cómo funciona", "how": [
               "Siembra: la cuenta simulada empieza con buckets públicos, sin CloudTrail, sin MFA, una clave de 400 días, SSH y RDP abiertos a Internet y una base de datos pública sin cifrar.",
               f"Recolección «antes»: {LAB['controles_comprobados']} controles con una sesión boto3 que bloquea en el código cualquier llamada que no sea de lectura (solo Get/List/Describe). {A['llamadas_api_lectura']} llamadas a la API, todas de lectura.",
               f"Endurecimiento con OpenTofu: un módulo (cuenta y dos regiones) que se aplica por pull request. En el laboratorio: {LAB['iac']['recursos_en_estado']} recursos en el estado; 2 recursos existentes importados en vez de recreados.",
               "Operaciones con aprobación escrita: borrar la clave vieja, retirar el usuario con permisos totales, la usuaria registra su MFA, retirar la base sin cifrar tras el cambio. La MFA del root la activa el dueño de la cuenta.",
               "Recolección «después» y entrega de la carpeta: resultado por control, datos crudos de la API, CSV de revisión trimestral de accesos para que el dueño lo firme, un CSV para subir como evidencia a Vanta o Drata, un informe con la marca de la firma y un manifiesto SHA-256."],
           "lim_h": "Límites, dichos claro", "lim": [
               "Todo corrió contra moto, un AWS simulado. Una cuenta real mostrará cosas que la simulación no puede: costos, latencia, ajustes de la organización.",
               "Cuatro pasos que la IaC hace en una cuenta real se aplicaron en el laboratorio con boto3 porque el proveedor y moto no se entienden (listados en el repo con el motivo). Después los controles comprobaron el resultado igual que el resto.",
               "La MFA del root no se puede activar por API: sigue fallando hasta que el dueño la active en la consola. Por eso «después» no llega al 100 %.",
               "La exportación CSV es un archivo genérico para subir como evidencia, no una integración nativa con Vanta o Drata.",
               "No se usó Steampipe: no tiene versión nativa para Windows y su plugin de AWS necesitaría su propia configuración de endpoints contra moto. Queda documentado en el repo."],
           "real_h": "Cómo correrlo contra una cuenta real (solo lectura)", "real": [
               "El cliente despliega iac/rol-auditor/rol-auditor.yaml: un rol con las políticas administradas SecurityAudit y ViewOnlyAccess de AWS, ExternalId y MFA obligatoria.",
               "Se ejecuta: python -m evidencias.recolector --perfil cliente-auditor --firma \"Nombre de la firma\" --salida salida/",
               "Ejecución semanal: docs/ci/evidencias-semanales.yml (GitHub Actions con OIDC, sin claves de larga duración)."],
           "dl_h": "Descargas", "dl": [("muestras/despues/informe-es.html", "Informe de muestra con marca (después)"), ("muestras/antes/informe-es.html", "Informe de muestra (antes)"),
                                     ("muestras/despues/export-plataforma.csv", "CSV para subir como evidencia a Vanta/Drata"), ("muestras/despues/revision-accesos.csv", "Revisión trimestral de accesos (CSV)"),
                                     ("muestras/despues/manifiesto.json", "Manifiesto SHA-256"), ("iac/rol-auditor.yaml", "Rol de auditor de solo lectura (CloudFormation)")],
           "pol_h": "Plantillas de políticas (ES/EN), cada una enlazada a sus controles",
           "cta_h": "Para firmas CPA y consultoras vCISO", "cta_p": "Trabajo como subcontratista con una tarifa acordada con la firma. No le vendo directamente a sus clientes.",
           "cta": "Cómo funciona la subcontratación", "cta2": "Agendar 15 minutos",
           "foot": "Jeremy López · Jeiperd Solutions · República Dominicana (UTC-4) · Solo preparación: no emite informes SOC 2"},
}


def head(lang, t):
    return f"""<!doctype html><html lang="{lang}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{E(t["title"])}</title><meta name="description" content="{E(t["desc"])}"><link rel="canonical" href="{URL}{t["path"]}">
<link rel="alternate" hreflang="en" href="{URL}/soc2-evidence/"><link rel="alternate" hreflang="es" href="{URL}/es/evidencias-soc2/">
<meta property="og:title" content="{E(t["title"])}"><meta property="og:description" content="{E(t["desc"])}"><meta property="og:image" content="{URL}/og.png">
<meta name="theme-color" content="#14213d"><link rel="icon" href="/favicon.svg" type="image/svg+xml"><link rel="stylesheet" href="/site.css"></head>"""


def tiles(lang, t):
    out = []
    for c in LAB["por_control"]:
        a, d = c["fases"]["antes"]["estado"], c["fases"]["despues"]["estado"]
        lab = lambda e: t["pasa"] if e == "PASS" else t["falla"]  # noqa: E731
        out.append(f'<li class="tile {a.lower()}-{d.lower()}"><span class="t-tsc">{E(c["tsc"][0])}</span><span class="t-nom">{E(c["titulo"][lang])}</span>'
                   f'<span class="t-est"><span class="pt {a.lower()}">{t["antes"]}: {lab(a)}</span><span class="pt {d.lower()}">{t["despues"]}: {lab(d)}</span></span></li>')
    return f'<h2 class="tiles-h">{t["tiles_h"]}</h2><ol class="tiles">{"".join(out)}</ol>'


def page(lang):
    t, es = T[lang], lang == "es"
    m = [(f'{LAB["controles_comprobados"]}', t["m"][0]), (f'{LAB["sembrados_detectados"]}/{LAB["sembrados_total"]}', t["m"][1]),
         (f'{A["pct_controles"]}% → {D["pct_controles"]}%' if not es else f'{A["pct_controles"]} % → {D["pct_controles"]} %', t["m"][2]),
         (f'{A["recursos_publicos_no_intencionados"]} → {D["recursos_publicos_no_intencionados"]}', t["m"][3])]
    metricas = "".join(f'<div class="met"><dt>{E(b)}</dt><dd>{E(a)}</dd></div>' for a, b in m)
    filas = "".join(f'<tr><td>{s["id"]}</td><td>{E(s[lang])}</td><td><code>{"</code> <code>".join(s["controles"])}</code></td><td class="{"si" if s["detectado"] else "no"}">{t["si"] if s["detectado"] else t["no"]}</td></tr>' for s in LAB["sembrados"])
    buenas = "".join(f'<li>{b["id"]} · {E(b[lang])}: <strong>{t["sinfp"] if b["sin_falso_positivo"] else "✕"}</strong></li>' for b in LAB["buenas"])
    tsc_opts = f'<option value="todos">{t["x_todos"]}</option>' + "".join(f'<option value="{k}">{k}</option>' for k in TSC_ORDEN)
    datos = {"controles": LAB["por_control"], "textos": {"pasa": t["pasa"], "falla": t["falla"]}}
    pol = "".join(f'<li><a href="/politicas/{lang}/{f}.md">{E(n)}</a></li>' for f, n in zip(POL[lang], POL_N[lang]))
    dl = "".join(f'<li><a href="/{f}">{E(n)}</a></li>' for f, n in t["dl"])
    comps = "".join(f'<li>{c["id"]} · {E(c[lang])}</li>' for c in LAB["complementos_simulacion"])
    return head(lang, t) + f"""
<body><a class="skip" href="#main">{t["skip"]}</a>
<header class="hallmark"><div class="bar"><span class="tag">{t["tag"]}</span><a href="{t["other"]}" hreflang="{"es" if lang == "en" else "en"}" lang="{"es" if lang == "en" else "en"}">{t["ol"]}</a></div>
<div class="hero"><p class="kick">{t["kick"]}</p><h1>{E(t["h1"])}</h1><p class="lead-h">{E(t["hero"])}</p>
<dl class="metricas">{metricas}</dl><p class="sim">{E(t["sim"])}</p>{tiles(lang, t)}</div></header>
<main id="main" class="wrap">
<section aria-labelledby="h-who"><h2 id="h-who">{t["who_h"]}</h2><p class="lead">{E(t["who"])}</p><p><a class="cta" href="{N12}{"/es/preparacion-soc2/" if es else "/soc2-readiness/"}">{t["cta"]}</a></p></section>
<section aria-labelledby="h-sem"><h2 id="h-sem">{t["sem_h"]}</h2><p class="lead">{E(t["sem_p"])}</p>
<div class="tabla"><table><caption>{E(t["sem_h"])}</caption><thead><tr>{"".join(f"<th scope=col>{x}</th>" for x in t["th"])}</tr></thead><tbody>{filas}</tbody></table></div>
<h3>{t["buenas_h"]}</h3><ul>{buenas}</ul></section>
<section id="explorar" aria-labelledby="h-x"><h2 id="h-x">{t["x_h"]}</h2><p class="lead">{E(t["x_p"])}</p>
<form id="explorador" class="explorador"><div class="x-ctl"><label for="x-tsc">{t["x_tsc"]}</label><select id="x-tsc" name="tsc">{tsc_opts}</select>
<fieldset><legend>{t["x_fase"]}</legend><label class="radio"><input type="radio" name="fase" value="antes" checked> {t["antes"]}</label><label class="radio"><input type="radio" name="fase" value="despues"> {t["despues"]}</label></fieldset></div>
<div class="x-out"><dl aria-live="polite"><div><dt>{t["x_ok"]}</dt><dd id="x-ok">—</dd></div><div><dt>{t["x_pct"]}</dt><dd id="x-pct">—</dd></div><div><dt>{t["x_hall"]}</dt><dd id="x-hall">—</dd></div>
</dl><progress id="x-barra" max="100" value="0" aria-label="{t["x_pct"]}"></progress></div></form>
<ul id="x-lista" class="x-lista"></ul>
<script type="application/json" id="datos-controles">{json.dumps(datos, ensure_ascii=False).replace("</", "<\\/")}</script></section>
<section aria-labelledby="h-how"><h2 id="h-how">{t["how_h"]}</h2><ol class="pasos">{"".join(f"<li>{E(x)}</li>" for x in t["how"])}</ol></section>
<section aria-labelledby="h-lim"><h2 id="h-lim">{t["lim_h"]}</h2><ul class="lim">{"".join(f"<li>{E(x)}</li>" for x in t["lim"])}</ul><ul class="comps">{comps}</ul><p>{E(prowler_txt(lang))}</p></section>
<section aria-labelledby="h-real"><h2 id="h-real">{t["real_h"]}</h2><ol class="pasos">{"".join(f"<li>{E(x)}</li>" for x in t["real"])}</ol></section>
<section aria-labelledby="h-dl"><h2 id="h-dl">{t["dl_h"]}</h2><ul class="dl">{dl}</ul><h3>{t["pol_h"]}</h3><ul class="dl">{pol}</ul></section>
<section aria-labelledby="h-cta" class="cierre"><h2 id="h-cta">{t["cta_h"]}</h2><p class="lead">{E(t["cta_p"])}</p>
<p class="acciones"><a class="cta" href="{N12}{"/es/preparacion-soc2/" if es else "/soc2-readiness/"}">{t["cta"]}</a><a class="cta sec" href="{CAL}">{t["cta2"]}</a></p><p><a href="mailto:{MAIL}">{MAIL}</a></p></section>
</main><footer class="wrap"><p>{E(t["foot"])} · <a href="{REPO}">GitHub</a></p></footer><script src="/explorador.js"></script></body></html>"""


def main():
    if SITE.exists():
        shutil.rmtree(SITE)
    for d in ("soc2-evidence", "es/evidencias-soc2", "iac", "politicas"):
        (SITE / d).mkdir(parents=True, exist_ok=True)
    shutil.copytree(ROOT / "web" / "fonts", SITE / "fonts")
    for f in ("site.css", "explorador.js", "favicon.svg", "vercel.json"):
        shutil.copy(ROOT / "web" / f, SITE / f)
    if (ROOT / "web" / "og.png").exists():
        shutil.copy(ROOT / "web" / "og.png", SITE / "og.png")
    shutil.copytree(ROOT / "politicas", SITE / "politicas", dirs_exist_ok=True)
    shutil.copy(ROOT / "iac" / "rol-auditor" / "rol-auditor.yaml", SITE / "iac" / "rol-auditor.yaml")
    for fase in ("antes", "despues"):
        src = next((ROOT / "muestras" / "evidencias").glob(f"*-{fase}"))
        shutil.copytree(src, SITE / "muestras" / fase)
    for lang, rutas in (("en", ("", "soc2-evidence")), ("es", ("es", "es/evidencias-soc2"))):
        for r in rutas:
            (SITE / r).mkdir(parents=True, exist_ok=True)
            (SITE / r / "index.html").write_text(page(lang), encoding="utf-8")
    (SITE / "robots.txt").write_text(f"User-agent: *\nAllow: /\nSitemap: {URL}/sitemap.xml\n", encoding="utf-8")
    (SITE / "sitemap.xml").write_text('<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
                                      + "".join(f"<url><loc>{URL}{p}</loc></url>" for p in ("/soc2-evidence/", "/es/evidencias-soc2/")) + "</urlset>\n", encoding="utf-8")
    print("site/ listo:", sum(1 for _ in SITE.rglob("*") if _.is_file()), "archivos")


if __name__ == "__main__":
    main()
    import seo  # SEO: og/twitter/JSON-LD que falten (scripts/seo.py)
    print("SEO completado en", seo.completar(ROOT), "páginas")
