// Explorador de evidencias: filtra los controles por criterio TSC y por fase (antes / después del endurecimiento).
// Misma puntuación que evidencias/puntuacion.py; los tests comparan las dos con node. No envía nada a ningún servidor.
"use strict";
const PP13 = {
  pct(ok, total) {
    return total <= 0 ? 0 : Math.floor((200 * ok + total) / (2 * total));
  },
  resumir(controles, fase, tsc) {
    const sel = controles.filter((c) => tsc === "todos" || c.tsc.includes(tsc));
    const ok = sel.filter((c) => c.fases[fase].estado === "PASS").length;
    const hOk = sel.reduce((a, c) => a + c.fases[fase].hallazgos_ok, 0);
    const hTot = sel.reduce((a, c) => a + c.fases[fase].hallazgos_total, 0);
    return { ok, total: sel.length, pct: PP13.pct(ok, sel.length), hallazgos_ok: hOk, hallazgos_total: hTot, pct_hallazgos: PP13.pct(hOk, hTot) };
  },
};
if (typeof module !== "undefined") module.exports = PP13;

if (typeof document !== "undefined") {
  const f = document.getElementById("explorador");
  if (f) {
    const d = JSON.parse(document.getElementById("datos-controles").textContent);
    const lang = document.documentElement.lang === "es" ? "es" : "en";
    const lista = document.getElementById("x-lista");
    const pintar = () => {
      const fase = f.querySelector('input[name="fase"]:checked').value;
      const tsc = document.getElementById("x-tsc").value;
      const r = PP13.resumir(d.controles, fase, tsc);
      document.getElementById("x-ok").textContent = `${r.ok}/${r.total}`;
      document.getElementById("x-pct").textContent = `${r.pct} %`;
      document.getElementById("x-hall").textContent = `${r.hallazgos_ok}/${r.hallazgos_total} (${r.pct_hallazgos} %)`;
      document.getElementById("x-barra").value = r.pct;
      lista.replaceChildren();
      d.controles.filter((c) => tsc === "todos" || c.tsc.includes(tsc)).forEach((c) => {
        const ff = c.fases[fase];
        const li = document.createElement("li");
        li.className = ff.estado === "PASS" ? "ok" : "mal";
        const cab = document.createElement("span");
        cab.className = "x-cab";
        cab.textContent = `${ff.estado === "PASS" ? d.textos.pasa : d.textos.falla} · ${c.titulo[lang]}`;
        const meta = document.createElement("span");
        meta.className = "x-meta";
        meta.textContent = `${c.id} · ${c.tsc.join(", ")}`;
        li.append(cab, meta);
        if (ff.fallos.length) {
          const det = document.createElement("span");
          det.className = "x-det";
          det.textContent = (lang === "es" ? ff.fallos : ff.fallos.map((x) => x.split(": ")[0])).join(" | ");
          li.append(det);
        }
        lista.append(li);
      });
    };
    f.addEventListener("change", pintar);
    pintar();
  }
}
