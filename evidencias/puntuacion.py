"""Puntuación de controles. La MISMA lógica está en web/explorador.js; tests/ compara las dos con node."""
from __future__ import annotations


def pct(ok: int, total: int) -> int:
    """Porcentaje entero redondeado hacia arriba en .5, solo con enteros (igual en JS y Python)."""
    return 0 if total <= 0 else (200 * ok + total) // (2 * total)


def resumir(controles: list[dict], fase: str, tsc: str = "todos") -> dict:
    """controles: [{id, tsc: [...], fases: {antes: {estado, hallazgos_ok, hallazgos_total}, despues: {...}}}]."""
    sel = [c for c in controles if tsc == "todos" or tsc in c["tsc"]]
    ok = sum(1 for c in sel if c["fases"][fase]["estado"] == "PASS")
    h_ok = sum(c["fases"][fase]["hallazgos_ok"] for c in sel)
    h_tot = sum(c["fases"][fase]["hallazgos_total"] for c in sel)
    return {"ok": ok, "total": len(sel), "pct": pct(ok, len(sel)), "hallazgos_ok": h_ok, "hallazgos_total": h_tot, "pct_hallazgos": pct(h_ok, h_tot)}
