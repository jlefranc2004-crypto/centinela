// Gráficos pequeños en SVG para una sola serie por día: línea (puntaje) o barras (incidentes).
// Una serie no lleva leyenda: el título la nombra. Pasa el ratón para ver el valor de cada día; debajo hay una tabla.
import { esc } from "./ui.js";

const MESES = ["ene", "feb", "mar", "abr", "may", "jun", "jul", "ago", "sep", "oct", "nov", "dic"];
const dia = s => { const [a, m, d] = String(s).split("-").map(Number); return `${d} ${MESES[m - 1] || ""}`; };
const redondo = n => { if (n <= 5) return 5; const p = Math.pow(10, Math.floor(Math.log10(n))); return Math.ceil(n / p) * p; };

// datos: [{ x: "2026-11-15", v: número o null }]; opciones: tipo "linea" | "barras", max, sufijo, alto
export function grafico(el, datos, { tipo = "linea", max = null, sufijo = "", alto = 190, nombre = "" } = {}) {
  el.classList.add("graf");
  const dibujar = () => {
    const W = Math.max(260, el.clientWidth), H = alto, izq = 34, der = 10, arr = 12, abj = 24;
    const n = datos.length, ancho = W - izq - der, altoP = H - arr - abj;
    const vals = datos.map(d => d.v).filter(v => v != null);
    const tope = max ?? redondo(Math.max(1, ...vals));
    const paso = n > 1 ? ancho / (tipo === "barras" ? n : n - 1) : ancho;
    const xDe = i => tipo === "barras" ? izq + paso * i + paso / 2 : izq + (n > 1 ? paso * i : ancho / 2);
    const yDe = v => arr + altoP - (v / tope) * altoP;
    const marcas = [0, tope / 2, tope];
    let svg = `<svg width="${W}" height="${H}" role="img" aria-label="${esc(nombre)}">`;
    for (const m of marcas) svg += `<line x1="${izq}" x2="${W - der}" y1="${yDe(m)}" y2="${yDe(m)}" class="g-reja"/><text x="${izq - 8}" y="${yDe(m) + 4}" class="g-eje" text-anchor="end">${Math.round(m)}</text>`;
    const ix = n <= 1 ? [0] : [0, Math.floor((n - 1) / 2), n - 1];
    for (const i of [...new Set(ix)]) if (datos[i]) svg += `<text x="${xDe(i)}" y="${H - 6}" class="g-eje" text-anchor="${n > 1 && i === 0 ? "start" : n > 1 && i === n - 1 ? "end" : "middle"}">${dia(datos[i].x)}</text>`;
    if (tipo === "barras") {
      const bw = Math.max(3, Math.min(28, paso - 2));            // 2 px de aire entre barras
      datos.forEach((d, i) => {
        if (d.v == null || d.v <= 0) return;
        const x = xDe(i) - bw / 2, y = yDe(d.v), h = arr + altoP - y, r = Math.min(4, bw / 2, h);
        // Esquinas redondeadas solo arriba; la base queda plana sobre el eje
        svg += `<path class="g-barra" d="M${x},${arr + altoP} V${y + r} Q${x},${y} ${x + r},${y} H${x + bw - r} Q${x + bw},${y} ${x + bw},${y + r} V${arr + altoP} Z"/>`;
      });
    } else {
      let tramo = "";
      datos.forEach((d, i) => { if (d.v == null) { tramo += " "; return; } tramo += `${/\d$/.test(tramo) ? " L" : " M"}${xDe(i)},${yDe(d.v)}`; });
      svg += `<path class="g-linea" d="${tramo.trim()}"/>`;
      datos.forEach((d, i) => { const solo = datos[i - 1]?.v == null && datos[i + 1]?.v == null;   // un día suelto, sin vecinos: se marca para que se vea
        if (d.v != null && (n <= 14 || i === n - 1 || solo)) svg += `<circle class="g-punto" cx="${xDe(i)}" cy="${yDe(d.v)}" r="4"/>`; });
    }
    svg += `<line class="g-guia" y1="${arr}" y2="${arr + altoP}" x1="-10" x2="-10"/></svg><div class="g-tip" hidden></div>`;
    el.innerHTML = svg;
    const s = el.querySelector("svg"), guia = s.querySelector(".g-guia"), tip = el.querySelector(".g-tip");
    s.onmousemove = e => {
      const r = s.getBoundingClientRect(), mx = e.clientX - r.left;
      let i = 0, mejor = Infinity; datos.forEach((_, k) => { const dd = Math.abs(xDe(k) - mx); if (dd < mejor) { mejor = dd; i = k; } });
      const d = datos[i]; if (!d) return;
      guia.setAttribute("x1", xDe(i)); guia.setAttribute("x2", xDe(i));
      tip.hidden = false;
      tip.innerHTML = `<span class="muted">${dia(d.x)}</span> <b>${d.v == null ? "sin dato" : d.v + sufijo}</b>`;
      tip.style.left = Math.min(W - tip.offsetWidth - 4, Math.max(4, xDe(i) - tip.offsetWidth / 2)) + "px";
      tip.style.top = (d.v == null ? arr : Math.max(0, yDe(d.v) - 34)) + "px";
    };
    s.onmouseleave = () => { tip.hidden = true; guia.setAttribute("x1", -10); guia.setAttribute("x2", -10); };
  };
  dibujar();
  if (!el._obs) { el._obs = new ResizeObserver(() => { if (el.isConnected) dibujar(); }); el._obs.observe(el); }
}

// Tabla con los mismos datos (para lectores de pantalla y para quien prefiera números)
export const tablaDatos = (datos, columna, sufijo = "") => `<details class="g-tabla"><summary>Ver como tabla</summary><table class="dt"><thead><tr><th>Día</th><th class="num">${esc(columna)}</th></tr></thead><tbody>
  ${datos.slice().reverse().map(d => `<tr><td>${dia(d.x)}</td><td class="num">${d.v == null ? "—" : d.v + sufijo}</td></tr>`).join("")}</tbody></table></details>`;

// Los últimos «dias» días, con hueco donde no hubo dato
export function ultimosDias(historial, campo, dias = 30) {
  const porFecha = new Map(historial.map(h => [h.fecha, h[campo]]));
  const out = [];
  for (let i = dias - 1; i >= 0; i--) {
    const f = new Date(Date.now() - i * 86400000), k = `${f.getFullYear()}-${String(f.getMonth() + 1).padStart(2, "0")}-${String(f.getDate()).padStart(2, "0")}`;
    out.push({ x: k, v: porFecha.has(k) && porFecha.get(k) != null ? Number(porFecha.get(k)) : null });
  }
  return out;
}
