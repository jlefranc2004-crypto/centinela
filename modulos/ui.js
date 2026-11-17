// Piezas de interfaz compartidas por todos los módulos de análisis.

export const SEV = { critica: "Crítica", alta: "Alta", media: "Media", baja: "Baja" };
const ORDER = { critica: 0, alta: 1, media: 2, baja: 3 };

export const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

export function sortFindings(list) {
  return [...list].sort((a, b) => ORDER[a.sev] - ORDER[b.sev]);
}

// Hallazgo: { sev, t (título), d (qué pasa), f (cómo arreglarlo), r (referencia) }
// Encabezado de sección: título, contador y nota a la derecha
export const secHead = (title, count = null, right = "") =>
  `<div class="sh"><h2>${esc(title)}</h2>${count != null ? `<span class="cnt">${count}</span>` : ""}${right ? `<span class="r">${esc(right)}</span>` : ""}</div>`;

const ICO_FIX = '<svg class="i" viewBox="0 0 24 24"><path d="M14.5 6.5a4 4 0 0 0-5.3 5.3L4 17l3 3 5.2-5.2a4 4 0 0 0 5.3-5.3l-2.6 2.6-2.4-.6-.6-2.4z"/></svg>';

// Tarjeta de hallazgo: gravedad y referencia arriba, título, qué pasa y cómo arreglarlo
export function findingsHTML(list, empty = "No se encontraron problemas.", title = "Hallazgos detectados") {
  if (!list.length) return `<div class="box ok">${esc(empty)}</div>`;
  return (title ? secHead(title, list.length, "Ordenado por gravedad") : "") + sortFindings(list).map(x => `<div class="finding ${x.sev}"><div class="hd"><span class="sev ${x.sev}">${SEV[x.sev]}</span>${x.r ? `<span class="meta">${esc(x.r)}</span>` : ""}</div>
    <h3>${esc(x.t)}</h3><p>${esc(x.d)}</p>${x.f ? `<p class="fix"><b class="bh">${ICO_FIX}¿Cómo arreglarlo?</b>${esc(x.f)}</p>` : ""}</div>`).join("");
}

export function tally(list) {
  return list.reduce((a, f) => (a[f.sev] = (a[f.sev] || 0) + 1, a), {});
}

const SEV_COLOR = { critica: "var(--fallo)", alta: "var(--prog)", media: "var(--rev)", baja: "var(--acento)" };

// Resumen de la columna derecha: barras por gravedad y total
export function summaryHTML(title, sub, list, extra = "") {
  const t = tally(list), max = Math.max(1, ...Object.values(t));
  return `<h3>${esc(title)}</h3><div class="muted">${esc(sub)}</div>
    <div class="sevbars">${Object.keys(SEV).map(s => `<div class="sb${t[s] ? "" : " cero"}"><div class="sbh"><span><i style="background:${SEV_COLOR[s]}"></i>${SEV[s]}</span><span>${t[s] || 0}</span></div><div class="sbt"><span style="width:${((t[s] || 0) / max) * 100}%;background:${SEV_COLOR[s]}"></span></div></div>`).join("")}</div>
    <div class="tot"><span>Total de hallazgos</span><b>${list.length}</b></div>${extra}`;
}

// Zona para soltar o elegir un archivo. onFile recibe el File.
export function dropzone(el, { accept = "", text = "Suelta aquí un archivo o haz clic para elegirlo", sub = "" }, onFile) {
  el.classList.add("drop", "zone", "big");
  el.tabIndex = 0;
  el.innerHTML = `<span class="ico"><svg class="i" viewBox="0 0 24 24"><path d="M12 16V4M7 9l5-5 5 5"/><path d="M4 16v3a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1v-3"/></svg></span>
    <span class="dt1">${esc(text)}</span>${sub ? `<span class="muted">${esc(sub)}</span>` : ""}<span class="pill">Elegir archivo</span><input type="file" accept="${esc(accept)}" hidden>`;
  const input = el.querySelector("input");
  const pick = () => input.click();
  el.onclick = pick;
  el.onkeydown = e => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); pick(); } };
  input.onchange = () => input.files[0] && onFile(input.files[0]);
  el.ondragover = e => { e.preventDefault(); el.classList.add("over"); };
  el.ondragleave = () => el.classList.remove("over");
  el.ondrop = e => { e.preventDefault(); el.classList.remove("over"); const f = e.dataTransfer.files[0]; if (f) onFile(f); };
}

// Carga un script de una CDN una sola vez.
const loaded = {};
export function loadScript(src) {
  return loaded[src] ??= new Promise((ok, fail) => {
    const s = document.createElement("script"); s.src = src; s.onload = ok; s.onerror = () => fail(new Error("No se pudo cargar " + src));
    document.head.appendChild(s);
  });
}

export const fmtDate = iso => iso ? new Date(iso).toLocaleString("es-PA", { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit", hour12: false }) : "Sin fecha";
export const fmtSize = n => n > 1048576 ? (n / 1048576).toFixed(1) + " MB" : n > 1024 ? Math.round(n / 1024) + " KB" : n + " B";

// Tareas largas del servidor (/api/tarea): se empiezan por POST y se consulta cada segundo hasta que terminan.
export async function pedirTarea(nombre, empezar = false) {
  const r = await fetch(`/api/tarea?nombre=${encodeURIComponent(nombre)}${empezar ? "&empezar=1" : ""}`, { method: empezar ? "POST" : "GET", headers: { "X-Centinela": "1" }, cache: "no-store" });
  if (!r.ok) throw new Error("HTTP " + r.status);
  return r.json();
}
export async function esperarTarea(nombre, empezar, alAvanzar, sigue = () => true) {
  let t = await pedirTarea(nombre, empezar);
  const t0 = Date.now();
  while (t.estado === "trabajando" && sigue()) {
    alAvanzar?.(Math.round((Date.now() - t0) / 1000));
    await new Promise(ok => setTimeout(ok, 1000));
    t = await pedirTarea(nombre, false);
  }
  return t;
}
// Herramientas del servidor (POST /api/h?n=nombre con JSON)
export async function herramienta(n, datos = {}) {
  const r = await fetch(`/api/h?n=${encodeURIComponent(n)}`, { method: "POST", headers: { "X-Centinela": "1", "Content-Type": "application/json" }, body: JSON.stringify(datos) });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(j.mensaje || "HTTP " + r.status);
  return j;
}
// Empieza una tarea con dato y espera el resultado
export async function tareaCon(nombre, arg, alAvanzar, sigue = () => true) {
  const r = await fetch(`/api/tarea?nombre=${nombre}&empezar=1${arg ? "&arg=" + encodeURIComponent(arg) : ""}`, { method: "POST", headers: { "X-Centinela": "1" } });
  if (r.status === 400) throw new Error("dato no válido");
  if (!r.ok) throw new Error("HTTP " + r.status);
  let t = await r.json();
  if (t.estado === "trabajando") t = await esperarTarea(nombre, false, alAvanzar, sigue);
  if (t.estado === "error") throw new Error(t.mensaje);
  return t;
}
export const b64 = o => btoa(String.fromCharCode(...new TextEncoder().encode(JSON.stringify(o))));
export const lista = x => x == null ? [] : Array.isArray(x) ? x : [x];
export const kpi = (k, v, s = "", tono = "", extra = {}) => ({ k, v, s, tono, ...extra });
// Tabla simple: columnas [titulo, fn(fila) -> html, clase]
export const tabla = (cols, filas) => `<div class="tbox"><div class="tscroll"><table class="dt"><thead><tr>${cols.map(c => `<th class="${c[2] || ""}">${esc(c[0])}</th>`).join("")}</tr></thead><tbody>${filas.map(f => `<tr>${cols.map(c => `<td class="${c[2] || ""}">${c[1](f)}</td>`).join("")}</tr>`).join("")}</tbody></table></div></div>`;
export const haceRato = iso => {
  if (!iso) return "";
  const s = Math.round((Date.now() - new Date(iso)) / 1000);
  return s < 60 ? "hace un momento" : s < 3600 ? `hace ${Math.round(s / 60)} min` : fmtDate(iso);
};
