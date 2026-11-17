// Procesos y conexiones en vivo: qué corre en este PC, desde dónde, si está firmado y con quién habla.
// Marca lo sospechoso y permite cerrar un programa (con confirmación). Los datos los lee el servidor en otro hilo.
import { esc, fmtDate, SEV, pedirTarea, esperarTarea, haceRato } from "./ui.js";

const ORDEN = { critica: 0, alta: 1, media: 2, baja: 3, "": 4 };
const FIRMA = {
  Valid: ["Firmado", "st-ok"], Paquete: ["Store", "st-ok"], NotSigned: ["Sin firma", "st-review"],
  HashMismatch: ["Firma alterada", "st-fail"], NotTrusted: ["Firma no confiable", "st-fail"], UnknownError: ["Firma inválida", "st-review"], Desconocida: ["Sin datos", "st-closed"],
};
const arr = x => x == null ? [] : Array.isArray(x) ? x : [x];
const mb = n => n >= 1024 ? (n / 1024).toFixed(1) + " GB" : n + " MB";

export async function render(ctx) {
  ctx.root.innerHTML = `
    <div class="pcard"><div class="toolbar" style="margin:0;gap:12px 18px">
      <button class="btn primary" id="leer">Actualizar</button>
      <input class="field" id="buscar" type="search" placeholder="Buscar por nombre, ruta, empresa o IP" aria-label="Buscar procesos" style="max-width:340px;min-width:240px">
      <div class="sel" id="filtro"></div>
      <span style="flex:1"></span>
      <label class="switch"><input type="checkbox" id="auto"><span></span>Cada 15 s</label>
    </div>
    <p class="muted" id="st" style="margin:12px 0 0;font:12.5px var(--mono)">Leyendo los procesos…</p></div>
    <div id="tabla"></div>`;
  const $ = s => ctx.root.querySelector(s);
  let datos = null, filtro = "atencion", abierto = null, huellas = {}, leyendo = false;
  const vivo = () => document.body.contains(ctx.root);

  async function leer(empezar = true) {
    if (leyendo) return;
    leyendo = true; $("#leer").disabled = true;
    try {
      const t = await esperarTarea("procesos", empezar, s => $("#st").textContent = `Leyendo procesos y revisando firmas… ${s} s${s > 4 ? " (la primera vez tarda más)" : ""}`, vivo);
      if (t.estado === "error" && !t.datos) throw new Error(t.mensaje);
      if (t.datos) { datos = t.datos; pintar(); }
    } catch (e) { $("#tabla").innerHTML = `<div class="box bad">No se pudieron leer los procesos: ${esc(e.message)}. Abre Centinela con <code>iniciar.cmd</code>.</div>`; }
    leyendo = false; if (vivo()) $("#leer").disabled = false;
  }

  const sospechosos = () => arr(datos.procesos).filter(p => p.riesgo);
  const conRed = () => arr(datos.procesos).filter(p => arr(p.conexiones).length || arr(p.escucha).length);
  function lista() {
    const q = $("#buscar").value.trim().toLowerCase();
    let l = filtro === "atencion" ? arr(datos.procesos).filter(p => p.riesgo || p.internet) : filtro === "red" ? conRed() : arr(datos.procesos);
    if (q) l = arr(datos.procesos).filter(p => [p.nombre, p.ruta, p.empresa, p.descripcion, p.firmante, String(p.pid), ...arr(p.conexiones).map(c => c.ip)].some(x => String(x || "").toLowerCase().includes(q)));
    return l.slice().sort((a, b) => ORDEN[a.riesgo || ""] - ORDEN[b.riesgo || ""] || b.internet - a.internet || arr(b.conexiones).length - arr(a.conexiones).length || b.memoria - a.memoria);
  }

  function filaDetalle(p) {
    const cons = arr(p.conexiones), h = huellas[p.pid];
    return `<tr class="det"><td colspan="6"><div class="pdet">
      ${arr(p.motivos).length ? `<div>${arr(p.motivos).map(m => `<p style="margin:0 0 4px"><span class="sev ${m.g}">${SEV[m.g]}</span> ${esc(m.t)}</p>`).join("")}</div>` : ""}
      <dl>
        <dt>Ruta</dt><dd class="mono">${p.ruta ? esc(p.ruta) : '<span class="muted">No se puede leer: es del sistema o de otro usuario. Abre Centinela como administrador para verla.</span>'}</dd>
        ${p.comando ? `<dt>Comando</dt><dd class="mono">${esc(p.comando)}</dd>` : ""}
        ${p.firmante || p.empresa ? `<dt>Firma</dt><dd>${esc(p.firmante || "—")}${p.empresa && p.empresa !== p.firmante ? ` · empresa: ${esc(p.empresa)}` : ""}</dd>` : ""}
        <dt>Lo abrió</dt><dd>${esc(p.padre || "—")}</dd>
        <dt>Desde</dt><dd>${p.inicio ? fmtDate(p.inicio) : "—"} · CPU ${p.cpu} s · ${mb(p.memoria)}</dd>
        ${arr(p.escucha).length ? `<dt>Escucha en</dt><dd class="mono">${arr(p.escucha).join(", ")}</dd>` : ""}
      </dl>
      ${cons.length ? `<table class="dt mini"><thead><tr><th>Remoto</th><th>Puerto</th><th>Estado</th><th>Dónde</th></tr></thead><tbody>
        ${cons.slice(0, 20).map(c => `<tr><td class="m">${esc(c.ip)}</td><td class="m">${c.puerto}</td><td>${esc(c.estado)}</td><td>${c.internet ? '<span class="st st-timer">Internet</span>' : '<span class="st">Red local</span>'}</td></tr>`).join("")}
      </tbody></table>${cons.length > 20 ? `<p class="muted" style="font-size:12px">…y ${cons.length - 20} más.</p>` : ""}` : ""}
      <div class="toolbar" style="margin:12px 0 0">
        ${p.ruta ? (h?.sha256 ? `<span class="mono" style="font-size:12px;word-break:break-all">SHA-256 ${esc(h.sha256)}</span> <a class="btn" href="https://www.virustotal.com/gui/file/${esc(h.sha256)}" target="_blank" rel="noopener noreferrer">Buscar en VirusTotal</a>`
          : `<button class="btn" data-huella="${p.pid}">${h?.mensaje ? esc(h.mensaje) : "Calcular huella del archivo"}</button>`) : ""}
        <span style="flex:1"></span>
        ${p.vital ? `<span class="muted" style="font-size:12.5px">Proceso vital de Windows: no se puede cerrar.</span>` : `<button class="btn danger" data-cerrar="${p.pid}">Cerrar programa</button>`}
      </div></div></td></tr>`;
  }

  function pintar() {
    const l = lista(), MAX = 160;
    const nAt = arr(datos.procesos).filter(p => p.riesgo || p.internet).length;
    $("#filtro").innerHTML = [["atencion", "Para revisar", nAt], ["red", "Con red", conRed().length], ["todos", "Todos", arr(datos.procesos).length]]
      .map(([k, t, n]) => `<button data-f="${k}" class="${filtro === k ? "on" : ""}" aria-pressed="${filtro === k}">${t}<small>${n}</small></button>`).join("");
    $("#st").textContent = `Leído ${haceRato(datos.hora)} · ${arr(datos.procesos).length} procesos · ${datos.conexiones} conexiones abiertas${datos.admin ? "" : " · sin administrador solo se ven las rutas de tus programas"}`;
    $("#tabla").innerHTML = l.length ? `<div class="tbox"><div class="tscroll"><table class="dt procs"><thead><tr><th>Proceso</th><th>Firma</th><th>Red</th><th class="num">Memoria</th><th>Riesgo</th><th class="num">PID</th></tr></thead><tbody>
      ${l.slice(0, MAX).map(p => {
        const [ft, fc] = FIRMA[p.firma] || (p.firma ? [p.firma, "st-review"] : ["Sistema", "st-closed"]);
        const cons = arr(p.conexiones).length, esc_ = arr(p.escucha);
        return `<tr class="fila${abierto === p.pid ? " abierta" : ""}" data-pid="${p.pid}" tabindex="0" aria-expanded="${abierto === p.pid}">
          <td><b>${esc(p.nombre)}</b><div class="muted ruta">${esc(p.descripcion && p.descripcion.toLowerCase() !== p.nombre.toLowerCase().replace(/\.exe$/, "") ? p.descripcion : p.ruta || "")}</div></td>
          <td><span class="st ${fc}" title="${esc(p.firmante || "")}">${ft}</span></td>
          <td class="m" style="white-space:nowrap">${cons || esc_.length ? [cons ? `${cons} ${cons === 1 ? "conexión" : "conexiones"}` : "", p.internet ? `<span style="color:var(--pill-info)">${p.internet} a Internet</span>` : "", esc_.length ? `escucha ${esc_.slice(0, 3).join(", ")}${esc_.length > 3 ? "…" : ""}` : ""].filter(Boolean).join("<br>") : '<span class="muted">—</span>'}</td>
          <td class="num">${mb(p.memoria)}</td>
          <td>${p.riesgo ? `<span class="sev ${p.riesgo}">${SEV[p.riesgo]}</span>` : ""}</td>
          <td class="num muted">${p.pid}</td></tr>${abierto === p.pid ? filaDetalle(p) : ""}`;
      }).join("")}</tbody></table></div></div>
      ${l.length > MAX ? `<p class="muted" style="margin-top:10px;font-size:12.5px">Se muestran ${MAX} de ${l.length}. Usa la búsqueda para encontrar el resto.</p>` : ""}`
      : `<div class="box ok">${filtro === "atencion" ? "Nada para revisar: ningún proceso sospechoso ni conexiones a Internet de programas sin firma." : "No hay procesos que coincidan."}</div>`;
    enlazar(); informar();
  }

  function enlazar() {
    $("#filtro").querySelectorAll("button").forEach(b => b.onclick = () => { filtro = b.dataset.f; pintar(); });
    ctx.root.querySelectorAll("tr.fila").forEach(tr => {
      const alternar = () => { const id = +tr.dataset.pid; abierto = abierto === id ? null : id; pintar(); };
      tr.onclick = alternar;
      tr.onkeydown = e => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); alternar(); } };
    });
    ctx.root.querySelectorAll("[data-huella]").forEach(b => b.onclick = async e => {
      e.stopPropagation(); b.disabled = true; b.textContent = "Calculando…";
      try { const r = await fetch("/api/procesos/huella?pid=" + b.dataset.huella, { headers: { "X-Centinela": "1" } }); huellas[b.dataset.huella] = await r.json(); }
      catch { huellas[b.dataset.huella] = { mensaje: "No se pudo calcular" }; }
      pintar();
    });
    ctx.root.querySelectorAll("[data-cerrar]").forEach(b => b.onclick = async e => {
      e.stopPropagation();
      const p = arr(datos.procesos).find(x => x.pid === +b.dataset.cerrar);
      if (!p || !(await ctx.confirmar(`¿Cerrar ${p.nombre}?`, `Se cerrará a la fuerza (PID ${p.pid}) sin guardar lo que tenga abierto. Si es un programa que necesitas, podrás volver a abrirlo.`, "Cerrar"))) return;
      b.disabled = true;
      try {
        const r = await fetch("/api/procesos/cerrar?pid=" + p.pid, { method: "POST", headers: { "X-Centinela": "1" } }).then(r => r.json());
        ctx.log(r.ok ? "⚡" : "⚠️", esc(r.mensaje));
        if (r.ok) { abierto = null; leer(); }
        else b.disabled = false;
      } catch { ctx.log("⚠️", "No se pudo enviar la orden de cerrar."); b.disabled = false; }
    });
  }

  function informar() {
    const sos = sospechosos(), procs = arr(datos.procesos);
    const sinFirma = procs.filter(p => p.firma && !["Valid", "Paquete"].includes(p.firma));
    const inet = procs.reduce((n, p) => n + (p.internet || 0), 0);
    const top = sos.slice().sort((a, b) => ORDEN[a.riesgo] - ORDEN[b.riesgo])[0];
    ctx.done(sos.map(p => ({ sev: p.riesgo, t: `${p.nombre} (PID ${p.pid})`, d: arr(p.motivos).map(m => m.t).join(". ") + ".", f: "Ábrelo en la tabla para ver su ruta, firma y conexiones. Si no lo reconoces, ciérralo y analiza el archivo.", r: p.ruta || "Proceso" })), {
      title: "Procesos sospechosos", sub: `${procs.length} procesos · ${haceRato(datos.hora)}`,
      kpis: [
        { k: "Sospechosos", v: sos.length, lead: true, tono: sos.some(p => ORDEN[p.riesgo] <= 1) ? "bad" : sos.length ? "warn" : "", s: sos.length ? `${sos.filter(p => ORDEN[p.riesgo] <= 1).length} graves` : "Ninguno", sTono: sos.length ? "" : "ok" },
        { k: "Procesos", v: procs.length, s: `${procs.filter(p => p.ruta).length} con ruta visible` },
        { k: "Con red", v: conRed().length, s: `${datos.conexiones} conexiones abiertas` },
        { k: "Hacia Internet", v: inet, s: "conexiones a IPs públicas" },
        { k: "Sin firma", v: sinFirma.length, tono: sinFirma.length ? "warn" : "", s: sinFirma.length ? sinFirma.slice(0, 2).map(p => p.nombre).join(", ") : "todos firmados", sTono: sinFirma.length ? "" : "ok" },
      ],
      finding: top ? `<b>${sos.length} ${sos.length === 1 ? "proceso para revisar" : "procesos para revisar"}</b>. El más importante: <b>${esc(top.nombre)}</b>: ${esc(arr(top.motivos)[0]?.t || "")}.`
        : `Ningún proceso sospechoso entre <b>${procs.length}</b>. ${inet} ${inet === 1 ? "conexión va" : "conexiones van"} a Internet.`,
      extra: `<div class="asec"><span class="at">Qué se marca</span><p class="muted" style="margin:0;font-size:12.5px;line-height:1.6">Programas que imitan nombres de Windows, que corren desde Temp o Descargas, documentos de Office que lanzan PowerShell, comandos con código escondido, conexiones a puertos de troyanos y programas sin firma que usan la red.</p></div>`,
    });
  }

  $("#leer").onclick = () => leer(true);
  let espera; $("#buscar").oninput = () => { clearTimeout(espera); espera = setTimeout(() => { if (datos) pintar(); }, 150); };
  const reloj = setInterval(() => { if (!vivo()) return clearInterval(reloj); if ($("#auto").checked && !leyendo) leer(true); }, 15000);
  // Muestra lo último que se leyó (si hay) mientras se vuelve a leer
  try { const t = await pedirTarea("procesos"); if (t.datos) { datos = t.datos; pintar(); } } catch { }
  await leer(true);
}
