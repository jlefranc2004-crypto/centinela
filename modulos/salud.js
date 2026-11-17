// Chequeo de Windows: protección, equipo, cuentas, actualizaciones, red y copias de seguridad, con un puntaje.
// También busca programas con versión nueva (winget). Las revisiones largas corren en el servidor en otro hilo (/api/tarea).
import { esc, secHead, pedirTarea, esperarTarea, haceRato as hace } from "./ui.js";

const ESTADO = { mal: ["Problema", "st-fail"], aviso: ["Revisar", "st-review"], ok: ["Bien", "st-ok"], nose: ["Sin datos", "st-closed"] };
const ORDEN = { mal: 0, aviso: 1, nose: 2, ok: 3 };
const GRUPOS = ["Protección", "Equipo", "Cuentas", "Actualizaciones", "Red", "Copias de seguridad"];
// Programas que suelen recibir parches de seguridad: conviene actualizarlos primero
const IMPORTANTE = /chrome|firefox|edge|brave|opera|vivaldi|java|jre|jdk|adobe|acrobat|reader|7-zip|winrar|vlc|zoom|teams|node|python|git\b|openssl|\.net|visual c\+\+|putty|filezilla|notepad\+\+|thunderbird|whatsapp|telegram|discord|steam|onedrive|office/i;
const arr = x => x == null ? [] : Array.isArray(x) ? x : [x];

export async function render(ctx) {
  ctx.root.innerHTML = `
    <div class="pcard"><div class="toolbar" style="margin:0">
      <button class="btn primary" id="revisar">Revisar ahora</button>
      <span class="muted" id="st" style="font-family:var(--mono);font-size:12.5px">Lee la configuración de Windows. No cambia nada.</span>
    </div></div>
    <div id="res"></div>
    <div class="pcard" id="prog" style="margin-top:16px"></div>`;
  const $ = s => ctx.root.querySelector(s);
  let salud = null, programas = null, buscando = false;

  const pedir = pedirTarea;
  const esperar = (nombre, empezar, alAvanzar) => esperarTarea(nombre, empezar, alAvanzar, () => document.body.contains(ctx.root));

  // ---------- Chequeo ----------
  async function revisar(forzar) {
    const b = $("#revisar");
    b.disabled = true; b.textContent = "Revisando…";
    try {
      let t = await pedir("salud", false);
      if (forzar || t.estado === "nunca" || !t.datos) t = await esperar("salud", true, s => $("#st").textContent = `Revisando Windows… ${s} s`);
      else if (t.estado === "trabajando") t = await esperar("salud", false);
      if (t.estado === "error" && !t.datos) throw new Error(t.mensaje);
      salud = t.datos;
      $("#st").textContent = `Revisado ${hace(t.hora)} · ${salud.windows} · ${salud.admin ? "con permisos de administrador" : "sin permisos de administrador"}`;
      if (forzar) ctx.log("🛡️", `Chequeo de Windows: puntaje ${salud.puntaje}/100.`);
      pintar();
    } catch (e) {
      $("#res").innerHTML = `<div class="box bad">No se pudo hacer el chequeo: ${esc(e.message)}. Abre Centinela con <code>iniciar.cmd</code> para que el servidor local pueda leer Windows.</div>`;
      $("#st").textContent = "";
    }
    b.disabled = false; b.textContent = "Revisar de nuevo";
  }

  function pintar() {
    const ch = arr(salud.chequeos);
    $("#res").innerHTML = GRUPOS.filter(g => ch.some(c => c.grupo === g)).map(g => {
      const lista = ch.filter(c => c.grupo === g).sort((a, b) => ORDEN[a.estado] - ORDEN[b.estado]);
      const malos = lista.filter(c => c.estado === "mal" || c.estado === "aviso").length;
      return `<section style="margin-bottom:18px">${secHead(g, null, malos ? `${malos} para revisar` : "Todo bien")}
        <div class="tbox"><div class="tscroll"><table class="dt filas"><tbody>
        ${lista.map(c => { const [t, cl] = ESTADO[c.estado] || ESTADO.nose; const fijo = c.estado === "mal" || c.estado === "aviso"; return `<tr>
          <td style="width:104px"><span class="st ${cl}">${t}</span></td>
          <td><b>${esc(c.nombre)}</b><div class="muted" style="font-size:12.5px;margin-top:2px;max-width:78ch">${esc(c.detalle)}</div>
            ${fijo && c.arreglo ? `<div style="font-size:12.5px;margin-top:6px;color:var(--text)"><span class="muted">Qué hacer:</span> ${esc(c.arreglo)}</div>` : ""}
            ${fijo && c.comando ? `<code class="cmd">${esc(c.comando)}</code>` : ""}</td>
          <td class="m" style="text-align:right;white-space:nowrap">${esc(c.valor)}</td></tr>`; }).join("")}
        </tbody></table></div></div></section>`;
    }).join("");
    informar();
  }

  // ---------- Programas desactualizados ----------
  function pintarProgramas() {
    const el = $("#prog");
    const p = programas?.datos;
    const lista = arr(p?.programas).slice().sort((a, b) => (IMPORTANTE.test(b.nombre + b.id) - IMPORTANTE.test(a.nombre + a.id)) || a.nombre.localeCompare(b.nombre));
    const imp = lista.filter(x => IMPORTANTE.test(x.nombre + x.id)).length;
    el.innerHTML = `
      <div class="modo"><h2>Programas con actualización pendiente</h2>
        <button class="btn" id="buscarProg" ${buscando ? "disabled" : ""}>${buscando ? "Buscando…" : programas?.datos ? "Buscar de nuevo" : "Buscar programas"}</button></div>
      <p class="modo-p">Los programas viejos son la puerta de entrada más común después del correo. Centinela pregunta a winget, el gestor de paquetes de Windows, y no instala nada por su cuenta.${programas?.hora ? ` Última búsqueda ${hace(programas.hora)}.` : ""}</p>
      ${p && !p.disponible ? `<div class="box" style="margin:14px 0 0">${esc(p.mensaje)}</div>` : ""}
      ${p && p.disponible && p.mensaje ? `<div class="box bad" style="margin:14px 0 0">${esc(p.mensaje)}</div>` : ""}
      ${p && p.disponible && !p.mensaje ? (lista.length ? `
        <div class="tbox" style="margin-top:14px"><div class="tscroll"><table class="dt"><thead><tr><th>Programa</th><th>Instalada</th><th>Nueva</th><th>Para actualizar</th></tr></thead><tbody>
        ${lista.map(x => `<tr><td><b>${esc(x.nombre)}</b>${IMPORTANTE.test(x.nombre + x.id) ? ` <span class="st st-review" style="margin-left:6px">Importante</span>` : ""}</td><td class="m">${esc(x.version)}</td><td class="m" style="color:var(--pill-ok)">${esc(x.nueva)}</td>
          <td><button class="btn" data-copiar="winget upgrade --id ${esc(x.id)} -e" title="Copia el comando para pegarlo en una terminal">Copiar comando</button></td></tr>`).join("")}
        </tbody></table></div></div>
        <p class="muted" style="margin:10px 0 0;font-size:12.5px">${lista.length} ${lista.length === 1 ? "programa" : "programas"}${imp ? `, ${imp} ${imp === 1 ? "importante" : "importantes"} (navegadores, lectores de PDF, compresores, entornos de ejecución)` : ""}. Para actualizar todo de una vez: <code>winget upgrade --all</code></p>`
        : `<div class="box ok" style="margin:14px 0 0">Todos los programas que conoce winget están al día.</div>`) : ""}`;
    $("#buscarProg").onclick = buscarProgramas;
    el.querySelectorAll("[data-copiar]").forEach(b => b.onclick = async () => {
      try { await navigator.clipboard.writeText(b.dataset.copiar); b.textContent = "Copiado"; setTimeout(() => b.textContent = "Copiar comando", 1600); }
      catch { ctx.log("⚠️", "No se pudo copiar. El comando es: " + esc(b.dataset.copiar)); }
    });
  }
  async function buscarProgramas() {
    buscando = true; pintarProgramas();
    try {
      programas = await esperar("programas", true, s => { const b = $("#buscarProg"); if (b) b.textContent = `Buscando… ${s} s`; });
      const n = arr(programas.datos?.programas).length;
      ctx.log(n ? "⚠️" : "✅", n ? `${n} programas tienen una versión nueva.` : "Todos los programas están al día.");
    } catch (e) { programas = { datos: { disponible: true, programas: [], mensaje: "No se pudo buscar: " + e.message } }; }
    buscando = false; pintarProgramas();
    if (salud) informar();
  }

  // ---------- Resumen ----------
  function informar() {
    const ch = arr(salud.chequeos);
    const n = e => ch.filter(c => c.estado === e).length;
    const copia = ch.find(c => c.id === "copia");
    const progs = arr(programas?.datos?.programas);
    const sev = c => c.estado === "mal" ? (c.peso >= 4 ? "critica" : "alta") : (c.peso >= 3 ? "media" : "baja");
    const hall = ch.filter(c => c.estado === "mal" || c.estado === "aviso").map(c => ({ sev: sev(c), t: `${c.nombre}: ${c.valor}`, d: c.detalle, f: c.arreglo, r: c.grupo }));
    if (progs.length) hall.push({ sev: progs.some(x => IMPORTANTE.test(x.nombre + x.id)) ? "media" : "baja", t: `${progs.length} programas desactualizados`, d: progs.slice(0, 6).map(x => x.nombre).join(", ") + (progs.length > 6 ? "…" : "") + ".", f: "Actualízalos con winget upgrade --all o desde cada programa.", r: "Actualizaciones" });
    const p = salud.puntaje, tono = p >= 85 ? "ok" : p >= 65 ? "warn" : "bad";
    const peor = ch.filter(c => c.estado === "mal").sort((a, b) => b.peso - a.peso)[0] || ch.filter(c => c.estado === "aviso").sort((a, b) => b.peso - a.peso)[0];
    ctx.done(hall, {
      title: "Chequeo de Windows", sub: `${salud.windows} · ${ch.length} revisiones`,
      kpis: [
        { k: "Puntaje", v: p, suf: "/100", lead: true, tono: tono === "ok" ? "" : tono, s: p >= 85 ? "Bien protegido" : p >= 65 ? "Mejorable" : "En riesgo", sTono: tono },
        { k: "Problemas", v: n("mal"), tono: n("mal") ? "bad" : "", s: n("mal") ? "arreglar primero" : "ninguno", sTono: n("mal") ? "bad" : "ok" },
        { k: "Para revisar", v: n("aviso"), tono: n("aviso") ? "warn" : "", s: "mejoras recomendadas" },
        { k: "Correctos", v: n("ok"), suf: `/${ch.length}`, s: n("nose") ? `${n("nose")} sin datos` : "revisiones superadas" },
        { k: "Programas viejos", v: programas?.datos ? progs.length : "—", s: programas?.datos ? (progs.length ? "con versión nueva" : "todo al día") : "sin buscar", sTono: programas?.datos && !progs.length ? "ok" : "" },
      ],
      finding: peor ? `Puntaje <b>${p}/100</b>. Lo más importante: <b>${esc(peor.nombre)}</b> (${esc(peor.valor)}).`
        : `Puntaje <b>${p}/100</b>: todo lo que se pudo revisar está bien${copia?.estado === "ok" ? ", incluida la copia de tus archivos" : ""}.`,
      extra: `<div class="asec"><span class="at">Cómo se calcula</span><p class="muted" style="margin:0;font-size:12.5px;line-height:1.6">Cada revisión suma según su importancia: lo que está bien suma todo, lo que conviene revisar suma la mitad y un problema no suma. Lo que Windows no informa no cuenta.</p></div>`,
    });
  }

  $("#revisar").onclick = () => revisar(true);
  pintarProgramas();
  try { const t = await pedir("programas", false); if (t.datos) { programas = t; pintarProgramas(); } } catch { }
  await revisar(false);
}
