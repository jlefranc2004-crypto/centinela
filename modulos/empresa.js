// Empresa: el estado de todos los PC con Centinela (leído de una carpeta compartida), el historial diario
// de este equipo y el acceso al modo sala. Los datos los arma el servidor (/api/empresa); nada sale a Internet.
import { esc, secHead, haceRato } from "./ui.js";
import { grafico, tablaDatos, ultimosDias } from "./graficos.js";

const arr = x => x == null ? [] : Array.isArray(x) ? x : [x];
const POST = { method: "POST", headers: { "X-Centinela": "1" } };
const tonoPuntaje = p => p == null ? "st-closed" : p >= 85 ? "st-ok" : p >= 65 ? "st-review" : "st-fail";
const SIN_REPORTE = 60;   // minutos sin publicar para considerar que un equipo no está reportando

export async function render(ctx) {
  ctx.root.innerHTML = `
    <div class="pcard">
      <div class="modo"><h2>Carpeta compartida</h2><button class="btn primary" id="sala">Abrir modo sala</button></div>
      <p class="modo-p">Cada PC con Centinela deja un resumen de su estado en una carpeta que todos pueden leer: una carpeta de red, OneDrive o SharePoint sincronizado. Desde cualquiera de ellos ves el estado de todos. No hay servidor externo ni cuentas.</p>
      <form id="cfg" class="toolbar" style="margin:14px 0 0">
        <input class="field" name="carpeta" placeholder="\\\\servidor\\centinela  o  C:\\Users\\…\\OneDrive - Empresa\\Centinela" aria-label="Carpeta compartida" spellcheck="false">
        <button class="btn">Guardar carpeta</button></form>
      <div class="toolbar" style="margin:12px 0 0;gap:12px 20px">
        <label class="switch"><input type="checkbox" id="publicar"><span></span>Publicar el estado de este equipo cada 10 minutos</label>
        <button class="btn" id="publicarYa">Publicar ahora</button>
        <span class="muted" id="cfgSt" style="font:12.5px var(--mono)"></span>
      </div>
    </div>
    <div id="flota"></div>
    <div id="hist" style="margin-top:22px"></div>`;
  const $ = s => ctx.root.querySelector(s);
  let d = null;
  const vivo = () => document.body.contains(ctx.root);

  async function cargar() {
    try {
      const r = await fetch("/api/empresa", { headers: { "X-Centinela": "1" }, cache: "no-store" });
      if (!r.ok) throw new Error("HTTP " + r.status);
      d = await r.json(); pintar();
    } catch (e) { $("#flota").innerHTML = `<div class="box bad">No se pudo leer el panel de la empresa: ${esc(e.message)}. Abre Centinela con <code>iniciar.cmd</code>.</div>`; }
  }

  function flota() {
    // Si la carpeta todavía no tiene a este equipo, se muestra igual con sus datos en vivo
    const l = arr(d.flota).slice();
    if (!l.some(e => e.esteEquipo)) l.unshift({ ...d.yo, minutos: 0, esteEquipo: true, local: true });
    return l.sort((a, b) => (b.graves || 0) - (a.graves || 0) || (a.puntaje ?? 101) - (b.puntaje ?? 101) || String(a.equipo).localeCompare(String(b.equipo)));
  }

  function pintar() {
    const c = d.config || {};
    const f = $("#cfg").carpeta; if (document.activeElement !== f) f.value = c.carpeta || "";
    $("#publicar").checked = !!c.publicar; $("#publicar").disabled = !c.carpeta;
    $("#publicarYa").disabled = !c.carpeta || !c.publicar;
    $("#cfgSt").textContent = c.error ? c.error : !c.carpeta ? "Sin carpeta: solo ves este equipo." : c.publicar && c.ultimaPublicacion ? `Publicado ${haceRato(c.ultimaPublicacion)}` : c.publicar ? "Se publicará en unos minutos." : "Este equipo no publica su estado.";
    $("#cfgSt").style.color = c.error ? "var(--pill-bad)" : "";

    const l = flota();
    $("#flota").innerHTML = `<section style="margin-top:18px">${secHead("Equipos de la empresa", l.length, c.carpeta ? "Leídos de la carpeta compartida" : "Solo este equipo")}
      <div class="tbox"><div class="tscroll"><table class="dt filas"><thead><tr><th>Equipo</th><th>Reporte</th><th>Puntaje</th><th>Incidentes</th><th>Respuesta</th><th class="num">Programas viejos</th></tr></thead><tbody>
      ${l.map(e => { const tarde = !e.esteEquipo && e.minutos > SIN_REPORTE; return `<tr${tarde ? ' class="apagada"' : ""}>
        <td><b>${esc(e.equipo)}</b>${e.esteEquipo ? ' <span class="st st-timer" style="margin-left:6px">Este equipo</span>' : ""}<div class="muted" style="font-size:12px;margin-top:2px">${esc([e.usuario, e.windows].filter(Boolean).join(" · "))}</div></td>
        <td>${tarde ? `<span class="st st-fail">Sin reportar</span><div class="muted" style="font-size:11.5px;margin-top:3px">hace ${e.minutos >= 120 ? Math.round(e.minutos / 60) + " h" : e.minutos + " min"}</div>` : `<span class="st st-ok">${e.local ? "En vivo" : "Al día"}</span><div class="muted" style="font-size:11.5px;margin-top:3px">${e.local ? "sin publicar" : `hace ${e.minutos} min`}</div>`}</td>
        <td><span class="st ${tonoPuntaje(e.puntaje)}">${e.puntaje == null ? "sin chequeo" : e.puntaje + "/100"}</span>${arr(e.problemasLista).length ? `<div class="muted corto" title="${esc(arr(e.problemasLista).join(" · "))}">${esc(arr(e.problemasLista)[0])}</div>` : ""}</td>
        <td>${e.abiertos ? `${e.abiertos} ${e.abiertos === 1 ? "abierto" : "abiertos"}${e.graves ? ` <span class="sev alta" style="margin-left:4px">${e.graves} ${e.graves === 1 ? "grave" : "graves"}</span>` : ""}${arr(e.incidentes)[0] ? `<div class="muted corto" title="${esc(arr(e.incidentes).map(i => i.titulo).join(" · "))}">${esc(arr(e.incidentes)[0].titulo)}</div>` : ""}` : '<span class="muted">ninguno</span>'}</td>
        <td>${e.motor === false ? '<span class="st st-fail">Motor apagado</span>' : e.modo === "automatico" ? "Automática" : "Manual"}</td>
        <td class="num">${e.programasViejos ?? "—"}</td></tr>`; }).join("")}
      </tbody></table></div></div>
      ${c.carpeta ? "" : `<p class="muted" style="margin:10px 0 0;font-size:12.5px">Para ver los demás equipos: crea una carpeta compartida (por ejemplo en el servidor de archivos o en OneDrive de la empresa), escríbela arriba en cada PC y activa «Publicar».</p>`}</section>`;

    const h = arr(d.historial);
    $("#hist").innerHTML = `${secHead("Tendencia de este equipo", null, "Últimos 30 días")}
      <div class="graficas">
        <div class="pcard"><h3 class="g-tit">Puntaje del chequeo de Windows</h3><div id="gPuntaje"></div>${tablaDatos(ultimosDias(h, "puntaje"), "Puntaje", "/100")}</div>
        <div class="pcard"><h3 class="g-tit">Incidentes abiertos al final del día</h3><div id="gInc"></div>${tablaDatos(ultimosDias(h, "abiertos"), "Incidentes")}</div>
      </div>
      <p class="muted" style="margin:10px 0 0;font-size:12.5px">${h.length <= 1 ? "El historial guarda un dato por día mientras Centinela está abierto: en unos días verás la tendencia." : `${h.length} días guardados en este equipo.`}</p>`;
    grafico($("#gPuntaje"), ultimosDias(h, "puntaje"), { tipo: "linea", max: 100, sufijo: "/100", nombre: "Puntaje del chequeo de Windows por día" });
    grafico($("#gInc"), ultimosDias(h, "abiertos"), { tipo: "barras", nombre: "Incidentes abiertos por día" });
    informar(l);
  }

  function informar(l) {
    const tarde = l.filter(e => !e.esteEquipo && e.minutos > SIN_REPORTE);
    const alerta = l.filter(e => e.graves || (e.puntaje != null && e.puntaje < 65) || e.motor === false);
    const con = l.filter(e => e.puntaje != null);
    const prom = con.length ? Math.round(con.reduce((n, e) => n + e.puntaje, 0) / con.length) : null;
    const graves = l.reduce((n, e) => n + (e.graves || 0), 0);
    const hall = [
      ...l.filter(e => e.graves).map(e => ({ sev: "alta", t: `${e.equipo}: ${e.graves} ${e.graves === 1 ? "incidente grave" : "incidentes graves"}`, d: arr(e.incidentes).map(i => i.titulo).slice(0, 3).join(" · "), f: "Revisa ese equipo en su pantalla Motor de detección.", r: "Empresa" })),
      ...l.filter(e => e.puntaje != null && e.puntaje < 65).map(e => ({ sev: "media", t: `${e.equipo}: puntaje ${e.puntaje}/100`, d: arr(e.problemasLista).join(" · ") || "Varias revisiones del chequeo de Windows fallan.", f: "Abre el chequeo de Windows en ese equipo y arregla los problemas.", r: "Empresa" })),
      ...tarde.map(e => ({ sev: "media", t: `${e.equipo} no reporta desde hace ${e.minutos >= 120 ? Math.round(e.minutos / 60) + " horas" : e.minutos + " minutos"}`, d: "Puede estar apagado, sin red o con Centinela cerrado.", f: "Comprueba que el equipo esté encendido y con Centinela abierto.", r: "Empresa" })),
    ];
    ctx.done(hall, {
      title: "Estado de la empresa", sub: `${l.length} ${l.length === 1 ? "equipo" : "equipos"}`,
      kpis: [
        { k: "Equipos", v: l.length, lead: true, s: d.config?.carpeta ? "en la carpeta compartida" : "solo este equipo" },
        { k: "Con alertas", v: alerta.length, tono: alerta.length ? "warn" : "", s: alerta.length ? alerta.slice(0, 2).map(e => e.equipo).join(", ") : "ninguno", sTono: alerta.length ? "" : "ok" },
        { k: "Sin reportar", v: tarde.length, tono: tarde.length ? "warn" : "", s: `más de ${SIN_REPORTE} minutos` },
        { k: "Puntaje promedio", v: prom ?? "—", suf: prom != null ? "/100" : "", s: `${con.length} con chequeo` },
        { k: "Incidentes graves", v: graves, tono: graves ? "bad" : "", s: "sumando todos los equipos", sTono: graves ? "" : "ok" },
      ],
      finding: graves ? `<b>${graves} ${graves === 1 ? "incidente grave" : "incidentes graves"}</b> en ${l.filter(e => e.graves).map(e => esc(e.equipo)).join(", ")}.`
        : tarde.length ? `<b>${tarde.length} ${tarde.length === 1 ? "equipo no reporta" : "equipos no reportan"}</b>: ${tarde.map(e => esc(e.equipo)).join(", ")}.`
        : `${l.length} ${l.length === 1 ? "equipo" : "equipos"} sin incidentes graves${prom != null ? `, puntaje promedio <b>${prom}/100</b>` : ""}.`,
    });
  }

  $("#cfg").onsubmit = async e => {
    e.preventDefault();
    const carpeta = $("#cfg").carpeta.value.trim();
    try {
      const r = await fetch("/api/empresa/config?carpeta=" + encodeURIComponent(carpeta) + (carpeta && !d?.config?.carpeta ? "&publicar=1" : ""), POST).then(r => r.json());
      ctx.log(r.ok ? "⚙️" : "⚠️", r.ok ? (carpeta ? `Carpeta compartida: ${esc(carpeta)}.` : "Carpeta compartida quitada.") : esc(r.mensaje));
      if (!r.ok) { $("#cfgSt").textContent = r.mensaje; $("#cfgSt").style.color = "var(--pill-bad)"; return; }
    } catch { ctx.log("⚠️", "No se pudo guardar la carpeta."); }
    cargar();
  };
  $("#publicar").onchange = async () => { await fetch("/api/empresa/config?publicar=" + ($("#publicar").checked ? 1 : 0), POST).catch(() => {}); cargar(); };
  $("#publicarYa").onclick = async () => { $("#publicarYa").disabled = true; await fetch("/api/empresa/publicar", POST).catch(() => {}); ctx.log("📡", "Estado de este equipo publicado en la carpeta compartida."); cargar(); };
  $("#sala").onclick = async () => (await import("./sala.js")).abrirSala();
  await cargar();
  const t = setInterval(() => { if (!vivo()) return clearInterval(t); if (!ctx.root.contains(document.activeElement)) cargar(); }, 30000);
}
