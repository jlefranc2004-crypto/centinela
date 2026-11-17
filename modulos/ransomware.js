// Ransomware: trampa de archivos señuelo y copias versionadas con freno anti-cifrado.
import { esc, secHead, herramienta, tareaCon, pedirTarea, lista, fmtDate, fmtSize, tabla } from "./ui.js";
const EST = { intacto: ["Intacto", "st-ok"], cambiado: ["Cambiado", "st-fail"], borrado: ["Borrado", "st-fail"] };

export async function render(ctx) {
  ctx.root.innerHTML = `<div id="tr"></div><div id="cp"></div><div id="ver"></div>`;
  const $ = s => ctx.root.querySelector(s), admin = window.Centinela?.rol === "admin";
  let d;
  async function cargar() {
    try { d = await herramienta("ransomware.ver"); } catch (e) { $("#tr").innerHTML = `<div class="box bad">${esc(e.message)}</div>`; return; }
    const t = d.trampa, c = d.copias, res = c.resultado || {};
    $("#tr").innerHTML = `<section>${secHead("Trampa de ransomware", null, t.activa ? (t.disparada ? "¡Disparada!" : "Vigilando") : "Apagada")}
      ${t.disparada ? `<div class="box bad" style="margin-bottom:12px"><b>La trampa se disparó el ${esc(fmtDate(t.disparada))}.</b> Algo cambió o borró un archivo señuelo. Desconecta el equipo de la red y revísalo. Las copias están detenidas para no guardar archivos cifrados. ${admin ? `<button class="btn" id="rearmar" style="margin-left:8px">Ya lo revisé: rearmar</button>` : ""}</div>` : ""}
      <div class="pcard"><p class="muted" style="margin:0 0 10px">Centinela pone archivos señuelo (con nombres que empiezan por «!Centinela-trampa») en las carpetas que elijas y los mira cada 3 segundos. Ningún programa normal los toca: si cambian, es casi seguro un ransomware cifrando, y el motor da la alarma crítica.</p>
      <div class="toolbar" style="margin:0;gap:10px"><input class="field" id="carp" value="${esc((t.carpetas.length ? lista(t.carpetas) : lista(d.sugeridas).slice(0, 2)).join("; "))}" aria-label="Carpetas separadas por punto y coma" spellcheck="false" style="max-width:520px">
      ${admin ? `<button class="btn ${t.activa ? "" : "primary"}" id="act">${t.activa ? "Guardar carpetas" : "Activar trampa"}</button>${t.activa ? `<button class="btn danger" id="des">Apagar</button>` : ""}` : ""}</div>
      ${lista(t.archivos).length ? `<div style="margin-top:12px">${tabla([["Señuelo", a => `<span class="mono" style="font-size:12px">${esc(a.ruta)}</span>`], ["Estado", a => `<span class="st ${EST[a.estado][1]}">${EST[a.estado][0]}</span>`]], lista(t.archivos))}</div>` : ""}
      <p class="muted" style="margin:10px 0 0;font-size:12.5px">Acceso controlado a carpetas de Windows: <b>${esc(d.carpetasControladas)}</b>${d.carpetasControladas !== "activado" ? " — actívalo en Seguridad de Windows → Protección contra ransomware para que solo los programas de confianza puedan cambiar tus documentos." : "."}</p></div></section>`;
    $("#cp").innerHTML = `<section style="margin-top:18px">${secHead("Copias versionadas", null, c.ultima ? "Última: " + fmtDate(c.ultima) : "Sin copias todavía")}
      <form class="pcard" id="fc"><div class="toolbar" style="margin:0;gap:10px;flex-wrap:wrap">
        <input class="field" name="origenes" value="${esc(lista(c.origenes).join("; "))}" placeholder="Carpetas a copiar (separadas por ;)" spellcheck="false" style="max-width:420px" aria-label="Carpetas a copiar">
        <input class="field" name="destino" value="${esc(c.destino || "")}" placeholder="Destino: otro disco, por ejemplo E:\\Copias" spellcheck="false" style="max-width:260px" aria-label="Destino">
        <label class="muted" style="font-size:13px">Cada <input class="field short" name="cadaHoras" type="number" min="0" max="168" value="${c.cadaHoras}" style="width:70px"> h</label>
        <label class="muted" style="font-size:13px">Guardar <input class="field short" name="guardarDias" type="number" min="1" max="365" value="${c.guardarDias}" style="width:70px"> días</label>
        ${admin ? `<button class="btn">Guardar</button>` : ""}<button class="btn primary" type="button" id="copiar">Copiar ahora</button></div>
        <p class="muted" id="msgc" style="margin:10px 0 0;font-size:12.5px">${res.error ? `<span style="color:var(--pill-bad)">${esc(res.error)}</span>` : res.detenida ? `<span style="color:var(--pill-bad)">${esc(res.detenida)}</span>` : c.ultima ? `Última copia: ${res.copiados ?? 0} archivos copiados, ${res.versiones ?? 0} versiones guardadas, ${fmtSize(res.bytes || 0)}.` : "Copia solo lo que cambió y guarda la versión anterior de cada archivo. Si de golpe cambia más de la mitad de los archivos (como hace un ransomware), la copia se detiene para no reemplazar tus versiones buenas."}</p></form></section>
      <section style="margin-top:18px">${secHead("Restaurar una versión anterior")}<div class="pcard"><form class="toolbar" id="fv" style="margin:0"><input class="field" name="q" placeholder="Nombre del archivo" aria-label="Buscar versión"><button class="btn">Buscar</button></form><div id="lv"></div></div></section>`;
    enlazar();
    const hall = [];
    if (t.disparada) hall.push({ sev: "critica", t: "La trampa de ransomware se disparó", d: `El ${fmtDate(t.disparada)} algo cambió los archivos señuelo.`, f: "Desconecta el equipo de la red y revisa qué programa cambia archivos.", r: "MITRE T1486" });
    if (!t.activa) hall.push({ sev: "media", t: "La trampa de ransomware está apagada", d: "Sin señuelos, un ransomware puede cifrar todo antes de que alguien lo note.", f: "Actívala en Documentos y Escritorio.", r: "NIST CSF DE.CM" });
    if (!c.ultima) hall.push({ sev: "alta", t: "No hay copias de seguridad", d: "Si un ransomware cifra tus archivos, no hay de dónde recuperarlos.", f: "Configura copias a otro disco (mejor uno que se desconecta).", r: "CIS 11" });
    if (d.carpetasControladas !== "activado") hall.push({ sev: "media", t: "Acceso controlado a carpetas apagado", d: "Es la protección de Windows que impide que programas desconocidos cambien tus documentos.", f: "Seguridad de Windows → Protección contra virus → Protección contra ransomware.", r: "Microsoft Defender" });
    ctx.done(hall, { title: "Ransomware", sub: t.activa ? "Trampa activada" : "Trampa apagada", kpis: [
      { k: "Trampa", v: t.disparada ? "Disparada" : t.activa ? "Vigilando" : "Apagada", lead: true, tono: t.disparada ? "bad" : t.activa ? "" : "warn", s: `${lista(t.archivos).length} señuelos` },
      { k: "Última copia", v: c.ultima ? fmtDate(c.ultima) : "Nunca", tono: c.ultima ? "" : "warn", s: lista(c.origenes).length + " carpetas" },
      { k: "Versiones guardadas", v: c.guardarDias + " días", s: "de historial" }, { k: "Carpetas controladas", v: d.carpetasControladas }] });
  }
  function enlazar() {
    const carpetas = () => $("#carp").value.split(";").map(x => x.trim()).filter(Boolean);
    const accion = async (datos, icono) => { const r = await herramienta("ransomware.config", datos).catch(e => ({ mensaje: e.message })); ctx.log(r.ok ? icono : "⚠️", esc(r.mensaje)); cargar(); };
    $("#act") && ($("#act").onclick = () => accion({ accion: "trampa", activa: true, carpetas: carpetas() }, "🪤"));
    $("#des") && ($("#des").onclick = () => accion({ accion: "trampa", activa: false }, "🪤"));
    $("#rearmar") && ($("#rearmar").onclick = () => accion({ accion: "rearmar" }, "🪤"));
    const fc = $("#fc");
    fc.onsubmit = e => { e.preventDefault(); accion({ accion: "copias", origenes: fc.origenes.value.split(";").map(x => x.trim()).filter(Boolean), destino: fc.destino.value, cadaHoras: +fc.cadaHoras.value, guardarDias: +fc.guardarDias.value }, "💾"); };
    $("#copiar").onclick = async () => {
      $("#copiar").disabled = true; $("#msgc").textContent = "Copiando…";
      try { const t = await tareaCon("copias", "", s => $("#msgc").textContent = `Copiando… ${s} s`); ctx.log("💾", `Copia: ${t.datos.copiados} archivos, ${t.datos.versiones} versiones.`); }
      catch (e) { ctx.log("⚠️", esc(e.message)); }
      cargar();
    };
    $("#fv").onsubmit = async e => {
      e.preventDefault(); const r = await herramienta("copias.versiones", { buscar: $("#fv").q.value }).catch(() => ({ versiones: [] }));
      const v = lista(r.versiones);
      $("#lv").innerHTML = v.length ? `<div style="margin-top:12px">${tabla([["Archivo", x => `<span class="mono" style="font-size:12px">${esc(x.ruta)}</span>`], ["Versión de", x => esc(fmtDate(x.cambio))], ["Tamaño", x => fmtSize(x.tam), "num"], ["", x => admin ? `<button class="btn" data-r="${esc(x.ruta)}">Restaurar</button>` : "", "num"]], v)}</div>` : `<p class="muted" style="margin:10px 0 0">No hay versiones guardadas con ese nombre.</p>`;
      $("#lv").querySelectorAll("[data-r]").forEach(b => b.onclick = async () => { const r = await herramienta("copias.restaurar", { ruta: b.dataset.r }).catch(e => ({ mensaje: e.message })); ctx.log(r.ok ? "♻️" : "⚠️", esc(r.mensaje)); });
    };
  }
  await cargar();
  try { const t = await pedirTarea("copias"); if (t.estado === "trabajando") $("#msgc").textContent = "Hay una copia en curso…"; } catch { }
}
