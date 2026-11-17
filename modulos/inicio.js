// Inicio: el estado de todo en una sola pantalla y lo que hay que hacer primero.
// Junta lo último que vio cada herramienta (motor, chequeo de Windows, red, procesos, privacidad, bases de datos, nube).
import { esc, SEV, secHead, pedirTarea, esperarTarea, haceRato } from "./ui.js";

const arr = x => x == null ? [] : Array.isArray(x) ? x : [x];
const ORDEN = { critica: 0, alta: 1, media: 2, baja: 3 };
const TAREAS = ["salud", "procesos", "privacidad", "wifi", "red", "nube", "basesdatos", "programas"];
const NOMBRE = { salud: "Chequeo de Windows", procesos: "Procesos", privacidad: "Privacidad", wifi: "Wi-Fi", red: "Equipos de la red", nube: "Servicios de nube", basesdatos: "Bases de datos", programas: "Programas viejos" };
const IMPORTANTE = /chrome|firefox|edge|brave|opera|java|jre|adobe|acrobat|reader|7-zip|winrar|vlc|zoom|teams|node|python|git\b|\.net|visual c\+\+|putty|filezilla|notepad\+\+|thunderbird|whatsapp|telegram|onedrive|office/i;

// Lista de lo que hay que hacer, de lo más grave a lo menos
function pendientes(m, inv, d) {
  const l = [];
  for (const i of arr(m?.incidentes).filter(i => (i.estado === "abierto" || i.estado === "revisado") && ORDEN[i.gravedad] <= 1).slice(0, 4))
    l.push({ sev: i.gravedad, t: i.titulo, d: i.arreglo, ir: "motor", donde: "Motor de detección" });
  for (const c of arr(d.salud?.chequeos).filter(c => c.estado === "mal"))
    l.push({ sev: c.peso >= 4 ? "critica" : "alta", t: `${c.nombre}: ${c.valor}`, d: c.arreglo, ir: "salud", donde: "Chequeo de Windows" });
  for (const x of arr(d.basesdatos?.encontradas).filter(x => x.peor === "critica"))
    l.push({ sev: "critica", t: `${x.motor} sin contraseña en ${x.equipo || x.ip}`, d: "Cualquiera en la red puede leerla o borrarla.", ir: "basesdatos", donde: "Bases de datos" });
  for (const p of arr(d.procesos?.procesos).filter(p => ORDEN[p.riesgo] <= 1))
    l.push({ sev: p.riesgo, t: `Proceso sospechoso: ${p.nombre}`, d: arr(p.motivos)[0]?.t || "", ir: "procesos", donde: "Procesos y conexiones" });
  for (const a of arr(d.privacidad?.apps).filter(a => a.enUso))
    l.push({ sev: "alta", t: `${a.nombre} está usando ${a.tipo === "webcam" ? "la cámara" : a.tipo === "microphone" ? "el micrófono" : "la ubicación"} ahora`, d: "Si no lo abriste tú, ciérralo.", ir: "privacidad", donde: "Privacidad" });
  for (const e of arr(d.privacidad?.extensiones).filter(e => e.riesgo === "alta"))
    l.push({ sev: "alta", t: `Extensión con permisos amplios: ${e.nombre}`, d: `En ${e.navegador}.`, ir: "privacidad", donde: "Privacidad" });
  for (const g of arr(d.wifi?.gemelos))
    l.push({ sev: g.tuya ? "critica" : "alta", t: `Posible red Wi-Fi falsa: «${g.ssid}»`, d: "La misma red aparece con distinta seguridad.", ir: "inventario", donde: "Equipos y Wi-Fi" });
  for (const s of arr(d.nube?.servicios).filter(s => s.categoria === "remoto" && s.abierto))
    l.push({ sev: "alta", t: `${s.nombre} (acceso remoto) está abierto`, d: "Si nadie de soporte lo está usando, ciérralo.", ir: "nube", donde: "Nube" });
  const desconocidos = arr(inv?.equipos).filter(e => e.enLinea && !e.conocido && !e.esRouter);
  if (desconocidos.length) l.push({ sev: "media", t: `${desconocidos.length} ${desconocidos.length === 1 ? "equipo sin identificar" : "equipos sin identificar"} en tu red`, d: "Ponles nombre o márcalos como conocidos.", ir: "inventario", donde: "Equipos y Wi-Fi" });
  const viejos = arr(d.programas?.programas).filter(p => IMPORTANTE.test(p.nombre + p.id));
  if (viejos.length) l.push({ sev: "media", t: `${viejos.length} ${viejos.length === 1 ? "programa importante desactualizado" : "programas importantes desactualizados"}`, d: viejos.slice(0, 3).map(p => p.nombre).join(", ") + ".", ir: "salud", donde: "Chequeo de Windows" });
  for (const c of arr(d.salud?.chequeos).filter(c => c.estado === "aviso" && c.peso >= 3))
    l.push({ sev: "media", t: `${c.nombre}: ${c.valor}`, d: c.arreglo, ir: "salud", donde: "Chequeo de Windows" });
  return l.sort((a, b) => ORDEN[a.sev] - ORDEN[b.sev]);
}

export async function render(ctx) {
  ctx.root.innerHTML = `<div class="pcard ini-hero" id="hero"></div><div id="hacer"></div><div class="ini-tiles" id="tiles"></div><div id="act"></div>`;
  const $ = s => ctx.root.querySelector(s);
  const vivo = () => document.body.contains(ctx.root);
  let revisando = false;

  async function datos() {
    const [m, inv, ...ts] = await Promise.all([
      ctx.api("motor").catch(() => null), ctx.api("inventario").catch(() => null), ...TAREAS.map(t => pedirTarea(t).catch(() => ({}))),
    ]);
    const d = {}, horas = [];
    TAREAS.forEach((t, i) => { d[t] = ts[i]?.datos || null; if (ts[i]?.hora) horas.push(ts[i].hora); });
    return { m, inv, d, ultima: horas.sort().pop() || "" };
  }

  async function pintar() {
    const { m, inv, d, ultima } = await datos();
    if (!vivo()) return;
    const l = pendientes(m, inv, d);
    const peor = l[0]?.sev;
    const [estado, tono, frase] = peor === "critica" ? ["En riesgo", "mal", "Hay problemas graves que conviene arreglar hoy."]
      : peor === "alta" ? ["Hay que revisar", "aviso", "No hay nada crítico, pero hay cosas importantes pendientes."]
      : l.length ? ["Casi todo bien", "bien", "Quedan algunas mejoras recomendadas."]
      : ["Protegido", "bien", "No hay nada pendiente en lo que se revisó."];
    const sinRevisar = TAREAS.filter(t => !d[t]);
    $("#hero").className = `pcard ini-hero ${tono}`;
    $("#hero").innerHTML = `
      <div><span class="muted" style="font-size:13px">Estado de este equipo</span>
        <div class="ini-estado">${estado}</div>
        <p class="modo-p" style="margin:6px 0 0">${frase}${sinRevisar.length ? ` Todavía no se revisó: ${sinRevisar.map(t => NOMBRE[t].toLowerCase()).join(", ")}.` : ""}</p></div>
      <div class="ini-acc"><button class="btn primary" id="todo">${revisando ? "Revisando…" : "Revisar todo ahora"}</button>
        <span class="muted mono" id="prog" style="font-size:12px">${ultima ? `Última revisión ${haceRato(ultima)}` : "Sin revisiones todavía"}</span></div>`;
    $("#todo").disabled = revisando;
    $("#todo").onclick = revisarTodo;

    $("#hacer").innerHTML = `${secHead("Lo que hay que hacer primero", l.length || null, l.length > 6 ? `Las 6 más importantes de ${l.length}` : "")}
      ${l.length ? `<div class="tbox"><div class="tscroll"><table class="dt filas"><tbody>
        ${l.slice(0, 6).map((x, i) => `<tr><td style="width:96px"><span class="sev ${x.sev}">${SEV[x.sev]}</span></td>
          <td><b>${esc(x.t)}</b>${x.d ? `<div class="muted" style="font-size:12.5px;margin-top:2px;max-width:80ch">${esc(x.d)}</div>` : ""}</td>
          <td class="num" style="white-space:nowrap"><button class="btn" data-ir="${x.ir}">Ver en ${esc(x.donde)}</button></td></tr>`).join("")}
      </tbody></table></div></div>` : `<div class="box ok">Nada pendiente. Centinela sigue vigilando en segundo plano.</div>`}`;

    const ab = arr(m?.incidentes).filter(i => i.estado === "abierto" || i.estado === "revisado");
    const enLinea = arr(inv?.equipos).filter(e => e.enLinea), desc = enLinea.filter(e => !e.conocido && !e.esRouter);
    const sosp = arr(d.procesos?.procesos).filter(p => p.riesgo), exts = arr(d.privacidad?.extensiones).filter(e => e.riesgo !== "baja");
    const hoy = new Date().toDateString(), resp = arr(m?.acciones).filter(a => a.ok && new Date(a.hora).toDateString() === hoy).length;
    const p = d.salud?.puntaje;
    const tiles = [
      { ir: "motor", k: "Motor de detección", v: ab.length, s: m?.estado?.activo ? `${ab.filter(i => ORDEN[i.gravedad] <= 1).length} graves · respuesta ${m?.config?.respuestaModo === "automatico" ? "automática" : "manual"}` : "detenido", t: ab.some(i => i.gravedad === "critica") ? "mal" : ab.length ? "aviso" : "bien", u: "incidentes abiertos" },
      { ir: "salud", k: "Chequeo de Windows", v: p ?? "—", suf: p != null ? "/100" : "", s: p == null ? "sin revisar" : `${arr(d.salud.chequeos).filter(c => c.estado === "mal").length} problemas`, t: p == null ? "" : p >= 85 ? "bien" : p >= 65 ? "aviso" : "mal", u: "puntaje" },
      { ir: "inventario", k: "Tu red", v: inv?.escaneo ? enLinea.length : "—", s: inv?.escaneo ? (desc.length ? `${desc.length} sin identificar` : "todos conocidos") : "sin buscar", t: desc.length ? "aviso" : inv?.escaneo ? "bien" : "", u: "equipos en línea" },
      { ir: "procesos", k: "Este PC", v: sosp.length + exts.length, s: `${sosp.length} procesos · ${exts.length} extensiones`, t: sosp.some(x => ORDEN[x.riesgo] <= 1) ? "mal" : sosp.length + exts.length ? "aviso" : d.procesos ? "bien" : "", u: "cosas sospechosas" },
    ];
    $("#tiles").innerHTML = tiles.map(x => `<button class="ini-tile ${x.t}" data-ir="${x.ir}"><span class="k">${esc(x.k)}</span><b>${esc(String(x.v))}${x.suf ? `<i>${x.suf}</i>` : ""}</b><span class="u">${esc(x.u)}</span><span class="s">${esc(x.s)}</span></button>`).join("");

    const act = arr(m?.actividad).slice(0, 6);
    $("#act").innerHTML = act.length ? `${secHead("Lo último que hizo Centinela", null, `Respuestas hoy: ${resp}`)}<div class="card"><div style="padding:12px 18px;font:12px/1.8 var(--mono);color:var(--text-2)">${act.map(a => `<div>${esc(a)}</div>`).join("")}</div></div>` : "";

    ctx.root.querySelectorAll("[data-ir]").forEach(b => b.onclick = () => ctx.ir(b.dataset.ir));
    ctx.done(l.map(x => ({ sev: x.sev, t: x.t, d: x.d, f: `Ábrelo en ${x.donde}.`, r: x.donde })), {
      title: "Lo pendiente", sub: estado,
      kpis: [
        { k: "Estado", v: estado, lead: true, tono: tono === "mal" ? "bad" : tono === "aviso" ? "warn" : "", s: `${l.length} ${l.length === 1 ? "cosa pendiente" : "cosas pendientes"}`, sTono: l.length ? "" : "ok" },
        { k: "Incidentes abiertos", v: ab.length, tono: ab.some(i => i.gravedad === "critica") ? "bad" : "", s: `${ab.filter(i => ORDEN[i.gravedad] <= 1).length} graves` },
        { k: "Puntaje de Windows", v: p ?? "—", suf: p != null ? "/100" : "", s: p == null ? "sin revisar" : p >= 85 ? "bien protegido" : "mejorable", sTono: p >= 85 ? "ok" : "" },
        { k: "Equipos en la red", v: inv?.escaneo ? enLinea.length : "—", s: desc.length ? `${desc.length} sin identificar` : "todos conocidos" },
        { k: "Respuestas hoy", v: resp, s: `modo ${m?.config?.respuestaModo === "automatico" ? "automático" : "manual"}` },
      ],
      finding: l.length ? `<b>${estado}</b>. Lo primero: <b>${esc(l[0].t)}</b>.` : "Todo lo revisado está bien. Centinela sigue vigilando.",
    });
  }

  // Lanza todas las revisiones a la vez (cada una corre en su propio hilo del servidor) y espera a que terminen
  async function revisarTodo() {
    if (revisando) return;
    revisando = true; $("#todo").disabled = true; $("#todo").textContent = "Revisando…";
    ctx.log("📡", "Revisión completa: Windows, procesos, privacidad, red, Wi-Fi, nube, bases de datos y programas.");
    let hechas = 0;
    await Promise.all(TAREAS.map(t => esperarTarea(t, true, null, vivo).catch(() => null).then(() => { hechas++; const e = $("#prog"); if (e) e.textContent = `Revisando… ${hechas} de ${TAREAS.length}`; })));
    revisando = false;
    if (vivo()) { ctx.log("✅", "Revisión completa terminada."); await pintar(); }
  }

  await pintar();
  const t = setInterval(() => { if (!vivo()) return clearInterval(t); if (!revisando) pintar(); }, 30000);
}
