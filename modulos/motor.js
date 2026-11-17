// Motor de detección: muestra lo que el motor (motor\motor.ps1) vigila en segundo plano,
// los incidentes que abrió, sus reglas y su actividad. Las órdenes se envían por POST a /api/motor/accion.
import { esc, fmtDate } from "./ui.js";

const GRAV = { critica: "Crítica", alta: "Alta", media: "Media", baja: "Baja" };
const ORDEN = { critica: 0, alta: 1, media: 2, baja: 3 };
const TIPO = { coincide: "Coincidencia", umbral: "Umbral", nuevo: "Algo nuevo", secuencia: "Secuencia", correlacion: "Correlación" };
const ESTADO = { abierto: ["Abierto", "st-fail"], revisado: ["Revisado", "st-timer"], resuelto: ["Resuelto", "st-ok"], ignorado: ["Es normal", "st-closed"] };
const FUENTES = [["puertos", "Puertos de este PC"], ["eventos", "Eventos de Windows"], ["sistema", "Antivirus, firewall, USB, router, DNS, Wi-Fi y administradores"], ["forense", "Programas de inicio y tareas"], ["red", "Equipos de la red"]];
const arr = x => x == null ? [] : Array.isArray(x) ? x : [x];
const hace = iso => {
  if (!iso) return "—";
  const s = Math.round((Date.now() - new Date(iso)) / 1000);
  return s < 60 ? `hace ${Math.max(s, 0)} s` : s < 3600 ? `hace ${Math.round(s / 60)} min` : fmtDate(iso);
};
const en = iso => {
  if (!iso) return "apagado";
  const s = Math.round((new Date(iso) - Date.now()) / 1000);
  return s <= 0 ? "ahora" : s < 60 ? `en ${s} s` : `en ${Math.round(s / 60)} min`;
};
const minutos = s => s >= 60 ? `cada ${s / 60} min` : `cada ${s} s`;
// Respuestas que cortan algo en uso: se confirman antes de ejecutarlas
const PELIGROSAS = {
  aislarEquipo: "El equipo se quedará sin red: no entra ni sale tráfico, tampoco Internet. Se puede deshacer desde la pestaña Respuestas.",
  cerrarProceso: "El programa se cerrará sin guardar lo que tenga abierto. Esto no se puede deshacer.",
  quitarAdmin: "Esa cuenta dejará de ser administradora del equipo. Se puede deshacer.",
  desconectarWifi: "Perderás Internet por Wi-Fi hasta que vuelvas a conectarte. Se puede deshacer.",
  detenerServicio: "El servicio se detendrá y no volverá a arrancar con Windows. Se puede deshacer.",
};
const hoy = iso => iso && new Date(iso).toDateString() === new Date().toDateString();

export async function render(ctx) {
  ctx.root.innerHTML = `
    <div class="pcard" id="estado"></div>
    <div class="pcard" id="respuesta" hidden></div>
    <div class="ftabs" id="pestanas" role="tablist" style="margin:0 0 16px">
      <button data-t="incidentes" class="on">Incidentes<small id="nInc"></small></button>
      <button data-t="respuestas">Respuestas<small id="nResp"></small></button>
      <button data-t="reglas">Reglas<small id="nReg"></small></button>
      <button data-t="actividad">Actividad</button>
    </div>
    <div id="vista"></div>`;
  const $ = s => ctx.root.querySelector(s);
  let datos = null, pestana = "incidentes", filtro = "abiertos", firma = "";

  const orden = async (q) => {
    try {
      const r = await fetch("/api/motor/accion?" + q, { method: "POST", headers: { "X-Centinela": "1" } });
      if (!r.ok) throw new Error("HTTP " + r.status);
    } catch { ctx.log("⚠️", "No se pudo enviar la orden al motor."); }
    setTimeout(cargar, 900);
  };

  // ---------- Estado del motor ----------
  function pintarEstado() {
    const e = datos.estado || {};
    const el = $("#estado");
    if (!e.activo) {
      el.innerHTML = e.iniciando ? `<p class="muted" style="margin:0">El motor está arrancando…</p>`
        : `<div class="bloque alerta" style="margin:0"><h3>El motor no está funcionando</h3><p>${esc(e.error || "Reinicia Centinela para volver a encenderlo.")}</p></div>`;
      return;
    }
    const sinAdmin = !e.admin ? `<div class="warncard" style="margin:14px 0 0"><svg class="i" viewBox="0 0 24 24"><path d="M12 3l9 16H3L12 3z"/><path d="M12 10v4M12 17v.5"/></svg><div><span class="wt">${arr(datos.reglas).filter(r => r.requiere === "admin").length} reglas necesitan permisos de administrador</span>Las de contraseñas fallidas, cuentas nuevas, administradores y Escritorio remoto leen el registro de Seguridad de Windows. Abre <code>iniciar-admin.cmd</code> para que funcionen.</div></div>` : "";
    const aprendiendo = arr(e.aprendiendo).length ? `<p class="muted" style="margin:10px 0 0;font-size:12px">Aprendiendo lo que ya existe en: ${arr(e.aprendiendo).map(esc).join(", ")}. La primera vez no avisa; desde la siguiente, sí.</p>` : "";
    const errores = arr(e.errores).length ? `<div class="bloque alerta" style="margin:12px 0 0"><h3>Problemas recientes</h3><p style="font-family:var(--mono);font-size:12px">${arr(e.errores).slice(0, 3).map(esc).join("<br>")}</p></div>` : "";
    const v = e.vigilados || {}, iv = e.intervalos || {};
    const cuenta = { puertos: `${v.puertos ?? 0} puertos`, eventos: `${e.senalesHoy ?? 0} señales hoy`, sistema: `${v.sistema ?? 0} elementos`, forense: `${(v.inicio ?? 0) + (v.tareas ?? 0)} elementos`, red: `${v.equipos ?? 0} equipos` };
    el.innerHTML = `
      <div class="toolbar" style="margin:0">
        <span class="fresco" style="font-size:12.5px"><span class="vivo anim"></span>Motor activo · última revisión <b style="color:var(--text);font-weight:500" id="ultima">${hace(e.ultimoCiclo)}</b></span>
        <span style="flex:1"></span>
        <button class="btn" id="probar" title="Envía un aviso de Windows de prueba">Probar aviso</button>
        <button class="btn primary" id="ahora">Revisar ahora</button>
      </div>
      <table class="dt" style="margin-top:14px"><thead><tr><th>Qué vigila</th><th>Frecuencia</th><th class="num">Ahora</th><th class="num">Próxima revisión</th></tr></thead><tbody>
        ${FUENTES.map(([k, n]) => `<tr><td>${n}</td><td class="m">${k === "red" && !datos.config?.vigilarRed ? "apagado" : minutos(iv[k] || 0)}</td><td class="num">${cuenta[k]}</td><td class="num" data-prox="${k}">${en(e.proximo?.[k])}</td></tr>`).join("")}
      </tbody></table>
      <div class="toolbar" style="margin:14px 0 0;gap:22px">
        <label class="switch"><input type="checkbox" id="notificar" ${datos.config?.notificar ? "checked" : ""}><span></span>Avisos de Windows para incidentes graves</label>
        <label class="switch"><input type="checkbox" id="vigilarRed" ${datos.config?.vigilarRed ? "checked" : ""}><span></span>Revisar la red cada 15 min</label>
      </div>${sinAdmin}${aprendiendo}${errores}`;
    $("#ahora").onclick = () => { $("#ahora").disabled = true; $("#ahora").textContent = "Revisando…"; ctx.log("📡", "Revisión completa pedida al motor."); orden("cmd=ciclo"); };
    $("#probar").onclick = () => orden("cmd=probar");
    $("#notificar").onchange = ev => orden("cmd=notificar&valor=" + (ev.target.checked ? 1 : 0));
    $("#vigilarRed").onchange = ev => orden("cmd=vigilarRed&valor=" + (ev.target.checked ? 1 : 0));
  }

  // ---------- Modo de respuesta ----------
  function pintarRespuesta() {
    const el = $("#respuesta");
    const c = datos.config || {};
    if (!datos.estado?.activo || !c.respuestaModo) { el.hidden = true; return; }
    el.hidden = false;
    const auto = c.respuestaModo === "automatico";
    const ante = c.respuestaUmbral === "alta" ? "críticos y altos" : "críticos";
    const acc = arr(datos.acciones);
    const deHoy = acc.filter(a => hoy(a.hora) && a.ok).length, solas = acc.filter(a => hoy(a.hora) && a.ok && a.quien === "automática").length;
    el.classList.toggle("auto", auto);
    el.innerHTML = `
      <div class="modo">
        <h2>Respuesta a incidentes</h2>
        <div class="sel" id="modoResp"><button data-v="manual" class="${auto ? "" : "on"}">Manual</button><button data-v="automatico" class="${auto ? "on" : ""}">Automático</button></div>
      </div>
      <p class="modo-p">${auto ? `Centinela actúa solo ante incidentes ${ante}: bloquea, aísla o desactiva lo que encontró y te avisa con una notificación. Todo queda en Respuestas y casi todo se puede deshacer.`
        : "Centinela propone qué hacer en cada incidente y tú decides con un botón. Cambia a Automático para que actúe solo mientras vigila la red."}</p>
      ${auto ? `<div class="toolbar" style="margin:14px 0 0;gap:12px 26px">
        <span style="display:inline-flex;align-items:center;gap:14px"><span class="muted" style="font-size:12.5px">Actuar ante</span>
          <span class="sel" id="umbral"><button data-v="critica" class="${c.respuestaUmbral === "alta" ? "" : "on"}">Solo críticos</button><button data-v="alta" class="${c.respuestaUmbral === "alta" ? "on" : ""}">Críticos y altos</button></span></span>
        <label class="switch" title="Aislar corta toda la red del equipo"><input type="checkbox" id="aislar" ${c.permitirAislar ? "checked" : ""}><span></span>Permitir aislar el equipo de la red</label>
      </div>` : ""}
      <p class="muted" style="margin:12px 0 0;font-size:12.5px">Hoy: ${deHoy} ${deHoy === 1 ? "respuesta" : "respuestas"}${solas ? `, ${solas} automática${solas === 1 ? "" : "s"}` : ""}.${datos.estado.admin ? "" : " Sin permisos de administrador puede poner archivos en cuarentena, cerrar programas y desactivar lo que arranca solo; para bloquear IPs y puertos abre <code>iniciar-admin.cmd</code>."}</p>`;
    el.querySelectorAll("#modoResp button").forEach(b => b.onclick = async () => {
      if (b.classList.contains("on")) return;
      if (b.dataset.v === "automatico" && !(await ctx.confirmar("¿Encender la respuesta automática?",
        `Centinela actuará sin preguntarte ante incidentes ${ante}: puede poner archivos disfrazados en cuarentena, quitar programas nuevos del inicio, desactivar tareas y servicios nuevos${datos.estado.admin ? " y bloquear IPs y puertos atacados" : ""}. Nunca toca el router, este equipo ni los procesos de Windows. Todo se puede revisar y deshacer en Respuestas.`, "Encender"))) return;
      ctx.log("⚙️", b.dataset.v === "automatico" ? "Respuesta automática encendida." : "Respuesta en modo manual.");
      orden("cmd=respuestaModo&valor=" + b.dataset.v);
    });
    el.querySelectorAll("#umbral button").forEach(b => b.onclick = () => { if (!b.classList.contains("on")) orden("cmd=respuestaUmbral&valor=" + b.dataset.v); });
    const ais = el.querySelector("#aislar");
    if (ais) ais.onchange = () => orden("cmd=permitirAislar&valor=" + (ais.checked ? 1 : 0));
  }

  // Una respuesta ya ejecutada (en el incidente y en el historial)
  const RESULTADO = a => a.deshecha ? ["Deshecha", "st-closed"] : a.ok ? ["Hecha", "st-ok"] : ["No se pudo", "st-fail"];
  const quien = a => a.quien === "automática" ? "Centinela, sola" : "Tú";
  function accionHTML(a) {
    const [t, cl] = RESULTADO(a);
    return `<div class="resp-i"><span class="st ${cl}">${t}</span>
      <div><b>${esc(a.titulo)}</b> <span class="muted" style="font-size:12px">· ${quien(a)} · ${fmtDate(a.hora)}</span>
        <p>${esc(a.mensaje || "")}</p>${a.comando ? `<code>${esc(a.comando)}</code>` : ""}</div>
      ${a.ok && a.deshacer && !a.deshecha ? `<button class="btn" data-deshacer="${esc(a.id)}">Deshacer</button>` : "<span></span>"}</div>`;
  }
  function respuestasHTML(inc) {
    const sug = arr(inc.sugeridas), hechas = arr(inc.acciones);
    const abierto = inc.estado === "abierto" || inc.estado === "revisado";
    if ((!abierto || !sug.length) && !hechas.length) return "";
    const admin = datos.estado?.admin;
    // Las ya hechas (y no deshechas) no se vuelven a ofrecer: su registro aparece debajo
    const botones = abierto ? sug.filter(s => !hechas.some(a => a.accion === s.accion && a.objetivo === s.objetivo && a.ok && !a.deshecha)).map(s => {
      const falta = s.admin && !admin;
      return `<button class="btn ${falta ? "" : "primary"}" data-resp="${s.n}" ${falta ? "disabled" : ""}>${esc(s.titulo)}</button>${falta ? `<span class="adm">necesita administrador</span>` : ""}`;
    }).join("") : "";
    return `<div class="resp"><span class="resp-l">Respuesta</span>
      ${botones ? `<div class="resp-b">${botones}</div>` : ""}
      ${hechas.length ? `<div class="resp-h">${hechas.map(accionHTML).join("")}</div>` : ""}</div>`;
  }
  function enlazarDeshacer(raiz) {
    raiz.querySelectorAll("[data-deshacer]").forEach(b => b.onclick = () => {
      b.disabled = true; b.textContent = "Deshaciendo…";
      const a = arr(datos.acciones).find(x => x.id === b.dataset.deshacer);
      ctx.log("↩️", `Deshacer: ${esc(a?.titulo || "respuesta")}.`);
      orden("cmd=deshacer&id=" + encodeURIComponent(b.dataset.deshacer));
    });
  }

  // ---------- Incidentes ----------
  function pintarIncidentes() {
    const todos = arr(datos.incidentes);
    const abiertos = todos.filter(i => i.estado === "abierto" || i.estado === "revisado");
    const lista = (filtro === "abiertos" ? abiertos : todos).slice().sort((a, b) => (filtro === "abiertos" ? ORDEN[a.gravedad] - ORDEN[b.gravedad] : 0) || String(b.ultima).localeCompare(String(a.ultima)));
    $("#vista").innerHTML = `
      <div class="toolbar"><div class="sel" id="filtro"><button data-f="abiertos" class="${filtro === "abiertos" ? "on" : ""}">Abiertos<small>${abiertos.length}</small></button><button data-f="todos" class="${filtro === "todos" ? "on" : ""}">Todos<small>${todos.length}</small></button></div></div>
      ${lista.length ? lista.map(inc => {
        const [et, cl] = ESTADO[inc.estado] || ESTADO.abierto;
        const senales = arr(inc.senales);
        return `<div class="finding ${inc.gravedad}" data-id="${esc(inc.id)}">
          <div class="hd"><span class="sev ${inc.gravedad === "critica" ? "critica" : inc.gravedad}">${GRAV[inc.gravedad] || inc.gravedad}</span><span class="st ${cl}">${et}</span><span class="meta">${esc(inc.regla)} · ${esc(inc.mitre || "")}</span></div>
          <h3>${esc(inc.titulo)}</h3>
          <p>${esc(String(inc.detalle || "").replace(/\s+/g, " ").slice(0, 280))}${String(inc.detalle || "").length > 280 ? "…" : ""}</p>
          <p class="muted" style="margin-top:8px;font-size:12px;font-family:var(--mono)">Primera vez ${fmtDate(inc.primera)} · última ${fmtDate(inc.ultima)} · ${inc.veces} ${inc.veces == 1 ? "vez" : "veces"}</p>
          <p class="fix"><b>¿Cómo arreglarlo?</b>${esc(inc.arreglo || "")}</p>
          ${respuestasHTML(inc)}
          ${senales.length ? `<details style="margin-top:10px"><summary class="muted" style="cursor:pointer;font-size:12.5px">Ver las señales (${senales.length}${inc.veces > senales.length ? ` de ${inc.veces}` : ""})</summary>
            <div style="margin-top:8px;display:grid;gap:4px">${senales.map(s => `<div style="font:12px/1.5 var(--mono);color:var(--text-2);background:var(--ground);border:1px solid var(--border);border-radius:var(--r-sm);padding:6px 8px;word-break:break-all"><span class="muted">${esc(s.hora)}</span>  ${esc(String(s.texto).slice(0, 220))}</div>`).join("")}</div></details>` : ""}
          ${inc.estado === "abierto" || inc.estado === "revisado" ? `<div class="toolbar" style="margin:14px 0 0">
            ${inc.estado === "abierto" ? `<button class="btn" data-acc="revisado">Lo estoy revisando</button>` : ""}
            <button class="btn" data-acc="resuelto">Resuelto</button>
            <button class="btn" data-acc="ignorar" title="No volverá a avisar de este mismo hallazgo">Es normal, no avisar más</button></div>`
          : `<div class="toolbar" style="margin:14px 0 0"><button class="btn" data-acc="abierto">Volver a abrir</button></div>`}
        </div>`;
      }).join("") : `<div class="box ok">${filtro === "abiertos" ? "No hay incidentes abiertos. El motor sigue vigilando." : "Todavía no hubo incidentes."}</div>`}`;
    $("#vista").querySelectorAll("#filtro button").forEach(b => b.onclick = () => { filtro = b.dataset.f; pintarIncidentes(); });
    $("#vista").querySelectorAll("[data-acc]").forEach(b => b.onclick = () => {
      const id = b.closest("[data-id]").dataset.id, acc = b.dataset.acc;
      b.disabled = true;
      const titulo = arr(datos.incidentes).find(i => i.id === id)?.titulo || "";
      ctx.log(acc === "ignorar" ? "✅" : "🛡️", acc === "ignorar" ? `Marcado como normal: ${esc(titulo)}.` : `Incidente ${acc === "abierto" ? "reabierto" : "marcado como " + acc}: ${esc(titulo)}.`);
      orden(`cmd=incidente&id=${encodeURIComponent(id)}&estado=${acc}`);
    });
    $("#vista").querySelectorAll("[data-resp]").forEach(b => b.onclick = async () => {
      const inc = arr(datos.incidentes).find(i => i.id === b.closest("[data-id]").dataset.id);
      const s = arr(inc?.sugeridas).find(x => String(x.n) === b.dataset.resp);
      if (!s) return;
      if (PELIGROSAS[s.accion] && !(await ctx.confirmar(`¿${s.titulo}?`, PELIGROSAS[s.accion], "Hacerlo"))) return;
      b.disabled = true; b.textContent = "Ejecutando…";
      ctx.log("⚡", `Respuesta: ${esc(s.titulo)}.`);
      orden(`cmd=responder&id=${encodeURIComponent(inc.id)}&n=${s.n}`);
    });
    enlazarDeshacer($("#vista"));
  }

  // ---------- Historial de respuestas ----------
  function pintarRespuestas() {
    const acc = arr(datos.acciones);
    $("#vista").innerHTML = acc.length ? `<div class="tbox"><div class="tscroll"><table class="dt"><thead><tr><th>Cuándo</th><th style="min-width:280px">Qué se hizo</th><th style="min-width:180px">Por qué</th><th>Quién</th><th>Resultado</th><th></th></tr></thead><tbody>
      ${acc.map(a => { const [t, cl] = RESULTADO(a); return `<tr><td class="m" style="white-space:nowrap">${fmtDate(a.hora)}</td>
        <td><b>${esc(a.titulo)}</b><br><span class="muted" style="font-size:12px">${esc(a.mensaje || "")}</span></td>
        <td>${esc(a.incidenteTitulo || "")}</td><td>${quien(a)}</td><td><span class="st ${cl}">${t}</span></td>
        <td class="num">${a.ok && a.deshacer && !a.deshecha ? `<button class="btn" data-deshacer="${esc(a.id)}">Deshacer</button>` : ""}</td></tr>`; }).join("")}
      </tbody></table></div></div>
      <p class="muted" style="margin-top:12px;font-size:12.5px">Las respuestas de cada regla están en <code>motor\\respuestas.json</code>. Los archivos en cuarentena se guardan en <code>%LOCALAPPDATA%\\Centinela\\cuarentena</code>.</p>`
      : `<div class="box">Todavía no hubo respuestas. En modo Manual aparecen cuando pulsas una respuesta en un incidente; en Automático, cuando Centinela actúa solo.</div>`;
    enlazarDeshacer($("#vista"));
  }

  // ---------- Reglas ----------
  function pintarReglas() {
    const reglas = arr(datos.reglas);
    $("#vista").innerHTML = `<div class="tbox"><div class="tscroll"><table class="dt"><thead><tr><th>Regla</th><th>Qué busca</th><th>Tipo</th><th>Gravedad</th><th>Necesita</th><th class="num">Incidentes</th><th>Activa</th></tr></thead><tbody>
      ${reglas.map(r => `<tr><td class="m">${esc(r.id)}</td><td><b>${esc(r.nombre)}</b><br><span class="muted" style="font-size:12px">${esc(r.mitre || "")}</span></td><td>${TIPO[r.tipo] || esc(r.tipo)}</td>
        <td><span class="sev ${r.gravedad}">${GRAV[r.gravedad] || r.gravedad}</span></td><td>${r.requiere === "admin" ? `<span class="st ${datos.estado?.admin ? "st-ok" : "st-review"}">Administrador</span>` : "—"}</td>
        <td class="num">${r.disparos}</td><td><label class="switch"><input type="checkbox" data-regla="${esc(r.id)}" ${r.activa ? "checked" : ""} aria-label="Activar la regla ${esc(r.nombre)}"><span></span></label></td></tr>`).join("")}
      </tbody></table></div></div>
      <p class="muted" style="margin-top:12px;font-size:12.5px">Las reglas están en <code>motor\\reglas.json</code>. Puedes agregar reglas nuevas en ese archivo y reiniciar Centinela.</p>`;
    $("#vista").querySelectorAll("[data-regla]").forEach(c => c.onchange = () => orden(`cmd=regla&id=${encodeURIComponent(c.dataset.regla)}&activa=${c.checked ? 1 : 0}`));
  }

  // ---------- Actividad ----------
  function pintarActividad() {
    const a = arr(datos.actividad);
    $("#vista").innerHTML = `<div class="card"><div style="padding:12px 18px;font:12px/1.8 var(--mono);color:var(--text-2)">${a.length ? a.map(l => `<div>${esc(l)}</div>`).join("") : '<span class="muted">Sin actividad todavía.</span>'}</div></div>`;
  }

  function pintarVista() {
    ({ incidentes: pintarIncidentes, respuestas: pintarRespuestas, reglas: pintarReglas, actividad: pintarActividad })[pestana]();
  }
  ctx.root.querySelectorAll("#pestanas button").forEach(b => b.onclick = () => {
    pestana = b.dataset.t;
    ctx.root.querySelectorAll("#pestanas button").forEach(x => x.classList.toggle("on", x === b));
    pintarVista();
  });

  // ---------- Resumen, indicadores y hallazgo principal ----------
  function informar() {
    const abiertos = arr(datos.incidentes).filter(i => i.estado === "abierto" || i.estado === "revisado");
    const graves = abiertos.filter(i => i.gravedad === "critica" || i.gravedad === "alta");
    const e = datos.estado || {}, v = e.vigilados || {};
    const reglasActivas = arr(datos.reglas).filter(r => r.activa).length;
    const top = abiertos.slice().sort((a, b) => ORDEN[a.gravedad] - ORDEN[b.gravedad])[0];
    ctx.done(abiertos.map(i => ({ sev: i.gravedad, t: i.titulo, d: i.detalle, f: i.arreglo, r: i.mitre })), {
      title: "Incidentes abiertos", sub: e.activo ? `Motor activo · ${arr(datos.reglas).length} reglas` : "Motor detenido",
      kpis: [
        { k: "Incidentes abiertos", v: abiertos.length, lead: true, tono: graves.length ? "bad" : "", s: abiertos.length ? `${graves.length} graves` : "Todo tranquilo", sTono: abiertos.length ? (graves.length ? "bad" : "") : "ok" },
        { k: "Señales hoy", v: e.senalesHoy ?? 0, s: "eventos leídos por el motor" },
        { k: "Reglas activas", v: reglasActivas, suf: `/${arr(datos.reglas).length}`, s: e.admin ? "todas pueden funcionar" : "5 necesitan administrador", sTono: e.admin ? "" : "warn" },
        { k: "Vigilando", v: (v.puertos || 0) + (v.equipos || 0) + (v.inicio || 0) + (v.tareas || 0) + (v.sistema || 0), s: `${v.puertos || 0} puertos · ${v.equipos || 0} equipos · ${(v.inicio || 0) + (v.tareas || 0)} programas` },
        (() => { const auto = datos.config?.respuestaModo === "automatico", n = arr(datos.acciones).filter(a => hoy(a.hora) && a.ok).length;
          return { k: "Respuestas hoy", v: n, s: auto ? "modo automático" : "modo manual", sTono: auto ? "ok" : "" }; })(),
      ],
      finding: !e.activo ? "El motor no está funcionando." : top
        ? `<b>${abiertos.length} ${abiertos.length === 1 ? "incidente abierto" : "incidentes abiertos"}</b>. El más importante: <b>${esc(top.titulo)}</b>${top.veces > 1 ? ` (${top.veces} veces)` : ""}.`
        : "Todo tranquilo: ningún incidente abierto. El motor sigue vigilando en segundo plano.",
      extra: `<div class="asec"><span class="at">Cómo funciona</span><p class="muted" style="margin:0;font-size:12.5px;line-height:1.6">El motor revisa este PC y tu red aunque cierres esta página, mientras la ventana de Centinela siga abierta. Une las señales relacionadas en un solo incidente y te avisa con una notificación de Windows cuando es grave. Los incidentes se guardan en tu equipo.</p></div>`,
    });
  }

  async function cargar() {
    if (!document.body.contains(ctx.root)) return;
    try { datos = await ctx.api("motor"); } catch { $("#estado").innerHTML = '<div class="box bad" style="margin:0">No se pudo conectar con el servidor de Centinela.</div>'; return; }
    const nueva = JSON.stringify([datos.incidentes, datos.reglas, datos.actividad, datos.config, datos.acciones, datos.estado?.admin, datos.estado?.errores, datos.estado?.ciclos]);
    $("#nInc").textContent = arr(datos.incidentes).filter(i => i.estado === "abierto" || i.estado === "revisado").length;
    $("#nResp").textContent = arr(datos.acciones).length || "";
    $("#nReg").textContent = arr(datos.reglas).length;
    if (nueva !== firma) { firma = nueva; pintarEstado(); pintarRespuesta(); pintarVista(); informar(); }
  }
  await cargar();
  // Se actualiza solo: lo que cambió se vuelve a dibujar; los relojes, cada segundo
  const reloj = setInterval(() => {
    if (!document.body.contains(ctx.root)) return clearInterval(reloj);
    if (!datos?.estado?.activo) return;
    const u = $("#ultima"); if (u) u.textContent = hace(datos.estado.ultimoCiclo);
    ctx.root.querySelectorAll("[data-prox]").forEach(td => { const k = td.dataset.prox; td.textContent = k === "red" && !datos.config?.vigilarRed ? "apagado" : en(datos.estado.proximo?.[k]); });
  }, 1000);
  const sondeo = setInterval(() => { if (!document.body.contains(ctx.root)) return clearInterval(sondeo); cargar(); }, 4000);
}
