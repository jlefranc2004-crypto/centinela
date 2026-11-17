// Logs y ataques: analiza los eventos de Windows de los últimos 14 días (vía /api/logs).
import { esc, findingsHTML, fmtDate, secHead } from "./ui.js";

const RUTA_RARA_BASE = /\\(temp|tmp|appdata|downloads|descargas|users\\public)\\/i;
const RUTA_CONFIABLE = /\\ProgramData\\Microsoft\\Windows Defender\\|\\Windows\\(System32|SysWOW64|WinSxS)\\/i;
const RUTA_RARA = { test: r => RUTA_RARA_BASE.test(r) && !RUTA_CONFIABLE.test(r) };
// Bloques que Windows genera solo al usar sus propios comandos (por ejemplo, los que usa Centinela para leer la red).
const PS_INTERNO = /__cmdletization|Microsoft\.PowerShell\.Cmdletization|CmdletizationClassName/;
const LOCAL = new Set(["-", "", "127.0.0.1", "::1"]);

export function analyze(data) {
  const out = [];
  const ev = data.eventos || [];
  const of = t => ev.filter(e => e.tipo === t);

  // Fuerza bruta: 10 o más fallos desde la misma IP; y si después hubo un acceso exitoso, es crítico.
  const fallos = of("fallo"), exitos = of("exito");
  const porIp = {};
  for (const e of fallos) (porIp[e.datos.ip || "-"] ??= []).push(e);
  for (const [ip, lista] of Object.entries(porIp)) {
    if (lista.length < 10) continue;
    const ultimo = lista.map(e => e.hora).sort().at(-1);
    const usuarios = [...new Set(lista.map(e => e.datos.usuario))].slice(0, 4).join(", ");
    const entro = exitos.find(s => s.datos.ip === ip && s.hora > lista.map(e => e.hora).sort()[0]);
    out.push(entro
      ? { sev: "critica", t: `Fuerza bruta y luego acceso exitoso desde ${ip}`, d: `${lista.length} intentos fallidos (${usuarios}) y después la cuenta «${entro.datos.usuario}» entró el ${fmtDate(entro.hora)}.`, f: "Cambia la contraseña de esa cuenta, revisa qué hizo la sesión y bloquea la IP.", r: "MITRE ATT&CK T1110 · eventos 4625 y 4624" }
      : { sev: "alta", t: `${lista.length} intentos fallidos de contraseña desde ${LOCAL.has(ip) ? "este equipo" : ip}`, d: `Cuentas probadas: ${usuarios}. Último intento: ${fmtDate(ultimo)}.`, f: "Si no fuiste tú, bloquea esa IP y activa el bloqueo de cuenta tras varios intentos.", r: "MITRE ATT&CK T1110 · evento 4625" });
  }
  for (const e of exitos.filter(e => e.datos.tipo === "10")) {
    out.push({ sev: "media", t: `Inicio de sesión por Escritorio remoto: ${e.datos.usuario}`, d: `Desde ${e.datos.ip}, el ${fmtDate(e.hora)}.`, f: "Confirma que fue alguien autorizado.", r: "Evento 4624, tipo 10 (RDP)" });
  }
  for (const e of of("usuario")) {
    out.push({ sev: "alta", t: `Se creó la cuenta «${e.datos.usuario}»`, d: `La creó ${e.datos.por} el ${fmtDate(e.hora)}.`, f: "Si nadie la pidió, desactívala y revisa quién la creó.", r: "MITRE ATT&CK T1136 · evento 4720" });
  }
  for (const e of of("grupo")) {
    const admin = /administra/i.test(e.datos.grupo);
    out.push({ sev: admin ? "alta" : "media", t: `Alguien fue agregado al grupo «${e.datos.grupo}»`, d: `Lo hizo ${e.datos.por} el ${fmtDate(e.hora)}.`, f: admin ? "Un administrador nuevo es un cambio importante: confirma que fue autorizado." : "Confirma que el cambio fue autorizado.", r: "MITRE ATT&CK T1098 · evento 4732" });
  }
  const borrados = of("borrado");
  if (borrados.length) {
    const cuales = borrados.map(e => (e.datos.registro || "Registro").replace(/^Se borró el archivo de registro\s*/i, "").replace(/\.$/, ""));
    const quien = [...new Set(borrados.map(e => e.datos.por).filter(Boolean))].join(", ");
    out.push({ sev: "alta", t: borrados.length > 1 ? `Se borraron ${borrados.length} registros de eventos` : "Se borró un registro de eventos", d: `${cuales.join(", ")}, el ${fmtDate(borrados.map(e => e.hora).sort().at(-1))}${quien ? " por " + quien : ""}. Borrar registros es una técnica para esconder rastros, aunque también puede hacerlo una herramienta de limpieza.`, f: "Si no lo hiciste tú ni un programa de limpieza, investiga qué pasó antes de esa hora.", r: "MITRE ATT&CK T1070 · eventos 1102 y 104" });
  }
  for (const e of of("servicio")) {
    const rara = RUTA_RARA.test(e.datos.ruta);
    if (rara) out.push({ sev: "alta", t: `Servicio instalado desde una carpeta inusual: ${e.datos.nombre}`, d: `Ruta: ${e.datos.ruta}. Los servicios legítimos casi nunca se instalan desde carpetas temporales o de usuario.`, f: "Revisa el archivo con el antivirus y desinstala el servicio si no lo reconoces.", r: "MITRE ATT&CK T1543 · evento 7045" });
  }
  const servicios = of("servicio").filter(e => !RUTA_RARA.test(e.datos.ruta));
  if (servicios.length) {
    // Un mismo driver se reinstala muchas veces (por ejemplo, antitrampas de juegos): se muestra una vez con su conteo.
    const porNombre = {};
    for (const e of servicios) porNombre[e.datos.nombre] = (porNombre[e.datos.nombre] || 0) + 1;
    const nombres = Object.entries(porNombre).map(([n, c]) => c > 1 ? `${n} (${c} veces)` : n);
    out.push({ sev: "baja", t: `${nombres.length} servicios o drivers instalados en los últimos 14 días`, d: nombres.slice(0, 6).join(", ") + (nombres.length > 6 ? "…" : "") + ". Ninguno desde una carpeta sospechosa.", f: "Solo revisa que reconozcas los programas.", r: "Evento 7045" });
  }
  const ps = of("powershell").filter(e => !PS_INTERNO.test(e.datos.script));
  if (ps.length) {
    const ejemplos = ps.slice(0, 2).map(e => `${fmtDate(e.hora)}: «${e.datos.script.replace(/\s+/g, " ").slice(0, 110)}…»`).join(" ");
    out.push({ sev: "media", t: ps.length > 1 ? `Windows marcó ${ps.length} scripts de PowerShell como sospechosos` : "Windows marcó un script de PowerShell como sospechoso", d: ejemplos, f: "Revisa si reconoces esos scripts. Los atacantes usan PowerShell para descargar y ejecutar código.", r: "MITRE ATT&CK T1059.001 · evento 4104" });
  }
  for (const e of of("defender")) {
    out.push({ sev: "alta", t: "Microsoft Defender detectó una amenaza", d: `${fmtDate(e.hora)}: ${e.datos.detalle.slice(0, 220)}`, f: "Abre Seguridad de Windows y confirma que la amenaza fue eliminada.", r: "Defender · evento " + e.id });
  }
  return out;
}

const TIPO_EV = { fallo: "Contraseña fallida", exito: "Inicio de sesión", usuario: "Cuenta creada", grupo: "Cambio de grupo", borrado: "Registro borrado", servicio: "Servicio instalado", powershell: "Script de PowerShell", defender: "Alerta de Defender" };

export async function render(ctx) {
  ctx.root.innerHTML = `<div class="pcard"><div class="toolbar"><button class="btn primary" id="go">Analizar eventos de Windows</button><span class="muted" id="st" style="font-family:var(--mono);font-size:12.5px">Lee los últimos 14 días de este equipo.</span></div></div><div id="res"></div>`;
  const st = ctx.root.querySelector("#st"), res = ctx.root.querySelector("#res"), go = ctx.root.querySelector("#go");
  const run = async () => {
    go.disabled = true; st.textContent = "Leyendo eventos… puede tardar unos segundos.";
    try {
      const data = await ctx.api("logs");
      const found = analyze(data);
      const aviso = data.seguridad ? "" : `<div class="warncard"><svg class="i" viewBox="0 0 24 24"><path d="M12 3l9 16H3L12 3z"/><path d="M12 10v4M12 17v.5"/></svg><div><span class="wt">Falta el registro de Seguridad</span>Sin permisos de administrador Centinela no puede leer el <b>registro de Seguridad</b> (inicios de sesión, intentos fallidos, cuentas nuevas). Abre <code>iniciar-admin.cmd</code> para incluirlo.</div></div>`;
      const recientes = [...data.eventos].sort((a, b) => b.hora.localeCompare(a.hora)).slice(0, 25);
      res.innerHTML = aviso + findingsHTML(found, "No se encontraron señales de ataque en los eventos revisados.") +
        secHead("Eventos revisados", data.eventos.length, "Los 25 más recientes") +
        (recientes.length ? `<div class="tbox"><div class="tscroll"><table class="dt"><thead><tr><th>Hora</th><th>Tipo de evento</th><th>Detalle técnico</th></tr></thead><tbody>${recientes.map(e => `<tr><td class="m" style="white-space:nowrap">${fmtDate(e.hora)}</td><td>${esc(TIPO_EV[e.tipo] || e.tipo)}</td><td class="m wrap">Evento ${esc(e.id)} :: ${esc(Object.values(e.datos).filter(Boolean).join(" · ").slice(0, 140))}</td></tr>`).join("")}</tbody></table></div></div>` : '<div class="box">Sin eventos en el período.</div>');
      st.textContent = `Analizado: ${data.eventos.length} eventos desde ${fmtDate(data.desde)}.`;
      const por = t => data.eventos.filter(e => t.includes(e.tipo)).length;
      const cobertura = `<div class="asec"><span class="at">Registros revisados</span><div class="cov">
        <div>Sistema<b style="color:var(--ok)">${data.eventos.filter(e => e.id == 7045 || e.id == 104).length} eventos</b></div><div>PowerShell<b style="color:var(--ok)">${por(["powershell"])} eventos</b></div>
        <div>Defender<b style="color:var(--ok)">${por(["defender"])} eventos</b></div><div>Seguridad<b style="color:${data.seguridad ? "var(--ok)" : "var(--prog)"}">${data.seguridad ? por(["fallo", "exito", "usuario", "grupo"]) + " eventos" : "Sin permiso"}</b></div></div></div>`;
      const cuenta = t => data.eventos.filter(e => e.tipo === t).length, g = found.filter(f => f.sev === "critica" || f.sev === "alta").length;
      const kpis = [
        { k: "Eventos revisados", v: data.eventos.length, lead: true, s: "desde " + fmtDate(data.desde) },
        { k: "Hallazgos graves", v: g, tono: g ? "bad" : "", s: g ? "críticos y altos" : "Ninguno", sTono: g ? "" : "ok" },
        data.seguridad ? { k: "Contraseñas fallidas", v: cuenta("fallo"), tono: cuenta("fallo") >= 10 ? "warn" : "" } : { k: "Contraseñas fallidas", v: "—", s: "Requiere administrador", sTono: "warn" },
        { k: "Servicios instalados", v: cuenta("servicio"), s: "últimos 14 días" },
        { k: "Alertas de Defender", v: cuenta("defender"), tono: cuenta("defender") ? "bad" : "", s: cuenta("defender") ? "revisa Seguridad de Windows" : "Ninguna", sTono: cuenta("defender") ? "" : "ok" },
      ];
      ctx.done(found, { kpis, title: "Resumen de eventos", sub: data.seguridad ? "Incluye el registro de Seguridad" : "Sin registro de Seguridad (requiere administrador)", extra: cobertura });
      ctx.log("📜", `Logs analizados: ${data.eventos.length} eventos, ${found.length} hallazgos.`);
    } catch { st.textContent = "No se pudo conectar con el servidor de Centinela."; }
    go.disabled = false;
  };
  go.onclick = run;
  run();
}
