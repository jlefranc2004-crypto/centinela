// Forense: línea de tiempo de este equipo (descargas, escritorio, programas de inicio, tareas e instalaciones).
import { esc, findingsHTML, fmtDate, fmtSize, secHead } from "./ui.js";

const EJECUTABLE = /\.(exe|msi|bat|cmd|ps1|vbs|js|jse|wsf|scr|hta|com|pif|lnk|iso|img)$/i;
const DOBLE = /\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|txt|zip)\.(exe|scr|bat|cmd|js|vbs|hta|com|pif|lnk)$/i;
const RUTA_RARA = /\\(temp|tmp|appdata\\local\\temp|downloads|descargas|users\\public)\\|%temp%/i;
const OCULTO = /-e(nc(odedcommand)?)?\s|frombase64string|downloadstring|invoke-webrequest|iwr\s|bitsadmin|mshta|rundll32\s+javascript|certutil.+-urlcache/i;

const TIPO = { archivo: "Archivo", inicio: "Inicio automático", tarea: "Tarea programada", programa: "Programa instalado" };

export function analyze(data) {
  const out = [];
  for (const x of data.elementos) {
    if (x.tipo === "archivo") {
      if (DOBLE.test(x.nombre)) out.push({ sev: "critica", t: `Archivo con doble extensión: ${x.nombre}`, d: `En ${x.carpeta}, ${fmtDate(x.hora)}. Parece un documento pero es un programa: es un truco clásico de los correos maliciosos.`, f: "No lo abras. Analízalo con el antivirus y bórralo.", r: "MITRE ATT&CK T1036.007" });
      else if (EJECUTABLE.test(x.nombre)) out.push({ sev: "baja", t: `Programa o script descargado: ${x.nombre}`, d: `En ${x.carpeta}, ${fmtDate(x.hora)} (${fmtSize(x.tam)}).`, f: "Confirma que lo descargaste tú y que viene de un sitio oficial.", r: "Revisión de descargas" });
    }
    if (x.tipo === "inicio" || x.tipo === "tarea") {
      const cmd = x.comando || "";
      if (OCULTO.test(cmd)) out.push({ sev: "critica", t: `${TIPO[x.tipo]} con comando oculto: ${x.nombre}`, d: `Ejecuta: ${cmd.slice(0, 160)}. Usa técnicas típicas de malware (código codificado o descargas silenciosas).`, f: "Desactívalo y revisa el equipo con el antivirus.", r: x.tipo === "tarea" ? "MITRE ATT&CK T1053.005" : "MITRE ATT&CK T1547.001" });
      else if (RUTA_RARA.test(cmd)) out.push({ sev: "alta", t: `${TIPO[x.tipo]} que se ejecuta desde una carpeta temporal: ${x.nombre}`, d: `Comando: ${cmd.slice(0, 160)}. Los programas legítimos se instalan en Archivos de programa, no en Temp o Descargas.`, f: "Si no lo reconoces, desactívalo y revisa ese archivo.", r: x.tipo === "tarea" ? "MITRE ATT&CK T1053.005" : "MITRE ATT&CK T1547.001" });
    }
  }
  const inicio = data.elementos.filter(x => x.tipo === "inicio");
  if (inicio.length) out.push({ sev: "baja", t: `${inicio.length} programas arrancan solos al iniciar Windows`, d: inicio.map(x => x.nombre).slice(0, 8).join(", ") + (inicio.length > 8 ? "…" : "") + ".", f: "Desactiva en el Administrador de tareas (pestaña Inicio) los que no necesites.", r: "Persistencia · claves Run" });
  return out;
}

// Riesgo de cada evidencia para el color de su punto en la línea de tiempo
function riesgo(x) {
  if (x.tipo === "archivo") return DOBLE.test(x.nombre) ? "critica" : EJECUTABLE.test(x.nombre) ? "baja" : "";
  if (x.tipo === "inicio" || x.tipo === "tarea") return OCULTO.test(x.comando || "") ? "critica" : RUTA_RARA.test(x.comando || "") ? "alta" : "";
  return "";
}
const ETQ = { critica: '<span class="sev critica">Crítica</span>', alta: '<span class="sev alta">Alta</span>' };

export async function render(ctx) {
  ctx.root.innerHTML = `<div class="pcard"><div class="toolbar"><button class="btn primary" id="go">Reconstruir línea de tiempo</button><span class="muted" id="st" style="font-family:var(--mono);font-size:12.5px">Revisa descargas, escritorio, inicio automático, tareas e instalaciones recientes.</span></div><div id="filtros"></div></div><div id="res"></div>`;
  const st = ctx.root.querySelector("#st"), res = ctx.root.querySelector("#res"), go = ctx.root.querySelector("#go"), filtros = ctx.root.querySelector("#filtros");
  const run = async () => {
    go.disabled = true; st.textContent = "Reuniendo evidencias…";
    try {
      const data = await ctx.api("forense");
      const found = analyze(data);
      const conFecha = data.elementos.filter(x => x.hora).sort((a, b) => b.hora.localeCompare(a.hora));
      const sinFecha = data.elementos.filter(x => !x.hora);
      const detalle = x => x.comando ? `Comando: ${esc(x.comando)}${x.autor ? `<br>Autor: ${esc(x.autor)}` : ""}${x.ambito ? `<br>Ámbito: ${esc(x.ambito)}` : ""}`
        : x.editor ? `Editor: ${esc(x.editor)}` : x.ruta ? `Ruta: ${esc(x.ruta)}<br>Tamaño: ${fmtSize(x.tam)}` : "";
      const evento = x => { const r = riesgo(x); return `<div class="ev ${r}"><div class="eh">${ETQ[r] || ""}<span class="chip">${TIPO[x.tipo]}</span><b>${esc(x.nombre)}</b><time>${fmtDate(x.hora)}</time></div>${detalle(x) ? `<div class="ed">${detalle(x)}</div>` : ""}</div>`; };
      let filtro = "todos", limite = 60;
      const pintar = () => {
        const lista = conFecha.filter(x => filtro === "todos" || x.tipo === filtro);
        res.querySelector("#tl").innerHTML = lista.slice(0, limite).map(evento).join("") || '<div class="box">Sin actividad de este tipo en el período.</div>';
        res.querySelector("#mas").hidden = lista.length <= limite;
        res.querySelector("#mas").textContent = `Ver ${Math.min(60, lista.length - limite)} más`;
        filtros.querySelectorAll("button").forEach(b => b.classList.toggle("on", b.dataset.f === filtro));
      };
      const cuenta = t => data.elementos.filter(x => t === "todos" || x.tipo === t).length;
      filtros.innerHTML = `<div class="ftabs">${[["todos", "Todos"], ["archivo", "Archivos"], ["inicio", "Inicio automático"], ["tarea", "Tareas"], ["programa", "Programas"]].map(([k, n]) => `<button data-f="${k}">${n}<small>(${conFecha.filter(x => k === "todos" || x.tipo === k).length})</small></button>`).join("")}</div>`;
      filtros.querySelectorAll("button").forEach(b => b.onclick = () => { filtro = b.dataset.f; limite = 60; pintar(); });
      res.innerHTML = findingsHTML(found, "No se encontró nada sospechoso.", "Hallazgos y anomalías") +
        secHead("Línea de tiempo de evidencias", conFecha.length, "Más reciente primero") + `<div class="vtl" id="tl"></div><div class="toolbar" style="margin-top:12px"><button class="btn" id="mas" hidden></button></div>` +
        (sinFecha.length ? secHead("Programas de inicio automático", sinFecha.length, "Claves Run del registro") +
          `<div class="tbox"><div class="tscroll"><table class="dt"><thead><tr><th>Elemento</th><th>Comando</th><th>Ámbito</th><th>Riesgo</th></tr></thead><tbody>${sinFecha.map(x => { const r = riesgo(x); return `<tr><td><b>${esc(x.nombre)}</b></td><td class="m wrap">${esc(x.comando || "")}</td><td class="m">${esc(x.ambito || "")}</td><td>${ETQ[r] || '<span class="sev baja">Normal</span>'}</td></tr>`; }).join("")}</tbody></table></div></div>` : "");
      res.querySelector("#mas").onclick = () => { limite += 60; pintar(); };
      pintar();
      st.textContent = `${data.elementos.length} evidencias de ${data.equipo} desde ${fmtDate(data.desde)}.`;
      const extra = `<div class="asec"><span class="at">Evidencias revisadas</span><div class="kv" style="margin:0"><span>Total</span><span>${data.elementos.length}</span><span>Archivos</span><span>${cuenta("archivo")}</span><span>Inicio</span><span>${cuenta("inicio")}</span><span>Tareas</span><span>${cuenta("tarea")}</span><span>Programas</span><span>${cuenta("programa")}</span><span>Desde</span><span>${fmtDate(data.desde)}</span></div></div>`;
      const g = found.filter(f => f.sev === "critica" || f.sev === "alta").length;
      const kpis = [
        { k: "Evidencias", v: data.elementos.length, lead: true, s: data.equipo + ", últimos 7 días" },
        { k: "Sospechosas", v: g, tono: g ? "bad" : "", s: g ? "críticas y altas" : "Ninguna", sTono: g ? "" : "ok" },
        { k: "Archivos nuevos", v: cuenta("archivo"), s: "Descargas y Escritorio" },
        { k: "Inicio automático", v: cuenta("inicio"), s: "programas que arrancan solos" },
        { k: "Tareas programadas", v: cuenta("tarea"), s: "fuera de Microsoft" },
      ];
      ctx.done(found, { kpis, title: "Resumen forense", sub: `${data.equipo}, últimos 7 días`, extra });
      ctx.log("🕵️", `Forense: ${data.elementos.length} evidencias, ${found.length} hallazgos.`);
    } catch { st.textContent = "No se pudo conectar con el servidor de Centinela."; }
    go.disabled = false;
  };
  go.onclick = run;
  run();
}
