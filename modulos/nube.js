// Nube: revisa archivos de configuración (AWS, Azure, Google Cloud, Terraform, Kubernetes, GitHub Actions),
// registros exportados (CloudTrail, Microsoft Entra, Microsoft 365, Google Workspace) y los servicios de nube
// que se usan en este PC sin control («nube en la sombra»). No se conecta a ninguna nube ni usa API.
import { esc, findingsHTML, secHead, fmtSize, fmtDate, SEV, esperarTarea, pedirTarea, haceRato } from "./ui.js";
import { analizarConfig, analizarRegistros, NOMBRE_CONFIG, NOMBRE_REGISTRO } from "./nube-reglas.js";

const VEREDICTO = { peligroso: ["Peligroso", "st-fail"], sospechoso: ["Para revisar", "st-review"], limpio: ["Sin problemas graves", "st-ok"] };
const ORDEN = { critica: 0, alta: 1, media: 2, baja: 3 };
const arr = x => x == null ? [] : Array.isArray(x) ? x : [x];

// Zona para soltar uno o varios archivos
function zona(el, { accept, texto, sub, varios }, alSoltar) {
  el.className = "drop zone big"; el.tabIndex = 0;
  el.innerHTML = `<span class="ico"><svg class="i" viewBox="0 0 24 24"><path d="M12 16V4M7 9l5-5 5 5"/><path d="M4 16v3a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1v-3"/></svg></span>
    <span class="dt1">${esc(texto)}</span><span class="muted">${esc(sub)}</span><span class="pill">Elegir ${varios ? "archivos" : "archivo"}</span><input type="file" accept="${esc(accept)}" ${varios ? "multiple" : ""} hidden>`;
  const input = el.querySelector("input");
  el.onclick = () => input.click();
  el.onkeydown = e => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); input.click(); } };
  input.onchange = () => input.files.length && alSoltar([...input.files]);
  el.ondragover = e => { e.preventDefault(); el.classList.add("over"); };
  el.ondragleave = () => el.classList.remove("over");
  el.ondrop = e => { e.preventDefault(); el.classList.remove("over"); if (e.dataTransfer.files.length) alSoltar([...e.dataTransfer.files]); };
}
const leerTexto = async f => { const b = new Uint8Array(await f.arrayBuffer()); let t = new TextDecoder("utf-8").decode(b); if ((t.slice(0, 2e5).match(/�/g) || []).length > 20) t = new TextDecoder("windows-1252").decode(b); return t.replace(/^﻿/, ""); };

export async function render(ctx) {
  ctx.root.innerHTML = `
    <div class="tabs big" role="tablist"><button class="on" data-t="config">Configuración</button><button data-t="registros">Registros</button><button data-t="servicios">Servicios en uso</button></div>
    <section data-s="config" class="pcard">
      <div id="dzc"></div>
      <p class="muted" style="margin:12px 0 0;font-size:12.5px">Políticas de AWS IAM y de Google Cloud, plantillas de CloudFormation, Terraform (<code>.tf</code>), Azure (ARM y Bicep), Kubernetes y GitHub Actions (<code>.yml</code>). Busca puertos abiertos a Internet, permisos totales, almacenamiento público, bases de datos expuestas y contraseñas escritas en el código. Se analiza aquí mismo, sin conectarse a tu nube.</p>
    </section>
    <section data-s="registros" class="pcard" hidden>
      <div id="dzr"></div>
      <details style="margin-top:12px"><summary class="muted" style="cursor:pointer;font-size:13px">Cómo exportar los registros de cada nube</summary>
        <ul class="muted" style="font-size:12.5px;line-height:1.7;margin:8px 0 0;padding-left:18px">
          <li><b>AWS CloudTrail:</b> en la consola de AWS, CloudTrail &gt; Historial de eventos &gt; Descargar eventos &gt; JSON. También sirven los archivos que CloudTrail guarda en S3.</li>
          <li><b>Microsoft Entra (inicios de sesión):</b> Entra &gt; Supervisión &gt; Registros de inicio de sesión &gt; Descargar (CSV o JSON).</li>
          <li><b>Microsoft 365 (auditoría):</b> portal de Microsoft Purview &gt; Auditoría &gt; buscar &gt; Exportar.</li>
          <li><b>Google Workspace:</b> consola de administración &gt; Informes &gt; Auditoría e investigación &gt; elegir el registro &gt; Exportar (CSV).</li>
        </ul></details>
    </section>
    <section data-s="servicios" class="pcard" hidden>
      <div class="toolbar" style="margin:0"><button class="btn primary" id="leerNube">Revisar ahora</button><span class="muted" id="stn" style="font:12.5px var(--mono)"></span></div>
    </section>
    <div id="res"></div>`;
  const $ = s => ctx.root.querySelector(s);
  const vivo = () => document.body.contains(ctx.root);
  const guardado = { config: null, registros: null, servicios: null };
  let pestana = "config";
  const pintar = () => { const g = guardado[pestana]; if (!g) { $("#res").innerHTML = ""; return; } ({ config: pintarConfig, registros: pintarRegistros, servicios: pintarServicios })[pestana](g); };
  ctx.root.querySelectorAll(".tabs button").forEach(b => b.onclick = () => {
    ctx.root.querySelectorAll(".tabs button").forEach(x => x.classList.toggle("on", x === b));
    ctx.root.querySelectorAll("section[data-s]").forEach(s => s.hidden = s.dataset.s !== b.dataset.t);
    pestana = b.dataset.t; pintar();
    if (pestana === "servicios" && !guardado.servicios) leerServicios(false);
  });

  // ---------- Configuración ----------
  zona($("#dzc"), { accept: ".json,.tf,.yaml,.yml,.bicep,.template", texto: "Suelta aquí archivos de configuración de tu nube", sub: "Terraform, CloudFormation, IAM, Azure, Kubernetes o GitHub Actions", varios: true }, async archivos => {
    const res = [];
    for (const f of archivos.slice(0, 50)) {
      if (f.size > 20 * 1048576) { res.push({ f, error: "pesa más de 20 MB" }); continue; }
      try { res.push({ f, r: analizarConfig(f.name, await leerTexto(f)) }); } catch (e) { res.push({ f, error: e.message }); }
    }
    guardado.config = res; pintar();
    const graves = res.reduce((n, x) => n + arr(x.r?.hallazgos).filter(h => ORDEN[h.sev] <= 1).length, 0);
    ctx.log(graves ? "⚠️" : "✅", `Configuración de nube: ${res.length} ${res.length === 1 ? "archivo revisado" : "archivos revisados"}, ${graves} ${graves === 1 ? "hallazgo grave" : "hallazgos graves"}.`);
  });
  function pintarConfig(res) {
    $("#res").innerHTML = res.map(({ f, r, error }) => {
      if (error) return `<div class="box bad">${esc(f.name)}: no se pudo leer (${esc(error)}).</div>`;
      const [vt, vc] = VEREDICTO[r.veredicto];
      return `<section style="margin-bottom:18px"><div class="pcard" style="margin-bottom:10px"><div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap">
          <b>${esc(f.name)}</b><span class="st">${esc(NOMBRE_CONFIG[r.tipo])}</span>${r.tipo === "desconocido" ? "" : `<span class="st ${vc}">${vt}</span>`}<span class="muted mono" style="font-size:12px;margin-left:auto">${fmtSize(f.size)}</span></div>
          ${r.tipo === "desconocido" ? `<p class="muted" style="margin:8px 0 0;font-size:12.5px">No es un formato que Centinela sepa revisar todavía (Terraform, CloudFormation, IAM, Azure ARM/Bicep, Kubernetes, GitHub Actions o política de Google Cloud).</p>` : ""}</div>
        ${r.tipo === "desconocido" ? "" : findingsHTML(r.hallazgos, "No se encontraron puertos abiertos a Internet, permisos excesivos, recursos públicos ni secretos.", "")}</section>`;
    }).join("");
    const todos = res.flatMap(x => arr(x.r?.hallazgos).map(h => ({ ...h, r: `${x.f.name} · ${h.r || ""}` })));
    const t = s => todos.filter(x => x.sev === s).length;
    ctx.done(todos, {
      title: "Configuración de nube", sub: `${res.length} ${res.length === 1 ? "archivo" : "archivos"}`,
      kpis: [
        { k: "Archivos", v: res.length, lead: true, s: [...new Set(res.map(x => x.r && NOMBRE_CONFIG[x.r.tipo]).filter(Boolean))].slice(0, 2).join(", ") },
        { k: "Críticos", v: t("critica"), tono: t("critica") ? "bad" : "", s: "arreglar ya" },
        { k: "Altos", v: t("alta"), tono: t("alta") ? "warn" : "" },
        { k: "Medios", v: t("media") },
        { k: "Bajos", v: t("baja") },
      ],
      finding: todos.length ? `<b>${todos.length} ${todos.length === 1 ? "problema" : "problemas"}</b> en la configuración. El más grave: <b>${esc(todos.sort((a, b) => ORDEN[a.sev] - ORDEN[b.sev])[0].t)}</b>.` : "La configuración revisada no tiene problemas conocidos.",
    });
  }

  // ---------- Registros ----------
  zona($("#dzr"), { accept: ".json,.csv,.ndjson,.jsonl,.log,.txt", texto: "Suelta aquí un registro exportado de tu nube", sub: "AWS CloudTrail, Microsoft Entra, Microsoft 365 o Google Workspace" }, async ([f]) => {
    if (f.size > 200 * 1048576) { $("#res").innerHTML = `<div class="box bad">El registro pesa más de 200 MB.</div>`; return; }
    $("#res").innerHTML = `<div class="box">Leyendo ${esc(f.name)} (${fmtSize(f.size)})…</div>`;
    try {
      const r = analizarRegistros(f.name, await leerTexto(f));
      if (r.tipo === "desconocido") throw new Error("no se reconoce el formato. Sirven CloudTrail (JSON), inicios de sesión de Entra (CSV o JSON), auditoría de Microsoft 365 (CSV) y auditoría de Google Workspace (CSV)");
      guardado.registros = { f, r }; pintar();
      ctx.log(r.veredicto === "limpio" ? "✅" : "⚠️", `Registro ${esc(NOMBRE_REGISTRO[r.tipo])}: ${r.eventos} eventos, ${r.hallazgos.length} hallazgos.`);
    } catch (e) { $("#res").innerHTML = `<div class="box bad">No se pudo analizar: ${esc(e.message)}.</div>`; }
  });
  function pintarRegistros({ f, r }) {
    const [vt, vc] = VEREDICTO[r.veredicto];
    $("#res").innerHTML = `<div class="pcard"><div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap"><span class="st ${vc}">${vt}</span><b>${esc(NOMBRE_REGISTRO[r.tipo])}</b><span class="muted mono" style="font-size:12px;margin-left:auto">${esc(f.name)}</span></div>
        <dl class="ficha" style="margin-top:12px"><dt>Eventos</dt><dd>${r.eventos.toLocaleString("es-PA")}</dd><dt>Desde</dt><dd>${r.desde ? esc(fmtDate(r.desde)) : "—"}</dd><dt>Hasta</dt><dd>${r.hasta ? esc(fmtDate(r.hasta)) : "—"}</dd></dl></div>
      ${findingsHTML(r.hallazgos, "No se encontraron señales de ataque ni cambios peligrosos en este registro.", "Lo que encontró")}`;
    const t = s => r.hallazgos.filter(x => x.sev === s).length;
    ctx.done(r.hallazgos, {
      title: NOMBRE_REGISTRO[r.tipo], sub: `${r.eventos} eventos`,
      kpis: [
        { k: "Veredicto", v: vt, lead: true, tono: r.veredicto === "peligroso" ? "bad" : r.veredicto === "sospechoso" ? "warn" : "", s: `puntaje ${r.puntaje}/100`, sTono: r.veredicto === "limpio" ? "ok" : "" },
        { k: "Eventos", v: r.eventos, s: "revisados" },
        { k: "Críticos", v: t("critica"), tono: t("critica") ? "bad" : "" },
        { k: "Altos", v: t("alta"), tono: t("alta") ? "warn" : "" },
        { k: "Medios y bajos", v: t("media") + t("baja") },
      ],
      finding: r.hallazgos.length ? `<b>${vt}</b>. Lo más grave: <b>${esc([...r.hallazgos].sort((a, b) => ORDEN[a.sev] - ORDEN[b.sev])[0].t)}</b>.` : "Sin señales de ataque en este registro.",
    });
  }

  // ---------- Servicios en uso (nube en la sombra) ----------
  async function leerServicios(empezar) {
    const b = $("#leerNube"); b.disabled = true;
    try {
      let t = await pedirTarea("nube");
      if (empezar || !t.datos) t = await esperarTarea("nube", t.estado !== "trabajando", s => $("#stn").textContent = `Revisando… ${s} s`, vivo);
      else if (t.estado === "trabajando") t = await esperarTarea("nube", false, null, vivo);
      if (!t.datos) throw new Error(t.mensaje || "sin datos");
      guardado.servicios = { ...t.datos, hora: t.hora };
      if (pestana === "servicios") pintar();
    } catch (e) { if (pestana === "servicios") $("#res").innerHTML = `<div class="box bad">No se pudo revisar: ${esc(e.message)}. Abre Centinela con <code>iniciar.cmd</code>.</div>`; }
    if (vivo()) b.disabled = false;
  }
  function pintarServicios(d) {
    const s = arr(d.servicios), cats = [...new Set(s.map(x => x.categoria))];
    $("#stn").textContent = `Revisado ${haceRato(d.hora)}${d.admin ? " · programas y sitios web" : " · solo programas (para ver también los sitios web, abre Centinela como administrador)"}`;
    $("#res").innerHTML = s.length ? cats.map(c => {
      const l = s.filter(x => x.categoria === c), x0 = l[0];
      return `<section style="margin-bottom:18px">${secHead(x0.categoriaNombre, l.length, x0.riesgo === "alta" ? "Revisar ya" : x0.riesgo === "media" ? "Revisar" : "Informativo")}
        <p class="muted" style="margin:-4px 0 10px;font-size:12.5px">${esc(x0.consejo)}</p>
        <div class="tbox"><div class="tscroll"><table class="dt"><thead><tr><th>Servicio</th><th>Dónde se vio</th><th>Primera vez</th><th>Última vez activo</th></tr></thead><tbody>
        ${l.map(x => `<tr><td><b>${esc(x.nombre)}</b></td>
          <td>${[x.abierto ? `<span class="st ${x.riesgo === "alta" ? "st-fail" : "st-timer"}">Abierto ahora</span>` : "", x.instalado ? `<span class="st">Instalado</span>` : "", x.web ? `<span class="st">${x.webAhora ? "Visitado hace poco" : "Visitado"}</span>` : ""].filter(Boolean).join(" ") || '<span class="muted">Ya no aparece</span>'}</td>
          <td class="m">${esc(fmtDate(x.primera))}</td><td class="m">${x.ultima ? esc(haceRato(x.ultima)) : "—"}</td></tr>`).join("")}
        </tbody></table></div></div></section>`;
    }).join("") + `<p class="muted" style="font-size:12.5px">Solo se guarda el nombre del servicio y cuándo se vio, nunca qué se hizo en él. En una empresa, avisa a los empleados de que el equipo se revisa.</p>`
      : `<div class="box ok">No se ven servicios de IA, envío de archivos, acceso remoto ni túneles en este PC.</div>`;
    const remoto = s.filter(x => x.categoria === "remoto"), abiertosRemoto = remoto.filter(x => x.abierto);
    const hall = s.filter(x => x.riesgo !== "baja").map(x => ({ sev: x.categoria === "remoto" && x.abierto ? "alta" : x.riesgo === "alta" ? "media" : "baja", t: `${x.nombre} (${x.categoriaNombre.toLowerCase()})`, d: `${x.abierto ? "Está abierto ahora. " : ""}${x.instalado ? "Está instalado. " : ""}${x.web ? "Se visitó su sitio web." : ""}`, f: x.consejo, r: "Nube en la sombra" }));
    ctx.done(hall, {
      title: "Servicios de nube en uso", sub: d.admin ? "Programas y sitios web" : "Programas instalados y abiertos",
      kpis: [
        { k: "Servicios", v: s.length, lead: true, s: "de nube detectados" },
        { k: "Acceso remoto", v: remoto.length, tono: abiertosRemoto.length ? "bad" : remoto.length ? "warn" : "", s: abiertosRemoto.length ? `${abiertosRemoto.length} abierto ahora` : "ninguno abierto", sTono: abiertosRemoto.length ? "bad" : "" },
        { k: "Inteligencia artificial", v: s.filter(x => x.categoria === "ia").length, s: "pueden recibir datos" },
        { k: "Archivos", v: s.filter(x => x.categoria === "archivos").length, s: "almacenamiento y envío" },
        { k: "Túneles y VPN", v: s.filter(x => x.categoria === "tunel").length, tono: s.some(x => x.categoria === "tunel") ? "warn" : "" },
      ],
      finding: abiertosRemoto.length ? `<b>${esc(abiertosRemoto[0].nombre)}</b> (acceso remoto) está abierto ahora. Si nadie de soporte lo está usando, ciérralo.`
        : s.length ? `<b>${s.length} ${s.length === 1 ? "servicio de nube" : "servicios de nube"}</b> en este PC, ${s.filter(x => x.categoria === "ia").length} de inteligencia artificial.` : "No se ven servicios de nube sin control en este PC.",
    });
  }
  $("#leerNube").onclick = () => leerServicios(true);
}
