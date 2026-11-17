// Privacidad: quién usó la cámara, el micrófono y la ubicación; extensiones del navegador con sus permisos;
// y ajustes de privacidad de Windows. Todo se lee en el servidor (tarea «privacidad»); nada se cambia.
import { esc, fmtDate, SEV, secHead, esperarTarea, pedirTarea, haceRato } from "./ui.js";

const CAP = { webcam: "Cámara", microphone: "Micrófono", location: "Ubicación" };
const PERMISO = { Allow: ["Permitido", "st-ok"], Deny: ["Bloqueado", "st-closed"], Prompt: ["Sin decidir", "st-closed"] };
const ORDEN = { alta: 0, media: 1, baja: 2 };
const arr = x => x == null ? [] : Array.isArray(x) ? x : [x];
const reciente = (iso, dias) => iso && Date.now() - new Date(iso) < dias * 86400000;

export async function render(ctx) {
  ctx.root.innerHTML = `
    <div class="pcard"><div class="toolbar" style="margin:0">
      <button class="btn primary" id="leer">Revisar ahora</button>
      <label class="switch"><input type="checkbox" id="todas"><span></span>Mostrar también las apps que nunca los usaron</label>
      <span class="muted" id="st" style="font:12.5px var(--mono);margin-left:auto">Solo lectura: no cambia ningún permiso.</span>
    </div></div>
    <div id="res"></div>`;
  const $ = s => ctx.root.querySelector(s);
  let d = null;
  const vivo = () => document.body.contains(ctx.root);

  async function leer(empezar) {
    $("#leer").disabled = true;
    try {
      let t = empezar ? null : await pedirTarea("privacidad");
      if (!t?.datos || t.estado === "trabajando") t = await esperarTarea("privacidad", empezar || !t?.datos, s => $("#st").textContent = `Revisando… ${s} s`, vivo);
      if (!t.datos) throw new Error(t.mensaje || "sin datos");
      d = t.datos; $("#st").textContent = `Revisado ${haceRato(t.hora)}`; pintar();
    } catch (e) { $("#res").innerHTML = `<div class="box bad">No se pudo revisar la privacidad: ${esc(e.message)}. Abre Centinela con <code>iniciar.cmd</code>.</div>`; }
    if (vivo()) $("#leer").disabled = false;
  }

  function pintar() {
    const todas = $("#todas").checked;
    // Una fila por app con lo que usó (cámara, micrófono, ubicación)
    const porApp = new Map();
    for (const a of arr(d.apps)) {
      const k = a.ruta || a.nombre;
      if (!porApp.has(k)) porApp.set(k, { nombre: a.nombre, ruta: a.ruta, tienda: a.tienda, caps: [] });
      porApp.get(k).caps.push(a);
    }
    const apps = [...porApp.values()].map(x => ({ ...x, ultimo: x.caps.map(c => c.ultimoUso).filter(Boolean).sort().pop() || "", enUso: x.caps.some(c => c.enUso), permitido: x.caps.some(c => c.permiso === "Allow") }))
      .filter(x => todas || x.ultimo || x.enUso || x.permitido)
      .sort((a, b) => b.enUso - a.enUso || String(b.ultimo).localeCompare(String(a.ultimo)) || a.nombre.localeCompare(b.nombre));
    const enUso = arr(d.apps).filter(a => a.enUso);
    const g = d.globales || {};
    const exts = arr(d.extensiones).slice().sort((a, b) => ORDEN[a.riesgo] - ORDEN[b.riesgo] || a.nombre.localeCompare(b.nombre));
    $("#res").innerHTML = `
      ${enUso.length ? `<div class="bloque alerta" style="margin:0 0 16px"><h3>En uso ahora</h3><p>${enUso.map(a => `<b>${esc(a.nombre)}</b> está usando ${CAP[a.tipo].toLowerCase()}`).join(" · ")}. Si no lo abriste tú, ciérralo en Procesos y conexiones.</p></div>` : ""}
      <section style="margin-bottom:20px">${secHead("Cámara, micrófono y ubicación", apps.length, `Cámara ${g.webcam === "Deny" ? "bloqueada" : "permitida"} · micrófono ${g.microphone === "Deny" ? "bloqueado" : "permitido"} · ubicación ${g.location === "Deny" ? "bloqueada" : "permitida"}`)}
        ${apps.length ? `<div class="tbox"><div class="tscroll"><table class="dt filas"><thead><tr><th>App</th><th>Cámara</th><th>Micrófono</th><th>Ubicación</th><th class="num">Último uso</th></tr></thead><tbody>
          ${apps.map(x => `<tr><td><b>${esc(x.nombre)}</b>${x.tienda ? "" : `<div class="muted ruta-p">${esc(x.ruta)}</div>`}</td>
            ${["webcam", "microphone", "location"].map(t => { const c = x.caps.find(c => c.tipo === t); if (!c) return `<td class="muted">—</td>`;
              if (c.enUso) return `<td><span class="st st-fail">En uso ahora</span></td>`;
              const [pt, pc] = PERMISO[c.permiso] || ["Permitido", "st-ok"];
              return `<td><span class="st ${pc}">${pt}</span>${c.ultimoUso ? `<div class="muted" style="font-size:11.5px;margin-top:4px;white-space:nowrap">usó ${esc(fmtDate(c.ultimoUso))}</div>` : ""}</td>`; }).join("")}
            <td class="num" style="white-space:nowrap">${x.enUso ? "ahora" : x.ultimo ? esc(haceRato(x.ultimo)) : '<span class="muted">nunca</span>'}</td></tr>`).join("")}
        </tbody></table></div></div>` : `<div class="box">Ninguna app usó la cámara, el micrófono ni la ubicación.</div>`}
        <p class="muted" style="margin:10px 0 0;font-size:12.5px">Para quitar un permiso: Configuración > Privacidad y seguridad > Cámara, Micrófono o Ubicación.</p>
      </section>
      <section style="margin-bottom:20px">${secHead("Extensiones del navegador", exts.length, exts.length ? `${exts.filter(e => e.riesgo !== "baja").length} con permisos amplios` : "")}
        ${exts.length ? exts.map(e => `<div class="finding ${e.riesgo === "alta" ? "alta" : e.riesgo === "media" ? "media" : "baja"}">
          <div class="hd"><span class="sev ${e.riesgo}">${e.riesgo === "baja" ? "Pocos permisos" : SEV[e.riesgo]}</span>${e.fueraTienda ? `<span class="st st-fail">Fuera de la tienda oficial</span>` : ""}${e.manifiesto === 2 ? `<span class="st st-review">Formato antiguo (MV2)</span>` : ""}<span class="meta">${esc(e.navegador)} · ${esc(e.perfil)} · v${esc(e.version)}</span></div>
          <h3>${esc(e.nombre)}</h3>${e.descripcion ? `<p>${esc(String(e.descripcion).slice(0, 180))}</p>` : ""}
          ${arr(e.puede).length ? `<p class="fix"><b>Puede</b>${esc(arr(e.puede).join(", "))}.</p>` : `<p class="muted" style="margin-top:8px;font-size:12.5px">No pide permisos sensibles.</p>`}
        </div>`).join("") + `<p class="muted" style="margin:10px 0 0;font-size:12.5px">Para quitar una extensión, escribe <code>edge://extensions</code> o <code>chrome://extensions</code> en la barra de direcciones. Las que no usas son riesgo sin beneficio: una extensión puede cambiar de dueño y actualizarse con código malicioso.</p>`
          : `<div class="box">No se encontraron extensiones en Chrome, Edge, Brave, Vivaldi, Opera ni Firefox.</div>`}
      </section>
      <section>${secHead("Ajustes de privacidad de Windows", arr(d.ajustes).length)}
        <div class="tbox"><div class="tscroll"><table class="dt filas"><tbody>
          ${arr(d.ajustes).map(a => `<tr><td style="width:120px"><span class="st ${a.activo ? "st-review" : "st-ok"}">${a.activo ? "Activado" : "Desactivado"}</span></td>
            <td><b>${esc(a.nombre)}</b><div class="muted" style="font-size:12.5px;margin-top:2px">${esc(a.detalle)}${a.activo ? ` Para apagarlo: ${esc(a.donde)}.` : ""}</div></td></tr>`).join("")}
        </tbody></table></div></div>
      </section>`;
    informar(apps, exts, enUso);
  }

  function informar(apps, exts, enUso) {
    const conCam = arr(d.apps).filter(a => a.tipo === "webcam" && a.permiso === "Allow").length;
    const conMic = arr(d.apps).filter(a => a.tipo === "microphone" && a.permiso === "Allow").length;
    const riesgo = exts.filter(e => e.riesgo !== "baja");
    const usoMes = arr(d.apps).filter(a => a.tipo !== "location" && reciente(a.ultimoUso, 30));
    const hall = [
      ...enUso.map(a => ({ sev: "alta", t: `${a.nombre} está usando ${CAP[a.tipo].toLowerCase()} ahora`, d: "La luz de la cámara o el icono del micrófono deberían estar encendidos.", f: "Si no lo abriste tú, ciérralo y revisa el equipo.", r: "Privacidad" })),
      ...riesgo.map(e => ({ sev: e.riesgo, t: `Extensión «${e.nombre}» (${e.navegador})`, d: `Puede ${arr(e.puede).join(", ")}.${e.fueraTienda ? " No viene de la tienda oficial." : ""}`, f: "Si no la usas o no la reconoces, quítala desde la página de extensiones del navegador.", r: "Extensiones" })),
      ...arr(d.ajustes).filter(a => a.activo && a.nombre !== "Ubicación del equipo").map(a => ({ sev: "baja", t: `${a.nombre}: activado`, d: a.detalle, f: a.donde, r: "Windows" })),
    ];
    ctx.done(hall, {
      title: "Privacidad", sub: `${apps.length} apps · ${exts.length} extensiones`,
      kpis: [
        { k: "En uso ahora", v: enUso.length, lead: true, tono: enUso.length ? "bad" : "", s: enUso.length ? enUso.map(a => CAP[a.tipo]).join(", ") : "Cámara y micrófono libres", sTono: enUso.length ? "bad" : "ok" },
        { k: "Usaron cámara o micrófono", v: new Set(usoMes.map(a => a.ruta || a.nombre)).size, s: "en los últimos 30 días" },
        { k: "Pueden usar la cámara", v: conCam, s: `y ${conMic} el micrófono` },
        { k: "Extensiones", v: exts.length, s: [...new Set(exts.map(e => e.navegador))].join(", ") || "ninguna" },
        { k: "Con permisos amplios", v: riesgo.length, tono: riesgo.some(e => e.riesgo === "alta") ? "bad" : riesgo.length ? "warn" : "", s: riesgo.length ? riesgo.slice(0, 2).map(e => e.nombre).join(", ") : "ninguna", sTono: riesgo.length ? "" : "ok" },
      ],
      finding: enUso.length ? `<b>${esc(enUso[0].nombre)}</b> está usando ${CAP[enUso[0].tipo].toLowerCase()} ahora mismo.`
        : riesgo.length ? `<b>${riesgo.length} ${riesgo.length === 1 ? "extensión puede" : "extensiones pueden"}</b> leer lo que haces en el navegador. La más delicada: <b>${esc(riesgo[0].nombre)}</b>.`
        : `Nada usa la cámara ni el micrófono ahora y ninguna extensión tiene permisos amplios.`,
    });
  }

  $("#leer").onclick = () => leer(true);
  $("#todas").onchange = () => d && pintar();
  await leer(false);
}
