// Firewall de Centinela: estado del Firewall de Windows, reglas creadas por Centinela, puertos peligrosos abiertos
// y bloqueo de programas, IP o puertos (necesita abrir Centinela como administrador).
import { esc, secHead, herramienta, lista, tabla } from "./ui.js";

export async function render(ctx) {
  ctx.root.innerHTML = `<div id="est"><div class="box">Leyendo el Firewall de Windows…</div></div>
    <form class="pcard" id="fb" style="margin-top:16px"><h3 style="margin:0 0 10px;font-size:14px">Bloquear</h3>
      <div class="toolbar" style="margin:0;gap:10px">
        <select class="field short" name="tipo" style="width:auto" aria-label="Qué bloquear"><option value="programa">Un programa</option><option value="ip">Una IP o rango</option><option value="puerto">Un puerto</option></select>
        <input class="field" name="valor" placeholder="C:\\Ruta\\programa.exe" required spellcheck="false" aria-label="Qué bloquear" style="max-width:380px">
        <select class="field short" name="direccion" style="width:auto" aria-label="Dirección"><option value="salida">Que no salga a Internet</option><option value="entrada">Que no entre desde la red</option></select>
        <button class="btn primary">Bloquear</button></div>
      <p class="muted" id="msg" style="margin:10px 0 0;font-size:12.5px">Las reglas quedan en el Firewall de Windows en el grupo «Centinela» y se pueden quitar desde aquí.</p></form>
    <div id="reg"></div>`;
  const $ = s => ctx.root.querySelector(s);
  const f = $("#fb");
  f.tipo.onchange = () => { f.valor.placeholder = { programa: "C:\\Ruta\\programa.exe", ip: "203.0.113.7 o 203.0.113.0/24", puerto: "3389" }[f.tipo.value]; };
  async function cargar() {
    let d; try { d = await herramienta("firewall.ver"); } catch (e) { $("#est").innerHTML = `<div class="box bad">${esc(e.message)}</div>`; return; }
    const perf = lista(d.perfiles), riesgos = lista(d.riesgos), reglas = lista(d.reglas), apagados = perf.filter(p => !p.activo);
    $("#est").innerHTML = `${d.admin ? "" : `<div class="box" style="margin-bottom:12px">Para crear o quitar reglas abre Centinela como administrador. Puedes ver todo lo demás.</div>`}
      ${secHead("Perfiles del firewall", perf.length, d.redActual ? "Red actual: " + d.redActual : "")}
      ${tabla([["Perfil", p => `<b>${esc({ Domain: "Dominio", Private: "Privada", Public: "Pública" }[p.nombre] || p.nombre)}</b>`], ["Estado", p => `<span class="st ${p.activo ? "st-ok" : "st-fail"}">${p.activo ? "Encendido" : "Apagado"}</span>`], ["Lo que entra", p => esc(p.entrada === "Block" || p.entrada === "NotConfigured" ? "Se bloquea si no hay regla" : "Se permite")], ["Lo que sale", p => esc(p.salida === "Block" ? "Se bloquea si no hay regla" : "Se permite")]], perf)}`;
    $("#reg").innerHTML = `<section style="margin-top:18px">${secHead("Reglas de Centinela", reglas.length)}
      ${reglas.length ? tabla([["Regla", r => `<b>${esc(r.nombre)}</b><div class="muted" style="font-size:12px">${esc([r.programa, r.ip, r.puerto && "puerto " + r.puerto].filter(Boolean).join(" · "))}</div>`], ["Dirección", r => esc(r.direccion)], ["Estado", r => `<span class="st ${r.activa ? "st-ok" : "st-closed"}">${r.activa ? "Activa" : "Desactivada"}</span>`], ["", r => d.admin ? `<button class="btn" data-quitar="${esc(r.id)}">Quitar</button>` : "", "num"]], reglas) : `<div class="box">Todavía no hay reglas de Centinela.</div>`}</section>
      <section style="margin-top:18px">${secHead("Puertos peligrosos abiertos por reglas de Windows", riesgos.length)}
      ${riesgos.length ? tabla([["Puerto", r => `<b class="mono">${r.puerto}</b> ${esc(r.servicio)}`], ["Desde", r => esc(r.desde)], ["Regla", r => esc(r.regla)]], riesgos) : `<div class="box ok">Ninguna regla deja entrar por puertos peligrosos (escritorio remoto, carpetas compartidas, bases de datos...).</div>`}</section>`;
    ctx.root.querySelectorAll("[data-quitar]").forEach(b => b.onclick = async () => {
      if (!(await ctx.confirmar("¿Quitar esta regla?", "El firewall dejará de bloquear eso.", "Quitar"))) return;
      const r = await herramienta("firewall.quitar", { id: b.dataset.quitar }).catch(e => ({ mensaje: e.message })); ctx.log(r.ok ? "🧱" : "⚠️", esc(r.mensaje)); cargar();
    });
    const hall = [...apagados.map(p => ({ sev: "alta", t: `Firewall apagado en la red ${p.nombre}`, d: "Cualquier equipo de esa red puede conectarse a los programas que escuchan en este PC.", f: "Enciéndelo en Seguridad de Windows → Firewall y protección de red.", r: "CIS 9.1" })),
      ...riesgos.filter(r => r.desde === "cualquier lugar").map(r => ({ sev: [3389, 445, 23, 5900].includes(r.puerto) ? "alta" : "media", t: `Puerto ${r.puerto} (${r.servicio}) abierto a cualquier lugar`, d: `La regla «${r.regla}» deja entrar desde cualquier red.`, f: "Limita la regla a tu red local o desactívala si no se usa.", r: "CIS 4.4" }))];
    ctx.done(hall, { title: "Firewall", sub: d.admin ? "Con permisos de administrador" : "Solo lectura",
      kpis: [{ k: "Perfiles encendidos", v: `${perf.length - apagados.length}/${perf.length}`, lead: true, tono: apagados.length ? "bad" : "", s: apagados.length ? "hay redes sin firewall" : "todas las redes", sTono: apagados.length ? "" : "ok" },
        { k: "Reglas de Centinela", v: reglas.length, s: "bloqueos propios" }, { k: "Puertos peligrosos", v: riesgos.length, tono: riesgos.length ? "warn" : "", s: "abiertos por reglas" }, { k: "Permisos", v: d.admin ? "Administrador" : "Normales", s: d.admin ? "puede bloquear" : "solo ver" }] });
  }
  f.onsubmit = async e => {
    e.preventDefault();
    const r = await herramienta("firewall.bloquear", { tipo: f.tipo.value, valor: f.valor.value, direccion: f.direccion.value }).catch(e => ({ mensaje: e.message }));
    $("#msg").textContent = r.mensaje; $("#msg").style.color = r.ok ? "var(--pill-ok)" : "var(--pill-bad)";
    ctx.log(r.ok ? "🧱" : "⚠️", esc(r.mensaje)); if (r.ok) { f.valor.value = ""; cargar(); }
  };
  await cargar();
}
