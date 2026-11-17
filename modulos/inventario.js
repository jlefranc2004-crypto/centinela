// Equipos y Wi-Fi: inventario de los equipos que aparecen en la red (con nombre y conocido/desconocido)
// y las redes Wi-Fi de alrededor, las guardadas y las que imitan a otra. Escanear usa las tareas «red» y «wifi».
import { esc, fmtDate, SEV, secHead, pedirTarea, esperarTarea, haceRato } from "./ui.js";

const arr = x => x == null ? [] : Array.isArray(x) ? x : [x];
const NIVEL = { abierta: ["Abierta", "st-fail"], wep: ["WEP", "st-fail"], debil: ["WPA débil", "st-review"], buena: ["WPA2", "st-ok"], fuerte: ["WPA3", "st-ok"], otra: ["Otra", "st-closed"] };
const POST = { method: "POST", headers: { "X-Centinela": "1" } };

// Qué tipo de equipo parece, con lo que se sabe (fabricante, puertos abiertos, UPnP)
function tipoEquipo(e) {
  const f = `${e.fabricante} ${e.upnp} ${e.host}`, p = arr(e.puertos).map(Number);
  if (e.esRouter) return "Router";
  if (p.some(x => [631, 9100, 515].includes(x)) || /\b(HP|Hewlett|Epson|Canon|Brother|Xerox|Lexmark|Ricoh|Kyocera)\b/i.test(f)) return "Impresora";
  if (/hikvision|dahua|ezviz|reolink|imou|tp-link tapo|camera|cámara/i.test(f) || p.includes(554)) return "Cámara IP";
  if (/synology|qnap|western digital|nas\b/i.test(f) || p.some(x => [5000, 5001].includes(x))) return "NAS";
  if (/\btv\b|roku|chromecast|fire ?tv|android tv|lg electronics|tcl|hisense|vizio|bravia/i.test(f) || p.includes(8008) || p.includes(8009)) return "TV o streaming";
  if (/sonos|echo|amazon|google home|nest|tuya|espressif|shelly|xiaomi.*(plug|bulb)/i.test(f)) return "Hogar inteligente";
  if (p.some(x => [445, 139, 3389, 135, 22].includes(x))) return "Computadora";
  if (e.macPrivada || /apple|samsung|xiaomi|huawei|motorola|oneplus|oppo|vivo|realme|honor|google|zte|nokia/i.test(f)) return "Celular o tablet";
  return "Equipo";
}

export async function render(ctx) {
  ctx.root.innerHTML = `
    <div class="pcard"><div class="toolbar" style="margin:0;gap:12px 18px">
      <button class="btn primary" id="buscar">Buscar equipos y redes</button>
      <div class="sel" id="filtro"></div>
      <span class="muted" id="st" style="font:12.5px var(--mono);margin-left:auto"></span>
    </div></div>
    <div id="equipos"></div>
    <div id="wifi" style="margin-top:22px"></div>`;
  const $ = s => ctx.root.querySelector(s);
  let inv = null, wifi = null, filtro = "todos", editando = null, trabajando = false;
  const vivo = () => document.body.contains(ctx.root);

  async function cargarInventario() {
    const r = await fetch("/api/inventario", { headers: { "X-Centinela": "1" }, cache: "no-store" });
    if (!r.ok) throw new Error("HTTP " + r.status);
    inv = await r.json();
  }
  async function buscar(forzar) {
    if (trabajando) return;
    trabajando = true; $("#buscar").disabled = true;
    try {
      const [tr, tw] = await Promise.all([pedirTarea("red"), pedirTarea("wifi")]);
      const viejo = t => !t.datos || !t.hora || Date.now() - new Date(t.hora) > 180000;
      let n = 0;
      const progreso = () => { n++; $("#st").textContent = `Buscando… ${Math.round(n / 2)} s`; };
      const [r1, r2] = await Promise.all([
        forzar || viejo(tr) ? esperarTarea("red", tr.estado !== "trabajando", progreso, vivo) : tr,
        forzar || viejo(tw) ? esperarTarea("wifi", tw.estado !== "trabajando", progreso, vivo) : tw,
      ]);
      if (r2.datos) wifi = r2.datos;
      await cargarInventario();
      $("#st").textContent = inv.escaneo ? `Red ${inv.red} · revisada ${haceRato(inv.escaneo)}` : "";
      if (forzar) ctx.log("📡", `Inventario: ${arr(inv.equipos).filter(e => e.enLinea).length} equipos en línea, ${arr(wifi?.cercanas).length} redes Wi-Fi cerca.`);
      pintar();
    } catch (e) { $("#equipos").innerHTML = `<div class="box bad">No se pudo buscar: ${esc(e.message)}. Abre Centinela con <code>iniciar.cmd</code>.</div>`; }
    trabajando = false; if (vivo()) $("#buscar").disabled = false;
  }

  const editar = async q => {
    try { const r = await fetch("/api/inventario/editar?" + q, POST).then(r => r.json()); if (!r.ok) ctx.log("⚠️", esc(r.mensaje || "No se pudo guardar.")); }
    catch { ctx.log("⚠️", "No se pudo guardar el cambio."); }
    await cargarInventario(); pintar();
  };

  function pintarEquipos() {
    const todos = arr(inv.equipos).map(e => ({ ...e, tipo: tipoEquipo(e) }));
    const desconocidos = todos.filter(e => !e.conocido && !e.esRouter);
    const lista = (filtro === "desconocidos" ? desconocidos : filtro === "linea" ? todos.filter(e => e.enLinea) : todos)
      .sort((a, b) => b.esRouter - a.esRouter || b.enLinea - a.enLinea || (a.conocido - b.conocido) || String(a.ip).localeCompare(String(b.ip), undefined, { numeric: true }));
    $("#filtro").innerHTML = [["todos", "Todos", todos.length], ["linea", "En línea", todos.filter(e => e.enLinea).length], ["desconocidos", "Sin revisar", desconocidos.length]]
      .map(([k, t, n]) => `<button data-f="${k}" class="${filtro === k ? "on" : ""}" aria-pressed="${filtro === k}">${t}<small>${n}</small></button>`).join("");
    $("#equipos").innerHTML = `${secHead("Equipos de tu red", todos.length, "Se guardan en este PC")}
      ${lista.length ? `<div class="tbox"><div class="tscroll"><table class="dt filas inv"><thead><tr><th>Equipo</th><th>Tipo</th><th>Dirección</th><th>Visto</th><th>Lo conozco</th><th></th></tr></thead><tbody>
      ${lista.map(e => `<tr data-mac="${esc(e.mac)}">
        <td>${editando === e.mac
          ? `<form class="nom" data-mac="${esc(e.mac)}"><input class="field" name="n" maxlength="40" value="${esc(e.nombre)}" placeholder="Ej.: Celular de Ana" aria-label="Nombre del equipo"><button class="btn primary">Guardar</button></form>`
          : `<b>${esc(e.nombre || e.host || (e.esRouter ? "Router" : "Sin nombre"))}</b> <button class="lnk" data-editar="${esc(e.mac)}">${e.nombre ? "Cambiar nombre" : "Ponerle nombre"}</button>
             <div class="muted" style="font-size:12px;margin-top:2px">${esc(e.fabricante || (e.macPrivada ? "MAC privada (celular o tablet)" : "Fabricante desconocido"))}${e.upnp ? " · " + esc(e.upnp) : ""}</div>`}</td>
        <td>${esc(e.tipo)}</td>
        <td class="m" style="white-space:nowrap">${esc(e.ip)}<div class="muted" style="font-size:11.5px">${esc(e.mac)}</div></td>
        <td>${e.enLinea ? `<span class="st st-ok">En línea</span>` : `<span class="muted">${esc(haceRato(e.ultimaVez) || "—")}</span>`}
          <div class="muted" style="font-size:11.5px;margin-top:3px">desde ${esc(fmtDate(e.primeraVez))} · ${e.veces} ${e.veces == 1 ? "vez" : "veces"}</div></td>
        <td>${e.esRouter ? '<span class="muted">—</span>' : `<label class="switch"><input type="checkbox" data-conocido="${esc(e.mac)}" ${e.conocido ? "checked" : ""} aria-label="Marcar ${esc(e.nombre || e.ip)} como conocido"><span></span></label>`}</td>
        <td class="num">${e.enLinea ? "" : `<button class="btn" data-olvidar="${esc(e.mac)}" title="Lo quita del inventario; si vuelve a conectarse, aparecerá de nuevo">Olvidar</button>`}</td></tr>`).join("")}
      </tbody></table></div></div>`
      : `<div class="box ${filtro === "desconocidos" ? "ok" : ""}">${filtro === "desconocidos" ? "Revisaste todos los equipos: no queda ninguno sin identificar." : inv.escaneo ? "No hay equipos en esta vista." : "Todavía no se buscó la red. Pulsa «Buscar equipos y redes»."}</div>`}
      <p class="muted" style="margin:10px 0 0;font-size:12.5px">Marca como conocidos los equipos que reconoces. Uno que no sabes de quién es puede ser un vecino usando tu Wi-Fi: cambia la contraseña del router.</p>`;
  }

  function pintarWifi() {
    const el = $("#wifi");
    if (!wifi) { el.innerHTML = ""; return; }
    const a = wifi.actual, cerca = arr(wifi.cercanas), guard = arr(wifi.guardadas), gem = arr(wifi.gemelos);
    const conectada = cerca.find(r => r.conectada);
    const [nt, nc] = NIVEL[conectada?.nivel] || ["", ""];
    el.innerHTML = `${secHead("Redes Wi-Fi", cerca.length, wifi.buscada ? "Búsqueda nueva" : "Última búsqueda de Windows")}
      ${gem.map(g => `<div class="bloque alerta" style="margin:0 0 12px"><h3>${g.tuya ? "Alguien podría estar imitando tu Wi-Fi" : "Red con nombre repetido"}: «${esc(g.ssid)}»</h3>
        <p>La misma red aparece con distinta seguridad: ${g.variantes.map(esc).join(" y ")}. Es la señal típica de una red falsa («gemelo malvado») que busca que los equipos se conecten a ella.${g.tuya ? " Comprueba en Windows que la red a la que te conectas pide contraseña." : ""}</p></div>`).join("")}
      ${a ? `<div class="pcard" style="display:flex;gap:12px 28px;flex-wrap:wrap;align-items:center">
        <div><span class="muted" style="font-size:12px">Conectado a</span><div style="font-size:16px;font-weight:600;margin-top:2px">${esc(a.ssid)}</div></div>
        <div><span class="muted" style="font-size:12px">Seguridad</span><div style="margin-top:4px">${nt ? `<span class="st ${nc}">${nt}</span>` : ""} <span class="muted" style="font-size:12.5px">${esc(a.auth || "")}</span></div></div>
        <div><span class="muted" style="font-size:12px">Señal</span><div class="mono" style="margin-top:2px">${a.senal ?? "—"}%</div></div>
        <div><span class="muted" style="font-size:12px">Canal</span><div class="mono" style="margin-top:2px">${a.canal ?? "—"}</div></div>
        <div><span class="muted" style="font-size:12px">Antena (BSSID)</span><div class="mono" style="margin-top:2px">${esc(a.bssid || "—")}</div></div></div>` : ""}
      ${cerca.length ? `<div class="tbox"><div class="tscroll"><table class="dt"><thead><tr><th>Red</th><th>Seguridad</th><th>Señal</th><th class="num">Antenas</th><th class="num">Canal</th></tr></thead><tbody>
        ${cerca.map(r => { const [t, c] = NIVEL[r.nivel] || ["Otra", "st-closed"]; const b = arr(r.bssids)[0] || {}; return `<tr>
          <td><b>${r.ssid ? esc(r.ssid) : '<span class="muted">Red oculta</span>'}</b>${r.conectada ? ' <span class="st st-timer" style="margin-left:6px">Conectado</span>' : ""}</td>
          <td><span class="st ${c}" title="${esc(r.texto)}">${t}</span></td>
          <td><span class="barra" style="--v:${r.senal}%"></span> <span class="m">${r.senal}%</span></td>
          <td class="num">${arr(r.bssids).length}</td><td class="num">${b.canal || "—"}</td></tr>`; }).join("")}
      </tbody></table></div></div>` : `<div class="box">${wifi.permisoUbicacion === false ? "Windows no deja ver las redes Wi-Fi sin el permiso de ubicación: actívalo en Configuración > Privacidad y seguridad > Ubicación." : "No se ven redes Wi-Fi (¿el equipo está por cable?)."}</div>`}
      ${guard.length ? `<div style="margin-top:18px">${secHead("Redes guardadas en este PC", guard.length, guard.filter(g => g.riesgo).length ? `${guard.filter(g => g.riesgo).length} abiertas` : "")}
        <div class="tbox"><div class="tscroll"><table class="dt"><thead><tr><th>Nombre</th><th>Seguridad</th><th>Se conecta sola</th><th></th></tr></thead><tbody>
        ${guard.slice().sort((x, y) => (y.riesgo ? 1 : 0) - (x.riesgo ? 1 : 0)).map(g => { const [t, c] = NIVEL[g.nivel] || ["Otra", "st-closed"]; return `<tr>
          <td><b>${esc(g.nombre)}</b>${g.riesgo === "media" ? `<div style="font-size:12px;color:var(--pill-warn);margin-top:2px">Si alguien crea una red abierta con este nombre, tu PC se conecta solo.</div>` : ""}</td>
          <td><span class="st ${c}" title="${esc(g.auth)}">${t}</span></td><td>${g.automatica ? "Sí" : "No"}</td>
          <td class="num">${a && a.ssid === g.nombre ? '<span class="muted" style="font-size:12px">en uso</span>' : `<button class="btn" data-olvidarwifi="${esc(g.nombre)}">Olvidar</button>`}</td></tr>`; }).join("")}
        </tbody></table></div></div>
        <p class="muted" style="margin:10px 0 0;font-size:12.5px">Olvida las redes de cafés, hoteles o aeropuertos que ya no usas: tu PC las busca y se conecta solo cuando las encuentra.</p></div>` : ""}`;
  }

  function enlazar() {
    $("#filtro").querySelectorAll("button").forEach(b => b.onclick = () => { filtro = b.dataset.f; pintar(); });
    ctx.root.querySelectorAll("[data-editar]").forEach(b => b.onclick = () => { editando = b.dataset.editar; pintar(); ctx.root.querySelector("form.nom input")?.focus(); });
    ctx.root.querySelectorAll("form.nom").forEach(f => {
      f.onsubmit = e => { e.preventDefault(); const n = f.n.value.trim(); editando = null; editar(`mac=${encodeURIComponent(f.dataset.mac)}&nombre=${encodeURIComponent(n)}`); if (n) ctx.log("✅", `Equipo nombrado: ${esc(n)}.`); };
      f.n.onkeydown = e => { if (e.key === "Escape") { editando = null; pintar(); } };
    });
    ctx.root.querySelectorAll("[data-conocido]").forEach(c => c.onchange = () => editar(`mac=${encodeURIComponent(c.dataset.conocido)}&conocido=${c.checked ? 1 : 0}`));
    ctx.root.querySelectorAll("[data-olvidar]").forEach(b => b.onclick = () => editar(`mac=${encodeURIComponent(b.dataset.olvidar)}&olvidar=1`));
    ctx.root.querySelectorAll("[data-olvidarwifi]").forEach(b => b.onclick = async () => {
      const n = b.dataset.olvidarwifi;
      if (!(await ctx.confirmar(`¿Olvidar la red «${n}»?`, "Windows borrará la contraseña guardada y dejará de conectarse solo a esa red. Si la necesitas otra vez, tendrás que escribir la contraseña.", "Olvidar"))) return;
      b.disabled = true;
      try {
        const r = await fetch("/api/wifi/olvidar?nombre=" + encodeURIComponent(n), POST).then(r => r.json());
        ctx.log(r.ok ? "✅" : "⚠️", r.ok ? `Red Wi-Fi olvidada: ${esc(n)}.` : esc(r.mensaje));
        if (r.ok) { wifi.guardadas = arr(wifi.guardadas).filter(g => g.nombre !== n); pintar(); } else b.disabled = false;
      } catch { ctx.log("⚠️", "No se pudo olvidar la red."); b.disabled = false; }
    });
  }

  function pintar() { pintarEquipos(); pintarWifi(); enlazar(); informar(); }

  function informar() {
    const eq = arr(inv.equipos), enLinea = eq.filter(e => e.enLinea);
    const desc = eq.filter(e => !e.conocido && !e.esRouter && e.enLinea);
    const nuevos = eq.filter(e => e.primeraVez && Date.now() - new Date(e.primeraVez) < 86400000 && !e.esRouter);
    const gem = arr(wifi?.gemelos), abiertasAuto = arr(wifi?.guardadas).filter(g => g.riesgo === "media");
    const conectada = arr(wifi?.cercanas).find(r => r.conectada);
    const hall = [
      ...gem.map(g => ({ sev: g.tuya ? "critica" : "alta", t: `Posible red falsa: «${g.ssid}»`, d: `La misma red aparece con distinta seguridad (${g.variantes.join(", ")}).`, f: "No te conectes a la versión abierta. Si es tu red, revisa el router y cambia la contraseña.", r: "Wi-Fi" })),
      ...(conectada && ["abierta", "wep", "debil"].includes(conectada.nivel) ? [{ sev: conectada.nivel === "debil" ? "media" : "alta", t: `Estás conectado a una Wi-Fi ${NIVEL[conectada.nivel][0].toLowerCase()}`, d: conectada.texto, f: "Si es tu red, ponle WPA2 o WPA3 en el router. Si es pública, usa una VPN.", r: "Wi-Fi" }] : []),
      ...desc.map(e => ({ sev: "media", t: `Equipo sin identificar: ${e.ip}`, d: `${tipoEquipo(e)}${e.fabricante ? " de " + e.fabricante : ""}, MAC ${e.mac}.`, f: "Si lo reconoces, márcalo como conocido. Si no, cambia la contraseña del Wi-Fi.", r: "Inventario" })),
      ...abiertasAuto.map(g => ({ sev: "baja", t: `Red abierta guardada: ${g.nombre}`, d: "Tu PC se conecta solo a cualquier red con ese nombre.", f: "Olvídala si ya no la usas.", r: "Wi-Fi" })),
    ];
    ctx.done(hall, {
      title: "Equipos y Wi-Fi", sub: inv.red ? `Red ${inv.red}` : "",
      kpis: [
        { k: "En línea", v: enLinea.length, lead: true, s: inv.escaneo ? `de ${eq.length} en el inventario` : "sin buscar" },
        { k: "Sin identificar", v: desc.length, tono: desc.length ? "warn" : "", s: desc.length ? "conectados ahora" : "todos conocidos", sTono: desc.length ? "" : "ok" },
        { k: "Nuevos hoy", v: nuevos.length, s: "primera vez en tu red" },
        { k: "Redes Wi-Fi cerca", v: wifi ? arr(wifi.cercanas).length : "—", s: wifi ? `${arr(wifi.cercanas).filter(r => r.nivel === "abierta").length} abiertas` : "sin buscar" },
        { k: "Riesgos Wi-Fi", v: wifi ? gem.length + abiertasAuto.length + (conectada && ["abierta", "wep", "debil"].includes(conectada.nivel) ? 1 : 0) : "—", tono: gem.length ? "bad" : "", s: gem.length ? "posible red falsa" : "redes falsas y abiertas", sTono: wifi && !gem.length && !abiertasAuto.length ? "ok" : "" },
      ],
      finding: gem.length ? `<b>Posible red falsa</b>: «${esc(gem[0].ssid)}» aparece con distinta seguridad.`
        : desc.length ? `<b>${desc.length} ${desc.length === 1 ? "equipo sin identificar" : "equipos sin identificar"}</b> en tu red ahora. Ponles nombre o márcalos como conocidos.`
        : inv.escaneo ? `Todos los equipos en línea están identificados${wifi?.actual ? ` y tu Wi-Fi «${esc(wifi.actual.ssid)}» usa ${esc(NIVEL[conectada?.nivel]?.[0] || "cifrado")}` : ""}.` : "Busca los equipos de tu red para empezar el inventario.",
    });
  }

  $("#buscar").onclick = () => buscar(true);
  try { await cargarInventario(); const tw = await pedirTarea("wifi"); if (tw.datos) wifi = tw.datos; pintar(); } catch { }
  await buscar(false);
}
