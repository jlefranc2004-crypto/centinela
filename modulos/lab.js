// Laboratorio: tres retos de hacking ético que corren en el navegador (sin Docker).
// Cada reto tiene un modo vulnerable para atacarlo y un modo seguro para comprobar la corrección.
import { esc, findingsHTML } from "./ui.js";

const USUARIOS = [{ id: 1, correo: "admin@tienda.pa", clave: "Xk92!pQz", rol: "Administrador" }, { id: 5, correo: "karla@correo.com", clave: "karla2026", rol: "Cliente" }];
const CARRITOS = { 5: ["Audífonos — $25.00", "Funda de celular — $8.50"], 6: ["Laptop — $899.00", "Mouse — $15.00"], 7: ["Tarjeta de regalo — $100.00"] };
const PRODUCTOS = ["Audífonos", "Laptop", "Mouse", "Funda de celular", "Cargador", "Teclado"];
const RETOS = {
  sqli: { t: "Inyección SQL en el login", r: "OWASP Top 10 A03 · CWE-89", f: "Usa consultas parametrizadas: el dato del usuario nunca se mezcla con el código SQL." },
  xss: { t: "XSS en el buscador", r: "OWASP Top 10 A03 · CWE-79", f: "Escapa los caracteres especiales (<, >, \") antes de mostrar lo que escribió el usuario." },
  idor: { t: "Ver el carrito de otro usuario (IDOR)", r: "OWASP API Top 10 API1 · CWE-639", f: "El servidor debe comprobar que el carrito pertenece al usuario que inició sesión." },
};
const store = { get: () => { try { return JSON.parse(localStorage.getItem("centinela.lab") || "{}"); } catch { return {}; } }, set: v => { try { localStorage.setItem("centinela.lab", JSON.stringify(v)); } catch { } } };

// Simulación fiel de cómo una consulta SQL concatenada cambia de significado.
function loginVulnerable(correo, clave) {
  const sql = `SELECT * FROM usuarios WHERE correo = '${correo}' AND clave = '${clave}'`;
  // Se evalúa la cláusula WHERE: si lo escrito cierra la comilla y agrega OR algo verdadero o un comentario, la condición cambia.
  const where = sql.split(" WHERE ")[1].replace(/(--|#).*$/, "");
  const verdadero = /'\s*or\s*('?\w+'?)\s*=\s*\1/i.test(where) || /'\s*or\s+1\s*=\s*1/i.test(where) || /'\s*or\s+true/i.test(where);
  if (verdadero) return { sql, user: USUARIOS[0], inyectado: true };
  const comentado = /'\s*(--|#)/.test(correo);
  const u = USUARIOS.find(x => x.correo === correo.replace(/'\s*(--|#).*/, "") && (comentado || x.clave === clave));
  return { sql, user: u || null, inyectado: comentado && !!u };
}
function loginSeguro(correo, clave) {
  return { sql: "SELECT * FROM usuarios WHERE correo = ? AND clave = ?    -- parámetros: [" + JSON.stringify(correo) + ", " + JSON.stringify(clave) + "]", user: USUARIOS.find(x => x.correo === correo && x.clave === clave) || null };
}

export async function render(ctx) {
  let hechos = store.get();
  const cab = (n, k) => `<div class="rh"><span class="chip blue">Reto 0${n}</span><h3>${RETOS[k].t}</h3><span class="ref">${RETOS[k].r.split(" · ").pop()}</span><span class="chip" data-estado="${k}">Pendiente</span></div>`;
  ctx.root.innerHTML = `
    <div class="labhead"><div class="ctrl">Modo de la aplicación:<div class="seg mode" id="modo"><button data-m="v" class="on">● Vulnerable</button><button data-m="s">● Seguro</button></div></div><span class="chip" id="prog" style="font-size:12px;padding:6px 10px"></span></div>
    <div class="reto" id="r1">${cab(1, "sqli")}<p class="muted">Entra como administrador sin conocer su contraseña. Tu cuenta: karla@correo.com / karla2026.</p>
      <div class="inset"><div class="toolbar"><label style="flex:1;min-width:180px"><span class="lbl">Correo</span><input class="field" id="u" placeholder="Correo" value="karla@correo.com" style="width:100%"></label><label style="flex:1;min-width:180px"><span class="lbl">Contraseña</span><input class="field" id="p" placeholder="Contraseña" type="password" style="width:100%"></label><button class="btn primary" id="login" style="align-self:flex-end">Entrar</button></div></div>
      <span class="lbl">Consulta SQL generada</span><pre class="sql" id="sql"></pre><div id="r1res"></div></div>
    <div class="reto" id="r2">${cab(2, "xss")}<p class="muted">Haz que la página de resultados muestre una alerta con un script tuyo.</p>
      <div class="inset"><span class="lbl">Buscar productos</span><div class="toolbar"><input class="field" id="q" placeholder="Buscar productos" aria-label="Buscar productos"><button class="btn primary" id="buscar">Buscar</button></div></div>
      <span class="lbl">Resultados que ve el navegador</span><iframe id="frame" sandbox="allow-scripts allow-modals" title="Resultados de búsqueda"></iframe><div id="r2res"></div></div>
    <div class="reto" id="r3">${cab(3, "idor")}<p class="muted">Tu sesión es la del usuario 5. La app pide tu carrito a la API con tu número. ¿Puedes ver el de otra persona?</p>
      <div class="inset"><span class="lbl">Petición a la API</span><div class="toolbar"><span class="chip">GET</span><code style="font:13px var(--mono)">/api/carritos/</code><input class="field short" id="cid" value="5" inputmode="numeric" aria-label="Número de carrito"><button class="btn primary" id="pedir">Enviar petición</button></div></div>
      <span class="lbl">Respuesta de la API</span><pre class="sql" id="api"></pre><div id="r3res"></div></div>`;
  const $ = s => ctx.root.querySelector(s);
  let modo = "v";
  const hint = (id, ok, txt) => $(id).innerHTML = `<div class="box ${ok ? "ok" : ""}">${txt}</div>`;
  const marcar = k => {
    if (!hechos[k]) { hechos[k] = new Date().toISOString(); store.set(hechos); ctx.log("🧪", `Reto superado: ${RETOS[k].t}.`); }
    actualizar();
  };
  const actualizar = () => {
    const n = Object.keys(hechos).length;
    $("#prog").textContent = `Retos superados: ${n} de 3`;
    for (const k of Object.keys(RETOS)) { const c = ctx.root.querySelector(`[data-estado="${k}"]`); c.textContent = hechos[k] ? "Superado" : "Pendiente"; c.className = "chip" + (hechos[k] ? " ok" : ""); }
    const found = Object.keys(hechos).map(k => ({ sev: "alta", t: "Vulnerabilidad explotada: " + RETOS[k].t, d: "Lo lograste en el modo vulnerable. Cambia a «Seguro» y comprueba que el mismo ataque ya no funciona.", f: RETOS[k].f, r: RETOS[k].r }));
    ctx.done(found, { kpis: [{ k: "Retos superados", v: n, suf: "/3", lead: true, s: n === 3 ? "Laboratorio completo" : "sigue con el siguiente", sTono: n === 3 ? "ok" : "" }, { k: "Pendientes", v: 3 - n }, { k: "Modo actual", v: modo === "v" ? "Vulnerable" : "Seguro", tono: modo === "v" ? "bad" : "" }], finding: n === 3 ? "Superaste los 3 retos. Cambia a <b>Seguro</b> y comprueba que ningún ataque funciona." : `Retos superados: <b>${n} de 3</b>. Ataca la tienda en modo <b>Vulnerable</b> y luego comprueba la corrección en modo <b>Seguro</b>.`, title: "Progreso del laboratorio", sub: `${n} de 3 retos superados`, extra: `<div class="prog"><span style="width:${n / 3 * 100}%"></span></div><div class="checks">${Object.keys(RETOS).map(k => `<div class="${hechos[k] ? "ok" : ""}"><svg class="i" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/>${hechos[k] ? "<path d=\"M8 12l3 3 5-6\"/>" : ""}</svg>${RETOS[k].t}<span class="chip${hechos[k] ? " ok" : ""}">${hechos[k] ? "Completado" : "Pendiente"}</span></div>`).join("")}</div><div class="actions"><button id="reset">Reiniciar retos</button></div>` });
    const r = ctx.panel.querySelector("#reset"); if (r) r.onclick = () => { hechos = {}; store.set(hechos); actualizar(); };
  };
  ctx.root.querySelectorAll("#modo button").forEach(b => b.onclick = () => {
    modo = b.dataset.m; ctx.root.querySelectorAll("#modo button").forEach(x => x.classList.toggle("on", x === b));
    ctx.log("🧪", `Laboratorio en modo ${modo === "v" ? "vulnerable" : "seguro"}.`); actualizar();
  });

  $("#login").onclick = () => {
    const r = modo === "v" ? loginVulnerable($("#u").value, $("#p").value) : loginSeguro($("#u").value, $("#p").value);
    $("#sql").textContent = r.sql;
    if (!r.user) return hint("#r1res", false, modo === "v" ? "Credenciales incorrectas. Pista: mira la consulta de arriba. ¿Qué pasa si tu correo cierra la comilla?" : "Credenciales incorrectas. En modo seguro lo que escribes se trata solo como dato, nunca como código SQL.");
    if (r.user.rol === "Administrador" && r.inyectado) { hint("#r1res", true, `<b>¡Entraste como ${esc(r.user.correo)}!</b> Tu texto cambió la consulta y la condición se volvió siempre verdadera.`); marcar("sqli"); }
    else hint("#r1res", false, `Entraste como ${esc(r.user.correo)} (${r.user.rol}).${r.user.rol !== "Administrador" ? " Ahora intenta entrar como administrador." : ""}`);
  };

  const pintar = q => {
    const shown = modo === "v" ? q : esc(q);
    const lista = PRODUCTOS.filter(p => p.toLowerCase().includes(q.toLowerCase().replace(/<[^>]*>/g, "")));
    $("#frame").srcdoc = `<script>window.alert=m=>parent.postMessage({centinelaXss:String(m)},"*")<\/script><style>body{font:14px system-ui;color:#F8FAFC;background:#1E293B;margin:12px}</style>
      <p>Resultados para: <b>${shown}</b></p><ul>${(lista.length ? lista : ["Sin resultados"]).map(x => `<li>${x}</li>`).join("")}</ul>`;
  };
  $("#buscar").onclick = () => {
    const q = $("#q").value;
    $("#r2res").innerHTML = "";
    pintar(q);
    if (modo === "s" && /[<>]/.test(q)) hint("#r2res", false, "En modo seguro tu texto se mostró tal cual, como texto normal: el navegador no lo interpretó como código y el script no se ejecutó.");
  };
  const onMsg = e => {
    if (!document.body.contains($("#frame"))) return removeEventListener("message", onMsg);
    if (e.source === $("#frame").contentWindow && e.data?.centinelaXss !== undefined) { hint("#r2res", true, `<b>¡Tu script se ejecutó!</b> Mostró: «${esc(e.data.centinelaXss)}». Un atacante podría robar la sesión de quien abra ese enlace.`); marcar("xss"); }
  };
  addEventListener("message", onMsg);
  pintar("");

  $("#pedir").onclick = () => {
    const id = parseInt($("#cid").value, 10);
    let res;
    if (modo === "s" && id !== 5) res = { status: 403, body: { error: "Este carrito no pertenece al usuario 5" } };
    else if (!CARRITOS[id]) res = { status: 404, body: { error: "Carrito no encontrado" } };
    else res = { status: 200, body: { usuario: id, productos: CARRITOS[id] } };
    $("#api").textContent = `HTTP ${res.status}\n${JSON.stringify(res.body, null, 2)}`;
    if (res.status === 200 && id !== 5) { hint("#r3res", true, `<b>¡Viste el carrito del usuario ${id}!</b> La API confió en el número que enviaste sin comprobar quién eres.`); marcar("idor"); }
    else hint("#r3res", false, res.status === 403 ? "Bloqueado: en modo seguro la API comprueba que el carrito sea tuyo." : "Ese es tu carrito. Prueba cambiando el número.");
  };
  actualizar();
}
