// Ajustes de Centinela: usuarios y contraseña (con roles), inicio con Windows, cerrar Centinela
// y el registro de entradas y de las veces que Centinela estuvo apagado.
import { esc, secHead, fmtDate } from "./ui.js";

const arr = x => x == null ? [] : Array.isArray(x) ? x : [x];
const POST = (url, cuerpo) => fetch(url, { method: "POST", headers: { "Content-Type": "application/json" }, body: cuerpo ? JSON.stringify(cuerpo) : undefined }).then(r => r.json().catch(() => ({ ok: r.ok })));
const TIPO_CIERRE = { manual: ["Lo cerraron desde Centinela", "st-timer"], equipo: ["Se apagó o reinició el equipo", "st-closed"], inesperado: ["Apagado sin aviso", "st-fail"], reiniciado: ["Se cerró de golpe y volvió", "st-review"] };

export async function render(ctx) {
  ctx.root.innerHTML = `<div id="ses"></div><div id="acc"></div><div id="ini"></div><div id="reg"></div>`;
  const $ = s => ctx.root.querySelector(s);
  const C = window.Centinela || {};
  let d = null;

  async function cargar() {
    try { d = await ctx.api("ajustes"); pintar(); }
    catch (e) { $("#ses").innerHTML = `<div class="box bad">No se pudieron leer los ajustes: ${esc(e.message)}.</div>`; }
  }
  function pintar() {
    const us = arr(d.usuarios), admin = C.rol === "admin";
    $("#ses").innerHTML = `<div class="pcard"><div class="modo"><h2>Tu sesión</h2>${us.length ? `<button class="btn" id="salir">Cerrar sesión</button>` : ""}</div>
      <p class="modo-p">${us.length ? `Entraste como <b>${esc(C.usuario)}</b> (${C.rol === "admin" ? "administrador" : "solo ver"}). La sesión vence después de 12 horas sin uso.` : "Centinela no pide contraseña en este equipo: cualquiera que use este PC puede abrirlo y cambiar sus ajustes. Crea un usuario administrador abajo para protegerlo."}</p></div>`;
    $("#acc").innerHTML = `<section style="margin-top:16px">${secHead("Usuarios y contraseña", us.length, us.length ? "Centinela pide contraseña" : "Sin contraseña")}
      ${us.length ? `<div class="tbox"><div class="tscroll"><table class="dt"><thead><tr><th>Usuario</th><th>Puede</th><th>Creado</th><th></th></tr></thead><tbody>
        ${us.map(u => `<tr><td><b>${esc(u.usuario)}</b>${u.usuario === C.usuario ? ' <span class="st st-timer" style="margin-left:6px">Tú</span>' : ""}</td><td>${u.rol === "admin" ? "Todo (administrador)" : "Solo ver"}</td><td class="m">${esc(fmtDate(u.creado))}</td>
          <td class="num">${admin ? `<button class="btn" data-borrar="${esc(u.usuario)}">Borrar</button>` : ""}</td></tr>`).join("")}</tbody></table></div></div>` : ""}
      ${admin ? `<form class="pcard" id="fus" style="margin-top:12px">
        <h3 style="margin:0 0 10px;font-size:14px">${us.length ? "Agregar usuario o cambiar contraseña" : "Crear el primer usuario (será administrador)"}</h3>
        <div class="toolbar" style="margin:0;gap:10px">
          <input class="field" name="usuario" placeholder="Usuario" autocomplete="username" required maxlength="32" spellcheck="false" style="max-width:200px" aria-label="Usuario">
          <input class="field" name="clave" type="password" placeholder="Contraseña (10 caracteres o más)" autocomplete="new-password" minlength="10" style="max-width:260px" aria-label="Contraseña">
          <input class="field" name="clave2" type="password" placeholder="Repite la contraseña" autocomplete="new-password" style="max-width:220px" aria-label="Repite la contraseña">
          <select class="field short" name="rol" style="flex:0 0 auto;width:auto" aria-label="Qué puede hacer" ${us.length ? "" : "disabled"}><option value="admin">Administrador</option><option value="lector">Solo ver</option></select>
          <button class="btn primary">${us.length ? "Guardar" : "Crear y proteger"}</button></div>
        <p class="muted" id="msgus" style="margin:10px 0 0;font-size:12.5px">${us.length ? "Para cambiar la contraseña de alguien, escribe su usuario y la contraseña nueva." : "Desde ese momento, Centinela pedirá usuario y contraseña al abrirse. Guárdala bien: si la pierdes, hay que borrar el archivo acceso.json de la carpeta %LOCALAPPDATA%\\Centinela (con la cuenta de Windows del equipo)."}</p></form>` : ""}
      </section>`;
    const ini = d.inicio || {};
    const puede = ini.exeExiste && !ini.bloqueado;
    const nota = !ini.exeExiste ? "Para esto hace falta Centinela.exe (el programa con icono)."
      : ini.bloqueado ? "Smart App Control de Windows está activado y no deja abrir Centinela.exe hasta que tenga una firma digital de confianza. Mientras tanto, abre Centinela como hasta ahora."
      : `Se abre en segundo plano, con su icono junto al reloj de Windows, sin ventanas.${ini.firmado ? "" : " Centinela.exe todavía no está firmado: Windows puede mostrar un aviso al abrirlo."}`;
    $("#ini").innerHTML = `<section style="margin-top:18px">${secHead("Inicio y cierre de Centinela")}
      <div class="pcard"><div class="toolbar" style="margin:0;gap:12px 26px">
        <label class="switch"><input type="checkbox" id="inicio" ${ini.activo ? "checked" : ""} ${admin && puede ? "" : "disabled"}><span></span>Abrir Centinela solo al iniciar Windows</label>
        <span style="flex:1"></span>
        ${admin ? `<button class="btn danger" id="apagar">Cerrar Centinela</button>` : ""}</div>
        <p class="muted" style="margin:10px 0 0;font-size:12.5px">${nota} Si alguien cierra Centinela sin hacerlo desde aquí, queda registrado y el motor avisa la próxima vez que se abra.</p></div></section>`;
    const cierres = arr(d.cierres), accesos = arr(d.accesos).slice().reverse();
    $("#reg").innerHTML = `<section style="margin-top:18px">${secHead("Veces que Centinela estuvo apagado", cierres.length || null)}
      ${cierres.length ? `<div class="tbox"><div class="tscroll"><table class="dt"><thead><tr><th>Qué pasó</th><th>Desde</th><th>Hasta</th><th class="num">Minutos</th><th>Quién</th></tr></thead><tbody>
        ${cierres.map(c => { const [t, cl] = TIPO_CIERRE[c.tipo] || [c.tipo, ""]; return `<tr><td><span class="st ${cl}">${t}</span></td><td class="m">${esc(fmtDate(c.desde))}</td><td class="m">${esc(fmtDate(c.hasta))}</td><td class="num">${c.minutos}</td><td>${esc(c.por || "—")}</td></tr>`; }).join("")}</tbody></table></div></div>`
        : `<div class="box ok">Centinela no estuvo apagado desde que se registra.</div>`}</section>
      ${accesos.length ? `<section style="margin-top:18px">${secHead("Registro de accesos y cambios", accesos.length)}<div class="card"><div style="padding:12px 18px;font:12px/1.8 var(--mono);color:var(--text-2)">${accesos.map(a => `<div>${esc(a)}</div>`).join("")}</div></div></section>` : ""}`;
    enlazar();
    ctx.done(cierres.filter(c => c.tipo === "inesperado").map(c => ({ sev: "alta", t: `Centinela estuvo apagado ${c.minutos} minutos`, d: `Desde ${fmtDate(c.desde)} hasta ${fmtDate(c.hasta)}, sin que nadie lo cerrara desde Centinela.`, f: "Pon contraseña a Centinela para que solo un administrador pueda cerrarlo.", r: "Ajustes" }))
      .concat(us.length ? [] : [{ sev: "media", t: "Centinela no tiene contraseña", d: "Cualquiera que use este PC puede cambiar sus ajustes o apagar sus reglas.", f: "Crea un usuario administrador.", r: "Ajustes" }]), {
      title: "Ajustes", sub: us.length ? "Protegido con contraseña" : "Sin contraseña",
      kpis: [
        { k: "Protección", v: us.length ? "Con contraseña" : "Sin contraseña", lead: true, tono: us.length ? "" : "warn", s: `${us.length} ${us.length === 1 ? "usuario" : "usuarios"}`, sTono: us.length ? "ok" : "" },
        { k: "Tu rol", v: C.rol === "admin" ? "Administrador" : "Solo ver", s: C.usuario || "" },
        { k: "Inicio con Windows", v: ini.activo ? "Sí" : "No", s: !ini.exeExiste ? "falta Centinela.exe" : ini.bloqueado ? "Windows bloquea Centinela.exe" : "con Centinela.exe" },
        { k: "Apagados sin aviso", v: cierres.filter(c => c.tipo === "inesperado").length, tono: cierres.some(c => c.tipo === "inesperado") ? "warn" : "", s: "registrados" },
        { k: "Permisos de Windows", v: d.admin ? "Administrador" : "Normales", s: d.admin ? "protección completa" : "algunas acciones no funcionan", sTono: d.admin ? "ok" : "" },
      ],
      finding: us.length ? `Centinela está protegido con contraseña (${us.length} ${us.length === 1 ? "usuario" : "usuarios"}).` : "<b>Centinela no tiene contraseña</b>: crea un usuario administrador para protegerlo.",
    });
  }
  function enlazar() {
    $("#salir")?.addEventListener("click", () => C.salir());
    ctx.root.querySelectorAll("[data-borrar]").forEach(b => b.onclick = async () => {
      const u = b.dataset.borrar;
      if (!(await ctx.confirmar(`¿Borrar el usuario «${u}»?`, arr(d.usuarios).length === 1 ? "Es el último usuario: Centinela dejará de pedir contraseña." : "Esa persona ya no podrá entrar a Centinela.", "Borrar"))) return;
      const r = await POST("/api/acceso/usuario", { usuario: u, borrar: true });
      ctx.log(r.ok ? "⚙️" : "⚠️", esc(r.mensaje || "No se pudo borrar."));
      if (r.ok && u === C.usuario) return C.salir();
      cargar();
    });
    const f = $("#fus");
    if (f) f.onsubmit = async e => {
      e.preventDefault();
      const msg = $("#msgus");
      if (f.clave.value !== f.clave2.value) { msg.textContent = "Las dos contraseñas no coinciden."; msg.style.color = "var(--pill-bad)"; return; }
      const primero = !arr(d.usuarios).length;
      const r = await POST("/api/acceso/usuario", { usuario: f.usuario.value, clave: f.clave.value, rol: primero ? "admin" : f.rol.value });
      msg.textContent = r.mensaje || (r.ok ? "Guardado." : "No se pudo guardar."); msg.style.color = r.ok ? "var(--pill-ok)" : "var(--pill-bad)";
      ctx.log(r.ok ? "⚙️" : "⚠️", esc(r.mensaje || ""));
      if (r.ok && primero) { ctx.log("🔒", "Centinela ahora pide contraseña. Entra con el usuario que creaste."); setTimeout(() => C.salir(), 900); return; }
      if (r.ok) { f.reset(); cargar(); }
    };
    const ini = $("#inicio");
    if (ini) ini.onchange = async () => { const r = await POST("/api/ajustes/inicio?valor=" + (ini.checked ? 1 : 0)); ctx.log(r.ok ? "⚙️" : "⚠️", esc(r.mensaje || "")); cargar(); };
    const ap = $("#apagar");
    if (ap) ap.onclick = async () => {
      if (!(await ctx.confirmar("¿Cerrar Centinela?", "El motor dejará de vigilar este equipo hasta que vuelvas a abrirlo. Quedará registrado quién lo cerró.", "Cerrar Centinela"))) return;
      const r = await POST("/api/apagar");
      if (r.ok) document.body.innerHTML = `<div style="display:grid;place-content:center;height:100vh;text-align:center;gap:10px;font-family:var(--font)"><h1 style="margin:0">Centinela se cerró</h1><p class="muted">Puedes cerrar esta ventana. Para volver a protegerte, abre Centinela.</p></div>`;
      else ctx.log("⚠️", esc(r.mensaje || "No se pudo cerrar."));
    };
  }
  await cargar();
}
