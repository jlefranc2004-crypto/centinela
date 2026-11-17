// Sesión de Centinela (script clásico: se carga antes que todo lo demás).
// Toda llamada a /api/ lleva la clave de la sesión en la cabecera X-Sesion. Si Centinela no tiene usuarios,
// la sesión se pide sola; si tiene, aparece la ventana para entrar con usuario y contraseña.
(() => {
  const real = window.fetch.bind(window);
  const CLAVE = "centinela.sesion";
  let token = "";
  try { token = sessionStorage.getItem(CLAVE) || ""; } catch { }
  let pidiendo = null;
  const guardar = t => { token = t || ""; try { t ? sessionStorage.setItem(CLAVE, t) : sessionStorage.removeItem(CLAVE); } catch { } };
  const C = window.Centinela = { usuario: "", rol: "", protegido: false };

  function ventana() {
    let d = document.getElementById("entrar");
    if (d) return d;
    d = document.createElement("dialog");
    d.id = "entrar"; d.className = "dlg-entrar";
    d.innerHTML = `<form method="dialog">
      <h2>Entrar a Centinela</h2>
      <p class="muted">Centinela está protegido con contraseña en este equipo.</p>
      <label>Usuario<input class="field" name="usuario" autocomplete="username" required maxlength="32" spellcheck="false"></label>
      <label>Contraseña<input class="field" type="password" name="clave" autocomplete="current-password" required></label>
      <p class="error" role="alert" hidden></p>
      <div class="dlg-acc"><button class="btn primary" value="ok">Entrar</button></div></form>`;
    d.addEventListener("cancel", e => e.preventDefault());          // no se cierra con Esc: sin entrar no hay nada que ver
    document.body.appendChild(d);
    return d;
  }
  function pedirClave() {
    return new Promise(listo => {
      const d = ventana(), f = d.querySelector("form"), err = d.querySelector(".error"), b = d.querySelector("button");
      f.onsubmit = async e => {
        e.preventDefault(); b.disabled = true; err.hidden = true;
        try {
          const r = await real("/api/entrar", { method: "POST", headers: { "X-Centinela": "1", "Content-Type": "application/json" }, body: JSON.stringify({ usuario: f.usuario.value, clave: f.clave.value }) });
          const j = await r.json().catch(() => ({}));
          if (j.ok) { guardar(j.token); C.usuario = j.usuario; C.rol = j.rol; C.protegido = true; f.clave.value = ""; d.close(); listo(); }
          else { err.textContent = j.mensaje || "No se pudo entrar."; err.hidden = false; f.clave.select(); }
        } catch { err.textContent = "No se pudo conectar con Centinela."; err.hidden = false; }
        b.disabled = false;
      };
      if (!d.open) d.showModal();
      setTimeout(() => f.usuario.focus(), 50);
    });
  }
  async function conseguir() {
    if (token && C.rol) return token;
    if (pidiendo) return pidiendo;
    pidiendo = (async () => {
      // Con una sesión guardada (por ejemplo, al recargar la página) se pregunta quién es; si no sirve, se pide otra
      const h = { "X-Centinela": "1" }; if (token) h["X-Sesion"] = token;
      const r = await real("/api/sesion", { headers: h, cache: "no-store" });
      const j = await r.json().catch(() => ({}));
      C.protegido = !!j.protegido;
      if (j.token) { guardar(j.token); C.usuario = j.usuario; C.rol = j.rol; }
      else if (token && j.usuario) { C.usuario = j.usuario; C.rol = j.rol; }
      else { guardar(""); await pedirClave(); }
      return token;
    })().finally(() => { pidiendo = null; });
    return pidiendo;
  }

  window.fetch = async (u, o = {}) => {
    const ruta = new URL(typeof u === "string" ? u : u.url, location.href);
    if (ruta.origin !== location.origin || !ruta.pathname.startsWith("/api/") || /^\/api\/(ping|sesion|entrar)$/.test(ruta.pathname)) return real(u, o);
    await conseguir();
    const h = new Headers(o.headers || {});
    h.set("X-Sesion", token);
    if (!h.has("X-Centinela")) h.set("X-Centinela", "1");
    let r = await real(u, { ...o, headers: h });
    if (r.status === 401 && ruta.pathname !== "/api/apagar") {           // la sesión venció o el servidor se reinició
      guardar(""); await conseguir(); h.set("X-Sesion", token);
      r = await real(u, { ...o, headers: h });
    }
    if (r.status === 403) r.clone().json().then(j => { if (j.soloAdmin) window.dispatchEvent(new CustomEvent("centinela:aviso", { detail: j.mensaje })); }).catch(() => { });
    return r;
  };
  C.salir = async () => { try { await window.fetch("/api/salir", { method: "POST" }); } catch { } guardar(""); location.reload(); };
  C.listo = conseguir;
})();
