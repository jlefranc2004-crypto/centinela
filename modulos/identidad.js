// Identidad: compara contraseña, código OTP (TOTP real, RFC 6238) y passkey (WebAuthn real).
// Nada sale de este equipo: la contraseña se analiza en el navegador y la passkey se verifica aquí mismo.
import { esc, findingsHTML, loadScript } from "./ui.js";
import { PALABRAS } from "./palabras.js";

// ---------- Contraseñas ----------
const COMUNES = ["123456", "123456789", "12345678", "password", "qwerty", "12345", "111111", "123123", "abc123", "password1", "1234567", "1234567890",
  "000000", "iloveyou", "admin", "welcome", "monkey", "dragon", "letmein", "football", "contraseña", "contrasena", "panama", "panama123", "teamo",
  "amor", "hola123", "qwerty123", "1q2w3e4r", "zxcvbnm", "asdfgh", "princesa", "estrella", "familia", "mariposa", "soccer", "baseball", "master", "superman"];
const SECUENCIAS = /(0123|1234|2345|3456|4567|5678|6789|abcd|qwer|asdf|zxcv|wasd)/i;

export function analyzePassword(pw) {
  const out = [];
  const low = pw.toLowerCase();
  let pool = 0;
  if (/[a-z]/.test(pw)) pool += 26; if (/[A-Z]/.test(pw)) pool += 26; if (/\d/.test(pw)) pool += 10; if (/[^A-Za-z0-9]/.test(pw)) pool += 33;
  let bits = pw.length * Math.log2(Math.max(pool, 1));
  const comun = COMUNES.some(c => low === c || low.replace(/[\d!.@#]+$/, "") === c);
  if (comun) { bits = Math.min(bits, 10); out.push({ sev: "critica", t: "Es una de las contraseñas más usadas", d: "Aparece en las listas que los atacantes prueban primero.", f: "Cámbiala por una frase larga que no tenga sentido para otros.", r: "NIST SP 800-63B" }); }
  if (SECUENCIAS.test(pw)) { bits -= 10; out.push({ sev: "media", t: "Tiene una secuencia de teclado o números", d: "Patrones como 1234 o qwer son de lo primero que se prueba.", f: "Evita secuencias." }); }
  if (/(.)\1{2,}/.test(pw)) { bits -= 6; out.push({ sev: "baja", t: "Repite el mismo carácter varias veces", d: "Reduce la fuerza real de la contraseña." }); }
  if (/(19|20)\d{2}/.test(pw)) { bits -= 6; out.push({ sev: "baja", t: "Incluye un año", d: "Fechas como cumpleaños son fáciles de adivinar con datos de redes sociales.", r: "OSINT" }); }
  if (pw.length < 12) out.push({ sev: pw.length < 8 ? "alta" : "media", t: `Es corta (${pw.length} caracteres)`, d: "Cada carácter extra multiplica el tiempo para romperla.", f: "Usa 12 caracteres o más; una frase de 4 palabras es fácil de recordar.", r: "NIST SP 800-63B" });
  bits = Math.max(0, bits);
  // 10 000 millones de intentos por segundo: una tarjeta gráfica contra un hash rápido filtrado
  const seg = Math.pow(2, bits) / 2 / 1e10;
  const tiempo = seg < 1 ? "menos de un segundo" : seg < 3600 ? Math.round(seg / 60) + " minutos" : seg < 86400 * 365 ? Math.round(seg / 86400) + " días" : seg < 3.15e7 * 1e6 ? Math.round(seg / 3.15e7).toLocaleString("es-PA") + " años" : "millones de años";
  const nivel = bits < 40 ? "fail" : bits < 60 ? "review" : "ok";
  out.push({ sev: "alta", t: "Aun siendo fuerte, una contraseña sola no basta", d: "Si la escribes en una página falsa o se filtra, el atacante entra igual.", f: "Activa un segundo factor (código OTP) o usa passkeys.", r: "Phishing · MITRE ATT&CK T1566" });
  return { out, bits: Math.round(bits), tiempo, nivel };
}

// ---------- TOTP (RFC 6238) ----------
const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const b32enc = bytes => { let bits = "", s = ""; for (const b of bytes) bits += b.toString(2).padStart(8, "0"); for (let i = 0; i + 5 <= bits.length; i += 5) s += B32[parseInt(bits.slice(i, i + 5), 2)]; return s; };
export async function totp(secretBytes, t = Date.now(), step = 30) {
  const counter = Math.floor(t / 1000 / step), msg = new ArrayBuffer(8);
  new DataView(msg).setUint32(4, counter);
  const key = await crypto.subtle.importKey("raw", secretBytes, { name: "HMAC", hash: "SHA-1" }, false, ["sign"]);
  const h = new Uint8Array(await crypto.subtle.sign("HMAC", key, msg)), o = h[19] & 15;
  return String(((h[o] & 127) << 24 | h[o + 1] << 16 | h[o + 2] << 8 | h[o + 3]) % 1e6).padStart(6, "0");
}

// ---------- WebAuthn ----------
const b64 = buf => btoa(String.fromCharCode(...new Uint8Array(buf)));
const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
function derToRaw(der) { // firma ECDSA en DER -> r||s de 64 bytes
  const d = new Uint8Array(der); let p = 2; const take = () => { p++; const n = d[p++]; let v = d.slice(p, p + n); p += n; while (v.length > 32 && v[0] === 0) v = v.slice(1); const r = new Uint8Array(32); r.set(v, 32 - v.length); return r; };
  const r = take(), s = take(), out = new Uint8Array(64); out.set(r); out.set(s, 32); return out;
}

export async function render(ctx) {
  ctx.root.innerHTML = `
    <div class="tabs big" role="tablist"><button class="on" data-t="pw">Contraseña</button><button data-t="otp">Código OTP</button><button data-t="pk">Passkey</button><button data-t="gen">Generar</button></div>
    <section data-s="pw" class="pcard">
      <p class="muted">Escribe una contraseña de prueba. Se analiza aquí mismo: no se guarda ni se envía a ningún lado.</p>
      <div class="toolbar"><input class="field" id="pw" type="password" placeholder="Contraseña de prueba" autocomplete="off" aria-label="Contraseña de prueba"><button class="btn" id="ver">Mostrar</button></div>
      <div id="pwres"></div>
    </section>
    <section data-s="otp" class="pcard" hidden>
      <p class="muted">Un código que cambia cada 30 segundos. Escanea el QR con Google Authenticator o Microsoft Authenticator y compara: verás el mismo número.</p>
      <div class="otp"><div id="qr" class="qrbox"></div><div><div class="muted">Código actual</div><div class="timer" id="code">——————</div><div class="bar"><span id="tbar" style="flex-grow:1;background:var(--acento)"></span></div>
        <p class="muted" style="margin-top:10px">Clave secreta: <code id="sec"></code></p>
        <div class="toolbar"><input class="field" id="chk" inputmode="numeric" maxlength="6" placeholder="Código de tu app" aria-label="Código de 6 dígitos de tu app"><button class="btn primary" id="val">Verificar</button></div><div id="otpres"></div></div></div>
    </section>
    <section data-s="pk" class="pcard" hidden>
      <p class="muted">Una passkey usa tu huella, rostro o PIN de Windows Hello. El equipo firma un reto con una llave privada que nunca sale del dispositivo: no hay contraseña que robar.</p>
      <div class="toolbar"><button class="btn primary" id="crear">Crear passkey</button><button class="btn" id="entrar">Iniciar sesión con passkey</button><button class="btn" id="borrar">Olvidar passkey</button></div>
      <div id="pkres"></div>
    </section>
    <section data-s="gen" class="pcard" hidden>
      <p class="muted">Crea una contraseña nueva con el generador aleatorio seguro del navegador. No se guarda ni se envía a ningún lado.</p>
      <div class="sel" id="genTipo"><button data-v="frase" class="on">Frase de palabras</button><button data-v="clave">Caracteres al azar</button></div>
      <div class="toolbar" id="genOpc" style="margin:16px 0 0;gap:12px 24px"></div>
      <div class="gen-out"><code id="genRes" aria-live="polite"></code>
        <div class="toolbar" style="margin:0"><button class="btn primary" id="genCopiar">Copiar</button><button class="btn" id="genOtra">Generar otra</button></div></div>
      <p class="muted" id="genInfo" style="margin:10px 0 0;font-size:12.5px"></p>
    </section>
    <div class="sh"><h2>Comparación de métodos de acceso</h2><span class="r">Resistencia al phishing</span></div>
    <div class="cmp"><div class="d"><div style="display:flex;justify-content:space-between;width:100%;align-items:center"><b style="font-size:17px">Contraseña sola</b><span class="sev critica">Débil</span></div><span class="ul"></span><p>Se puede adivinar, filtrar o robar con una página falsa.</p></div>
      <div class="b"><div style="display:flex;justify-content:space-between;width:100%;align-items:center"><b style="font-size:17px">Contraseña + OTP</b><span class="sev baja">Buena</span></div><span class="ul"></span><p>Un robo de contraseña no basta, pero una página falsa puede pedir el código en tiempo real.</p></div>
      <div class="s"><div style="display:flex;justify-content:space-between;width:100%;align-items:center"><b style="font-size:17px">Passkey</b><span class="sev" style="color:var(--ok);background:var(--ok-bg);border-color:rgba(16,185,129,.35)">La más segura</span></div><span class="ul"></span><p>Solo funciona en el sitio real y no hay nada que el usuario pueda entregar por error.</p></div></div>`;
  const $ = s => ctx.root.querySelector(s);
  ctx.root.querySelectorAll(".tabs button").forEach(b => b.onclick = () => {
    ctx.root.querySelectorAll(".tabs button").forEach(x => x.classList.toggle("on", x === b));
    ctx.root.querySelectorAll("section[data-s]").forEach(s => s.hidden = s.dataset.s !== b.dataset.t);
  });

  // Contraseña
  $("#ver").onclick = () => { const i = $("#pw"); i.type = i.type === "password" ? "text" : "password"; $("#ver").textContent = i.type === "password" ? "Mostrar" : "Ocultar"; };
  $("#pw").oninput = () => {
    const pw = $("#pw").value;
    if (!pw) { $("#pwres").innerHTML = ""; return; }
    const r = analyzePassword(pw), color = { ok: "var(--ok)", review: "var(--rev)", fail: "var(--fallo)" }[r.nivel];
    $("#pwres").innerHTML = `<div class="box"><b>Tiempo estimado para romperla:</b> <span style="color:${color};font-weight:700">${r.tiempo}</span> <span class="muted">(${r.bits} bits de entropía, con una tarjeta gráfica probando 10 000 millones de claves por segundo)</span>
      <div class="seg8">${[20, 40, 60, 80, 100].map(t => `<span style="${r.bits >= t - 20 + 1 ? "background:" + color : ""}"></span>`).join("")}</div></div>` + findingsHTML(r.out, "", "Hallazgos del análisis");
    const nivel = { ok: ["Fuerte", ""], review: ["Aceptable", "warn"], fail: ["Débil", "bad"] }[r.nivel];
    ctx.done(r.out, { title: "Resumen de identidad", sub: "Contraseña de prueba (no se guarda)", kpis: [
      { k: "Tiempo para romperla", v: r.tiempo, lead: true, tono: nivel[1] },
      { k: "Fuerza", v: nivel[0], tono: nivel[1] },
      { k: "Entropía", v: r.bits, suf: "bits" },
      { k: "Longitud", v: pw.length, suf: "caracteres" },
    ] });
  };

  // Generador: números al azar sin sesgo (se descartan los valores que harían más probables unas opciones que otras)
  const azar = n => { const lim = Math.floor(0x100000000 / n) * n, a = new Uint32Array(1); do crypto.getRandomValues(a); while (a[0] >= lim); return a[0] % n; };
  const gen = { tipo: "frase", palabras: 6, sep: "-", mayus: true, numero: true, largo: 20, may: true, num: true, sim: true, claras: true };
  const tiempo = bits => { const seg = Math.pow(2, bits) / 2 / 1e10; return seg < 3600 ? "menos de una hora" : seg < 86400 * 365 ? Math.round(seg / 86400) + " días" : seg < 3.15e7 * 1e6 ? Math.round(seg / 3.15e7).toLocaleString("es-PA") + " años" : "millones de años"; };
  function generar() {
    let txt, bits;
    if (gen.tipo === "frase") {
      const p = Array.from({ length: gen.palabras }, () => { const w = PALABRAS[azar(PALABRAS.length)]; return gen.mayus ? w[0].toUpperCase() + w.slice(1) : w; });
      bits = gen.palabras * Math.log2(PALABRAS.length);
      if (gen.numero) { const i = azar(p.length); p[i] += azar(90) + 10; bits += Math.log2(90 * p.length); }
      txt = p.join(gen.sep);
    } else {
      const quitar = gen.claras ? /[O0Il1|`'"]/g : /[`'"]/g;
      const grupos = [["abcdefghijklmnopqrstuvwxyz", true], ["ABCDEFGHIJKLMNOPQRSTUVWXYZ", gen.may], ["0123456789", gen.num], ["!#$%&*+-=?@^_~.:;", gen.sim]].filter(g => g[1]).map(g => g[0].replace(quitar, ""));
      const todos = grupos.join("");
      // Se repite hasta que tenga al menos un carácter de cada grupo elegido
      do txt = Array.from({ length: gen.largo }, () => todos[azar(todos.length)]).join(""); while (!grupos.every(g => [...txt].some(c => g.includes(c))));
      bits = gen.largo * Math.log2(todos.length);
    }
    $("#genRes").textContent = txt;
    $("#genInfo").textContent = `${Math.round(bits)} bits de entropía · romperla probando 10 000 millones de claves por segundo tardaría ${tiempo(bits)}. ${gen.tipo === "frase" ? "Una frase es fácil de recordar y de escribir en el celular." : "Guárdala en un gestor de contraseñas: no hace falta memorizarla."}`;
  }
  function opciones() {
    const chk = (k, t) => `<label class="switch"><input type="checkbox" data-o="${k}" ${gen[k] ? "checked" : ""}><span></span>${t}</label>`;
    $("#genOpc").innerHTML = gen.tipo === "frase"
      ? `<label class="rango">Palabras <input type="range" min="4" max="10" value="${gen.palabras}" data-n="palabras" aria-label="Cantidad de palabras"><b>${gen.palabras}</b></label>
         <label class="rango">Separador <select class="field short" data-s="sep" aria-label="Separador">${[["-", "guion"], [".", "punto"], [" ", "espacio"], ["_", "guion bajo"]].map(([v, t]) => `<option value="${v}" ${gen.sep === v ? "selected" : ""}>${t}</option>`).join("")}</select></label>
         ${chk("mayus", "Mayúscula inicial")}${chk("numero", "Agregar un número")}`
      : `<label class="rango">Largo <input type="range" min="12" max="48" value="${gen.largo}" data-n="largo" aria-label="Cantidad de caracteres"><b>${gen.largo}</b></label>
         ${chk("may", "Mayúsculas")}${chk("num", "Números")}${chk("sim", "Símbolos")}${chk("claras", "Sin letras que se confunden (O/0, l/1)")}`;
    $("#genOpc").querySelectorAll("[data-n]").forEach(r => r.oninput = () => { gen[r.dataset.n] = +r.value; r.nextElementSibling.textContent = r.value; generar(); });
    $("#genOpc").querySelectorAll("[data-s]").forEach(s => s.onchange = () => { gen[s.dataset.s] = s.value; generar(); });
    $("#genOpc").querySelectorAll("[data-o]").forEach(c => c.onchange = () => { gen[c.dataset.o] = c.checked; generar(); });
  }
  $("#genTipo").querySelectorAll("button").forEach(b => b.onclick = () => {
    gen.tipo = b.dataset.v; $("#genTipo").querySelectorAll("button").forEach(x => x.classList.toggle("on", x === b)); opciones(); generar();
  });
  $("#genOtra").onclick = generar;
  $("#genCopiar").onclick = async () => {
    try { await navigator.clipboard.writeText($("#genRes").textContent); $("#genCopiar").textContent = "Copiada"; setTimeout(() => $("#genCopiar").textContent = "Copiar", 1600); }
    catch { $("#genInfo").textContent = "No se pudo copiar: selecciónala y usa Ctrl+C."; }
  };
  opciones(); generar();

  // OTP
  const secret = crypto.getRandomValues(new Uint8Array(20)), s32 = b32enc(secret);
  $("#sec").textContent = s32.match(/.{1,4}/g).join(" ");
  try {
    await loadScript("https://cdnjs.cloudflare.com/ajax/libs/qrcode-generator/1.4.4/qrcode.min.js");
    const q = window.qrcode(0, "M"); q.addData(`otpauth://totp/Centinela:demo?secret=${s32}&issuer=Centinela`); q.make();
    $("#qr").innerHTML = q.createSvgTag({ cellSize: 4, margin: 2 });
  } catch { $("#qr").textContent = "No se pudo cargar el generador de QR. Escribe la clave a mano en tu app."; }
  const tickOtp = async () => {
    if (!document.body.contains($("#code"))) return clearInterval(iv);
    $("#code").textContent = await totp(secret);
    $("#tbar").style.flexGrow = String(30 - (Date.now() / 1000) % 30); $("#tbar").parentElement.style.setProperty("--x", "0");
  };
  const iv = setInterval(tickOtp, 1000); tickOtp();
  $("#val").onclick = async () => {
    const c = $("#chk").value.trim(), now = Date.now();
    const ok = [0, -30000, 30000].map(d => totp(secret, now + d));
    const valid = (await Promise.all(ok)).includes(c);
    $("#otpres").innerHTML = valid ? '<div class="box ok">Código correcto: tu app y Centinela generan el mismo número sin comunicarse entre sí.</div>' : '<div class="box bad">Código incorrecto o vencido. Revisa que la hora del celular esté bien.</div>';
    ctx.log("🔑", `Verificación OTP: ${valid ? "correcta" : "incorrecta"}.`);
  };

  // Passkey
  const out = m => $("#pkres").innerHTML = m;
  const saved = () => JSON.parse(localStorage.getItem("centinela.passkey") || "null");
  if (!window.PublicKeyCredential) out('<div class="box bad">Este navegador no admite passkeys. Ábrelo en Chrome o Edge en http://localhost:8765.</div>');
  else if (saved()) out('<div class="box">Ya tienes una passkey creada en este equipo. Prueba «Iniciar sesión con passkey».</div>');
  $("#crear").onclick = async () => {
    try {
      const cred = await navigator.credentials.create({ publicKey: {
        challenge: crypto.getRandomValues(new Uint8Array(32)), rp: { name: "Centinela", id: location.hostname },
        user: { id: crypto.getRandomValues(new Uint8Array(16)), name: "usuario@centinela", displayName: "Usuario de Centinela" },
        pubKeyCredParams: [{ type: "public-key", alg: -7 }], authenticatorSelection: { userVerification: "preferred", residentKey: "preferred" }, timeout: 60000 } });
      const spki = cred.response.getPublicKey?.();
      localStorage.setItem("centinela.passkey", JSON.stringify({ id: b64(cred.rawId), spki: spki ? b64(spki) : null }));
      out('<div class="box ok"><b>Passkey creada.</b> Tu dispositivo generó un par de llaves: la privada se quedó en el equipo y Centinela guardó solo la pública.</div>');
      ctx.log("🔑", "Passkey creada con Windows Hello.");
    } catch (e) { out(`<div class="box bad">No se creó la passkey: ${esc(e.message)}</div>`); }
  };
  $("#entrar").onclick = async () => {
    const s = saved(); if (!s) return out('<div class="box">Primero crea una passkey.</div>');
    try {
      const challenge = crypto.getRandomValues(new Uint8Array(32));
      const a = await navigator.credentials.get({ publicKey: { challenge, allowCredentials: [{ type: "public-key", id: unb64(s.id) }], userVerification: "preferred", timeout: 60000 } });
      const cd = JSON.parse(new TextDecoder().decode(a.response.clientDataJSON));
      const retoOk = cd.challenge === b64(challenge).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
      let firmaOk = null;
      if (s.spki) {
        const key = await crypto.subtle.importKey("spki", unb64(s.spki), { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
        const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", a.response.clientDataJSON));
        const data = new Uint8Array([...new Uint8Array(a.response.authenticatorData), ...hash]);
        firmaOk = await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, derToRaw(a.response.signature), data);
      }
      const ok = retoOk && firmaOk !== false;
      out(ok ? `<div class="box ok"><b>Sesión iniciada sin contraseña.</b> El reto coincide${firmaOk ? " y la firma se verificó con la llave pública" : ""}. Sitio: ${esc(cd.origin)}.</div>` : '<div class="box bad">La firma no es válida.</div>');
      ctx.log("🔑", `Inicio de sesión con passkey: ${ok ? "verificado" : "falló"}.`);
    } catch (e) { out(`<div class="box bad">No se pudo iniciar sesión: ${esc(e.message)}</div>`); }
  };
  $("#borrar").onclick = () => { localStorage.removeItem("centinela.passkey"); out('<div class="box">Centinela olvidó la passkey. Puedes borrarla también de Windows en Configuración → Cuentas → Passkeys.</div>'); };
}
