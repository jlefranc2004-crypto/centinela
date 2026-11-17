// URLs y QR: analiza un enlace (o el enlace dentro de un código QR) y sigue sus redirecciones.
import { esc, findingsHTML, dropzone, loadScript, secHead } from "./ui.js";

const MARCAS = ["bancogeneral", "baccredomatic", "banistmo", "globalbank", "multibank", "cajadeahorros", "yappy",
  "paypal", "google", "microsoft", "apple", "amazon", "facebook", "instagram", "whatsapp", "netflix", "outlook", "office365", "itse"];
const ACORTADORES = ["bit.ly", "tinyurl.com", "t.co", "cutt.ly", "is.gd", "ow.ly", "rebrand.ly", "shorturl.at", "rb.gy", "t.ly", "s.id"];
const TLD_RIESGO = ["xyz", "top", "click", "zip", "mov", "icu", "cam", "tk", "ml", "ga", "cf", "gq", "work", "rest", "fit", "kim", "men", "loan", "buzz", "monster", "cyou", "sbs"];
const PALABRAS = /(login|signin|verify|verifica|secure|seguro|update|actualiza|account|cuenta|banca|clave|password|confirm|desbloque|premio|gratis)/i;

function lev(a, b) {
  const d = Array.from({ length: a.length + 1 }, (_, i) => [i]);
  for (let j = 1; j <= b.length; j++) d[0][j] = j;
  for (let i = 1; i <= a.length; i++) for (let j = 1; j <= b.length; j++)
    d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
  return d[a.length][b.length];
}
function registrable(host) {
  const p = host.split(".");
  if (p.length >= 3 && p.at(-1).length === 2 && ["com", "net", "org", "gob", "edu", "ac", "co"].includes(p.at(-2))) return p.slice(-3).join(".");
  return p.slice(-2).join(".");
}

export function analyzeUrl(raw) {
  const out = [];
  let u;
  try { u = new URL(/^[a-z][\w+.-]*:\/\//i.test(raw) ? raw : "http://" + raw); } catch { return [{ sev: "media", t: "No es un enlace válido", d: raw, f: "Revisa que el texto sea una dirección web completa." }]; }
  const host = u.hostname.toLowerCase();
  const reg = registrable(host), label = reg.split(".")[0].replace(/-/g, "");
  if (u.protocol === "http:") out.push({ sev: "media", t: "El sitio no usa cifrado (HTTP)", d: "Lo que escribas en esa página viaja sin cifrar.", f: "No ingreses contraseñas ni datos personales en sitios sin HTTPS.", r: "OWASP ASVS 9.1" });
  if (/^\d+\.\d+\.\d+\.\d+$/.test(host) || host.includes(":")) out.push({ sev: "alta", t: "El enlace usa una dirección IP en vez de un dominio", d: `Host: ${host}. Los sitios legítimos casi siempre usan un nombre de dominio.`, f: "Desconfía de enlaces que llevan a una IP." });
  if (u.username || u.password) out.push({ sev: "alta", t: "El enlace contiene «@» para engañar", d: "Todo lo que va antes de la @ se ignora: el destino real es lo que viene después.", f: "Fíjate en el dominio que aparece después de la @." });
  if (host.split(".").some(l => l.startsWith("xn--"))) out.push({ sev: "alta", t: "Dominio con letras de otro alfabeto (punycode)", d: `${host} puede verse igual a un sitio conocido usando letras parecidas.`, f: "Escribe tú la dirección del sitio oficial en lugar de usar el enlace.", r: "Ataque homógrafo" });
  if (TLD_RIESGO.includes(host.split(".").at(-1))) out.push({ sev: "media", t: `Terminación de dominio poco confiable (.${host.split(".").at(-1)})`, d: "Es barata y muy usada en campañas de phishing.", f: "Verifica el sitio antes de ingresar datos." });
  if (ACORTADORES.includes(host)) out.push({ sev: "media", t: `Acortador de enlaces (${host})`, d: "Esconde el destino real. Abajo se muestra a dónde lleva.", f: "Revisa el destino final antes de abrirlo." });
  // Compara la marca con el dominio completo y con cada palabra del dominio (separadas por puntos o guiones).
  const tokens = [...new Set([label, ...host.split(/[.\-]/)])].filter(x => x.length >= 4);
  marcas: for (const m of MARCAS) {
    if (label === m) continue;
    for (const tk of tokens) {
      const d = lev(tk, m);
      if (d > 0 && d <= 2 && m.length > 4) { out.push({ sev: "critica", t: `El dominio imita a «${m}»`, d: `«${tk}» se parece mucho a «${m}» (${d} letra${d > 1 ? "s" : ""} de diferencia). Es la técnica de typosquatting: el dominio real es ${reg}.`, f: "No ingreses datos. Entra escribiendo tú la dirección oficial.", r: "Typosquatting" }); break marcas; }
    }
    if (host.replace(/-/g, "").includes(m)) { out.push({ sev: "critica", t: `Usa el nombre «${m}» pero el dominio real es ${reg}`, d: `El nombre de la marca aparece en la dirección (${host}), pero el sitio pertenece a ${reg}.`, f: "El dominio real es lo que va justo antes de la terminación (.com, .com.pa…). Desconfía.", r: "Phishing por subdominio" }); break; }
  }
  if (host.split(".").length > 4) out.push({ sev: "media", t: "Demasiados subdominios", d: host, f: "Fíjate en el dominio real: " + reg });
  if (PALABRAS.test(u.pathname + u.search) && !MARCAS.includes(label)) out.push({ sev: "media", t: "Palabras típicas de phishing en el enlace", d: `«${(u.pathname + u.search).match(PALABRAS)[0]}» en un sitio que no es de una marca conocida.`, f: "Las páginas falsas usan palabras como «verifica» o «cuenta» para meter prisa." });
  if (raw.length > 100) out.push({ sev: "baja", t: "Enlace muy largo", d: `${raw.length} caracteres. Los enlaces largos suelen esconder el dominio real.`, f: "Revisa el dominio con calma." });
  return out;
}

export async function render(ctx) {
  ctx.root.innerHTML = `<div class="pcard">
      <div class="toolbar"><input class="field" id="url" placeholder="Pega un enlace, por ejemplo https://bit.ly/…" autocomplete="off" aria-label="Enlace a analizar"><button class="btn primary" id="go">Analizar enlace</button></div>
      <div id="qr" style="margin-top:12px"></div></div><div id="res"></div>`;
  const $ = s => ctx.root.querySelector(s), res = $("#res");
  const tipoPaso = e => /no existe|red interna|no válida|sin respuesta/i.test(e) ? "bad" : /^2\d\d$/.test(e) ? "ok" : /^3\d\d$/.test(e) ? "" : "off";
  const run = async (raw, origen = "Enlace") => {
    raw = raw.trim(); if (!raw) return;
    $("#url").value = raw;
    res.innerHTML = `<div class="pcard" style="display:flex;gap:12px;align-items:center"><span class="pdot on" style="background:var(--acento)"></span><div><b style="font:600 12.5px var(--mono);color:var(--cian)">Analizando y siguiendo redirecciones…</b><div class="muted" style="font-size:12.5px">Se visita cada salto sin abrir la página.</div></div></div>`;
    let found = analyzeUrl(raw), cadena = [], final = raw;
    try {
      const r = await ctx.api("redirecciones?url=" + encodeURIComponent(/^[a-z]+:\/\//i.test(raw) ? raw : "http://" + raw));
      cadena = r.cadena || []; final = r.final || raw;
      if (cadena.some(c => /no existe/i.test(c.estado))) found.push({ sev: "media", t: "El dominio no existe", d: "No se pudo encontrar en Internet. Puede ser un error de escritura, un sitio ya dado de baja o un dominio de phishing que fue bloqueado.", f: "No intentes abrirlo; si te llegó por mensaje, repórtalo." });
      if (cadena.length > 2) found.push({ sev: "media", t: `${cadena.length - 1} redirecciones antes del destino`, d: "El enlace pasa por varios sitios antes de llegar. Es una forma de esconder el destino real.", f: "Fíjate en el destino final." });
      if (final !== raw && cadena.length > 1) for (const x of analyzeUrl(final)) found.push({ ...x, t: "Destino final: " + x.t });
    } catch { cadena = [{ url: raw, estado: "No se pudieron seguir las redirecciones" }]; }
    const seen = new Set(); found = found.filter(x => !seen.has(x.t) && seen.add(x.t));
    const grave = found.some(f => f.sev === "critica" || f.sev === "alta");
    res.innerHTML = `<div class="evalcard"><div class="row"><span class="at" style="font:500 10.5px var(--mono);text-transform:uppercase;letter-spacing:.06em;color:var(--texto-3)">${esc(origen)} evaluado</span>
        <span class="chip ${grave ? "bad" : found.length ? "" : "ok"}" style="margin-left:auto">${grave ? "● Riesgo alto" : found.length ? "Revisar" : "Sin señales"}</span></div>
        <div class="row" style="margin-top:8px">Origen: <b>${esc(raw)}</b></div>
        <div class="fin ${grave ? "bad" : ""}"><span class="at" style="font:500 10.5px var(--mono);text-transform:uppercase;color:var(--texto-3)">Destino final</span><span class="u">${esc(final)}</span></div></div>` +
      findingsHTML(found, "No se encontraron señales de phishing. Aun así, entra solo si esperabas ese enlace.", "Hallazgos de seguridad") +
      secHead("Recorrido del enlace", null, `${cadena.length} ${cadena.length === 1 ? "paso" : "pasos"}`) +
      `<div class="hops">${cadena.map((c, i) => `<div class="hop ${tipoPaso(c.estado)}"><span class="n">${String(i + 1).padStart(2, "0")}</span><span class="u">${esc(c.url)}</span><span class="chip ${tipoPaso(c.estado) === "bad" ? "bad" : tipoPaso(c.estado) === "ok" ? "ok" : "blue"}">${esc(c.estado)}</span></div>`).join("")}</div>`;
    let u = null; try { u = new URL(final.includes("://") ? final : "http://" + final); } catch { }
    const extra = u ? `<div class="asec"><span class="at">Datos del destino</span><div class="kv" style="margin:0"><span>Protocolo</span><span>${u.protocol === "https:" ? "HTTPS" : "HTTP sin cifrar"}</span><span>Dominio</span><span>${esc(u.hostname)}</span><span>Saltos</span><span>${Math.max(0, cadena.length - 1)}</span></div></div>` : "";
    const veredicto = grave ? ["Peligroso", "bad"] : found.length ? ["Revisar", "warn"] : ["Sin señales", ""];
    const kpis = [
      { k: "Veredicto", v: veredicto[0], lead: true, tono: veredicto[1], s: u ? u.hostname : raw },
      { k: "Hallazgos", v: found.length, tono: grave ? "bad" : "" },
      { k: "Redirecciones", v: Math.max(0, cadena.length - 1), s: cadena.length > 1 ? "saltos antes del destino" : "va directo" },
      { k: "Cifrado", v: u?.protocol === "https:" ? "HTTPS" : "HTTP", tono: u?.protocol === "https:" ? "" : "warn", s: u?.protocol === "https:" ? "la conexión va cifrada" : "sin cifrar" },
    ];
    ctx.done(found, { kpis, title: "Resumen del enlace", sub: final, extra });
    ctx.log("🔗", `Enlace analizado: ${raw.slice(0, 60)} (${found.length} hallazgos).`);
  };
  $("#go").onclick = () => run($("#url").value);
  $("#url").onkeydown = e => { if (e.key === "Enter") run($("#url").value); };
  dropzone($("#qr"), { accept: "image/*", text: "¿Tienes un código QR? Suelta aquí una foto o captura del QR", sub: "PNG, JPG o WEBP. Se lee aquí mismo." }, async file => {
    res.innerHTML = '<div class="box">Leyendo el código QR…</div>';
    try {
      await loadScript("https://cdn.jsdelivr.net/npm/jsqr@1.4.0/dist/jsQR.js");
      const img = await createImageBitmap(file);
      const scale = Math.min(1, 1600 / Math.max(img.width, img.height));
      const c = document.createElement("canvas"); c.width = img.width * scale; c.height = img.height * scale;
      const g = c.getContext("2d"); g.drawImage(img, 0, 0, c.width, c.height);
      const qr = window.jsQR(g.getImageData(0, 0, c.width, c.height).data, c.width, c.height);
      if (!qr) { res.innerHTML = '<div class="box bad">No se encontró un código QR en la imagen. Prueba con una foto más nítida y de frente.</div>'; return; }
      if (/^(https?:\/\/|www\.)/i.test(qr.data)) run(qr.data, "Contenido del QR");
      else res.innerHTML = `<div class="box"><b>El QR contiene texto, no un enlace:</b><br>${esc(qr.data)}</div>`;
    } catch (e) { res.innerHTML = `<div class="box bad">${esc(e.message)}</div>`; }
  });
}
