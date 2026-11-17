// Análisis de correos (.eml o código fuente pegado): remitente falso, SPF/DKIM/DMARC, enlaces engañosos,
// presión y pedidos de datos, y los adjuntos con el mismo motor de «Análisis de archivos». Todo en el navegador.
import { esc, findingsHTML, dropzone, loadScript, secHead, fmtSize, SEV } from "./ui.js";
import { analyzeUrl } from "./urls.js";
import { analizarArchivo } from "./archivos.js";

const MARCAS = [["paypal", "PayPal"], ["microsoft", "Microsoft"], ["office", "Microsoft 365"], ["outlook", "Outlook"], ["apple", "Apple"], ["icloud", "iCloud"], ["google", "Google"],
  ["amazon", "Amazon"], ["netflix", "Netflix"], ["facebook", "Facebook"], ["instagram", "Instagram"], ["whatsapp", "WhatsApp"], ["dhl", "DHL"], ["fedex", "FedEx"], ["ups", "UPS"],
  ["bancogeneral", "Banco General"], ["banco general", "Banco General"], ["bac", "BAC"], ["banistmo", "Banistmo"], ["yappy", "Yappy"], ["globalbank", "Global Bank"], ["multibank", "Multibank"],
  ["cajadeahorros", "Caja de Ahorros"], ["caja de ahorros", "Caja de Ahorros"], ["dgi", "DGI"], ["binance", "Binance"], ["coinbase", "Coinbase"], ["docusign", "DocuSign"], ["wetransfer", "WeTransfer"]];
const GRATIS = /^(gmail|googlemail|hotmail|outlook|live|yahoo|ymail|aol|icloud|me|proton|protonmail|gmx|mail|yandex|zoho)\.[a-z.]+$/i;
const URGENCIA = /(urgente|inmediat|de inmediato|24 horas|48 horas|suspend|bloquead|desactivad|cancelad|vence hoy|último aviso|ultimo aviso|acción requerida|accion requerida|verifique|verifica tu|confirme|confirma tu|actualice|actualiza tus datos|evite|multa|premio|ganador|reembolso pendiente|paquete retenido|pago pendiente|factura vencida|actividad inusual|inicio de sesión inusual)/gi;
const DATOS = /(contraseña|contrasena|clave|\bpin\b|código de verificación|codigo de verificacion|número de tarjeta|numero de tarjeta|\bcvv\b|fecha de vencimiento|cédula|cedula|datos bancarios|token)/gi;
const ADJ_RIESGO = /\.(html?|shtml|svg|hta|exe|scr|com|pif|bat|cmd|vbs|vbe|js|jse|wsf|lnk|iso|img|vhdx?|msi|one|docm|xlsm|pptm|jar|ps1)$/i;

// ---------- Lectura del MIME ----------
const aBinario = buf => { const b = new Uint8Array(buf); let s = ""; for (let i = 0; i < b.length; i += 32768) s += String.fromCharCode.apply(null, b.subarray(i, i + 32768)); return s; };
const deBinario = s => Uint8Array.from(s, c => c.charCodeAt(0) & 255);
const textoUtf8aBinario = s => aBinario(new TextEncoder().encode(s));
function decodificar(bytes, charset = "utf-8") { try { return new TextDecoder(charset.toLowerCase().replace(/^(us-ascii|ascii)$/, "utf-8")).decode(bytes); } catch { return new TextDecoder("utf-8").decode(bytes); } }
const b64 = s => { try { return deBinario(atob(s.replace(/[^A-Za-z0-9+/=]/g, ""))); } catch { return new Uint8Array(); } };
const qp = s => deBinario(s.replace(/=\r?\n/g, "").replace(/=([0-9A-F]{2})/gi, (_, h) => String.fromCharCode(parseInt(h, 16))));
// Palabras codificadas en las cabeceras: =?utf-8?B?...?= y =?utf-8?Q?...?=
const palabras = s => (/[-ÿ]/.test(s = String(s || "")) ? decodificar(deBinario(s)) : s).replace(/=\?([^?]+)\?([bq])\?([^?]*)\?=\s*(?==\?)/gi, "=?$1?$2?$3?=").replace(/=\?([^?]+)\?([bq])\?([^?]*)\?=/gi, (_, cs, en, t) =>
  decodificar(en.toLowerCase() === "b" ? b64(t) : qp(t.replace(/_/g, " ")), cs));
const param = (s, k) => (String(s).match(new RegExp(`(?:^|;)\\s*${k}\\*?=\\s*(?:"([^"]*)"|([^;\\s]+))`, "i")) || []).slice(1).find(Boolean) || "";

function separar(bin) {
  const m = bin.match(/\r?\n\r?\n/);
  const cab = m ? bin.slice(0, m.index) : bin, cuerpo = m ? bin.slice(m.index + m[0].length) : "";
  const h = [];
  for (const l of cab.replace(/\r?\n[ \t]+/g, " ").split(/\r?\n/)) { const x = l.match(/^([\w-]+):\s*(.*)$/); if (x) h.push([x[1].toLowerCase(), x[2]]); }
  return { h, cuerpo };
}
const uno = (h, k) => h.find(x => x[0] === k)?.[1] || "";
const todos = (h, k) => h.filter(x => x[0] === k).map(x => x[1]);

function leerParte(bin, r, nivel = 0) {
  const { h, cuerpo } = separar(bin);
  const ct = uno(h, "content-type") || "text/plain", tipo = ct.split(";")[0].trim().toLowerCase();
  if (tipo.startsWith("multipart/") && nivel < 8) {
    const b = param(ct, "boundary");
    if (b) for (const p of cuerpo.split("--" + b).slice(1)) { if (p.startsWith("--")) break; leerParte(p.replace(/^\r?\n/, ""), r, nivel + 1); }
    return;
  }
  if (tipo === "message/rfc822" && nivel < 8) { leerParte(cuerpo, r, nivel + 1); return; }
  const cte = uno(h, "content-transfer-encoding").toLowerCase();
  const bytes = cte === "base64" ? b64(cuerpo) : cte === "quoted-printable" ? qp(cuerpo) : deBinario(cuerpo);
  const disp = uno(h, "content-disposition");
  let nombre = param(disp, "filename") || param(ct, "name");
  nombre = palabras(decodeURIComponent(nombre.replace(/^[\w-]+''/, "").replace(/%(?![0-9a-f]{2})/gi, "%25")));
  if (nombre || /^attachment/i.test(disp) || !(tipo.startsWith("text/"))) { r.adjuntos.push({ nombre: nombre || "sin-nombre", tipo, bytes }); return; }
  const t = decodificar(bytes, param(ct, "charset") || "utf-8");
  if (tipo === "text/html") r.html += t; else r.texto += t;
}

function direccion(s) {
  s = palabras(s).trim();
  const m = s.match(/^\s*"?([^"<]*?)"?\s*<([^>]+)>/);
  const correo = (m ? m[2] : s).trim().toLowerCase(), nombre = m ? m[1].trim() : "";
  return { nombre, correo, dominio: correo.split("@")[1] || "" };
}
function registrable(host) {
  const p = String(host).toLowerCase().split(".").filter(Boolean);
  if (p.length >= 3 && p.at(-1).length === 2 && ["com", "net", "org", "gob", "edu", "ac", "co"].includes(p.at(-2))) return p.slice(-3).join(".");
  return p.slice(-2).join(".");
}
const hostDe = u => { try { return new URL(u).hostname.toLowerCase(); } catch { return ""; } };

export function leerCorreo(bin) {
  const r = { texto: "", html: "", adjuntos: [] };
  leerParte(bin, r);
  const { h } = separar(bin);
  r.h = h;
  r.de = direccion(uno(h, "from")); r.para = palabras(uno(h, "to")); r.asunto = palabras(uno(h, "subject")); r.fecha = uno(h, "date");
  r.responder = uno(h, "reply-to") ? direccion(uno(h, "reply-to")) : null;
  r.retorno = uno(h, "return-path") ? direccion(uno(h, "return-path")) : null;
  // Autenticación: el primer Authentication-Results es el del servidor que recibió el correo
  const ar = todos(h, "authentication-results").join(" ; ") + " " + todos(h, "arc-authentication-results").join(" ; ");
  const res = k => (ar.match(new RegExp(`\\b${k}=(\\w+)`, "i")) || [])[1]?.toLowerCase() || "";
  r.auth = { spf: res("spf") || (uno(h, "received-spf").match(/^\s*(\w+)/) || [])[1]?.toLowerCase() || "", dkim: res("dkim"), dmarc: res("dmarc") };
  const rec = todos(h, "received");
  r.saltos = rec.length;
  r.origen = (rec.at(-1) || "").match(/from\s+(\S+)(?:\s+\(([^)]*)\))?/i)?.slice(1).filter(Boolean).join(" ") || "";
  // Enlaces del HTML (con el texto que se ve) y del texto plano
  r.enlaces = []; r.formularios = 0; r.scripts = 0; r.imagenesRemotas = 0;
  if (r.html) {
    const doc = new DOMParser().parseFromString(r.html, "text/html");
    for (const a of doc.querySelectorAll("a[href]")) { const href = a.getAttribute("href").trim(); if (/^https?:/i.test(href)) r.enlaces.push({ href, texto: a.textContent.replace(/\s+/g, " ").trim().slice(0, 120) }); }
    r.formularios = doc.querySelectorAll("form").length; r.scripts = doc.querySelectorAll("script").length;
    r.imagenesRemotas = [...doc.querySelectorAll("img[src]")].filter(i => /^https?:/i.test(i.getAttribute("src"))).length;
    r.textoVisible = (doc.body?.textContent || "").replace(/\s+/g, " ");
  }
  for (const u of (r.texto.match(/https?:\/\/[^\s<>"')\]]+/g) || [])) if (!r.enlaces.some(e => e.href === u)) r.enlaces.push({ href: u, texto: "" });
  return r;
}

// ---------- Análisis ----------
export async function analizarCorreo(r, { JSZip } = {}) {
  const out = [];
  const h = (sev, t, d, f, ref) => out.push({ sev, t, d, f, r: ref });
  const { spf, dkim, dmarc } = r.auth;
  if (dmarc === "fail") h("critica", "El correo no pasó DMARC", "El servidor que lo recibió comprobó que no viene de quien dice ser: el dominio del remitente no lo autoriza.", "No respondas ni abras enlaces. Es casi seguro una suplantación.", "DMARC · RFC 7489");
  if (spf === "fail") h("alta", "SPF falló: el servidor que lo envió no está autorizado", `El dominio ${r.de.dominio} no permite enviar correo desde el servidor de origen.`, "Trátalo como sospechoso aunque el remitente parezca conocido.", "SPF · RFC 7208");
  else if (spf === "softfail") h("media", "SPF dudoso (softfail)", `El dominio ${r.de.dominio} no reconoce del todo al servidor que lo envió.`, "Revisa el resto de las señales antes de confiar.", "SPF · RFC 7208");
  if (dkim === "fail") h("alta", "La firma DKIM no es válida", "El correo pudo ser modificado en el camino o la firma es falsa.", "No confíes en el contenido.", "DKIM · RFC 6376");
  if (!spf && !dkim && !dmarc) h("baja", "No trae resultados de autenticación", "El archivo no incluye las cabeceras Authentication-Results (pasa al guardar el correo desde algunos programas).", "Para un análisis completo, usa «Mostrar original» o «Ver código fuente» y pega todo el texto.");

  // Remitente
  const de = r.de, nombre = de.nombre.toLowerCase(), dom = de.dominio, reg = registrable(dom);
  const correoEnNombre = de.nombre.match(/[\w.+-]+@([\w-]+\.[\w.-]+)/);
  if (correoEnNombre && registrable(correoEnNombre[1]) !== reg) h("alta", "El nombre del remitente muestra otra dirección", `Se ve «${de.nombre}», pero el correo real es ${de.correo}.`, "Fíjate siempre en la dirección completa, no en el nombre.", "Suplantación del nombre visible");
  const marca = MARCAS.find(([k]) => nombre.replace(/\s+/g, " ").includes(k) && !reg.replace(/[^a-z]/g, "").includes(k.replace(/\s+/g, "")));
  if (marca) h(GRATIS.test(dom) ? "critica" : "alta", `Dice ser ${marca[1]} pero escribe desde ${dom}`, GRATIS.test(dom) ? `${marca[1]} nunca escribe desde un correo gratuito (${dom}).` : `El dominio ${reg} no es de ${marca[1]}.`, "Entra tú a la web o app oficial en lugar de usar el correo.", "Suplantación de marca");
  if (dom) for (const x of analyzeUrl("https://" + dom).filter(x => x.sev === "critica" || /punycode|IP/.test(x.t))) h(x.sev, `Remitente: ${x.t}`, x.d, x.f, x.r);
  if (r.responder && registrable(r.responder.dominio) !== reg) h("media", "Las respuestas irían a otra dirección", `Si respondes, el correo va a ${r.responder.correo} y no a ${de.correo}.`, "Es un truco común en fraudes de facturas y de «CEO». Confirma por teléfono.", "Reply-To distinto");

  // Contenido
  const todoTexto = `${r.asunto} ${r.texto} ${r.textoVisible || ""}`;
  const urg = [...new Set((todoTexto.match(URGENCIA) || []).map(x => x.toLowerCase()))];
  if (urg.length >= 2) h("media", "Mete prisa o miedo", `Usa expresiones como: ${urg.slice(0, 5).map(x => "«" + x + "»").join(", ")}.`, "Los bancos y empresas reales no te amenazan con plazos de horas. Respira y verifica por otro medio.", "Ingeniería social");
  const datos = [...new Set((todoTexto.match(DATOS) || []).map(x => x.toLowerCase()))];
  if (datos.length) h(datos.length >= 2 ? "alta" : "media", "Habla de datos que nunca se piden por correo", `Menciona: ${datos.slice(0, 5).map(x => "«" + x + "»").join(", ")}.`, "Nadie legítimo te pedirá contraseñas, PIN ni códigos por correo.", "Robo de credenciales · T1566");
  if (r.formularios) h("alta", "El correo trae un formulario para escribir datos", "Lo que escribas ahí se envía a quien mandó el correo.", "No completes formularios dentro de un correo.", "Phishing · T1566");
  if (r.scripts) h("alta", "El correo trae código JavaScript", "Los correos legítimos no necesitan ejecutar código.", "No lo abras en un navegador.");

  // Enlaces
  r.revisados = [];
  const vistos = new Set();
  for (const e of r.enlaces.slice(0, 60)) {
    const host = hostDe(e.href); if (!host) continue;
    const mostrado = e.texto.match(/(?:https?:\/\/)?((?:[\w-]+\.)+[a-z]{2,})(?:[\/\s]|$)/i)?.[1];
    const engano = !!mostrado && registrable(mostrado) !== registrable(host);
    const hall = vistos.has(host) ? [] : analyzeUrl(e.href);
    vistos.add(host);
    if (engano) h("alta", "Un enlace muestra un sitio y lleva a otro", `Dice «${mostrado}» pero lleva a ${host}.`, "Pasa el ratón por encima del enlace antes de hacer clic y mira la dirección real.", "Enlace engañoso");
    for (const x of hall.filter(x => x.sev !== "baja" && !/HTTP\)/.test(x.t))) h(x.sev, `Enlace a ${host}: ${x.t}`, x.d, x.f, x.r);
    const peor = [...hall, ...(engano ? [{ sev: "alta" }] : [])].sort((a, b) => "critica alta media baja".indexOf(a.sev) - "critica alta media baja".indexOf(b.sev))[0]?.sev || "";
    r.revisados.push({ ...e, host, engano, peor });
  }

  // Adjuntos: el mismo motor que «Análisis de archivos»
  r.analisis = [];
  for (const a of r.adjuntos.slice(0, 10)) {
    if (/^image\//.test(a.tipo) && !/\.svg$/i.test(a.nombre) && a.bytes.length < 2e6) { r.analisis.push({ ...a, res: null }); continue; }
    if (!JSZip && a.bytes[0] === 0x50 && a.bytes[1] === 0x4b) { try { await loadScript("https://cdnjs.cloudflare.com/ajax/libs/jszip/3.10.1/jszip.min.js"); JSZip = window.JSZip; } catch { } }
    const res = await analizarArchivo(a.nombre, a.bytes, { JSZip });
    r.analisis.push({ ...a, res });
    if (/\.(html?|shtml|svg)$/i.test(a.nombre)) h("alta", `Adjunto web: ${a.nombre}`, "Un archivo HTML o SVG adjunto abre una página falsa sin pasar por Internet (HTML smuggling).", "No lo abras. Ningún banco envía su página como adjunto.", "T1027.006 · HTML smuggling");
    else if (ADJ_RIESGO.test(a.nombre)) h("alta", `Adjunto que puede ejecutar algo: ${a.nombre}`, "Ese tipo de archivo puede instalar programas o ejecutar macros al abrirlo.", "No lo abras. Si lo esperabas, confirma con quien lo envió por otro medio.", "T1566.001 · Adjunto malicioso");
    for (const x of res.hallazgos.filter(x => x.sev === "critica" || x.sev === "alta")) h(x.sev, `${a.nombre}: ${x.t}`, x.d, x.f, x.r);
  }
  const PESOS = { critica: 60, alta: 25, media: 10, baja: 2 };
  const puntaje = Math.min(100, out.reduce((n, x) => n + PESOS[x.sev], 0));
  return { hallazgos: out, puntaje, veredicto: puntaje >= 60 ? "peligroso" : puntaje >= 25 ? "sospechoso" : "limpio" };
}

// ---------- Pantalla ----------
const VEREDICTO = { peligroso: ["Peligroso", "st-fail"], sospechoso: ["Sospechoso", "st-review"], limpio: ["Sin señales graves", "st-ok"] };
const AUTH = v => !v ? `<span class="st st-closed">sin dato</span>` : v === "pass" ? `<span class="st st-ok">pasa</span>` : ["fail", "softfail", "permerror"].includes(v) ? `<span class="st st-fail">${esc(v)}</span>` : `<span class="st st-review">${esc(v)}</span>`;

export async function render(ctx) {
  ctx.root.innerHTML = `
    <div class="pcard"><div id="dz"></div>
      <details style="margin-top:14px"><summary class="muted" style="cursor:pointer;font-size:13px">O pega el código fuente del correo</summary>
        <p class="muted" style="font-size:12.5px;margin:8px 0">En Gmail: los tres puntos > «Mostrar original» > copiar. En Outlook: «Ver» > «Ver código fuente del mensaje».</p>
        <textarea class="field code" id="fuente" placeholder="Received: from …&#10;From: …&#10;Subject: …" aria-label="Código fuente del correo"></textarea>
        <button class="btn primary" id="analizar">Analizar texto pegado</button></details>
      <p class="muted" style="margin:12px 0 0;font-size:12.5px">Se analiza aquí mismo: el correo no se sube a ningún servidor. Para guardar un correo como archivo: en Outlook, arrástralo al escritorio; en Gmail, «Descargar mensaje».</p></div>
    <div id="res"></div>`;
  const $ = s => ctx.root.querySelector(s);
  let JSZip = null;

  async function analizar(bin, origen) {
    $("#res").innerHTML = `<div class="box">Analizando ${esc(origen)}…</div>`;
    try {
      const r = leerCorreo(bin);
      if (!r.de.correo && !r.asunto && !r.texto && !r.html) throw new Error("no parece un correo (faltan las cabeceras From, Subject…)");
      const a = await analizarCorreo(r, { JSZip });
      pintar(r, a, origen);
    } catch (e) { $("#res").innerHTML = `<div class="box bad">No se pudo leer el correo: ${esc(e.message)}.</div>`; }
  }

  function pintar(r, a, origen) {
    const [vt, vc] = VEREDICTO[a.veredicto];
    $("#res").innerHTML = `
      <div class="pcard">
        <div class="hd" style="display:flex;gap:10px;align-items:center;flex-wrap:wrap"><span class="st ${vc}">${vt}</span><span class="muted mono" style="font-size:12px">${esc(origen)} · puntaje ${a.puntaje}/100</span></div>
        <h3 style="margin:10px 0 12px;font-size:17px">${esc(r.asunto || "(sin asunto)")}</h3>
        <dl class="ficha">
          <dt>De</dt><dd>${r.de.nombre ? `${esc(r.de.nombre)} ` : ""}<span class="mono">&lt;${esc(r.de.correo)}&gt;</span></dd>
          ${r.responder ? `<dt>Responder a</dt><dd class="mono">${esc(r.responder.correo)}</dd>` : ""}
          ${r.retorno && r.retorno.correo !== r.de.correo ? `<dt>Rebotes a</dt><dd class="mono">${esc(r.retorno.correo)}</dd>` : ""}
          <dt>Para</dt><dd>${esc(r.para || "—")}</dd>
          <dt>Fecha</dt><dd>${esc(r.fecha || "—")}</dd>
          <dt>Autenticación</dt><dd>SPF ${AUTH(r.auth.spf)} DKIM ${AUTH(r.auth.dkim)} DMARC ${AUTH(r.auth.dmarc)}</dd>
          ${r.origen ? `<dt>Salió de</dt><dd class="mono">${esc(r.origen)} · ${r.saltos} ${r.saltos === 1 ? "servidor" : "servidores"} en el camino</dd>` : ""}
          <dt>Contenido</dt><dd>${r.revisados.length} ${r.revisados.length === 1 ? "enlace" : "enlaces"} · ${r.adjuntos.length} ${r.adjuntos.length === 1 ? "adjunto" : "adjuntos"}${r.imagenesRemotas ? ` · ${r.imagenesRemotas} imágenes remotas (avisan al remitente cuando lo abres)` : ""}</dd>
        </dl></div>
      ${findingsHTML(a.hallazgos, "No se encontraron señales de phishing ni de suplantación.", "Señales encontradas")}
      ${r.revisados.length ? `<section style="margin-top:18px">${secHead("Enlaces", r.revisados.length)}<div class="tbox"><div class="tscroll"><table class="dt filas"><thead><tr><th>Se ve</th><th>Lleva a</th><th>Riesgo</th></tr></thead><tbody>
        ${r.revisados.map(e => `<tr><td>${esc(e.texto || "—")}</td><td class="m" style="word-break:break-all">${esc(e.host)}<div class="muted" style="font-size:11.5px">${esc(e.href.slice(0, 120))}${e.href.length > 120 ? "…" : ""}</div></td>
          <td>${e.peor ? `<span class="sev ${e.peor}">${SEV[e.peor]}</span>` : '<span class="muted">—</span>'}${e.engano ? ' <span class="st st-fail">Engañoso</span>' : ""}</td></tr>`).join("")}
      </tbody></table></div></div></section>` : ""}
      ${r.analisis.length ? `<section style="margin-top:18px">${secHead("Adjuntos", r.analisis.length)}<div class="tbox"><div class="tscroll"><table class="dt"><thead><tr><th>Archivo</th><th>Tipo</th><th class="num">Tamaño</th><th>Resultado</th></tr></thead><tbody>
        ${r.analisis.map(x => { const [t, c] = x.res ? VEREDICTO[x.res.veredicto] : ["Imagen", "st-closed"]; return `<tr><td><b>${esc(x.nombre)}</b>${x.res ? `<div class="muted mono" style="font-size:11px">SHA-256 ${x.res.sha256.slice(0, 16)}…</div>` : ""}</td><td class="m">${esc(x.tipo)}</td><td class="num">${fmtSize(x.bytes.length)}</td><td><span class="st ${c}">${t}</span></td></tr>`; }).join("")}
      </tbody></table></div></div></section>` : ""}`;
    ctx.log(a.veredicto === "limpio" ? "✅" : "⚠️", `Correo «${esc((r.asunto || "sin asunto").slice(0, 60))}»: ${vt.toLowerCase()} (${a.hallazgos.length} señales).`);
    const t = s => a.hallazgos.filter(x => x.sev === s).length;
    ctx.done(a.hallazgos, {
      title: "Señales del correo", sub: `${r.de.correo || "remitente desconocido"}`,
      kpis: [
        { k: "Veredicto", v: vt, lead: true, tono: a.veredicto === "peligroso" ? "bad" : a.veredicto === "sospechoso" ? "warn" : "", s: `puntaje ${a.puntaje}/100`, sTono: a.veredicto === "limpio" ? "ok" : "" },
        { k: "Graves", v: t("critica") + t("alta"), tono: t("critica") + t("alta") ? "bad" : "", s: "críticas y altas" },
        { k: "Autenticación", v: [r.auth.spf, r.auth.dkim, r.auth.dmarc].filter(x => x === "pass").length, suf: "/3", s: "SPF, DKIM y DMARC" },
        { k: "Enlaces", v: r.revisados.length, s: `${r.revisados.filter(e => e.peor === "critica" || e.peor === "alta").length} peligrosos` },
        { k: "Adjuntos", v: r.adjuntos.length, s: `${r.analisis.filter(x => x.res && x.res.veredicto !== "limpio").length} con señales` },
      ],
      finding: a.hallazgos.length ? `<b>${vt}</b>. Lo más importante: <b>${esc([...a.hallazgos].sort((x, y) => "critica alta media baja".indexOf(x.sev) - "critica alta media baja".indexOf(y.sev))[0].t)}</b>.` : "Sin señales de phishing ni de suplantación en este correo.",
    });
  }

  dropzone($("#dz"), { accept: ".eml,message/rfc822,.txt", text: "Suelta aquí un correo guardado (.eml)", sub: "Revisa remitente, SPF/DKIM/DMARC, enlaces y adjuntos" }, async f => {
    if (f.size > 40 * 1048576) { $("#res").innerHTML = `<div class="box bad">El correo pesa más de 40 MB.</div>`; return; }
    if (/\.msg$/i.test(f.name)) { $("#res").innerHTML = `<div class="box">Los archivos .msg de Outlook usan otro formato. Abre el correo en Outlook, «Archivo» > «Guardar como» y elige «Formato de Outlook (.eml)», o pega el código fuente abajo.</div>`; return; }
    await analizar(aBinario(await f.arrayBuffer()), f.name);
  });
  $("#analizar").onclick = () => { const t = $("#fuente").value.trim(); if (t) analizar(textoUtf8aBinario(t), "texto pegado"); };
}
