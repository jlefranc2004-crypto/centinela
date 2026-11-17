// Motor de análisis de archivos: revisa cualquier archivo aquí mismo, sin subirlo a ningún lado.
// Mira su tipo real (por sus primeros bytes, no por su nombre), si es un programa empaquetado o firmado,
// si un documento trae macros o código, y lo compara con las firmas de comportamientos maliciosos (firmas.js).
import { esc, findingsHTML, loadScript, fmtSize, secHead } from "./ui.js";
import { FIRMAS, EJECUTABLES, PESO } from "./firmas.js";

const MAX_LEER = 200 * 1048576, MAX_CADENAS = 40 * 1048576;
const NOMBRE_TIPO = {
  pe: "Programa de Windows", zip: "Archivo comprimido ZIP", office: "Documento de Office", ole: "Documento de Office antiguo o instalador",
  pdf: "Documento PDF", lnk: "Acceso directo de Windows", script: "Script", texto: "Texto", png: "Imagen PNG", jpg: "Imagen JPG", gif: "Imagen GIF",
  elf: "Programa de Linux", "7z": "Comprimido 7-Zip", rar: "Comprimido RAR", iso: "Imagen de disco ISO", class: "Programa Java", apk: "App de Android", desconocido: "Formato desconocido",
};
// Qué tipo real se espera por cada extensión
const ESPERADO = {
  exe: "pe", dll: "pe", scr: "pe", sys: "pe", com: "pe", cpl: "pe", ocx: "pe", msi: "ole",
  docx: "office", xlsx: "office", pptx: "office", docm: "office", xlsm: "office", pptm: "office", doc: "ole", xls: "ole", ppt: "ole",
  zip: "zip", jar: "zip", apk: "apk", pdf: "pdf", lnk: "lnk", png: "png", jpg: "jpg", jpeg: "jpg", gif: "gif", iso: "iso", "7z": "7z", rar: "rar",
  txt: "texto", csv: "texto", log: "texto", json: "texto", xml: "texto", html: "texto", htm: "texto", md: "texto",
  ps1: "script", psm1: "script", bat: "script", cmd: "script", vbs: "script", vbe: "script", js: "script", jse: "script", wsf: "script", hta: "script", sh: "script", py: "script",
};
const SCRIPT_EXT = new Set(["ps1", "psm1", "bat", "cmd", "vbs", "vbe", "js", "jse", "wsf", "hta", "sh", "py"]);
const EXT_PELIGROSA = /\.(exe|scr|com|pif|bat|cmd|vbs|vbe|js|jse|wsf|hta|lnk|ps1|msi|dll|cpl|jar)$/i;
const DOBLE = /\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|txt|zip|rar|mp3|mp4)\.(exe|scr|bat|cmd|js|jse|vbs|vbe|hta|com|pif|lnk|ps1|msi)$/i;
const URL_COMUN = /(microsoft\.com|windows\.com|w3\.org|xmlsoap\.org|openxmlformats\.org|purl\.org|adobe\.com|apache\.org|verisign|digicert|symantec|globalsign|sectigo|usertrust|comodoca|thawte|godaddy|letsencrypt|entrust|schemas\.|ns\.adobe|iana\.org|github\.com\/[\w-]+\/[\w-]+$)/i;

const hex = (b, i, n) => Array.from(b.subarray(i, i + n), x => x.toString(16).padStart(2, "0")).join("");
const extDe = nombre => (nombre.match(/\.([a-z0-9]{1,5})$/i)?.[1] || "").toLowerCase();

function entropia(b) {
  if (!b.length) return 0;
  const h = new Uint32Array(256); for (let i = 0; i < b.length; i++) h[b[i]]++;
  let e = 0; for (const c of h) if (c) { const p = c / b.length; e -= p * Math.log2(p); }
  return e;
}
function esTexto(b) {
  const n = Math.min(b.length, 4096); if (!n) return false;
  let ok = 0; for (let i = 0; i < n; i++) { const c = b[i]; if (c === 9 || c === 10 || c === 13 || (c >= 32 && c < 127) || c >= 0xC2) ok++; }
  return ok / n > .92;
}
function tipoReal(b) {
  if (b[0] === 0x4d && b[1] === 0x5a) return "pe";
  const h4 = hex(b, 0, 4);
  if (h4 === "504b0304") return "zip";
  if (h4 === "25504446") return "pdf";
  if (hex(b, 0, 8) === "d0cf11e0a1b11ae1") return "ole";
  if (h4 === "7f454c46") return "elf";
  if (hex(b, 0, 6) === "377abcaf271c") return "7z";
  if (h4 === "52617221") return "rar";
  if (h4 === "4c000000" && hex(b, 4, 4) === "01140200") return "lnk";
  if (hex(b, 0, 8) === "89504e470d0a1a0a") return "png";
  if (hex(b, 0, 3) === "ffd8ff") return "jpg";
  if (h4 === "47494638") return "gif";
  if (h4 === "cafebabe") return "class";
  if (b.length > 0x8006 && String.fromCharCode(...b.subarray(0x8001, 0x8006)) === "CD001") return "iso";
  return esTexto(b) ? "texto" : "desconocido";
}
// Cadenas legibles (ASCII y UTF-16) de un archivo binario
function cadenas(b, limite = MAX_CADENAS) {
  const n = Math.min(b.length, limite), out = [];
  let s = "";
  for (let i = 0; i < n; i++) { const c = b[i]; if (c >= 32 && c < 127) s += String.fromCharCode(c); else { if (s.length >= 5) out.push(s); s = ""; } }
  if (s.length >= 5) out.push(s);
  s = "";
  for (let i = 0; i + 1 < n; i += 2) { const c = b[i]; if (b[i + 1] === 0 && c >= 32 && c < 127) s += String.fromCharCode(c); else { if (s.length >= 5) out.push(s); s = ""; } }
  if (s.length >= 5) out.push(s);
  return out.join("\n");
}
// Encabezado de un programa de Windows: arquitectura, secciones, firma digital
function leerPE(b) {
  try {
    const v = new DataView(b.buffer, b.byteOffset, b.byteLength);
    const pe = v.getUint32(0x3c, true);
    if (pe + 24 > b.length || v.getUint32(pe, true) !== 0x4550) return null;
    const maquina = v.getUint16(pe + 4, true), nsec = v.getUint16(pe + 6, true), fecha = v.getUint32(pe + 8, true);
    const tamOpt = v.getUint16(pe + 20, true), carac = v.getUint16(pe + 22, true), opt = pe + 24, magic = v.getUint16(opt, true);
    const dirs = opt + (magic === 0x20b ? 112 : 96);
    const firmaTam = dirs + 4 * 8 + 8 <= b.length ? v.getUint32(dirs + 4 * 8 + 4, true) : 0;
    const secciones = [];
    for (let i = 0, p = opt + tamOpt; i < nsec && p + 40 <= b.length; i++, p += 40) {
      const nombre = String.fromCharCode(...b.subarray(p, p + 8)).replace(/\0+$/, "");
      const tam = v.getUint32(p + 16, true), ptr = v.getUint32(p + 20, true);
      secciones.push({ nombre, tam, entropia: tam ? entropia(b.subarray(ptr, Math.min(ptr + tam, b.length))) : 0 });
    }
    return { bits: magic === 0x20b ? 64 : 32, maquina, dll: !!(carac & 0x2000), firmado: firmaTam > 0, fecha: fecha ? new Date(fecha * 1000) : null, secciones };
  } catch { return null; }
}

export async function analizarArchivo(nombre, bytes, { JSZip } = {}) {
  const ext = extDe(nombre), r = { nombre, ext, tam: bytes.length, hallazgos: [], urls: [], ips: [], dentro: [] };
  const h = (sev, t, d, f, ref) => r.hallazgos.push({ sev, t, d, f, r: ref });
  r.sha256 = Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)), x => x.toString(16).padStart(2, "0")).join("");
  r.entropia = entropia(bytes.subarray(0, Math.min(bytes.length, 32 * 1048576)));
  let tipo = tipoReal(bytes), texto = "";

  // Contenido según el tipo
  if (tipo === "texto") {
    texto = new TextDecoder("utf-8", { fatal: false }).decode(bytes.subarray(0, 8 * 1048576));
    if (SCRIPT_EXT.has(ext) || /(powershell|wscript|cscript|createobject\(|invoke-|@echo off|#!\/bin\/(ba)?sh|activexobject)/i.test(texto.slice(0, 200000))) tipo = "script";
  } else if (tipo === "zip" && JSZip) {
    try {
      const zip = await JSZip.loadAsync(bytes);
      const entradas = Object.values(zip.files).filter(e => !e.dir);
      r.dentro = entradas.map(e => e.name).slice(0, 200);
      const nombres = r.dentro.join("\n");
      if (/AndroidManifest\.xml/.test(nombres)) tipo = "apk";
      else if (/\[Content_Types\]\.xml/.test(nombres)) {
        tipo = "office";
        const vba = entradas.find(e => /vbaProject\.bin$/i.test(e.name));
        const partes = [];
        for (const e of entradas.filter(e => /(vbaProject\.bin|\.rels|document\.xml|settings\.xml|oleObject\d*\.bin)$/i.test(e.name)).slice(0, 25)) {
          const u8 = await e.async("uint8array"); partes.push(/\.bin$/i.test(e.name) ? cadenas(u8) : new TextDecoder().decode(u8));
        }
        texto = partes.join("\n");
        if (vba) h("alta", "El documento tiene macros", "Trae código (macros VBA) que puede ejecutarse si habilitas el contenido.", "No pulses «Habilitar contenido». Pide el documento en PDF si no esperabas macros.", "T1204.002 · Archivo malicioso");
        if (/TargetMode="External"[^>]*Target="https?:|Target="https?:[^"]+"[^>]*TargetMode="External"/i.test(texto) && /attachedTemplate|oleObject|frame/i.test(texto))
          h("alta", "Descarga una plantilla o un objeto de Internet al abrirse", "El documento apunta a un archivo externo que Office baja al abrirlo. Es una forma de colar macros sin que el archivo las traiga.", "No lo abras con conexión a Internet. Bórralo si no esperabas ese documento.", "T1221 · Inyección de plantilla");
        if (entradas.some(e => /oleObject\d*\.bin$/i.test(e.name))) h("media", "Tiene objetos incrustados", "Dentro del documento hay objetos (OLE) que pueden contener programas.", "No hagas doble clic en los íconos o imágenes dentro del documento.", "T1559.001 · Objetos OLE");
      } else {
        const peligrosos = r.dentro.filter(n => EXT_PELIGROSA.test(n));
        const dobles = r.dentro.filter(n => DOBLE.test(n));
        if (dobles.length) h("critica", "Trae un archivo disfrazado dentro", `Dentro del comprimido está «${dobles[0]}»: parece un documento pero es un programa.`, "No lo extraigas ni lo abras. Bórralo.", "T1036.007 · Doble extensión");
        else if (peligrosos.length) h("alta", `Trae ${peligrosos.length === 1 ? "un programa o script" : peligrosos.length + " programas o scripts"} dentro`, `Por ejemplo: ${peligrosos.slice(0, 3).join(", ")}. Los correos maliciosos suelen mandar programas dentro de un ZIP.`, "Ábrelo solo si esperabas ese programa y viene de un sitio oficial.", "T1204.002 · Archivo malicioso");
        const leer = entradas.filter(e => EXT_PELIGROSA.test(e.name) || /\.(txt|xml|json|ini)$/i.test(e.name)).slice(0, 10);
        const partes = [];
        for (const e of leer) { const u8 = await e.async("uint8array"); partes.push(tipoReal(u8) === "texto" ? new TextDecoder().decode(u8.subarray(0, 2 * 1048576)) : cadenas(u8, 8 * 1048576)); }
        texto = partes.join("\n");
      }
    } catch { h("media", "El comprimido no se pudo abrir", "Puede estar dañado o protegido con contraseña. Los ZIP con contraseña se usan para que el antivirus no vea lo que traen.", "Desconfía si alguien te manda un ZIP con contraseña sin motivo.", "T1027 · Ocultación"); texto = cadenas(bytes); }
  } else if (tipo === "pdf") {
    texto = new TextDecoder("latin1").decode(bytes.subarray(0, 16 * 1048576));
  } else {
    texto = cadenas(bytes);
    if (tipo === "ole") {
      if (/_VBA_PROJECT|Attribute VB_Name/i.test(texto)) h("alta", "El documento tiene macros", "Es un documento de Office antiguo (.doc, .xls) con código VBA.", "No pulses «Habilitar contenido». Pide el documento en PDF si no esperabas macros.", "T1204.002 · Archivo malicioso");
      if (/(Word\.Document|Microsoft (Office )?Word|Microsoft Excel|Workbook|PowerPoint)/i.test(texto) || ["doc", "xls", "ppt"].includes(ext)) tipo = ext === "msi" ? "ole" : "office";
    }
  }
  r.tipo = tipo;
  r.tipoTxt = NOMBRE_TIPO[tipo] || tipo;

  // Nombre engañoso y extensión que no coincide con el contenido
  if (DOBLE.test(nombre)) h("critica", "Nombre con doble extensión", `«${nombre}» parece un documento pero termina en .${ext}: es un programa. Es un truco clásico de los correos maliciosos.`, "No lo abras. Bórralo.", "T1036.007 · Doble extensión");
  const esperado = ESPERADO[ext];
  const parecido = { office: ["zip", "ole", "office"], zip: ["zip", "office", "apk"], ole: ["ole", "office"], texto: ["texto", "script"], script: ["script", "texto"], apk: ["apk", "zip"] };
  if (esperado && !(parecido[esperado] || [esperado]).includes(tipo)) {
    if (EJECUTABLES.has(tipo) && !EJECUTABLES.has(esperado)) h("critica", `Está disfrazado: dice .${ext} pero es ${r.tipoTxt.toLowerCase()}`, `El nombre dice que es ${NOMBRE_TIPO[esperado]?.toLowerCase() || "." + ext}, pero por dentro es ${r.tipoTxt.toLowerCase()}, que se ejecuta.`, "No lo abras. Es una técnica para engañarte y que ejecutes un programa.", "T1036.008 · Tipo de archivo disfrazado");
    else if (tipo !== "desconocido") h("media", "La extensión no coincide con el contenido", `El nombre dice .${ext}, pero por dentro es ${r.tipoTxt.toLowerCase()}.`, "Puede ser un error, pero también un intento de engañar. Ábrelo con cuidado.", "T1036.008 · Tipo de archivo disfrazado");
  }
  if (tipo === "apk") h("baja", "Es una app de Android", "Para revisar sus permisos y su configuración, usa la pantalla Apps Android.", "Analízala en Apps Android.", "");

  // Programas de Windows: arquitectura, empaquetado y firma
  if (tipo === "pe") {
    r.pe = leerPE(bytes);
    if (r.pe) {
      const empaquetadas = r.pe.secciones.filter(s => s.tam > 1024 && s.entropia > 7.2);
      if (r.pe.secciones.some(s => /^UPX/i.test(s.nombre))) h("media", "Está comprimido con UPX", "Su código está comprimido. Algunos programas lo hacen para pesar menos, pero el malware lo usa para que el antivirus no vea su contenido.", "Comprueba que viene de un sitio oficial.", "T1027.002 · Empaquetado");
      else if (empaquetadas.length) h("media", "Tiene partes comprimidas o cifradas", `Las secciones ${empaquetadas.map(s => s.nombre || "?").join(", ")} tienen entropía alta (${empaquetadas[0].entropia.toFixed(2)} de 8). Puede ser compresión normal o código escondido.`, "Comprueba que viene de un sitio oficial.", "T1027.002 · Empaquetado");
      if (!r.pe.firmado) h("baja", "No tiene firma digital incrustada", "Los programas de empresas conocidas suelen venir firmados para demostrar quién los hizo. Sin firma no se puede saber el autor.", "Descárgalo solo del sitio oficial del fabricante.", "Firma Authenticode");
    }
  }

  // Firmas de comportamiento
  const clase = { pe: "pe", script: "script", office: "office", ole: "office", pdf: "pdf", lnk: "lnk" }[tipo] || "otro";
  const minus = texto.toLowerCase();
  for (const f of FIRMAS) {
    if (!f.tipos.includes("cualquiera") && !f.tipos.includes(clase)) continue;
    const busca = lista => lista.filter(t => t instanceof RegExp ? t.test(texto) : minus.includes(t.toLowerCase()));
    const hallados = busca(f.textos);
    if (hallados.length < f.minimo || (f.ademas && busca(f.ademas.textos).length < f.ademas.minimo)) continue;
    // Un programa con firma digital baja un nivel: muchos programas legítimos usan esas mismas funciones
    const firmado = r.pe?.firmado && f.gravedad !== "critica";
    const grav = firmado ? { alta: "media", media: "baja", baja: "baja" }[f.gravedad] : f.gravedad;
    h(grav, f.nombre, `${f.que} Encontrado: ${hallados.slice(0, 4).map(t => t instanceof RegExp ? "patrón " + t.source.slice(0, 24) : "«" + t + "»").join(", ")}.${firmado ? " El programa tiene firma digital, así que puede ser un uso legítimo." : ""}`, f.arreglo, `${f.id} · ${f.mitre}`);
  }

  // Direcciones que aparecen dentro (solo información)
  r.urls = [...new Set(texto.match(/https?:\/\/[^\s"'<>()\x00\\]{4,160}/g) || [])].filter(u => !URL_COMUN.test(u)).slice(0, 12);
  r.ips = [...new Set(texto.match(/\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g) || [])].filter(ip => !/^(0\.|127\.|255\.|1\.0\.0\.|2\.0\.0\.|\d+\.0\.0\.0$)/.test(ip)).slice(0, 12);

  r.puntaje = Math.min(100, r.hallazgos.reduce((a, x) => a + (PESO[x.sev] || 0), 0));
  r.veredicto = r.puntaje >= 60 ? "peligroso" : r.puntaje >= 25 ? "sospechoso" : "limpio";
  return r;
}

// ---------- Pantalla ----------
const VEREDICTO = { peligroso: ["Peligroso", "st-fail"], sospechoso: ["Sospechoso", "st-review"], limpio: ["Sin señales graves", "st-ok"] };

export async function render(ctx) {
  ctx.root.innerHTML = `
    <div class="pcard"><div id="dz" class="drop zone big" tabindex="0">
      <span class="ico"><svg class="i" viewBox="0 0 24 24"><path d="M12 16V4M7 9l5-5 5 5"/><path d="M4 16v3a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1v-3"/></svg></span>
      <span class="dt1">Suelta aquí uno o varios archivos para analizarlos</span>
      <span class="muted">Programas, documentos, PDF, comprimidos, scripts o accesos directos, hasta 200 MB cada uno</span>
      <span class="pill">Elegir archivos</span><input type="file" multiple hidden>
    </div>
    <p class="muted" style="margin:12px 0 0;font-size:12.5px">Se analizan aquí mismo, en tu navegador: los archivos no se suben a ningún servidor. Esto no reemplaza al antivirus: busca señales conocidas de peligro.</p></div>
    <div id="lista"></div>`;
  const $ = s => ctx.root.querySelector(s), dz = $("#dz"), input = dz.querySelector("input"), lista = $("#lista");
  const resultados = [];
  let JSZip = null;

  async function analizar(files) {
    for (const file of files) {
      const id = "a" + Math.random().toString(36).slice(2, 8);
      lista.insertAdjacentHTML("afterbegin", `<div class="pcard" id="${id}"><b>${esc(file.name)}</b><p class="muted" style="margin:6px 0 0">Analizando ${fmtSize(file.size)}…</p></div>`);
      const card = lista.querySelector("#" + id);
      try {
        if (file.size > MAX_LEER) throw new Error(`pesa ${fmtSize(file.size)}; el máximo es ${fmtSize(MAX_LEER)}`);
        const bytes = new Uint8Array(await file.arrayBuffer());
        if (!JSZip && bytes[0] === 0x50 && bytes[1] === 0x4b) { await loadScript("https://cdnjs.cloudflare.com/ajax/libs/jszip/3.10.1/jszip.min.js"); JSZip = window.JSZip; }
        const r = await analizarArchivo(file.name, bytes, { JSZip });
        resultados.unshift(r);
        card.outerHTML = tarjeta(r, id);
        const nueva = lista.querySelector("#" + id);
        nueva.querySelector("[data-copiar]").onclick = async ev => { try { await navigator.clipboard.writeText(r.sha256); ev.target.textContent = "Copiado"; } catch { ev.target.textContent = "Selecciónalo y cópialo"; } };
        ctx.log(r.veredicto === "peligroso" ? "🚨" : r.veredicto === "sospechoso" ? "⚠️" : "✅", `Archivo analizado: ${esc(file.name)} · ${VEREDICTO[r.veredicto][0]} (${r.hallazgos.length} hallazgos).`);
      } catch (e) { card.innerHTML = `<b>${esc(file.name)}</b><div class="box bad" style="margin:10px 0 0">No se pudo analizar: ${esc(e.message)}</div>`; }
      informar();
    }
  }

  function tarjeta(r, id) {
    const [vt, vc] = VEREDICTO[r.veredicto];
    const tile = (k, v) => `<div><span>${k}</span><b>${v}</b></div>`;
    const pe = r.pe ? `${r.pe.bits} bits${r.pe.dll ? " · biblioteca DLL" : ""}` : "";
    return `<div class="pcard" id="${id}">
      <div class="apph"><span class="ico"><svg class="i" viewBox="0 0 24 24"><path d="M7 3h7l5 5v13H7z"/><path d="M14 3v5h5"/></svg></span>
        <div style="min-width:0"><b>${esc(r.nombre)}</b><small>${esc(r.tipoTxt)} · ${fmtSize(r.tam)}</small></div>
        <span class="st ${vc}" style="margin-left:auto">${vt} · ${r.puntaje}/100</span></div>
      <div class="tiles">${tile("Tipo real", esc(r.tipoTxt))}${tile("Extensión", r.ext ? "." + esc(r.ext) : "—")}${tile("Entropía", r.entropia.toFixed(2) + " / 8")}
        ${r.pe ? tile("Programa", pe) + tile("Firma digital", r.pe.firmado ? "Incluida (no verificada)" : "No tiene") : ""}${r.dentro.length ? tile("Archivos dentro", r.dentro.length) : ""}</div>
      <div class="kv" style="margin-top:12px;grid-template-columns:72px minmax(0,1fr)"><span>SHA-256</span><span style="word-break:break-all">${r.sha256}</span></div>
      <div class="toolbar" style="margin:10px 0 0"><button class="btn" data-copiar>Copiar SHA-256</button>
        <a class="btn" href="https://www.virustotal.com/gui/file/${r.sha256}" target="_blank" rel="noopener noreferrer" title="Abre VirusTotal en el navegador. Solo se envía la huella, no el archivo.">Buscar la huella en VirusTotal</a></div>
      ${findingsHTML(r.hallazgos, "No se encontraron señales de peligro conocidas.", "Hallazgos")}
      ${r.urls.length || r.ips.length ? `${secHead("Direcciones que aparecen dentro", r.urls.length + r.ips.length, "Solo información")}<div class="chips">${[...r.urls, ...r.ips].map(u => `<span class="pill">${esc(u)}</span>`).join("")}</div>` : ""}
      ${r.dentro.length ? `${secHead("Contenido del comprimido", r.dentro.length)}<div class="chips">${r.dentro.slice(0, 30).map(n => `<span class="pill${EXT_PELIGROSA.test(n) ? " bad" : ""}">${esc(n)}</span>`).join("")}${r.dentro.length > 30 ? `<span class="pill">y ${r.dentro.length - 30} más</span>` : ""}</div>` : ""}
    </div>`;
  }

  function informar() {
    const todos = resultados.flatMap(r => r.hallazgos.map(x => ({ ...x, t: `${r.nombre}: ${x.t}` })));
    const peligrosos = resultados.filter(r => r.veredicto === "peligroso"), sospechosos = resultados.filter(r => r.veredicto === "sospechoso");
    ctx.done(todos, {
      title: "Resumen de archivos", sub: `${resultados.length} ${resultados.length === 1 ? "archivo analizado" : "archivos analizados"}`,
      kpis: [
        { k: "Archivos analizados", v: resultados.length, lead: true, s: fmtSize(resultados.reduce((a, r) => a + r.tam, 0)) + " en total" },
        { k: "Peligrosos", v: peligrosos.length, tono: peligrosos.length ? "bad" : "", s: peligrosos.length ? peligrosos.map(r => r.nombre).slice(0, 2).join(", ") : "Ninguno", sTono: peligrosos.length ? "" : "ok" },
        { k: "Sospechosos", v: sospechosos.length, tono: sospechosos.length ? "warn" : "" },
        { k: "Hallazgos", v: todos.length },
      ],
      finding: peligrosos.length ? `<b>${peligrosos.length === 1 ? "1 archivo peligroso" : peligrosos.length + " archivos peligrosos"}</b>: ${esc(peligrosos[0].nombre)}. No lo abras.`
        : sospechosos.length ? `<b>${sospechosos.length === 1 ? "1 archivo sospechoso" : sospechosos.length + " archivos sospechosos"}</b>: ${esc(sospechosos[0].nombre)}. Revísalo antes de abrirlo.`
        : `${resultados.length === 1 ? "El archivo analizado no tiene" : "Ninguno de los archivos tiene"} señales de peligro conocidas.`,
    });
  }

  const elegir = () => input.click();
  dz.onclick = elegir;
  dz.onkeydown = e => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); elegir(); } };
  input.onchange = () => { if (input.files.length) analizar([...input.files]); input.value = ""; };
  dz.ondragover = e => { e.preventDefault(); dz.classList.add("over"); };
  dz.ondragleave = () => dz.classList.remove("over");
  dz.ondrop = e => { e.preventDefault(); dz.classList.remove("over"); if (e.dataTransfer.files.length) analizar([...e.dataTransfer.files]); };
}
