// Apps Android: abre el APK en el navegador (es un ZIP), decodifica el AndroidManifest.xml binario
// y busca claves o contraseñas escritas dentro del código. El archivo nunca sale de este equipo.
import { esc, findingsHTML, dropzone, loadScript, fmtSize, secHead } from "./ui.js";

// ---------- Lector del XML binario de Android (AXML) ----------
const RES = { 0x01010003: "name", 0x01010006: "permission", 0x01010010: "exported", 0x0101000f: "debuggable",
  0x01010280: "allowBackup", 0x010104ec: "usesCleartextTraffic", 0x0101020c: "minSdkVersion", 0x01010270: "targetSdkVersion", 0x01010527: "networkSecurityConfig" };

export function parseAxml(buf) {
  const v = new DataView(buf), u8 = new Uint8Array(buf);
  let strings = [], resMap = [];
  const readPool = off => {
    const count = v.getUint32(off + 8, true), flags = v.getUint32(off + 16, true), start = v.getUint32(off + 20, true);
    const utf8 = (flags & 0x100) !== 0, out = [];
    for (let i = 0; i < count; i++) {
      let p = off + start + v.getUint32(off + 28 + i * 4, true);
      if (utf8) {
        let n = u8[p++]; if (n & 0x80) p++;               // longitud en UTF-16 (se ignora)
        n = u8[p++]; if (n & 0x80) n = ((n & 0x7f) << 8) | u8[p++];
        out.push(new TextDecoder("utf-8").decode(u8.subarray(p, p + n)));
      } else {
        let n = v.getUint16(p, true); p += 2; if (n & 0x8000) { n = ((n & 0x7fff) << 16) | v.getUint16(p, true); p += 2; }
        let s = ""; for (let k = 0; k < n; k++) s += String.fromCharCode(v.getUint16(p + k * 2, true)); out.push(s);
      }
    }
    return out;
  };
  const root = { tag: "#root", attrs: {}, children: [] }, stack = [root];
  let off = 8;
  while (off + 8 <= buf.byteLength) {
    const type = v.getUint16(off, true), headerSize = v.getUint16(off + 2, true), size = v.getUint32(off + 4, true);
    if (!size) break;
    if (type === 0x0001) strings = readPool(off);
    else if (type === 0x0180) { for (let i = 0; i < (size - headerSize) / 4; i++) resMap.push(v.getUint32(off + headerSize + i * 4, true)); }
    else if (type === 0x0102) {
      const name = strings[v.getUint32(off + 20, true)];
      const aStart = v.getUint16(off + 24, true), aSize = v.getUint16(off + 26, true), aCount = v.getUint16(off + 28, true);
      const el = { tag: name, attrs: {}, children: [] };
      for (let i = 0; i < aCount; i++) {
        const a = off + 16 + aStart + i * aSize;
        const ni = v.getUint32(a + 4, true), raw = v.getInt32(a + 8, true), dtype = u8[a + 15], data = v.getInt32(a + 16, true);
        const key = RES[resMap[ni]] || strings[ni] || "";
        let val;
        if (dtype === 0x03) val = strings[raw];
        else if (dtype === 0x12) val = data !== 0;
        else if (dtype === 0x10 || dtype === 0x11) val = data;
        else if (dtype === 0x01) val = "@0x" + (data >>> 0).toString(16);
        else val = raw >= 0 ? strings[raw] : data;
        if (key) el.attrs[key] = val;
      }
      stack.at(-1).children.push(el); stack.push(el);
    } else if (type === 0x0103) stack.pop();
    off += size;
  }
  return root.children[0];
}

// ---------- Reglas ----------
const PELIGROSOS = {
  READ_SMS: "leer tus SMS (incluidos códigos de verificación)", RECEIVE_SMS: "recibir SMS", SEND_SMS: "enviar SMS (pueden costar dinero)",
  READ_CONTACTS: "leer tus contactos", READ_CALL_LOG: "leer tu historial de llamadas", CALL_PHONE: "hacer llamadas", RECORD_AUDIO: "usar el micrófono",
  CAMERA: "usar la cámara", ACCESS_FINE_LOCATION: "conocer tu ubicación exacta", ACCESS_BACKGROUND_LOCATION: "conocer tu ubicación en segundo plano",
  READ_PHONE_STATE: "leer el estado del teléfono", READ_EXTERNAL_STORAGE: "leer tus archivos", WRITE_EXTERNAL_STORAGE: "modificar tus archivos",
  MANAGE_EXTERNAL_STORAGE: "acceder a todos tus archivos", GET_ACCOUNTS: "ver las cuentas del teléfono", READ_CALENDAR: "leer tu calendario",
  SYSTEM_ALERT_WINDOW: "dibujar encima de otras apps (usado para engañar con ventanas falsas)", REQUEST_INSTALL_PACKAGES: "instalar otras apps",
  QUERY_ALL_PACKAGES: "ver todas las apps instaladas", BODY_SENSORS: "leer sensores del cuerpo",
};
const SECRETOS = [
  [/AIza[0-9A-Za-z_\-]{35}/g, "Clave de API de Google/Firebase", "alta"],
  [/AKIA[0-9A-Z]{16}/g, "Clave de acceso de AWS", "critica"],
  [/-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/g, "Clave privada", "critica"],
  [/sk_live_[0-9a-zA-Z]{20,}/g, "Clave secreta de Stripe (pagos)", "critica"],
  [/xox[baprs]-[0-9A-Za-z-]{10,}/g, "Token de Slack", "alta"],
  [/https:\/\/[a-z0-9-]+\.firebaseio\.com/g, "Base de datos de Firebase", "media"],
];
const URL_IGNORAR = /schemas\.android\.com|www\.w3\.org|apache\.org|xmlpull\.org|ns\.adobe\.com|purl\.org|example\.com|localhost|127\.0\.0\.1|xml\.org|java\.sun\.com|json-schema/;
const mask = s => s.length > 12 ? s.slice(0, 8) + "…" + s.slice(-4) : s;

export async function analyzeApk(file, onProgress = () => {}) {
  await loadScript("https://cdnjs.cloudflare.com/ajax/libs/jszip/3.10.1/jszip.min.js");
  const zip = await window.JSZip.loadAsync(file);
  const mf = zip.file("AndroidManifest.xml");
  if (!mf) throw new Error("No es un APK válido: falta AndroidManifest.xml.");
  const m = parseAxml(await mf.async("arraybuffer"));
  const out = [], info = { paquete: m.attrs.package, version: m.attrs.versionName };
  const kids = (el, tag) => el.children.filter(c => c.tag === tag);
  const sdk = kids(m, "uses-sdk")[0]?.attrs || {};
  info.minSdk = sdk.minSdkVersion; info.targetSdk = sdk.targetSdkVersion;
  const app = kids(m, "application")[0] || { attrs: {}, children: [] };

  if (app.attrs.debuggable === true) out.push({ sev: "critica", t: "La app está en modo depuración", d: "android:debuggable=\"true\" permite conectarse a la app y leer sus datos con herramientas de desarrollo.", f: "Publica siempre la versión «release» con debuggable desactivado.", r: "OWASP MASVS-RESILIENCE" });
  if (app.attrs.usesCleartextTraffic === true) out.push({ sev: "media", t: "Permite tráfico sin cifrar (HTTP)", d: "android:usesCleartextTraffic=\"true\": la app puede enviar datos sin cifrar.", f: "Desactívalo y usa solo HTTPS.", r: "OWASP MASVS-NETWORK" });
  else if (app.attrs.usesCleartextTraffic === undefined && +info.targetSdk < 28) out.push({ sev: "media", t: "HTTP permitido por defecto", d: `La app apunta a Android ${info.targetSdk}, donde el tráfico sin cifrar está permitido si no se dice lo contrario.`, f: "Agrega usesCleartextTraffic=\"false\" o sube targetSdkVersion.", r: "OWASP MASVS-NETWORK" });
  if (app.attrs.allowBackup !== false) out.push({ sev: "baja", t: "Permite copias de seguridad de sus datos", d: "Con allowBackup activo, los datos internos de la app pueden extraerse con una copia de seguridad (ADB).", f: "Desactiva allowBackup o excluye los datos sensibles.", r: "OWASP MASVS-STORAGE" });
  if (+info.minSdk && +info.minSdk < 23) out.push({ sev: "baja", t: `Funciona en Android muy antiguos (desde la API ${info.minSdk})`, d: "Las versiones viejas de Android tienen fallos de seguridad que ya no se corrigen.", f: "Sube minSdkVersion a 23 o más.", r: "OWASP MASVS-CODE" });

  const perms = kids(m, "uses-permission").map(p => String(p.attrs.name || "").replace("android.permission.", ""));
  info.permisos = perms;
  const peligrosos = perms.filter(p => PELIGROSOS[p]);
  if (peligrosos.length) out.push({ sev: peligrosos.some(p => /SMS|SYSTEM_ALERT|INSTALL_PACKAGES|BACKGROUND_LOCATION|MANAGE_EXTERNAL/.test(p)) ? "alta" : "media",
    t: `Pide ${peligrosos.length} permisos sensibles`, d: "Puede " + peligrosos.map(p => PELIGROSOS[p]).join("; ") + ".", f: "Confirma que cada permiso tiene sentido para lo que hace la app; quita los que no use.", r: "OWASP MASVS-PRIVACY" });

  const comps = [];
  for (const tag of ["activity", "activity-alias", "service", "receiver", "provider"]) for (const c of kids(app, tag)) {
    const filtro = kids(c, "intent-filter").length > 0;
    const exportado = c.attrs.exported ?? (tag === "provider" ? +info.targetSdk < 17 : filtro);
    const launcher = kids(c, "intent-filter").some(f => kids(f, "category").some(x => String(x.attrs.name).endsWith("LAUNCHER")));
    comps.push({ tag, name: c.attrs.name, exportado, permiso: c.attrs.permission, launcher });
    if (c.attrs.permission === "android.permission.BIND_ACCESSIBILITY_SERVICE") out.push({ sev: "alta", t: "Usa el servicio de accesibilidad", d: `${c.attrs.name} puede leer la pantalla y tocar botones por ti. Lo usan los troyanos bancarios.`, f: "Solo debería usarlo una app de accesibilidad real.", r: "MITRE ATT&CK Mobile T1453" });
  }
  const expuestos = comps.filter(c => c.exportado === true && !c.permiso && !c.launcher);
  if (expuestos.length) out.push({ sev: expuestos.some(c => c.tag === "provider") ? "alta" : "media", t: `${expuestos.length} componentes accesibles desde otras apps sin protección`,
    d: expuestos.slice(0, 5).map(c => `${c.tag} ${String(c.name).split(".").pop()}`).join(", ") + (expuestos.length > 5 ? "…" : "") + ". Otras apps del teléfono pueden abrirlos o enviarles datos.",
    f: "Pon android:exported=\"false\" o protégelos con un permiso propio.", r: "OWASP MASVS-PLATFORM" });

  // Búsqueda de secretos dentro del código y los recursos
  const archivos = Object.values(zip.files).filter(f => !f.dir && /(\.dex|\.json|\.properties|\.txt|\.js|\.xml|resources\.arsc|\.html|\.cfg)$/i.test(f.name) && !f.name.endsWith("AndroidManifest.xml"));
  const halla = new Map(), urls = new Set(); let leidos = 0;
  for (const f of archivos) {
    if (leidos > 60 * 1048576) break;
    const data = await f.async("uint8array"); leidos += data.length; onProgress(`Revisando ${f.name}…`);
    const txt = new TextDecoder("latin1").decode(data);
    for (const [re, nombre, sev] of SECRETOS) for (const x of txt.match(re) || []) if (!halla.has(x)) halla.set(x, { nombre, sev, archivo: f.name });
    for (const x of txt.match(/http:\/\/[a-zA-Z0-9.\-]+\.[a-z]{2,}[^\s"'<>\x00]{0,60}/g) || []) if (!URL_IGNORAR.test(x)) urls.add(x);
  }
  for (const [valor, h] of halla) out.push({ sev: h.sev, t: `${h.nombre} escrita en la app`, d: `«${mask(valor)}» en ${h.archivo}. Cualquiera que descargue el APK puede leerla.`, f: "Muévela al servidor, revócala y genera una nueva.", r: "OWASP MASVS-STORAGE" });
  if (urls.size) out.push({ sev: "media", t: `${urls.size} direcciones HTTP sin cifrar dentro del código`, d: [...urls].slice(0, 4).join(", ") + (urls.size > 4 ? "…" : ""), f: "Cámbialas a HTTPS.", r: "OWASP MASVS-NETWORK" });
  if (!Object.keys(zip.files).some(n => /^META-INF\/.+\.(RSA|DSA|EC)$/i.test(n))) out.push({ sev: "baja", t: "No tiene firma v1 (JAR)", d: "Puede estar firmada solo con el esquema v2/v3, que no se ve dentro del ZIP. Si no tiene ninguna firma, Android no la instala.", f: "Verifica la firma con apksigner.", r: "Firma de APK" });
  info.componentes = comps.length; info.revisados = archivos.length;
  return { out, info };
}

export async function render(ctx) {
  ctx.root.innerHTML = `<div class="pcard"><div id="dz"></div><div class="box" style="margin:12px 0 0;font-family:var(--mono);font-size:12px;color:var(--ok)">El APK se analiza aquí mismo en tu navegador: el archivo no se sube a ningún servidor.</div></div><div id="res"></div>`;
  const res = ctx.root.querySelector("#res");
  dropzone(ctx.root.querySelector("#dz"), { accept: ".apk,application/vnd.android.package-archive", text: "Suelta aquí un archivo .apk para analizarlo", sub: "o haz clic para elegirlo en tu equipo" }, async file => {
    res.innerHTML = `<div class="pcard"><div style="display:flex;justify-content:space-between;font:12.5px var(--mono)"><span id="pg">Abriendo ${esc(file.name)} (${fmtSize(file.size)})…</span></div><div class="prog"><span style="width:100%;opacity:.35"></span></div></div>`;
    try {
      const { out, info } = await analyzeApk(file, t => { const p = res.querySelector("#pg"); if (p) p.textContent = t; });
      const peligrosos = info.permisos.filter(p => PELIGROSOS[p]).length;
      const tile = (k, v) => `<div><span>${k}</span><b>${esc(v)}</b></div>`;
      res.innerHTML = `<div class="pcard"><div class="apph"><span class="ico"><svg class="i" viewBox="0 0 24 24"><rect x="6" y="2.5" width="12" height="19" rx="2.5"/><path d="M10.5 18.5h3"/></svg></span><div><b>${esc(file.name)}</b><small>${esc(info.paquete)}</small></div>${out.some(f => f.sev === "critica" || f.sev === "alta") ? `<span class="chip bad" style="margin-left:auto">${out.filter(f => f.sev === "critica" || f.sev === "alta").length} hallazgos graves</span>` : `<span class="chip ok" style="margin-left:auto">Sin hallazgos graves</span>`}</div>
        <div class="tiles">${tile("Versión", info.version ?? "—")}${tile("Android mínimo / objetivo", `API ${info.minSdk ?? "—"} / ${info.targetSdk ?? "—"}`)}${tile("Tamaño", fmtSize(file.size))}${tile("Componentes", info.componentes)}${tile("Permisos", info.permisos.length)}${tile("Archivos revisados", info.revisados)}</div></div>` +
        findingsHTML(out, "No se encontraron problemas en el manifiesto ni secretos en el código.", "Vulnerabilidades detectadas") +
        (info.permisos.length ? secHead("Permisos solicitados", info.permisos.length, `${peligrosos} peligrosos · ${info.permisos.length - peligrosos} estándar`) + `<div class="pcard"><div class="chips">${info.permisos.map(p => `<span class="pill${PELIGROSOS[p] ? " bad" : ""}">${esc(p)}</span>`).join("")}</div></div>` : "");
      const g = out.filter(f => f.sev === "critica" || f.sev === "alta").length;
      const kpis = [
        { k: "Hallazgos graves", v: g, lead: true, tono: g ? "bad" : "", s: g ? "críticos y altos" : "Ninguno", sTono: g ? "" : "ok" },
        { k: "Permisos", v: info.permisos.length, s: peligrosos + " peligrosos", sTono: peligrosos ? "warn" : "" },
        { k: "Componentes", v: info.componentes },
        { k: "Android mínimo", v: info.minSdk ? "API " + info.minSdk : "—" },
        { k: "Archivos revisados", v: info.revisados },
      ];
      ctx.done(out, { kpis, title: "Resumen del APK", sub: `${file.name} · ${info.paquete}` });
      ctx.log("📱", `APK analizado: ${file.name} (${out.length} hallazgos).`);
    } catch (e) { res.innerHTML = `<div class="box bad">No se pudo analizar el archivo: ${esc(e.message)}</div>`; }
  });
}
