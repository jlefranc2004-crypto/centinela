// Analizador de registros (logs): servidores web (Apache, Nginx, IIS), SSH de Linux (auth.log), Firewall de Windows
// (pfirewall.log) y exportaciones del Visor de eventos (CSV). Funciones puras, se prueban con Node.

const pl = (n, s, p) => `${n.toLocaleString("es-PA")} ${n === 1 ? s : p}`;
const sumar = (o, k, v = 1) => { o[k] = (o[k] || 0) + v; };
const top = (o, k = 10) => Object.entries(o).sort((a, b) => b[1] - a[1]).slice(0, k);
const decod = s => { try { return decodeURIComponent(s.replace(/\+/g, " ")); } catch { return s; } };

// Ataques que se ven en la dirección pedida a un servidor web
const ATAQUES_WEB = [
  { id: "sqli", nombre: "Inyección SQL", sev: "alta", rx: /(\bunion\b[\s\S]{0,40}\bselect\b|\b(or|and)\b\s+['"(]?\d+['")]?\s*=\s*['"(]?\d|\bsleep\s*\(\s*\d|\bbenchmark\s*\(|information_schema|\bwaitfor\s+delay\b|'\s*(--|#)|\bxp_cmdshell\b)/i, r: "OWASP A03 · Inyección" },
  { id: "xss", nombre: "Cross-site scripting (XSS)", sev: "media", rx: /(<\s*script|javascript:|\bon(error|load|mouseover)\s*=|<\s*svg[^>]*\bon\w+\s*=|<\s*img[^>]+\bsrc\s*=)/i, r: "OWASP A03 · Inyección" },
  { id: "ruta", nombre: "Salir de la carpeta del sitio (path traversal)", sev: "alta", rx: /(\.\.\/|\.\.\\|\/etc\/(passwd|shadow)|win\.ini|boot\.ini|\/proc\/self)/i, r: "OWASP A01 · Control de acceso" },
  { id: "cmd", nombre: "Ejecución de comandos", sev: "alta", rx: /([;|`]\s*(cat|ls|id|whoami|uname|wget|curl|nc|bash|sh|powershell|cmd)\b|\$\(\s*\w+|\/bin\/(ba)?sh\b|cmd\.exe)/i, r: "OWASP A03 · Inyección" },
  { id: "jndi", nombre: "Log4Shell (JNDI)", sev: "critica", rx: /\$\{\s*(jndi|\$\{lower)/i, r: "CVE-2021-44228" },
  { id: "archivos", nombre: "Búsqueda de archivos delicados", sev: "media", rx: /(\/\.env\b|\/\.git\/|wp-config\.php|\/\.htpasswd|\/\.aws\/|\/backup\.(zip|sql|tar)|\.sql(\.gz)?$|\/phpinfo\.php|\/server-status|\/\.DS_Store)/i, r: "OWASP A05 · Mala configuración" },
];
const ESCANERES = /(sqlmap|nikto|nmap|masscan|zgrab|acunetix|nessus|wpscan|dirbuster|gobuster|ffuf|nuclei|hydra|openvas|w3af|burp|qualys|censys|shodan)/i;
const LOGIN = /(wp-login\.php|\/login|\/signin|\/admin|\/user\/login|\/xmlrpc\.php|\/auth|\/api\/(auth|login|token))/i;

export function detectarTipo(texto, nombre = "") {
  const m = texto.slice(0, 6000);
  if (/^#Fields:.*\bcs-uri-stem\b/m.test(m)) return "iis";
  if (/^#Fields:.*\baction\b.*\bsrc-ip\b/m.test(m) || /pfirewall/i.test(nombre)) return "firewall";
  if (/sshd\[\d+\]|Failed password for|Accepted (password|publickey) for|pam_unix/.test(m)) return "auth";
  if (/^\S+ \S+ \S+ \[[^\]]+\] "[A-Z]+ /m.test(m)) return "web";
  if (/^(Nivel|Level|Palabras clave|Keywords)[,;\t]/m.test(m) && /(Id\. del evento|Event ID|Id\. de evento)/i.test(m)) return "eventos";
  return "generico";
}

// ---------- Servidores web ----------
function analizarWeb(lineas, tipo) {
  let campos = null;
  const ips = {}, est = {}, ataques = {}, porIpAtaque = {}, ua = {}, logins = {}, err404 = {}, deneg = {}, muestras = {};
  let validas = 0, desde = "", hasta = "";
  for (const l of lineas) {
    let ip, fecha, met, ruta, cod, agente = "";
    if (tipo === "iis") {
      if (l.startsWith("#Fields:")) { campos = l.slice(8).trim().split(/\s+/); continue; }
      if (l.startsWith("#") || !campos) continue;
      const v = l.split(" "); const c = k => v[campos.indexOf(k)] ?? "";
      ip = c("c-ip"); fecha = `${c("date")} ${c("time")}`; met = c("cs-method"); ruta = c("cs-uri-stem") + (c("cs-uri-query") && c("cs-uri-query") !== "-" ? "?" + c("cs-uri-query") : ""); cod = c("sc-status"); agente = c("cs(User-Agent)").replace(/\+/g, " ");
    } else {
      const m = l.match(/^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+)[^"]*" (\d{3}) \S+(?: "[^"]*" "([^"]*)")?/);
      if (!m) continue;
      [, ip, fecha, met, ruta, cod, agente = ""] = m;
    }
    if (!ip) continue;
    validas++; if (!desde) desde = fecha; hasta = fecha;
    sumar(ips, ip); sumar(est, cod[0] + "xx");
    const r = decod(decod(ruta));
    for (const a of ATAQUES_WEB) if (a.rx.test(r)) { sumar(ataques, a.id); (porIpAtaque[a.id] ??= {})[ip] = (porIpAtaque[a.id][ip] || 0) + 1; (muestras[a.id] ??= []).length < 3 && muestras[a.id].push(`${ip} ${met} ${r.slice(0, 140)}`); }
    const e = agente.match(ESCANERES); if (e) sumar(ua, `${e[1].toLowerCase()}|${ip}`);
    if (met === "POST" && LOGIN.test(r)) sumar(logins, ip);
    if (cod === "404") sumar(err404, ip);
    if (cod === "401" || cod === "403") sumar(deneg, ip);
  }
  const h = [];
  for (const a of ATAQUES_WEB) {
    const n = ataques[a.id]; if (!n) continue;
    const quien = top(porIpAtaque[a.id], 3);
    h.push({ sev: a.sev, t: `${a.nombre}: ${pl(n, "intento", "intentos")}`, d: `Desde ${quien.map(([i, c]) => `${i} (${c})`).join(", ")}. Ejemplo: ${muestras[a.id][0]}`, f: "Revisa si alguna de esas peticiones tuvo respuesta 200 (éxito). Bloquea esas IP en el firewall y usa un WAF o reglas de ModSecurity.", r: a.r });
  }
  const esc = {}; for (const [k, n] of Object.entries(ua)) { const [herr, ip] = k.split("|"); (esc[herr] ??= []).push(`${ip} (${n})`); }
  for (const [herr, quien] of Object.entries(esc)) h.push({ sev: "media", t: `Herramienta de ataque o escaneo: ${herr}`, d: `Usada desde ${quien.slice(0, 4).join(", ")}.`, f: "Si no es una revisión que contrataste, bloquea esas IP.", r: "MITRE T1595 · Escaneo activo" });
  for (const [ip, n] of top(logins, 5)) if (n >= 20) h.push({ sev: "alta", t: `Fuerza bruta contra el acceso: ${ip}`, d: `${pl(n, "intento", "intentos")} de entrar (POST a páginas de acceso).`, f: "Activa bloqueo tras varios intentos fallidos, un captcha o doble factor, y bloquea esa IP.", r: "MITRE T1110 · Fuerza bruta" });
  for (const [ip, n] of top(err404, 3)) if (n >= 100) h.push({ sev: "media", t: `Búsqueda de páginas ocultas desde ${ip}`, d: `${pl(n, "página que no existe", "páginas que no existen")} pedidas: es un escaneo de directorios.`, f: "Bloquea esa IP y revisa que no haya archivos de respaldo publicados.", r: "MITRE T1595.003" });
  for (const [ip, n] of top(deneg, 3)) if (n >= 50) h.push({ sev: "media", t: `Muchos accesos denegados para ${ip}`, d: `${pl(n, "respuesta", "respuestas")} 401 o 403.`, f: "Revisa si intenta adivinar contraseñas o entrar a zonas privadas.", r: "MITRE T1110" });
  if ((est["5xx"] || 0) > Math.max(20, validas * 0.05)) h.push({ sev: "baja", t: `Muchos errores del servidor (5xx): ${est["5xx"]}`, d: "El sitio falla seguido; los errores a veces muestran información interna.", f: "Revisa el registro de errores de la aplicación.", r: "OWASP A05" });
  return { tipo: tipo === "iis" ? "Servidor web IIS" : "Servidor web (Apache / Nginx)", validas, desde, hasta, hallazgos: h, tablas: { "Direcciones con más peticiones": top(ips, 10), "Respuestas": top(est, 6) } };
}

// ---------- SSH y sistema de Linux ----------
function analizarAuth(lineas) {
  const fallos = {}, usuariosProbados = {}, invalidos = {}, exitos = [], sudo = [], nuevos = [];
  let validas = 0;
  for (const l of lineas) {
    let m;
    if ((m = l.match(/Failed password for (invalid user )?(\S+) from (\S+)/))) { validas++; sumar(fallos, m[3]); sumar(usuariosProbados, m[2]); if (m[1]) sumar(invalidos, m[3]); }
    else if ((m = l.match(/Invalid user (\S*) from (\S+)/))) { validas++; sumar(invalidos, m[2]); }
    else if ((m = l.match(/^(\w{3}\s+\d+\s+[\d:]+|\S+T[\d:.]+\S*).*Accepted (password|publickey|keyboard-interactive\S*) for (\S+) from (\S+)/))) { validas++; exitos.push({ fecha: m[1], metodo: m[2], usuario: m[3], ip: m[4] }); }
    else if ((m = l.match(/sudo:\s+(\S+) : .*COMMAND=(.+)$/))) { validas++; sudo.push({ usuario: m[1], comando: m[2].slice(0, 120) }); }
    else if ((m = l.match(/(useradd|adduser)\[\d+\]: new user: name=(\S+?),/))) { validas++; nuevos.push(m[2]); }
  }
  const h = [];
  for (const [ip, n] of top(fallos, 8)) if (n >= 10) h.push({ sev: n >= 100 ? "alta" : "media", t: `Fuerza bruta por SSH desde ${ip}`, d: `${pl(n, "contraseña fallida", "contraseñas fallidas")}.`, f: "Usa claves SSH en vez de contraseñas (PasswordAuthentication no), instala fail2ban y cambia el puerto si está expuesto a Internet.", r: "MITRE T1110 · Fuerza bruta" });
  for (const e of exitos) if ((fallos[e.ip] || 0) >= 5) h.push({ sev: "critica", t: `Entró por SSH después de fallar: ${e.usuario} desde ${e.ip}`, d: `${pl(fallos[e.ip], "intento fallido", "intentos fallidos")} y luego un acceso con ${e.metodo} (${e.fecha}). Puede que hayan adivinado la contraseña.`, f: "Cambia la contraseña de esa cuenta ya, revisa qué hizo esa sesión y bloquea esa IP.", r: "MITRE T1110 + T1078" });
  const root = exitos.filter(e => e.usuario === "root");
  if (root.length) h.push({ sev: "media", t: `Entradas directas como root: ${root.length}`, d: `Desde ${[...new Set(root.map(e => e.ip))].slice(0, 4).join(", ")}.`, f: "Pon PermitRootLogin no en /etc/ssh/sshd_config y entra con un usuario normal + sudo.", r: "CIS Linux 5.2.10" });
  if (nuevos.length) h.push({ sev: "media", t: `Usuarios nuevos creados: ${nuevos.join(", ")}`, d: "Un atacante suele crear una cuenta para volver a entrar.", f: "Confirma que esas cuentas las creó alguien del equipo.", r: "MITRE T1136" });
  const raros = sudo.filter(s => /(\/tmp\/|curl|wget|nc |chmod \+s|base64|useradd|passwd)/.test(s.comando));
  if (raros.length) h.push({ sev: "media", t: `Comandos sudo para revisar: ${raros.length}`, d: raros.slice(0, 3).map(s => `${s.usuario}: ${s.comando}`).join(" · "), f: "Confirma que esos comandos los ejecutó alguien autorizado.", r: "MITRE T1548.003" });
  return { tipo: "SSH y sistema de Linux (auth.log)", validas, hallazgos: h, tablas: { "IP con más contraseñas fallidas": top(fallos, 10), "Usuarios probados": top(usuariosProbados, 10), "Entradas correctas": exitos.slice(-10).map(e => [`${e.usuario} desde ${e.ip}`, e.metodo]) } };
}

// ---------- Firewall de Windows (pfirewall.log) ----------
function analizarFirewall(lineas) {
  let campos = ["date", "time", "action", "protocol", "src-ip", "dst-ip", "src-port", "dst-port"];
  const bloqueos = {}, puertos = {}, porOrigen = {};
  let validas = 0, drop = 0;
  for (const l of lineas) {
    if (l.startsWith("#Fields:")) { campos = l.slice(8).trim().split(/\s+/); continue; }
    if (l.startsWith("#") || !l.trim()) continue;
    const v = l.trim().split(/\s+/); const c = k => v[campos.indexOf(k)] ?? "";
    validas++;
    if (c("action") !== "DROP") continue;
    drop++; sumar(bloqueos, c("src-ip")); sumar(puertos, c("dst-port"));
    (porOrigen[c("src-ip")] ??= new Set()).add(c("dst-port"));
  }
  const h = [];
  for (const [ip, s] of Object.entries(porOrigen)) if (s.size >= 25) h.push({ sev: "alta", t: `Escaneo de puertos bloqueado desde ${ip}`, d: `Intentó ${s.size} puertos distintos y el firewall los bloqueó.`, f: "Si la IP es de tu red, revisa ese equipo: puede estar infectado.", r: "MITRE T1046" });
  for (const [p, n] of top(puertos, 3)) if (["445", "3389", "22", "23", "1433", "5900"].includes(p) && n >= 20) h.push({ sev: "media", t: `Muchos intentos bloqueados al puerto ${p}`, d: `${pl(n, "intento", "intentos")}.`, f: "Bien que se bloqueen; confirma que ese servicio no esté abierto en otro lugar.", r: "CIS 4.4" });
  return { tipo: "Firewall de Windows (pfirewall.log)", validas, hallazgos: h, tablas: { "Orígenes más bloqueados": top(bloqueos, 10), "Puertos más bloqueados": top(puertos, 10) }, extra: `${drop.toLocaleString("es-PA")} conexiones bloqueadas` };
}

// ---------- Visor de eventos de Windows (exportado a CSV) ----------
const EVENTOS = { 4625: ["alta", "Contraseñas fallidas"], 4720: ["media", "Cuentas creadas"], 4732: ["media", "Agregados a grupos (por ejemplo, Administradores)"], 1102: ["critica", "Registro de seguridad borrado"], 104: ["alta", "Registro borrado"], 7045: ["media", "Servicios instalados"], 4698: ["media", "Tareas programadas creadas"], 1116: ["alta", "Amenazas detectadas por Defender"], 5001: ["alta", "Protección en tiempo real apagada"], 4740: ["media", "Cuentas bloqueadas"] };
function analizarEventos(lineas) {
  const sep = (lineas.find(l => l.trim()) || ",").includes(";") ? ";" : ",";
  const partir = l => { const r = []; let a = "", q = false; for (const ch of l) { if (ch === '"') q = !q; else if (ch === sep && !q) { r.push(a); a = ""; } else a += ch; } r.push(a); return r; };
  const cab = partir(lineas[0] || "").map(x => x.trim().toLowerCase());
  const iId = cab.findIndex(x => /id\. del evento|event id|id\. de evento/.test(x)), iFecha = cab.findIndex(x => /fecha|date/.test(x));
  const cuenta = {}; let validas = 0, desde = "", hasta = "";
  for (const l of lineas.slice(1)) {
    const v = partir(l); const id = parseInt(v[iId], 10); if (!id) continue;
    validas++; sumar(cuenta, id); const f = v[iFecha] || ""; if (!hasta) hasta = f; desde = f;
  }
  const h = [];
  for (const [id, n] of Object.entries(cuenta)) {
    const e = EVENTOS[id]; if (!e) continue;
    if (id === "4625" && n < 10) continue;
    h.push({ sev: e[0], t: `${e[1]}: ${n}`, d: `Evento ${id} de Windows, ${pl(n, "vez", "veces")} en el archivo.`, f: "Ábrelo en Centinela → Búsqueda de amenazas para ver el detalle de cada uno.", r: `Evento ${id}` });
  }
  return { tipo: "Visor de eventos de Windows (CSV)", validas, desde, hasta, hallazgos: h, tablas: { "Eventos más frecuentes": top(cuenta, 12) } };
}

function analizarGenerico(lineas) {
  const ips = {}; let errores = 0;
  for (const l of lineas) { for (const ip of l.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || []) sumar(ips, ip); if (/\b(error|fail(ed|ure)?|denied|unauthori[sz]ed|invalid|fallo|denegado)\b/i.test(l)) errores++; }
  const h = [];
  const atq = {}; for (const l of lineas) for (const a of ATAQUES_WEB) if (a.rx.test(decod(l))) sumar(atq, a.nombre);
  for (const [n, c] of Object.entries(atq)) h.push({ sev: "media", t: `${n}: ${c} líneas`, d: "Aparecen patrones de ataque en el registro.", f: "Revisa esas líneas y de qué IP vienen.", r: "OWASP" });
  return { tipo: "Registro genérico", validas: lineas.length, hallazgos: h, tablas: { "IP que más aparecen": top(ips, 10) }, extra: `${errores.toLocaleString("es-PA")} líneas con errores o accesos denegados` };
}

export function analizarLog(texto, nombre = "") {
  const lineas = texto.split(/\r?\n/).filter(l => l.length);
  const tipo = detectarTipo(texto, nombre);
  const r = tipo === "web" || tipo === "iis" ? analizarWeb(lineas, tipo) : tipo === "auth" ? analizarAuth(lineas) : tipo === "firewall" ? analizarFirewall(lineas) : tipo === "eventos" ? analizarEventos(lineas) : analizarGenerico(lineas);
  return { ...r, clave: tipo, lineas: lineas.length };
}
