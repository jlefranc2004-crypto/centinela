// Lectura y análisis de archivos de bases de datos: respaldos .sql (MySQL, MariaDB, PostgreSQL, SQL Server),
// .csv/.tsv, .json/.ndjson (incluidas exportaciones de MongoDB) y tablas ya leídas de SQLite.
// Busca contraseñas sin proteger, tarjetas, documentos de identidad, secretos y código malicioso guardado.
// Funciones puras: no tocan la pantalla, así se pueden probar fuera del navegador. Nada sale del equipo.

const MAX_FILAS = 3000;          // filas que se guardan por tabla para analizar (las demás solo se cuentan)

// ---------- Lectura ----------
const limpiar = n => String(n || "").trim().replace(/^[`"\[]+|[`"\]]+$/g, "").split(/[`"\]]?\.[`"\[]?/).pop();

// Índice del paréntesis que cierra el que abre en i (respeta comillas)
function cierre(t, i) {
  let prof = 0, q = null;
  for (let k = i; k < t.length; k++) {
    const c = t[k];
    if (q) { if (c === "\\" && q === "'") { k++; continue; } if (c === q) { if (t[k + 1] === q) { k++; continue; } q = null; } continue; }
    if (c === "'" || c === '"' || c === "`") { q = c; continue; }
    if (c === "(") prof++;
    else if (c === ")") { prof--; if (prof === 0) return k; }
  }
  return -1;
}
// Separa por comas que no estén dentro de paréntesis ni comillas
function partir(s) {
  const out = []; let prof = 0, q = null, ini = 0;
  for (let k = 0; k < s.length; k++) {
    const c = s[k];
    if (q) { if (c === "\\" && q === "'") { k++; continue; } if (c === q) { if (s[k + 1] === q) { k++; continue; } q = null; } continue; }
    if (c === "'" || c === '"' || c === "`") q = c;
    else if (c === "(") prof++;
    else if (c === ")") prof--;
    else if (c === "," && prof === 0) { out.push(s.slice(ini, k)); ini = k + 1; }
  }
  out.push(s.slice(ini));
  return out.map(x => x.trim()).filter(Boolean);
}
// Lee una lista de tuplas (v1, v2), (v3, v4)… desde i; devuelve las filas y dónde terminó
function tuplas(t, i) {
  const filas = []; let k = i;
  while (k < t.length) {
    while (k < t.length && /[\s,]/.test(t[k])) k++;
    if (t[k] !== "(") break;
    const fila = []; k++;
    while (k < t.length) {
      while (/\s/.test(t[k])) k++;
      let v;
      if (t[k] === "'" || ((t[k] === "E" || t[k] === "N" || t[k] === "_") && /^(E|N|_binary\s*|_utf8mb4\s*)'/i.test(t.slice(k, k + 12)))) {
        const pre = t.slice(k).match(/^(E|N|_binary\s*|_utf8mb4\s*)?'/i)[0];
        k += pre.length; let s = "";
        while (k < t.length) {
          const c = t[k];
          if (c === "\\") { const n = t[k + 1]; s += n === "n" ? "\n" : n === "t" ? "\t" : n === "r" ? "\r" : n === "0" ? "\0" : n; k += 2; continue; }
          if (c === "'") { if (t[k + 1] === "'") { s += "'"; k += 2; continue; } k++; break; }
          s += c; k++;
        }
        v = s;
      } else {
        let e = k, prof = 0;
        while (e < t.length && !((t[e] === "," || t[e] === ")") && prof === 0)) { if (t[e] === "(") prof++; if (t[e] === ")") prof--; e++; }
        const crudo = t.slice(k, e).trim(); k = e;
        v = /^null$/i.test(crudo) ? null : /^0x[0-9a-f]+$/i.test(crudo) ? crudo : crudo.replace(/^['"]|['"]$/g, "");
      }
      fila.push(v);
      while (/\s/.test(t[k])) k++;
      if (t[k] === ",") { k++; continue; }
      if (t[k] === ")") { k++; break; }
      break;
    }
    filas.push(fila);
    if (filas.length > 2e6) break;
  }
  return { filas, fin: k };
}

export function leerSQL(texto) {
  const tablas = new Map();
  const tabla = n => { const k = limpiar(n); if (!tablas.has(k)) tablas.set(k, { nombre: k, columnas: [], filas: [], total: 0 }); return tablas.get(k); };
  const NO_COL = /^(primary|key|unique|constraint|index|foreign|check|fulltext|spatial|exclude)\b/i;
  // CREATE TABLE: nombres de columnas
  for (const m of texto.matchAll(/CREATE\s+(?:TEMPORARY\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?((?:[`"\[]?[\w$]+[`"\]]?\.)?[`"\[]?[\w$ ]+[`"\]]?)\s*\(/gi)) {
    const ini = m.index + m[0].length - 1, fin = cierre(texto, ini);
    if (fin < 0) continue;
    const t = tabla(m[1]);
    if (!t.columnas.length) t.columnas = partir(texto.slice(ini + 1, fin)).filter(d => !NO_COL.test(d)).map(d => limpiar(d.match(/^([`"\[][^`"\]]+[`"\]]|[\w$]+)/)?.[1] || d.split(/\s/)[0]));
  }
  // INSERT INTO … VALUES (…), (…);
  for (const m of texto.matchAll(/INSERT\s+(?:IGNORE\s+)?INTO\s+((?:[`"\[]?[\w$]+[`"\]]?\.)?[`"\[]?[\w$ ]+[`"\]]?)\s*(\([^)]*\))?\s*VALUES\s*/gi)) {
    const t = tabla(m[1]);
    const cols = m[2] ? partir(m[2].slice(1, -1)).map(limpiar) : null;
    const { filas } = tuplas(texto, m.index + m[0].length);
    if (cols && !t.columnas.length) t.columnas = cols;
    for (const f of filas) {
      t.total++;
      if (t.filas.length >= MAX_FILAS) continue;
      if (cols && t.columnas.length && cols.join() !== t.columnas.join()) { const o = new Array(t.columnas.length).fill(null); cols.forEach((c, i) => { const j = t.columnas.indexOf(c); if (j >= 0) o[j] = f[i]; }); t.filas.push(o); }
      else t.filas.push(f);
    }
  }
  // COPY … FROM stdin; (pg_dump de PostgreSQL): filas separadas por tabuladores hasta «\.»
  for (const m of texto.matchAll(/COPY\s+((?:[\w$"]+\.)?[\w$"]+)\s*\(([^)]*)\)\s+FROM\s+stdin;\r?\n/gi)) {
    const t = tabla(m[1]); t.columnas = partir(m[2]).map(limpiar);
    let k = m.index + m[0].length;
    while (k < texto.length) {
      const e = texto.indexOf("\n", k); const linea = texto.slice(k, e < 0 ? texto.length : e).replace(/\r$/, "");
      k = e < 0 ? texto.length : e + 1;
      if (linea === "\\.") break;
      t.total++;
      if (t.filas.length < MAX_FILAS) t.filas.push(linea.split("\t").map(v => v === "\\N" ? null : v.replace(/\\t/g, "\t").replace(/\\n/g, "\n").replace(/\\\\/g, "\\")));
    }
  }
  return [...tablas.values()];
}

export function leerCSV(texto, nombre = "datos") {
  const primera = texto.slice(0, texto.indexOf("\n") >>> 0 || texto.length);
  const sep = [",", ";", "\t", "|"].map(s => [s, primera.split(s).length]).sort((a, b) => b[1] - a[1])[0][0];
  const filas = []; let fila = [], v = "", q = false;
  for (let k = 0; k < texto.length; k++) {
    const c = texto[k];
    if (q) { if (c === '"') { if (texto[k + 1] === '"') { v += '"'; k++; } else q = false; } else v += c; continue; }
    if (c === '"' && v === "") q = true;
    else if (c === sep) { fila.push(v); v = ""; }
    else if (c === "\n" || c === "\r") { if (c === "\r" && texto[k + 1] === "\n") k++; fila.push(v); v = ""; if (fila.length > 1 || fila[0] !== "") filas.push(fila); fila = []; if (filas.length > MAX_FILAS + 1 && k > 5e7) break; }
    else v += c;
  }
  if (v !== "" || fila.length) { fila.push(v); filas.push(fila); }
  if (!filas.length) return [];
  const cab = filas[0], pareceCab = cab.every(x => x && !/^[-\d.,\s]+$/.test(x));
  const columnas = pareceCab ? cab.map(x => x.trim()) : cab.map((_, i) => `columna_${i + 1}`);
  const cuerpo = pareceCab ? filas.slice(1) : filas;
  return [{ nombre: nombre.replace(/\.[^.]+$/, ""), columnas, filas: cuerpo.slice(0, MAX_FILAS), total: cuerpo.length }];
}

const aTexto = v => v == null ? null : typeof v === "object" ? (v.$oid || v.$date || v.$numberLong || v.$numberDecimal || JSON.stringify(v)) : String(v);
function deObjetos(lista, nombre) {
  const objs = lista.filter(o => o && typeof o === "object" && !Array.isArray(o));
  if (!objs.length) return null;
  const columnas = [...new Set(objs.slice(0, 500).flatMap(o => Object.keys(o)))];
  return { nombre, columnas, filas: objs.slice(0, MAX_FILAS).map(o => columnas.map(c => aTexto(o[c]))), total: objs.length };
}
export function leerJSON(texto, nombre = "datos") {
  const base = nombre.replace(/\.[^.]+$/, "");
  let j;
  try { j = JSON.parse(texto); }
  catch {                                                   // NDJSON: un objeto por línea (mongoexport)
    const objs = texto.split(/\r?\n/).filter(l => l.trim().startsWith("{")).map(l => { try { return JSON.parse(l); } catch { return null; } }).filter(Boolean);
    const t = deObjetos(objs, base); return t ? [t] : [];
  }
  if (Array.isArray(j)) { const t = deObjetos(j, base); return t ? [t] : []; }
  if (j && typeof j === "object") {
    const tablas = Object.entries(j).filter(([, v]) => Array.isArray(v)).map(([k, v]) => deObjetos(v, k)).filter(Boolean);
    if (tablas.length) return tablas;
    const t = deObjetos([j], base); return t ? [t] : [];
  }
  return [];
}

// ---------- Análisis ----------
const COMUNES = new Set(["123456", "123456789", "12345678", "password", "qwerty", "12345", "1234567", "111111", "123123", "abc123", "admin", "admin123", "password1", "1234", "root", "toor", "letmein", "welcome", "contraseña", "contrasena", "secret", "test", "changeme", "default", "pass", "guest", "123", "000000", "qwerty123", "iloveyou", "panama", "panama123"]);
const N = {
  clave: /^(pass(word)?|passwd|pwd|clave|contrase(ñ|n)a|user_?pass|pass_?hash|password_?hash|hash_?password|hashed_?password|secret|pin)$/i,
  claveParecida: /(pass|clave|contrase)/i,
  usuario: /^(user(name)?|login|usuario|user_?login|nick|email|correo|admin)$/i,
  tarjeta: /(card|tarjeta|^pan$|cc_?num|credit|numero_?tarjeta)/i,
  cvv: /^(cvv2?|cvc2?|cid|codigo_?seguridad|security_?code)$/i,
  documento: /(cedula|c[eé]dula|dni|ssn|pasaporte|passport|^ruc$|^nit$|curp|^rut$|documento|id_?number|tax_?id)/i,
  salud: /(diagnost|enfermedad|alergia|medicamento|historia_?clinica|tratamiento|tipo_?sangre|blood|medical|patologia)/i,
  sueldo: /(salario|sueldo|salary|wage|ingreso_?mensual)/i,
  telefono: /(tel|phone|celular|movil|m[oó]vil|whatsapp)/i,
  rol: /^(role|rol|is_?admin|tipo_?usuario|nivel|perfil|user_?level)$/i,
};
const V = {
  email: /^[^\s@]{1,64}@[^\s@]+\.[a-z]{2,}$/i,
  cedulaPA: /^(?:PE|E|N|[1-9]|1[0-3])(?:AV|PI)?-\d{1,4}-\d{1,6}$/i,
  telefono: /^\+?[\d\s()-]{7,16}$/,
};
const SECRETOS = [
  [/AKIA[0-9A-Z]{16}/, "Clave de acceso de Amazon Web Services"], [/-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/, "Llave privada"],
  [/\bsk_live_[0-9a-zA-Z]{16,}/, "Clave secreta de Stripe (pagos)"], [/\b(ghp|gho|ghs)_[0-9A-Za-z]{30,}|github_pat_[0-9A-Za-z_]{40,}/, "Token de GitHub"],
  [/\bxox[abposr]-[0-9A-Za-z-]{10,}/, "Token de Slack"], [/\bAIza[0-9A-Za-z_-]{35}\b/, "Clave de Google"],
  [/\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/, "Token de sesión (JWT)"],
  [/(?:password|pwd)\s*=\s*[^;'"\s]{3,}/i, "Contraseña dentro de una cadena de conexión"], [/\b(sk-[A-Za-z0-9]{20,}|sk-ant-[A-Za-z0-9_-]{20,})/, "Clave de API de IA"],
];
const MALICIOSO = [
  [/<script\b|\bonerror\s*=|\bonload\s*=|javascript:/i, "alta", "Código JavaScript guardado en los datos", "Si la web muestra este dato, el código se ejecuta en el navegador de quien lo vea (XSS almacenado).", "Limpia esos registros y escapa siempre los datos al mostrarlos."],
  [/eval\s*\(\s*(base64_decode|gzinflate|str_rot13|gzuncompress)|<\?php|\bassert\s*\(\s*\$_(POST|GET|REQUEST)/i, "critica", "Código PHP oculto (posible puerta trasera)", "Es la forma típica en que un atacante deja una puerta trasera dentro de la base de datos de una web (por ejemplo, WordPress).", "Restaura un respaldo limpio, cambia todas las contraseñas y revisa la web con un escáner de malware."],
  [/\bunion\s+(all\s+)?select\b|'\s*or\s+'?1'?\s*=\s*'?1|\bsleep\s*\(\s*\d+\s*\)|\bbenchmark\s*\(|xp_cmdshell|information_schema\.tables/i, "media", "Restos de ataques de inyección SQL", "Hay datos que parecen intentos de inyección SQL: alguien probó atacar el formulario que guardó esos datos.", "Revisa que la aplicación use consultas parametrizadas y bloquea esas entradas."],
];
function luhn(n) { let s = 0, d = false; for (let i = n.length - 1; i >= 0; i--) { let x = +n[i]; if (d) { x *= 2; if (x > 9) x -= 9; } s += x; d = !d; } return s % 10 === 0; }
const esTarjeta = v => { const n = String(v).replace(/[\s-]/g, ""); return /^\d{13,19}$/.test(n) && /^(4|5[1-5]|2[2-7]|3[47]|6011|65|35)/.test(n) && luhn(n); };

// Tipo de protección de una contraseña guardada
function tipoClave(v) {
  const s = String(v);
  if (/^\$2[abxy]?\$\d{2}\$[./A-Za-z0-9]{53}$/.test(s) || /^\$wp\$2[aby]\$/.test(s)) return ["bcrypt", "fuerte"];
  if (/^\$argon2(id|i|d)\$/.test(s)) return ["Argon2", "fuerte"];
  if (/^\$(scrypt|7)\$/.test(s)) return ["scrypt", "fuerte"];
  if (/^(pbkdf2_sha\d+|\$pbkdf2)/.test(s)) return ["PBKDF2", "fuerte"];
  if (/^\$6\$|^\$5\$/.test(s)) return ["SHA-crypt", "aceptable"];
  if (/^\$[PH]\$[./A-Za-z0-9]{31}$/.test(s)) return ["phpass (WordPress antiguo)", "aceptable"];
  if (/^\$S\$/.test(s)) return ["Drupal", "aceptable"];
  if (/^\$1\$|^\$apr1\$/.test(s)) return ["MD5-crypt", "debil"];
  if (/^[a-f0-9]{32}$/i.test(s)) return ["MD5 sin sal", "debil"];
  if (/^[a-f0-9]{40}$/i.test(s)) return ["SHA-1 sin sal", "debil"];
  if (/^[a-f0-9]{64}$/i.test(s)) return ["SHA-256 sin sal", "debil"];
  if (/^[a-f0-9]{128}$/i.test(s)) return ["SHA-512 sin sal", "debil"];
  if (/^\*[A-F0-9]{40}$/.test(s)) return ["MySQL antiguo", "debil"];
  if (/^[A-Za-z0-9+/]{43}=$|^[A-Za-z0-9+/]{86}==$/.test(s)) return ["Hash en Base64", "aceptable"];
  if (s.length >= 60 && /^[A-Za-z0-9+/=$.:_-]+$/.test(s)) return ["Cifrado o hash desconocido", "aceptable"];
  return ["Texto plano", "plano"];
}

export function enmascarar(tipo, v) {
  const s = String(v ?? "");
  if (tipo === "tarjeta") { const n = s.replace(/\D/g, ""); return `${n.slice(0, 4)} •••• •••• ${n.slice(-4)}`; }
  if (tipo === "email") { const [u, d] = s.split("@"); return `${u[0] || ""}•••@${d || ""}`; }
  if (tipo === "clave" || tipo === "secreto") return "•".repeat(Math.min(10, Math.max(6, s.length)));
  if (tipo === "documento" || tipo === "telefono") return s.replace(/\d(?=[\d-]{2})/g, "•");
  return s.length > 40 ? s.slice(0, 37) + "…" : s;
}

export function analizarTablas(tablas, { nombreArchivo = "" } = {}) {
  const hallazgos = [], columnas = [];
  const h = (sev, t, d, f, r) => hallazgos.push({ sev, t, d, f, r });
  let personas = 0, filasTotal = 0;
  const contar = { plano: 0, debil: 0, comunes: 0, tarjetas: 0, cvv: 0, documentos: 0, emails: 0, telefonos: 0, secretos: new Map(), salud: 0, sueldo: 0 };

  for (const t of tablas) {
    filasTotal += t.total;
    let personal = false;
    t.columnas.forEach((col, ci) => {
      const vals = t.filas.map(f => f[ci]).filter(v => v != null && v !== "" && v !== "NULL").map(String);
      if (!vals.length) return;
      const info = { tabla: t.nombre, columna: col, filas: t.total, tipo: "", riesgo: "", ejemplo: "" };
      // Contraseñas
      if (N.clave.test(col) || (N.claveParecida.test(col) && !/(reset|expir|changed|cambio|fecha|date|hint|policy|_at$|token|length|intentos|attempt)/i.test(col))) {
        const tipos = vals.map(tipoClave), plano = tipos.filter(x => x[1] === "plano"), debil = tipos.filter(x => x[1] === "debil");
        const comunes = vals.filter((v, i) => tipos[i][1] === "plano" && COMUNES.has(v.toLowerCase()));
        const dominante = Object.entries(tipos.reduce((a, x) => (a[x[0]] = (a[x[0]] || 0) + 1, a), {})).sort((a, b) => b[1] - a[1])[0][0];
        Object.assign(info, { tipo: `Contraseñas · ${dominante}`, riesgo: plano.length ? "critica" : debil.length ? "alta" : "", ejemplo: enmascarar("clave", vals[0]) });
        contar.plano += plano.length; contar.debil += debil.length; contar.comunes += comunes.length;
        // ¿Hay administradores con contraseña de fábrica?
        // Columnas que pueden tener el nombre de la cuenta (usuario, login, correo, nombre…)
        const cus = t.columnas.map((c, i) => [c, i]).filter(([c]) => N.usuario.test(c) || /^(nombre|name)$/i.test(c)).map(([, i]) => i);
        for (const f of t.filas) {
          const p = String(f[ci] || ""); if (tipoClave(p)[1] !== "plano" || !COMUNES.has(p.toLowerCase())) continue;
          const cu = cus.find(i => /^(admin|administrator|administrador|root|sa|superuser)$/.test(String(f[i] || "").toLowerCase().split("@")[0]));
          if (cu !== undefined) h("critica", `El usuario «${f[cu]}» tiene una contraseña de fábrica`, `En la tabla «${t.nombre}» la cuenta «${f[cu]}» usa «${"•".repeat(p.length)}», una de las contraseñas más probadas por los atacantes.`, "Cámbiala ya por una larga y única.", "Credenciales por defecto");
        }
      }
      // Tarjetas y CVV
      const tarjetas = vals.filter(esTarjeta);
      if (tarjetas.length >= Math.max(1, vals.length * 0.3) || (N.tarjeta.test(col) && tarjetas.length)) { Object.assign(info, { tipo: "Números de tarjeta", riesgo: "critica", ejemplo: enmascarar("tarjeta", tarjetas[0]) }); contar.tarjetas += tarjetas.length; personal = true; }
      if (N.cvv.test(col) && vals.some(v => /^\d{3,4}$/.test(v))) { Object.assign(info, { tipo: "Códigos de seguridad (CVV)", riesgo: "critica", ejemplo: "•••" }); contar.cvv += vals.length; }
      // Datos personales
      const emails = vals.filter(v => V.email.test(v));
      if (emails.length >= vals.length * 0.5 && !info.tipo) { Object.assign(info, { tipo: "Correos electrónicos", riesgo: "media", ejemplo: enmascarar("email", emails[0]) }); contar.emails += emails.length; personal = true; }
      const ced = vals.filter(v => V.cedulaPA.test(v));
      if ((N.documento.test(col) || ced.length >= vals.length * 0.5) && !info.tipo) { Object.assign(info, { tipo: "Documentos de identidad", riesgo: "alta", ejemplo: enmascarar("documento", vals[0]) }); contar.documentos += vals.length; personal = true; }
      if (N.telefono.test(col) && vals.filter(v => V.telefono.test(v)).length >= vals.length * 0.5 && !info.tipo) { Object.assign(info, { tipo: "Teléfonos", riesgo: "media", ejemplo: enmascarar("telefono", vals[0]) }); contar.telefonos += vals.length; personal = true; }
      if (N.salud.test(col) && !info.tipo) { Object.assign(info, { tipo: "Datos de salud", riesgo: "alta", ejemplo: "" }); contar.salud += vals.length; personal = true; }
      if (N.sueldo.test(col) && !info.tipo) { Object.assign(info, { tipo: "Sueldos", riesgo: "media", ejemplo: "" }); contar.sueldo += vals.length; }
      // Secretos y código malicioso (en cualquier columna)
      for (const [re, nombre] of SECRETOS) { const n = vals.filter(v => re.test(v)).length; if (n) { contar.secretos.set(nombre, (contar.secretos.get(nombre) || 0) + n); if (!info.tipo) Object.assign(info, { tipo: nombre, riesgo: "critica", ejemplo: enmascarar("secreto", "") }); } }
      for (const [re, sev, titulo, d, f] of MALICIOSO) {
        const n = vals.filter(v => re.test(v)).length;
        if (n) { const ya = hallazgos.find(x => x.t === titulo); if (ya) ya._n += n; else hallazgos.push({ sev, t: titulo, d, f, r: `${t.nombre}.${col}`, _n: n }); }
      }
      if (info.tipo) columnas.push(info);
    });
    if (personal) personas = Math.max(personas, t.total);
  }

  // ---------- Hallazgos resumidos ----------
  const n = x => x.toLocaleString("es-PA");
  const pl = (x, uno, varios) => `${n(x)} ${x === 1 ? uno : varios}`;
  if (contar.plano) h("critica", pl(contar.plano, "contraseña guardada en texto plano", "contraseñas guardadas en texto plano"), `Cualquiera que vea este archivo (o la base de datos) puede leerlas tal cual.${contar.comunes ? ` ${n(contar.comunes)} son de las más usadas (123456, admin…).` : ""} Y como la gente repite contraseñas, sirven para entrar a su correo o su banco.`, "Guarda solo un hash lento con sal (bcrypt o Argon2) y obliga a cambiar todas las contraseñas.", "OWASP · Almacenamiento de contraseñas");
  if (contar.debil) h("alta", pl(contar.debil, "contraseña protegida con un método débil", "contraseñas protegidas con un método débil"), "Usan MD5, SHA-1 o SHA-256 sin sal: con una tarjeta gráfica se descifran millones por segundo.", "Cámbialas a bcrypt o Argon2 (se puede hacer al iniciar sesión cada usuario).", "OWASP · Almacenamiento de contraseñas");
  if (contar.tarjetas) h("critica", pl(contar.tarjetas, "número de tarjeta completo", "números de tarjeta completos"), "Guardar tarjetas completas está prohibido por las normas de pagos (PCI DSS) salvo con cifrado y controles estrictos. Si este archivo se filtra, son tarjetas listas para usar.", "No guardes la tarjeta: usa el «token» que da tu procesador de pagos. Si ya están, elimínalas o cífralas.", "PCI DSS 3.4");
  if (contar.cvv) h("critica", `Códigos de seguridad (CVV) guardados`, "El código de seguridad nunca se puede guardar, ni cifrado, después de cobrar.", "Bórralos de inmediato.", "PCI DSS 3.2");
  for (const [nombre, cant] of contar.secretos) h("critica", `${nombre}: ${n(cant)} ${cant === 1 ? "encontrada" : "encontradas"}`, "Con esa clave alguien puede entrar a ese servicio a tu nombre (y gastar o robar datos).", "Revoca esa clave en el servicio, crea una nueva y guárdala en un gestor de secretos, no en la base de datos.", "Secretos expuestos");
  if (contar.documentos) h("alta", pl(contar.documentos, "documento de identidad", "documentos de identidad"), "Con cédulas o pasaportes se pueden suplantar personas y abrir cuentas a su nombre.", "Cifra esa columna o guárdala aparte con acceso restringido.", "Protección de datos personales");
  if (contar.salud) h("alta", "Datos de salud", "Son datos especialmente protegidos por la ley en casi todos los países.", "Cifra esa información y limita quién puede verla.", "Datos sensibles");
  if (personas) h(personas > 1000 ? "alta" : "media", `Datos personales de unas ${n(personas)} personas`, `Correos${contar.telefonos ? ", teléfonos" : ""}${contar.documentos ? ", documentos" : ""}${contar.tarjetas ? ", tarjetas" : ""}. Si este archivo se filtra, la ley obliga a avisar a esas personas y a la autoridad (en Panamá, la Ley 81).`, "Guarda los respaldos cifrados y borra las copias que no necesites.", "Ley 81 de protección de datos (Panamá)");
  for (const x of hallazgos) if (x._n) { x.d += ` (${n(x._n)} registros, en ${x.r}).`; delete x._n; }
  if (/\.(sql|csv|json|ndjson|tsv|bak|dump)$/i.test(nombreArchivo) && (contar.plano || contar.tarjetas || personas)) h("baja", "Respaldo sin cifrar", "Este archivo se puede abrir con cualquier editor de texto.", "Guarda los respaldos dentro de un archivo cifrado (por ejemplo, 7-Zip con AES-256 y contraseña larga).", "Copias de seguridad");

  const PESO = { critica: 60, alta: 25, media: 10, baja: 2 };
  const puntaje = Math.min(100, hallazgos.reduce((a, x) => a + PESO[x.sev], 0));
  return { hallazgos, columnas, tablas: tablas.map(t => ({ nombre: t.nombre, columnas: t.columnas.length, filas: t.total })), filas: filasTotal, personas, puntaje,
    veredicto: puntaje >= 60 ? "peligroso" : puntaje >= 25 ? "sospechoso" : "limpio" };
}

// Detecta el formato por el nombre y el contenido
export function leerArchivoTexto(nombre, texto) {
  if (/\.(csv|tsv)$/i.test(nombre)) return leerCSV(texto, nombre);
  if (/\.(json|ndjson|jsonl)$/i.test(nombre) || /^\s*[\[{]/.test(texto)) { const t = leerJSON(texto, nombre); if (t.length) return t; }
  if (/\b(CREATE\s+TABLE|INSERT\s+INTO|COPY\s+[\w."]+\s*\()/i.test(texto.slice(0, 2e6))) return leerSQL(texto);
  return leerCSV(texto, nombre);
}
