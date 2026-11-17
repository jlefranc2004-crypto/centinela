// Lector de capturas de red (.pcap y .pcapng de Wireshark o tcpdump) y su análisis de seguridad.
// Funciones puras: reciben los bytes y devuelven resultados (se prueban con Node). Nada sale del navegador.

const MAX_PAQUETES = 300000;
const PUERTOS_APP = { 20: "FTP-datos", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 67: "DHCP", 68: "DHCP", 80: "HTTP", 110: "POP3", 123: "NTP", 137: "NetBIOS", 138: "NetBIOS", 139: "NetBIOS", 143: "IMAP", 161: "SNMP", 389: "LDAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS", 514: "Syslog", 587: "SMTP", 993: "IMAPS", 995: "POP3S", 1433: "SQL Server", 1883: "MQTT", 1900: "SSDP", 3306: "MySQL", 3389: "RDP", 5060: "SIP", 5353: "mDNS", 5355: "LLMNR", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 8080: "HTTP", 8443: "HTTPS" };
const PUERTOS_RAROS = { 4444: "control remoto de malware", 1337: "herramientas de ataque", 31337: "puertas traseras", 6667: "IRC (redes de bots)", 6697: "IRC (redes de bots)", 9001: "Tor", 9050: "Tor", 3333: "minería", 14444: "minería" };

const ip4 = (b, o) => `${b[o]}.${b[o + 1]}.${b[o + 2]}.${b[o + 3]}`;
function ip6(b, o) {
  const p = []; for (let i = 0; i < 16; i += 2) p.push(((b[o + i] << 8) | b[o + i + 1]).toString(16));
  return p.join(":").replace(/(^|:)0(:0)+(:|$)/, "::").replace(/:{3,}/, "::");
}
const mac = (b, o) => Array.from(b.subarray(o, o + 6), x => x.toString(16).padStart(2, "0")).join(":");
const esPrivada = ip => /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.|169\.254\.|fe80:|::1$|f[cd])/i.test(ip) || ip === "255.255.255.255" || /^22[4-9]\.|^23\d\./.test(ip);
const latin = (b, o, n) => { let s = ""; const f = Math.min(b.length, o + n); for (let i = o; i < f; i++) s += String.fromCharCode(b[i]); return s; };

// ---------- Lectura del archivo ----------
export function leerCaptura(ab) {
  const b = new Uint8Array(ab), dv = new DataView(ab);
  if (b.length < 24) throw new Error("el archivo es demasiado corto para ser una captura");
  const m = dv.getUint32(0, false);
  if (m === 0x0a0d0d0a) return leerPcapng(b, dv);
  let le, nano;
  if (m === 0xd4c3b2a1) { le = true; nano = false; } else if (m === 0xa1b2c3d4) { le = false; nano = false; }
  else if (m === 0x4d3cb2a1) { le = true; nano = true; } else if (m === 0xa1b23c4d) { le = false; nano = true; }
  else throw new Error("no es una captura .pcap ni .pcapng");
  const enlace = dv.getUint32(20, le), paquetes = [];
  let o = 24, truncado = false;
  while (o + 16 <= b.length) {
    if (paquetes.length >= MAX_PAQUETES) { truncado = true; break; }
    const s = dv.getUint32(o, le), f = dv.getUint32(o + 4, le), incl = dv.getUint32(o + 8, le), orig = dv.getUint32(o + 12, le);
    o += 16;
    if (incl > 262144 || o + incl > b.length) break;
    paquetes.push({ t: s + f / (nano ? 1e9 : 1e6), len: orig, enlace, datos: b.subarray(o, o + incl) });
    o += incl;
  }
  return { formato: "pcap", enlace, paquetes, truncado };
}

function leerPcapng(b, dv0) {
  let le = true, o = 0, truncado = false;
  const ifs = [], paquetes = [];
  while (o + 12 <= b.length) {
    let dv = dv0;
    const tipo = dv.getUint32(o, le);
    if (tipo === 0x0a0d0d0a) { const bom = dv.getUint32(o + 8, true); le = bom === 0x1a2b3c4d; }
    const largo = dv.getUint32(o + 4, le);
    if (largo < 12 || o + largo > b.length) break;
    if (tipo === 1) {
      const enlace = dv.getUint16(o + 8, le); let res = 1e6;
      // Opciones: if_tsresol (9)
      let p = o + 16; while (p + 4 <= o + largo - 4) { const c = dv.getUint16(p, le), l = dv.getUint16(p + 2, le); if (c === 0) break; if (c === 9 && l >= 1) { const v = b[p + 4]; res = v & 0x80 ? 2 ** (v & 0x7f) : 10 ** v; } p += 4 + Math.ceil(l / 4) * 4; }
      ifs.push({ enlace, res });
    } else if (tipo === 6) {
      if (paquetes.length >= MAX_PAQUETES) { truncado = true; break; }
      const id = dv.getUint32(o + 8, le), alto = dv.getUint32(o + 12, le), bajo = dv.getUint32(o + 16, le), cap = dv.getUint32(o + 20, le), orig = dv.getUint32(o + 24, le);
      const i = ifs[id] || { enlace: 1, res: 1e6 };
      paquetes.push({ t: (alto * 4294967296 + bajo) / i.res, len: orig, enlace: i.enlace, datos: b.subarray(o + 28, o + 28 + Math.min(cap, largo - 32)) });
    } else if (tipo === 3) {
      const orig = dv.getUint32(o + 8, le); const i = ifs[0] || { enlace: 1 };
      paquetes.push({ t: 0, len: orig, enlace: i.enlace, datos: b.subarray(o + 12, o + largo - 4) });
    }
    o += largo;
  }
  return { formato: "pcapng", enlace: ifs[0]?.enlace ?? 1, paquetes, truncado };
}

// ---------- Decodificar cada paquete ----------
export function decodificar(p) {
  const b = p.datos, r = { t: p.t, len: p.len };
  let o = 0, tipo;
  if (p.enlace === 1) {                                   // Ethernet
    if (b.length < 14) return r;
    r.macOrigen = mac(b, 6); r.macDestino = mac(b, 0);
    tipo = (b[12] << 8) | b[13]; o = 14;
    while ((tipo === 0x8100 || tipo === 0x88a8) && o + 4 <= b.length) { tipo = (b[o + 2] << 8) | b[o + 3]; o += 4; }
  } else if (p.enlace === 113) { if (b.length < 16) return r; tipo = (b[14] << 8) | b[15]; o = 16; }        // Linux «cooked»
  else if (p.enlace === 276) { if (b.length < 20) return r; tipo = (b[0] << 8) | b[1]; o = 20; }
  else if (p.enlace === 0 || p.enlace === 108) { if (b.length < 4) return r; const f = b[0] || b[3]; tipo = f === 2 ? 0x0800 : 0x86dd; o = 4; }
  else if (p.enlace === 101 || p.enlace === 12 || p.enlace === 228 || p.enlace === 229) { tipo = (b[0] >> 4) === 6 ? 0x86dd : 0x0800; }
  else return r;
  if (tipo === 0x0806 && o + 28 <= b.length) {            // ARP
    r.proto = "ARP"; r.arpOp = (b[o + 6] << 8) | b[o + 7]; r.arpMac = mac(b, o + 8); r.arpIp = ip4(b, o + 14); r.arpDestino = ip4(b, o + 24);
    return r;
  }
  let prox, fin;
  if (tipo === 0x0800 && o + 20 <= b.length) {
    const ihl = (b[o] & 0x0f) * 4; prox = b[o + 9]; r.origen = ip4(b, o + 12); r.destino = ip4(b, o + 16); r.ttl = b[o + 8];
    fin = Math.min(b.length, o + ((b[o + 2] << 8) | b[o + 3])); o += ihl;
  } else if (tipo === 0x86dd && o + 40 <= b.length) {
    prox = b[o + 6]; r.origen = ip6(b, o + 8); r.destino = ip6(b, o + 24); fin = Math.min(b.length, o + 40 + ((b[o + 4] << 8) | b[o + 5])); o += 40;
    for (let n = 0; n < 4 && [0, 43, 60].includes(prox) && o + 8 <= fin; n++) { prox = b[o]; o += (b[o + 1] + 1) * 8; }
  } else return r;
  if (prox === 6 && o + 20 <= fin) {
    r.proto = "TCP"; r.sport = (b[o] << 8) | b[o + 1]; r.dport = (b[o + 2] << 8) | b[o + 3];
    const off = (b[o + 12] >> 4) * 4, fl = b[o + 13];
    r.syn = !!(fl & 2); r.ack = !!(fl & 16); r.rst = !!(fl & 4); r.fin = !!(fl & 1);
    r.carga = b.subarray(Math.min(fin, o + off), fin);
  } else if (prox === 17 && o + 8 <= fin) {
    r.proto = "UDP"; r.sport = (b[o] << 8) | b[o + 1]; r.dport = (b[o + 2] << 8) | b[o + 3]; r.carga = b.subarray(o + 8, fin);
  } else if (prox === 1 || prox === 58) { r.proto = "ICMP"; r.carga = b.subarray(Math.min(o + 8, fin), fin); }
  else r.proto = "IP-" + prox;
  return r;
}

// Nombre de dominio dentro de un mensaje DNS (con punteros de compresión)
function nombreDns(b, o, prof = 0) {
  const partes = []; let saltos = 0;
  while (o < b.length && saltos < 30) {
    const l = b[o];
    if (l === 0) return { nombre: partes.join("."), fin: o + 1 };
    if ((l & 0xc0) === 0xc0) { if (prof > 4 || o + 1 >= b.length) break; const r = nombreDns(b, ((l & 0x3f) << 8) | b[o + 1], prof + 1); partes.push(r.nombre); return { nombre: partes.filter(Boolean).join("."), fin: o + 2 }; }
    partes.push(latin(b, o + 1, l)); o += l + 1; saltos++;
  }
  return { nombre: partes.join("."), fin: o };
}
export function leerDns(c) {
  if (!c || c.length < 12) return null;
  const qd = (c[4] << 8) | c[5], an = (c[6] << 8) | c[7];
  if (qd < 1 || qd > 5) return null;
  const q = nombreDns(c, 12); if (!q.nombre) return null;
  const tipo = (c[q.fin] << 8) | c[q.fin + 1];
  const res = { respuesta: !!(c[2] & 0x80), rcode: c[3] & 0x0f, nombre: q.nombre.toLowerCase(), tipo, ips: [] };
  let o = q.fin + 4;
  for (let i = 0; i < Math.min(an, 20) && o < c.length; i++) {
    const n = nombreDns(c, o); o = n.fin; if (o + 10 > c.length) break;
    const t = (c[o] << 8) | c[o + 1], l = (c[o + 8] << 8) | c[o + 9]; o += 10;
    if (t === 1 && l === 4) res.ips.push(ip4(c, o));
    o += l;
  }
  return res;
}
// Nombre del sitio (SNI) en el saludo TLS del cliente
export function leerSni(c) {
  if (!c || c.length < 50 || c[0] !== 0x16 || c[5] !== 1) return "";
  let o = 43; if (o >= c.length) return "";
  o += 1 + c[o]; if (o + 2 > c.length) return "";
  o += 2 + ((c[o] << 8) | c[o + 1]); if (o + 1 > c.length) return "";
  o += 1 + c[o]; if (o + 2 > c.length) return "";
  const fin = Math.min(c.length, o + 2 + ((c[o] << 8) | c[o + 1])); o += 2;
  while (o + 4 <= fin) {
    const t = (c[o] << 8) | c[o + 1], l = (c[o + 2] << 8) | c[o + 3];
    if (t === 0 && o + 9 <= fin) { const n = (c[o + 7] << 8) | c[o + 8]; return latin(c, o + 9, n); }
    o += 4 + l;
  }
  return "";
}
const tapar = s => s.length <= 2 ? "••" : s[0] + "•".repeat(Math.min(8, s.length - 2)) + s.at(-1);

// ---------- Análisis ----------
export function analizarCaptura(cap) {
  const prot = {}, apps = {}, hablan = {}, conv = {}, puertosDestino = {}, dominios = {}, hosts = {}, sni = {};
  const syn = {}, arp = {}, creds = [], raros = [], smb1 = new Set(), icmpGrandes = {}, nx = {};
  let bytes = 0, t0 = Infinity, t1 = 0, n = 0, telnet = 0;
  const sumar = (o, k, v = 1) => { o[k] = (o[k] || 0) + v; };
  for (const p of cap.paquetes) {
    const d = decodificar(p); n++; bytes += d.len || 0;
    if (d.t) { t0 = Math.min(t0, d.t); t1 = Math.max(t1, d.t); }
    sumar(prot, d.proto || "otro");
    if (d.proto === "ARP") {
      if (d.arpIp !== "0.0.0.0") { (arp[d.arpIp] ??= new Set()).add(d.arpMac); }
      continue;
    }
    if (!d.origen) continue;
    sumar(hablan, d.origen, d.len); sumar(hablan, d.destino, 0);
    const app = PUERTOS_APP[d.dport] || PUERTOS_APP[d.sport] || d.proto;
    sumar(apps, app);
    if (d.proto === "TCP" || d.proto === "UDP") {
      const k = [d.origen, d.destino].sort().join(" ↔ ") + " · " + (PUERTOS_APP[Math.min(d.sport, d.dport)] || Math.min(d.sport, d.dport));
      sumar(conv, k, d.len);
      if (d.proto === "TCP" && d.syn && !d.ack) { const s = (syn[d.origen] ??= { puertos: new Set(), equipos: new Set(), n: 0 }); s.puertos.add(d.dport); s.equipos.add(d.destino); s.n++; sumar(puertosDestino, d.dport); }
      for (const pt of [d.dport, d.sport]) if (PUERTOS_RAROS[pt] && !esPrivada(pt === d.dport ? d.destino : d.origen)) { raros.push({ pt, de: d.origen, a: d.destino }); break; }
      const c = d.carga;
      if (c && c.length) {
        if ((d.dport === 53 || d.sport === 53 || d.dport === 5353) && d.proto === "UDP") {
          const q = leerDns(c);
          if (q && !q.respuesta) sumar(dominios, q.nombre);
          if (q && q.respuesta && q.rcode === 3) sumar(nx, q.nombre);
        }
        if (d.proto === "TCP") {
          const ini = latin(c, 0, 8);
          if (/^(GET|POST|PUT|HEAD|DELETE|PATCH|OPTIONS) /.test(ini)) {
            const txt = latin(c, 0, Math.min(c.length, 4000));
            const host = (txt.match(/\r\nHost:\s*([^\r\n]+)/i) || [])[1] || d.destino;
            sumar(hosts, host.trim());
            const au = txt.match(/\r\nAuthorization:\s*Basic\s+([A-Za-z0-9+/=]+)/i);
            if (au) { try { const [u, ...cl] = atob(au[1]).split(":"); creds.push({ proto: "HTTP (Basic)", usuario: u, clave: tapar(cl.join(":")), de: d.origen, a: `${host.trim()}` }); } catch { } }
            const fp = txt.match(/\r\n\r\n.*(?:pass(?:word)?|pwd|clave|contrase[nñ]a)=([^&\s]{1,64})/i);
            if (fp && ini.startsWith("POST")) creds.push({ proto: "HTTP (formulario)", usuario: ((txt.match(/(?:user(?:name)?|email|usuario|login)=([^&\s]{1,64})/i) || [])[1] || "?"), clave: tapar(decodeURIComponent(fp[1])), de: d.origen, a: host.trim() });
          }
          if (c[0] === 0x16) { const s = leerSni(c); if (s) sumar(sni, s.toLowerCase()); }
          if ([21, 110, 143, 23, 25, 587].includes(d.dport)) {
            const txt = latin(c, 0, 300).trim();
            let m;
            if ((m = txt.match(/^(USER|PASS)\s+(.+)$/i)) && d.dport !== 25) creds.push({ proto: PUERTOS_APP[d.dport], usuario: m[1].toUpperCase() === "USER" ? m[2] : "", clave: m[1].toUpperCase() === "PASS" ? tapar(m[2]) : "", de: d.origen, a: d.destino });
            else if ((m = txt.match(/^\S+\s+LOGIN\s+(\S+)\s+(\S+)/i)) && d.dport === 143) creds.push({ proto: "IMAP", usuario: m[1], clave: tapar(m[2]), de: d.origen, a: d.destino });
            else if (/^AUTH (PLAIN|LOGIN)/i.test(txt) && (d.dport === 25 || d.dport === 587)) creds.push({ proto: "SMTP", usuario: "(en Base64)", clave: "••", de: d.origen, a: d.destino });
          }
          if ((d.dport === 23 || d.sport === 23) && c.length) telnet++;
          if ((d.dport === 445 || d.dport === 139) && c.length > 8 && c[4] === 0xff && c[5] === 0x53 && c[6] === 0x4d && c[7] === 0x42) smb1.add(`${d.origen} → ${d.destino}`);
        }
      }
    } else if (d.proto === "ICMP" && d.carga && d.carga.length > 500) sumar(icmpGrandes, `${d.origen} → ${d.destino}`);
  }

  // ---------- Hallazgos ----------
  const h = [];
  const pl = (k, s, p) => `${k.toLocaleString("es-PA")} ${k === 1 ? s : p}`;
  // Credenciales en texto claro (agrupadas por protocolo)
  const porProto = {}; for (const c of creds) (porProto[c.proto] ??= []).push(c);
  for (const [pr, l] of Object.entries(porProto)) {
    h.push({ sev: "critica", t: `Contraseñas en texto claro por ${pr}`, d: `Se ven ${pl(l.length, "credencial", "credenciales")} sin cifrar (por ejemplo, de ${l[0].de} a ${l[0].a}${l[0].usuario ? `, usuario «${l[0].usuario}»` : ""}). Cualquiera en la red pudo leerlas.`, f: "Cambia esas contraseñas y pasa ese servicio a su versión cifrada (HTTPS, SFTP, IMAPS...).", r: "MITRE T1040 · Captura de tráfico" });
  }
  // ARP: una IP anunciada por varias MAC = alguien se hace pasar por otro (por ejemplo, por el router)
  for (const [ip, ms] of Object.entries(arp)) if (ms.size > 1) h.push({ sev: "alta", t: `Suplantación ARP: ${ip} aparece con ${ms.size} direcciones físicas`, d: `MAC: ${[...ms].join(", ")}. Así un equipo se pone en medio de las comunicaciones de la red.`, f: "Identifica el equipo de la MAC que no corresponde y desconéctalo. Activa la protección ARP del switch si la tiene.", r: "MITRE T1557.002 · ARP Cache Poisoning" });
  // Escaneo de puertos
  for (const [ip, s] of Object.entries(syn)) {
    if (s.puertos.size >= 50) h.push({ sev: "alta", t: `Escaneo de puertos desde ${ip}`, d: `Intentó conectar a ${s.puertos.size} puertos distintos${s.equipos.size > 1 ? ` en ${s.equipos.size} equipos` : ` de ${[...s.equipos][0]}`}.`, f: "Si no es una revisión autorizada, aísla ese equipo y revisa qué programa lo hace.", r: "MITRE T1046 · Descubrimiento de servicios" });
    else if (s.equipos.size >= 30) h.push({ sev: "alta", t: `Barrido de la red desde ${ip}`, d: `Intentó conectar a ${s.equipos.size} equipos distintos (puertos ${[...s.puertos].slice(0, 6).join(", ")}). Así se mueve un gusano o alguien que busca víctimas.`, f: "Aísla ese equipo y analízalo.", r: "MITRE T1046" });
  }
  // DNS: túneles (nombres larguísimos) y dominios inexistentes en cantidad (malware que prueba dominios generados)
  const largos = Object.keys(dominios).filter(x => x.split(".").some(e => e.length > 45) || x.length > 120);
  if (largos.length >= 5) h.push({ sev: "alta", t: "Posible túnel por DNS", d: `${pl(largos.length, "consulta", "consultas")} DNS con nombres larguísimos (por ejemplo ${largos[0].slice(0, 70)}…). Se usa para sacar datos escondidos en consultas DNS.`, f: "Revisa qué equipo hace esas consultas y bloquea ese dominio.", r: "MITRE T1071.004 · DNS" });
  const nxd = Object.keys(nx);
  if (nxd.length >= 25) h.push({ sev: "media", t: `Muchos dominios que no existen (${nxd.length})`, d: `Por ejemplo: ${nxd.slice(0, 4).join(", ")}. Algunos malware prueban cientos de nombres generados hasta dar con su servidor.`, f: "Revisa qué equipo hace esas consultas.", r: "MITRE T1568.002 · DGA" });
  // Puertos raros hacia Internet
  const rarosU = {}; for (const r of raros) rarosU[`${r.de} → ${r.a}:${r.pt}`] = r;
  for (const r of Object.values(rarosU).slice(0, 10)) h.push({ sev: [4444, 1337, 31337, 6667, 6697].includes(r.pt) ? "alta" : "media", t: `Tráfico al puerto ${r.pt} (${PUERTOS_RAROS[r.pt]})`, d: `${r.de} habla con ${r.a} por el puerto ${r.pt}.`, f: "Revisa qué programa de ese equipo lo hace.", r: "MITRE T1571 · Puerto no estándar" });
  if (smb1.size) h.push({ sev: "alta", t: "Se usa SMB versión 1", d: `Entre ${[...smb1].slice(0, 3).join(", ")}. Es el protocolo que usó WannaCry.`, f: "Desactiva SMB 1.0 en esos equipos.", r: "MS17-010" });
  const icmpG = Object.entries(icmpGrandes).filter(([, v]) => v >= 20);
  if (icmpG.length) h.push({ sev: "media", t: "Paquetes ICMP (ping) muy grandes", d: `${icmpG[0][0]}: ${icmpG[0][1]} pings de más de 500 bytes. Puede ser un túnel que esconde datos en pings.`, f: "Revisa el equipo de origen.", r: "MITRE T1095" });
  const sinCifrar = Object.keys(hosts);
  if (sinCifrar.length) h.push({ sev: "baja", t: `Sitios visitados sin cifrar (HTTP): ${sinCifrar.length}`, d: `Por ejemplo: ${sinCifrar.slice(0, 5).join(", ")}. Lo que se envía a esos sitios viaja en texto claro.`, f: "Usa la versión https de esos sitios.", r: "OWASP · Transport Layer Protection" });
  if (telnet) h.push({ sev: "alta", t: "Hay tráfico Telnet", d: `${pl(telnet, "paquete", "paquetes")} Telnet: todo, incluida la contraseña, va sin cifrar.`, f: "Reemplaza Telnet por SSH.", r: "CIS 4.8" });

  const top = (o, k = 10) => Object.entries(o).sort((a, b) => b[1] - a[1]).slice(0, k);
  return {
    paquetes: n, bytes, segundos: t1 > t0 ? Math.round(t1 - t0) : 0, truncado: cap.truncado, formato: cap.formato,
    protocolos: top(prot, 8), aplicaciones: top(apps, 12), equipos: top(hablan, 12).map(([ip, b]) => ({ ip, bytes: b, interna: esPrivada(ip) })),
    conversaciones: top(conv, 12), dominios: top(dominios, 25), sitiosTls: top(sni, 25), sitiosHttp: top(hosts, 15),
    credenciales: creds.slice(0, 50), hallazgos: h,
  };
}
