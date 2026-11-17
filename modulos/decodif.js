// Decodificador: reconoce y deshace las codificaciones que se ven en ataques y correos (Base64, hexadecimal, URL,
// entidades HTML, JWT, comandos de PowerShell codificados, ROT13...), paso a paso. Funciones puras.

const bytesATexto = (b, enc = "utf-8") => new TextDecoder(enc, { fatal: false }).decode(b);
const imprimible = s => s.length ? [...s].filter(c => /[\x20-\x7e\n\r\t -ɏ]/.test(c)).length / s.length : 0;

function b64aBytes(s) {
  const t = s.replace(/\s+/g, "").replace(/-/g, "+").replace(/_/g, "/");
  const p = t + "=".repeat((4 - (t.length % 4)) % 4);
  const bin = atob(p); const b = new Uint8Array(bin.length); for (let i = 0; i < bin.length; i++) b[i] = bin.charCodeAt(i); return b;
}
const aB64 = b => { let s = ""; for (const x of b) s += String.fromCharCode(x); return btoa(s); };

// Cada decodificador: prueba(texto) -> ¿parece de este tipo?, hacer(texto) -> texto decodificado
export const DECODIFICADORES = {
  powershell: {
    nombre: "Comando de PowerShell codificado (-EncodedCommand)",
    prueba: s => /(^|\s)-e(nc(odedcommand)?)?\s+[A-Za-z0-9+/=]{20,}/i.test(s) || (/^[A-Za-z0-9+/=]{24,}$/.test(s.trim()) && (() => { try { const b = b64aBytes(s.trim()); return b.length > 8 && b[1] === 0 && b[3] === 0; } catch { return false; } })()),
    hacer: s => { const m = s.match(/[A-Za-z0-9+/=]{20,}/g); const b = b64aBytes(m.sort((a, c) => c.length - a.length)[0]); return bytesATexto(b, "utf-16le"); },
  },
  jwt: {
    nombre: "Token JWT",
    prueba: s => /^eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$/.test(s.trim()),
    hacer: s => { const [c, p] = s.trim().split("."); const j = x => JSON.stringify(JSON.parse(bytesATexto(b64aBytes(x))), null, 2); return `Cabecera:\n${j(c)}\n\nContenido:\n${j(p)}\n\n(La firma no se puede comprobar sin la clave del servidor.)`; },
  },
  base64: {
    nombre: "Base64",
    prueba: s => { const t = s.replace(/\s+/g, ""); if (t.length < 8 || t.length % 4 === 1 || !/^[A-Za-z0-9+/_-]+={0,2}$/.test(t)) return false; try { return imprimible(bytesATexto(b64aBytes(t))) > 0.85; } catch { return false; } },
    hacer: s => bytesATexto(b64aBytes(s)),
  },
  hex: {
    nombre: "Hexadecimal",
    prueba: s => { const t = s.replace(/(0x|\\x|[\s:,])/gi, ""); return t.length >= 6 && t.length % 2 === 0 && /^[0-9a-f]+$/i.test(t) && /[a-f]/i.test(t) || /(\\x[0-9a-f]{2}){4,}/i.test(s); },
    hacer: s => { const t = s.replace(/(0x|\\x|[\s:,])/gi, ""); const b = new Uint8Array(t.length / 2); for (let i = 0; i < b.length; i++) b[i] = parseInt(t.substr(i * 2, 2), 16); return bytesATexto(b); },
  },
  url: {
    nombre: "Codificación URL (%xx)",
    prueba: s => /%[0-9a-f]{2}/i.test(s),
    hacer: s => { try { return decodeURIComponent(s.replace(/\+/g, " ")); } catch { return s.replace(/%([0-9a-f]{2})/gi, (_, h) => String.fromCharCode(parseInt(h, 16))); } },
  },
  html: {
    nombre: "Entidades HTML (&#...;)",
    prueba: s => /&(#\d{2,6}|#x[0-9a-f]{2,6}|lt|gt|amp|quot|apos);/i.test(s),
    hacer: s => s.replace(/&#x([0-9a-f]+);/gi, (_, h) => String.fromCodePoint(parseInt(h, 16))).replace(/&#(\d+);/g, (_, d) => String.fromCodePoint(+d)).replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&amp;/g, "&"),
  },
  unicode: {
    nombre: "Escapes Unicode (\\uXXXX)",
    prueba: s => /\\u[0-9a-f]{4}/i.test(s),
    hacer: s => s.replace(/\\u([0-9a-f]{4})/gi, (_, h) => String.fromCharCode(parseInt(h, 16))),
  },
  qp: {
    nombre: "Quoted-printable (correos)",
    prueba: s => /=[0-9A-F]{2}/.test(s) && /=\r?\n|=[0-9A-F]{2}=[0-9A-F]{2}/.test(s),
    hacer: s => { const t = s.replace(/=\r?\n/g, ""); const b = []; for (let i = 0; i < t.length; i++) { if (t[i] === "=" && /^[0-9A-F]{2}$/.test(t.substr(i + 1, 2))) { b.push(parseInt(t.substr(i + 1, 2), 16)); i += 2; } else b.push(t.charCodeAt(i)); } return bytesATexto(new Uint8Array(b)); },
  },
  binario: {
    nombre: "Binario (01001000...)",
    prueba: s => /^([01]{8}\s*){3,}$/.test(s.trim()),
    hacer: s => String.fromCharCode(...s.trim().split(/\s+/).flatMap(x => x.match(/[01]{8}/g)).map(x => parseInt(x, 2))),
  },
  rot13: {
    nombre: "ROT13",
    prueba: () => false,                 // solo a pedido: cualquier texto «parece» ROT13
    hacer: s => s.replace(/[a-z]/gi, c => String.fromCharCode((c <= "Z" ? 65 : 97) + ((c.charCodeAt(0) - (c <= "Z" ? 65 : 97) + 13) % 26))),
  },
};

export const CODIFICADORES = {
  base64: s => aB64(new TextEncoder().encode(s)),
  hex: s => [...new TextEncoder().encode(s)].map(x => x.toString(16).padStart(2, "0")).join(""),
  url: s => encodeURIComponent(s),
  html: s => s.replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`),
  rot13: s => DECODIFICADORES.rot13.hacer(s),
};

// Qué hay en el resultado que conviene mirar con cuidado
export function revisarTexto(s) {
  const a = [];
  if (/https?:\/\/[^\s"'<>]+/i.test(s)) a.push(`Tiene enlaces: ${[...new Set(s.match(/https?:\/\/[^\s"'<>]+/gi))].slice(0, 3).join(", ")}`);
  if (/\b(?:\d{1,3}\.){3}\d{1,3}\b/.test(s)) a.push(`Tiene direcciones IP: ${[...new Set(s.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g))].slice(0, 4).join(", ")}`);
  if (/(downloadstring|downloadfile|invoke-webrequest|iwr |wget |curl |start-bitstransfer|net\.webclient)/i.test(s)) a.push("Descarga algo de Internet");
  if (/(\biex\b|invoke-expression|frombase64string|-enc\b|reflection\.assembly|virtualalloc)/i.test(s)) a.push("Ejecuta código escondido o cargado en memoria");
  if (/(-w(indowstyle)?\s+hidden|-nop\b|bypass)/i.test(s)) a.push("Se ejecuta oculto o saltando protecciones de PowerShell");
  if (/(<script|javascript:|onerror\s*=)/i.test(s)) a.push("Tiene código JavaScript");
  if (/(password|contrase[nñ]a|passwd|secret|token|api[_-]?key)/i.test(s)) a.push("Menciona contraseñas o claves");
  return a;
}

// Decodifica en cadena mientras reconozca algo (máximo 8 pasos)
export function decodificarAuto(texto, max = 8) {
  const pasos = []; let actual = texto;
  for (let i = 0; i < max; i++) {
    const t = actual.trim(); if (!t) break;
    const k = Object.keys(DECODIFICADORES).find(k => { try { return DECODIFICADORES[k].prueba(t); } catch { return false; } });
    if (!k) break;
    let r; try { r = DECODIFICADORES[k].hacer(t); } catch { break; }
    if (!r || r === t) break;
    pasos.push({ tipo: k, nombre: DECODIFICADORES[k].nombre, resultado: r });
    actual = r;
  }
  return { pasos, final: actual, avisos: revisarTexto(actual) };
}
