// Bases de datos: (1) escanea este PC y la red buscando bases de datos abiertas, sin contraseña, sin cifrar o sin
// parches (en el servidor, tarea «basesdatos»); (2) analiza archivos de bases de datos aquí mismo, sin subirlos.
import { esc, findingsHTML, dropzone, loadScript, secHead, fmtSize, SEV, esperarTarea, pedirTarea, haceRato } from "./ui.js";
import { leerArchivoTexto, analizarTablas } from "./datos.js";

const SQLJS = "https://cdnjs.cloudflare.com/ajax/libs/sql.js/1.8.0";
const VEREDICTO = { peligroso: ["Peligroso", "st-fail"], sospechoso: ["Para revisar", "st-review"], limpio: ["Sin problemas graves", "st-ok"] };
const ORDEN = { critica: 0, alta: 1, media: 2, baja: 3, "": 4 };
const arr = x => x == null ? [] : Array.isArray(x) ? x : [x];

async function leerSQLite(bytes) {
  if (!window.initSqlJs) await loadScript(`${SQLJS}/sql-wasm.js`);
  const SQL = await window.initSqlJs({ locateFile: f => `${SQLJS}/${f}` });
  const db = new SQL.Database(bytes), tablas = [];
  try {
    const nombres = db.exec("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")[0]?.values.map(v => v[0]) || [];
    for (const n of nombres) {
      const q = `"${String(n).replace(/"/g, '""')}"`;
      const columnas = (db.exec(`PRAGMA table_info(${q})`)[0]?.values || []).map(v => v[1]);
      const total = db.exec(`SELECT COUNT(*) FROM ${q}`)[0]?.values[0][0] || 0;
      const r = db.exec(`SELECT * FROM ${q} LIMIT 3000`)[0];
      tablas.push({ nombre: n, columnas, filas: r ? r.values.map(f => f.map(v => v instanceof Uint8Array ? null : v)) : [], total });
    }
  } finally { db.close(); }
  return tablas;
}

export async function render(ctx) {
  ctx.root.innerHTML = `
    <div class="tabs big" role="tablist"><button class="on" data-t="red">Escanear la red</button><button data-t="archivo">Analizar un archivo</button></div>
    <section data-s="red" class="pcard">
      <p class="muted" style="margin:0 0 12px">Busca bases de datos en este PC y en los equipos de tu red, y revisa si piden contraseña, si cifran los datos y si su versión sigue recibiendo parches. <b>No usa contraseñas ni lee datos.</b> Solo funciona en redes internas: úsalo en tu red o con permiso por escrito.</p>
      <form class="toolbar" id="fbd" style="margin:0">
        <input class="field" name="obj" placeholder="Vacío: este PC y tu red · o una IP · o un rango como 192.168.1.0/24" aria-label="IP o rango a revisar" autocomplete="off" spellcheck="false">
        <button class="btn primary" id="escanear">Escanear</button>
      </form>
      <p class="muted" id="stbd" style="margin:10px 0 0;font:12.5px var(--mono)"></p>
    </section>
    <section data-s="archivo" class="pcard" hidden>
      <div id="dz"></div>
      <p class="muted" style="margin:12px 0 0;font-size:12.5px">Respaldos <code>.sql</code> (MySQL, MariaDB, PostgreSQL, SQL Server), tablas <code>.csv</code>, exportaciones <code>.json</code> (también de MongoDB) y bases <code>.db</code> / <code>.sqlite</code>. Se analiza aquí mismo: el archivo no se sube a ningún lado y en pantalla los datos sensibles se muestran tapados.</p>
    </section>
    <div id="res"></div>`;
  const $ = s => ctx.root.querySelector(s);
  const vivo = () => document.body.contains(ctx.root);
  let ultimoRed = null, ultimoArchivo = null, pestana = "red";

  ctx.root.querySelectorAll(".tabs button").forEach(b => b.onclick = () => {
    ctx.root.querySelectorAll(".tabs button").forEach(x => x.classList.toggle("on", x === b));
    ctx.root.querySelectorAll("section[data-s]").forEach(s => s.hidden = s.dataset.s !== b.dataset.t);
    pestana = b.dataset.t;
    if (pestana === "red" && ultimoRed) pintarRed(ultimoRed); else if (pestana === "archivo" && ultimoArchivo) pintarArchivo(...ultimoArchivo); else $("#res").innerHTML = "";
  });

  // ---------- Escaneo de la red ----------
  async function escanear(obj, empezar = true) {
    const b = $("#escanear"); b.disabled = true;
    try {
      let fin;
      if (empezar) {
        const r = await fetch(`/api/tarea?nombre=basesdatos&empezar=1${obj ? "&arg=" + encodeURIComponent(obj) : ""}`, { method: "POST", headers: { "X-Centinela": "1" } });
        if (r.status === 400) throw new Error("Escribe una IP (por ejemplo 192.168.1.20) o un rango (192.168.1.0/24)");
        if (!r.ok) throw new Error("HTTP " + r.status);
        fin = await r.json();
      } else fin = await pedirTarea("basesdatos");
      if (fin.estado === "trabajando") fin = await esperarTarea("basesdatos", false, s => $("#stbd").textContent = `Revisando puertos y bases de datos… ${s} s`, vivo);
      if (fin.estado === "error") throw new Error(fin.mensaje);
      if (fin.datos) { ultimoRed = { ...fin.datos, hora: fin.hora }; if (pestana === "red") pintarRed(ultimoRed); if (empezar) ctx.log("🛡️", `Escaneo de bases de datos: ${arr(fin.datos.encontradas).length} encontradas en ${fin.datos.equipos} equipos.`); }
    } catch (e) { $("#stbd").textContent = ""; $("#res").innerHTML = `<div class="box bad">${esc(e.message)}.</div>`; }
    if (vivo()) b.disabled = false;
  }
  function pintarRed(d) {
    const lista = arr(d.encontradas).slice().sort((a, b) => ORDEN[a.peor] - ORDEN[b.peor] || String(a.ip).localeCompare(String(b.ip), undefined, { numeric: true }));
    $("#stbd").textContent = `Revisado ${haceRato(d.hora)} · ${d.objetivo} · ${d.equipos} ${d.equipos === 1 ? "equipo" : "equipos"} × ${d.puertos} tipos de base de datos`;
    $("#res").innerHTML = lista.length ? `${secHead("Bases de datos encontradas", lista.length, "De la más grave a la más segura")}
      ${lista.map(x => `<div class="finding ${x.peor || "baja"}">
        <div class="hd">${x.peor ? `<span class="sev ${x.peor}">${SEV[x.peor]}</span>` : `<span class="st st-ok">Bien</span>`}<span class="st ${/sin contraseña/i.test(x.estado) ? "st-fail" : /pide|autorizados|protegido/i.test(x.estado) ? "st-ok" : ""}">${esc(x.estado)}</span><span class="meta">${esc(x.equipo ? x.equipo + " · " : "")}${esc(x.ip)}:${x.puerto}</span></div>
        <h3>${esc(x.motor)}${x.version ? ` <span class="muted mono" style="font-size:13px;font-weight:400">versión ${esc(x.version)}</span>` : ""}</h3>
        ${arr(x.problemas).length ? arr(x.problemas).map(p => `<p style="margin-top:8px"><b>${esc(p.t)}.</b> ${esc(p.d)}</p><p class="fix"><b>Qué hacer</b>${esc(p.f)}</p>`).join("")
          : `<p>${x.soloLocal ? "Solo acepta conexiones de este mismo PC: así debe ser si nadie más la usa." : "No se encontraron problemas."}</p>`}
      </div>`).join("")}`
      : `<div class="box ok">No hay bases de datos abiertas en ${d.equipos} ${d.equipos === 1 ? "equipo revisado" : "equipos revisados"} (SQL Server, MySQL, PostgreSQL, MongoDB, Redis, Elasticsearch, CouchDB, Memcached, Oracle, InfluxDB, Cassandra y ClickHouse).</div>`;
    const n = s => lista.filter(x => arr(x.problemas).some(p => p.t.match(s))).length;
    const hall = lista.flatMap(x => arr(x.problemas).map(p => ({ sev: p.g, t: `${x.motor} en ${x.equipo || x.ip}: ${p.t}`, d: p.d, f: p.f, r: `${x.ip}:${x.puerto}` })));
    ctx.done(hall, {
      title: "Bases de datos", sub: d.objetivo,
      kpis: [
        { k: "Encontradas", v: lista.length, lead: true, s: `en ${d.equipos} ${d.equipos === 1 ? "equipo" : "equipos"}` },
        { k: "Sin contraseña", v: lista.filter(x => /sin contraseña/i.test(x.estado)).length, tono: lista.some(x => /sin contraseña/i.test(x.estado)) ? "bad" : "", s: "cualquiera puede entrar", sTono: lista.some(x => /sin contraseña/i.test(x.estado)) ? "bad" : "ok" },
        { k: "Sin parches", v: n(/sin parches/i), tono: n(/sin parches/i) ? "warn" : "", s: "versión sin soporte" },
        { k: "Sin cifrar", v: n(/cifrad|SSL/i), s: "datos viajan en claro" },
        { k: "Revisados", v: d.equipos, s: `${d.puertos} tipos de base de datos` },
      ],
      finding: lista.some(x => /sin contraseña/i.test(x.estado)) ? (n => `<b>${n} ${n === 1 ? "base de datos abierta" : "bases de datos abiertas"} sin contraseña</b>: cualquiera en la red puede leerlas o borrarlas.`)(lista.filter(x => /sin contraseña/i.test(x.estado)).length)
        : lista.length ? `${lista.length} ${lista.length === 1 ? "base de datos encontrada" : "bases de datos encontradas"}, ninguna abierta sin contraseña.` : "No hay bases de datos abiertas en la red revisada.",
    });
  }

  // ---------- Análisis de archivos ----------
  dropzone($("#dz"), { accept: ".sql,.csv,.tsv,.json,.ndjson,.jsonl,.db,.sqlite,.sqlite3,.txt,.dump,.bak", text: "Suelta aquí un archivo de base de datos", sub: "Respaldo .sql, tabla .csv, exportación .json o base .db/.sqlite" }, async f => {
    if (f.size > 300 * 1048576) { $("#res").innerHTML = `<div class="box bad">El archivo pesa más de 300 MB.</div>`; return; }
    $("#res").innerHTML = `<div class="box">Leyendo ${esc(f.name)} (${fmtSize(f.size)})…</div>`;
    try {
      const bytes = new Uint8Array(await f.arrayBuffer());
      let tablas;
      if (new TextDecoder("latin1").decode(bytes.subarray(0, 16)) === "SQLite format 3\0") tablas = await leerSQLite(bytes);
      else {
        let texto = new TextDecoder("utf-8").decode(bytes);
        if ((texto.slice(0, 2e5).match(/�/g) || []).length > 20) texto = new TextDecoder("windows-1252").decode(bytes);
        tablas = leerArchivoTexto(f.name, texto);
      }
      if (!tablas.length || !tablas.some(t => t.columnas.length)) throw new Error("no se encontraron tablas ni filas en el archivo");
      const a = analizarTablas(tablas, { nombreArchivo: f.name });
      ultimoArchivo = [f, a];
      pintarArchivo(f, a);
      ctx.log(a.veredicto === "limpio" ? "✅" : "⚠️", `Base de datos «${esc(f.name)}»: ${VEREDICTO[a.veredicto][0].toLowerCase()} (${a.hallazgos.length} hallazgos).`);
    } catch (e) { $("#res").innerHTML = `<div class="box bad">No se pudo leer el archivo: ${esc(e.message)}.</div>`; }
  });
  function pintarArchivo(f, a) {
    const [vt, vc] = VEREDICTO[a.veredicto];
    $("#res").innerHTML = `
      <div class="pcard"><div class="hd" style="display:flex;gap:10px;align-items:center;flex-wrap:wrap"><span class="st ${vc}">${vt}</span><span class="muted mono" style="font-size:12px">${esc(f.name)} · ${fmtSize(f.size)} · puntaje ${a.puntaje}/100</span></div>
        <dl class="ficha" style="margin-top:12px"><dt>Tablas</dt><dd>${a.tablas.length}: ${a.tablas.slice(0, 8).map(t => `${esc(t.nombre)} (${t.filas.toLocaleString("es-PA")})`).join(", ")}${a.tablas.length > 8 ? "…" : ""}</dd>
          <dt>Filas</dt><dd>${a.filas.toLocaleString("es-PA")}</dd><dt>Personas</dt><dd>${a.personas ? `unas ${a.personas.toLocaleString("es-PA")} con datos personales` : "no se ven datos personales"}</dd></dl></div>
      ${findingsHTML(a.hallazgos, "No se encontraron contraseñas expuestas, datos de tarjetas, secretos ni código malicioso.", "Lo que encontró")}
      ${a.columnas.length ? `<section style="margin-top:18px">${secHead("Columnas con datos sensibles", a.columnas.length, "Valores tapados")}
        <div class="tbox"><div class="tscroll"><table class="dt"><thead><tr><th>Tabla y columna</th><th>Qué guarda</th><th>Ejemplo</th><th class="num">Filas</th></tr></thead><tbody>
        ${a.columnas.map(c => `<tr><td class="m">${esc(c.tabla)}.${esc(c.columna)}</td><td>${c.riesgo ? `<span class="sev ${c.riesgo}">${SEV[c.riesgo]}</span> ` : ""}${esc(c.tipo)}</td><td class="m">${esc(c.ejemplo || "—")}</td><td class="num">${c.filas.toLocaleString("es-PA")}</td></tr>`).join("")}
        </tbody></table></div></div></section>` : ""}`;
    const t = s => a.hallazgos.filter(x => x.sev === s).length;
    ctx.done(a.hallazgos, {
      title: "Archivo de base de datos", sub: f.name,
      kpis: [
        { k: "Veredicto", v: vt, lead: true, tono: a.veredicto === "peligroso" ? "bad" : a.veredicto === "sospechoso" ? "warn" : "", s: `puntaje ${a.puntaje}/100`, sTono: a.veredicto === "limpio" ? "ok" : "" },
        { k: "Graves", v: t("critica") + t("alta"), tono: t("critica") ? "bad" : "", s: "críticos y altos" },
        { k: "Tablas", v: a.tablas.length, s: `${a.filas.toLocaleString("es-PA")} filas` },
        { k: "Personas", v: a.personas, s: "con datos personales" },
        { k: "Columnas sensibles", v: a.columnas.length, s: "contraseñas, tarjetas, documentos…" },
      ],
      finding: a.hallazgos.length ? `<b>${vt}</b>. Lo más grave: <b>${esc([...a.hallazgos].sort((x, y) => ORDEN[x.sev] - ORDEN[y.sev])[0].t)}</b>.` : "El archivo no tiene contraseñas expuestas, tarjetas, secretos ni código malicioso.",
    });
  }

  $("#fbd").onsubmit = e => { e.preventDefault(); escanear($("#fbd").obj.value.trim(), true); };
  // Muestra el último escaneo si ya hay uno
  try { const t = await pedirTarea("basesdatos"); if (t.datos) { ultimoRed = { ...t.datos, hora: t.hora }; pintarRed(ultimoRed); if (t.arg) $("#fbd").obj.value = t.arg; } else $("#stbd").textContent = "Todavía no se escaneó. Pulsa «Escanear»."; if (t.estado === "trabajando") escanear("", false); } catch { }
}
