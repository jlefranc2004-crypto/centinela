// Contenedores: revisa un Dockerfile o docker-compose.yml con reglas basadas en CIS Docker Benchmark.
import { esc, findingsHTML, dropzone } from "./ui.js";

const SECRETO = /(pass(word)?|pwd|secret|token|api[_-]?key|private[_-]?key|access[_-]?key|credential)/i;
const EJEMPLO = `FROM node:latest
ENV DB_PASSWORD=supersecreto123
ADD https://example.com/app.tar.gz /app
RUN apt-get update && apt-get install -y curl
COPY . /app
EXPOSE 22 3000
CMD ["node", "/app/server.js"]`;

export function analyzeDockerfile(text) {
  const out = [], lines = text.split(/\r?\n/);
  const ins = lines.map((l, i) => ({ n: i + 1, l: l.trim() })).filter(x => x.l && !x.l.startsWith("#"))
    .map(x => ({ ...x, cmd: x.l.split(/\s+/)[0].toUpperCase(), arg: x.l.replace(/^\S+\s*/, "") }));
  const of = c => ins.filter(x => x.cmd === c);
  for (const f of of("FROM")) {
    const img = f.arg.split(/\s+/)[0];
    if (/^scratch$/i.test(img)) continue;
    if (!img.includes(":") && !img.includes("@") || /:latest$/i.test(img)) out.push({ sev: "media", t: `Imagen base sin versión fija (${img})`, d: `Línea ${f.n}. «latest» cambia con el tiempo: hoy funciona y mañana puede traer otra versión con fallos.`, f: "Usa una versión concreta, por ejemplo node:20.11-alpine, o fija el digest @sha256.", r: "CIS Docker 4.2" });
  }
  const users = of("USER");
  if (!users.length || /^(root|0)(:|$)/i.test(users.at(-1).arg)) out.push({ sev: "alta", t: "El contenedor corre como administrador (root)", d: users.length ? `Línea ${users.at(-1).n}: USER ${users.at(-1).arg}.` : "No hay ninguna instrucción USER, así que todo corre como root.", f: "Crea un usuario sin privilegios y agrega USER app antes del CMD.", r: "CIS Docker 4.1" });
  for (const e of [...of("ENV"), ...of("ARG")]) if (SECRETO.test(e.arg) && /[=\s]\S+/.test(e.arg)) out.push({ sev: "alta", t: `Posible contraseña o clave en ${e.cmd} (línea ${e.n})`, d: `«${e.arg.replace(/(=|\s)(\S{3})\S*/, "$1$2…")}». Queda guardada dentro de la imagen y cualquiera con la imagen puede leerla.`, f: "Pásala en tiempo de ejecución con Docker secrets o variables del orquestador.", r: "CIS Docker 4.10" });
  for (const a of of("ADD")) out.push({ sev: /^https?:/i.test(a.arg) ? "media" : "baja", t: `Uso de ADD (línea ${a.n})`, d: /^https?:/i.test(a.arg) ? "ADD descarga archivos de Internet sin verificar que no hayan sido alterados." : "ADD descomprime archivos de forma automática y puede traer sorpresas.", f: "Usa COPY para archivos locales; para descargas usa RUN curl con verificación de checksum.", r: "CIS Docker 4.9" });
  for (const r of of("RUN")) {
    if (/curl[^|]*\|\s*(ba)?sh|wget[^|]*\|\s*(ba)?sh/i.test(r.arg)) out.push({ sev: "alta", t: `Descarga y ejecuta un script de Internet (línea ${r.n})`, d: "curl | sh ejecuta lo que haya en esa dirección, sin revisarlo.", f: "Descarga el script, verifica su checksum y luego ejecútalo.", r: "Cadena de suministro" });
    if (/apt-get\s+install/i.test(r.arg) && !/--no-install-recommends/.test(r.arg)) out.push({ sev: "baja", t: `Instala paquetes de más (línea ${r.n})`, d: "Sin --no-install-recommends se instalan paquetes extra que agrandan la superficie de ataque.", f: "Agrega --no-install-recommends y borra /var/lib/apt/lists al final.", r: "CIS Docker 4.3" });
    if (/chmod\s+(-R\s+)?777/.test(r.arg)) out.push({ sev: "media", t: `Permisos 777 (línea ${r.n})`, d: "Cualquier usuario puede modificar esos archivos.", f: "Usa permisos mínimos, por ejemplo 755 o 644.", r: "Mínimo privilegio" });
    if (/sudo\s/.test(r.arg)) out.push({ sev: "baja", t: `Usa sudo dentro del contenedor (línea ${r.n})`, d: "sudo no hace falta en un Dockerfile y suele indicar mala configuración.", f: "Quita sudo; usa USER para cambiar de usuario.", r: "CIS Docker 4.1" });
  }
  for (const e of of("EXPOSE")) for (const p of e.arg.split(/\s+/)) if (/^(22|23|3389|5900|2375)(\/tcp)?$/.test(p)) out.push({ sev: "alta", t: `Expone el puerto ${p} (línea ${e.n})`, d: { 22: "SSH dentro de un contenedor casi nunca es necesario.", 23: "Telnet no cifra nada.", 3389: "Escritorio remoto.", 5900: "VNC.", 2375: "La API de Docker sin TLS da control total del host." }[parseInt(p)], f: "Quita ese puerto; para entrar al contenedor usa docker exec.", r: "CIS Docker 5.7" });
  if (!of("HEALTHCHECK").length) out.push({ sev: "baja", t: "Sin chequeo de salud (HEALTHCHECK)", d: "Docker no sabe si la aplicación dejó de responder.", f: "Agrega HEALTHCHECK CMD curl -f http://localhost:3000/ || exit 1", r: "CIS Docker 4.6" });
  if (/COPY\s+\.\s/.test(text)) out.push({ sev: "baja", t: "Copia toda la carpeta (COPY . )", d: "Puede meter en la imagen archivos como .env, .git o claves.", f: "Usa un archivo .dockerignore con .env, .git y *.pem.", r: "CIS Docker 4.10" });
  return out;
}

export function analyzeCompose(text) {
  const out = [];
  const lines = text.split(/\r?\n/);
  const line = re => lines.findIndex(l => re.test(l)) + 1;
  if (/privileged:\s*true/i.test(text)) out.push({ sev: "critica", t: "Contenedor en modo privilegiado", d: `Línea ${line(/privileged:\s*true/i)}. Tiene acceso casi total al equipo anfitrión.`, f: "Quita privileged y agrega solo las capacidades necesarias con cap_add.", r: "CIS Docker 5.4" });
  if (/docker\.sock/.test(text)) out.push({ sev: "critica", t: "Monta el socket de Docker", d: `Línea ${line(/docker\.sock/)}. Quien controle este contenedor controla todo Docker y el equipo.`, f: "No montes /var/run/docker.sock salvo en herramientas de administración de confianza.", r: "CIS Docker 5.31" });
  if (/network_mode:\s*["']?host/i.test(text)) out.push({ sev: "alta", t: "Usa la red del equipo anfitrión", d: "network_mode: host quita el aislamiento de red del contenedor.", f: "Usa redes de Docker y publica solo los puertos necesarios.", r: "CIS Docker 5.9" });
  if (/pid:\s*["']?host/i.test(text)) out.push({ sev: "alta", t: "Comparte los procesos del anfitrión", d: "pid: host permite ver y afectar procesos del equipo.", f: "Quítalo.", r: "CIS Docker 5.15" });
  for (const m of text.matchAll(/^\s*-\s*["']?(\/(etc|root|var\/run|proc|sys|boot)?)["']?:/gm)) out.push({ sev: "alta", t: `Monta una carpeta sensible del anfitrión (${m[1]})`, d: "El contenedor puede leer o cambiar archivos del sistema.", f: "Monta solo las carpetas que la app necesita y en modo lectura (:ro).", r: "CIS Docker 5.5" });
  for (const m of text.matchAll(/^\s*-?\s*["']?(\d+\.\d+\.\d+\.\d+:)?(\d+):(\d+)["']?\s*$/gm)) if (!m[1] && /^(5432|3306|27017|6379|1433|9200)$/.test(m[3])) out.push({ sev: "alta", t: `Base de datos publicada a toda la red (puerto ${m[2]})`, d: "Al no indicar IP, el puerto queda abierto en todas las interfaces.", f: `Publícalo solo en local: "127.0.0.1:${m[2]}:${m[3]}", o no lo publiques.`, r: "CIS Docker 5.13" });
  for (const m of text.matchAll(/^\s*-?\s*["']?([A-Z0-9_]*(PASS(WORD)?|SECRET|TOKEN|API_?KEY)[A-Z0-9_]*)["']?\s*[:=]\s*["']?([^"'\s$][^"'\s]*)/gim)) out.push({ sev: "alta", t: `Contraseña escrita en el archivo (${m[1]})`, d: "Queda a la vista de cualquiera que tenga el archivo o el repositorio.", f: "Usa un archivo .env fuera del repositorio o Docker secrets.", r: "CIS Docker 4.10" });
  if (/:latest\b|image:\s*[^:\s]+\s*$/m.test(text)) out.push({ sev: "media", t: "Imágenes sin versión fija", d: "Una o más imágenes usan latest o no indican versión.", f: "Fija la versión de cada imagen.", r: "CIS Docker 4.2" });
  if (/cap_add:[\s\S]*?(ALL|SYS_ADMIN)/i.test(text)) out.push({ sev: "alta", t: "Agrega capacidades peligrosas (ALL o SYS_ADMIN)", d: "Equivale casi a modo privilegiado.", f: "Agrega solo la capacidad concreta que necesites.", r: "CIS Docker 5.3" });
  return out;
}

export async function render(ctx) {
  ctx.root.innerHTML = `<div class="pcard"><div id="dz"></div>
    <span class="lbl" style="display:block;font:500 10.5px var(--mono);text-transform:uppercase;letter-spacing:.06em;color:var(--texto-3);margin:16px 0 6px">O pega el contenido</span>
    <textarea class="field code" id="txt" spellcheck="false" aria-label="Contenido del Dockerfile o docker-compose.yml" placeholder="FROM node:20-alpine&#10;USER node&#10;…"></textarea>
    <div class="toolbar" style="margin:0"><button class="btn primary" id="go">Analizar</button><button class="btn" id="ej">Cargar un ejemplo</button></div></div><div id="res"></div>`;
  const $ = s => ctx.root.querySelector(s), res = $("#res");
  const run = (text, name = "Texto pegado") => {
    if (!text.trim()) return;
    const compose = /^\s*services\s*:/m.test(text) || /\.ya?ml$/i.test(name);
    const out = compose ? analyzeCompose(text) : analyzeDockerfile(text);
    res.innerHTML = `<div class="evalcard"><div class="row"><span class="chip blue">${compose ? "docker-compose" : "Dockerfile"}</span><b>${esc(name)}</b><span style="margin-left:auto">${text.split("\n").length} líneas</span></div></div>` + findingsHTML(out, "No se encontraron problemas con las reglas revisadas.", "Problemas detectados");
    const g = out.filter(f => f.sev === "critica" || f.sev === "alta").length;
    ctx.done(out, { title: "Resumen del contenedor", sub: name, kpis: [
      { k: "Problemas", v: out.length, lead: true, s: out.length ? "según CIS Docker Benchmark" : "Ninguno", sTono: out.length ? "" : "ok" },
      { k: "Graves", v: g, tono: g ? "bad" : "", s: "críticos y altos" },
      { k: "Tipo", v: compose ? "Compose" : "Dockerfile" },
      { k: "Líneas", v: text.split("\n").length },
    ] });
    ctx.log("📦", `${compose ? "docker-compose" : "Dockerfile"} analizado (${out.length} hallazgos).`);
  };
  dropzone($("#dz"), { accept: ".yml,.yaml,Dockerfile,*", text: "Suelta aquí tu Dockerfile o docker-compose.yml", sub: "Se revisa con reglas del CIS Docker Benchmark, aquí mismo" }, async f => { const t = await f.text(); $("#txt").value = t; run(t, f.name); });
  $("#go").onclick = () => run($("#txt").value);
  $("#ej").onclick = () => { $("#txt").value = EJEMPLO; run(EJEMPLO, "Dockerfile de ejemplo"); };
}
