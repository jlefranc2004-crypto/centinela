// Análisis de la nube SIN conectarse a ella: archivos de configuración (AWS IAM, CloudFormation, Terraform,
// Kubernetes, Azure ARM/Bicep, Google Cloud, GitHub Actions) y registros exportados desde la consola
// (AWS CloudTrail, inicios de sesión de Microsoft Entra, auditoría de Microsoft 365 y de Google Workspace).
// Funciones puras: no tocan la pantalla ni Internet. Todo se queda en el equipo.
import { leerCSV } from "./datos.js";

const SENSIBLES = { 22: "SSH", 23: "Telnet", 3389: "Escritorio remoto", 1433: "SQL Server", 3306: "MySQL", 5432: "PostgreSQL", 27017: "MongoDB", 6379: "Redis", 9200: "Elasticsearch", 445: "carpetas compartidas (SMB)", 5900: "VNC", 21: "FTP", 11211: "Memcached" };
const PUERTO_TXT = p => SENSIBLES[p] ? `${p} (${SENSIBLES[p]})` : String(p);
const arr = x => x == null ? [] : Array.isArray(x) ? x : [x];
// «1 inicios» -> «1 inicio»: los títulos se arman con la cantidad delante
const SINGULAR = [[/^1 inicios de sesión/, "1 inicio de sesión"], [/^1 inicios (con|marcados)/, (_, w) => `1 inicio ${w === "marcados" ? "marcado" : w}`], [/^1 permisos dados/, "1 permiso dado"],
  [/^1 cambios/, "1 cambio"], [/^1 archivos compartidos/, "1 archivo compartido"], [/^1 alertas/, "1 alerta"], [/^1 documentos de Drive hechos públicos/, "1 documento de Drive hecho público"]];
const singular = t => SINGULAR.reduce((s, [re, r]) => s.replace(re, r), t);
const lineaDe = (texto, i) => texto.slice(0, i).split("\n").length;

// Puertos sensibles dentro de un rango «desde-hasta»
function puertosEn(desde, hasta) {
  const d = +desde, h = +(hasta ?? desde);
  if (isNaN(d)) return [];
  if (d <= 0 && (h >= 65535 || h === -1 || isNaN(h))) return ["todos"];
  return Object.keys(SENSIBLES).map(Number).filter(p => p >= d && p <= h);
}
// Bloque { … } que empieza en i (respeta comillas)
function bloque(t, i) {
  let prof = 0, q = null;
  for (let k = i; k < t.length; k++) {
    const c = t[k];
    if (q) { if (c === "\\") { k++; continue; } if (c === q) q = null; continue; }
    if (c === '"') { q = c; continue; }
    if (c === "{") prof++;
    else if (c === "}") { prof--; if (prof === 0) return t.slice(i, k + 1); }
  }
  return t.slice(i);
}

// ---------- Configuración ----------
export function tipoConfig(nombre, texto) {
  const t = texto.slice(0, 20000);
  if (/\.tf$|\.tf\.json$/i.test(nombre) || /^\s*resource\s+"[\w-]+"\s+"[\w-]+"/m.test(t)) return "terraform";
  if (/\.bicep$/i.test(nombre) || /^\s*resource\s+\w+\s+'Microsoft\./m.test(t)) return "bicep";
  if (/^\s*[\[{]/.test(t)) {
    try {
      const j = JSON.parse(texto);
      if (j.Statement || j.PolicyDocument) return "iam";
      if (j.AWSTemplateFormatVersion || (j.Resources && JSON.stringify(j.Resources).includes('"AWS::'))) return "cloudformation";
      if (String(j.$schema || "").includes("deploymentTemplate") || (Array.isArray(j.resources) && JSON.stringify(j.resources).includes("Microsoft."))) return "arm";
      if (j.bindings) return "gcp-iam";
    } catch { return "desconocido"; }
  }
  if (/AWSTemplateFormatVersion|Type:\s*['"]?AWS::/.test(t)) return "cloudformation";
  if (/^\s*apiVersion:/m.test(t) && /^\s*kind:/m.test(t)) return "kubernetes";
  if (/^\s*on:/m.test(t) && /^\s*jobs:/m.test(t)) return "github";
  return "desconocido";
}

function reglasIAM(doc, h, origen = "política") {
  for (const s of arr(doc.Statement || doc.PolicyDocument?.Statement)) {
    if (s.Effect !== "Allow") continue;
    const acc = arr(s.Action).map(String), rec = arr(s.Resource).map(String), quien = s.Principal;
    const todoRec = rec.includes("*") || (!s.Resource && !s.NotResource);
    if (acc.includes("*") && todoRec) h("critica", "Permiso total sobre toda la cuenta", `Una regla de la ${origen} permite cualquier acción sobre cualquier recurso: quien la tenga es administrador de todo.`, "Da solo las acciones y recursos que se necesitan (mínimo privilegio).", "CIS AWS 1.16");
    else for (const a of acc.filter(a => /^(iam|s3|kms|ec2|sts|lambda|secretsmanager|organizations):\*$/i.test(a))) if (todoRec) h("alta", `Todos los permisos de ${a.split(":")[0].toUpperCase()} sobre cualquier recurso`, `«${a}» con recurso «*» da control total de ese servicio.`, "Limita las acciones y los recursos.", "Mínimo privilegio");
    if (acc.some(a => /^iam:PassRole$/i.test(a)) && todoRec) h("alta", "Puede asignar cualquier rol (iam:PassRole sobre *)", "Permite lanzar servicios con roles más poderosos que el propio: es una forma conocida de escalar privilegios.", "Restringe PassRole a los roles concretos que se usan.", "Escalada de privilegios");
    if (s.NotAction || s.NotResource) h("alta", "Permiso escrito por exclusión (NotAction / NotResource)", "«Todo menos esto» suele dar mucho más de lo que parece, y cualquier servicio nuevo de AWS queda incluido.", "Escribe la lista de acciones permitidas, no las excluidas.", "Mínimo privilegio");
    const publico = quien === "*" || quien?.AWS === "*" || arr(quien?.AWS).includes("*");
    if (publico) {
      if (s.Condition) h("media", "Acceso para cualquiera, con condiciones", "La regla abre el recurso a cualquier persona, aunque con una condición. Revisa que la condición sea realmente restrictiva.", "Prefiere listar las cuentas o servicios concretos.", "Acceso público");
      else h("critica", "Cualquiera en Internet tiene acceso", `La regla da «${acc.slice(0, 3).join(", ")}» a cualquier persona, sin condiciones.`, "Quita «Principal: *» o limita con condiciones (cuenta, organización, IP).", "Acceso público");
    }
  }
}

function reglasTerraform(t, h) {
  const recursos = [...t.matchAll(/resource\s+"([\w-]+)"\s+"([\w-]+)"\s*\{/g)].map(m => ({ tipo: m[1], nombre: m[2], cuerpo: bloque(t, m.index + m[0].length - 1), linea: lineaDe(t, m.index) }));
  for (const r of recursos) {
    const c = r.cuerpo, donde = `${r.tipo}.${r.nombre} (línea ${r.linea})`;
    const v = k => (c.match(new RegExp(`\\b${k}\\s*=\\s*"?([^"\\n]+?)"?\\s*(?:\\n|$)`)) || [])[1];
    // Reglas de entrada abiertas a todo Internet
    const entradas = r.tipo === "aws_security_group" ? [...c.matchAll(/ingress\s*\{/g)].map(m => bloque(c, m.index + m[0].length - 1)) : r.tipo === "aws_security_group_rule" && /type\s*=\s*"ingress"/.test(c) ? [c] : r.tipo === "aws_vpc_security_group_ingress_rule" ? [c] : [];
    for (const e of entradas) {
      if (!/0\.0\.0\.0\/0|::\/0/.test(e)) continue;
      const desde = (e.match(/from_port\s*=\s*(-?\d+)/) || [])[1], hasta = (e.match(/to_port\s*=\s*(-?\d+)/) || [])[1];
      const prot = (e.match(/(?:ip_)?protocol\s*=\s*"?(-?\w+)"?/) || [])[1];
      const ps = prot === "-1" || prot === "all" ? ["todos"] : puertosEn(desde, hasta);
      if (ps.includes("todos")) h("critica", "Todos los puertos abiertos a Internet", `${donde}: la regla deja entrar a cualquiera de Internet a todos los puertos.`, "Abre solo los puertos que el servicio necesita y, si se puede, solo a IPs conocidas.", "CIS AWS 5.2");
      else if (ps.length) h("alta", `Puerto ${ps.map(PUERTO_TXT).join(", ")} abierto a todo Internet`, `${donde}: esos puertos son los más atacados.`, "Permítelos solo desde la IP de tu oficina o usa una VPN o un bastión.", "CIS AWS 5.2");
    }
    if (/aws_s3_bucket(_acl)?$/.test(r.tipo)) { const acl = v("acl"); if (acl === "public-read-write") h("critica", "Bucket S3 que cualquiera puede leer y escribir", `${donde}: acl = "public-read-write".`, "Quita el ACL público y activa el bloqueo de acceso público.", "CIS AWS 2.1.4"); else if (acl === "public-read" || acl === "authenticated-read") h("alta", "Bucket S3 público", `${donde}: acl = "${acl}": todo lo que se suba se puede descargar.`, "Usa acl = \"private\" y comparte con enlaces firmados.", "CIS AWS 2.1.4"); }
    if (r.tipo === "aws_s3_bucket_public_access_block") for (const k of ["block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"]) if (v(k) === "false") h("alta", `Bloqueo de acceso público desactivado (${k})`, `${donde}: con esto un bucket se puede volver público por error.`, `Pon ${k} = true.`, "CIS AWS 2.1.4");
    if (/aws_(db_instance|rds_cluster)$/.test(r.tipo)) {
      if (v("publicly_accessible") === "true") h("alta", "Base de datos accesible desde Internet", `${donde}: publicly_accessible = true.`, "Ponla en una subred privada y quita el acceso público.", "CIS AWS 2.3.3");
      if (v("storage_encrypted") === "false") h("media", "Base de datos sin cifrar", `${donde}: storage_encrypted = false.`, "Activa storage_encrypted (hay que recrear la base).", "CIS AWS 2.3.1");
      if (v("backup_retention_period") === "0") h("media", "Base de datos sin copias automáticas", `${donde}: backup_retention_period = 0.`, "Guarda al menos 7 días de copias.", "Copias de seguridad");
      if (v("deletion_protection") === "false") h("baja", "Base de datos sin protección contra borrado", `${donde}.`, "Activa deletion_protection.", "Buenas prácticas");
    }
    if (/aws_(instance|launch_template)$/.test(r.tipo) && /http_tokens\s*=\s*"optional"/.test(c)) h("media", "Servidor con metadatos sin protección (IMDSv1)", `${donde}: http_tokens = "optional". Un fallo en la web del servidor puede robar sus credenciales de AWS.`, "Pon http_tokens = \"required\" (IMDSv2).", "CIS AWS 5.6");
    if (/aws_iam_(policy|role_policy|user_policy|group_policy)$/.test(r.tipo) && /"?Action"?\s*[:=]\s*\[?\s*"\*"/.test(c) && /"?Resource"?\s*[:=]\s*\[?\s*"\*"/.test(c)) h("critica", "Política con permiso total", `${donde}: Action "*" sobre Resource "*".`, "Da solo los permisos necesarios.", "CIS AWS 1.16");
    if (r.tipo === "azurerm_storage_account") {
      if (v("allow_nested_items_to_be_public") === "true" || v("allow_blob_public_access") === "true") h("alta", "Almacenamiento de Azure con acceso público", `${donde}.`, "Pon allow_nested_items_to_be_public = false.", "CIS Azure 3.7");
      if (v("https_traffic_only_enabled") === "false" || v("enable_https_traffic_only") === "false") h("alta", "Almacenamiento de Azure sin HTTPS obligatorio", `${donde}.`, "Exige HTTPS.", "CIS Azure 3.1");
      if (/TLS1_[01]/.test(v("min_tls_version") || "")) h("media", "Versión de TLS antigua", `${donde}: min_tls_version = ${v("min_tls_version")}.`, "Usa TLS1_2 como mínimo.", "CIS Azure 3.15");
    }
    if (r.tipo === "azurerm_network_security_rule" || r.tipo === "azurerm_network_security_group") {
      const reglas = r.tipo === "azurerm_network_security_group" ? [...c.matchAll(/security_rule\s*\{/g)].map(m => bloque(c, m.index + m[0].length - 1)) : [c];
      for (const e of reglas) {
        if (!/direction\s*=\s*"Inbound"/i.test(e) || !/access\s*=\s*"Allow"/i.test(e) || !/source_address_prefix\s*=\s*"(\*|Internet|0\.0\.0\.0\/0)"/i.test(e)) continue;
        const pr = (e.match(/destination_port_range\s*=\s*"([^"]+)"/) || [])[1] || "";
        const ps = pr === "*" ? ["todos"] : pr.split(/[,\s]+/).flatMap(x => { const [a, b] = x.split("-"); return puertosEn(a, b ?? a); });
        if (ps.includes("todos")) h("critica", "Todos los puertos abiertos a Internet (Azure)", `${donde}.`, "Abre solo lo necesario.", "CIS Azure 6.1");
        else if (ps.length) h("alta", `Puerto ${ps.map(PUERTO_TXT).join(", ")} abierto a Internet (Azure)`, `${donde}.`, "Permítelo solo desde IPs conocidas o con Azure Bastion.", "CIS Azure 6.1");
      }
    }
    if (/google_(storage_bucket|project|storage_bucket)_iam_(member|binding|policy)$/.test(r.tipo) && /allUsers/.test(c)) h("critica", "Recurso de Google Cloud público para cualquiera", `${donde}: «allUsers».`, "Quita allUsers y da acceso a cuentas concretas.", "CIS GCP 5.1");
    if (/google_(storage_bucket|project)_iam_(member|binding)$/.test(r.tipo) && /allAuthenticatedUsers/.test(c)) h("alta", "Acceso para cualquier cuenta de Google", `${donde}: «allAuthenticatedUsers» incluye a cualquier persona con Gmail.`, "Da acceso a cuentas concretas.", "CIS GCP 5.1");
    if (r.tipo === "google_compute_firewall" && /source_ranges\s*=\s*\[[^\]]*"0\.0\.0\.0\/0"/.test(c)) {
      const ps = [...c.matchAll(/ports\s*=\s*\[([^\]]*)\]/g)].flatMap(m => m[1].match(/\d+(?:-\d+)?/g) || []).flatMap(x => { const [a, b] = x.split("-"); return puertosEn(a, b ?? a); });
      if (ps.length) h("alta", `Puerto ${ps.map(PUERTO_TXT).join(", ")} abierto a Internet (Google Cloud)`, `${donde}.`, "Limita source_ranges a IPs conocidas o usa IAP.", "CIS GCP 3.6");
    }
  }
  // Claves escritas dentro del código
  for (const m of t.matchAll(/^\s*(\w*(?:password|secret|access_key|secret_key|token|api_key)\w*)\s*=\s*"([^"$\n]{4,})"/gim)) if (!/^(var\.|local\.|data\.|module\.)/.test(m[2])) h("critica", `Contraseña o clave escrita en el código (${m[1]})`, `Línea ${lineaDe(t, m.index)}: cualquiera con acceso al repositorio la puede leer.`, "Pásala como variable sensible o léela de un gestor de secretos (Secrets Manager, Key Vault).", "Secretos en el código");
  for (const m of t.matchAll(/AKIA[0-9A-Z]{16}/g)) h("critica", "Clave de acceso de AWS en el código", `Línea ${lineaDe(t, m.index)}.`, "Revócala en IAM ya y usa roles o variables de entorno.", "Secretos en el código");
}

function reglasYAML(t, tipo, h) {
  const L = (re, sev, titulo, d, f, ref) => { const m = t.match(re); if (m) h(sev, titulo, `${d} (línea ${lineaDe(t, m.index)})`, f, ref); };
  if (tipo === "kubernetes") {
    L(/^\s*privileged:\s*true/m, "alta", "Contenedor privilegiado", "Un contenedor privilegiado tiene acceso total al servidor: si lo hackean, toman el servidor entero.", "Quita privileged: true y da solo las capacidades necesarias.", "CIS Kubernetes 5.2.1");
    L(/^\s*host(Network|PID|IPC):\s*true/m, "alta", "Contenedor que comparte la red o los procesos del servidor", "Con hostNetwork, hostPID o hostIPC el contenedor ve y toca lo del servidor.", "Quítalo salvo que sea imprescindible.", "CIS Kubernetes 5.2.2");
    L(/^\s*allowPrivilegeEscalation:\s*true/m, "media", "Permite escalar privilegios dentro del contenedor", "Un proceso del contenedor puede ganar más permisos.", "Pon allowPrivilegeEscalation: false.", "CIS Kubernetes 5.2.5");
    L(/^\s*runAsUser:\s*0\b/m, "media", "Contenedor que corre como root", "Si el programa tiene un fallo, el atacante es root dentro del contenedor.", "Usa runAsNonRoot: true y un usuario sin privilegios.", "CIS Kubernetes 5.2.6");
    L(/add:\s*\[?[^\]\n]*\b(SYS_ADMIN|NET_ADMIN|ALL)\b/m, "alta", "Capacidades de Linux peligrosas", "SYS_ADMIN, NET_ADMIN o ALL dan poderes casi de root sobre el servidor.", "Quita esas capacidades.", "CIS Kubernetes 5.2.8");
    L(/hostPath:\s*\n\s*path:\s*["']?(\/|\/var\/run\/docker\.sock|\/etc|\/root)["']?\s*$/m, "critica", "El contenedor monta carpetas críticas del servidor", "Montar / o el socket de Docker equivale a dar control total del servidor.", "No montes rutas del servidor; usa volúmenes.", "CIS Kubernetes 5.2.12");
    L(/^\s*image:\s*["']?[^\s"':]+(:latest)?["']?\s*$/m, "baja", "Imagen sin versión fija (latest)", "Con «latest» no sabes qué versión corre ni puedes volver atrás.", "Fija la versión (o el hash) de la imagen.", "Buenas prácticas");
    L(/kind:\s*ClusterRoleBinding[\s\S]{0,400}?name:\s*cluster-admin/m, "alta", "Se da el rol cluster-admin", "Quien tenga ese rol controla todo el clúster.", "Usa roles con los permisos justos.", "CIS Kubernetes 5.1.1");
    for (const m of t.matchAll(/-\s*name:\s*["']?(\w*(PASSWORD|SECRET|TOKEN|API_KEY)\w*)["']?\s*\n\s*value:\s*["']?([^\s"']{3,})/gi)) h("alta", `Secreto escrito en el manifiesto (${m[1]})`, `Línea ${lineaDe(t, m.index)}: se ve en texto plano para cualquiera con acceso.`, "Usa un Secret de Kubernetes (valueFrom.secretKeyRef) o un gestor de secretos.", "CIS Kubernetes 5.4.1");
    if (/kind:\s*(Deployment|Pod|StatefulSet|DaemonSet|Job|CronJob)/.test(t) && !/runAsNonRoot:\s*true/.test(t)) h("baja", "No se exige usuario sin privilegios", "Ningún contenedor declara runAsNonRoot: true.", "Agrega securityContext con runAsNonRoot: true.", "CIS Kubernetes 5.2.6");
  }
  if (tipo === "cloudformation") {
    for (const m of t.matchAll(/CidrIp:\s*["']?0\.0\.0\.0\/0["']?[\s\S]{0,160}?FromPort:\s*["']?(-?\d+)["']?[\s\S]{0,80}?ToPort:\s*["']?(-?\d+)/g)) { const ps = puertosEn(m[1], m[2]); if (ps.length) h(ps.includes("todos") ? "critica" : "alta", ps.includes("todos") ? "Todos los puertos abiertos a Internet" : `Puerto ${ps.map(PUERTO_TXT).join(", ")} abierto a todo Internet`, `Línea ${lineaDe(t, m.index)}.`, "Permítelo solo desde IPs conocidas.", "CIS AWS 5.2"); }
    for (const m of t.matchAll(/FromPort:\s*["']?(-?\d+)["']?[\s\S]{0,80}?ToPort:\s*["']?(-?\d+)["']?[\s\S]{0,120}?CidrIp:\s*["']?0\.0\.0\.0\/0/g)) { const ps = puertosEn(m[1], m[2]); if (ps.length) h(ps.includes("todos") ? "critica" : "alta", ps.includes("todos") ? "Todos los puertos abiertos a Internet" : `Puerto ${ps.map(PUERTO_TXT).join(", ")} abierto a todo Internet`, `Línea ${lineaDe(t, m.index)}.`, "Permítelo solo desde IPs conocidas.", "CIS AWS 5.2"); }
    L(/AccessControl:\s*["']?PublicReadWrite/, "critica", "Bucket S3 que cualquiera puede leer y escribir", "AccessControl: PublicReadWrite.", "Usa Private.", "CIS AWS 2.1.4");
    L(/AccessControl:\s*["']?PublicRead\b/, "alta", "Bucket S3 público", "AccessControl: PublicRead.", "Usa Private.", "CIS AWS 2.1.4");
    L(/PubliclyAccessible:\s*["']?true/i, "alta", "Base de datos accesible desde Internet", "PubliclyAccessible: true.", "Ponla en una subred privada.", "CIS AWS 2.3.3");
    L(/StorageEncrypted:\s*["']?false/i, "media", "Base de datos sin cifrar", "StorageEncrypted: false.", "Activa el cifrado.", "CIS AWS 2.3.1");
    L(/(MasterUserPassword|Password):\s*["']?(?!\{\{|!Ref|!Sub|!GetAtt|\$\{)[^\s"'!{][^\s"']{3,}/, "critica", "Contraseña escrita en la plantilla", "La contraseña está en texto plano.", "Usa {{resolve:secretsmanager:…}} o un parámetro NoEcho.", "Secretos en el código");
    L(/Principal:\s*["']?\*["']?\s*$|AWS:\s*["']?\*["']?\s*$/m, "critica", "Cualquiera en Internet tiene acceso", "Una política usa Principal: \"*\".", "Limita a cuentas o servicios concretos.", "Acceso público");
  }
  if (tipo === "github") {
    if (/pull_request_target/.test(t) && /ref:\s*\$\{\{\s*github\.event\.pull_request\.head\.(sha|ref)/.test(t)) h("alta", "Ejecuta código de desconocidos con acceso a los secretos", "El flujo usa pull_request_target y descarga el código del pull request: un extraño puede robar los secretos del repositorio.", "Usa pull_request (sin secretos) o no hagas checkout del código del PR.", "GitHub Security Lab");
    for (const m of t.matchAll(/\$\{\{\s*github\.(event\.(issue\.title|issue\.body|pull_request\.title|pull_request\.body|comment\.body|review\.body|head_commit\.message)|head_ref)\s*\}\}/g)) { h("alta", "Inyección de comandos en el flujo de GitHub", `Línea ${lineaDe(t, m.index)}: «${m[0]}» lo escribe cualquiera; si va dentro de un run:, puede ejecutar comandos.`, "Pásalo por una variable de entorno (env:) y úsala entre comillas.", "GitHub Security Lab"); break; }
    L(/permissions:\s*write-all/, "media", "El flujo tiene todos los permisos de escritura", "permissions: write-all.", "Da solo los permisos que necesita (contents: read, etc.).", "Mínimo privilegio");
    L(/echo\s+["']?\$\{\{\s*secrets\./, "alta", "Un secreto se imprime en el registro", "Imprimir secretos los puede dejar a la vista.", "No los imprimas.", "Secretos");
    L(/curl[^\n|]*\|\s*(ba)?sh/, "media", "Descarga y ejecuta un script de Internet", "curl … | sh ejecuta lo que haya en ese sitio en ese momento.", "Descarga, verifica el hash y luego ejecuta.", "Cadena de suministro");
    const terceros = [...t.matchAll(/uses:\s*([\w.-]+\/[\w.\/-]+)@([\w.-]+)/g)].filter(m => !/^(actions|github)\//.test(m[1]) && !/^[0-9a-f]{40}$/.test(m[2]));
    if (terceros.length) h("baja", `${terceros.length} ${terceros.length === 1 ? "acción de terceros sin fijar" : "acciones de terceros sin fijar"}`, `Por ejemplo ${terceros[0][1]}@${terceros[0][2]}: si su autor (o un atacante) cambia esa versión, tu flujo ejecuta el código nuevo.`, "Fija las acciones de terceros al hash completo del commit.", "Cadena de suministro");
  }
}

function reglasARM(texto, h) {
  let j; try { j = JSON.parse(texto); } catch { return; }
  const recursos = [];
  const recorrer = rs => { for (const r of arr(rs)) { recursos.push(r); recorrer(r.resources); } };
  recorrer(j.resources);
  for (const r of recursos) {
    const tipo = String(r.type || ""), p = r.properties || {}, donde = `${tipo} «${r.name}»`;
    if (/storageAccounts$/i.test(tipo)) {
      if (p.allowBlobPublicAccess === true) h("alta", "Almacenamiento con acceso público", donde, "Pon allowBlobPublicAccess en false.", "CIS Azure 3.7");
      if (p.supportsHttpsTrafficOnly === false) h("alta", "Almacenamiento sin HTTPS obligatorio", donde, "Pon supportsHttpsTrafficOnly en true.", "CIS Azure 3.1");
      if (/TLS1_[01]/.test(p.minimumTlsVersion || "")) h("media", "Versión de TLS antigua", `${donde}: ${p.minimumTlsVersion}.`, "Usa TLS1_2.", "CIS Azure 3.15");
      if (p.networkAcls?.defaultAction === "Allow") h("media", "Almacenamiento abierto a todas las redes", donde, "Pon networkAcls.defaultAction en Deny y permite solo tus redes.", "CIS Azure 3.8");
    }
    if (/Microsoft\.Sql\/servers$/i.test(tipo) && p.publicNetworkAccess === "Enabled") h("media", "Servidor SQL de Azure accesible desde Internet", donde, "Desactiva publicNetworkAccess y usa un punto de conexión privado.", "CIS Azure 4.1");
    if (/firewallRules$/i.test(tipo) && p.startIpAddress === "0.0.0.0" && p.endIpAddress === "255.255.255.255") h("critica", "La base de datos deja entrar a todo Internet", `${donde}: la regla va de 0.0.0.0 a 255.255.255.255.`, "Borra esa regla y permite solo las IPs necesarias.", "CIS Azure 4.1.2");
    if (/networkSecurityGroups(\/securityRules)?$/i.test(tipo)) {
      for (const sr of [...arr(p.securityRules), ...(/securityRules$/i.test(tipo) ? [{ properties: p }] : [])]) {
        const q = sr.properties || {};
        if (q.access !== "Allow" || q.direction !== "Inbound" || !["*", "Internet", "0.0.0.0/0"].includes(q.sourceAddressPrefix)) continue;
        const rangos = [q.destinationPortRange, ...arr(q.destinationPortRanges)].filter(Boolean).map(String);
        const ps = rangos.includes("*") ? ["todos"] : rangos.flatMap(x => { const [a, b] = x.split("-"); return puertosEn(a, b ?? a); });
        if (ps.includes("todos")) h("critica", "Todos los puertos abiertos a Internet (Azure)", `${donde} · regla «${sr.name || ""}».`, "Abre solo lo necesario.", "CIS Azure 6.1");
        else if (ps.length) h("alta", `Puerto ${ps.map(PUERTO_TXT).join(", ")} abierto a Internet (Azure)`, `${donde} · regla «${sr.name || ""}».`, "Permítelo solo desde IPs conocidas o con Azure Bastion.", "CIS Azure 6.1");
      }
    }
    if (/Microsoft\.KeyVault\/vaults$/i.test(tipo) && p.enableSoftDelete === false) h("media", "Key Vault sin recuperación de borrados", donde, "Activa enableSoftDelete y purge protection.", "CIS Azure 8.5");
    for (const k of ["adminPassword", "administratorLoginPassword", "password"]) if (typeof p[k] === "string" && !p[k].startsWith("[")) h("critica", `Contraseña escrita en la plantilla (${k})`, donde, "Usa un parámetro securestring o una referencia a Key Vault.", "Secretos en el código");
    if (typeof p.osProfile?.adminPassword === "string" && !p.osProfile.adminPassword.startsWith("[")) h("critica", "Contraseña del servidor escrita en la plantilla", donde, "Usa un parámetro securestring o Key Vault.", "Secretos en el código");
  }
}

function reglasBicep(t, h) {
  const L = (re, sev, titulo, d, f, ref) => { const m = t.match(re); if (m) h(sev, titulo, `${d} (línea ${lineaDe(t, m.index)})`, f, ref); };
  L(/allowBlobPublicAccess:\s*true/, "alta", "Almacenamiento con acceso público", "allowBlobPublicAccess: true.", "Pon false.", "CIS Azure 3.7");
  L(/supportsHttpsTrafficOnly:\s*false/, "alta", "Almacenamiento sin HTTPS obligatorio", "supportsHttpsTrafficOnly: false.", "Pon true.", "CIS Azure 3.1");
  L(/minimumTlsVersion:\s*'TLS1_[01]'/, "media", "Versión de TLS antigua", "minimumTlsVersion antiguo.", "Usa TLS1_2.", "CIS Azure 3.15");
  L(/startIpAddress:\s*'0\.0\.0\.0'[\s\S]{0,80}endIpAddress:\s*'255\.255\.255\.255'/, "critica", "La base de datos deja entrar a todo Internet", "Regla de 0.0.0.0 a 255.255.255.255.", "Bórrala.", "CIS Azure 4.1.2");
  L(/(adminPassword|administratorLoginPassword):\s*'[^']{3,}'/, "critica", "Contraseña escrita en la plantilla", "Contraseña en texto plano.", "Usa @secure() param o Key Vault.", "Secretos en el código");
}

export function analizarConfig(nombre, texto) {
  const tipo = tipoConfig(nombre, texto), hallazgos = [];
  const vistos = new Set();
  const h = (sev, t, d, f, r) => { const k = t + "|" + d; if (!vistos.has(k)) { vistos.add(k); hallazgos.push({ sev, t, d, f, r }); } };
  if (tipo === "iam") { try { const j = JSON.parse(texto); reglasIAM(j.PolicyDocument || j, h); } catch { } }
  else if (tipo === "gcp-iam") { try { for (const b of arr(JSON.parse(texto).bindings)) { const m = arr(b.members); if (m.includes("allUsers")) h("critica", `Rol ${b.role} para cualquiera en Internet`, "La política da ese rol a «allUsers».", "Quita allUsers.", "CIS GCP 5.1"); if (m.includes("allAuthenticatedUsers")) h("alta", `Rol ${b.role} para cualquier cuenta de Google`, "«allAuthenticatedUsers» incluye a cualquier persona con Gmail.", "Da acceso a cuentas concretas.", "CIS GCP 5.1"); if (/roles\/(owner|editor)$/.test(b.role) && m.some(x => /^(user|serviceAccount):/.test(x))) h("media", `Rol amplio (${b.role})`, `Asignado a ${m.slice(0, 3).join(", ")}.`, "Usa roles predefinidos más limitados.", "CIS GCP 1.5"); } } catch { } }
  else if (tipo === "terraform") reglasTerraform(texto, h);
  else if (tipo === "arm") reglasARM(texto, h);
  else if (tipo === "bicep") reglasBicep(texto, h);
  else if (tipo === "cloudformation") {
    reglasYAML(texto, "cloudformation", h);
    try { const j = JSON.parse(texto); for (const r of Object.values(j.Resources || {})) { const pd = r.Properties?.PolicyDocument; if (pd) reglasIAM(pd, h, `política del recurso ${r.Type}`); } } catch { }
  }
  else if (tipo === "kubernetes" || tipo === "github") reglasYAML(texto, tipo, h);
  const PESO = { critica: 60, alta: 25, media: 10, baja: 2 }, puntaje = Math.min(100, hallazgos.reduce((a, x) => a + PESO[x.sev], 0));
  return { tipo, hallazgos, puntaje, veredicto: puntaje >= 60 ? "peligroso" : puntaje >= 25 ? "sospechoso" : "limpio" };
}
export const NOMBRE_CONFIG = { iam: "Política de AWS IAM", cloudformation: "Plantilla de AWS CloudFormation", terraform: "Terraform", kubernetes: "Kubernetes", github: "GitHub Actions", arm: "Plantilla de Azure (ARM)", bicep: "Azure Bicep", "gcp-iam": "Política de Google Cloud", desconocido: "Formato no reconocido" };

// ---------- Registros exportados ----------
function filasDe(nombre, texto) {
  const s = texto.trim();
  if (s.startsWith("{") || s.startsWith("[")) {
    try { const j = JSON.parse(s); return arr(j.Records || j.value || j.items || j); }
    catch { return s.split(/\r?\n/).filter(l => l.trim().startsWith("{")).map(l => { try { return JSON.parse(l); } catch { return null; } }).filter(Boolean); }
  }
  const t = leerCSV(texto, nombre)[0];
  if (!t) return [];
  return t.filas.map(f => Object.fromEntries(t.columnas.map((c, i) => [c, f[i]])));
}
// Busca una columna por varios nombres posibles (las exportaciones cambian de idioma y versión)
const campo = (o, ...nombres) => { for (const n of nombres) { const k = Object.keys(o).find(k => k.toLowerCase().replace(/[\s_()-]/g, "") === n.toLowerCase().replace(/[\s_()-]/g, "")); if (k && o[k] != null && o[k] !== "") return o[k]; } return ""; };

export function tipoRegistro(filas) {
  const o = filas[0] || {};
  if (o.eventSource && o.eventName) return "cloudtrail";
  const ks = Object.keys(o).map(k => k.toLowerCase());
  if (ks.some(k => k.includes("auditdata")) && ks.some(k => k.startsWith("operation"))) return "m365";
  if (o.userPrincipalName !== undefined || ks.some(k => /^(user principal name|username|usuario)$/.test(k)) && ks.some(k => /status|estado/.test(k)) || (o.status && o.createdDateTime)) return "entra";
  if (ks.some(k => /event name|nombre del evento/.test(k)) && ks.some(k => /actor/.test(k))) return "google";
  return "desconocido";
}
export const NOMBRE_REGISTRO = { cloudtrail: "AWS CloudTrail", entra: "Inicios de sesión de Microsoft Entra", m365: "Auditoría de Microsoft 365", google: "Auditoría de Google Workspace", desconocido: "Formato no reconocido" };

function reglasCloudTrail(ev, h) {
  const quien = e => e.userIdentity?.type === "Root" ? "la cuenta raíz" : (e.userIdentity?.arn || e.userIdentity?.userName || e.userIdentity?.principalId || "desconocido").split("/").pop();
  const por = (lista, f) => lista.reduce((m, e) => { const k = f(e); (m[k] ||= []).push(e); return m; }, {});
  const raiz = ev.filter(e => e.userIdentity?.type === "Root");
  if (raiz.some(e => e.eventName === "ConsoleLogin")) h("critica", "Se inició sesión con la cuenta raíz", `${raiz.filter(e => e.eventName === "ConsoleLogin").length} inicios de sesión con la cuenta raíz de AWS (la que puede todo, incluso cerrar la cuenta).`, "Usa usuarios con permisos limitados, pon MFA a la raíz y guárdala solo para emergencias.", "CIS AWS 1.7");
  else if (raiz.length) h("alta", "La cuenta raíz se usó para hacer cambios", `${raiz.length} acciones hechas con la cuenta raíz.`, "No uses la cuenta raíz en el día a día.", "CIS AWS 1.7");
  const logins = ev.filter(e => e.eventName === "ConsoleLogin");
  const sinMfa = logins.filter(e => e.responseElements?.ConsoleLogin === "Success" && e.additionalEventData?.MFAUsed === "No");
  if (sinMfa.length) h("alta", `${sinMfa.length} inicios de sesión sin MFA`, `Usuarios: ${[...new Set(sinMfa.map(quien))].slice(0, 5).join(", ")}.`, "Exige MFA para todos los usuarios con acceso a la consola.", "CIS AWS 1.10");
  const fallos = logins.filter(e => e.responseElements?.ConsoleLogin === "Failure" || /Failed authentication/i.test(e.errorMessage || ""));
  for (const [ip, l] of Object.entries(por(fallos, e => e.sourceIPAddress))) if (l.length >= 5) {
    const ok = logins.some(e => e.sourceIPAddress === ip && e.responseElements?.ConsoleLogin === "Success");
    h(ok ? "critica" : "alta", ok ? `Contraseña adivinada desde ${ip}` : `Fuerza bruta contra la consola desde ${ip}`, `${l.length} intentos fallidos${ok ? " y después un inicio de sesión correcto" : ""}.`, ok ? "Cambia la contraseña de esa cuenta, revisa qué hizo y activa MFA." : "Activa MFA y revisa si esa IP es conocida.", "MITRE T1110");
  }
  const APAGAR = ["StopLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors", "DeleteFlowLogs", "DeleteDetector", "UpdateDetector", "DisableSecurityHub", "StopConfigurationRecorder", "DeleteConfigurationRecorder", "DeleteConfigRule", "DisableEbsEncryptionByDefault"];
  for (const e of ev.filter(e => APAGAR.includes(e.eventName) && !e.errorCode)) h("critica", `Alguien apagó la vigilancia (${e.eventName})`, `${quien(e)} desde ${e.sourceIPAddress} el ${String(e.eventTime).slice(0, 16).replace("T", " ")}. Es lo primero que hace un atacante para no dejar rastro.`, "Vuelve a activarlo y averigua por qué se hizo.", "MITRE T1562.008");
  const PERMISOS = ["CreateUser", "CreateLoginProfile", "UpdateLoginProfile", "CreateAccessKey", "AttachUserPolicy", "AttachRolePolicy", "AttachGroupPolicy", "PutUserPolicy", "PutRolePolicy", "PutGroupPolicy", "AddUserToGroup", "UpdateAssumeRolePolicy", "CreatePolicyVersion", "SetDefaultPolicyVersion"];
  const cambios = ev.filter(e => PERMISOS.includes(e.eventName) && !e.errorCode);
  const admin = cambios.filter(e => /AdministratorAccess|"\*"/.test(JSON.stringify(e.requestParameters || {})));
  if (admin.length) h("critica", "Alguien se dio permisos de administrador", `${admin.length} cambios que asignan AdministratorAccess o permisos «*» (por ${[...new Set(admin.map(quien))].join(", ")}).`, "Revisa si fue autorizado; si no, quita el permiso y las llaves creadas.", "MITRE T1098");
  if (cambios.length) h("alta", `${cambios.length} cambios de usuarios y permisos`, Object.entries(por(cambios, e => e.eventName)).map(([k, l]) => `${k} ×${l.length}`).join(", ") + ".", "Confirma que cada cambio fue autorizado. Crear usuarios o llaves es como un atacante se queda en la cuenta.", "MITRE T1098");
  const abrir = ev.filter(e => e.eventName === "AuthorizeSecurityGroupIngress" && /0\.0\.0\.0\/0|::\/0/.test(JSON.stringify(e.requestParameters || {})));
  if (abrir.length) h("alta", "Se abrieron puertos a todo Internet", `${abrir.length} reglas nuevas con 0.0.0.0/0.`, "Revisa esas reglas y cierra lo que no deba estar abierto.", "CIS AWS 5.2");
  const publicos = ev.filter(e => ["PutBucketAcl", "PutBucketPolicy", "DeletePublicAccessBlock", "DeleteBucketPublicAccessBlock", "PutBucketWebsite"].includes(e.eventName) && !e.errorCode);
  if (publicos.length) h("alta", "Cambios que pueden volver público un bucket", `${publicos.length} cambios (${[...new Set(publicos.map(e => e.requestParameters?.bucketName).filter(Boolean))].slice(0, 4).join(", ")}).`, "Revisa el acceso de esos buckets y activa el bloqueo de acceso público de la cuenta.", "CIS AWS 2.1.4");
  const llaves = ev.filter(e => ["ScheduleKeyDeletion", "DisableKey"].includes(e.eventName));
  if (llaves.length) h("alta", "Se programó borrar o desactivar llaves de cifrado", `${llaves.length} acciones sobre KMS: sin la llave, los datos cifrados se pierden para siempre.`, "Cancela el borrado (CancelKeyDeletion) si no fue intencional.", "MITRE T1485");
  const gpu = ev.filter(e => e.eventName === "RunInstances" && /"(p\d|g\d|x\d|inf\d)[\w.]*"/.test(JSON.stringify(e.requestParameters || {})));
  if (gpu.length) h("alta", "Se crearon servidores con tarjeta gráfica", `${gpu.length} servidores de tipo GPU: es lo que se usa para minar criptomonedas con cuentas robadas.`, "Confirma que alguien de la empresa los pidió; si no, apágalos y revisa las llaves.", "MITRE T1496");
  for (const [p, l] of Object.entries(por(ev.filter(e => /AccessDenied|UnauthorizedOperation|Unauthorized/i.test(e.errorCode || "")), quien))) if (l.length >= 20) h("media", `${p} recibió ${l.length} accesos denegados`, "Alguien prueba qué puede hacer con esas credenciales (reconocimiento).", "Revisa si esas credenciales se filtraron.", "MITRE T1580");
  for (const [p, l] of Object.entries(por(ev.filter(e => e.eventName === "GetSecretValue"), quien))) if (l.length >= 20) h("media", `${p} leyó ${l.length} secretos`, "Leer muchos secretos seguidos es poco común.", "Confirma que es un programa conocido.", "MITRE T1555");
  const regiones = new Set(ev.map(e => e.awsRegion).filter(Boolean));
  if (regiones.size > 5) h("baja", `Actividad en ${regiones.size} regiones`, [...regiones].join(", ") + ".", "Si tu empresa usa una o dos regiones, bloquea las demás con una SCP.", "Buenas prácticas");
}

function esFalloEntra(o) {
  const cod = String(campo(o, "errorCode", "Sign-in error code", "Código de error de inicio de sesión") || o.status?.errorCode || "");
  const est = String(campo(o, "Status", "Estado") || "");
  if (cod && cod !== "0") return ["50126", "50053", "50055", "50056", "50057", "50034", "50064", "50144"].includes(cod);
  return /^(failure|error|errores?|fallo)/i.test(est);
}
const exitoEntra = o => { const cod = String(campo(o, "errorCode", "Sign-in error code") || o.status?.errorCode || ""); const est = String(campo(o, "Status", "Estado") || ""); return cod === "0" || /^(success|correcto|éxito|exito)/i.test(est); };

function reglasEntra(ev, h) {
  const usuario = o => String(campo(o, "userPrincipalName", "Username", "User principal name", "Nombre de usuario", "User") || "?").toLowerCase();
  const ip = o => String(campo(o, "ipAddress", "IP address", "Dirección IP") || "?");
  const fecha = o => new Date(campo(o, "createdDateTime", "Date (UTC)", "Date", "Fecha (UTC)", "Fecha") || 0);
  const pais = o => String(o.location?.countryOrRegion || campo(o, "Location", "Ubicación") || "").split(",").pop().trim();
  const app = o => String(o.clientAppUsed || campo(o, "Client app", "Aplicación cliente") || "");
  const fallos = ev.filter(esFalloEntra);
  const porIp = {}; for (const o of fallos) (porIp[ip(o)] ||= new Set()).add(usuario(o));
  for (const [i, us] of Object.entries(porIp)) if (us.size >= 5) h("alta", `Rociado de contraseñas desde ${i}`, `Probó contraseñas contra ${us.size} cuentas distintas: es el ataque típico contra Microsoft 365.`, "Bloquea esa IP con acceso condicional y exige MFA a todos.", "MITRE T1110.003");
  const porUsuario = {}; for (const o of fallos) (porUsuario[usuario(o)] ||= []).push(o);
  for (const [u, l] of Object.entries(porUsuario)) if (l.length >= 10) {
    const despues = ev.some(o => usuario(o) === u && exitoEntra(o) && fecha(o) > fecha(l[0]));
    h(despues ? "critica" : "alta", despues ? `Entraron a la cuenta ${u} después de muchos intentos` : `Fuerza bruta contra ${u}`, `${l.length} contraseñas fallidas${despues ? " y luego un inicio correcto" : ""}.`, despues ? "Cambia la contraseña, cierra sus sesiones y revisa sus reglas de correo." : "Confirma que tiene MFA.", "MITRE T1110");
  }
  const viejos = ev.filter(o => exitoEntra(o) && /imap|pop|smtp|activesync|other clients|otros clientes|exchange web services|mapi|autodiscover/i.test(app(o)));
  if (viejos.length) h("alta", `${viejos.length} inicios con protocolos antiguos`, `Aplicaciones: ${[...new Set(viejos.map(app))].join(", ")}. Estos protocolos no piden MFA: con la contraseña sola alcanza.`, "Bloquea la autenticación heredada con acceso condicional.", "CIS Microsoft 365 5.2.3");
  const unFactor = ev.filter(o => exitoEntra(o) && /singlefactor|un solo factor|single-factor/i.test(String(o.authenticationRequirement || campo(o, "Authentication requirement", "Requisito de autenticación") || "")));
  if (unFactor.length) h("media", `${unFactor.length} inicios de sesión sin MFA`, `Usuarios: ${[...new Set(unFactor.map(usuario))].slice(0, 5).join(", ")}.`, "Exige MFA a todos los usuarios.", "CIS Microsoft 365 5.2.2");
  // «Viaje imposible»: el mismo usuario desde dos países en menos de 2 horas
  const exitos = ev.filter(exitoEntra).sort((a, b) => fecha(a) - fecha(b)), ultimo = {};
  for (const o of exitos) { const u = usuario(o), p = pais(o); if (!p) continue; const a = ultimo[u]; if (a && a.p !== p && fecha(o) - a.f < 2 * 3600e3) { h("alta", `Viaje imposible: ${u}`, `Entró desde ${a.p} y desde ${p} con menos de 2 horas de diferencia.`, "Si no usa VPN, es probable que alguien más tenga su contraseña: cámbiala y cierra sus sesiones.", "Impossible travel"); delete ultimo[u]; continue; } ultimo[u] = { p, f: fecha(o) }; }
  const riesgo = ev.filter(o => /high|alto/i.test(String(o.riskLevelDuringSignIn || o.riskLevelAggregated || campo(o, "Risk level", "Nivel de riesgo") || "")));
  if (riesgo.length) h("alta", `${riesgo.length} inicios marcados de riesgo alto por Microsoft`, `Usuarios: ${[...new Set(riesgo.map(usuario))].slice(0, 5).join(", ")}.`, "Revísalos en «Usuarios de riesgo» y cambia sus contraseñas.", "Microsoft Entra ID Protection");
}

function reglasM365(ev, h) {
  const op = o => String(campo(o, "Operation", "Operations", "Operaciones") || "");
  const datos = o => { try { return JSON.parse(campo(o, "AuditData", "Datos de auditoría") || "{}"); } catch { return {}; } };
  const usuario = o => String(campo(o, "UserId", "UserIds", "Usuario", "Users") || datos(o).UserId || "?");
  const porUsuario = (lista) => lista.reduce((m, o) => ((m[usuario(o)] ||= []).push(o), m), {});
  for (const o of ev.filter(o => /^(New|Set)-InboxRule$/i.test(op(o)))) {
    const p = JSON.stringify(datos(o).Parameters || datos(o));
    if (/ForwardTo|ForwardAsAttachmentTo|RedirectTo/i.test(p)) h("critica", `Regla que reenvía los correos de ${usuario(o)}`, "Alguien creó una regla para mandar copia de los correos a otra dirección: es la señal clásica de una cuenta robada (fraude de facturas).", "Borra la regla, cambia la contraseña, cierra las sesiones y revisa qué se envió.", "MITRE T1114.003");
    else if (/DeleteMessage|MoveToFolder|MarkAsRead/i.test(p)) h("critica", `Regla que oculta correos de ${usuario(o)}`, "La regla borra o esconde correos (por ejemplo, las respuestas a facturas falsas) para que la víctima no se dé cuenta.", "Borra la regla y revisa la cuenta.", "MITRE T1564.008");
  }
  for (const o of ev.filter(o => /^Set-Mailbox$/i.test(op(o)) && /ForwardingSmtpAddress|ForwardingAddress/i.test(JSON.stringify(datos(o).Parameters || [])))) h("critica", `Reenvío de todo el buzón de ${usuario(o)}`, "Se configuró el buzón para reenviar todos los correos a otra dirección.", "Quita el reenvío y bloquea el reenvío externo en la política de correo saliente.", "MITRE T1114.003");
  const updRules = ev.filter(o => /^UpdateInboxRules$/i.test(op(o)));
  if (updRules.length) h("alta", `${updRules.length} cambios de reglas de correo desde Outlook`, `Usuarios: ${Object.keys(porUsuario(updRules)).slice(0, 5).join(", ")}.`, "Revisa las reglas de esos buzones.", "MITRE T1114.003");
  const roles = ev.filter(o => /Add member to role/i.test(op(o)) && /Global Administrator|Company Administrator|Administrador global/i.test(JSON.stringify(datos(o))));
  if (roles.length) h("critica", "Se agregó un administrador global", `${roles.length} veces. Un administrador global controla toda la empresa en Microsoft 365.`, "Confirma que fue autorizado y que esa cuenta tiene MFA.", "MITRE T1098.003");
  const consent = ev.filter(o => /Consent to application/i.test(op(o)));
  if (consent.length) h("alta", `${consent.length} permisos dados a aplicaciones`, "Un usuario autorizó una aplicación a leer su correo o sus archivos. Así funciona el phishing de «aplicaciones falsas».", "Revisa esas aplicaciones en Entra > Aplicaciones empresariales y quita las desconocidas.", "MITRE T1528");
  const mfa = ev.filter(o => /Disable Strong Authentication|StrongAuthenticationMethod/i.test(op(o) + JSON.stringify(datos(o).ModifiedProperties || "")) && /Disable|Update user/i.test(op(o)));
  if (mfa.length) h("alta", "Se quitó o cambió el MFA de usuarios", `${mfa.length} cambios.`, "Confirma que fueron autorizados.", "MITRE T1556.006");
  const auditoria = ev.filter(o => /Set-AdminAuditLogConfig/i.test(op(o)) && /UnifiedAuditLogIngestionEnabled.*False/i.test(JSON.stringify(datos(o))));
  if (auditoria.length) h("critica", "Se apagó la auditoría de Microsoft 365", "Sin auditoría no queda rastro de lo que se haga después.", "Vuelve a activarla y averigua quién lo hizo.", "MITRE T1562.008");
  for (const [u, l] of Object.entries(porUsuario(ev.filter(o => /^(FileDownloaded|FileSyncDownloadedFull)$/i.test(op(o)))))) if (l.length >= 300) h("alta", `Descarga masiva de archivos: ${u}`, `${l.length} archivos descargados de SharePoint u OneDrive.`, "Confirma que es normal para esa persona (puede ser fuga de información).", "MITRE T1530");
  const anon = ev.filter(o => /AnonymousLinkCreated|SharingSet/i.test(op(o)) && /Anonymous|Anyone|Cualquier/i.test(JSON.stringify(datos(o))));
  if (anon.length) h("media", `${anon.length} archivos compartidos con «cualquiera con el enlace»`, "Quien tenga el enlace los abre sin iniciar sesión.", "Comparte con personas concretas o pon fecha de vencimiento a los enlaces.", "CIS Microsoft 365 7.2.3");
  for (const [u, l] of Object.entries(porUsuario(ev.filter(o => /UserLoginFailed/i.test(op(o)))))) if (l.length >= 10) h("alta", `Fuerza bruta contra ${u}`, `${l.length} inicios de sesión fallidos.`, "Confirma que tiene MFA.", "MITRE T1110");
}

function reglasGoogle(ev, h) {
  const nombre = o => String(campo(o, "Event Name", "Event name", "Nombre del evento") || "").toLowerCase();
  const actor = o => String(campo(o, "Actor", "Actor email", "Correo del actor") || "?");
  const por = l => l.reduce((m, o) => ((m[actor(o)] ||= []).push(o), m), {});
  for (const [u, l] of Object.entries(por(ev.filter(o => /login.?failure|error de acceso/.test(nombre(o)))))) if (l.length >= 10) h("alta", `Fuerza bruta contra ${u}`, `${l.length} intentos fallidos.`, "Activa la verificación en 2 pasos.", "MITRE T1110");
  const sosp = ev.filter(o => /suspicious_login|gov_attack_warning|account_disabled_hijacked|acceso sospechoso/.test(nombre(o)));
  if (sosp.length) h("critica", `${sosp.length} alertas de acceso sospechoso de Google`, `Cuentas: ${[...new Set(sosp.map(actor))].slice(0, 5).join(", ")}.`, "Cambia sus contraseñas y revisa la actividad de esas cuentas.", "Google Workspace");
  const admin = ev.filter(o => /grant_admin_privilege|assign_role|privilegio de administrador/.test(nombre(o)));
  if (admin.length) h("alta", `${admin.length} cambios de administradores`, "Confirma que fueron autorizados.", "Revisa los roles en la consola de administración.", "MITRE T1098");
  const reenvio = ev.filter(o => /forward/.test(nombre(o)));
  if (reenvio.length) h("alta", `${reenvio.length} cambios de reenvío de correo`, `Cuentas: ${[...new Set(reenvio.map(actor))].slice(0, 5).join(", ")}.`, "Revisa que no reenvíen a direcciones externas.", "MITRE T1114.003");
  const publicos = ev.filter(o => /change_document_visibility|change_visibility/.test(nombre(o)) && /public|people_with_link|anyone|cualquier/i.test(JSON.stringify(o)));
  if (publicos.length) h("media", `${publicos.length} documentos de Drive hechos públicos`, "Cualquiera con el enlace puede verlos.", "Revisa esos documentos.", "Google Workspace");
  for (const [u, l] of Object.entries(por(ev.filter(o => /^download$|descarga/.test(nombre(o)))))) if (l.length >= 300) h("alta", `Descarga masiva de Drive: ${u}`, `${l.length} archivos.`, "Confirma que es normal.", "MITRE T1530");
}

export function analizarRegistros(nombre, texto) {
  const ev = filasDe(nombre, texto), tipo = tipoRegistro(ev), hallazgos = [];
  const vistos = new Set();
  const h = (sev, t, d, f, r) => { t = singular(t); const k = t + "|" + d; if (!vistos.has(k)) { vistos.add(k); hallazgos.push({ sev, t, d, f, r }); } };
  if (tipo === "cloudtrail") reglasCloudTrail(ev, h);
  else if (tipo === "entra") reglasEntra(ev, h);
  else if (tipo === "m365") reglasM365(ev, h);
  else if (tipo === "google") reglasGoogle(ev, h);
  const fechas = ev.map(o => new Date(o.eventTime || o.createdDateTime || campo(o, "CreationDate", "Date (UTC)", "Date", "Fecha") || NaN)).filter(d => !isNaN(d)).sort((a, b) => a - b);
  const PESO = { critica: 60, alta: 25, media: 10, baja: 2 }, puntaje = Math.min(100, hallazgos.reduce((a, x) => a + PESO[x.sev], 0));
  return { tipo, eventos: ev.length, desde: fechas[0]?.toISOString() || "", hasta: fechas.at(-1)?.toISOString() || "", hallazgos, puntaje, veredicto: puntaje >= 60 ? "peligroso" : puntaje >= 25 ? "sospechoso" : "limpio" };
}
