// Firmas del motor de análisis de archivos (al estilo de YARA, en palabras simples).
// Cada firma busca textos dentro del archivo. «tipos» limita a qué clase de archivo se aplica
// (pe = programa de Windows, script, office, pdf, lnk, cualquiera). «minimo» es cuántos de los textos deben aparecer.
// Los textos se comparan sin distinguir mayúsculas y minúsculas; también pueden ser expresiones regulares.
// «ademas» es un segundo grupo de textos que también debe cumplirse (para no confundir programas legítimos).

export const FIRMAS = [
  {
    id: "ARC-001", nombre: "Inyecta código en otros programas", gravedad: "alta", tipos: ["pe", "script"], minimo: 2,
    textos: ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "NtCreateThreadEx", "QueueUserAPC", "SetThreadContext", "NtUnmapViewOfSection"],
    que: "Usa funciones para meter código dentro de otros programas en marcha. Es la técnica que usa el malware para esconderse dentro de procesos legítimos.",
    arreglo: "No lo ejecutes. Si ya lo abriste, analiza el equipo completo con el antivirus.", mitre: "T1055 · Inyección en procesos",
  },
  {
    id: "ARC-002", nombre: "Registra lo que escribes", gravedad: "alta", tipos: ["pe", "script"], minimo: 2,
    textos: ["GetAsyncKeyState", "SetWindowsHookEx", "GetKeyboardState", "WH_KEYBOARD_LL", "GetForegroundWindow", "MapVirtualKey"],
    ademas: { minimo: 1, textos: ["[ENTER]", "[BACKSPACE]", "[BACK]", "[CAPSLOCK]", "[TAB]", "[ESC]", "keylog", "[SHIFT]"] },
    que: "Lee las teclas que presionas y la ventana activa. Es lo que hace un keylogger para robar contraseñas.",
    arreglo: "No lo ejecutes. Si ya lo abriste, cambia tus contraseñas desde otro equipo.", mitre: "T1056.001 · Registro de teclas",
  },
  {
    id: "ARC-003", nombre: "Descarga archivos de Internet", gravedad: "media", tipos: ["pe", "script", "office", "lnk"], minimo: 1,
    textos: ["URLDownloadToFile", "DownloadString", "DownloadFile", "Invoke-WebRequest", "WinHttpOpenRequest", "InternetOpenUrl", "bitsadmin /transfer", "certutil -urlcache", "Net.WebClient", "XMLHTTP"],
    que: "Puede bajar otros archivos de Internet. Muchos programas lo hacen para actualizarse, pero también es como el malware trae su segunda parte.",
    arreglo: "Confirma que el archivo viene de un sitio oficial antes de abrirlo.", mitre: "T1105 · Descarga de herramientas",
  },
  {
    id: "ARC-004", nombre: "Apaga el antivirus o el firewall", gravedad: "critica", tipos: ["cualquiera"], minimo: 1,
    textos: ["DisableRealtimeMonitoring", "DisableAntiSpyware", "Set-MpPreference -Disable", "Add-MpPreference -ExclusionPath", "advfirewall set allprofiles state off", "netsh firewall set opmode disable", "DisableBehaviorMonitoring"],
    que: "Contiene órdenes para apagar Microsoft Defender, agregarse como excepción o desactivar el firewall.",
    arreglo: "Bórralo. Ningún programa legítimo apaga tus defensas por su cuenta.", mitre: "T1562.001 · Desactivar defensas",
  },
  {
    id: "ARC-005", nombre: "Borra las copias de seguridad", gravedad: "critica", tipos: ["cualquiera"], minimo: 1,
    textos: ["vssadmin delete shadows", "vssadmin.exe delete shadows", "wbadmin delete catalog", "shadowcopy delete", "recoveryenabled no", "bootstatuspolicy ignoreallfailures", "Win32_ShadowCopy"],
    que: "Borra las copias de seguridad de Windows para que no puedas recuperar tus archivos. Es lo primero que hace un ransomware.",
    arreglo: "Bórralo de inmediato y haz una copia de tus archivos importantes en un disco desconectado.", mitre: "T1490 · Impedir la recuperación",
  },
  {
    id: "ARC-006", nombre: "Pide rescate por tus archivos (ransomware)", gravedad: "critica", tipos: ["cualquiera"], minimo: 2,
    textos: ["your files have been encrypted", "tus archivos han sido cifrados", "bitcoin", ".onion", "decrypt your files", "ransom", "README_DECRYPT", "HOW_TO_DECRYPT", "CryptEncrypt", "BCryptEncrypt"],
    que: "Tiene textos de una nota de rescate y funciones de cifrado: es el patrón de un ransomware que secuestra tus archivos.",
    arreglo: "No lo abras. Bórralo y analiza el equipo. Ten copias de seguridad fuera del equipo.", mitre: "T1486 · Cifrar datos para extorsión",
  },
  {
    id: "ARC-007", nombre: "Roba contraseñas del navegador", gravedad: "alta", tipos: ["pe", "script"], minimo: 2,
    textos: ["Login Data", "Local State", "logins.json", "key4.db", "\\Google\\Chrome\\User Data", "\\Microsoft\\Edge\\User Data", "Mozilla\\Firefox\\Profiles", "CryptUnprotectData", "encrypted_key"],
    que: "Busca los archivos donde Chrome, Edge o Firefox guardan tus contraseñas y la llave para descifrarlas.",
    arreglo: "No lo ejecutes. Si ya lo abriste, cambia tus contraseñas y cierra las sesiones abiertas.", mitre: "T1555.003 · Contraseñas del navegador",
  },
  {
    id: "ARC-008", nombre: "Roba billeteras de criptomonedas", gravedad: "alta", tipos: ["pe", "script"], minimo: 2,
    textos: ["wallet.dat", "\\Exodus\\", "\\Electrum\\", "MetaMask", "nkbihfbeogaeaoehlefnkodbefgpgknn", "\\Atomic\\", "Coinomi", "Binance\\"],
    que: "Busca archivos de billeteras de criptomonedas para robarlas.",
    arreglo: "No lo ejecutes. Si tienes criptomonedas en este equipo, muévelas a una billetera nueva desde otro equipo.", mitre: "T1005 · Datos del equipo",
  },
  {
    id: "ARC-009", nombre: "Se instala para arrancar solo", gravedad: "media", tipos: ["pe", "script", "lnk", "office"], minimo: 1,
    textos: ["CurrentVersion\\Run", "schtasks /create", "schtasks.exe /create", "New-ScheduledTask", "\\Start Menu\\Programs\\Startup", "Register-ScheduledTask"],
    que: "Se agrega a lo que arranca con Windows o crea una tarea programada para volver a ejecutarse siempre.",
    arreglo: "Si no es un programa conocido, no lo ejecutes. Revisa la pestaña Inicio del Administrador de tareas.", mitre: "T1547.001 · Inicio automático",
  },
  {
    id: "ARC-010", nombre: "PowerShell oculto o codificado", gravedad: "alta", tipos: ["cualquiera"], minimo: 2,
    textos: [/-e(nc|ncodedcommand)?\s+[A-Za-z0-9+\/=]{24,}/i, /frombase64string/i, /\biex\s*\(/i, /invoke-expression/i, /-w(indowstyle)?\s+hidden/i, /-exec(utionpolicy)?\s+bypass/i],
    que: "Ejecuta PowerShell escondido, saltándose protecciones o con el código codificado para que no se lea.",
    arreglo: "No lo ejecutes. Los programas legítimos no necesitan esconder su código.", mitre: "T1059.001 · PowerShell · T1027 · Ocultación",
  },
  {
    id: "ARC-011", nombre: "Detecta si lo están analizando", gravedad: "media", tipos: ["pe", "script"], minimo: 2,
    textos: ["CheckRemoteDebuggerPresent", "VBoxService", "vmtoolsd", "SbieDll", "wine_get_unix_file_name", "VBoxGuest", "vmmouse"],
    que: "Revisa si corre en una máquina virtual o con un depurador, para comportarse distinto cuando lo analizan.",
    arreglo: "Es una señal típica de malware. Trátalo con cuidado.", mitre: "T1497 · Evadir análisis",
  },
  {
    id: "ARC-012", nombre: "Ejecuta comandos de Windows", gravedad: "media", tipos: ["script", "lnk", "office"], minimo: 1,
    textos: ["WScript.Shell", "Shell.Application", "cmd.exe /c", "cmd /c", "powershell.exe", "mshta", "rundll32", "regsvr32 /s", "ActiveXObject"],
    que: "Abre una consola o ejecuta programas de Windows desde dentro del archivo.",
    arreglo: "Los documentos y accesos directos normales no ejecutan comandos. No lo abras si no sabes de dónde viene.", mitre: "T1059 · Intérprete de comandos",
  },
  {
    id: "ARC-013", nombre: "Macros que se ejecutan al abrir", gravedad: "critica", tipos: ["office"], minimo: 1,
    textos: ["AutoOpen", "Document_Open", "Workbook_Open", "Auto_Open", "AutoExec", "Document_Close"],
    que: "El documento tiene macros que se ejecutan solas al abrirlo. Es la forma más común de infectar con un correo.",
    arreglo: "No habilites el contenido. Bórralo si no esperabas ese documento.", mitre: "T1204.002 · Archivo malicioso",
  },
  {
    id: "ARC-014", nombre: "PDF con código activo", gravedad: "alta", tipos: ["pdf"], minimo: 1,
    textos: ["/JavaScript", "/JS ", "/JS(", "/JS<", "/Launch"],
    que: "El PDF tiene código JavaScript que se ejecuta al abrirlo o puede abrir programas.",
    arreglo: "Ábrelo solo en el navegador (sin Adobe Reader) o no lo abras si no esperabas ese PDF.", mitre: "T1204.002 · Archivo malicioso",
  },
  {
    id: "ARC-015", nombre: "Se comunica con servidores sospechosos", gravedad: "media", tipos: ["cualquiera"], minimo: 1,
    textos: ["pastebin.com/raw", "api.telegram.org/bot", "cdn.discordapp.com/attachments", "discord.com/api/webhooks", "ngrok.io", "transfer.sh", "raw.githubusercontent.com", "hastebin", ".onion"],
    que: "Menciona servicios que el malware usa para recibir órdenes o enviar lo que roba (Telegram, Discord, Pastebin, ngrok).",
    arreglo: "Desconfía del archivo y no lo ejecutes.", mitre: "T1102 · Servicios web · T1567 · Exfiltración",
  },
  {
    id: "ARC-016", nombre: "PDF con un archivo adjunto dentro", gravedad: "media", tipos: ["pdf"], minimo: 1,
    textos: ["/EmbeddedFile"],
    que: "El PDF trae otro archivo guardado dentro. LibreOffice lo hace al guardar un «PDF híbrido» (incluye el documento original), pero también se usa para esconder programas.",
    arreglo: "Si lo hiciste tú o viene de alguien conocido, es normal. Si no, no abras los adjuntos que muestre el lector de PDF.", mitre: "T1027.006 · Contenido incrustado",
  },
];

// Programas de Windows y scripts que se ejecutan: un documento que en realidad es uno de estos está disfrazado
export const EJECUTABLES = new Set(["pe", "script", "lnk"]);
export const PESO = { critica: 60, alta: 30, media: 12, baja: 3 };
