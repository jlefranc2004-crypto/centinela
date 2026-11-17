# Centinela

**Centinela es una plataforma de ciberseguridad para computadoras con Windows, pensada para pequeñas y medianas empresas.**

Vigila el equipo y la red las 24 horas, avisa cuando pasa algo grave y explica en palabras simples qué pasó y cómo arreglarlo. Además trae herramientas para revisar archivos, correos, enlaces, bases de datos, la nube y sitios web.

Todo funciona dentro de tu propio equipo:

- **No usa APIs de pago ni cuentas en servicios externos.**
- **No manda tus datos a ningún servidor.**

> **Centinela todavía no está terminado.** El desarrollo está dividido en 6 fases: la Fase 1 está hecha y **vamos por la Fase 2**. Después seguiremos con las demás. Más abajo, en [Plan de trabajo](#plan-de-trabajo-las-6-fases), se explica cada fase. También faltan más opciones, muchas herramientas nuevas (la meta es unas 100), un diseño nuevo y rehacer el mapa 3D en su propia pantalla.

---

## ¿Para qué sirve?

Una empresa pequeña normalmente no tiene un equipo de seguridad ni dinero para herramientas como las de los bancos. Centinela cubre esa necesidad. Hace cuatro cosas:

1. **Vigila sin que tengas que hacer nada.** Un motor de detección revisa cada pocos minutos:
   - los puertos abiertos y los eventos de Windows;
   - los programas que arrancan solos, el antivirus y el firewall;
   - las memorias USB, el router, el Wi-Fi y los equipos que entran a la red.
2. **Une las pistas.** Si en la misma hora aparece un programa nuevo que arranca solo y el antivirus detecta una amenaza, Centinela lo junta en un solo incidente crítico. Así no avisa cien veces por lo mismo.
3. **Explica y responde.** Cada aviso dice qué pasó, qué tan grave es, cómo arreglarlo y su referencia (MITRE ATT&CK, CIS u OWASP). Puede proponer o aplicar respuestas: bloquear una IP, cerrar un programa, poner un archivo en cuarentena, aislar el equipo… Casi todo se puede deshacer.
4. **Da herramientas de revisión** para analizar lo que llega o lo que tienes: archivos, correos, enlaces, apps Android, bases de datos, la configuración de la nube y más.

### ¿A quién va dirigido?

- Negocios y oficinas pequeñas que quieren saber si sus computadoras están seguras.
- Técnicos y consultores que dan soporte a varias empresas. Pueden ver todas desde una consola central.
- Personas que quieren aprender seguridad con ejemplos reales (laboratorio y prácticas incluidas).

---

## Cómo se usa

### Requisitos

- Windows 10 u 11.
- Internet solo para cargar algunas piezas de la interfaz (letras, el 3D y lectores de archivos).
- No hay que instalar nada.

### Abrir Centinela

1. Descarga o clona esta carpeta.
2. Abre PowerShell dentro de la carpeta y escribe:
   ```
   powershell -ExecutionPolicy Bypass -File servidor.ps1
   ```
3. Abre en Chrome o Edge: **http://localhost:8765/?fuente=real**

Para usar **todas** las funciones abre Centinela como administrador con `iniciar-admin.cmd`. Las funciones que necesitan administrador son:

- bloquear en el firewall;
- leer el registro de Seguridad de Windows;
- ver las exclusiones del antivirus.

Sin administrador funciona casi todo lo demás y solo se puede mirar.

### El programa con icono (Centinela.exe)

En la carpeta `lanzador` está el código de **Centinela.exe**. Lo que hace:

- Abre Centinela sin ninguna ventana de PowerShell.
- Pone un icono junto al reloj de Windows.
- Vuelve a abrir el servidor si alguien lo cierra de golpe, y deja registro de eso.
- Puede arrancar solo con Windows.

Se compila con:
```
powershell -ExecutionPolicy Bypass -File lanzador\compilar.ps1
```

**Importante:** Windows 11 con *Smart App Control* no deja abrir programas sin una **firma digital de confianza**. Hace falta un certificado de firma de código (RSA). El script `compilar.ps1` firma el programa solo si el certificado está instalado en el equipo.

### Proteger Centinela con contraseña

En **Ajustes** se crea el primer usuario, que es administrador. Desde ese momento Centinela pide usuario y contraseña. Hay dos tipos de usuario:

- **Administrador:** puede hacer todo.
- **Solo ver:** puede mirar, pero no cambia nada.

Las contraseñas se guardan cifradas (PBKDF2 con 200.000 vueltas). Después de 5 intentos fallidos se bloquea un minuto. Solo un administrador puede cerrar Centinela desde la aplicación. Si alguien lo cierra a la fuerza, queda registrado y el motor avisa la próxima vez que se abra.

---

## Qué trae

### Monitoreo
| Herramienta | Para qué sirve |
|---|---|
| **Inicio** | El estado general del equipo (En riesgo, Hay que revisar, Protegido) y lo que hay que hacer primero. |
| **Motor de detección** | 40 reglas que vigilan en segundo plano y avisan con una notificación de Windows. |
| **Motor de respuesta** | En modo *manual* propone respuestas; en modo *automático* actúa solo ante incidentes críticos. Nunca toca el router ni los procesos vitales de Windows. |
| **Red 3D** | Una maqueta de tu red: tu PC, tu router (marca y modelo) y los demás equipos. |
| **Equipos y Wi-Fi** | Inventario de equipos de la red, redes Wi-Fi cercanas, redes falsas que imitan a otra y redes abiertas guardadas. |
| **Logs y ataques** | Fuerza bruta, cuentas nuevas, registros borrados, servicios sospechosos y alertas del antivirus. |
| **Forense** | Lo que pasó en el equipo en los últimos días: programas, tareas y archivos nuevos. |

### Este equipo
| Herramienta | Para qué sirve |
|---|---|
| **Chequeo de Windows** | Puntaje de 0 a 100 con 25 revisiones: antivirus, firewall, cifrado, Secure Boot, TPM, cuentas, parches, SMBv1 y copias. También busca programas desactualizados. |
| **Procesos y conexiones** | Qué programas corren, si están firmados, con quién se conectan y cuáles son sospechosos. |
| **Privacidad** | Qué apps usaron la cámara, el micrófono y la ubicación, y qué extensiones del navegador pueden leer lo que haces. |

### Datos y nube
| Herramienta | Para qué sirve |
|---|---|
| **Bases de datos** | Busca en la red bases de datos abiertas, sin contraseña, sin cifrar o sin parches (MySQL, SQL Server, PostgreSQL, MongoDB, Redis, Elasticsearch y otras). También analiza respaldos `.sql`, `.csv`, `.json` y `.sqlite` buscando contraseñas expuestas, tarjetas y datos personales. |
| **Nube** | Revisa la configuración de AWS, Azure, Google Cloud, Kubernetes, Terraform y GitHub Actions, y los registros de CloudTrail, Entra ID y Microsoft 365, sin conectarse a la nube. Muestra también qué servicios de nube se usan en el PC sin control («nube en la sombra»). |

### Empresa
| Herramienta | Para qué sirve |
|---|---|
| **Empresa** | Cada PC deja un resumen en una carpeta compartida (de red, OneDrive o SharePoint) y desde cualquiera se ve el estado de todos. Incluye **modo sala** para un monitor en la pared. |

### Análisis
| Herramienta | Para qué sirve |
|---|---|
| **Análisis de archivos** | Detecta archivos disfrazados, macros, código escondido y comportamiento de malware. El archivo no se sube a ningún lado. |
| **Correos** | Revisa si el remitente es falso (SPF, DKIM, DMARC), si los enlaces engañan y si los adjuntos son peligrosos. |
| **URLs y QR** | Phishing, dominios que imitan marcas y redirecciones escondidas. |
| **Apps Android** | Permisos, componentes expuestos, modo depuración y claves escritas dentro de la app. |
| **Contenedores** | Revisa Dockerfile y docker-compose según el CIS Docker Benchmark. |

### Práctica
| Herramienta | Para qué sirve |
|---|---|
| **Identidad** | Compara contraseña, código OTP y passkey con pruebas reales. Incluye un generador de contraseñas. |
| **Laboratorio** | Una tienda vulnerable para practicar ataques y ver cómo se corrigen. |

---

## Lo nuevo (en desarrollo)

Estas herramientas **ya funcionan por dentro y están probadas**. Todavía falta terminar sus pantallas en la interfaz.

### Protección
- **Firewall de Centinela:** estado del Firewall de Windows, reglas que dejan entrar por puertos peligrosos, y bloqueo de un programa, una IP o un puerto con un clic (necesita administrador).
- **Escáner de red:** puertos abiertos y fallas conocidas en los equipos de la red. Por ejemplo:
  - Telnet o FTP sin cifrar;
  - VNC sin contraseña;
  - la API de Docker abierta;
  - MQTT sin clave;
  - OpenSSH con la falla «regreSSHion»;
  - SMB versión 1;
  - certificados vencidos.

  No usa contraseñas ni intenta entrar.
- **Trampa de ransomware:** pone archivos señuelo en tus carpetas. Si algo los cambia o los borra, se dispara una alarma crítica en 1 a 3 segundos.
- **Copias versionadas:** copian tus carpetas a otro disco y guardan las versiones anteriores de cada archivo. Se **detienen solas** si se dispara la trampa o si de golpe cambia más de la mitad de los archivos, para no reemplazar tus copias buenas por archivos cifrados.
- **Escáner de malware de carpetas:** busca trucos típicos del malware y además usa Microsoft Defender:
  - doble extensión, como `factura.pdf.exe`;
  - nombres que se leen al revés;
  - programas sin firma bajados de Internet;
  - scripts que arrancan solos.

### Investigación
- **Búsqueda de amenazas:** 14 consultas preparadas sobre los registros de Windows, o búsqueda por texto libre.
- **Línea de tiempo:** todo lo que pasó en el equipo ordenado por hora (eventos, incidentes, cierres de Centinela y accesos).
- **Tráfico en vivo:** quién se conecta con quién, la velocidad, y conexiones raras (puertos de malware, Tor, minería, barridos de red).
- **Lector de capturas de Wireshark** (`.pcap` y `.pcapng`). Encuentra:
  - contraseñas que viajan sin cifrar (las muestra tapadas);
  - suplantación ARP;
  - escaneos de puertos y túneles por DNS;
  - SMB versión 1.
- **Analizador de logs:** acepta registros de Apache, Nginx e IIS, el `auth.log` de Linux, el Firewall de Windows y exportaciones del Visor de eventos. Detecta:
  - inyección SQL, XSS y Log4Shell;
  - fuerza bruta y herramientas de ataque.

### Respuesta y gestión
- **8 reglas nuevas en el motor:**
  - programas de acceso remoto (AnyDesk, TeamViewer…);
  - certificados raíz instalados a escondidas;
  - minería de criptomonedas;
  - cambios de proxy y del archivo hosts;
  - exclusiones del antivirus;
  - la trampa de ransomware y la correlación «ransomware en curso».
- **Casos con responsable:** cada incidente con dueño, plazo y notas de seguimiento.
- **Políticas de la empresa:** qué debe cumplir cada equipo (BitLocker, firewall, antivirus al día, actualizaciones, bloqueo de pantalla, administradores, USB, SMBv1, escritorio remoto…) y el **porcentaje de cumplimiento** de cada PC.
- **Editor de reglas:** permite crear reglas propias para el motor sin programar.

### Herramientas
- **Decodificador:** Base64, hexadecimal, URL, HTML, JWT, quoted-printable y **comandos de PowerShell escondidos**. Decodifica paso a paso y avisa si el resultado descarga o ejecuta algo.
- **Verificador de archivos:** muestra:
  - la huella SHA-256 y la firma digital;
  - de qué página se bajó el archivo;
  - si el programa se cambió el nombre;
  - el análisis de Microsoft Defender.
- **Borrado seguro:** sobrescribe un archivo con datos al azar antes de borrarlo. En discos SSD no se puede garantizar; para eso se recomienda BitLocker.
- **Bóveda de contraseñas:** se cifra en el navegador con tu contraseña maestra, así que el servidor nunca la ve.
- **Auditoría de sitio web y dominio:** revisa:
  - SPF, DMARC, DKIM y CAA;
  - el certificado y la versión de TLS;
  - las cabeceras de seguridad y las cookies;
  - si quedaron publicados archivos como `.git` o `.env`.

### Varias empresas
- **Consola central:** junta en una sola vista el estado de varias empresas. Usa una carpeta por empresa con los resúmenes de cada PC Windows y de cada servidor Linux.

---

## Dónde se guardan los datos

Todo queda en `%LOCALAPPDATA%\Centinela` dentro del propio equipo:

- incidentes, respuestas y cuarentena;
- inventario e historial;
- usuarios de Centinela;
- la trampa, las copias y los casos.

Las reglas del motor están en `motor/reglas.json`; las reglas propias, en `%LOCALAPPDATA%\Centinela\motor\reglas-propias.json`.

**Qué sale del equipo**, y solo cuando tú lo pides:

- la revisión de redirecciones de un enlace visita ese enlace;
- la auditoría web visita el sitio que escribes;
- la pantalla Empresa escribe en la carpeta compartida que elijas.

---

## Uso responsable

Los escáneres de red, de bases de datos y la auditoría web son para **tu propia red y tus propios sitios**, o para los de un cliente **con su permiso por escrito**. Revisar equipos ajenos sin autorización puede ser un delito.

Centinela **no usa contraseñas para entrar** a ningún equipo. Solo mira qué responde cada servicio, como haría cualquier cliente normal.

---

## Plan de trabajo: las 6 fases

**El proyecto no está terminado.** Nos quedamos en la **Fase 2** y seguiremos con las demás.

| Fase | Qué es | Estado |
|---|---|---|
| 1. La base | Que sea un programa de verdad, con su propia seguridad | ✅ Hecha (falta la firma digital de `Centinela.exe`) |
| 2. Protección | Firewall, escáneres, ransomware y malware | 🔨 **En curso**: funciona por dentro, faltan sus pantallas |
| 3. Investigación | Buscar amenazas y entender qué pasó | ⏳ Pendiente (la parte interna ya está adelantada) |
| 4. Respuesta y gestión | Más reglas, casos, políticas, alarmas y entrenamiento | ⏳ Pendiente (la parte interna ya está adelantada) |
| 5. Herramientas | Utilidades para proteger datos y revisar sitios web | ⏳ Pendiente (la parte interna ya está adelantada) |
| 6. Producto para vender | Varias empresas, Linux, instalador y motor nuevo | ⏳ Pendiente |

### Fase 1 — La base ✅
Convertir Centinela en un programa de verdad y protegerlo a él mismo.
- **Centinela.exe:** programa con icono, sin ventana de PowerShell, con icono junto al reloj y que puede arrancar con Windows. El código está listo; falta firmarlo para que Windows lo deje abrir.
- **Seguridad propia:**
  - usuarios con contraseña y dos roles (administrador y solo ver);
  - sesiones con clave secreta;
  - bloqueo tras varios intentos fallidos;
  - solo un administrador puede cerrarlo;
  - si alguien lo cierra a la fuerza, queda registrado y el motor avisa.
- **Pantalla de Inicio** con el estado general del equipo y lo que hay que hacer primero.
- **Menos falsas alarmas:** el motor distingue cuándo se apagó el equipo y cuándo cerraron Centinela a propósito.

### Fase 2 — Protección 🔨 (aquí vamos)
Herramientas para cerrar puertas y detener ataques antes de que hagan daño.
- **Firewall de Centinela:** ver y bloquear programas, IP y puertos.
- **Escáner de puertos y de vulnerabilidades de la red**, además del escáner de **bases de datos** que ya existe.
- **Trampa de ransomware y copias versionadas** que se frenan solas si detectan cifrado.
- **Escáner de malware** de carpetas, apoyado en Microsoft Defender.

### Fase 3 — Investigación
Para entender qué pasó cuando algo sale mal.
- **Búsqueda de amenazas** en los registros de Windows y **línea de tiempo** de incidentes.
- **Analizador de tráfico** en vivo y **lector de capturas de Wireshark**.
- **Analizador de logs** de servidores web, Linux y el Firewall de Windows.

### Fase 4 — Respuesta y gestión
Para trabajar en equipo y reaccionar rápido.
- **Reglas nuevas** del motor: acceso remoto, certificados falsos, minería, proxy, archivo hosts y exclusiones del antivirus.
- **Casos con responsable**, plazo y notas.
- **Políticas de la empresa** y porcentaje de cumplimiento de cada PC.
- **Sirena:** alarma visible y sonora en pantalla para los incidentes críticos.
- **Editor de reglas** para crear reglas propias sin programar.
- **Simulador de phishing:** entrenamiento para que los empleados aprendan a reconocer correos falsos.

### Fase 5 — Herramientas
Utilidades del día a día para proteger información.
- **Decodificador** (Base64, URL, JWT, comandos de PowerShell escondidos…).
- **Verificador de descargas:** firma digital, huella y origen del archivo.
- **Eliminar metadatos** de fotos y documentos antes de compartirlos.
- **Cifrar archivos con contraseña** y **borrado seguro**.
- **Bóveda de contraseñas.**
- **Auditoría de sitios web y dominios.**

### Fase 6 — Producto para vender
Lo necesario para venderlo a varias empresas.
- **Consola central** para ver muchas empresas desde un solo lugar.
- **Agente para Linux:** revisa servidores Linux y manda su resumen a la consola central.
- **Instalador firmado**, para que Windows no lo bloquee en las computadoras de los clientes.
- **Motor nuevo sin PowerShell**, que funcione como **servicio de Windows** (para que un empleado no pueda cerrarlo) y también en Linux.

### Además de las fases: mejoras ya planeadas
- **Muchas más herramientas.** La meta es pasar de **100 herramientas** (la lista completa está más abajo).
- **Agentes para Windows y Linux** que mandan todo a la consola central. A las que ya existen se irán sumando nuevas opciones en cada versión.
- **Más opciones en las herramientas actuales:** más ajustes, más revisiones y más detalle en cada resultado.
- **Diseño nuevo.** Se va a cambiar el diseño de toda la interfaz para que sea más clara, más ordenada y más fácil de usar, también en pantallas pequeñas.
- **Mapa 3D de la red rehecho.** Hoy tiene varias fallas:
  - es pequeño;
  - se ve mal en algunas computadoras;
  - muestra demasiado al propio PC y poco el resto de la red.

  Va a tener su **propia pantalla dedicada**, en grande, para ver y recorrer la red con comodidad.

---

## Agente para Windows

Hoy cada PC con Windows usa Centinela completo, con su interfaz. Para empresas con muchas computadoras está planeado también un **agente para Windows**: un programa liviano, sin pantalla, que se instala en cada PC de los empleados.

- Funciona como **servicio de Windows**: arranca solo con el equipo y un empleado sin permisos no puede cerrarlo.
- Usa el mismo motor de detección y las mismas reglas que Centinela.
- Cada pocos minutos manda su resumen a la **consola central**: incidentes, chequeo de Windows, cumplimiento de la política, programas desactualizados e inventario de software.
- Recibe órdenes desde la consola central: revisar ahora, actualizar reglas, aislar el equipo de la red o recoger evidencias para un caso.
- Se instala en muchas computadoras a la vez con un **instalador firmado** (también por directiva de grupo o Intune).
- Gasta muy poca memoria y procesador, para no molestar al empleado.

Así, el técnico ve todas las computadoras de todas las empresas desde un solo lugar, sin tener que abrir Centinela en cada una.

---

## Centinela para Linux

Hoy Centinela funciona en Windows. **Falta la parte de Linux.** Está planeada en dos pasos.

**1. Agente para servidores Linux (Fase 6)**

Es un script liviano que se instala en servidores Linux (Ubuntu, Debian, Red Hat, Rocky, Alma…). Cada 10 minutos revisa el servidor y deja su resumen en la carpeta de la **consola central**, junto a los PC con Windows. Lo que revisa:
- **SSH:** si deja entrar como root o con contraseña, y los intentos de fuerza bruta en `auth.log` / `journalctl`.
- **Usuarios:** cuentas con permisos de root, cuentas sin contraseña y usuarios nuevos.
- **Actualizaciones de seguridad** pendientes (`apt`, `dnf`, `yum`) y si hace falta reiniciar.
- **Firewall:** si `ufw`, `firewalld` o `nftables` están encendidos.
- **Puertos abiertos** a la red: bases de datos, Telnet, FTP, paneles web…
- Tareas programadas (**cron**), servicios nuevos y programas con permisos especiales (**SUID**).
- **Docker:** contenedores con privilegios o puertos expuestos.
- Espacio en disco, hora sincronizada y si están `auditd` y `fail2ban`.

**2. Centinela completo para Linux (más adelante)**

El motor nuevo sin PowerShell también va a funcionar en Linux como servicio (`systemd`), con su propia interfaz web, para vigilar servidores y equipos Linux igual que hoy vigila Windows.

---

## Las herramientas (más de 100)

Esta es la lista completa de lo que tendrá Centinela: **130 herramientas**, ordenadas por área.

| Estado | Qué significa |
|---|---|
| ✅ Ya existe | Funciona hoy en Centinela |
| 🔨 En desarrollo | Hecha por dentro, le falta la pantalla |
| ⏳ Planeada | Se agregará en las próximas versiones |

### Monitoreo y detección

| N.º | Herramienta | Estado |
|---:|---|---|
| 1 | Inicio: estado general del equipo | ✅ Ya existe |
| 2 | Motor de detección en segundo plano | ✅ Ya existe |
| 3 | Motor de respuesta (manual y automática) | ✅ Ya existe |
| 4 | Red 3D (se va a rehacer en su propia pantalla) | ✅ Ya existe |
| 5 | Inventario de equipos de la red | ✅ Ya existe |
| 6 | Redes Wi-Fi cercanas y redes falsas | ✅ Ya existe |
| 7 | Logs y ataques de Windows | ✅ Ya existe |
| 8 | Forense de los últimos días | ✅ Ya existe |
| 9 | Modo sala para un monitor en la pared | ✅ Ya existe |
| 10 | Registro de cierres de Centinela | ✅ Ya existe |
| 11 | Sirena para incidentes críticos | 🔨 En desarrollo |
| 12 | Reglas nuevas: acceso remoto, certificados, minería, proxy, hosts, antivirus | 🔨 En desarrollo |
| 13 | Vigilancia de cambios en archivos importantes | ⏳ Planeada |
| 14 | Vigilancia del registro de Windows (claves de arranque) | ⏳ Planeada |
| 15 | Detección de equipos nuevos con aviso inmediato | ⏳ Planeada |
| 16 | Detección de cambios en el router (DNS, puertos, firmware) | ⏳ Planeada |

### Este equipo

| N.º | Herramienta | Estado |
|---:|---|---|
| 17 | Chequeo de Windows (25 revisiones) | ✅ Ya existe |
| 18 | Programas desactualizados | ✅ Ya existe |
| 19 | Procesos y conexiones | ✅ Ya existe |
| 20 | Privacidad: cámara, micrófono, ubicación y extensiones | ✅ Ya existe |
| 21 | Políticas de la empresa y cumplimiento | 🔨 En desarrollo |
| 22 | Endurecimiento de Windows con un clic (y deshacer) | ⏳ Planeada |
| 23 | Revisión de BitLocker y recuperación de la clave | ⏳ Planeada |
| 24 | Revisión de cuentas y contraseñas locales | ⏳ Planeada |
| 25 | Revisión de los programas que arrancan solos | ⏳ Planeada |
| 26 | Revisión de controladores (drivers) vulnerables | ⏳ Planeada |
| 27 | Limpieza de datos de navegación y rastros | ⏳ Planeada |

### Protección

| N.º | Herramienta | Estado |
|---:|---|---|
| 28 | Firewall de Centinela | 🔨 En desarrollo |
| 29 | Escáner de puertos | 🔨 En desarrollo |
| 30 | Escáner de vulnerabilidades de la red | 🔨 En desarrollo |
| 31 | Escáner de bases de datos | ✅ Ya existe |
| 32 | Trampa de ransomware | 🔨 En desarrollo |
| 33 | Copias de seguridad versionadas | 🔨 En desarrollo |
| 34 | Escáner de malware de carpetas | 🔨 En desarrollo |
| 35 | Control de memorias USB (permitir solo las conocidas) | ⏳ Planeada |
| 36 | Lista de programas permitidos | ⏳ Planeada |
| 37 | Bloqueo de sitios peligrosos por DNS | ⏳ Planeada |
| 38 | Cuarentena con restauración | ⏳ Planeada |
| 39 | Protección del navegador (extensiones y descargas) | ⏳ Planeada |
| 40 | Revisión del router y sus contraseñas de fábrica | ⏳ Planeada |

### Investigación

| N.º | Herramienta | Estado |
|---:|---|---|
| 41 | Búsqueda de amenazas | 🔨 En desarrollo |
| 42 | Línea de tiempo de incidentes | 🔨 En desarrollo |
| 43 | Tráfico en vivo | 🔨 En desarrollo |
| 44 | Lector de capturas de Wireshark | 🔨 En desarrollo |
| 45 | Analizador de logs | 🔨 En desarrollo |
| 46 | Captura de tráfico desde Centinela | ⏳ Planeada |
| 47 | Mapa de conexiones por país | ⏳ Planeada |
| 48 | Reputación de IP y dominios (listas públicas gratuitas) | ⏳ Planeada |
| 49 | Análisis de memoria de un proceso sospechoso | ⏳ Planeada |
| 50 | Informe forense del equipo | ⏳ Planeada |

### Respuesta y gestión

| N.º | Herramienta | Estado |
|---:|---|---|
| 51 | Casos con responsable | 🔨 En desarrollo |
| 52 | Editor de reglas | 🔨 En desarrollo |
| 53 | Simulador de phishing | ⏳ Planeada |
| 54 | Plantillas de respuesta a incidentes paso a paso | ⏳ Planeada |
| 55 | Avisos por correo o por chat de la empresa | ⏳ Planeada |
| 56 | Inventario de software de toda la empresa | ⏳ Planeada |
| 57 | Gestión de parches de toda la empresa | ⏳ Planeada |
| 58 | Calendario de revisiones y tareas de seguridad | ⏳ Planeada |
| 59 | Registro de auditoría de quién hizo qué en Centinela | ⏳ Planeada |
| 60 | Roles por área (soporte, gerencia, auditoría) | ⏳ Planeada |

### Datos y nube

| N.º | Herramienta | Estado |
|---:|---|---|
| 61 | Análisis de respaldos de bases de datos | ✅ Ya existe |
| 62 | Revisión de configuración de nube | ✅ Ya existe |
| 63 | Registros de nube (CloudTrail, Entra ID, Microsoft 365) | ✅ Ya existe |
| 64 | Nube en la sombra | ✅ Ya existe |
| 65 | Búsqueda de datos personales en carpetas | ⏳ Planeada |
| 66 | Búsqueda de contraseñas guardadas en archivos | ⏳ Planeada |
| 67 | Revisión de carpetas compartidas y sus permisos | ⏳ Planeada |
| 68 | Revisión de OneDrive y SharePoint compartidos | ⏳ Planeada |

### Análisis

| N.º | Herramienta | Estado |
|---:|---|---|
| 69 | Análisis de archivos | ✅ Ya existe |
| 70 | Análisis de correos | ✅ Ya existe |
| 71 | URLs y códigos QR | ✅ Ya existe |
| 72 | Apps Android (APK) | ✅ Ya existe |
| 73 | Contenedores (Docker) | ✅ Ya existe |
| 74 | Análisis de documentos PDF | ⏳ Planeada |
| 75 | Análisis de macros de Office | ⏳ Planeada |
| 76 | Análisis de scripts (PowerShell, JavaScript, VBS) | ⏳ Planeada |
| 77 | Análisis de imágenes de disco (ISO) | ⏳ Planeada |
| 78 | Análisis de extensiones del navegador | ⏳ Planeada |

### Herramientas

| N.º | Herramienta | Estado |
|---:|---|---|
| 79 | Decodificador | 🔨 En desarrollo |
| 80 | Verificador de descargas | 🔨 En desarrollo |
| 81 | Eliminar metadatos de fotos y documentos | ⏳ Planeada |
| 82 | Cifrar archivos con contraseña | 🔨 En desarrollo |
| 83 | Borrado seguro | 🔨 En desarrollo |
| 84 | Bóveda de contraseñas | 🔨 En desarrollo |
| 85 | Auditoría de sitio web y dominio | 🔨 En desarrollo |
| 86 | Generador de códigos QR seguros | ⏳ Planeada |
| 87 | Comparador de archivos (huellas) | ⏳ Planeada |
| 88 | Revisión de certificados SSL | ⏳ Planeada |
| 89 | Calculadora de redes y subredes | ⏳ Planeada |

### Empresa y varias empresas

| N.º | Herramienta | Estado |
|---:|---|---|
| 90 | Panel de la empresa (carpeta compartida) | ✅ Ya existe |
| 91 | Consola central de varias empresas | 🔨 En desarrollo |
| 92 | Agente para Linux | ⏳ Planeada |
| 93 | Informes mensuales para el cliente | ⏳ Planeada |
| 94 | Mapa de riesgo de cada empresa | ⏳ Planeada |
| 95 | Instalador firmado | ⏳ Planeada |
| 96 | Centinela como servicio de Windows | ⏳ Planeada |

### Práctica y aprendizaje

| N.º | Herramienta | Estado |
|---:|---|---|
| 97 | Identidad: contraseñas, OTP y passkeys | ✅ Ya existe |
| 98 | Laboratorio con tienda vulnerable | ✅ Ya existe |
| 99 | Retos de seguridad por niveles | ⏳ Planeada |
| 100 | Curso corto de seguridad para empleados | ⏳ Planeada |

### Agentes

| N.º | Herramienta | Estado |
|---:|---|---|
| 101 | Agente para Windows (servicio, sin pantalla) | ⏳ Planeada |
| 102 | Instalación masiva del agente (directiva de grupo o Intune) | ⏳ Planeada |
| 103 | Órdenes a distancia desde la consola central (revisar, aislar, recoger evidencias) | ⏳ Planeada |
| 104 | Actualización automática de reglas y del agente | ⏳ Planeada |
| 105 | Agente para servidores Linux | ⏳ Planeada |
| 106 | Agente para macOS | ⏳ Planeada |

### Identidad y accesos

| N.º | Herramienta | Estado |
|---:|---|---|
| 107 | Revisión de cuentas de Microsoft 365 sin doble factor | ⏳ Planeada |
| 108 | Revisión de Active Directory (cuentas viejas, administradores, contraseñas que no vencen) | ⏳ Planeada |
| 109 | Aviso de inicios de sesión raros (hora, país o equipo nuevo) | ⏳ Planeada |
| 110 | Revisión de contraseñas filtradas (sin enviar la contraseña) | ⏳ Planeada |
| 111 | Acceso de emergencia y cuentas compartidas | ⏳ Planeada |

### Correo

| N.º | Herramienta | Estado |
|---:|---|---|
| 112 | Revisión de reglas de reenvío sospechosas en buzones | ⏳ Planeada |
| 113 | Detección de correos que imitan al jefe (fraude del CEO) | ⏳ Planeada |
| 114 | Botón para que los empleados reporten correos raros | ⏳ Planeada |

### Red

| N.º | Herramienta | Estado |
|---:|---|---|
| 115 | Revisión de la VPN y sus usuarios | ⏳ Planeada |
| 116 | Detección de dispositivos IoT (cámaras, impresoras, TV) y sus fallas | ⏳ Planeada |
| 117 | Revisión de la seguridad del Wi-Fi de la oficina (WPA3, red de invitados) | ⏳ Planeada |
| 118 | Mapa de la red por áreas y separación (VLAN) | ⏳ Planeada |
| 119 | Prueba de velocidad y cortes de Internet | ⏳ Planeada |

### Cumplimiento y reportes

| N.º | Herramienta | Estado |
|---:|---|---|
| 120 | Revisión según CIS Controls | ⏳ Planeada |
| 121 | Revisión según ISO 27001 (controles básicos) | ⏳ Planeada |
| 122 | Revisión de protección de datos personales | ⏳ Planeada |
| 123 | Puntaje de seguridad de la empresa en el tiempo | ⏳ Planeada |
| 124 | Reporte para el dueño en lenguaje simple | ⏳ Planeada |

### Teléfonos y equipos móviles

| N.º | Herramienta | Estado |
|---:|---|---|
| 125 | Revisión de teléfonos Android conectados por cable | ⏳ Planeada |
| 126 | Inventario de teléfonos de la empresa | ⏳ Planeada |

### Inteligencia y automatización

| N.º | Herramienta | Estado |
|---:|---|---|
| 127 | Asistente que explica cada incidente y qué hacer (funcionando en el propio equipo) | ⏳ Planeada |
| 128 | Resumen diario automático de lo que pasó | ⏳ Planeada |
| 129 | Detección de comportamiento raro con lo aprendido de cada equipo | ⏳ Planeada |
| 130 | Playbooks automáticos que se pueden editar | ⏳ Planeada |

---

## Estructura de la carpeta

```
servidor.ps1        Servidor local (http://localhost:8765) y API
nucleo.ps1          Funciones base: puertos, red, eventos, forense
funciones/          Una pieza por herramienta (acceso, escáneres, ransomware, políticas…)
motor/              Motor de detección, motor de respuesta y reglas
modulos/            Pantallas de la interfaz (JavaScript)
index.html          La interfaz
lanzador/           Código de Centinela.exe, su icono y el script para compilarlo
iniciar-admin.cmd   Abre Centinela con permisos de administrador
LEEME.txt           Guía corta
```
