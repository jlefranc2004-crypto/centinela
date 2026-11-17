# Centinela

**Centinela es una plataforma de ciberseguridad para computadoras con Windows, pensada para pequeñas y medianas empresas.**

Vigila el equipo y la red las 24 horas, avisa cuando pasa algo grave y explica en palabras simples qué pasó y cómo arreglarlo. Además trae herramientas para revisar archivos, correos, enlaces, bases de datos, la nube y sitios web.

Todo funciona dentro de tu propio equipo:

- **No usa APIs de pago ni cuentas en servicios externos.**
- **No manda tus datos a ningún servidor.**

> Estado actual: **prototipo en desarrollo**. Abajo se explica qué ya funciona y qué falta.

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

## Qué falta

- Terminar las pantallas de las herramientas nuevas, el **simulador de phishing** (entrenamiento con correos de ejemplo) y la **sirena** de alarma en pantalla.
- **Agente para Linux:** un script que revise servidores Linux y mande su resumen a la consola central.
- **Instalador** y **firma digital** del programa, para que Windows no lo bloquee en otras empresas.
- A futuro: un motor como **servicio de Windows**, para que un usuario normal no pueda cerrarlo, y una versión del motor sin PowerShell.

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
