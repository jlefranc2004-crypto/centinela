# Escáner de red: puertos abiertos y vulnerabilidades conocidas en este PC y en los equipos de la red interna.
# No usa contraseñas ni intenta entrar: solo mira qué responde cada servicio (su saludo, su versión, si pide clave).
# Usa Get-ObjetivosBD y Send-SondaBD de basesdatos.ps1 (solo redes internas, de /24 a /32).

$script:PUERTOS_RED = [ordered]@{
  21 = "FTP"; 22 = "SSH"; 23 = "Telnet"; 25 = "Correo (SMTP)"; 53 = "DNS"; 80 = "Web (HTTP)"; 81 = "Web (HTTP)"; 110 = "Correo (POP3)"; 111 = "RPC de Unix"
  135 = "RPC de Windows"; 139 = "NetBIOS"; 143 = "Correo (IMAP)"; 389 = "LDAP"; 443 = "Web (HTTPS)"; 445 = "Carpetas compartidas (SMB)"; 515 = "Impresora (LPD)"
  548 = "Archivos de Apple (AFP)"; 554 = "Cámara o video (RTSP)"; 631 = "Impresora (IPP)"; 1080 = "Proxy SOCKS"; 1433 = "SQL Server"; 1521 = "Oracle"; 1723 = "VPN PPTP"
  1883 = "MQTT (IoT)"; 2049 = "NFS"; 2375 = "API de Docker"; 3000 = "Web de desarrollo"; 3306 = "MySQL"; 3389 = "Escritorio remoto"; 5000 = "Web de desarrollo"
  5432 = "PostgreSQL"; 5555 = "Depuración de Android (ADB)"; 5900 = "VNC"; 5985 = "WinRM"; 6379 = "Redis"; 7547 = "Gestión remota del router (TR-069)"
  8000 = "Web (HTTP)"; 8008 = "Web (HTTP)"; 8080 = "Web (HTTP)"; 8443 = "Web (HTTPS)"; 8888 = "Web (HTTP)"; 9000 = "Web de administración"; 9100 = "Impresora (RAW)"
  9200 = "Elasticsearch"; 10250 = "Kubernetes (kubelet)"; 11211 = "Memcached"; 27017 = "MongoDB"
}
$script:WEB_PLANO = 80, 81, 3000, 5000, 8000, 8008, 8080, 8888, 9000

function Get-ServicioRed([int]$p) { ($script:PUERTOS_RED.GetEnumerator() | Where-Object { [int]$_.Key -eq $p } | Select-Object -First 1).Value }
function New-ProblemaRed([string]$g, [string]$t, [string]$d, [string]$f, [int]$p) { [pscustomobject]@{ g = $g; t = $t; d = $d; f = $f; puerto = $p } }
function ConvertTo-TextoRed([byte[]]$b, [int]$max = 400) { if (-not $b) { return "" }; $t = [Text.Encoding]::ASCII.GetString($b, 0, [Math]::Min($b.Length, $max)); ($t -replace '[^\x20-\x7e\r\n]', '').Trim() }

# Saludo del servicio y lo que eso dice de su seguridad
function Test-PuertoRed([string]$h, [int]$p) {
  $prob = New-Object System.Collections.Generic.List[object]
  $banner = ""
  switch ($p) {
    21 {
      $banner = ConvertTo-TextoRed (Send-SondaBD $h 21 $null 2000)
      $prob.Add((New-ProblemaRed "media" "FTP sin cifrar" "El usuario y la contraseña viajan en texto claro: cualquiera en la red puede verlos." "Usa SFTP o FTPS, o apaga el FTP si no se usa." 21))
      if ($banner -match 'vsFTPd 2\.3\.4') { $prob.Add((New-ProblemaRed "critica" "vsFTPd 2.3.4 con puerta trasera conocida" "Esa versión de vsFTPd se distribuyó con una puerta trasera (CVE-2011-2523) que da acceso total al equipo." "Actualiza vsFTPd de inmediato y revisa si el equipo fue comprometido." 21)) }
    }
    22 {
      $banner = ConvertTo-TextoRed (Send-SondaBD $h 22 $null 2000)
      if ($banner -match 'OpenSSH_(\d+)\.(\d+)') {
        $v = [double]("$($Matches[1]).$($Matches[2])")
        if ($v -ge 8.5 -and $v -le 9.7) { $prob.Add((New-ProblemaRed "alta" "OpenSSH $($Matches[1]).$($Matches[2]) puede tener «regreSSHion»" "Las versiones 8.5 a 9.7 de OpenSSH tienen una falla (CVE-2024-6387) que permite entrar sin contraseña en algunos sistemas Linux, salvo que tu distribución ya haya aplicado el parche." "Actualiza OpenSSH a 9.8 o más nuevo (o el parche de tu distribución)." 22)) }
        elseif ($v -lt 7.4) { $prob.Add((New-ProblemaRed "media" "OpenSSH muy antiguo ($($Matches[1]).$($Matches[2]))" "Es una versión sin parches desde hace años, con fallas publicadas." "Actualiza el sistema y OpenSSH." 22)) }
      }
    }
    23 { $banner = ConvertTo-TextoRed (Send-SondaBD $h 23 $null 1500); $prob.Add((New-ProblemaRed "alta" "Telnet abierto" "Telnet manda todo, incluida la contraseña, sin cifrar. Además es la puerta favorita de los virus que atacan cámaras y routers." "Apaga Telnet y usa SSH. En cámaras y routers, actualiza el firmware y cambia la contraseña." 23)) }
    445 { $prob.Add((New-ProblemaRed $(if ($h -eq "127.0.0.1") { "baja" } else { "media" }) "Carpetas compartidas (SMB) abiertas" "El equipo comparte archivos en la red. Es el camino por el que el ransomware salta de un equipo a otro." "Comparte solo lo necesario, con contraseña, y bloquea el puerto 445 en los equipos que no comparten nada." 445)) }
    3389 { $prob.Add((New-ProblemaRed "media" "Escritorio remoto abierto" "Se puede intentar entrar a este equipo desde la red. Es de los servicios más atacados con contraseñas adivinadas." "Si no lo usas, apágalo. Si lo usas, pide autenticación a nivel de red (NLA), contraseñas largas y bloqueo tras varios intentos." 3389)) }
    5900 {
      # VNC: el servidor dice su versión y qué tipos de seguridad acepta. El tipo 1 es «sin contraseña».
      $c = New-Object System.Net.Sockets.TcpClient
      try {
        if ($c.ConnectAsync($h, 5900).Wait(1500)) {
          $s = $c.GetStream(); $s.ReadTimeout = 2000; $buf = New-Object byte[] 64
          $n = $s.Read($buf, 0, 12); $banner = [Text.Encoding]::ASCII.GetString($buf, 0, $n).Trim()
          if ($banner -match '^RFB 003\.(\d{3})') {
            $menor = [int]$Matches[1]
            [byte[]]$ver = [Text.Encoding]::ASCII.GetBytes($(if ($menor -ge 7) { "RFB 003.00$([Math]::Min(8, $menor))`n" } else { "RFB 003.003`n" }))
            $s.Write($ver, 0, $ver.Length)
            $n = $s.Read($buf, 0, 64)
            $sinClave = $(if ($menor -ge 7) { $n -ge 2 -and $buf[0] -gt 0 -and (@($buf[1..$buf[0]]) -contains 1) } else { $n -ge 4 -and $buf[3] -eq 1 })
            if ($sinClave) { $prob.Add((New-ProblemaRed "critica" "VNC sin contraseña" "Cualquiera en la red puede ver y manejar la pantalla de este equipo." "Ponle contraseña al VNC o apágalo." 5900)) }
          }
        }
      } catch { } finally { $c.Close() }
      if (-not $prob.Count) { $prob.Add((New-ProblemaRed "media" "VNC abierto" "Permite manejar la pantalla a distancia. Las contraseñas de VNC suelen ser cortas." "Úsalo solo por VPN o apágalo si no se usa." 5900)) }
    }
    2375 {
      $r = ConvertTo-TextoRed (Send-SondaBD $h 2375 ([Text.Encoding]::ASCII.GetBytes("GET /version HTTP/1.0`r`nHost: $h`r`n`r`n")) 2000) 2000
      if ($r -match '"ApiVersion"') { $prob.Add((New-ProblemaRed "critica" "API de Docker abierta sin protección" "Cualquiera en la red puede crear contenedores en este equipo y, con eso, tomar el control total." "Cierra el puerto 2375 o usa TLS con certificados de cliente (puerto 2376)." 2375)); $banner = "Docker " + $(if ($r -match '"Version":"([^"]+)"') { $Matches[1] }) }
    }
    1883 {
      # MQTT: se pide conectar sin usuario. Si el servidor acepta (código 0), cualquiera puede leer y mandar órdenes.
      [byte[]]$con = @(0x10, 0x15, 0x00, 0x04, 0x4D, 0x51, 0x54, 0x54, 0x04, 0x02, 0x00, 0x3C, 0x00, 0x09) + @([Text.Encoding]::ASCII.GetBytes("centinela"))
      $r = Send-SondaBD $h 1883 $con 2000
      if ($r -and $r.Length -ge 4 -and $r[0] -eq 0x20) {
        if ($r[3] -eq 0) { $prob.Add((New-ProblemaRed "alta" "MQTT sin contraseña" "El servidor de mensajes de los equipos IoT acepta a cualquiera: se pueden leer los datos de los sensores y mandar órdenes a los dispositivos." "Activa usuario y contraseña (y TLS) en el servidor MQTT." 1883)) }
        $banner = "MQTT"
      }
    }
    5555 { $prob.Add((New-ProblemaRed "alta" "Depuración de Android abierta en la red" "Un teléfono, TV o caja Android tiene la depuración (ADB) abierta: desde la red se pueden instalar apps y controlarlo." "Apaga la depuración por red en las opciones de desarrollador del dispositivo." 5555)) }
    7547 { $prob.Add((New-ProblemaRed "media" "Gestión remota del router abierta (TR-069)" "Es el canal que usa el proveedor de Internet para administrar el router. Ha tenido fallas muy explotadas." "Pide al proveedor que lo limite o actualiza el firmware del router." 7547)) }
    1080 { $prob.Add((New-ProblemaRed "media" "Proxy SOCKS abierto" "Otros pueden usar este equipo para navegar o atacar ocultando su origen." "Apaga el proxy o ponle contraseña." 1080)) }
    554 { $prob.Add((New-ProblemaRed "media" "Cámara o servidor de video accesible" "El video puede verse desde la red; muchas cámaras traen contraseñas de fábrica." "Cambia la contraseña de la cámara y actualiza su firmware." 554)) }
    5985 { $prob.Add((New-ProblemaRed "media" "Administración remota de Windows (WinRM) sin cifrar" "Permite ejecutar órdenes en el equipo a distancia. Por el puerto 5985 viaja sin TLS." "Si no se usa, desactívalo; si se usa, limítalo a los equipos de administración." 5985)) }
    10250 { $prob.Add((New-ProblemaRed "alta" "Kubelet de Kubernetes accesible" "Si acepta peticiones sin autenticar, permite ejecutar comandos dentro de los contenedores." "Desactiva el acceso anónimo del kubelet y limita el puerto a la red del clúster." 10250)) }
    { $_ -in 111, 2049 } { $prob.Add((New-ProblemaRed "media" "Archivos de red de Unix (NFS/RPC) abiertos" "Las carpetas NFS mal configuradas se pueden montar desde cualquier equipo." "Limita las exportaciones NFS a las IP que las usan." $p)) }
    { $_ -in 139, 135 } { $prob.Add((New-ProblemaRed "baja" "Servicios antiguos de Windows en la red ($(Get-ServicioRed $p))" "Dan información del equipo a otros en la red." "Desactiva NetBIOS sobre TCP/IP si tu red no lo necesita." $p)) }
    { $_ -in 1433, 1521, 3306, 5432, 6379, 9200, 11211, 27017 } { $prob.Add((New-ProblemaRed "baja" "Base de datos visible en la red ($(Get-ServicioRed $p))" "Revisa en la pantalla «Bases de datos» si pide contraseña y si su versión tiene parches." "Usa la pantalla Bases de datos para el detalle." $p)) }
    { $_ -in $script:WEB_PLANO } {
      $r = ConvertTo-TextoRed (Send-SondaBD $h $p ([Text.Encoding]::ASCII.GetBytes("GET / HTTP/1.0`r`nHost: $h`r`nUser-Agent: Centinela`r`n`r`n")) 2500) 6000
      $srv = $(if ($r -match '(?im)^Server:\s*(.+)$') { $Matches[1].Trim() } else { "" })
      $tit = $(if ($r -match '(?is)<title>\s*(.{1,80}?)\s*</title>') { $Matches[1] } else { "" })
      $banner = (@($srv, $tit) | Where-Object { $_ }) -join " · "
      $aHttps = $r -match '(?im)^Location:\s*https://'
      if (-not $aHttps -and $r -match '(?i)type=["'']?password') { $prob.Add((New-ProblemaRed "media" "Página de acceso sin cifrar" "La página pide contraseña por HTTP: la clave viaja en texto claro por la red." "Activa HTTPS en ese equipo o servicio y redirige HTTP a HTTPS." $p)) }
      if ($srv -match '/\d') { $prob.Add((New-ProblemaRed "baja" "El servidor web dice su versión" "«$srv»: ayuda a un atacante a buscar fallas conocidas de esa versión." "Oculta la versión en la configuración del servidor." $p)) }
    }
    { $_ -in 443, 8443 } {
      $c = New-Object System.Net.Sockets.TcpClient
      try {
        if ($c.ConnectAsync($h, $p).Wait(1500)) {
          $script:errTls = $null
          $ssl = New-Object System.Net.Security.SslStream($c.GetStream(), $false, ([System.Net.Security.RemoteCertificateValidationCallback] { param($s, $ce, $ch, $e) $script:errTls = "$e"; $true }))
          $ssl.ReadTimeout = 3000
          $ssl.AuthenticateAsClient($h)
          $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 $ssl.RemoteCertificate
          $banner = "TLS $($ssl.SslProtocol) · $($cert.GetNameInfo('SimpleName', $false)) · vence $($cert.NotAfter.ToString('dd-MM-yyyy'))"
          if ($cert.NotAfter -lt (Get-Date)) { $prob.Add((New-ProblemaRed "media" "Certificado vencido" "El certificado venció el $($cert.NotAfter.ToString('dd-MM-yyyy')): el navegador muestra un aviso y la gente se acostumbra a saltarlo." "Renueva el certificado." $p)) }
          if ($cert.Subject -eq $cert.Issuer) { $prob.Add((New-ProblemaRed "baja" "Certificado hecho por el mismo equipo" "Es normal en routers e impresoras, pero no prueba que el equipo sea quien dice ser." "Si es un servicio que usan personas, pon un certificado de una autoridad (o de la de tu empresa)." $p)) }
          if ("$($ssl.SslProtocol)" -in "Tls", "Tls11", "Ssl3") { $prob.Add((New-ProblemaRed "media" "Cifrado antiguo ($($ssl.SslProtocol))" "Usa una versión de TLS retirada por inseguridad." "Activa TLS 1.2 o 1.3 y apaga las anteriores." $p)) }
        }
      } catch { } finally { $c.Close() }
    }
    default { }
  }
  [pscustomobject]@{ puerto = $p; servicio = (Get-ServicioRed $p); banner = "$banner".Substring(0, [Math]::Min(160, "$banner".Length)); problemas = $prob.ToArray() }
}

function Get-EscanerRed([string]$objetivo = "") {
  $equipos = @(Get-ObjetivosBD $objetivo)
  if ($equipos.Count -gt 256) { throw "Demasiadas direcciones ($($equipos.Count)). El máximo es un rango /24." }
  $puertos = @($script:PUERTOS_RED.Keys | ForEach-Object { [int]$_ })
  # 1) Puertos abiertos: conexiones en tandas de 1500 con tiempo límite
  $todos = @(foreach ($h in $equipos) { foreach ($p in $puertos) { [pscustomobject]@{ h = $h; p = $p } } })
  $abiertos = New-Object System.Collections.Generic.List[object]
  for ($i = 0; $i -lt $todos.Count; $i += 1500) {
    $tanda = $todos[$i..([Math]::Min($i + 1499, $todos.Count - 1))]
    $intentos = @(foreach ($x in $tanda) { $c = New-Object System.Net.Sockets.TcpClient; [pscustomobject]@{ h = $x.h; p = $x.p; c = $c; t = $c.ConnectAsync($x.h, $x.p) } })
    Wait-Tareas @($intentos | ForEach-Object t) 1500
    foreach ($x in $intentos) { if ($x.t.Status -eq "RanToCompletion" -and $x.c.Connected) { $abiertos.Add($x) }; try { $x.c.Close() } catch { } }
  }
  # 2) Qué dice cada servicio
  $nombres = @{}
  if ($tareas -and $tareas["red"] -and $tareas["red"].json) { try { foreach ($e in ($tareas["red"].json | ConvertFrom-Json).equipos) { $nombres["$($e.ip)"] = "$($e.nombre)" } } catch { } }
  $orden = @{ critica = 0; alta = 1; media = 2; baja = 3 }
  $res = foreach ($g in @($abiertos.ToArray() | Select-Object -First 400 | Group-Object h)) {
    $servicios = @($g.Group | Sort-Object p | ForEach-Object { Test-PuertoRed $g.Name $_.p })
    $lista = New-Object System.Collections.Generic.List[object]
    foreach ($s in $servicios) { foreach ($x in @($s.problemas)) { if ($x) { $lista.Add($x) } } }
    # En este mismo PC: SMB versión 1 (lo que usó WannaCry) y escritorio remoto sin NLA
    if ($g.Name -eq "127.0.0.1") {
      $smb1 = $null
      try { $smb1 = (Get-SmbServerConfiguration -ErrorAction Stop).EnableSMB1Protocol } catch { $smb1 = [bool](Get-Service mrxsmb10 -ErrorAction SilentlyContinue | Where-Object StartType -ne "Disabled") }
      if ($smb1) { $lista.Add((New-ProblemaRed "alta" "SMB versión 1 activado" "Es el protocolo que usó el ransomware WannaCry para propagarse." "Desactívalo: Activar o desactivar las características de Windows → «Compatibilidad con el protocolo para compartir archivos SMB 1.0»." 445)) }
      if (@($g.Group | Where-Object p -eq 3389).Count -and (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" -ErrorAction SilentlyContinue).UserAuthentication -eq 0) {
        $lista.Add((New-ProblemaRed "alta" "Escritorio remoto sin autenticación previa (NLA)" "Cualquiera puede llegar a la pantalla de inicio de sesión y aprovechar fallas antes de poner contraseña." "Sistema → Escritorio remoto → «Requerir que los dispositivos usen NLA»." 3389))
      }
    }
    $ordenados = @($lista.ToArray() | Sort-Object { $orden["$($_.g)"] })
    [pscustomobject]@{
      ip = $g.Name; equipo = $(if ($g.Name -eq "127.0.0.1") { "Este PC" } else { "$($nombres[$g.Name])" })
      servicios = @($servicios | ForEach-Object { [pscustomobject]@{ puerto = $_.puerto; servicio = $_.servicio; banner = $_.banner } })
      problemas = $ordenados; peor = $(if ($ordenados.Count) { "$($ordenados[0].g)" } else { "" })
    }
  }
  [pscustomobject]@{ hora = (Get-Date).ToString("s"); objetivo = $(if ($objetivo) { $objetivo } else { "Este PC y los equipos de tu red" }); equipos = $equipos.Count; puertos = $puertos.Count; abiertos = $abiertos.Count; resultados = @($res) }
}
