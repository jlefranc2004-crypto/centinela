# Núcleo de Centinela: funciones que leen el estado real del equipo y de la red.
# Lo usan el servidor (servidor.ps1) y el motor de detección (motor\motor.ps1), cada uno en su propio hilo.
# Necesita que antes estén definidas $root (carpeta de Centinela) y $port (puerto del servidor).

# Puertos bloqueados por Centinela. Leer el firewall es lento: se guarda 60 s en una caché
# que comparten todos los hilos del servidor ($compartido) para que un bloqueo se vea enseguida en todas las pantallas.
$script:cacheBloqueos = $(if ($compartido) { $compartido } else { @{} })
function Get-Blocked([switch]$Refresh) {
  $c = $script:cacheBloqueos
  if ($Refresh -or $null -eq $c.bloqueados -or ((Get-Date) - $c.bloqueadosHora).TotalSeconds -gt 60) {
    $c.bloqueados = @(Get-NetFirewallRule -DisplayName "Centinela bloqueo *" -ErrorAction SilentlyContinue |
      ForEach-Object { [int]($_.DisplayName -replace '\D', '') })
    $c.bloqueadosHora = Get-Date
  }
  , @($c.bloqueados)
}

$types = @{ ".html" = "text/html; charset=utf-8"; ".js" = "text/javascript"; ".css" = "text/css"; ".png" = "image/png"; ".svg" = "image/svg+xml" }
$loopback = @("127.0.0.1", "::1")

function Test-Admin {
  ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-Estado {
  $procs = @{}
  Get-Process | ForEach-Object { $procs[$_.Id] = $_.ProcessName }
  $listen = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue)
  $est = @(Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue | Where-Object { $_.RemoteAddress -notin $loopback })
  $blocked = Get-Blocked

  $ports = @($listen | Group-Object LocalPort | ForEach-Object {
    $p = [int]$_.Name
    $addrs = @($_.Group.LocalAddress | Sort-Object -Unique)
    $owner = [int]$_.Group[0].OwningProcess
    $incoming = @($est | Where-Object { $_.LocalPort -eq $p })
    [pscustomobject]@{
      port       = $p
      addrs      = $addrs
      pid        = $owner
      proc       = $procs[$owner]
      exposicion = $(if (@($addrs | Where-Object { $_ -notin $loopback }).Count) { "red" } else { "local" })
      conexiones = $incoming.Count
      remotos    = @($incoming.RemoteAddress | Sort-Object -Unique | Select-Object -First 5)
      bloqueado  = ($p -in $blocked)
    }
  } | Sort-Object port)

  $remotos = @($est | Group-Object RemoteAddress | Sort-Object Count -Descending | Select-Object -First 8 | ForEach-Object {
    [pscustomobject]@{
      ip         = $_.Name
      conexiones = $_.Count
      procesos   = @($_.Group | ForEach-Object { $procs[[int]$_.OwningProcess] } | Sort-Object -Unique)
      puertos    = @($_.Group.RemotePort | Sort-Object -Unique | Select-Object -First 4)
    }
  })

  $route = Get-NetRoute -DestinationPrefix 0.0.0.0/0 -ErrorAction SilentlyContinue | Sort-Object RouteMetric | Select-Object -First 1
  $ip = $(if ($route) { (Get-NetIPAddress -InterfaceIndex $route.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 1).IPAddress })

  [pscustomobject]@{
    equipo   = $env:COMPUTERNAME
    servidor = [int]$port
    ip      = $ip
    gateway = $route.NextHop
    admin   = (Test-Admin)
    puertos = $ports
    remotos = $remotos
    hora    = (Get-Date).ToString("HH:mm:ss")
  }
}

# ---------- Equipo: qué es este PC y qué router tiene delante ----------
# El PC se lee una vez (no cambia). El router se identifica sin salir de la red local:
# 1) UPnP: el router responde con su fabricante y modelo; 2) el título de su página web o el nombre que pide al iniciar sesión.
$script:pcInfo = $null
$script:routerInfo = $null
$script:routerAt = [datetime]::MinValue

function Get-PcInfo {
  if ($script:pcInfo) { return $script:pcInfo }
  $cs = Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue
  $enc = Get-CimInstance Win32_SystemEnclosure -ErrorAction SilentlyContinue
  $os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
  $cpu = Get-CimInstance Win32_Processor -ErrorAction SilentlyContinue | Select-Object -First 1
  $bateria = @(Get-CimInstance Win32_Battery -ErrorAction SilentlyContinue).Count -gt 0
  # Tipos de chasis portátiles según la especificación SMBIOS (8 portátil, 9 laptop, 10 notebook, 14 sub-notebook, 30-32 tableta y convertible)
  $portatil = @($enc.ChassisTypes | Where-Object { $_ -in 8, 9, 10, 11, 12, 14, 18, 21, 30, 31, 32 }).Count -gt 0
  $forma = $(if ("$($os.Caption)" -match "Server") { "servidor" } elseif ($cs.PCSystemType -eq 2 -or $portatil -or $bateria) { "laptop" } else { "escritorio" })
  $script:pcInfo = [pscustomobject]@{
    forma      = $forma
    fabricante = "$($cs.Manufacturer)".Trim()
    modelo     = "$($cs.Model)".Trim()
    sistema    = "$($os.Caption)".Replace("Microsoft ", "").Trim()
    procesador = ("$($cpu.Name)" -replace '\s+', ' ').Trim()
    memoriaGB  = [math]::Round($cs.TotalPhysicalMemory / 1GB)
  }
  $script:pcInfo
}

function Find-RouterUpnp([string]$gw) {
  $loc = $null
  try {
    $udp = New-Object System.Net.Sockets.UdpClient
    $udp.Client.ReceiveTimeout = 400
    $msg = "M-SEARCH * HTTP/1.1`r`nHOST: 239.255.255.250:1900`r`nMAN: `"ssdp:discover`"`r`nMX: 1`r`nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1`r`n`r`n"
    $bytes = [Text.Encoding]::ASCII.GetBytes($msg)
    [void]$udp.Send($bytes, $bytes.Length, (New-Object System.Net.IPEndPoint ([Net.IPAddress]::Parse("239.255.255.250")), 1900))
    $fin = (Get-Date).AddSeconds(2.5)
    $from = New-Object System.Net.IPEndPoint ([Net.IPAddress]::Any), 0
    while (-not $loc -and (Get-Date) -lt $fin) {
      try { $txt = [Text.Encoding]::ASCII.GetString($udp.Receive([ref]$from)) } catch { continue }
      # Solo se acepta la descripción que publica el propio router (la puerta de enlace)
      if ($txt -match '(?im)^LOCATION:\s*(\S+)' -and ([Uri]$Matches[1]).Host -eq $gw) { $loc = $Matches[1] }
    }
    $udp.Close()
  } catch { }
  if (-not $loc) { return $null }
  try {
    $x = [xml](Invoke-WebRequest $loc -UseBasicParsing -TimeoutSec 4).Content
    $d = $x.root.device
    [pscustomobject]@{ nombre = "$($d.friendlyName)".Trim(); fabricante = "$($d.manufacturer)".Trim(); modelo = (("$($d.modelName) $($d.modelNumber)") -replace '\s+', ' ').Trim(); fuente = "UPnP" }
  } catch { $null }
}

function Find-RouterWeb([string]$gw) {
  try {
    $r = Invoke-WebRequest "http://$gw/" -UseBasicParsing -TimeoutSec 3 -MaximumRedirection 2
    $html = "$($r.Content)"
    # Muchos routers escriben su modelo en el código de la página de inicio de sesión
    $modelo = ""
    foreach ($patron in @("ProductName\s*=\s*['""]([^'""]{2,40})['""]", "(?:modelName|model_name|ModelName|DeviceModel|devModel)\s*[=:]\s*['""]([^'""]{2,40})['""]", "<title[^>]*>\s*([^<]{2,80}?)\s*</title>")) {
      if ($html -match $patron) { $modelo = $Matches[1].Trim(); break }
    }
    $fabricante = switch -Regex ($html + " " + $modelo) {
      'Cuscss|EchoLife|HG8\d|EG8\d|HS8\d|Huawei' { "Huawei"; break }
      'ZXHN|ZTE' { "ZTE"; break }
      'TP-?LINK|Archer' { "TP-Link"; break }
      'Nokia|G-240|G-140' { "Nokia"; break }
      'MikroTik|RouterOS' { "MikroTik"; break }
      'Ubiquiti|UniFi' { "Ubiquiti"; break }
      'Netgear|NETGEAR' { "Netgear"; break }
      'Mercusys' { "Mercusys"; break }
      'Tenda' { "Tenda"; break }
      'Arris|ARRIS' { "Arris"; break }
      default { "" }
    }
    if ($modelo) { return [pscustomobject]@{ nombre = ""; fabricante = $fabricante; modelo = $modelo; fuente = "página del router" } }
  } catch {
    # Muchos routers piden usuario y contraseña y dicen su modelo en ese aviso (realm)
    $auth = $(try { $_.Exception.Response.Headers["WWW-Authenticate"] } catch { $null })
    if ($auth -match 'realm="([^"]{2,80})"') { return [pscustomobject]@{ nombre = $Matches[1]; fabricante = ""; modelo = ""; fuente = "inicio de sesión del router" } }
  }
  $null
}

function Get-Equipo {
  $route = Get-NetRoute -DestinationPrefix 0.0.0.0/0 -ErrorAction SilentlyContinue | Sort-Object RouteMetric | Select-Object -First 1
  $gw = "$($route.NextHop)"
  if ($gw -and (-not $script:routerInfo -or ((Get-Date) - $script:routerAt).TotalMinutes -gt 10 -or $script:routerInfo.ip -ne $gw)) {
    $info = Find-RouterUpnp $gw
    if (-not $info) { $info = Find-RouterWeb $gw }
    $mac = "$((Get-NetNeighbor -IPAddress $gw -ErrorAction SilentlyContinue | Where-Object { $_.LinkLayerAddress -and $_.LinkLayerAddress -ne '00-00-00-00-00-00' } | Select-Object -First 1).LinkLayerAddress)"
    $script:routerInfo = [pscustomobject]@{
      ip = $gw; mac = $mac
      nombre = $(if ($info) { $info.nombre } else { "" }); fabricante = $(if ($info) { $info.fabricante } else { "" })
      modelo = $(if ($info) { $info.modelo } else { "" }); fuente = $(if ($info) { $info.fuente } else { "" })
    }
    $script:routerAt = Get-Date
  }
  [pscustomobject]@{ equipo = $env:COMPUTERNAME; pc = (Get-PcInfo); router = $script:routerInfo }
}

# ---------- Red local: qué otros equipos están conectados ----------
# 1) Pregunta a cada dirección de la red (/24) para que Windows registre quién responde (tabla de vecinos ARP).
# 2) Fabricante por la MAC según la lista oficial del IEEE (se descarga una vez y se guarda).
# 3) Nombre en la red (DNS inverso), lo que el equipo dice de sí mismo por UPnP y algunos puertos que delatan su tipo.
$script:redCache = $null
$script:redAt = [datetime]::MinValue
$script:oui = $null
$puertosSonda = @(22, 80, 135, 139, 443, 445, 554, 631, 3389, 5000, 8008, 8009, 8080, 9100, 62078)

function Get-Fabricantes {
  if ($script:oui) { return $script:oui }
  $dir = Join-Path $env:LOCALAPPDATA "Centinela"
  $lista = Join-Path $dir "fabricantes.txt"
  if (-not (Test-Path $lista)) {
    try {
      New-Item -ItemType Directory -Force -Path $dir | Out-Null
      $csv = Join-Path $dir "oui.csv"
      Invoke-WebRequest "https://standards-oui.ieee.org/oui/oui.csv" -UseBasicParsing -TimeoutSec 60 -UserAgent "Mozilla/5.0 (Centinela)" -OutFile $csv
      $salida = New-Object System.Collections.Generic.List[string]
      foreach ($l in [IO.File]::ReadLines($csv)) {
        if ($l -match '^MA-[LMS],([0-9A-F]{6,9}),(?:"([^"]*)"|([^,]*))') { $salida.Add($Matches[1] + "`t" + ("$($Matches[2])$($Matches[3])").Trim()) }
      }
      [IO.File]::WriteAllLines($lista, $salida)
      Remove-Item $csv -ErrorAction SilentlyContinue
    } catch { }
  }
  $map = @{}
  if (Test-Path $lista) { foreach ($l in [IO.File]::ReadLines($lista)) { $t = $l.IndexOf("`t"); if ($t -gt 0) { $map[$l.Substring(0, $t)] = $l.Substring($t + 1) } } }
  $script:oui = $map
  $map
}

function Find-Fabricante([string]$mac, $map) {
  $hex = ($mac -replace '[^0-9A-Fa-f]', '').ToUpper()
  if ($hex.Length -lt 6) { return "" }
  foreach ($n in 9, 7, 6) { $k = $hex.Substring(0, $n); if ($map.ContainsKey($k)) { return $map[$k] } }
  ""
}

function Wait-Tareas($tareas, [int]$ms) {
  $arr = [System.Threading.Tasks.Task[]]@($tareas | Where-Object { $_ })
  if ($arr.Count) { try { [void][System.Threading.Tasks.Task]::WaitAll($arr, $ms) } catch { } }
}

function Find-Upnp([string]$prefijo) {
  # Todos los equipos UPnP de la red describen su fabricante, modelo y tipo (TV, impresora, consola…)
  $lugares = @{}
  try {
    $udp = New-Object System.Net.Sockets.UdpClient
    $udp.Client.ReceiveTimeout = 300
    $msg = "M-SEARCH * HTTP/1.1`r`nHOST: 239.255.255.250:1900`r`nMAN: `"ssdp:discover`"`r`nMX: 2`r`nST: ssdp:all`r`n`r`n"
    $b = [Text.Encoding]::ASCII.GetBytes($msg)
    $destino = New-Object System.Net.IPEndPoint ([Net.IPAddress]::Parse("239.255.255.250")), 1900
    [void]$udp.Send($b, $b.Length, $destino); [void]$udp.Send($b, $b.Length, $destino)
    $fin = (Get-Date).AddSeconds(3)
    $de = New-Object System.Net.IPEndPoint ([Net.IPAddress]::Any), 0
    while ((Get-Date) -lt $fin) {
      try { $txt = [Text.Encoding]::ASCII.GetString($udp.Receive([ref]$de)) } catch { continue }
      if ($txt -match '(?im)^LOCATION:\s*(\S+)') {
        $u = $null
        if ([Uri]::TryCreate($Matches[1], [UriKind]::Absolute, [ref]$u) -and $u.Host.StartsWith($prefijo) -and -not $lugares.ContainsKey($u.Host)) { $lugares[$u.Host] = $u.AbsoluteUri }
      }
    }
    $udp.Close()
  } catch { }
  $descargas = @{}
  foreach ($h in @($lugares.Keys | Select-Object -First 20)) { $wc = New-Object System.Net.WebClient; $descargas[$h] = $wc.DownloadStringTaskAsync($lugares[$h]) }
  Wait-Tareas $descargas.Values 3500
  $res = @{}
  foreach ($h in $descargas.Keys) {
    $t = $descargas[$h]
    if ($t.Status -ne "RanToCompletion") { continue }
    try {
      $d = ([xml]$t.Result).root.device
      $res[$h] = [pscustomobject]@{ nombre = "$($d.friendlyName)".Trim(); fabricante = "$($d.manufacturer)".Trim(); modelo = (("$($d.modelName) $($d.modelNumber)") -replace '\s+', ' ').Trim(); tipo = "$($d.deviceType)" }
    } catch { }
  }
  $res
}

function Get-Red([switch]$Forzar) {
  if (-not $Forzar -and $script:redCache -and ((Get-Date) - $script:redAt).TotalMinutes -lt 3) { return $script:redCache }
  $route = Get-NetRoute -DestinationPrefix 0.0.0.0/0 -ErrorAction SilentlyContinue | Sort-Object RouteMetric | Select-Object -First 1
  if (-not $route) { return [pscustomobject]@{ equipos = @(); red = ""; hora = (Get-Date).ToString("HH:mm:ss"); error = "Sin red" } }
  $miIp = (Get-NetIPAddress -InterfaceIndex $route.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 1).IPAddress
  $gw = "$($route.NextHop)"
  # Se revisa la red /24 del equipo (hasta 254 direcciones)
  $prefijo = ($miIp -split '\.')[0..2] -join '.'
  $pings = @{}
  foreach ($i in 1..254) { $ipx = "$prefijo.$i"; if ($ipx -ne $miIp) { $pings[$ipx] = (New-Object System.Net.NetworkInformation.Ping).SendPingAsync($ipx, 800) } }
  Wait-Tareas $pings.Values 2500
  Start-Sleep -Milliseconds 400
  # Todas las tarjetas de red de este PC (Wi-Fi, cable, virtuales): no se cuentan como otros equipos
  $propiasIp = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | ForEach-Object { $_.IPAddress })
  $propiasMac = @(Get-NetAdapter -ErrorAction SilentlyContinue | ForEach-Object { "$($_.MacAddress)" })
  $vecinos = @{}
  # Se leen todas las tarjetas (Wi-Fi y cable): el mismo equipo puede estar registrado en cualquiera
  foreach ($n in @(Get-NetNeighbor -AddressFamily IPv4 -ErrorAction SilentlyContinue)) {
    $mac = "$($n.LinkLayerAddress)"
    if ($vecinos[$n.IPAddress]) { continue }
    if (-not $n.IPAddress.StartsWith("$prefijo.") -or $n.IPAddress -in $propiasIp -or $mac -in $propiasMac -or $n.IPAddress.EndsWith(".255")) { continue }
    if ($n.State -in "Unreachable", "Incomplete" -or -not $mac -or $mac -match '^(00-00-00-00-00-00|FF-FF-FF-FF-FF-FF|01-00-5E)') { continue }
    $vecinos[$n.IPAddress] = $mac
  }
  foreach ($k in $pings.Keys) { $t = $pings[$k]; if ($t.Status -eq "RanToCompletion" -and $t.Result.Status -eq "Success" -and -not $vecinos.ContainsKey($k) -and $k -notin $propiasIp) { $vecinos[$k] = "" } }
  $ips = @($vecinos.Keys | Sort-Object { [int](($_ -split '\.')[3]) } | Select-Object -First 64)
  # Nombre de cada equipo en la red (lo registra el router al darle su IP)
  $dns = @{}
  foreach ($h in $ips) { $dns[$h] = [System.Net.Dns]::GetHostEntryAsync($h) }
  Wait-Tareas $dns.Values 2500
  # Puertos que delatan el tipo de equipo (una conexión rápida, sin enviar datos)
  $sondas = New-Object System.Collections.Generic.List[object]
  foreach ($h in $ips) { foreach ($p in $puertosSonda) { $c = New-Object System.Net.Sockets.TcpClient; $sondas.Add([pscustomobject]@{ h = $h; p = $p; c = $c; t = $c.ConnectAsync($h, $p) }) } }
  Wait-Tareas ($sondas | ForEach-Object { $_.t }) 1500
  $abiertos = @{}
  foreach ($s in $sondas) { if ($s.t.Status -eq "RanToCompletion" -and $s.c.Connected) { $abiertos[$s.h] = @($abiertos[$s.h]) + $s.p | Where-Object { $_ } }; try { $s.c.Close() } catch { } }
  $upnp = Find-Upnp "$prefijo."
  $fab = Get-Fabricantes
  $equipos = foreach ($h in $ips) {
    $mac = $vecinos[$h]
    $t = $dns[$h]
    $nombre = $(if ($t.Status -eq "RanToCompletion" -and $t.Result.HostName -and $t.Result.HostName -ne $h) { ($t.Result.HostName -split '\.')[0] } else { "" })
    # Segundo carácter de la MAC en 2, 6, A o E: dirección privada aleatoria (iPhone y Android la usan por defecto)
    $privada = $mac -match '^.[26AEae]'
    [pscustomobject]@{
      ip = $h; mac = $mac; fabricante = $(if ($mac -and -not $privada) { Find-Fabricante $mac $fab } else { "" }); macPrivada = [bool]$privada
      nombre = $nombre; puertos = @($abiertos[$h] | Sort-Object); upnp = $upnp[$h]; esRouter = ($h -eq $gw)
      respondePing = ($pings[$h].Status -eq "RanToCompletion" -and $pings[$h].Result.Status -eq "Success")
    }
  }
  $script:redCache = [pscustomobject]@{ red = "$prefijo.0/24"; miIp = $miIp; router = $gw; equipos = @($equipos); hora = (Get-Date).ToString("HH:mm:ss"); fabricantes = $fab.Count }
  $script:redAt = Get-Date
  $script:redCache
}

# ---------- Logs: eventos de Windows de los últimos 14 días ----------
function Get-Logs([datetime]$Desde = (Get-Date).AddDays(-14)) {
  $desde = $Desde
  $admin = Test-Admin
  $ev = New-Object System.Collections.Generic.List[object]
  $add = { param($t, $id, $tipo, $datos) $ev.Add([pscustomobject]@{ hora = $t.ToString("s"); id = $id; tipo = $tipo; datos = $datos }) }
  $seguridad = $false
  if ($admin) {
    try {
      $sec = Get-WinEvent -FilterHashtable @{ LogName = "Security"; Id = 4625, 4624, 4720, 4732, 1102; StartTime = $desde } -MaxEvents 4000 -ErrorAction Stop
      $seguridad = $true
      foreach ($e in $sec) {
        $p = $e.Properties
        switch ($e.Id) {
          4625 { & $add $e.TimeCreated 4625 "fallo" @{ usuario = "$($p[5].Value)"; ip = "$($p[19].Value)"; tipo = "$($p[10].Value)" } }
          4624 { if ("$($p[8].Value)" -in "3", "10" -and "$($p[18].Value)" -notin "-", "127.0.0.1", "::1", "") { & $add $e.TimeCreated 4624 "exito" @{ usuario = "$($p[5].Value)"; ip = "$($p[18].Value)"; tipo = "$($p[8].Value)" } } }
          4720 { & $add $e.TimeCreated 4720 "usuario" @{ usuario = "$($p[0].Value)"; por = "$($p[4].Value)" } }
          4732 { & $add $e.TimeCreated 4732 "grupo" @{ miembro = "$($p[0].Value)"; grupo = "$($p[2].Value)"; por = "$($p[6].Value)" } }
          1102 { & $add $e.TimeCreated 1102 "borrado" @{ registro = "Seguridad"; por = "$($p[1].Value)" } }
        }
      }
    } catch { }
  }
  try { Get-WinEvent -FilterHashtable @{ LogName = "System"; Id = 7045; StartTime = $desde } -MaxEvents 200 -ErrorAction Stop | ForEach-Object {
      & $add $_.TimeCreated 7045 "servicio" @{ nombre = "$($_.Properties[0].Value)"; ruta = "$($_.Properties[1].Value)"; inicio = "$($_.Properties[3].Value)"; cuenta = "$($_.Properties[4].Value)" } } } catch { }
  try { Get-WinEvent -FilterHashtable @{ LogName = "System"; Id = 104; StartTime = $desde } -MaxEvents 50 -ErrorAction Stop | ForEach-Object {
      & $add $_.TimeCreated 104 "borrado" @{ registro = ("$($_.Message)" -split "`n")[0]; por = "$($_.Properties[0].Value)" } } } catch { }
  # 4104: se descartan los bloques del propio Centinela, los de Windows y los módulos CDXML que Windows genera solo.
  # Un bloque largo llega en varias partes con el mismo ScriptBlockId: si una parte es interna, se descartan todas.
  try {
    $ps = @(Get-WinEvent -FilterHashtable @{ LogName = "Microsoft-Windows-PowerShell/Operational"; Id = 4104; Level = 3; StartTime = $desde } -MaxEvents 400 -ErrorAction Stop)
    $interno = '__cmdletization|Microsoft\.PowerShell\.Cmdletization|\$script:MyModule|cdxml|Microsoft\.Management\.Infrastructure\.CimInstance'
    $propio = $root; $win = $env:windir
    $malos = @{}
    foreach ($e in $ps) {
      $ruta = "$($e.Properties[4].Value)"
      if ("$($e.Properties[2].Value)" -match $interno -or ($ruta -and ($ruta.StartsWith($propio, "OrdinalIgnoreCase") -or $ruta.StartsWith($win, "OrdinalIgnoreCase")))) { $malos["$($e.Properties[3].Value)"] = $true }
    }
    # Windows marca como «sospechoso» cualquier script con ciertas palabras (Add-Type, Base64…), también scripts
    # normales de administración. Por eso es solo un aviso para revisar: las amenazas reales las detecta el
    # antivirus, que tiene las firmas, y Centinela las recibe por sus eventos (regla CEN-008).
    $n = 0
    foreach ($e in $ps) {
      if ($malos["$($e.Properties[3].Value)"] -or $n -ge 50) { continue }
      $s = "$($e.Properties[2].Value)"; $n++
      & $add $e.TimeCreated 4104 "powershell" @{ script = $s.Substring(0, [Math]::Min(220, $s.Length)); ruta = "$($e.Properties[4].Value)" }
    }
  } catch { }
  try { Get-WinEvent -FilterHashtable @{ LogName = "Microsoft-Windows-Windows Defender/Operational"; Id = 1116, 1117; StartTime = $desde } -MaxEvents 50 -ErrorAction Stop | ForEach-Object {
      & $add $_.TimeCreated $_.Id "defender" @{ detalle = (("$($_.Message)" -split "`n") | Select-Object -First 6) -join " " } } } catch { }
  [pscustomobject]@{ admin = $admin; seguridad = $seguridad; desde = $desde.ToString("s"); eventos = $ev.ToArray() }
}

# ---------- Forense: línea de tiempo de este equipo ----------
function Get-Forense {
  $desde = (Get-Date).AddDays(-7)
  $it = New-Object System.Collections.Generic.List[object]
  foreach ($dir in @("$env:USERPROFILE\Downloads", "$env:USERPROFILE\Desktop")) {
    Get-ChildItem $dir -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -gt $desde } | Select-Object -First 150 | ForEach-Object {
      $it.Add([pscustomobject]@{ tipo = "archivo"; hora = $_.LastWriteTime.ToString("s"); nombre = $_.Name; ruta = $_.FullName; tam = $_.Length; carpeta = (Split-Path $dir -Leaf) }) }
  }
  foreach ($k in @("HKCU:\Software\Microsoft\Windows\CurrentVersion\Run", "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run", "HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run")) {
    $props = Get-ItemProperty $k -ErrorAction SilentlyContinue
    if ($props) { $props.PSObject.Properties | Where-Object { $_.Name -notlike "PS*" } | ForEach-Object {
      $it.Add([pscustomobject]@{ tipo = "inicio"; hora = $null; nombre = $_.Name; comando = "$($_.Value)"; ambito = $(if ($k -like "HKCU*") { "Solo tu usuario" } else { "Todo el equipo" }) }) } }
  }
  Get-ChildItem "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup" -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne "desktop.ini" } | ForEach-Object {
    $it.Add([pscustomobject]@{ tipo = "inicio"; hora = $_.LastWriteTime.ToString("s"); nombre = $_.Name; comando = $_.FullName; ambito = "Carpeta de inicio" }) }
  # \SoftLanding\ son tareas de Windows para sus avisos y sugerencias: no las crea el usuario ni un programa
  Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskPath -notlike "\Microsoft*" -and $_.TaskPath -notlike "\SoftLanding\*" } | ForEach-Object {
    $a = @($_.Actions)[0]
    $fecha = $null; if ($_.Date) { try { $fecha = ([datetime]$_.Date).ToString("s") } catch { } }
    $it.Add([pscustomobject]@{ tipo = "tarea"; hora = $fecha; nombre = $_.TaskName; comando = "$($a.Execute) $($a.Arguments)".Trim(); autor = "$($_.Author)"; estado = "$($_.State)" }) }
  $limite = (Get-Date).AddDays(-30)
  foreach ($k in @("HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*", "HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*", "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*")) {
    Get-ItemProperty $k -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -and $_.InstallDate -match '^\d{8}$' } | ForEach-Object {
      $d = [datetime]::MinValue; [void][datetime]::TryParseExact($_.InstallDate, "yyyyMMdd", $null, [Globalization.DateTimeStyles]::None, [ref]$d)
      if ($d -gt $limite) { $it.Add([pscustomobject]@{ tipo = "programa"; hora = $d.ToString("s"); nombre = "$($_.DisplayName)"; editor = "$($_.Publisher)" }) } }
  }
  [pscustomobject]@{ equipo = $env:COMPUTERNAME; desde = $desde.ToString("s"); elementos = $it.ToArray() }
}

# ---------- Redirecciones de un enlace (solo cabeceras, sin descargar la página) ----------
function Test-Interna([string]$hostName) {
  try { $ips = [Net.Dns]::GetHostAddresses($hostName) } catch { return "noexiste" }
  foreach ($ip in $ips) {
    $s = $ip.ToString()
    if ($ip.IsIPv6LinkLocal -or [Net.IPAddress]::IsLoopback($ip) -or $s -match '^(10\.|127\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.|0\.)' -or $s -match '^(fc|fd|::1$)') { return $true }
  }
  return $false
}
function Get-Redirects([string]$url) {
  $cadena = New-Object System.Collections.Generic.List[object]
  for ($i = 0; $i -lt 6; $i++) {
    $u = $null
    if (-not [Uri]::TryCreate($url, [UriKind]::Absolute, [ref]$u) -or $u.Scheme -notin "http", "https") { $cadena.Add(@{ url = $url; estado = "URL no válida" }); break }
    $red = Test-Interna $u.Host
    if ($red -eq "noexiste") { $cadena.Add(@{ url = $url; estado = "El dominio no existe" }); break }
    if ($red) { $cadena.Add(@{ url = $url; estado = "No se sigue: apunta a una red interna" }); break }
    try {
      $req = [Net.HttpWebRequest]::Create($u)
      $req.Method = "HEAD"; $req.AllowAutoRedirect = $false; $req.Timeout = 6000; $req.UserAgent = "Mozilla/5.0 Centinela"
      $res = $req.GetResponse(); $code = [int]$res.StatusCode; $loc = $res.Headers["Location"]; $res.Close()
    } catch [Net.WebException] {
      if ($_.Exception.Response) { $code = [int]$_.Exception.Response.StatusCode; $loc = $_.Exception.Response.Headers["Location"] }
      else { $cadena.Add(@{ url = $url; estado = "Sin respuesta: $($_.Exception.Status)" }); break }
    }
    $cadena.Add(@{ url = $url; estado = $code })
    if ($code -ge 300 -and $code -lt 400 -and $loc) { $url = ([Uri]::new($u, $loc)).AbsoluteUri } else { break }
  }
  [pscustomobject]@{ cadena = $cadena.ToArray(); final = $url }
}

function Send-Json($ctx, $obj) {
  $bytes = [Text.Encoding]::UTF8.GetBytes(($obj | ConvertTo-Json -Depth 7 -Compress))
  $ctx.Response.ContentType = "application/json; charset=utf-8"
  $ctx.Response.OutputStream.Write($bytes, 0, $bytes.Length)
}

function Invoke-Firewall($ctx, [string]$accion) {
  # La cabecera propia obliga a que la petición venga de la interfaz de Centinela (otras páginas web no pueden enviarla).
  if ($ctx.Request.HttpMethod -ne "POST" -or $ctx.Request.Headers["X-Centinela"] -ne "1") { $ctx.Response.StatusCode = 403; return }
  $p = 0
  if (-not [int]::TryParse($ctx.Request.QueryString["port"], [ref]$p) -or $p -lt 1 -or $p -gt 65535) { $ctx.Response.StatusCode = 400; return }
  $name = "Centinela bloqueo $p"
  $cmd = if ($accion -eq "cerrar") { "New-NetFirewallRule -DisplayName `"$name`" -Direction Inbound -Protocol TCP -LocalPort $p -Action Block" } else { "Remove-NetFirewallRule -DisplayName `"$name`"" }
  if (-not (Test-Admin)) { Send-Json $ctx @{ ok = $false; needAdmin = $true; cmd = $cmd }; return }
  try {
    if ($accion -eq "cerrar") {
      if (-not (Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue)) {
        New-NetFirewallRule -DisplayName $name -Direction Inbound -Protocol TCP -LocalPort $p -Action Block | Out-Null
      }
    } else {
      Remove-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue
    }
    Get-Blocked -Refresh | Out-Null
    Send-Json $ctx @{ ok = $true }
  } catch { Send-Json $ctx @{ ok = $false; error = $_.Exception.Message } }
}

