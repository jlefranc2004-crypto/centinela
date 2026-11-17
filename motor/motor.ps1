# Motor de detección de Centinela.
# Corre en su propio hilo dentro del servidor: junta señales del equipo y de la red cada cierto tiempo,
# las compara con las reglas de reglas.json, une incidentes relacionados (correlación), los guarda y avisa.
# Se comunica con el servidor por una tabla compartida $M: publica una vista en JSON (M.vista) y recibe órdenes por una cola (M.cola).
# Necesita nucleo.ps1 cargado antes (Get-Estado, Get-Logs, Get-Forense, Get-Red).

$script:dirDatos = Join-Path $env:LOCALAPPDATA "Centinela\motor"
$script:intervalos = @{ puertos = 60; eventos = 120; sistema = 300; forense = 600; red = 900; extra = 180 }
$script:incidentes = New-Object System.Collections.Generic.List[object]
$script:senales = New-Object System.Collections.Generic.List[object]   # historial de las últimas 24 horas (para ventanas de tiempo)
$script:actividad = New-Object System.Collections.Generic.List[string]
$script:errores = New-Object System.Collections.Generic.List[string]
$script:base = @{}                                                     # regla «nuevo» -> lo que ya se conocía
$script:config = [pscustomobject]@{ notificar = $true; vigilarRed = $true; reglasApagadas = @(); excepciones = @() }
$script:marcaEventos = (Get-Date).AddHours(-24)
$script:vigilados = @{ puertos = 0; equipos = 0; inicio = 0; tareas = 0; sistema = 0 }
$script:macRouter = @{}                                                # IP del router -> última MAC vista
$script:seguridad = $false
$script:tocados = New-Object System.Collections.Generic.HashSet[string]

# ---------- Utilidades ----------
function Get-Valor($obj, [string]$k) {
  if ($null -eq $obj) { return $null }
  if ($obj -is [System.Collections.IDictionary]) { return $obj[$k] }
  $p = $obj.PSObject.Properties[$k]; if ($p) { return $p.Value }
  $null
}
function Add-Actividad([string]$texto) {
  $script:actividad.Insert(0, "$((Get-Date).ToString('HH:mm:ss'))  $texto")
  while ($script:actividad.Count -gt 60) { $script:actividad.RemoveAt($script:actividad.Count - 1) }
}
function Add-Error([string]$texto) {
  $script:errores.Insert(0, "$((Get-Date).ToString('HH:mm:ss'))  $texto")
  while ($script:errores.Count -gt 8) { $script:errores.RemoveAt($script:errores.Count - 1) }
}
function Format-Texto([string]$plantilla, $datos) {
  [regex]::Replace($plantilla, '\{(\w+)\}', {
    param($m)
    $v = Get-Valor $datos $m.Groups[1].Value
    if ($null -eq $v) { return $m.Value }
    if ($v -is [array]) { return ($v -join ", ") }
    "$v"
  })
}
function New-Senal([string]$tipo, [datetime]$hora, [hashtable]$datos, [bool]$estado) {
  [pscustomobject]@{ tipo = $tipo; hora = $hora; datos = $datos; estado = $estado }
}
function Resumir($s) {
  $d = $s.datos
  $partes = foreach ($k in @($d.Keys)) { $v = $d[$k]; if ($k -notmatch 'Txt$' -and "$v" -ne "") { "$k=$(if ($v -is [array]) { $v -join ',' } else { "$v" })" } }
  ("$($s.tipo) · " + (($partes | Select-Object -First 4) -join " · ")).Substring(0, [Math]::Min(180, ("$($s.tipo) · " + (($partes | Select-Object -First 4) -join " · ")).Length))
}

# ---------- Guardar y cargar ----------
function Save-Motor {
  try {
    New-Item -ItemType Directory -Force -Path $script:dirDatos | Out-Null
    $inc = @($script:incidentes | Select-Object -First 500)
    [IO.File]::WriteAllText((Join-Path $script:dirDatos "incidentes.json"), (ConvertTo-Json -InputObject $inc -Depth 6), [Text.Encoding]::UTF8)
    $b = @{}; foreach ($k in $script:base.Keys) { $b[$k] = @($script:base[$k]) }
    [IO.File]::WriteAllText((Join-Path $script:dirDatos "base.json"), (ConvertTo-Json -InputObject $b -Depth 4), [Text.Encoding]::UTF8)
    [IO.File]::WriteAllText((Join-Path $script:dirDatos "config.json"), (ConvertTo-Json -InputObject $script:config -Depth 4), [Text.Encoding]::UTF8)
    [IO.File]::WriteAllText((Join-Path $script:dirDatos "estado.json"), (ConvertTo-Json -InputObject @{ marcaEventos = $script:marcaEventos.ToString("o") }), [Text.Encoding]::UTF8)
    if (Get-Command Save-Respuestas -ErrorAction SilentlyContinue) { Save-Respuestas }
  } catch { Add-Error "No se pudo guardar: $($_.Exception.Message)" }
}
function Read-Json([string]$nombre) {
  $f = Join-Path $script:dirDatos $nombre
  if (Test-Path $f) { try { return ([IO.File]::ReadAllText($f) | ConvertFrom-Json) } catch { Add-Error "Archivo dañado: $nombre" } }
  $null
}
function Read-Motor {
  $script:reglas = @((Get-Content (Join-Path $root "motor\reglas.json") -Raw -Encoding UTF8 | ConvertFrom-Json).reglas)
  # Reglas propias (editor de reglas): se suman a las de Centinela
  $fp = Join-Path $script:dirDatos "reglas-propias.json"
  if (Test-Path $fp) { try { $j = [IO.File]::ReadAllText($fp) | ConvertFrom-Json; $script:reglas += @($j | Where-Object { $_.id -match '^USR-\d{3}$' -and $_.tipo -in "coincide", "nuevo", "umbral" }) } catch { Add-Error "No se pudieron leer las reglas propias: $($_.Exception.Message)" } }
  $c = Read-Json "config.json"
  if ($c) { foreach ($p in $c.PSObject.Properties) { $script:config.($p.Name) = $p.Value } }
  $script:config.reglasApagadas = @($script:config.reglasApagadas | Where-Object { $_ })
  $script:config.excepciones = @($script:config.excepciones | Where-Object { $_ })
  foreach ($i in @(Read-Json "incidentes.json")) { if ($i) { $script:incidentes.Add($i) } }
  $b = Read-Json "base.json"
  if ($b) { foreach ($p in $b.PSObject.Properties) { $h = New-Object System.Collections.Generic.HashSet[string]; foreach ($x in @($p.Value)) { [void]$h.Add("$x") }; $script:base[$p.Name] = $h } }
  $e = Read-Json "estado.json"
  if ($e -and $e.marcaEventos) { try { $script:marcaEventos = [datetime]::Parse($e.marcaEventos) } catch { } }
  # Si Centinela estuvo apagado mucho tiempo, solo se revisan las últimas 24 horas
  if ($script:marcaEventos -lt (Get-Date).AddHours(-24)) { $script:marcaEventos = (Get-Date).AddHours(-24) }
}

# ---------- Aviso de Windows ----------
function Show-Aviso([string]$titulo, [string]$texto) {
  if (-not $script:config.notificar) { return }
  try {
    [void][Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime]
    [void][Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime]
    $xml = New-Object Windows.Data.Xml.Dom.XmlDocument
    $e = [Security.SecurityElement]
    $xml.LoadXml("<toast><visual><binding template='ToastGeneric'><text>$($e::Escape($titulo))</text><text>$($e::Escape($texto))</text><text placement='attribution'>Centinela · motor de detección</text></binding></visual></toast>")
    $aviso = New-Object Windows.UI.Notifications.ToastNotification $xml
    [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe').Show($aviso)
  } catch { Add-Error "No se pudo mostrar el aviso de Windows: $($_.Exception.Message)" }
}

# ---------- Señales: qué se observa en cada fuente ----------
function Get-SenalesPuertos {
  $e = Get-Estado
  $l = foreach ($p in @($e.puertos)) {
    New-Senal "puerto" (Get-Date) @{ puerto = [int]$p.port; proc = "$($p.proc)"; pid = [int]$p.pid; exposicion = "$($p.exposicion)"; bloqueado = [bool]$p.bloqueado; conexiones = [int]$p.conexiones } $true
  }
  $script:vigilados.puertos = @($l).Count
  @($l)
}
function Get-SenalesEventos {
  $desde = $script:marcaEventos
  $r = Get-Logs -Desde $desde.AddSeconds(1)
  $script:seguridad = [bool]$r.seguridad
  $max = $desde
  $l = foreach ($ev in @($r.eventos)) {
    $h = [datetime]::Parse($ev.hora)
    if ($h -le $desde) { continue }
    if ($h -gt $max) { $max = $h }
    $d = @{}; foreach ($k in @($ev.datos.Keys)) { $d[$k] = "$($ev.datos[$k])" }
    $d.hora = $h.ToString("dd-MM HH:mm")
    New-Senal ("evento." + $ev.tipo) $h $d $false
  }
  $script:marcaEventos = $max
  @($l)
}
function Get-SenalesForense {
  $f = Get-Forense
  $l = foreach ($x in @($f.elementos)) {
    if ($x.tipo -notin "inicio", "tarea", "archivo") { continue }
    New-Senal ("forense." + $x.tipo) (Get-Date) @{ nombre = "$($x.nombre)"; comando = "$($x.comando)"; carpeta = "$($x.carpeta)"; ruta = "$($x.ruta)"; origen = "$($x.tipo)" } $true
  }
  $script:vigilados.inicio = @($l | Where-Object { $_.tipo -eq "forense.inicio" }).Count
  $script:vigilados.tareas = @($l | Where-Object { $_.tipo -eq "forense.tarea" }).Count
  @($l)
}
function Get-SenalesRed {
  $r = Get-Red -Forzar
  $l = foreach ($eq in @($r.equipos)) {
    $fab = $(if ($eq.macPrivada) { " (MAC privada: los celulares la cambian a veces, puede ser uno conocido)" } elseif ($eq.fabricante) { " ($($eq.fabricante))" } else { "" })
    $ps = @($eq.puertos | ForEach-Object { [int]$_ })
    New-Senal "red.equipo" (Get-Date) @{ ip = "$($eq.ip)"; mac = $(if ($eq.mac) { "$($eq.mac)" } else { "$($eq.ip)" }); fabricante = "$($eq.fabricante)"; fabricanteTxt = $fab; nombre = "$($eq.nombre)"; puertos = $ps; puertosTxt = $(if ($ps.Count) { $ps -join ", " } else { "ninguno" }) } $true
  }
  $script:vigilados.equipos = @($l).Count
  @($l)
}

function Get-SenalesSistema {
  $l = New-Object System.Collections.Generic.List[object]
  $ahora = Get-Date
  # Antivirus: el Centro de seguridad de Windows dice si hay alguno activo (Defender u otro)
  try {
    $avs = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction Stop)
    $activos = @($avs | Where-Object { (([int]$_.productState -shr 12) -band 0xF) -eq 1 })
    $dias = -1
    try { $m = Get-MpComputerStatus -ErrorAction Stop; if ($m.AntivirusEnabled -and $m.AntivirusSignatureLastUpdated) { $dias = [int](($ahora - $m.AntivirusSignatureLastUpdated).TotalDays) } } catch { }
    $l.Add((New-Senal "sistema.antivirus" $ahora @{ productos = (($avs | ForEach-Object { $_.displayName }) -join ", "); activo = [bool]$activos.Count; firmasDias = $dias; firmasViejas = $(if ($dias -gt 7) { "si" } else { "no" }) } $true))
  } catch { }
  foreach ($p in @(Get-NetFirewallProfile -ErrorAction SilentlyContinue)) {
    $l.Add((New-Senal "sistema.firewall" $ahora @{ perfil = "$($p.Name)"; activo = [bool]$p.Enabled } $true))
  }
  # Memorias USB y discos externos que se han conectado alguna vez
  foreach ($tipo in @(Get-ChildItem "HKLM:\SYSTEM\CurrentControlSet\Enum\USBSTOR" -ErrorAction SilentlyContinue)) {
    foreach ($inst in @(Get-ChildItem $tipo.PSPath -ErrorAction SilentlyContinue)) {
      $nombre = "$((Get-ItemProperty $inst.PSPath -ErrorAction SilentlyContinue).FriendlyName)"
      $l.Add((New-Senal "sistema.usb" $ahora @{ id = "$($tipo.PSChildName)\$($inst.PSChildName)"; nombre = $(if ($nombre) { $nombre } else { $tipo.PSChildName }) } $true))
    }
  }
  # Router: si su IP sigue igual pero cambia la dirección física (MAC), alguien puede estar haciéndose pasar por él
  $route = Get-NetRoute -DestinationPrefix 0.0.0.0/0 -ErrorAction SilentlyContinue | Sort-Object RouteMetric | Select-Object -First 1
  if ($route) {
    $gw = "$($route.NextHop)"
    $mac = "$((Get-NetNeighbor -IPAddress $gw -ErrorAction SilentlyContinue | Where-Object { $_.LinkLayerAddress -and $_.LinkLayerAddress -ne '00-00-00-00-00-00' } | Select-Object -First 1).LinkLayerAddress)"
    if ($mac) {
      $antes = $script:macRouter[$gw]
      $script:macRouter[$gw] = $mac
      $l.Add((New-Senal "sistema.router" $ahora @{ ip = $gw; mac = $mac; macAnterior = "$antes"; cambio = $(if ($antes -and $antes -ne $mac) { "si" } else { "no" }) } $true))
    }
  }
  foreach ($d in @(Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.ServerAddresses })) {
    foreach ($s in $d.ServerAddresses) { $l.Add((New-Senal "sistema.dns" $ahora @{ servidor = "$s"; interfaz = "$($d.InterfaceAlias)" } $true)) }
  }
  # Wi-Fi conectado: nombre y tipo de seguridad (la salida de netsh viene en el idioma de Windows)
  $ssid = ""; $aut = ""
  foreach ($linea in @(netsh wlan show interfaces 2>$null)) {
    if ($linea -match '^\s*SSID\s*:\s*(.+)$') { $ssid = $Matches[1].Trim() }
    elseif ($linea -match '^\s*(Authentication|Autenticaci\S+n)\s*:\s*(.+)$') { $aut = $Matches[2].Trim() }
  }
  if ($ssid) { $l.Add((New-Senal "sistema.wifi" $ahora @{ ssid = $ssid; autenticacion = $aut } $true)) }
  # Miembros del grupo Administradores (SID fijo, sirve en cualquier idioma)
  $admins = @()
  try { $admins = @(Get-LocalGroupMember -SID "S-1-5-32-544" -ErrorAction Stop | ForEach-Object { "$($_.Name)" }) }
  catch {
    try {
      $grupo = (New-Object Security.Principal.SecurityIdentifier "S-1-5-32-544").Translate([Security.Principal.NTAccount]).Value.Split("\")[-1]
      $admins = @(([ADSI]"WinNT://./$grupo,group").psbase.Invoke("Members") | ForEach-Object { $_.GetType().InvokeMember("Name", "GetProperty", $null, $_, $null) })
    } catch { }
  }
  foreach ($a in $admins) { $l.Add((New-Senal "sistema.admin" $ahora @{ nombre = "$a" } $true)) }
  $rdp = (Get-ItemProperty "HKLM:\System\CurrentControlSet\Control\Terminal Server" -ErrorAction SilentlyContinue).fDenyTSConnections
  $l.Add((New-Senal "sistema.rdp" $ahora @{ habilitado = ($rdp -eq 0) } $true))
  $script:vigilados.sistema = $l.Count
  $l.ToArray()
}

# ---------- Reglas ----------
function Test-Donde($datos, $donde) {
  if ($null -eq $donde) { return $true }
  foreach ($p in $donde.PSObject.Properties) {
    $v = Get-Valor $datos $p.Name
    $c = $p.Value
    if ($c -is [System.Management.Automation.PSCustomObject]) {
      if ($c.PSObject.Properties["en"] -and -not (@($c.en | ForEach-Object { "$_" }) -contains "$v")) { return $false }
      if ($c.PSObject.Properties["regex"] -and "$v" -notmatch $c.regex) { return $false }
      if ($c.PSObject.Properties["noRegex"] -and "$v" -match $c.noRegex) { return $false }
      if ($c.PSObject.Properties["contiene"]) {
        $hay = @($v | ForEach-Object { "$_" }); $busca = @($c.contiene | ForEach-Object { "$_" })
        if (-not @($busca | Where-Object { $hay -contains $_ }).Count) { return $false }
      }
    } elseif ("$v" -ne "$c") { return $false }
  }
  $true
}
function Test-Activa($regla) { $regla.id -notin @($script:config.reglasApagadas) }
function Get-Senal($regla) { @($regla.senal) }

function New-Incidente($regla, $datos, [string]$senalTxt, [bool]$deEstado) {
  $titulo = Format-Texto $regla.titulo $datos
  $entidad = "$($regla.id)|$titulo"
  if (@($script:config.excepciones) -contains $entidad) { return $null }
  $ahora = Get-Date
  $abierto = $script:incidentes | Where-Object { $_.entidad -eq $entidad -and $_.estado -in "abierto", "revisado" } | Select-Object -First 1
  if ($abierto) {
    $abierto.ultima = $ahora.ToString("s")
    if (-not $deEstado) {
      $abierto.veces = [int]$abierto.veces + 1
      $abierto.senales = @(@([pscustomobject]@{ hora = $ahora.ToString("dd-MM HH:mm"); texto = $senalTxt }) + @($abierto.senales) | Select-Object -First 10)
      [void]$script:tocados.Add($abierto.id)
    }
    return $abierto
  }
  $d = @{}; if ($datos -is [System.Collections.IDictionary]) { foreach ($k in $datos.Keys) { if ($datos[$k] -isnot [array]) { $d[$k] = "$($datos[$k])" } } }
  $inc = [pscustomobject]@{
    id = ([guid]::NewGuid().ToString("N")).Substring(0, 8); regla = $regla.id; nombre = $regla.nombre; gravedad = $regla.gravedad
    titulo = $titulo; detalle = (Format-Texto $regla.detalle $datos); arreglo = $regla.arreglo; mitre = $regla.mitre
    entidad = $entidad; estado = "abierto"; primera = $ahora.ToString("s"); ultima = $ahora.ToString("s"); veces = 1
    senales = @([pscustomobject]@{ hora = $ahora.ToString("dd-MM HH:mm"); texto = $senalTxt }); datos = $d
  }
  $script:incidentes.Insert(0, $inc)
  [void]$script:tocados.Add($inc.id)
  Add-Actividad "Incidente $($regla.gravedad): $titulo"
  if ($regla.gravedad -in "critica", "alta") { Show-Aviso ("Centinela: " + $(if ($regla.gravedad -eq "critica") { "incidente crítico" } else { "incidente grave" })) $titulo }
  # Motor de respuesta (respuesta.ps1): prepara las respuestas y, en modo Automático, las ejecuta
  if (Get-Command Register-Respuesta -ErrorAction SilentlyContinue) { Register-Respuesta $inc }
  $inc
}

function Invoke-Reglas($nuevas, [string[]]$tipos) {
  $ahora = Get-Date
  foreach ($s in @($nuevas | Where-Object { -not $_.estado })) { $script:senales.Add($s) }
  # Historial de 24 horas como máximo
  $limite = $ahora.AddHours(-24)
  while ($script:senales.Count -and ($script:senales[0].hora -lt $limite -or $script:senales.Count -gt 5000)) { $script:senales.RemoveAt(0) }

  foreach ($r in $script:reglas) {
    if (-not (Test-Activa $r) -or $r.tipo -eq "correlacion") { continue }
    $suyas = @($nuevas | Where-Object { (Get-Senal $r) -contains $_.tipo -or $_.tipo -eq $r.despues })
    switch ($r.tipo) {
      "coincide" {
        foreach ($s in $suyas) { if (Test-Donde $s.datos $r.donde) { [void](New-Incidente $r $s.datos (Resumir $s) $s.estado) } }
      }
      "nuevo" {
        # Solo se evalúa cuando en esta vuelta se leyó su fuente completa
        if (-not (@(Get-Senal $r) | Where-Object { $tipos -contains $_ })) { continue }
        $vistas = @($suyas | Where-Object { Test-Donde $_.datos $r.donde })
        if (-not $script:base.ContainsKey($r.id)) {
          $h = New-Object System.Collections.Generic.HashSet[string]
          foreach ($s in $vistas) { [void]$h.Add("$(Get-Valor $s.datos $r.clave)") }
          $script:base[$r.id] = $h
          Add-Actividad "Regla $($r.id) aprendió lo que ya existe ($($h.Count) elementos). Desde ahora avisará solo de lo nuevo."
          continue
        }
        foreach ($s in $vistas) {
          $k = "$(Get-Valor $s.datos $r.clave)"
          if ($script:base[$r.id].Add($k)) { [void](New-Incidente $r $s.datos (Resumir $s) $false) }
        }
      }
      "umbral" {
        foreach ($s in $suyas) {
          $g = Get-Valor $s.datos $r.agrupar
          $desde = $s.hora.AddMinutes(-[int]$r.ventanaMin)
          $n = @($script:senales | Where-Object { $_.tipo -eq $r.senal -and $_.hora -ge $desde -and $_.hora -le $s.hora -and (Get-Valor $_.datos $r.agrupar) -eq $g }).Count
          if ($n -ge [int]$r.umbral) {
            $d = @{}; foreach ($k in $s.datos.Keys) { $d[$k] = $s.datos[$k] }; $d.n = $n; $d.ventanaMin = $r.ventanaMin
            [void](New-Incidente $r $d (Resumir $s) $false)
          }
        }
      }
      "secuencia" {
        foreach ($s in @($nuevas | Where-Object { $_.tipo -eq $r.despues })) {
          $v = Get-Valor $s.datos $r.mismo
          $previo = $script:incidentes | Where-Object { $_.regla -eq $r.primero -and $_.estado -ne "ignorado" -and (Get-Valor $_.datos $r.mismo) -eq $v -and ([datetime]::Parse($_.ultima)) -ge $s.hora.AddMinutes(-[int]$r.ventanaMin) } | Select-Object -First 1
          if ($previo) { [void](New-Incidente $r $s.datos ("Después de: " + $previo.titulo) $false) }
        }
      }
    }
  }

  # Correlación: incidentes de todos los grupos dentro de la ventana, y al menos uno nuevo o actualizado en esta vuelta
  foreach ($r in @($script:reglas | Where-Object { $_.tipo -eq "correlacion" -and (Test-Activa $_) })) {
    $desde = $ahora.AddMinutes(-[int]$r.ventanaMin)
    $partes = foreach ($g in $r.grupos) {
      $script:incidentes | Where-Object { @($g) -contains $_.regla -and $_.estado -ne "ignorado" -and ([datetime]::Parse($_.ultima)) -ge $desde } | Select-Object -First 1
    }
    $partes = @($partes | Where-Object { $_ })
    if ($partes.Count -lt @($r.grupos).Count) { continue }
    if (-not @($partes | Where-Object { $script:tocados.Contains($_.id) }).Count) { continue }
    [void](New-Incidente $r @{} (($partes | ForEach-Object { $_.titulo }) -join "  +  ") $false)
  }
}

# ---------- Vista para la interfaz ----------
function Publish-Vista($M, $proximo, [int]$ciclos, $ultimoCiclo, [datetime]$inicio) {
  $hoy = (Get-Date).Date
  $vista = [pscustomobject]@{
    estado = [pscustomobject]@{
      activo = $true; inicio = $inicio.ToString("s"); ciclos = $ciclos; ultimoCiclo = $(if ($ultimoCiclo) { $ultimoCiclo.ToString("s") } else { "" })
      admin = (Test-Admin); seguridad = $script:seguridad
      proximo = [pscustomobject]@{ puertos = $proximo.puertos.ToString("s"); eventos = $proximo.eventos.ToString("s"); sistema = $proximo.sistema.ToString("s"); forense = $proximo.forense.ToString("s"); red = $(if ($script:config.vigilarRed) { $proximo.red.ToString("s") } else { "" }) }
      intervalos = $script:intervalos; vigilados = $script:vigilados
      senalesHoy = @($script:senales | Where-Object { $_.hora -ge $hoy }).Count
      aprendiendo = @($script:reglas | Where-Object { $_.tipo -eq "nuevo" -and -not $script:base.ContainsKey($_.id) } | ForEach-Object { $_.id })
      errores = @($script:errores)
    }
    incidentes = @($script:incidentes | Select-Object -First 200)
    reglas = @($script:reglas | ForEach-Object {
      $id = $_.id
      [pscustomobject]@{ id = $id; nombre = $_.nombre; gravedad = $_.gravedad; tipo = $_.tipo; requiere = "$($_.requiere)"; mitre = $_.mitre
        activa = (Test-Activa $_); disparos = @($script:incidentes | Where-Object { $_.regla -eq $id }).Count }
    })
    actividad = @($script:actividad)
    config = [pscustomobject]@{ notificar = [bool]$script:config.notificar; vigilarRed = [bool]$script:config.vigilarRed
      respuestaModo = "$($script:config.respuestaModo)"; respuestaUmbral = "$($script:config.respuestaUmbral)"; permitirAislar = [bool]$script:config.permitirAislar }
    acciones = @($(if ($script:acciones) { $script:acciones | Select-Object -First 60 }))
  }
  $M.vista = ConvertTo-Json -InputObject $vista -Depth 7 -Compress
}

# ---------- Órdenes que llegan desde la interfaz ----------
function Invoke-Orden([string]$orden, $proximo) {
  $p = $orden -split '\|'
  switch ($p[0]) {
    "ciclo" { foreach ($k in @($proximo.Keys)) { $proximo[$k] = Get-Date }; Add-Actividad "Revisión completa pedida desde la interfaz." }
    # Señal que llega de otra parte de Centinela (por ejemplo, la trampa de ransomware): JSON en Base64 con tipo y datos
    "senal" {
      try {
        $j = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($p[1])) | ConvertFrom-Json
        $datos = @{}; foreach ($x in $j.datos.PSObject.Properties) { $datos[$x.Name] = "$($x.Value)" }
        if ("$($j.tipo)" -match '^sistema\.[a-z]+$') { Invoke-Reglas @(New-Senal "$($j.tipo)" (Get-Date) $datos $false) @("$($j.tipo)") }
      } catch { Add-Error "Señal externa no válida: $($_.Exception.Message)" }
    }
    # Volver a leer las reglas (después de usar el editor de reglas)
    "recargar" {
      try { $script:reglas = @((Get-Content (Join-Path $root "motor\reglas.json") -Raw -Encoding UTF8 | ConvertFrom-Json).reglas)
        $fp = Join-Path $script:dirDatos "reglas-propias.json"
        if (Test-Path $fp) { $j = [IO.File]::ReadAllText($fp) | ConvertFrom-Json; $script:reglas += @($j | Where-Object { $_.id -match '^USR-\d{3}$' -and $_.tipo -in "coincide", "nuevo", "umbral" }) }
        Add-Actividad "Reglas recargadas: $(@($script:reglas).Count) en total." } catch { Add-Error "No se pudieron recargar las reglas: $($_.Exception.Message)" }
    }
    "incidente" {
      $inc = $script:incidentes | Where-Object { $_.id -eq $p[1] } | Select-Object -First 1
      if ($inc -and $p[2] -in "abierto", "revisado", "resuelto", "ignorar") {
        if ($p[2] -eq "ignorar") { $script:config.excepciones = @(@($script:config.excepciones) + $inc.entidad | Select-Object -Unique); $inc.estado = "ignorado"; Add-Actividad "Se marcó como normal: $($inc.titulo). No volverá a avisar." }
        else { $inc.estado = $p[2]; Add-Actividad "Incidente marcado como $($p[2]): $($inc.titulo)" }
      }
    }
    "regla" {
      if ($p[2] -eq "0") { $script:config.reglasApagadas = @(@($script:config.reglasApagadas) + $p[1] | Select-Object -Unique) }
      else { $script:config.reglasApagadas = @($script:config.reglasApagadas | Where-Object { $_ -ne $p[1] }) }
      Add-Actividad "Regla $($p[1]) $(if ($p[2] -eq '0') { 'apagada' } else { 'encendida' })."
    }
    "notificar" { $script:config.notificar = ($p[1] -eq "1"); Add-Actividad "Avisos de Windows $(if ($p[1] -eq '1') { 'encendidos' } else { 'apagados' })." }
    "vigilarRed" { $script:config.vigilarRed = ($p[1] -eq "1"); Add-Actividad "Vigilancia de la red $(if ($p[1] -eq '1') { 'encendida' } else { 'apagada' })." }
    "probar" { Show-Aviso "Centinela: aviso de prueba" "Así se verán los avisos de incidentes graves."; Add-Actividad "Se envió un aviso de prueba." }
    # Motor de respuesta
    "responder" {
      $inc = $script:incidentes | Where-Object { $_.id -eq $p[1] } | Select-Object -First 1
      $s = $(if ($inc) { @($inc.sugeridas) | Where-Object { $_ -and "$($_.n)" -eq $p[2] } | Select-Object -First 1 })
      if ($s) { [void](Invoke-Respuesta $inc $s "manual") }
    }
    "deshacer" { Undo-Respuesta $p[1] }
    "respuestaModo" {
      if ($p[1] -in "manual", "automatico") {
        $script:config.respuestaModo = $p[1]
        Add-Actividad $(if ($p[1] -eq "automatico") { "Respuesta automática encendida: Centinela actuará solo ante incidentes $(if ($script:config.respuestaUmbral -eq 'alta') { 'críticos y altos' } else { 'críticos' })." } else { "Respuesta en modo manual: Centinela solo propone, tú decides." })
      }
    }
    "respuestaUmbral" { if ($p[1] -in "critica", "alta") { $script:config.respuestaUmbral = $p[1]; Add-Actividad "La respuesta automática actuará ante incidentes $(if ($p[1] -eq 'alta') { 'críticos y altos' } else { 'solo críticos' })." } }
    "permitirAislar" { $script:config.permitirAislar = ($p[1] -eq "1"); Add-Actividad "Aislar el equipo automáticamente: $(if ($p[1] -eq '1') { 'permitido' } else { 'no permitido' })." }
  }
}

# ---------- ¿Centinela estuvo apagado? ----------
# El servidor deja un «latido» cada 2 minutos. Al arrancar se compara con la hora actual y con el último encendido
# de Windows: si Centinela dejó de funcionar sin que nadie lo cerrara desde Centinela ni se apagara el equipo, se avisa.
# Centinela no impide que lo cierren (eso es decisión del dueño del equipo), pero deja constancia.

# ¿Windows se apagó, se reinició o se cerró la sesión justo cuando Centinela dejó de latir? Con el «inicio rápido» de Windows 10 y 11
# apagar el equipo no cambia la hora de encendido, así que se mira el registro del sistema (no necesita administrador).
# Solo cuenta si pasó pocos minutos después del último latido: si alguien cerró Centinela a las 10 y el equipo se apagó
# por la noche, ese apagado no explica el hueco.
function Test-FinSesionWindows([datetime]$latido) {
  $f = "yyyy-MM-ddTHH:mm:ss.000Z"
  $t1 = $latido.AddMinutes(-3).ToUniversalTime().ToString($f); $t2 = $latido.AddMinutes(5).ToUniversalTime().ToString($f)
  $q = "*[System[TimeCreated[@SystemTime>='$t1' and @SystemTime<='$t2'] and (" +
    "(Provider[@Name='User32'] and EventID=1074) or (Provider[@Name='EventLog'] and EventID=6006) or " +
    "(Provider[@Name='Microsoft-Windows-Kernel-General'] and EventID=13) or (Provider[@Name='Microsoft-Windows-Kernel-Power'] and EventID=109) or " +
    "(Provider[@Name='Microsoft-Windows-Winlogon'] and EventID=7002))]]"
  try { [bool](Get-WinEvent -LogName System -FilterXPath $q -MaxEvents 1 -ErrorAction Stop) } catch { $false }
}
function Get-SenalesCierre {
  $dir = Join-Path $env:LOCALAPPDATA "Centinela"; $ahora = Get-Date
  $latido = $null; try { $latido = [datetime]::Parse([IO.File]::ReadAllText((Join-Path $dir "latido.txt")).Trim()) } catch { }
  $apagado = $null; try { $apagado = [IO.File]::ReadAllText((Join-Path $dir "apagado.json")) | ConvertFrom-Json } catch { }
  $encendido = $null; try { $encendido = (Get-CimInstance Win32_OperatingSystem -ErrorAction Stop).LastBootUpTime } catch { }
  $cierres = @(); try { $d = [IO.File]::ReadAllText((Join-Path $dir "cierres.json")) | ConvertFrom-Json; $cierres = @($d) } catch { }
  $nuevos = @()
  if ($latido) {
    $min = [int]($ahora - $latido).TotalMinutes
    $tipo = $(if ($apagado -and [datetime]$apagado.hora -ge $latido.AddMinutes(-3)) { "manual" } elseif ($encendido -and $encendido -gt $latido) { "equipo" }
      elseif ($min -gt 5) { $(if (Test-FinSesionWindows $latido) { "equipo" } else { "inesperado" }) } else { "" })
    if ($tipo) { $nuevos += [pscustomobject]@{ desde = $latido.ToString("s"); hasta = $ahora.ToString("s"); minutos = $min; tipo = $tipo; por = $(if ($tipo -eq "manual") { "$($apagado.por)" } else { "" }) } }
  }
  # Cierres de golpe que vio el icono de Centinela (Centinela.exe escribe una línea por cada uno)
  $f = Join-Path $dir "reinicios.log"
  if (Test-Path $f) {
    foreach ($x in @(Get-Content $f -Encoding UTF8 -ErrorAction SilentlyContinue)) { $p = "$x" -split '\|'; if ($p[0]) { $nuevos += [pscustomobject]@{ desde = $p[0]; hasta = $p[0]; minutos = 0; tipo = "reiniciado"; por = "" } } }
    Remove-Item $f -Force -ErrorAction SilentlyContinue
  }
  if ($nuevos.Count) { try { [IO.File]::WriteAllText((Join-Path $dir "cierres.json"), (ConvertTo-Json -InputObject @(@($cierres) + $nuevos | Select-Object -Last 100) -Depth 3), [Text.Encoding]::UTF8) } catch { } }
  Remove-Item (Join-Path $dir "apagado.json") -Force -ErrorAction SilentlyContinue
  try { New-Item -ItemType Directory -Force -Path $dir | Out-Null; [IO.File]::WriteAllText((Join-Path $dir "latido.txt"), $ahora.ToString("s")) } catch { }
  foreach ($c in $nuevos) {
    if ($c.tipo -eq "manual") { Add-Actividad "Centinela estuvo cerrado $($c.minutos) min (lo cerró $($c.por))." }
    elseif ($c.tipo -eq "equipo") { Add-Actividad "El equipo se apagó o reinició mientras Centinela funcionaba." }
    New-Senal "sistema.centinela" $ahora @{ tipo = $c.tipo; minutos = "$($c.minutos)"; desde = ([datetime]$c.desde).ToString("dd-MM HH:mm"); hasta = ([datetime]$c.hasta).ToString("dd-MM HH:mm"); por = "$($c.por)" } $false
  }
}

# ---------- Bucle principal ----------
function Start-Motor($M) {
  $inicio = Get-Date
  try { Read-Motor } catch { Add-Error "No se pudieron leer las reglas: $($_.Exception.Message)"; $script:reglas = @() }
  if (Get-Command Read-Respuestas -ErrorAction SilentlyContinue) {
    Read-Respuestas
    # Incidentes guardados antes de que existiera el motor de respuesta: se les calculan sus respuestas (sin ejecutarlas)
    foreach ($i in $script:incidentes) {
      if (-not $i.PSObject.Properties["sugeridas"]) { $i | Add-Member -NotePropertyName sugeridas -NotePropertyValue @(Get-Sugeridas $i) -Force }
      if (-not $i.PSObject.Properties["acciones"]) { $i | Add-Member -NotePropertyName acciones -NotePropertyValue @() -Force }
    }
  }
  Add-Actividad "Motor iniciado con $(@($script:reglas).Count) reglas$(if ($script:playbooks.Count) { " y $($script:playbooks.Count) respuestas (modo $($script:config.respuestaModo))" })."
  # ¿Centinela estuvo apagado mientras el equipo funcionaba? (reglas CEN-050 y CEN-051)
  try { $sc = @(Get-SenalesCierre); if ($sc.Count) { Invoke-Reglas $sc @("sistema.centinela") } } catch { Add-Error "No se pudo revisar si Centinela estuvo apagado: $($_.Exception.Message)" }
  # Las fuentes empiezan escalonadas para no cargar el equipo al mismo tiempo
  $proximo = @{ puertos = $inicio.AddSeconds(3); eventos = $inicio.AddSeconds(8); sistema = $inicio.AddSeconds(14); forense = $inicio.AddSeconds(20); extra = $inicio.AddSeconds(27); red = $inicio.AddSeconds(40) }
  $ciclos = 0; $ultimo = $null
  Publish-Vista $M $proximo $ciclos $ultimo $inicio
  $fuentes = [ordered]@{
    puertos = { Get-SenalesPuertos }; eventos = { Get-SenalesEventos }; sistema = { Get-SenalesSistema }; forense = { Get-SenalesForense }; red = { Get-SenalesRed }
    extra = { if (Get-Command Get-SenalesExtra -ErrorAction SilentlyContinue) { Get-SenalesExtra } }
  }
  $tipos = @{ puertos = @("puerto"); eventos = @("evento"); sistema = @("sistema.antivirus", "sistema.firewall", "sistema.usb", "sistema.router", "sistema.dns", "sistema.wifi", "sistema.admin", "sistema.rdp"); forense = @("forense.inicio", "forense.tarea", "forense.archivo"); red = @("red.equipo")
    extra = @("sistema.remoto", "sistema.certificado", "sistema.mineria", "sistema.proxy", "sistema.hosts", "sistema.exclusion") }
  while ($true) {
    $cambio = $false
    $orden = $null
    while ($M.cola.TryDequeue([ref]$orden)) { Invoke-Orden $orden $proximo; $cambio = $true }
    foreach ($f in @($fuentes.Keys)) {
      if ((Get-Date) -lt $proximo[$f]) { continue }
      $proximo[$f] = (Get-Date).AddSeconds($script:intervalos[$f])
      if ($f -eq "red" -and -not $script:config.vigilarRed) { continue }
      try {
        $script:tocados.Clear()
        $antes = $script:incidentes.Count
        $nuevas = @(& $fuentes[$f])
        Invoke-Reglas $nuevas $tipos[$f]
        $ciclos++; $ultimo = Get-Date; $cambio = $true
        $n = $script:incidentes.Count - $antes
        if ($f -ne "puertos" -or $n) { Add-Actividad "Revisión de $f`: $($nuevas.Count) señales, $n incidentes nuevos." }
      } catch { Add-Error "Falló la revisión de $f`: $($_.Exception.Message)" }
    }
    if ($cambio) { Save-Motor; Publish-Vista $M $proximo $ciclos $ultimo $inicio }
    Start-Sleep -Milliseconds 700
  }
}
