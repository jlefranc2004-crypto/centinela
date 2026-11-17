# Firewall de Centinela: cómo está el Firewall de Windows, qué reglas creó Centinela y qué reglas dejan entrar
# por puertos peligrosos. Permite bloquear un programa, una IP o un puerto con una regla propia (grupo «Centinela»).
# Crear o quitar reglas necesita abrir Centinela como administrador de Windows.

$script:GRUPO_FW = "Centinela"
$script:PUERTOS_RIESGO = @{ 21 = "FTP"; 23 = "Telnet"; 135 = "RPC"; 139 = "NetBIOS"; 445 = "Carpetas compartidas (SMB)"; 1433 = "SQL Server"; 3306 = "MySQL"; 3389 = "Escritorio remoto"; 5432 = "PostgreSQL"; 5900 = "VNC"; 5985 = "Administración remota (WinRM)"; 6379 = "Redis"; 27017 = "MongoDB" }

function Get-FiltrosRegla($regla) {
  $app = $regla | Get-NetFirewallApplicationFilter -ErrorAction SilentlyContinue
  $dir = $regla | Get-NetFirewallAddressFilter -ErrorAction SilentlyContinue
  $pue = $regla | Get-NetFirewallPortFilter -ErrorAction SilentlyContinue
  [pscustomobject]@{
    programa = $(if ($app -and "$($app.Program)" -ne "Any") { "$($app.Program)" } else { "" })
    ip = $(if ($dir -and "$($dir.RemoteAddress)" -ne "Any") { "$($dir.RemoteAddress)" } else { "" })
    puerto = $(if ($pue -and "$($pue.LocalPort)" -ne "Any") { "$($pue.LocalPort)" } elseif ($pue -and "$($pue.RemotePort)" -ne "Any") { "$($pue.RemotePort)" } else { "" })
    protocolo = $(if ($pue) { "$($pue.Protocol)" } else { "" })
  }
}

function Get-FirewallCentinela($d) {
  $perfiles = @(Get-NetFirewallProfile -ErrorAction SilentlyContinue | ForEach-Object {
      [pscustomobject]@{ nombre = "$($_.Name)"; activo = [bool]$_.Enabled; entrada = "$($_.DefaultInboundAction)"; salida = "$($_.DefaultOutboundAction)" } })
  $activo = @(Get-NetConnectionProfile -ErrorAction SilentlyContinue | ForEach-Object { "$($_.NetworkCategory)" -replace 'DomainAuthenticated', 'Domain' })
  # Reglas de Centinela: las nuevas (grupo Centinela) y las de «cerrar puerto» de la pantalla Red
  $propias = @(Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object { $_.Group -eq $script:GRUPO_FW -or $_.DisplayName -like "Centinela*" } | ForEach-Object {
      $f = Get-FiltrosRegla $_
      [pscustomobject]@{ id = "$($_.Name)"; nombre = "$($_.DisplayName)"; direccion = $(if ("$($_.Direction)" -eq "Inbound") { "entrada" } else { "salida" })
        accion = $(if ("$($_.Action)" -eq "Block") { "bloquear" } else { "permitir" }); activa = ("$($_.Enabled)" -eq "True"); descripcion = "$($_.Description)"
        programa = $f.programa; ip = $f.ip; puerto = $f.puerto; protocolo = $f.protocolo }
    })
  # Reglas que dejan entrar desde cualquier lugar por puertos peligrosos (de cualquier programa)
  $riesgos = @()
  try {
    $abiertas = @(Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True -ErrorAction Stop)
    $puertos = @{}; foreach ($pf in @(Get-NetFirewallPortFilter -All -ErrorAction SilentlyContinue)) { $puertos["$($pf.InstanceID)"] = $pf }
    $direcciones = @{}; foreach ($af in @(Get-NetFirewallAddressFilter -All -ErrorAction SilentlyContinue)) { $direcciones["$($af.InstanceID)"] = $af }
    foreach ($r in $abiertas) {
      $pf = $puertos["$($r.Name)"]; if (-not $pf) { continue }
      $lp = "$($pf.LocalPort)"; if ($lp -eq "Any" -or -not $lp) { continue }
      $remota = "$($direcciones["$($r.Name)"].RemoteAddress)"
      foreach ($p in @($lp -split ',')) {
        $n = 0; if (-not [int]::TryParse($p.Trim(), [ref]$n) -or -not $script:PUERTOS_RIESGO.ContainsKey($n)) { continue }
        $riesgos += [pscustomobject]@{ regla = "$($r.DisplayName)"; puerto = $n; servicio = $script:PUERTOS_RIESGO[$n]; desde = $(if ($remota -in "Any", "", "LocalSubnet") { $(if ($remota -eq "LocalSubnet") { "tu red local" } else { "cualquier lugar" }) } else { $remota }); perfiles = "$($r.Profile)" }
      }
    }
  } catch { }
  [pscustomobject]@{ admin = (Test-Admin); perfiles = $perfiles; redActual = ($activo -join ", "); reglas = @($propias); riesgos = @($riesgos | Sort-Object puerto -Unique | Select-Object -First 40) }
}

function New-BloqueoCentinela($d) {
  if (-not (Test-Admin)) { return @{ ok = $false; necesitaAdmin = $true; mensaje = "Para crear reglas en el Firewall de Windows, abre Centinela como administrador (iniciar-admin.cmd)." } }
  $tipo = "$($d.tipo)"; $valor = "$($d.valor)".Trim().Trim('"')
  $entrada = "$($d.direccion)" -eq "entrada"
  $p = @{}; $que = ""
  switch ($tipo) {
    "programa" {
      if ($valor -notmatch '\.exe$' -or -not (Test-Path -LiteralPath $valor -PathType Leaf)) { return @{ ok = $false; mensaje = "Escribe la ruta completa de un programa .exe que exista (por ejemplo C:\Program Files\App\app.exe)." } }
      if ($valor -match '\\Windows\\System32\\(svchost|lsass|services|wininit|csrss)\.exe$') { return @{ ok = $false; mensaje = "Ese programa es parte de Windows: bloquearlo dejaría el equipo sin red o sin arrancar." } }
      $p.Program = $valor; $que = "programa $(Split-Path $valor -Leaf)"
    }
    "ip" {
      $ip = ($valor -split '/')[0]; $x = $null
      if (-not [Net.IPAddress]::TryParse($ip, [ref]$x) -or $valor -notmatch '^[0-9a-fA-F:.]+(/\d{1,3})?$') { return @{ ok = $false; mensaje = "Escribe una IP (203.0.113.7) o un rango (203.0.113.0/24)." } }
      if ([Net.IPAddress]::IsLoopback($x) -or $ip -in "0.0.0.0", "::") { return @{ ok = $false; mensaje = "Esa dirección es este mismo equipo o «todas»: no se puede bloquear." } }
      $gw = "$((Get-NetRoute -DestinationPrefix 0.0.0.0/0 -ErrorAction SilentlyContinue | Sort-Object RouteMetric | Select-Object -First 1).NextHop)"
      if ($ip -eq $gw) { return @{ ok = $false; mensaje = "Esa IP es tu router: bloquearla te dejaría sin Internet." } }
      $p.RemoteAddress = $valor; $que = "IP $valor"
    }
    "puerto" {
      $n = 0
      if (-not [int]::TryParse($valor, [ref]$n) -or $n -lt 1 -or $n -gt 65535) { return @{ ok = $false; mensaje = "Escribe un número de puerto entre 1 y 65535." } }
      if ("$n" -eq "$port") { return @{ ok = $false; mensaje = "Ese es el puerto de Centinela." } }
      $p.Protocol = "TCP"; if ($entrada) { $p.LocalPort = $n } else { $p.RemotePort = $n }; $que = "puerto $n"
    }
    default { return @{ ok = $false; mensaje = "Tipo de bloqueo desconocido." } }
  }
  $nombre = "Centinela · Bloquear $que ($(if ($entrada) { 'entrada' } else { 'salida' }))"
  if (Get-NetFirewallRule -DisplayName $nombre -ErrorAction SilentlyContinue) { return @{ ok = $true; mensaje = "Ya existía: $nombre." } }
  try {
    New-NetFirewallRule -DisplayName $nombre -Group $script:GRUPO_FW -Direction $(if ($entrada) { "Inbound" } else { "Outbound" }) -Action Block @p `
      -Description "Creada por Centinela el $((Get-Date).ToString('dd-MM-yyyy HH:mm')). $("$($d.motivo)".Substring(0, [Math]::Min(200, "$($d.motivo)".Length)))" -ErrorAction Stop | Out-Null
    Add-RegistroAcceso "Firewall: se creó la regla «$nombre»."
    Get-Blocked -Refresh | Out-Null
    @{ ok = $true; mensaje = "Listo: $nombre." }
  } catch { @{ ok = $false; mensaje = "Windows no dejó crear la regla: $($_.Exception.Message)" } }
}

function Remove-ReglaCentinela($d) {
  if (-not (Test-Admin)) { return @{ ok = $false; necesitaAdmin = $true; mensaje = "Para quitar reglas del Firewall de Windows, abre Centinela como administrador." } }
  $r = Get-NetFirewallRule -Name "$($d.id)" -ErrorAction SilentlyContinue
  if (-not $r -or -not ($r.Group -eq $script:GRUPO_FW -or $r.DisplayName -like "Centinela*")) { return @{ ok = $false; mensaje = "Solo se pueden quitar reglas creadas por Centinela." } }
  try { $r | Remove-NetFirewallRule -ErrorAction Stop; Add-RegistroAcceso "Firewall: se quitó la regla «$($r.DisplayName)»."; Get-Blocked -Refresh | Out-Null; @{ ok = $true; mensaje = "Se quitó la regla «$($r.DisplayName)»." } }
  catch { @{ ok = $false; mensaje = "No se pudo quitar: $($_.Exception.Message)" } }
}
