# Tráfico en vivo: quién se conecta con quién desde este PC, cuántos datos pasan por segundo y qué parece raro
# (puertos de control remoto y de minería, Tor, programas sin firma que hablan con Internet, barridos de red).

$script:PUERTOS_RAROS = @{ 4444 = "puerto típico de control remoto de malware"; 1337 = "puerto usado por herramientas de ataque"; 31337 = "puerto usado por puertas traseras"
  6667 = "chat IRC, usado por redes de bots"; 6697 = "chat IRC cifrado, usado por redes de bots"; 9001 = "red Tor"; 9030 = "red Tor"; 9050 = "proxy de Tor"; 9150 = "proxy de Tor"
  3333 = "puerto típico de minería de criptomonedas"; 5555 = "minería o depuración de Android"; 7777 = "puerto típico de minería"; 14444 = "minería de Monero"; 45700 = "minería de Monero" }

function Test-IpPublica([string]$ip) {
  if (-not $ip -or $ip -match '^(127\.|10\.|192\.168\.|169\.254\.|0\.|::1$|fe80:|fc|fd)' -or $ip -match '^172\.(1[6-9]|2\d|3[01])\.') { return $false }
  $ip -ne "::"
}

function Get-Trafico($d) {
  $procs = @{}; foreach ($p in @(Get-Process -ErrorAction SilentlyContinue)) { $procs[$p.Id] = $p }
  $dns = @{}; try { foreach ($r in @(Get-DnsClientCache -ErrorAction Stop)) { if ($r.Data -and "$($r.Type)" -in "1", "28", "A", "AAAA") { $dns["$($r.Data)"] = "$($r.Entry)" } } } catch { }
  # Velocidad: dos lecturas de los contadores de las tarjetas de red con un segundo de diferencia
  $a1 = @(Get-NetAdapterStatistics -ErrorAction SilentlyContinue); Start-Sleep -Milliseconds 1000; $a2 = @(Get-NetAdapterStatistics -ErrorAction SilentlyContinue)
  $bEnv = 0; $bRec = 0
  foreach ($x in $a2) { $y = $a1 | Where-Object Name -eq $x.Name | Select-Object -First 1; if ($y) { $bEnv += [Math]::Max(0, $x.SentBytes - $y.SentBytes); $bRec += [Math]::Max(0, $x.ReceivedBytes - $y.ReceivedBytes) } }
  $tcp = @(Get-NetTCPConnection -ErrorAction SilentlyContinue | Where-Object { $_.State -in "Established", "SynSent" -and $_.RemoteAddress -notin "0.0.0.0", "::", "127.0.0.1", "::1" })
  $firmas = @{}
  $conexiones = foreach ($c in $tcp) {
    $p = $procs[[int]$c.OwningProcess]; $ruta = $(if ($p) { "$($p.Path)" } else { "" })
    [pscustomobject]@{ proceso = $(if ($p) { $p.ProcessName } else { "pid $($c.OwningProcess)" }); pid = [int]$c.OwningProcess; ruta = $ruta
      local = "$($c.LocalAddress):$($c.LocalPort)"; ip = "$($c.RemoteAddress)"; puerto = [int]$c.RemotePort; estado = "$($c.State)"
      nombre = "$($dns["$($c.RemoteAddress)"])"; publica = (Test-IpPublica "$($c.RemoteAddress)") }
  }
  $conexiones = @($conexiones)
  $alertas = New-Object System.Collections.Generic.List[object]
  foreach ($c in $conexiones) {
    if ($script:PUERTOS_RAROS.ContainsKey($c.puerto) -and $c.publica) {
      $alertas.Add([pscustomobject]@{ g = $(if ($c.puerto -in 4444, 1337, 31337, 6667, 6697) { "alta" } else { "media" }); t = "$($c.proceso) se conecta al puerto $($c.puerto)"; d = "Destino $($c.ip)$(if ($c.nombre) { " ($($c.nombre))" }). Es un $($script:PUERTOS_RAROS[$c.puerto])."; f = "Si no reconoces el programa, ciérralo, bloquea esa IP en el Firewall de Centinela y analiza el equipo." })
    }
  }
  # Programas sin firma que hablan con Internet desde carpetas de usuario o temporales
  foreach ($g in @($conexiones | Where-Object { $_.publica -and $_.ruta } | Group-Object ruta)) {
    $r = $g.Name
    if ($r -notmatch '\\(AppData|Temp|Users\\Public|Downloads|Descargas)\\') { continue }
    if (-not $firmas.ContainsKey($r)) { try { $firmas[$r] = "$((Get-AuthenticodeSignature -LiteralPath $r -ErrorAction Stop).Status)" } catch { $firmas[$r] = "?" } }
    if ($firmas[$r] -ne "Valid") { $alertas.Add([pscustomobject]@{ g = "media"; t = "Programa sin firma conectado a Internet: $(Split-Path $r -Leaf)"; d = "$r tiene $($g.Count) conexiones a Internet y no tiene firma digital."; f = "Revísalo en Procesos y conexiones; si no lo instalaste tú, ciérralo y analízalo." }) }
  }
  # Un programa con conexiones a muchísimos destinos distintos o intentando conectar a muchos a la vez (barrido)
  foreach ($g in @($conexiones | Group-Object pid)) {
    $destinos = @($g.Group.ip | Sort-Object -Unique).Count; $intentos = @($g.Group | Where-Object estado -eq "SynSent").Count
    if ($intentos -ge 20) { $alertas.Add([pscustomobject]@{ g = "alta"; t = "$($g.Group[0].proceso) intenta conectar con $intentos equipos a la vez"; d = "Es el comportamiento de un escáner o de un gusano buscando a quién infectar."; f = "Si no es una herramienta tuya, cierra el proceso y desconecta el equipo de la red." }) }
    elseif ($destinos -ge 60 -and $g.Group[0].proceso -notmatch '^(chrome|msedge|firefox|brave|opera|svchost|Teams|ms-teams|OneDrive|Dropbox|steam)') { $alertas.Add([pscustomobject]@{ g = "media"; t = "$($g.Group[0].proceso) habla con $destinos destinos distintos"; d = "Muy pocos programas que no son navegadores necesitan tantas conexiones."; f = "Confirma que es un programa conocido." }) }
  }
  $porProceso = @($conexiones | Group-Object proceso | Sort-Object Count -Descending | Select-Object -First 25 | ForEach-Object {
      [pscustomobject]@{ proceso = $_.Name; conexiones = $_.Count; destinos = @($_.Group.ip | Sort-Object -Unique).Count; internet = @($_.Group | Where-Object publica).Count; ruta = "$($_.Group[0].ruta)" } })
  $porDestino = @($conexiones | Where-Object publica | Group-Object ip | Sort-Object Count -Descending | Select-Object -First 25 | ForEach-Object {
      [pscustomobject]@{ ip = $_.Name; nombre = "$($_.Group[0].nombre)"; conexiones = $_.Count; procesos = @($_.Group.proceso | Sort-Object -Unique); puertos = @($_.Group.puerto | Sort-Object -Unique | Select-Object -First 5) } })
  $udp = @(Get-NetUDPEndpoint -ErrorAction SilentlyContinue).Count
  [pscustomobject]@{ hora = (Get-Date).ToString("s"); envia = $bEnv; recibe = $bRec; total = $conexiones.Count; internet = @($conexiones | Where-Object publica).Count; udp = $udp
    alertas = $alertas.ToArray(); porProceso = $porProceso; porDestino = $porDestino; conexiones = @($conexiones | Sort-Object proceso | Select-Object -First 400) }
}
