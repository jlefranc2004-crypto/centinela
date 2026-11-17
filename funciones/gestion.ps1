# Gestión: casos con responsable (los incidentes del motor con dueño, plazo y notas), políticas de la empresa
# (qué tiene que cumplir cada equipo, y si este lo cumple) y reglas propias para el motor de detección.

$script:dirGestion = Join-Path $env:LOCALAPPDATA "Centinela"
function Read-JsonCentinela([string]$nombre, $defecto) { $f = Join-Path $script:dirGestion $nombre; if (Test-Path $f) { try { return ([IO.File]::ReadAllText($f) | ConvertFrom-Json) } catch { } }; $defecto }
function Save-JsonCentinela([string]$nombre, $obj) { New-Item -ItemType Directory -Force -Path $script:dirGestion | Out-Null; [IO.File]::WriteAllText((Join-Path $script:dirGestion $nombre), (ConvertTo-Json -InputObject $obj -Depth 8), [Text.Encoding]::UTF8) }

# ---------- Casos ----------
function Get-Casos($d) {
  $extra = Read-JsonCentinela "casos.json" ([pscustomobject]@{})
  $inc = @(); try { $inc = @(($motorDatos.vista | ConvertFrom-Json).incidentes) } catch { }
  $casos = foreach ($i in $inc) {
    $x = $extra.PSObject.Properties[$i.id]; $c = $(if ($x) { $x.Value } else { $null })
    [pscustomobject]@{ id = $i.id; titulo = $i.titulo; detalle = $i.detalle; arreglo = $i.arreglo; gravedad = $i.gravedad; estado = $i.estado; regla = $i.regla; mitre = $i.mitre
      primera = $i.primera; ultima = $i.ultima; veces = $i.veces
      responsable = $(if ($c) { "$($c.responsable)" } else { "" }); vence = $(if ($c) { "$($c.vence)" } else { "" }); notas = @($(if ($c) { $c.notas }) | Where-Object { $_ }) }
  }
  @{ casos = @($casos); usuarios = @(Get-Usuarios | ForEach-Object { $_.usuario }) }
}
function Set-Caso($d) {
  $id = "$($d.id)"; if ($id -notmatch '^[0-9a-f]{8}$') { return @{ ok = $false; mensaje = "Caso no válido." } }
  $extra = Read-JsonCentinela "casos.json" ([pscustomobject]@{})
  $c = $extra.PSObject.Properties[$id]
  if (-not $c) { $extra | Add-Member -NotePropertyName $id -NotePropertyValue ([pscustomobject]@{ responsable = ""; vence = ""; notas = @() }); $c = $extra.PSObject.Properties[$id] }
  $v = $c.Value; $autor = "$($d.autor)"
  $cambios = @()
  if ($null -ne $d.responsable) { $r = "$($d.responsable)".Trim(); if ($r.Length -gt 40) { $r = $r.Substring(0, 40) }; if ($r -ne $v.responsable) { $v.responsable = $r; $cambios += $(if ($r) { "Responsable: $r" } else { "Sin responsable" }) } }
  if ($null -ne $d.vence) { $t = "$($d.vence)"; if ($t -and $t -notmatch '^\d{4}-\d{2}-\d{2}$') { return @{ ok = $false; mensaje = "Fecha no válida." } }; if ($t -ne $v.vence) { $v.vence = $t; $cambios += $(if ($t) { "Plazo: $t" } else { "Sin plazo" }) } }
  if ("$($d.estado)" -in "abierto", "revisado", "resuelto") { $motorDatos.cola.Enqueue("incidente|$id|$($d.estado)"); $cambios += "Estado: $($d.estado)" }
  $nota = "$($d.nota)".Trim()
  if ($nota.Length -gt 1000) { $nota = $nota.Substring(0, 1000) }
  if ($nota -or $cambios.Count) {
    $v.notas = @(@($v.notas | Where-Object { $_ }) + [pscustomobject]@{ hora = (Get-Date).ToString("s"); autor = $autor; texto = $nota; cambios = ($cambios -join " · ") } | Select-Object -Last 100)
  }
  Save-JsonCentinela "casos.json" $extra
  @{ ok = $true; mensaje = "Caso actualizado." }
}

# ---------- Políticas ----------
$script:POLITICA_BASE = [pscustomobject]@{ nombre = "Política de seguridad"; bitlocker = $true; firewall = $true; antivirus = $true; actualizacionesDias = 30
  bloqueoMin = 15; claveMin = 10; sinRemoto = $false; maxAdmins = 2; usbBloqueado = $false; smb1Apagado = $true; rdpSeguro = $true; trampa = $false; copias = $false; centinelaClave = $true }

function Get-PoliticaGuardada {
  $p = $script:POLITICA_BASE.PSObject.Copy()
  $g = Read-JsonCentinela "politica.json" $null
  if ($g) { foreach ($x in $g.PSObject.Properties) { if ($p.PSObject.Properties[$x.Name]) { $p.($x.Name) = $x.Value } } }
  $p
}
function Set-Politicas($d) {
  $p = Get-PoliticaGuardada
  foreach ($x in $script:POLITICA_BASE.PSObject.Properties) {
    $v = $d.($x.Name); if ($null -eq $v) { continue }
    if ($x.Value -is [bool]) { $p.($x.Name) = [bool]$v } elseif ($x.Value -is [int]) { $p.($x.Name) = [Math]::Max(0, [Math]::Min(3650, [int]$v)) } else { $p.($x.Name) = "$v".Substring(0, [Math]::Min(60, "$v".Length)) }
  }
  Save-JsonCentinela "politica.json" $p
  Add-RegistroAcceso "Se cambió la política de seguridad."
  @{ ok = $true; mensaje = "Política guardada." }
}

function Test-Politicas($d) {
  $p = Get-PoliticaGuardada
  $r = New-Object System.Collections.Generic.List[object]
  $add = { param($id, $nombre, $cumple, $valor, $como) $r.Add([pscustomobject]@{ id = $id; nombre = $nombre; cumple = $cumple; valor = "$valor"; como = $como }) }
  if ($p.bitlocker) {
    $bl = $null; try { $bl = (New-Object -ComObject Shell.Application).NameSpace("$($env:SystemDrive)\").Self.ExtendedProperty("System.Volume.BitLockerProtection") } catch { }
    $ok = $(if ($null -eq $bl) { $null } else { [int]$bl -in 1, 3, 5, 6 })
    & $add "bitlocker" "Disco cifrado con BitLocker" $ok $(switch ([int]$bl) { 1 { "Activado" } 2 { "Apagado" } 3 { "Cifrando" } 5 { "Suspendido" } 6 { "Activado" } default { "Sin datos" } }) "Configuración → Privacidad y seguridad → Cifrado del dispositivo (o BitLocker en Windows Pro)."
  }
  if ($p.firewall) { $off = @(Get-NetFirewallProfile -ErrorAction SilentlyContinue | Where-Object { -not $_.Enabled }); & $add "firewall" "Firewall encendido en todas las redes" (-not $off.Count) $(if ($off.Count) { "Apagado en: " + (($off | ForEach-Object Name) -join ", ") } else { "Encendido" }) "Seguridad de Windows → Firewall y protección de red." }
  if ($p.antivirus) {
    $m = $null; try { $m = Get-MpComputerStatus -ErrorAction Stop } catch { }
    $dias = $(if ($m -and $m.AntivirusSignatureLastUpdated) { [int]((Get-Date) - $m.AntivirusSignatureLastUpdated).TotalDays } else { -1 })
    & $add "antivirus" "Antivirus activo y al día" $(if ($m) { [bool]($m.RealTimeProtectionEnabled -and $dias -ge 0 -and $dias -le 3) } else { $null }) $(if ($m) { "Tiempo real: $(if ($m.RealTimeProtectionEnabled) { 'sí' } else { 'no' }) · firmas de hace $dias días" } else { "Otro antivirus o sin datos" }) "Seguridad de Windows → Protección contra virus y amenazas."
  }
  if ($p.actualizacionesDias -gt 0) {
    $u = $null; try { $u = (Get-HotFix -ErrorAction Stop | Where-Object InstalledOn | Sort-Object InstalledOn -Descending | Select-Object -First 1).InstalledOn } catch { }
    $dias = $(if ($u) { [int]((Get-Date) - $u).TotalDays } else { $null })
    & $add "actualizaciones" "Actualizaciones de los últimos $($p.actualizacionesDias) días" $(if ($null -ne $dias) { $dias -le $p.actualizacionesDias } else { $null }) $(if ($null -ne $dias) { "Última hace $dias días" } else { "Sin datos" }) "Configuración → Windows Update → Buscar actualizaciones."
  }
  if ($p.bloqueoMin -gt 0) {
    $pol = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -ErrorAction SilentlyContinue).InactivityTimeoutSecs
    $ss = Get-ItemProperty "HKCU:\Control Panel\Desktop" -ErrorAction SilentlyContinue
    $seg = $(if ($pol) { [int]$pol } elseif ($ss -and $ss.ScreenSaveActive -eq "1" -and $ss.ScreenSaverIsSecure -eq "1") { [int]$ss.ScreenSaveTimeOut } else { 0 })
    & $add "bloqueo" "La pantalla se bloquea sola en $($p.bloqueoMin) minutos o menos" ($seg -gt 0 -and $seg -le $p.bloqueoMin * 60) $(if ($seg) { "$([int]($seg / 60)) minutos" } else { "No se bloquea sola" }) "Configuración → Cuentas → Opciones de inicio de sesión, o una directiva de «límite de inactividad»."
  }
  if ($p.claveMin -gt 0) {
    $n = $null; try { $l = @(net accounts 2>$null); if ($l.Count -ge 4 -and $l[3] -match '(\d+)\s*$') { $n = [int]$Matches[1] } } catch { }
    & $add "clave" "Contraseñas de al menos $($p.claveMin) caracteres (cuentas locales)" $(if ($null -ne $n) { $n -ge $p.claveMin } else { $null }) $(if ($null -ne $n) { "Mínimo actual: $n" } else { "Sin datos" }) "Como administrador: net accounts /minpwlen:$($p.claveMin)  (las cuentas Microsoft usan su propia regla)."
  }
  if ($p.sinRemoto) {
    $rem = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -match '^(AnyDesk|TeamViewer|tv_w32|tv_x64|rustdesk|ScreenConnect|rutserv|AA_v3|Supremo|SRService|LogMeIn|meshagent|winvnc|tvnserver|vncserver|dwrcs)' } | ForEach-Object ProcessName | Sort-Object -Unique)
    & $add "remoto" "Sin programas de acceso remoto no aprobados" (-not $rem.Count) $(if ($rem.Count) { $rem -join ", " } else { "Ninguno abierto" }) "Desinstala los programas de acceso remoto que la empresa no aprobó."
  }
  if ($p.maxAdmins -gt 0) {
    $adm = @(); try { $adm = @(Get-LocalGroupMember -SID "S-1-5-32-544" -ErrorAction Stop) } catch { }
    & $add "admins" "Como máximo $($p.maxAdmins) administradores" $(if ($adm.Count) { $adm.Count -le $p.maxAdmins } else { $null }) $(if ($adm.Count) { "$($adm.Count): " + (($adm | ForEach-Object { "$($_.Name)".Split('\')[-1] }) -join ", ") } else { "Sin datos" }) "Usa cuentas normales para el trabajo diario y deja solo los administradores necesarios."
  }
  if ($p.usbBloqueado) { $s = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\USBSTOR" -ErrorAction SilentlyContinue).Start; & $add "usb" "Memorias USB bloqueadas" ($s -eq 4) $(if ($s -eq 4) { "Bloqueadas" } else { "Permitidas" }) "Directiva de grupo «Todas las clases de almacenamiento extraíble: denegar acceso», o el servicio USBSTOR desactivado." }
  if ($p.smb1Apagado) {
    $smb1 = $null; try { $smb1 = (Get-SmbServerConfiguration -ErrorAction Stop).EnableSMB1Protocol } catch { $smb1 = [bool](Get-Service mrxsmb10 -ErrorAction SilentlyContinue | Where-Object StartType -ne "Disabled") }
    & $add "smb1" "SMB versión 1 apagado" (-not $smb1) $(if ($smb1) { "Activado" } else { "Apagado" }) "Activar o desactivar las características de Windows → quita «SMB 1.0/CIFS»."
  }
  if ($p.rdpSeguro) {
    $ts = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server" -ErrorAction SilentlyContinue
    $nla = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" -ErrorAction SilentlyContinue).UserAuthentication
    $apagado = $ts.fDenyTSConnections -eq 1
    & $add "rdp" "Escritorio remoto apagado o con NLA" ($apagado -or $nla -eq 1) $(if ($apagado) { "Apagado" } elseif ($nla -eq 1) { "Encendido con NLA" } else { "Encendido sin NLA" }) "Sistema → Escritorio remoto: apágalo o exige autenticación a nivel de red."
  }
  $rc = $null; if ($p.trampa -or $p.copias) { $rc = Get-ConfigRansom }
  if ($p.trampa) { & $add "trampa" "Trampa de ransomware activada" ([bool]$rc.trampa.activa -and -not $rc.trampa.disparada) $(if ($rc.trampa.disparada) { "Disparada" } elseif ($rc.trampa.activa) { "Activada" } else { "Apagada" }) "Centinela → Ransomware → Trampa." }
  if ($p.copias) { $ult = $(if ($rc.copias.ultima) { [int]((Get-Date) - [datetime]$rc.copias.ultima).TotalDays } else { $null }); & $add "copias" "Copia de seguridad de los últimos 7 días" ($null -ne $ult -and $ult -le 7) $(if ($null -ne $ult) { "Última hace $ult días" } else { "Nunca" }) "Centinela → Ransomware → Copias versionadas." }
  if ($p.centinelaClave) { $n = @(Read-Usuarios).Count; & $add "centinela" "Centinela protegido con contraseña" ($n -gt 0) $(if ($n) { "$n usuarios" } else { "Sin contraseña" }) "Centinela → Ajustes → crea un usuario administrador." }
  $todos = $r.ToArray()
  $medidos = @($todos | Where-Object { $null -ne $_.cumple })
  [pscustomobject]@{ hora = (Get-Date).ToString("s"); equipo = $env:COMPUTERNAME; politica = $p; resultados = $todos
    porcentaje = $(if ($medidos.Count) { [int](100 * @($medidos | Where-Object cumple).Count / $medidos.Count) } else { $null }) }
}

# ---------- Reglas propias del motor ----------
# Qué datos trae cada tipo de señal (para el editor de reglas)
$script:SENALES_MOTOR = [ordered]@{
  "puerto" = "puerto, proc, exposicion, conexiones"; "evento.fallo" = "usuario, ip, tipo"; "evento.exito" = "usuario, ip, tipo"; "evento.usuario" = "usuario, por"
  "evento.grupo" = "miembro, grupo, por"; "evento.servicio" = "nombre, ruta, inicio, cuenta"; "evento.borrado" = "registro, por"; "evento.powershell" = "script, ruta"
  "evento.defender" = "detalle"; "forense.inicio" = "nombre, comando, carpeta, ruta"; "forense.tarea" = "nombre, comando, carpeta, ruta"; "forense.archivo" = "nombre, carpeta, ruta"
  "red.equipo" = "ip, mac, fabricante, nombre, puertosTxt"; "sistema.antivirus" = "productos, activo, firmasDias, firmasViejas"; "sistema.firewall" = "perfil, activo"
  "sistema.usb" = "id, nombre"; "sistema.router" = "ip, mac, macAnterior, cambio"; "sistema.dns" = "servidor, interfaz"; "sistema.wifi" = "ssid, autenticacion"
  "sistema.admin" = "nombre"; "sistema.rdp" = "habilitado"; "sistema.remoto" = "programa, proceso, ruta"; "sistema.certificado" = "huella, sujeto, emisor, vence"
  "sistema.mineria" = "proceso, ruta, cpu, motivo"; "sistema.proxy" = "valor, activo"; "sistema.hosts" = "entrada"; "sistema.exclusion" = "tipo, valor"; "sistema.trampa" = "archivo, carpeta, cambio, recientes"
}
$script:archivoReglasPropias = Join-Path $env:LOCALAPPDATA "Centinela\motor\reglas-propias.json"
# (ConvertFrom-Json entrega una lista como un solo objeto en PowerShell 5.1: se guarda primero en una variable)
function Read-ReglasPropias { if (Test-Path $script:archivoReglasPropias) { try { $j = [IO.File]::ReadAllText($script:archivoReglasPropias) | ConvertFrom-Json; return @($j | Where-Object { $_.id -match '^USR-\d{3}$' }) } catch { } }; @() }

function Get-ReglasPropias($d) {
  @{ reglas = @(Read-ReglasPropias); senales = @($script:SENALES_MOTOR.GetEnumerator() | ForEach-Object { [pscustomobject]@{ tipo = $_.Key; campos = @($_.Value -split ',\s*') } }) }
}
function Set-ReglaPropia($d) {
  $tipo = "$($d.tipo)"; $senal = "$($d.senal)"
  if ($tipo -notin "coincide", "nuevo", "umbral") { return @{ ok = $false; mensaje = "Tipo de regla no válido." } }
  if (-not $script:SENALES_MOTOR.Contains($senal)) { return @{ ok = $false; mensaje = "Elige qué señal vigila la regla." } }
  $campos = @($script:SENALES_MOTOR[$senal] -split ',\s*')
  if ("$($d.gravedad)" -notin "critica", "alta", "media", "baja") { return @{ ok = $false; mensaje = "Elige la gravedad." } }
  $txt = { param($v, $max) $s = "$v".Trim(); if ($s.Length -gt $max) { $s.Substring(0, $max) } else { $s } }
  $nombre = & $txt $d.nombre 80; $titulo = & $txt $d.titulo 140
  if (-not $nombre -or -not $titulo) { return @{ ok = $false; mensaje = "Ponle nombre y título a la regla." } }
  # Condiciones: campo -> { regex } (se prueba que la expresión sea válida)
  $donde = [ordered]@{}
  foreach ($c in @($d.condiciones | Where-Object { $_ })) {
    $campo = "$($c.campo)"; $valor = "$($c.valor)"
    if ($campo -notin $campos) { return @{ ok = $false; mensaje = "La señal $senal no tiene el dato «$campo»." } }
    if ("$($c.como)" -eq "igual") { $donde[$campo] = $valor }
    else {
      $rx = $(if ("$($c.como)" -eq "contiene") { [regex]::Escape($valor) } else { $valor })
      try { [void][regex]::new($rx, "IgnoreCase", [TimeSpan]::FromMilliseconds(200)) } catch { return @{ ok = $false; mensaje = "La expresión de «$campo» no es válida: $($_.Exception.Message)" } }
      $donde[$campo] = [pscustomobject]@{ regex = "(?i)$rx" }
    }
  }
  $propias = @(Read-ReglasPropias)
  $id = "$($d.id)"
  if ($id -notmatch '^USR-\d{3}$') { $n = 1; while ($propias | Where-Object id -eq ("USR-{0:000}" -f $n)) { $n++ }; $id = "USR-{0:000}" -f $n }
  $r = [ordered]@{ id = $id; nombre = $nombre; gravedad = "$($d.gravedad)"; tipo = $tipo; senal = $senal; titulo = $titulo
    detalle = (& $txt $d.detalle 400); arreglo = (& $txt $d.arreglo 400); mitre = (& $txt $d.mitre 60); propia = $true }
  if ($donde.Count) { $r.donde = [pscustomobject]$donde }
  if ($tipo -eq "nuevo") { if ("$($d.clave)" -notin $campos) { return @{ ok = $false; mensaje = "Elige qué dato identifica a cada elemento nuevo." } }; $r.clave = "$($d.clave)" }
  if ($tipo -eq "umbral") {
    if ("$($d.agrupar)" -notin $campos) { return @{ ok = $false; mensaje = "Elige por qué dato se cuentan las repeticiones." } }
    $r.agrupar = "$($d.agrupar)"; $r.umbral = [Math]::Max(2, [Math]::Min(1000, [int]$d.umbral)); $r.ventanaMin = [Math]::Max(1, [Math]::Min(1440, [int]$d.ventanaMin))
  }
  $lista = @($propias | Where-Object id -ne $id) + [pscustomobject]$r
  New-Item -ItemType Directory -Force -Path (Split-Path $script:archivoReglasPropias) | Out-Null
  [IO.File]::WriteAllText($script:archivoReglasPropias, (ConvertTo-Json -InputObject @($lista | Sort-Object id) -Depth 6), [Text.Encoding]::UTF8)
  if ($motorDatos) { $motorDatos.cola.Enqueue("recargar") }
  Add-RegistroAcceso "Regla propia guardada: $id $nombre."
  @{ ok = $true; mensaje = "Regla $id guardada. El motor ya la está usando."; id = $id }
}
function Remove-ReglaPropia($d) {
  $id = "$($d.id)"; $propias = @(Read-ReglasPropias)
  if (-not ($propias | Where-Object id -eq $id)) { return @{ ok = $false; mensaje = "No existe esa regla." } }
  [IO.File]::WriteAllText($script:archivoReglasPropias, (ConvertTo-Json -InputObject @($propias | Where-Object id -ne $id) -Depth 6), [Text.Encoding]::UTF8)
  if ($motorDatos) { $motorDatos.cola.Enqueue("recargar") }
  Add-RegistroAcceso "Regla propia borrada: $id."
  @{ ok = $true; mensaje = "Regla $id borrada." }
}
