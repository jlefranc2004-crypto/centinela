# Procesos y conexiones en vivo: qué programa corre, desde dónde, si está firmado, con quién habla y qué puertos abre.
# Marca lo sospechoso con reglas simples y explicadas. Cerrar un proceso solo se hace a pedido (Stop-Proceso).

$script:VITALES = @("system", "idle", "smss", "csrss", "wininit", "winlogon", "services", "lsass", "lsaiso", "svchost", "explorer", "dwm", "fontdrvhost", "msmpeng", "nissrv", "securityhealthservice", "registry", "memory compression", "sihost", "taskhostw", "ctfmon", "runtimebroker", "searchhost", "startmenuexperiencehost", "textinputhost", "audiodg", "spoolsv", "wudfhost", "conhost", "dllhost", "smartscreen")
# Nombres de procesos de Windows que el malware imita: solo son legítimos dentro de C:\Windows
$script:IMITADOS = @("svchost.exe", "lsass.exe", "csrss.exe", "winlogon.exe", "services.exe", "smss.exe", "wininit.exe", "explorer.exe", "spoolsv.exe", "taskhostw.exe", "dwm.exe", "conhost.exe", "rundll32.exe", "dllhost.exe")
$script:OFIMATICA = @("winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "msaccess.exe", "onenote.exe", "acrord32.exe", "acrobat.exe", "foxitpdfreader.exe")
$script:INTERPRETES = @("powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe")
$script:PUERTOS_MALOS = @(4444, 1337, 31337, 6666, 6667, 6697, 5555, 9001, 9050, 12345, 54321)

function Test-IpLocal([string]$ip) {
  $ip -match '^(10\.|127\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.|0\.0\.0\.0|::1$|::$|fe80:|fc|fd)'
}

# Firma digital de cada ejecutable, guardada en disco: revisarla es lento (catálogos de Windows)
function Get-Firmas([string[]]$rutas) {
  $f = Join-Path $env:LOCALAPPDATA "Centinela\firmas.json"
  $cache = @{}
  if (Test-Path $f) { try { foreach ($p in ([IO.File]::ReadAllText($f) | ConvertFrom-Json).PSObject.Properties) { $cache[$p.Name] = $p.Value } } catch { } }
  $out = @{}; $nuevas = 0
  foreach ($r in $rutas) {
    try { $fi = Get-Item -LiteralPath $r -ErrorAction Stop } catch { continue }
    $k = "$r|$($fi.Length)|$($fi.LastWriteTimeUtc.Ticks)"
    if (-not $cache.ContainsKey($k)) {
      $s = Get-AuthenticodeSignature -LiteralPath $r -ErrorAction SilentlyContinue
      $quien = $(if ($s.SignerCertificate) { ($s.SignerCertificate.Subject -replace '^.*?CN="?([^,"]+)"?.*$', '$1') } else { "" })
      $cache[$k] = [pscustomobject]@{ estado = "$($s.Status)"; firmante = $quien; empresa = "$($fi.VersionInfo.CompanyName)".Trim(); descripcion = "$($fi.VersionInfo.FileDescription)".Trim() }
      $nuevas++
    }
    $out[$r] = $cache[$k]
  }
  if ($nuevas) {
    # Solo se guardan las rutas que siguen existiendo (las de programas desinstalados se olvidan)
    $guardar = @{}; foreach ($k in $cache.Keys) { if (Test-Path -LiteralPath ($k -split '\|')[0]) { $guardar[$k] = $cache[$k] } }
    try { New-Item -ItemType Directory -Force -Path (Split-Path $f) | Out-Null; [IO.File]::WriteAllText($f, (ConvertTo-Json -InputObject $guardar -Depth 3 -Compress), [Text.Encoding]::UTF8) } catch { }
  }
  $out
}

function Get-Procesos {
  $cim = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)
  $porPid = @{}; foreach ($p in $cim) { $porPid[[int]$p.ProcessId] = $p }
  $gp = @{}; foreach ($p in Get-Process -ErrorAction SilentlyContinue) { $gp[$p.Id] = $p }
  $firmas = Get-Firmas @($cim | Where-Object ExecutablePath | ForEach-Object ExecutablePath | Sort-Object -Unique)
  $tcp = @(Get-NetTCPConnection -ErrorAction SilentlyContinue | Where-Object { $_.State -in "Established", "Listen", "SynSent", "CloseWait" })
  $conPorPid = @{}; foreach ($c in $tcp) { $k = [int]$c.OwningProcess; if (-not $conPorPid[$k]) { $conPorPid[$k] = New-Object System.Collections.Generic.List[object] }; $conPorPid[$k].Add($c) }
  $windir = $env:windir.ToLower()
  $lista = New-Object System.Collections.Generic.List[object]
  foreach ($p in $cim) {
    $id = [int]$p.ProcessId
    if ($id -le 4) { continue }
    # Se quitan los prefijos \\?\ y \??\ que Windows a veces pone en la ruta
    $ruta = "$($p.ExecutablePath)" -replace '^(\\\\\?\\|\\\?\?\\)', ''; $nombre = "$($p.Name)"; $cmd = "$($p.CommandLine)"
    $padre = $porPid[[int]$p.ParentProcessId]
    $fi = $(if ($p.ExecutablePath) { $firmas["$($p.ExecutablePath)"] })
    # Las apps de Microsoft Store se firman como paquete, no archivo por archivo
    if ($fi -and $fi.estado -eq "NotSigned" -and $ruta -match '\\(WindowsApps|SystemApps)\\') { $fi = [pscustomobject]@{ estado = "Paquete"; firmante = "Microsoft Store"; empresa = $fi.empresa; descripcion = $fi.descripcion } }
    $firmado = $fi -and $fi.estado -in "Valid", "Paquete"
    $cons = @($(if ($conPorPid[$id]) { $conPorPid[$id].ToArray() }))
    $escucha = @($cons | Where-Object { $_.State -eq "Listen" } | ForEach-Object { [int]$_.LocalPort } | Sort-Object -Unique)
    $salidas = @($cons | Where-Object { $_.State -ne "Listen" -and "$($_.RemoteAddress)" -notin "0.0.0.0", "::", "127.0.0.1", "::1" } | ForEach-Object {
      [pscustomobject]@{ ip = "$($_.RemoteAddress)"; puerto = [int]$_.RemotePort; local = [int]$_.LocalPort; estado = "$($_.State)"; internet = -not (Test-IpLocal "$($_.RemoteAddress)") } })
    # ---- Por qué podría ser sospechoso ----
    $motivos = New-Object System.Collections.Generic.List[object]
    $r = $ruta.ToLower(); $n = $nombre.ToLower()
    if ($ruta -and $n -in $script:IMITADOS -and -not $r.StartsWith($windir)) { $motivos.Add(@{ g = "critica"; t = "Se llama como un proceso de Windows ($nombre) pero no está en la carpeta de Windows" }) }
    if ($r -match '\\(temp|tmp)\\|\\downloads\\|\\descargas\\|\\users\\public\\|\\appdata\\local\\temp\\|\\\$recycle\.bin\\') {
      if ($firmado) { $motivos.Add(@{ g = "baja"; t = "Programa firmado que se ejecuta desde una carpeta de descargas o temporal: conviene instalarlo en Archivos de programa" }) }
      else { $motivos.Add(@{ g = "alta"; t = "Programa sin firma que se ejecuta desde una carpeta temporal o de descargas" }) }
    }
    if ($padre -and "$($padre.Name)".ToLower() -in $script:OFIMATICA -and $n -in $script:INTERPRETES) { $motivos.Add(@{ g = "alta"; t = "Lo abrió $($padre.Name): un documento que lanza $nombre es la técnica típica de las macros maliciosas" }) }
    if ($cmd -match '(?i)\s-(e|en|enc|enco|encodedcommand)\s+[A-Za-z0-9+/=]{20,}|frombase64string|downloadstring|-w(indowstyle)?\s+hidden.*(iex|invoke-expression)|mshta\s+https?:|regsvr32.+/i:https?:') { $motivos.Add(@{ g = "alta"; t = "Su línea de comandos esconde código o descarga algo de Internet" }) }
    $malos = @($salidas | Where-Object { $_.puerto -in $script:PUERTOS_MALOS })
    if ($malos.Count) { $motivos.Add(@{ g = "alta"; t = "Conectado al puerto $($malos[0].puerto) de $($malos[0].ip), muy usado por troyanos de control remoto" }) }
    $inet = @($salidas | Where-Object internet)
    if ($fi -and -not $firmado -and ($inet.Count -or $escucha.Count)) { $motivos.Add(@{ g = "media"; t = "Programa sin firma digital válida que $(if ($escucha.Count) { 'acepta conexiones' } else { 'habla con Internet' })" }) }
    elseif ($fi -and -not $firmado -and $r -match '\\appdata\\(roaming|local)\\') { $motivos.Add(@{ g = "baja"; t = "Programa sin firma digital instalado en AppData" }) }
    $orden = @{ critica = 0; alta = 1; media = 2; baja = 3 }
    $peor = ($motivos | Sort-Object { $orden[$_.g] } | Select-Object -First 1)
    $g = $gp[$id]
    $lista.Add([pscustomobject]@{
      pid = $id; nombre = $nombre; ruta = $ruta; comando = $(if ($cmd.Length -gt 600) { $cmd.Substring(0, 600) + "…" } else { $cmd })
      padre = $(if ($padre) { "$($padre.Name) ($($padre.ProcessId))" } else { "" }); padrePid = [int]$p.ParentProcessId
      inicio = $(if ($p.CreationDate) { $p.CreationDate.ToString("s") } else { "" })
      memoria = $(if ($g) { [math]::Round($g.WorkingSet64 / 1MB) } else { 0 }); cpu = $(if ($g -and $g.CPU) { [math]::Round($g.CPU) } else { 0 })
      firma = $(if ($fi) { $fi.estado } elseif ($ruta) { "Desconocida" } else { "" }); firmante = $(if ($fi) { $fi.firmante } else { "" })
      empresa = $(if ($fi) { $fi.empresa } else { "" }); descripcion = $(if ($fi) { $fi.descripcion } else { "" })
      escucha = $escucha; conexiones = @($salidas); internet = $inet.Count
      riesgo = $(if ($peor) { $peor.g } else { "" }); motivos = @($motivos | ForEach-Object { [pscustomobject]$_ })
      vital = ($n -replace '\.exe$', '') -in $script:VITALES
    })
  }
  [pscustomobject]@{ hora = (Get-Date).ToString("s"); admin = (Test-Admin); procesos = $lista.ToArray(); conexiones = @($tcp | Where-Object State -eq "Established").Count }
}

# Huella SHA-256 de un ejecutable (para buscarlo en VirusTotal desde el navegador, sin API)
function Get-Huella([int]$id) {
  $p = Get-CimInstance Win32_Process -Filter "ProcessId=$id" -ErrorAction SilentlyContinue
  if (-not $p -or -not $p.ExecutablePath) { return @{ ok = $false; mensaje = "No se puede leer el archivo de ese proceso (es del sistema o de otro usuario)." } }
  try { @{ ok = $true; ruta = $p.ExecutablePath; sha256 = (Get-FileHash -LiteralPath $p.ExecutablePath -Algorithm SHA256 -ErrorAction Stop).Hash.ToLower() } }
  catch { @{ ok = $false; mensaje = $_.Exception.Message } }
}

function Stop-Proceso([int]$id) {
  $p = Get-Process -Id $id -ErrorAction SilentlyContinue
  if (-not $p) { return @{ ok = $false; mensaje = "Ese proceso ya no existe." } }
  if ($p.ProcessName.ToLower() -in $script:VITALES -or $id -le 4 -or $id -eq $PID) { return @{ ok = $false; mensaje = "«$($p.ProcessName)» es un proceso vital de Windows o de Centinela: no se cierra." } }
  try { Stop-Process -Id $id -Force -ErrorAction Stop; @{ ok = $true; mensaje = "Se cerró «$($p.ProcessName)» (PID $id)." } }
  catch { @{ ok = $false; mensaje = "No se pudo cerrar «$($p.ProcessName)»: $(if ($_.Exception.Message -match 'denegado|denied') { 'es de otro usuario o del sistema; abre Centinela como administrador.' } else { $_.Exception.Message })" } }
}
