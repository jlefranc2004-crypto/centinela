# Búsqueda de amenazas y línea de tiempo: busca en los registros de Windows (con consultas preparadas o texto libre)
# y arma una línea de tiempo con todo lo que pasó en el equipo: eventos, incidentes del motor, cierres y accesos.

# Consultas preparadas: nombre -> registro, IDs, proveedor (opcional), si necesita administrador y cómo se llama
$script:CONSULTAS = [ordered]@{
  fallos     = @{ log = "Security"; ids = 4625; admin = $true; nombre = "Contraseñas fallidas" }
  remotos    = @{ log = "Security"; ids = 4624; admin = $true; nombre = "Entradas desde la red o por escritorio remoto"; filtro = { "$($_.Properties[8].Value)" -in "3", "10" -and "$($_.Properties[18].Value)" -notin "-", "127.0.0.1", "::1", "" } }
  cuentas    = @{ log = "Security"; ids = 4720, 4722, 4724, 4732, 4728; admin = $true; nombre = "Cuentas creadas, activadas o agregadas a grupos" }
  borrados   = @{ log = "Security"; ids = 1102; admin = $true; nombre = "Registros de seguridad borrados" }
  servicios  = @{ log = "System"; ids = 7045; nombre = "Servicios instalados" }
  apagados   = @{ log = "System"; ids = 1074, 6006, 6008, 41; nombre = "Apagados y reinicios" }
  defender   = @{ log = "Microsoft-Windows-Windows Defender/Operational"; ids = 1116, 1117, 5001, 5007, 5010, 5012; nombre = "Microsoft Defender: amenazas y cambios de protección" }
  powershell = @{ log = "Microsoft-Windows-PowerShell/Operational"; ids = 4104; nivel = 3; nombre = "Scripts de PowerShell que Windows marcó para revisar" }
  programas  = @{ log = "Application"; ids = 11707, 1033, 11724; nombre = "Programas instalados y desinstalados" }
  rdp        = @{ log = "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational"; ids = 21, 24, 25; nombre = "Sesiones de escritorio remoto" }
  firewall   = @{ log = "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall"; ids = 2004, 2005, 2006, 2097, 2052, 2099; nombre = "Reglas del firewall agregadas, cambiadas o borradas" }
  tareas     = @{ log = "Microsoft-Windows-TaskScheduler/Operational"; ids = 106, 140, 141; nombre = "Tareas programadas creadas o cambiadas" }
  usb        = @{ log = "Microsoft-Windows-Kernel-PnP/Configuration"; ids = 400, 410; nombre = "Dispositivos conectados (USB y otros)" }
  wifi       = @{ log = "Microsoft-Windows-WLAN-AutoConfig/Operational"; ids = 8001, 8003; nombre = "Conexiones Wi-Fi" }
}

function ConvertTo-FilaEvento($e, [string]$fuente) {
  $m = "$($e.Message)"; if (-not $m) { $m = (@($e.Properties | Select-Object -First 6 | ForEach-Object { "$($_.Value)" }) -join " · ") }
  $linea = ($m -split "`r?`n" | Where-Object { $_.Trim() } | Select-Object -First 3) -join " "
  [pscustomobject]@{ hora = $e.TimeCreated.ToString("s"); fuente = $fuente; log = "$($e.LogName)"; id = $e.Id; nivel = "$($e.LevelDisplayName)"; proveedor = "$($e.ProviderName)"
    resumen = $linea.Substring(0, [Math]::Min(320, $linea.Length)) }
}

function Get-EventosConsulta([string]$clave, [datetime]$desde, [int]$max = 400) {
  $q = $script:CONSULTAS[$clave]; if (-not $q) { return @() }
  if ($q.admin -and -not (Test-Admin)) { return @() }
  $f = @{ LogName = $q.log; Id = $q.ids; StartTime = $desde }; if ($q.nivel) { $f.Level = $q.nivel }
  try {
    $ev = @(Get-WinEvent -FilterHashtable $f -MaxEvents $max -ErrorAction Stop)
    if ($q.filtro) { $ev = @($ev | Where-Object $q.filtro) }
    # Los scripts del propio Centinela no se muestran
    if ($clave -eq "powershell") { $ev = @($ev | Where-Object { "$($_.Properties[4].Value)" -notlike "$root*" }) }
    @($ev | ForEach-Object { ConvertTo-FilaEvento $_ $q.nombre })
  } catch { @() }
}

# arg: JSON en Base64 con { consulta, texto, dias }
function Search-Amenazas([string]$arg) {
  $p = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($arg)) | ConvertFrom-Json
  $dias = [Math]::Max(1, [Math]::Min(30, [int]$p.dias)); $desde = (Get-Date).AddDays(-$dias)
  $texto = "$($p.texto)".Trim(); $clave = "$($p.consulta)"
  $filas = @()
  $avisos = @()
  if ($clave -and $script:CONSULTAS.Contains($clave)) {
    if ($script:CONSULTAS[$clave].admin -and -not (Test-Admin)) { $avisos += "Esta consulta lee el registro de Seguridad: abre Centinela como administrador." }
    $filas = Get-EventosConsulta $clave $desde 1000
  } elseif ($texto) {
    # Texto libre: se busca en los registros principales (los de Seguridad solo como administrador)
    $logs = "System", "Application", "Microsoft-Windows-Windows Defender/Operational", "Microsoft-Windows-PowerShell/Operational"
    if (Test-Admin) { $logs += "Security" } else { $avisos += "Sin permisos de administrador no se busca en el registro de Seguridad." }
    foreach ($l in $logs) {
      try {
        $ev = @(Get-WinEvent -FilterHashtable @{ LogName = $l; StartTime = $desde } -MaxEvents 4000 -ErrorAction Stop | Where-Object { "$($_.Message)" -like "*$texto*" } | Select-Object -First 200)
        $filas += @($ev | ForEach-Object { ConvertTo-FilaEvento $_ "Texto «$texto»" })
      } catch { }
    }
  } else { throw "Elige una consulta o escribe qué buscar." }
  # Incidentes del motor que coinciden
  $inc = @()
  try {
    $v = $motorDatos.vista | ConvertFrom-Json
    $inc = @($v.incidentes | Where-Object { ([datetime]$_.ultima) -ge $desde -and (-not $texto -or "$($_.titulo) $($_.detalle)" -like "*$texto*") -and (-not $clave -or -not $texto) } | Select-Object -First 50 |
        ForEach-Object { [pscustomobject]@{ hora = $_.ultima; titulo = $_.titulo; gravedad = $_.gravedad; estado = $_.estado; regla = $_.regla } })
    if ($clave) { $inc = @() }
  } catch { }
  [pscustomobject]@{ hora = (Get-Date).ToString("s"); consulta = $clave; nombre = $(if ($clave) { $script:CONSULTAS[$clave].nombre } else { "Texto «$texto»" }); texto = $texto; dias = $dias
    filas = @($filas | Sort-Object hora -Descending | Select-Object -First 1000); incidentes = $inc; avisos = $avisos }
}

function Get-ConsultasPreparadas($d) {
  $adm = Test-Admin
  @{ admin = $adm; consultas = @($script:CONSULTAS.GetEnumerator() | ForEach-Object { [pscustomobject]@{ id = $_.Key; nombre = $_.Value.nombre; admin = [bool]$_.Value.admin; disponible = (-not $_.Value.admin -or $adm) } }) }
}

# Línea de tiempo de los últimos días: todo junto y ordenado
function Get-LineaTiempo([string]$arg = "2") {
  $dias = [Math]::Max(1, [Math]::Min(14, [int]$arg)); $desde = (Get-Date).AddDays(-$dias)
  $l = New-Object System.Collections.Generic.List[object]
  $add = { param($hora, $fuente, $titulo, $detalle, $sev) $l.Add([pscustomobject]@{ hora = $hora; fuente = $fuente; titulo = $titulo; detalle = $detalle; sev = $sev }) }
  $sevCons = @{ borrados = "alta"; cuentas = "media"; servicios = "media"; defender = "alta"; firewall = "baja"; tareas = "media"; remotos = "media"; rdp = "media"; powershell = "baja" }
  foreach ($k in "servicios", "apagados", "defender", "programas", "rdp", "firewall", "tareas", "usb", "cuentas", "borrados", "remotos", "powershell") {
    foreach ($e in @(Get-EventosConsulta $k $desde 150)) { & $add $e.hora $script:CONSULTAS[$k].nombre "$($e.proveedor) · evento $($e.id)" $e.resumen "$($sevCons[$k])" }
  }
  try {
    $v = $motorDatos.vista | ConvertFrom-Json
    foreach ($i in @($v.incidentes | Where-Object { ([datetime]$_.primera) -ge $desde })) { & $add $i.primera "Motor de detección" $i.titulo $i.detalle $i.gravedad }
    foreach ($a in @($v.acciones | Where-Object { $_.hora -and ([datetime]$_.hora) -ge $desde })) { & $add $a.hora "Respuesta" "$($a.titulo)" "$($a.detalle)" "" }
  } catch { }
  foreach ($c in @(Get-Cierres | Where-Object { ([datetime]$_.desde) -ge $desde })) { & $add $c.desde "Centinela" "Centinela estuvo cerrado ($($c.tipo))" "$($c.minutos) minutos" $(if ($c.tipo -eq "inesperado") { "alta" } else { "" }) }
  try {
    foreach ($x in @(Get-Content (Join-Path $env:LOCALAPPDATA "Centinela\accesos.log") -Tail 200 -Encoding UTF8 -ErrorAction Stop)) {
      if ("$x" -match '^(\S+)\s+(.+)$') { $h = [datetime]::MinValue; if ([datetime]::TryParse($Matches[1], [ref]$h) -and $h -ge $desde) { & $add $Matches[1] "Accesos a Centinela" "$($Matches[2])" "" "" } }
    }
  } catch { }
  [pscustomobject]@{ hora = (Get-Date).ToString("s"); dias = $dias; admin = (Test-Admin); eventos = @($l | Sort-Object { [datetime]$_.hora } -Descending | Select-Object -First 800) }
}
