# Empresa: cada PC con Centinela deja un resumen de su estado en una carpeta compartida (de red, OneDrive o SharePoint)
# y cualquier PC puede ver el panel de todos. Además se guarda un historial diario de este equipo para ver tendencias.
# No usa servidores externos ni APIs: solo archivos JSON en la carpeta que elijas.

$script:dirCentinela = Join-Path $env:LOCALAPPDATA "Centinela"
$script:archivoEmpresa = Join-Path $script:dirCentinela "empresa.json"
$script:archivoHistorial = Join-Path $script:dirCentinela "historial.json"

function Get-ConfigEmpresa {
  $c = [pscustomobject]@{ carpeta = ""; publicar = $false; ultimaPublicacion = ""; error = "" }
  if (Test-Path $script:archivoEmpresa) { try { $j = [IO.File]::ReadAllText($script:archivoEmpresa) | ConvertFrom-Json; foreach ($p in $j.PSObject.Properties) { $c.($p.Name) = $p.Value } } catch { } }
  $c
}
function Save-ConfigEmpresa($c) {
  New-Item -ItemType Directory -Force -Path $script:dirCentinela | Out-Null
  [IO.File]::WriteAllText($script:archivoEmpresa, (ConvertTo-Json -InputObject $c), [Text.Encoding]::UTF8)
}
# $cambios puede traer «carpeta» (ruta) y/o «publicar» ("0" o "1"); lo que no venga no se toca
function Set-ConfigEmpresa([hashtable]$cambios) {
  $c = Get-ConfigEmpresa
  $publicar = $cambios.publicar
  if ($cambios.ContainsKey("carpeta")) {
    $carpeta = "$($cambios.carpeta)".Trim().Trim('"')
    if ($carpeta -and -not (Test-Path -LiteralPath $carpeta -PathType Container)) { return @{ ok = $false; mensaje = "No se encuentra la carpeta «$carpeta». Créala primero o revisa que tengas acceso." } }
    $c.carpeta = $carpeta
  }
  if ($publicar -in "0", "1") { $c.publicar = ($publicar -eq "1") }
  Save-ConfigEmpresa $c
  @{ ok = $true }
}

# El estado de este equipo en pocas cifras: motor, chequeo de Windows, programas e inventario
function Get-ResumenEquipo {
  $m = $null; try { if ($motorDatos) { $m = $motorDatos.vista | ConvertFrom-Json } } catch { }
  $leer = { param($n) try { if ($tareas -and $tareas[$n] -and $tareas[$n].json) { $tareas[$n].json | ConvertFrom-Json } } catch { } }
  $s = & $leer "salud"; $pr = & $leer "programas"
  $abiertos = @($(if ($m) { $m.incidentes | Where-Object { $_.estado -in "abierto", "revisado" } }))
  $hoy = (Get-Date).Date
  [pscustomobject]@{
    equipo = $env:COMPUTERNAME; usuario = $env:USERNAME; hora = (Get-Date).ToString("s"); version = 1
    windows = $(if ($s) { "$($s.windows)" } else { "" }); puntaje = $(if ($s) { [int]$s.puntaje } else { $null })
    problemas = $(if ($s) { @($s.chequeos | Where-Object estado -eq "mal").Count } else { $null })
    problemasLista = @($(if ($s) { $s.chequeos | Where-Object estado -eq "mal" | ForEach-Object { "$($_.nombre): $($_.valor)" } }))
    motor = [bool]($m -and $m.estado.activo); modo = $(if ($m) { "$($m.config.respuestaModo)" } else { "" })
    abiertos = $abiertos.Count; graves = @($abiertos | Where-Object { $_.gravedad -in "critica", "alta" }).Count
    incidentes = @($abiertos | Sort-Object { @{ critica = 0; alta = 1; media = 2; baja = 3 }["$($_.gravedad)"] } | Select-Object -First 5 | ForEach-Object { [pscustomobject]@{ gravedad = $_.gravedad; titulo = $_.titulo; ultima = $_.ultima } })
    respuestasHoy = @($(if ($m) { $m.acciones | Where-Object { $_.ok -and $_.hora -and ([datetime]$_.hora) -ge $hoy } })).Count
    senalesHoy = $(if ($m) { [int]$m.estado.senalesHoy } else { 0 })
    programasViejos = $(if ($pr -and $pr.disponible) { @($pr.programas).Count } else { $null })
    cumplimiento = $(if ($tareas -and $tareas["politicas"]) { $tareas["politicas"].porcentaje } else { $null })
  }
}

function Get-Historial {
  if (-not (Test-Path $script:archivoHistorial)) { return @() }
  try { $d = [IO.File]::ReadAllText($script:archivoHistorial) | ConvertFrom-Json; @($d) } catch { @() }
}
# Una fila por día con el último dato del día; se guardan 120 días
function Add-Historial($r) {
  $hoy = (Get-Date).ToString("yyyy-MM-dd")
  $fila = [pscustomobject]@{ fecha = $hoy; puntaje = $r.puntaje; abiertos = $r.abiertos; graves = $r.graves; respuestas = $r.respuestasHoy; senales = $r.senalesHoy; programasViejos = $r.programasViejos }
  $h = @(Get-Historial | Where-Object { $_.fecha -ne $hoy }) + $fila | Sort-Object fecha | Select-Object -Last 120
  New-Item -ItemType Directory -Force -Path $script:dirCentinela | Out-Null
  [IO.File]::WriteAllText($script:archivoHistorial, (ConvertTo-Json -InputObject @($h) -Depth 3), [Text.Encoding]::UTF8)
}

function Publish-Resumen {
  $r = Get-ResumenEquipo
  Add-Historial $r
  $c = Get-ConfigEmpresa
  if ($c.publicar -and $c.carpeta) {
    try {
      $f = Join-Path $c.carpeta ("{0}.centinela.json" -f ($env:COMPUTERNAME -replace '[^\w.-]', '_'))
      [IO.File]::WriteAllText($f, (ConvertTo-Json -InputObject $r -Depth 4), [Text.Encoding]::UTF8)
      $c.ultimaPublicacion = $r.hora; $c.error = ""
    } catch { $c.error = "No se pudo escribir en la carpeta: $($_.Exception.Message)" }
    Save-ConfigEmpresa $c
  }
  $r
}

# Lee los resúmenes de todos los equipos de la carpeta compartida
function Get-Flota {
  $c = Get-ConfigEmpresa
  if (-not $c.carpeta -or -not (Test-Path -LiteralPath $c.carpeta)) { return @() }
  foreach ($f in @(Get-ChildItem -LiteralPath $c.carpeta -Filter "*.centinela.json" -File -ErrorAction SilentlyContinue | Select-Object -First 500)) {
    try {
      $j = [IO.File]::ReadAllText($f.FullName) | ConvertFrom-Json
      $min = [int]((Get-Date) - [datetime]$j.hora).TotalMinutes
      $j | Add-Member -NotePropertyName minutos -NotePropertyValue $min -Force
      $j | Add-Member -NotePropertyName esteEquipo -NotePropertyValue ($j.equipo -eq $env:COMPUTERNAME) -Force
      $j
    } catch { }
  }
}

function Get-Empresa {
  $c = Get-ConfigEmpresa
  [pscustomobject]@{ config = $c; yo = (Get-ResumenEquipo); flota = @(Get-Flota); historial = @(Get-Historial) }
}

# Hilo publicador: cada 10 minutos guarda el historial y, si está activado, publica el resumen en la carpeta.
# Una vez por hora rehace el chequeo de Windows para que el puntaje esté al día.
function Start-Publicador {
  $ultimoChequeo = [datetime]::MinValue; $ultimaPublicacion = [datetime]::MinValue
  Start-Sleep -Seconds 45                               # deja arrancar al motor primero
  while ($true) {
    # Latido: el motor lo compara al arrancar para saber si Centinela estuvo apagado (ver Get-SenalesCierre)
    try { [IO.File]::WriteAllText((Join-Path $env:LOCALAPPDATA "Centinela\latido.txt"), (Get-Date).ToString("s")) } catch { }
    # Cada 2 minutos: servicios de nube en uso (los sitios visitados duran poco en la caché de Windows)
    try { if (Get-Command Get-NubeSombra -ErrorAction SilentlyContinue) { $n = Get-NubeSombra; if ($tareas) { $tareas["nube"] = @{ estado = "listo"; hora = (Get-Date).ToString("s"); json = (ConvertTo-Json -InputObject $n -Depth 5 -Compress) } } } } catch { }
    try {
      if (((Get-Date) - $ultimoChequeo).TotalMinutes -ge 60 -and $tareas -and -not ($tareas["salud"] -and $tareas["salud"].estado -eq "trabajando")) {
        $s = Get-Salud
        $tareas["salud"] = @{ estado = "listo"; hora = (Get-Date).ToString("s"); json = (ConvertTo-Json -InputObject $s -Depth 6 -Compress) }
        $ultimoChequeo = Get-Date
      }
      # Cada 10 minutos: historial del día y resumen en la carpeta compartida
      # Cumplimiento de la política (para el resumen de la empresa y la consola central)
      if (((Get-Date) - $ultimaPublicacion).TotalMinutes -ge 10) { try { $pol = Test-Politicas $null; if ($tareas) { $tareas["politicas"] = @{ porcentaje = $pol.porcentaje } } } catch { } }
      if (((Get-Date) - $ultimaPublicacion).TotalMinutes -ge 10) { [void](Publish-Resumen); $ultimaPublicacion = Get-Date }
      # Copias versionadas programadas
      $rc = Get-ConfigRansom
      if (@($rc.copias.origenes).Count -and $rc.copias.destino -and [int]$rc.copias.cadaHoras -gt 0 -and -not $rc.trampa.disparada -and
          (-not $rc.copias.ultima -or ((Get-Date) - [datetime]$rc.copias.ultima).TotalHours -ge [int]$rc.copias.cadaHoras) -and
          -not ($tareas -and $tareas["copias"] -and $tareas["copias"].estado -eq "trabajando")) {
        try { $r = Invoke-CopiaVersionada; if ($tareas) { $tareas["copias"] = @{ estado = "listo"; hora = (Get-Date).ToString("s"); json = (ConvertTo-Json -InputObject $r -Depth 5 -Compress) } } }
        catch { $c2 = Get-ConfigRansom; $c2.copias.ultima = (Get-Date).ToString("s"); $c2.copias.resultado = [pscustomobject]@{ hora = (Get-Date).ToString("s"); error = "$($_.Exception.Message)" }; Save-ConfigRansom $c2 }
      }
    } catch { }
    Start-Sleep -Seconds 120
  }
}
