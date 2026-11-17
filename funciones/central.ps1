# Consola central: junta los resúmenes de varias empresas en una sola vista. La carpeta central tiene una subcarpeta
# por empresa; en cada una, los PC con Centinela publican «EQUIPO.centinela.json» (pantalla Empresa) y los servidores
# Linux «EQUIPO.linux.json» (agente-linux/centinela-agente.sh). Sin servidores ni APIs: solo archivos.

$script:archivoCentral = Join-Path $env:LOCALAPPDATA "Centinela\central.json"

function Get-ConfigCentral { if (Test-Path $script:archivoCentral) { try { return ([IO.File]::ReadAllText($script:archivoCentral) | ConvertFrom-Json) } catch { } }; [pscustomobject]@{ carpeta = "" } }

function Set-Central($d) {
  $c = "$($d.carpeta)".Trim().Trim('"')
  if ($c -and -not (Test-Path -LiteralPath $c -PathType Container)) { return @{ ok = $false; mensaje = "No se encuentra la carpeta «$c»." } }
  New-Item -ItemType Directory -Force -Path (Split-Path $script:archivoCentral) | Out-Null
  [IO.File]::WriteAllText($script:archivoCentral, (ConvertTo-Json -InputObject @{ carpeta = $c }), [Text.Encoding]::UTF8)
  Add-RegistroAcceso "Consola central: carpeta «$c»."
  @{ ok = $true; mensaje = $(if ($c) { "Carpeta central guardada." } else { "Consola central desactivada." }) }
}

function Read-ResumenCentral($f) {
  try {
    $j = [IO.File]::ReadAllText($f.FullName) | ConvertFrom-Json
    $min = $(try { [int]((Get-Date) - [datetime]$j.hora).TotalMinutes } catch { 99999 })
    [pscustomobject]@{ equipo = "$($j.equipo)"; sistema = $(if ($f.Name -like "*.linux.json") { "Linux" } else { "Windows" }); so = $(if ($j.so) { "$($j.so)" } else { "$($j.windows)" })
      hora = "$($j.hora)"; minutos = $min; puntaje = $j.puntaje; problemas = $j.problemas; problemasLista = @($j.problemasLista | Where-Object { $_ } | Select-Object -First 8)
      abiertos = [int]$j.abiertos; graves = [int]$j.graves; incidentes = @($j.incidentes | Where-Object { $_ } | Select-Object -First 5)
      cumplimiento = $j.cumplimiento; motor = [bool]$j.motor; programasViejos = $j.programasViejos }
  } catch { $null }
}

function Get-Central($d) {
  $c = Get-ConfigCentral
  $carpeta = "$($c.carpeta)"
  if (-not $carpeta -or -not (Test-Path -LiteralPath $carpeta)) { return [pscustomobject]@{ carpeta = $carpeta; existe = $false; empresas = @() } }
  $grupos = @()
  $sueltos = @(Get-ChildItem -LiteralPath $carpeta -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '\.(centinela|linux)\.json$' })
  if ($sueltos.Count) { $grupos += , @("Sin empresa", $sueltos) }
  foreach ($dir in @(Get-ChildItem -LiteralPath $carpeta -Directory -ErrorAction SilentlyContinue | Select-Object -First 200)) {
    $grupos += , @($dir.Name, @(Get-ChildItem -LiteralPath $dir.FullName -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '\.(centinela|linux)\.json$' } | Select-Object -First 1000))
  }
  $empresas = foreach ($g in $grupos) {
    $eq = @($g[1] | ForEach-Object { Read-ResumenCentral $_ } | Where-Object { $_ })
    $punt = @($eq | Where-Object { $null -ne $_.puntaje } | ForEach-Object { [int]$_.puntaje })
    $cump = @($eq | Where-Object { $null -ne $_.cumplimiento } | ForEach-Object { [int]$_.cumplimiento })
    [pscustomobject]@{ nombre = $g[0]; total = $eq.Count; graves = ($eq | Measure-Object graves -Sum).Sum; abiertos = ($eq | Measure-Object abiertos -Sum).Sum
      sinReportar = @($eq | Where-Object { $_.minutos -gt 60 }).Count; linux = @($eq | Where-Object sistema -eq "Linux").Count
      puntaje = $(if ($punt.Count) { [int](($punt | Measure-Object -Average).Average) } else { $null }); peorPuntaje = $(if ($punt.Count) { ($punt | Measure-Object -Minimum).Minimum } else { $null })
      cumplimiento = $(if ($cump.Count) { [int](($cump | Measure-Object -Average).Average) } else { $null })
      equipos = @($eq | Sort-Object @{ e = { -[int]$_.graves } }, @{ e = { [int]$_.puntaje } }) }
  }
  [pscustomobject]@{ carpeta = $carpeta; existe = $true; hora = (Get-Date).ToString("s"); empresas = @($empresas | Sort-Object @{ e = { -[int]$_.graves } }, nombre) }
}
