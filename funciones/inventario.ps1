# Inventario de equipos de la red: cada equipo que aparece en un escaneo queda registrado por su MAC,
# con el nombre que le pongas y si lo conoces o no. Se guarda en %LOCALAPPDATA%\Centinela\inventario.json.

$script:archivoInventario = Join-Path $env:LOCALAPPDATA "Centinela\inventario.json"

function Read-Inventario {
  $h = [ordered]@{}
  if (Test-Path $script:archivoInventario) {
    # En PowerShell 5.1, ConvertFrom-Json entrega una lista JSON como un solo objeto: se guarda primero y luego se recorre
    try { $datos = [IO.File]::ReadAllText($script:archivoInventario) | ConvertFrom-Json; foreach ($e in $datos) { if ($e.mac) { $h["$($e.mac)"] = $e } } } catch { }
  }
  $h
}
function Save-Inventario($h) {
  New-Item -ItemType Directory -Force -Path (Split-Path $script:archivoInventario) | Out-Null
  [IO.File]::WriteAllText($script:archivoInventario, (ConvertTo-Json -InputObject @($h.Values) -Depth 4), [Text.Encoding]::UTF8)
}
# Varios hilos del servidor pueden tocar el archivo a la vez: se usa un candado común
function Use-Inventario([scriptblock]$hacer) {
  $candado = $(if ($compartido) { $compartido.SyncRoot } else { $script:archivoInventario })
  [Threading.Monitor]::Enter($candado)
  try { & $hacer } finally { [Threading.Monitor]::Exit($candado) }
}

# Junta el inventario guardado con el último escaneo de la red (tarea «red»)
function Get-Inventario {
  Use-Inventario {
    $inv = Read-Inventario
    $red = $null; $hora = ""
    if ($tareas -and $tareas["red"] -and $tareas["red"].json) { try { $red = $tareas["red"].json | ConvertFrom-Json; $hora = "$($tareas['red'].hora)" } catch { } }
    $cambio = $false
    foreach ($e in @($(if ($red) { $red.equipos }))) {
      if (-not $e.mac -or $e.mac -match '^(00-){5}00$') { continue }
      $k = "$($e.mac)".ToUpper()
      if (-not $inv.Contains($k)) {
        $inv[$k] = [pscustomobject]@{ mac = $k; nombre = ""; conocido = $false; primeraVez = $hora; ultimaVez = ""; ultimoEscaneo = ""; veces = 0; ip = ""; host = ""; fabricante = ""; macPrivada = $false; esRouter = $false; puertos = @(); upnp = "" }
      }
      $d = $inv[$k]
      if ("$($d.ultimoEscaneo)" -ne $hora) {
        foreach ($p in @{ ultimaVez = $hora; ultimoEscaneo = $hora; veces = [int]$d.veces + 1; ip = "$($e.ip)"; host = "$($e.nombre)"; fabricante = "$($e.fabricante)"; macPrivada = [bool]$e.macPrivada; esRouter = [bool]$e.esRouter; puertos = @($e.puertos); upnp = $(if ($e.upnp) { "$($e.upnp.modelo) $($e.upnp.nombre)".Trim() } else { "" }) }.GetEnumerator()) {
          if ($d.PSObject.Properties[$p.Key]) { $d.($p.Key) = $p.Value } else { $d | Add-Member -NotePropertyName $p.Key -NotePropertyValue $p.Value }
        }
        $cambio = $true
      }
    }
    if ($cambio) { Save-Inventario $inv }
    $lista = foreach ($d in $inv.Values) { $x = $d.PSObject.Copy(); $x | Add-Member -NotePropertyName enLinea -NotePropertyValue ([bool]($hora -and "$($d.ultimoEscaneo)" -eq $hora)) -Force; $x }
    [pscustomobject]@{ escaneo = $hora; red = $(if ($red) { "$($red.red)" } else { "" }); router = $(if ($red) { "$($red.router)" } else { "" }); equipos = @($lista) }
  }
}

# $cambios puede traer «nombre» (texto, hasta 40 letras) y/o «conocido» ("0" o "1"); lo que no venga no se toca
function Set-Inventario([string]$mac, [hashtable]$cambios) {
  Use-Inventario {
    $inv = Read-Inventario
    $k = $mac.ToUpper()
    if (-not $inv.Contains($k)) { return @{ ok = $false; mensaje = "Ese equipo no está en el inventario." } }
    if ($cambios.ContainsKey("nombre")) { $n = ("$($cambios.nombre)" -replace '[\x00-\x1f<>]', '').Trim(); $inv[$k].nombre = $n.Substring(0, [Math]::Min(40, $n.Length)) }
    if ($cambios.conocido -in "0", "1") { $inv[$k].conocido = ($cambios.conocido -eq "1") }
    Save-Inventario $inv
    @{ ok = $true }
  }
}

function Remove-Inventario([string]$mac) {
  Use-Inventario {
    $inv = Read-Inventario
    $k = $mac.ToUpper()
    if ($inv.Contains($k)) { $inv.Remove($k); Save-Inventario $inv }
    @{ ok = $true }
  }
}
