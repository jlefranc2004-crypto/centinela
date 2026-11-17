# Utilidades del servidor que usan los hilos que atienden peticiones:
# respuestas JSON ya armadas y tareas largas en segundo plano (/api/tarea).
# Necesita las tablas compartidas $tareas, $hilos y $comandosTarea (las crea servidor.ps1).

function Send-Texto($ctx, [string]$json) {
  $bytes = [Text.Encoding]::UTF8.GetBytes($json)
  $ctx.Response.ContentType = "application/json; charset=utf-8"
  $ctx.Response.Headers["Cache-Control"] = "no-store"
  $ctx.Response.OutputStream.Write($bytes, 0, $bytes.Length)
}

# Empieza una tarea larga en otro hilo. Si ya está trabajando, no hace nada. El resultado anterior se conserva mientras tanto.
# $arg es un dato opcional para la tarea (por ejemplo, la IP o el rango que revisa el escáner de bases de datos).
function Start-Tarea([string]$nombre, [string]$arg = "") {
  foreach ($h in $hilos.ToArray()) { if ($h.async.IsCompleted) { try { $h.ps.Dispose(); $h.rs.Dispose() } catch { }; $hilos.Remove($h) } }
  $empieza = $false
  [Threading.Monitor]::Enter($tareas.SyncRoot)
  try {
    $t = $tareas[$nombre]
    if (-not ($t -and $t.estado -eq "trabajando")) {
      $tareas[$nombre] = @{ estado = "trabajando"; inicio = (Get-Date).ToString("s"); json = $(if ($t) { $t.json }); hora = $(if ($t) { $t.hora }); arg = $arg }
      $empieza = $true
    }
  } finally { [Threading.Monitor]::Exit($tareas.SyncRoot) }
  if (-not $empieza) { return }
  $rs = [runspacefactory]::CreateRunspace(); $rs.Open()
  foreach ($v in @{ T = $tareas; tareas = $tareas; root = $root; port = $port; compartido = $compartido; nombre = $nombre; comando = $comandosTarea[$nombre]; arg = $arg }.GetEnumerator()) { $rs.SessionStateProxy.SetVariable($v.Key, $v.Value) }
  $ps = [powershell]::Create(); $ps.Runspace = $rs
  [void]$ps.AddScript({
    try {
      . (Join-Path $root "nucleo.ps1")
      foreach ($f in Get-ChildItem (Join-Path $root "funciones") -Filter *.ps1) { . $f.FullName }
      $r = $(if ($arg) { & $comando $arg } else { & $comando })
      $T[$nombre] = @{ estado = "listo"; hora = (Get-Date).ToString("s"); json = (ConvertTo-Json -InputObject $r -Depth 6 -Compress); arg = $arg }
    } catch { $T[$nombre] = @{ estado = "error"; hora = (Get-Date).ToString("s"); mensaje = "$($_.Exception.Message)"; json = $T[$nombre].json; arg = $arg } }
  })
  [void]$hilos.Add(@{ ps = $ps; rs = $rs; async = $ps.BeginInvoke() })
}

function Get-Tarea([string]$nombre) {
  $t = $tareas[$nombre]
  if (-not $t) { return '{"estado":"nunca"}' }
  $cab = ConvertTo-Json -Compress -InputObject @{ estado = $t.estado; hora = "$($t.hora)"; inicio = "$($t.inicio)"; mensaje = "$($t.mensaje)"; arg = "$($t.arg)" }
  if ($t.json) { $cab.TrimEnd("}") + ',"datos":' + $t.json + "}" } else { $cab }
}
