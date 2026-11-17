# Servidor local de Centinela: http://localhost:8765
# Sirve la interfaz y una API que lee los puertos reales de este equipo.
# Para poder cerrar puertos (reglas del Firewall de Windows) hay que ejecutarlo como administrador: iniciar-admin.cmd
#
# Cómo está armado: este hilo solo recibe las conexiones; cada petición la atiende un hilo de un grupo (hasta 8 a la vez),
# así una revisión lenta no deja esperando al resto de la interfaz. El motor de detección corre en su propio hilo.
$root = $PSScriptRoot
$port = $(if ($env:PORT) { $env:PORT } else { 8765 })
$listener = New-Object System.Net.HttpListener
$listener.Prefixes.Add("http://localhost:$port/")
# Código de salida 3 = el puerto está ocupado (Centinela.exe no lo vuelve a intentar; avisa)
try { $listener.Start() } catch { Write-Host "No se pudo abrir el puerto $port`: $($_.Exception.Message)"; exit 3 }
Write-Host "Centinela en http://localhost:$port"

# ---------- Datos compartidos entre hilos ----------
$compartido = [hashtable]::Synchronized(@{})                 # cachés comunes (reglas de bloqueo del firewall)
$tareas = [hashtable]::Synchronized(@{})                     # resultados de las tareas largas
$hilos = [System.Collections.ArrayList]::Synchronized((New-Object System.Collections.ArrayList))
# Tareas largas que la interfaz puede pedir por /api/tarea (corren en otro hilo y guardan su último resultado)
$comandosTarea = @{ salud = "Get-Salud"; programas = "Get-ProgramasViejos"; procesos = "Get-Procesos"; red = "Get-Red"; privacidad = "Get-Privacidad"; wifi = "Get-Wifi"; basesdatos = "Get-BasesDatos"; nube = "Get-NubeSombra"
  escaner = "Get-EscanerRed"; malware = "Invoke-EscanerMalware"; copias = "Invoke-CopiaVersionada"; web = "Get-AuditoriaWeb"; buscar = "Search-Amenazas"; linea = "Get-LineaTiempo" }
# Qué «arg» acepta cada tarea (por defecto: una IP o un rango)
$argTareas = @{ malware = '^[A-Za-z0-9+/=]{4,1400}$'; buscar = '^[A-Za-z0-9+/=]{4,1400}$'; web = '^[a-z0-9.-]{3,253}$'; linea = '^\d{1,2}$' }
# Herramientas que se usan por POST /api/h?n=nombre con un JSON en el cuerpo (las de la lista de abajo, solo administradores de Centinela)
$herramientas = @{
  "firewall.ver" = "Get-FirewallCentinela"; "firewall.bloquear" = "New-BloqueoCentinela"; "firewall.quitar" = "Remove-ReglaCentinela"
  "ransomware.ver" = "Get-Ransomware"; "ransomware.config" = "Set-Ransomware"; "copias.versiones" = "Get-VersionesCopia"; "copias.restaurar" = "Restore-Copia"
  "trafico.ver" = "Get-Trafico"; "buscar.consultas" = "Get-ConsultasPreparadas"
  "casos.ver" = "Get-Casos"; "casos.guardar" = "Set-Caso"; "politicas.ver" = "Test-Politicas"; "politicas.guardar" = "Set-Politicas"
  "reglas.ver" = "Get-ReglasPropias"; "reglas.guardar" = "Set-ReglaPropia"; "reglas.borrar" = "Remove-ReglaPropia"
  "verificar.ruta" = "Get-VerificarRuta"; "borrado.seguro" = "Remove-ArchivoSeguro"; "boveda.leer" = "Get-Boveda"; "boveda.guardar" = "Set-Boveda"
  "central.ver" = "Get-Central"; "central.config" = "Set-Central"
}
$herramientasAdmin = "firewall.bloquear", "firewall.quitar", "ransomware.config", "copias.restaurar", "casos.guardar", "politicas.guardar", "reglas.guardar", "reglas.borrar", "borrado.seguro", "central.config"
# Clave del icono de Centinela (Centinela.exe): le permite pedir el cierre ordenado cuando no hay usuarios creados
$bytesLanzador = New-Object byte[] 24; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytesLanzador)
$compartido.lanzador = [Convert]::ToBase64String($bytesLanzador)
try { New-Item -ItemType Directory -Force -Path (Join-Path $env:LOCALAPPDATA "Centinela") | Out-Null; [IO.File]::WriteAllText((Join-Path $env:LOCALAPPDATA "Centinela\lanzador.token"), $compartido.lanzador) } catch { }
# Motor de detección: publica su vista en JSON (vista) y recibe órdenes de la interfaz (cola)
$motorDatos = [hashtable]::Synchronized(@{ vista = '{"estado":{"activo":false,"iniciando":true},"incidentes":[],"reglas":[],"actividad":[]}'; cola = New-Object 'System.Collections.Concurrent.ConcurrentQueue[string]' })

# ---------- Motor de detección ----------
$motorHilo = [runspacefactory]::CreateRunspace()
$motorHilo.Open()
foreach ($v in @{ M = $motorDatos; root = $root; port = $port; compartido = $compartido }.GetEnumerator()) { $motorHilo.SessionStateProxy.SetVariable($v.Key, $v.Value) }
$motorPs = [powershell]::Create()
$motorPs.Runspace = $motorHilo
[void]$motorPs.AddScript({
  try {
    . (Join-Path $root "nucleo.ps1")
    . (Join-Path $root "motor\motor.ps1")
    . (Join-Path $root "motor\respuesta.ps1")
    # Fuentes nuevas (acceso remoto, certificados, minería...). Si fallan, el resto del motor sigue.
    try { . (Join-Path $root "motor\fuentes2.ps1") } catch { }
    Start-Motor $M
  } catch {
    $M.vista = (@{ estado = @{ activo = $false; error = "El motor se detuvo: $($_.Exception.Message)" }; incidentes = @(); reglas = @(); actividad = @() } | ConvertTo-Json -Depth 4 -Compress)
  }
})
$motorAsync = $motorPs.BeginInvoke()
Write-Host "Motor de detección en marcha"

# ---------- Publicador (Empresa): historial diario y resumen en la carpeta compartida, cada 10 minutos ----------
$pubHilo = [runspacefactory]::CreateRunspace()
$pubHilo.Open()
foreach ($v in @{ motorDatos = $motorDatos; tareas = $tareas; compartido = $compartido; root = $root; port = $port }.GetEnumerator()) { $pubHilo.SessionStateProxy.SetVariable($v.Key, $v.Value) }
$pubPs = [powershell]::Create()
$pubPs.Runspace = $pubHilo
[void]$pubPs.AddScript({
  . (Join-Path $root "nucleo.ps1")
  foreach ($f in Get-ChildItem (Join-Path $root "funciones") -Filter *.ps1) { . $f.FullName }
  Start-Publicador
})
$pubAsync = $pubPs.BeginInvoke()

# ---------- Vigía de la trampa de ransomware: revisa los archivos señuelo cada 3 segundos ----------
$vigHilo = [runspacefactory]::CreateRunspace()
$vigHilo.Open()
foreach ($v in @{ motorDatos = $motorDatos; tareas = $tareas; compartido = $compartido; root = $root; port = $port }.GetEnumerator()) { $vigHilo.SessionStateProxy.SetVariable($v.Key, $v.Value) }
$vigPs = [powershell]::Create()
$vigPs.Runspace = $vigHilo
[void]$vigPs.AddScript({
  . (Join-Path $root "nucleo.ps1")
  foreach ($f in Get-ChildItem (Join-Path $root "funciones") -Filter *.ps1) { . $f.FullName }
  Start-VigiaTrampa
})
$vigAsync = $vigPs.BeginInvoke()

# ---------- Grupo de hilos que atienden las peticiones ----------
$iss = [initialsessionstate]::CreateDefault()
foreach ($v in @{ root = $root; port = $port; compartido = $compartido; tareas = $tareas; hilos = $hilos; comandosTarea = $comandosTarea; motorDatos = $motorDatos; argTareas = $argTareas; herramientas = $herramientas; herramientasAdmin = $herramientasAdmin }.GetEnumerator()) {
  $iss.Variables.Add((New-Object System.Management.Automation.Runspaces.SessionStateVariableEntry -ArgumentList $v.Key, $v.Value, ""))
}
$pool = [runspacefactory]::CreateRunspacePool(2, 8, $iss, $Host)
$pool.Open()

# Lo que hace cada hilo con una petición. La primera vez carga las funciones; después quedan en memoria.
$ATENDER = {
  param($ctx)
  if (-not (Get-Command Send-Texto -ErrorAction SilentlyContinue)) {
    . (Join-Path $root "nucleo.ps1")
    foreach ($f in Get-ChildItem (Join-Path $root "funciones") -Filter *.ps1) { . $f.FullName }
  }
  # Solo se atiende a este mismo PC. Windows acepta «localhost» por cualquier tarjeta de red si alguien finge
  # ese nombre, así que se revisa de dónde viene la conexión.
  if (-not [Net.IPAddress]::IsLoopback($ctx.Request.RemoteEndPoint.Address)) { try { $ctx.Response.StatusCode = 403; $ctx.Response.Close() } catch { }; return }
  $path = ""
  try {
    $path = [Uri]::UnescapeDataString($ctx.Request.Url.AbsolutePath.TrimStart("/"))
    # Toda la API pide una sesión (clave secreta en la cabecera X-Sesion), salvo lo necesario para conseguirla.
    # Las acciones que cambian algo en el equipo solo las puede hacer un administrador de Centinela.
    if ($path.StartsWith("api/") -and $path -notin "api/ping", "api/sesion", "api/entrar", "api/apagar") {
      $sesion = Get-SesionCentinela $ctx
      if (-not $sesion) { $ctx.Response.StatusCode = 401; Send-Texto $ctx '{"necesitaSesion":true}'; $ctx.Response.Close(); return }
      $soloAdmin = "api/motor/accion", "api/cerrar", "api/abrir", "api/procesos/cerrar", "api/inventario/editar", "api/wifi/olvidar", "api/empresa/config", "api/empresa/publicar", "api/acceso/usuario", "api/ajustes/inicio"
      if ($path -in $soloAdmin -and $sesion.rol -ne "admin") { $ctx.Response.StatusCode = 403; Send-Texto $ctx '{"soloAdmin":true,"mensaje":"Solo un administrador de Centinela puede hacer esto."}'; $ctx.Response.Close(); return }
    }
    $leerCuerpo = { try { (New-Object IO.StreamReader -ArgumentList $ctx.Request.InputStream, ([Text.Encoding]::UTF8)).ReadToEnd() | ConvertFrom-Json } catch { $null } }
    switch ($path) {
      # Centinela.exe lo usa para saber si el servidor vive, con qué permisos corre y si pide contraseña
      "api/ping"   { Send-Json $ctx @{ ok = $true; app = "centinela"; pid = $PID; admin = [bool](Test-Admin); protegido = [bool]@(Read-Usuarios).Count } }
      "api/sesion" {
        # Sin usuarios creados, la interfaz recibe una sesión de administrador (como hasta ahora). Con usuarios, hay que entrar.
        if ($ctx.Request.Headers["X-Centinela"] -ne "1") { $ctx.Response.StatusCode = 403 }
        elseif (@(Read-Usuarios).Count) { $s = Get-SesionCentinela $ctx; if ($s) { Send-Json $ctx @{ protegido = $true; usuario = $s.usuario; rol = $s.rol } } else { Send-Json $ctx @{ protegido = $true } } }
        else { Send-Json $ctx @{ protegido = $false; token = (New-SesionCentinela "local" "admin"); usuario = "local"; rol = "admin" } }
      }
      "api/entrar" {
        if ($ctx.Request.HttpMethod -ne "POST" -or $ctx.Request.Headers["X-Centinela"] -ne "1") { $ctx.Response.StatusCode = 403 }
        else {
          $j = & $leerCuerpo
          if (-not $j) { $ctx.Response.StatusCode = 400 }
          else { $r = Invoke-EntrarCentinela "$($j.usuario)" "$($j.clave)"; if (-not $r.ok) { $ctx.Response.StatusCode = 401 }; Send-Json $ctx $r }
        }
      }
      "api/salir" { $t = "$($ctx.Request.Headers['X-Sesion'])"; if ($compartido.sesiones -and $t) { $compartido.sesiones.Remove($t) }; Send-Json $ctx @{ ok = $true } }
      "api/ajustes" { Send-Json $ctx (Get-Ajustes) }
      "api/acceso/usuario" {
        if ($ctx.Request.HttpMethod -ne "POST") { $ctx.Response.StatusCode = 405 }
        else {
          $j = & $leerCuerpo
          if (-not $j) { $ctx.Response.StatusCode = 400 }
          elseif ($j.borrar) { Send-Json $ctx (Remove-UsuarioCentinela "$($j.usuario)") }
          else { Send-Json $ctx (Set-UsuarioCentinela "$($j.usuario)" "$($j.clave)" "$($j.rol)") }
        }
      }
      "api/ajustes/inicio" { if ($ctx.Request.HttpMethod -ne "POST") { $ctx.Response.StatusCode = 405 } else { Send-Json $ctx (Set-InicioWindows ($ctx.Request.QueryString["valor"] -eq "1")) } }
      "api/apagar" {
        # Cerrar Centinela: un administrador con sesión, o el icono de Centinela (Centinela.exe) si no hay usuarios creados
        $s = Get-SesionCentinela $ctx; $lanz = "$($ctx.Request.Headers['X-Lanzador'])"
        $permitido = ($s -and $s.rol -eq "admin") -or (-not @(Read-Usuarios).Count -and $lanz -and $compartido.lanzador -and (Test-IgualSeguro $lanz $compartido.lanzador))
        if ($ctx.Request.HttpMethod -ne "POST") { $ctx.Response.StatusCode = 405 }
        elseif (-not $permitido) { $ctx.Response.StatusCode = 401; Send-Json $ctx @{ ok = $false; necesitaSesion = $true; mensaje = "Para cerrar Centinela entra como administrador (Ajustes)." } }
        else {
          $por = $(if ($s) { $s.usuario } else { "el icono de Centinela" })
          try { [IO.File]::WriteAllText((Join-Path $env:LOCALAPPDATA "Centinela\apagado.json"), (ConvertTo-Json -Compress -InputObject @{ hora = (Get-Date).ToString("s"); por = $por }), [Text.Encoding]::UTF8) } catch { }
          Add-RegistroAcceso "Centinela se cerró ($por)."
          Send-Json $ctx @{ ok = $true }; $ctx.Response.Close()
          Start-Sleep -Milliseconds 300
          [Environment]::Exit(0)
        }
      }
      "api/h" {
        # Herramientas nuevas: POST con JSON. El usuario de Centinela se pasa como «autor» (casos, bóveda).
        $n = "$($ctx.Request.QueryString['n'])"
        if ($ctx.Request.HttpMethod -ne "POST" -or $ctx.Request.Headers["X-Centinela"] -ne "1") { $ctx.Response.StatusCode = 403 }
        elseif (-not $herramientas.ContainsKey($n)) { $ctx.Response.StatusCode = 404 }
        elseif ($n -in $herramientasAdmin -and $sesion.rol -ne "admin") { $ctx.Response.StatusCode = 403; Send-Texto $ctx '{"soloAdmin":true,"mensaje":"Solo un administrador de Centinela puede hacer esto."}' }
        else {
          $j = & $leerCuerpo; if (-not $j) { $j = [pscustomobject]@{} }
          $j | Add-Member -NotePropertyName autor -NotePropertyValue "$($sesion.usuario)" -Force
          Send-Json $ctx (& $herramientas[$n] $j)
        }
      }
      "api/estado" { Send-Json $ctx (Get-Estado) }
      "api/equipo" { Send-Json $ctx (Get-Equipo) }
      "api/red" {
        # Escanear la red genera tráfico: solo se hace a pedido de la propia interfaz
        if ($ctx.Request.Headers["X-Centinela"] -ne "1") { $ctx.Response.StatusCode = 403 }
        else { Send-Json $ctx (Get-Red -Forzar:($ctx.Request.QueryString["nuevo"] -eq "1")) }
      }
      "api/motor" { Send-Texto $ctx $motorDatos.vista }
      "api/motor/accion" {
        # Órdenes al motor: solo por POST y desde la propia interfaz (cabecera X-Centinela)
        $q = $ctx.Request.QueryString
        $ok = $ctx.Request.HttpMethod -eq "POST" -and $ctx.Request.Headers["X-Centinela"] -eq "1"
        $orden = switch ($q["cmd"]) {
          "ciclo" { "ciclo" }
          "probar" { "probar" }
          "incidente" { if ($q["id"] -match '^[0-9a-f]{8}$' -and $q["estado"] -in "abierto", "revisado", "resuelto", "ignorar") { "incidente|$($q['id'])|$($q['estado'])" } }
          "regla" { if ($q["id"] -match '^(CEN|USR)-\d{3}$' -and $q["activa"] -in "0", "1") { "regla|$($q['id'])|$($q['activa'])" } }
          "notificar" { if ($q["valor"] -in "0", "1") { "notificar|$($q['valor'])" } }
          "vigilarRed" { if ($q["valor"] -in "0", "1") { "vigilarRed|$($q['valor'])" } }
          # Motor de respuesta
          "responder" { if ($q["id"] -match '^[0-9a-f]{8}$' -and $q["n"] -match '^\d{1,2}$') { "responder|$($q['id'])|$($q['n'])" } }
          "deshacer" { if ($q["id"] -match '^[0-9a-f]{8}$') { "deshacer|$($q['id'])" } }
          "respuestaModo" { if ($q["valor"] -in "manual", "automatico") { "respuestaModo|$($q['valor'])" } }
          "respuestaUmbral" { if ($q["valor"] -in "critica", "alta") { "respuestaUmbral|$($q['valor'])" } }
          "permitirAislar" { if ($q["valor"] -in "0", "1") { "permitirAislar|$($q['valor'])" } }
        }
        if (-not $ok) { $ctx.Response.StatusCode = 403 }
        elseif (-not $orden) { $ctx.Response.StatusCode = 400 }
        else { $motorDatos.cola.Enqueue($orden); Send-Json $ctx @{ ok = $true } }
      }
      "api/logs"    { Send-Json $ctx (Get-Logs) }
      "api/forense" { Send-Json $ctx (Get-Forense) }
      "api/redirecciones" {
        if ($ctx.Request.Headers["X-Centinela"] -ne "1") { $ctx.Response.StatusCode = 403 }
        else { Send-Json $ctx (Get-Redirects $ctx.Request.QueryString["url"]) }
      }
      "api/tarea" {
        # Resultado de una tarea larga; con ?empezar=1 (por POST) la vuelve a ejecutar
        $n = $ctx.Request.QueryString["nombre"]
        if ($ctx.Request.Headers["X-Centinela"] -ne "1" -or -not $comandosTarea.ContainsKey("$n")) { $ctx.Response.StatusCode = 403 }
        else {
          # «arg»: dato opcional para la tarea (solo números, puntos y barra: una IP o un rango)
          $arg = "$($ctx.Request.QueryString['arg'])"
          $patron = $(if ($argTareas.ContainsKey("$n")) { $argTareas["$n"] } else { '^[0-9./]{1,40}$' })
          if ($arg -and $arg -notmatch $patron) { $ctx.Response.StatusCode = 400 }
          elseif ($ctx.Request.QueryString["empezar"] -eq "1") { if ($ctx.Request.HttpMethod -eq "POST") { Start-Tarea $n $arg } else { $ctx.Response.StatusCode = 405 } }
          if ($ctx.Response.StatusCode -eq 200) { Send-Texto $ctx (Get-Tarea $n) }
        }
      }
      "api/procesos/cerrar" {
        # Cerrar un programa: solo por POST desde la propia interfaz. Los procesos vitales se rechazan.
        $id = "$($ctx.Request.QueryString['pid'])"
        if ($ctx.Request.HttpMethod -ne "POST" -or $ctx.Request.Headers["X-Centinela"] -ne "1") { $ctx.Response.StatusCode = 403 }
        elseif ($id -notmatch '^\d{1,7}$') { $ctx.Response.StatusCode = 400 }
        else { Send-Json $ctx (Stop-Proceso ([int]$id)) }
      }
      "api/procesos/huella" {
        $id = "$($ctx.Request.QueryString['pid'])"
        if ($ctx.Request.Headers["X-Centinela"] -ne "1") { $ctx.Response.StatusCode = 403 }
        elseif ($id -notmatch '^\d{1,7}$') { $ctx.Response.StatusCode = 400 }
        else { Send-Json $ctx (Get-Huella ([int]$id)) }
      }
      "api/inventario" {
        if ($ctx.Request.Headers["X-Centinela"] -ne "1") { $ctx.Response.StatusCode = 403 }
        else { Send-Json $ctx (Get-Inventario) }
      }
      "api/inventario/editar" {
        # Ponerle nombre a un equipo o marcarlo como conocido. Solo cambia el inventario de Centinela.
        $q = $ctx.Request.QueryString; $mac = "$($q['mac'])"
        if ($ctx.Request.HttpMethod -ne "POST" -or $ctx.Request.Headers["X-Centinela"] -ne "1") { $ctx.Response.StatusCode = 403 }
        elseif ($mac -notmatch '^([0-9A-Fa-f]{2}-){5}[0-9A-Fa-f]{2}$') { $ctx.Response.StatusCode = 400 }
        else {
          $cambios = @{}; if ($null -ne $q["nombre"]) { $cambios.nombre = $q["nombre"] }; if ($q["conocido"] -in "0", "1") { $cambios.conocido = $q["conocido"] }
          if ($q["olvidar"] -eq "1") { Send-Json $ctx (Remove-Inventario $mac) } else { Send-Json $ctx (Set-Inventario $mac $cambios) }
        }
      }
      "api/wifi/olvidar" {
        # Olvidar una red Wi-Fi guardada (como en Configuración de Windows). Solo por POST desde la interfaz.
        $n = "$($ctx.Request.QueryString['nombre'])"
        if ($ctx.Request.HttpMethod -ne "POST" -or $ctx.Request.Headers["X-Centinela"] -ne "1") { $ctx.Response.StatusCode = 403 }
        elseif (-not $n -or $n.Length -gt 64 -or $n -match '[\x00-\x1f"]') { $ctx.Response.StatusCode = 400 }
        else { Send-Json $ctx (Remove-WifiGuardada $n) }
      }
      "api/empresa" {
        if ($ctx.Request.Headers["X-Centinela"] -ne "1") { $ctx.Response.StatusCode = 403 }
        else { Send-Json $ctx (Get-Empresa) }
      }
      "api/empresa/config" {
        # Carpeta compartida y si este equipo publica su resumen. Solo por POST desde la interfaz.
        $q = $ctx.Request.QueryString
        if ($ctx.Request.HttpMethod -ne "POST" -or $ctx.Request.Headers["X-Centinela"] -ne "1") { $ctx.Response.StatusCode = 403 }
        elseif ($null -ne $q["carpeta"] -and ($q["carpeta"].Length -gt 240 -or $q["carpeta"] -match '[\x00-\x1f<>|?*]')) { $ctx.Response.StatusCode = 400 }
        else {
          $cambios = @{}; if ($null -ne $q["carpeta"]) { $cambios.carpeta = $q["carpeta"] }; if ($q["publicar"] -in "0", "1") { $cambios.publicar = $q["publicar"] }
          $r = Set-ConfigEmpresa $cambios
          if ($r.ok) { [void](Publish-Resumen) }
          Send-Json $ctx $r
        }
      }
      "api/empresa/publicar" {
        if ($ctx.Request.HttpMethod -ne "POST" -or $ctx.Request.Headers["X-Centinela"] -ne "1") { $ctx.Response.StatusCode = 403 }
        else { Send-Json $ctx (Publish-Resumen) }
      }
      "api/cerrar" { Invoke-Firewall $ctx "cerrar" }
      "api/abrir"  { Invoke-Firewall $ctx "abrir" }
      default {
        if (-not $path) { $path = "index.html" }
        $file = Join-Path $root $path
        if ((Test-Path $file -PathType Leaf) -and ([IO.Path]::GetFullPath($file).StartsWith($root))) {
          $bytes = [IO.File]::ReadAllBytes($file)
          $ext = [IO.Path]::GetExtension($file)
          $ctx.Response.ContentType = $(if ($types[$ext]) { $types[$ext] } else { "application/octet-stream" })
          # Sin caché: así el navegador siempre muestra la versión más nueva del diseño.
          $ctx.Response.Headers["Cache-Control"] = "no-store"
          $ctx.Response.OutputStream.Write($bytes, 0, $bytes.Length)
        } else { $ctx.Response.StatusCode = 404 }
      }
    }
  } catch {
    # El error se devuelve en la respuesta (el servidor solo escucha en este equipo) y se muestra en la ventana
    Write-Host "Error en /$path`: $($_.Exception.Message)"
    try { $ctx.Response.StatusCode = 500; Send-Texto $ctx (ConvertTo-Json -Compress -InputObject @{ error = "$($_.Exception.Message)" }) } catch { }
  }
  try { $ctx.Response.Close() } catch { }
}.ToString()

# ---------- Bucle principal: recibe y reparte ----------
$enCurso = New-Object System.Collections.Generic.List[object]
while ($listener.IsListening) {
  $ctx = $listener.GetContext()
  foreach ($e in $enCurso.ToArray()) { if ($e.async.IsCompleted) { try { $e.ps.Dispose() } catch { }; [void]$enCurso.Remove($e) } }
  $ps = [powershell]::Create()
  $ps.RunspacePool = $pool
  [void]$ps.AddScript($ATENDER).AddArgument($ctx)
  $enCurso.Add(@{ ps = $ps; async = $ps.BeginInvoke() })
}
