# Motor de respuesta de Centinela: qué hacer ante cada incidente.
# En modo Manual, cada incidente muestra sus respuestas como botones. En modo Automático, las ejecuta solo
# (según la gravedad mínima elegida). Todo queda registrado y casi todo se puede deshacer.
# Nunca toca procesos vitales de Windows, el router, este mismo equipo ni el puerto de Centinela.
# Necesita motor.ps1 cargado antes.

$script:playbooks = @{}
$script:acciones = New-Object System.Collections.Generic.List[object]      # historial de respuestas ejecutadas
$script:dirCuarentena = Join-Path $env:LOCALAPPDATA "Centinela\cuarentena"
$script:vitales = @("system", "idle", "smss", "csrss", "wininit", "winlogon", "services", "lsass", "lsaiso", "svchost", "explorer", "dwm", "fontdrvhost", "msmpeng", "nissrv", "securityhealthservice", "registry", "memory compression", "sihost", "taskhostw", "ctfmon", "runtimebroker", "searchhost", "startmenuexperiencehost", "textinputhost", "audiodg", "spoolsv")
foreach ($k in @{ respuestaModo = "manual"; respuestaUmbral = "critica"; permitirAislar = $false }.GetEnumerator()) {
  if (-not $script:config.PSObject.Properties[$k.Key]) { $script:config | Add-Member -NotePropertyName $k.Key -NotePropertyValue $k.Value }
}

$TITULOS = @{
  bloquearIP = "Bloquear la IP {0} en el firewall"; bloquearPuerto = "Bloquear el puerto {0} en el firewall"; cerrarProceso = "Cerrar el programa que usa el puerto (PID {0})"
  desactivarInicio = "Quitar «{0}» del inicio de Windows"; desactivarTarea = "Desactivar la tarea «{0}»"; cuarentena = "Poner el archivo en cuarentena"
  detenerServicio = "Detener y desactivar el servicio «{0}»"; reactivarDefensas = "Volver a encender el antivirus y el firewall"; desconectarWifi = "Desconectarse de esta Wi-Fi"
  aislarEquipo = "Aislar el equipo de la red"; quitarAdmin = "Quitar a «{0}» de Administradores"
}
$NECESITA_ADMIN = @("bloquearIP", "bloquearPuerto", "detenerServicio", "reactivarDefensas", "aislarEquipo", "quitarAdmin")

function Read-Respuestas {
  try {
    $j = Get-Content (Join-Path $root "motor\respuestas.json") -Raw -Encoding UTF8 | ConvertFrom-Json
    foreach ($p in $j.playbooks.PSObject.Properties) { $script:playbooks[$p.Name] = @($p.Value) }
  } catch { Add-Error "No se pudieron leer las respuestas: $($_.Exception.Message)" }
  foreach ($a in @(Read-Json "acciones.json")) { if ($a) { $script:acciones.Add($a) } }
}
function Save-Respuestas {
  try { [IO.File]::WriteAllText((Join-Path $script:dirDatos "acciones.json"), (ConvertTo-Json -InputObject @($script:acciones | Select-Object -First 200) -Depth 5), [Text.Encoding]::UTF8) } catch { }
}

# Las respuestas que corresponden a un incidente, con sus objetivos ya completados
function Get-Sugeridas($inc) {
  $lista = @()
  $n = 0
  foreach ($p in @($script:playbooks[$inc.regla])) {
    if (-not $p) { continue }
    if ($p.si -and -not (Test-Donde $inc.datos $p.si)) { continue }
    $obj = $(if ($p.objetivo) { Format-Texto $p.objetivo $inc.datos } else { "" })
    if ($obj -match '\{\w+\}') { continue }       # falta el dato: esta respuesta no aplica
    $lista += [pscustomobject]@{ n = $n; accion = $p.accion; objetivo = $obj; auto = [bool]$p.auto; admin = ($p.accion -in $NECESITA_ADMIN)
      titulo = ($TITULOS[$p.accion] -f $obj) }
    $n++
  }
  $lista
}

# Se llama cuando nace un incidente: guarda sus respuestas y, en modo Automático, las ejecuta
function Register-Respuesta($inc) {
  $sug = @(Get-Sugeridas $inc)
  $inc | Add-Member -NotePropertyName sugeridas -NotePropertyValue $sug -Force
  $inc | Add-Member -NotePropertyName acciones -NotePropertyValue @() -Force
  if ($script:config.respuestaModo -ne "automatico" -or -not $sug.Count) { return }
  $grav = @{ critica = 0; alta = 1; media = 2; baja = 3 }
  $limite = $(if ($script:config.respuestaUmbral -eq "alta") { 1 } else { 0 })
  if ($grav[$inc.gravedad] -gt $limite) { return }
  foreach ($s in $sug) {
    if (-not $s.auto) { continue }
    if ($s.accion -eq "aislarEquipo" -and -not $script:config.permitirAislar) { continue }
    [void](Invoke-Respuesta $inc $s "automática")
  }
}

function Test-IpProtegida([string]$ip) {
  if ($ip -notmatch '^\d{1,3}(\.\d{1,3}){3}$') { return "no es una IP válida" }
  if ($ip -match '^(127\.|0\.|255\.|224\.)') { return "es una dirección especial" }
  $propias = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | ForEach-Object { $_.IPAddress })
  if ($ip -in $propias) { return "es este mismo equipo" }
  $gw = @(Get-NetRoute -DestinationPrefix 0.0.0.0/0 -ErrorAction SilentlyContinue | ForEach-Object { "$($_.NextHop)" })
  if ($ip -in $gw) { return "es tu router: bloquearlo te dejaría sin Internet" }
  $null
}

# Ejecuta una respuesta. Devuelve el registro con el resultado y cómo deshacerla.
function Invoke-Respuesta($inc, $s, [string]$quien = "manual") {
  $reg = [pscustomobject]@{ id = ([guid]::NewGuid().ToString("N")).Substring(0, 8); hora = (Get-Date).ToString("s"); incidente = $inc.id; incidenteTitulo = $inc.titulo
    accion = $s.accion; objetivo = $s.objetivo; titulo = $s.titulo; quien = $quien; ok = $false; mensaje = ""; comando = ""; deshacer = $null; deshecha = $false }
  $o = $s.objetivo
  try {
    if ($s.accion -in $NECESITA_ADMIN -and -not (Test-Admin)) {
      $reg.mensaje = "Necesita permisos de administrador. Abre Centinela con iniciar-admin.cmd y vuelve a intentarlo."
      $reg.comando = switch ($s.accion) {
        "bloquearIP" { "New-NetFirewallRule -DisplayName 'Centinela IP $o' -Direction Inbound -RemoteAddress $o -Action Block" }
        "bloquearPuerto" { "New-NetFirewallRule -DisplayName 'Centinela bloqueo $o' -Direction Inbound -Protocol TCP -LocalPort $o -Action Block" }
        default { "" }
      }
    } else {
      switch ($s.accion) {
        "bloquearIP" {
          $p = Test-IpProtegida $o; if ($p) { throw "No se bloquea: $p." }
          foreach ($dir in "Inbound", "Outbound") { if (-not (Get-NetFirewallRule -DisplayName "Centinela IP $o ($dir)" -ErrorAction SilentlyContinue)) { New-NetFirewallRule -DisplayName "Centinela IP $o ($dir)" -Direction $dir -RemoteAddress $o -Action Block | Out-Null } }
          $reg.ok = $true; $reg.mensaje = "La IP $o quedó bloqueada en ambos sentidos."; $reg.deshacer = @{ tipo = "reglas"; nombres = @("Centinela IP $o (Inbound)", "Centinela IP $o (Outbound)") }
        }
        "bloquearPuerto" {
          if ([int]$o -eq [int]$port) { throw "No se bloquea el puerto de Centinela." }
          if (-not (Get-NetFirewallRule -DisplayName "Centinela bloqueo $o" -ErrorAction SilentlyContinue)) { New-NetFirewallRule -DisplayName "Centinela bloqueo $o" -Direction Inbound -Protocol TCP -LocalPort $o -Action Block | Out-Null }
          Get-Blocked -Refresh | Out-Null
          $reg.ok = $true; $reg.mensaje = "El puerto $o quedó bloqueado para conexiones de entrada."; $reg.deshacer = @{ tipo = "reglas"; nombres = @("Centinela bloqueo $o") }
        }
        "cerrarProceso" {
          $pr = Get-Process -Id ([int]$o) -ErrorAction Stop
          if ($pr.ProcessName.ToLower() -in $script:vitales -or $pr.Id -eq $PID -or $pr.Id -le 4) { throw "«$($pr.ProcessName)» es un proceso vital de Windows o de Centinela: no se cierra." }
          Stop-Process -Id $pr.Id -Force -ErrorAction Stop
          $reg.ok = $true; $reg.mensaje = "Se cerró «$($pr.ProcessName)» (PID $($pr.Id)). Esta acción no se puede deshacer, pero puedes volver a abrir el programa."
        }
        "desactivarInicio" {
          $hecho = $false
          foreach ($k in "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run", "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run", "HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run") {
            $v = (Get-ItemProperty $k -ErrorAction SilentlyContinue).$o
            if ($null -ne $v) {
              Remove-ItemProperty -Path $k -Name $o -ErrorAction Stop
              $reg.deshacer = @{ tipo = "registro"; clave = $k; nombre = $o; valor = "$v" }; $hecho = $true; break
            }
          }
          if (-not $hecho) {
            foreach ($carpeta in "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup", "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp") {
              $f = Join-Path $carpeta $o
              if (Test-Path -LiteralPath $f) { $destino = Move-ACuarentena $f; $reg.deshacer = @{ tipo = "archivo"; original = $f; cuarentena = $destino }; $hecho = $true; break }
            }
          }
          if (-not $hecho) { throw "No se encontró «$o» en el inicio de Windows (quizás ya no está)." }
          $reg.ok = $true; $reg.mensaje = "«$o» ya no arrancará con Windows. Se guardó cómo volver a activarlo."
        }
        "desactivarTarea" {
          $t = Get-ScheduledTask -TaskName $o -ErrorAction Stop | Select-Object -First 1
          $t | Disable-ScheduledTask -ErrorAction Stop | Out-Null
          $reg.ok = $true; $reg.mensaje = "La tarea «$o» quedó desactivada."; $reg.deshacer = @{ tipo = "tarea"; nombre = $o; ruta = "$($t.TaskPath)" }
        }
        "cuarentena" {
          if (-not (Test-Path -LiteralPath $o)) { throw "El archivo ya no está en $o." }
          $destino = Move-ACuarentena $o
          $reg.ok = $true; $reg.mensaje = "El archivo se movió a la cuarentena de Centinela y ya no se puede abrir por accidente."; $reg.deshacer = @{ tipo = "archivo"; original = $o; cuarentena = $destino }
        }
        "detenerServicio" {
          $sv = Get-Service -Name $o -ErrorAction Stop
          $antes = (Get-CimInstance Win32_Service -Filter "Name='$($sv.Name)'" -ErrorAction SilentlyContinue).StartMode
          Stop-Service -Name $sv.Name -Force -ErrorAction SilentlyContinue
          Set-Service -Name $sv.Name -StartupType Disabled -ErrorAction Stop
          $reg.ok = $true; $reg.mensaje = "El servicio «$o» se detuvo y no volverá a arrancar."; $reg.deshacer = @{ tipo = "servicio"; nombre = $sv.Name; inicio = "$antes" }
        }
        "reactivarDefensas" {
          Set-MpPreference -DisableRealtimeMonitoring $false -ErrorAction SilentlyContinue
          Set-NetFirewallProfile -Profile Domain, Private, Public -Enabled True -ErrorAction Stop
          $reg.ok = $true; $reg.mensaje = "Se pidió encender la protección en tiempo real y el firewall en los tres perfiles."
        }
        "desconectarWifi" {
          $ssid = ""; foreach ($l in @(netsh wlan show interfaces 2>$null)) { if ($l -match '^\s*SSID\s*:\s*(.+)$') { $ssid = $Matches[1].Trim() } }
          netsh wlan disconnect | Out-Null
          $reg.ok = $true; $reg.mensaje = "Te desconectaste de la Wi-Fi «$ssid»."; if ($ssid) { $reg.deshacer = @{ tipo = "wifi"; ssid = $ssid } }
        }
        "aislarEquipo" {
          foreach ($dir in "Inbound", "Outbound") { if (-not (Get-NetFirewallRule -DisplayName "Centinela aislamiento ($dir)" -ErrorAction SilentlyContinue)) { New-NetFirewallRule -DisplayName "Centinela aislamiento ($dir)" -Direction $dir -RemoteAddress Any -Action Block | Out-Null } }
          $reg.ok = $true; $reg.mensaje = "El equipo quedó aislado: no entra ni sale tráfico de red. Centinela sigue funcionando en este PC."; $reg.deshacer = @{ tipo = "reglas"; nombres = @("Centinela aislamiento (Inbound)", "Centinela aislamiento (Outbound)") }
        }
        "quitarAdmin" {
          $yo = [Security.Principal.WindowsIdentity]::GetCurrent().Name
          if ($o -eq $yo) { throw "No se quita tu propia cuenta: perderías el control del equipo." }
          Remove-LocalGroupMember -SID "S-1-5-32-544" -Member $o -ErrorAction Stop
          $reg.ok = $true; $reg.mensaje = "«$o» ya no es administrador."; $reg.deshacer = @{ tipo = "admin"; nombre = $o }
        }
        default { throw "Respuesta desconocida: $($s.accion)" }
      }
    }
  } catch { $reg.mensaje = "No se pudo: $($_.Exception.Message)" }
  $script:acciones.Insert(0, $reg)
  while ($script:acciones.Count -gt 200) { $script:acciones.RemoveAt($script:acciones.Count - 1) }
  if (-not $inc.PSObject.Properties["acciones"]) { $inc | Add-Member -NotePropertyName acciones -NotePropertyValue @() }
  $inc.acciones = @(@($reg) + @($inc.acciones) | Where-Object { $_ })
  Add-Actividad "Respuesta $quien`: $($s.titulo) → $(if ($reg.ok) { 'hecho' } else { $reg.mensaje })"
  if ($quien -eq "automática" -and $reg.ok) { Show-Aviso "Centinela respondió solo" "$($s.titulo). Motivo: $($inc.titulo)" }
  $reg
}

function Move-ACuarentena([string]$ruta) {
  New-Item -ItemType Directory -Force -Path $script:dirCuarentena | Out-Null
  $destino = Join-Path $script:dirCuarentena ("{0}_{1}.bloqueado" -f (Get-Date).ToString("yyyyMMddHHmmss"), (Split-Path $ruta -Leaf))
  Move-Item -LiteralPath $ruta -Destination $destino -Force -ErrorAction Stop
  $destino
}

# Deshace una respuesta ya ejecutada
function Undo-Respuesta([string]$id) {
  $reg = $script:acciones | Where-Object { $_.id -eq $id } | Select-Object -First 1
  if (-not $reg -or -not $reg.deshacer -or $reg.deshecha) { return }
  $d = $reg.deshacer
  $tipo = Get-Valor $d "tipo"
  if ($tipo -in "reglas", "servicio", "admin" -and -not (Test-Admin)) {
    Add-Error "Para deshacer «$($reg.titulo)» hay que abrir Centinela como administrador (iniciar-admin.cmd)."
    return
  }
  try {
    switch ($tipo) {
      "reglas" { foreach ($n in @(Get-Valor $d "nombres")) { Remove-NetFirewallRule -DisplayName $n -ErrorAction SilentlyContinue }; Get-Blocked -Refresh | Out-Null }
      "registro" { Set-ItemProperty -Path (Get-Valor $d "clave") -Name (Get-Valor $d "nombre") -Value (Get-Valor $d "valor") -ErrorAction Stop }
      "archivo" { Move-Item -LiteralPath (Get-Valor $d "cuarentena") -Destination (Get-Valor $d "original") -ErrorAction Stop }
      "tarea" { Enable-ScheduledTask -TaskName (Get-Valor $d "nombre") -ErrorAction Stop | Out-Null }
      "servicio" { $m = @{ Auto = "Automatic"; Manual = "Manual"; Disabled = "Disabled" }[(Get-Valor $d "inicio")]; Set-Service -Name (Get-Valor $d "nombre") -StartupType $(if ($m) { $m } else { "Manual" }) -ErrorAction Stop }
      "wifi" { netsh wlan connect name="$(Get-Valor $d 'ssid')" | Out-Null }
      "admin" { Add-LocalGroupMember -SID "S-1-5-32-544" -Member (Get-Valor $d "nombre") -ErrorAction Stop }
    }
    $reg.deshecha = $true
    # El incidente guarda su propia copia del registro: también se marca ahí
    foreach ($inc in $script:incidentes) { foreach ($a in @($inc.acciones)) { if ($a -and $a.id -eq $id) { $a.deshecha = $true } } }
    Add-Actividad "Se deshizo: $($reg.titulo)"
  } catch { Add-Error "No se pudo deshacer «$($reg.titulo)»: $($_.Exception.Message)" }
}
