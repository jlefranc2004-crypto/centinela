# Privacidad: qué apps usaron la cámara, el micrófono y la ubicación (y cuáles los usan ahora),
# qué extensiones tiene cada navegador con sus permisos, y los ajustes de privacidad de Windows. Solo lectura.

$script:NOMBRES_APP = @{
  WindowsCamera = "Cámara de Windows"; MSTeams = "Microsoft Teams"; WindowsSoundRecorder = "Grabadora de sonido"; ScreenSketch = "Recortes"
  XboxGamingOverlay = "Xbox Game Bar"; GamingApp = "Xbox"; "Client.WebExperience" = "Widgets de Windows"; StartExperiencesApp = "Inicio de Windows"
  immersivecontrolpanel = "Configuración de Windows"; WhatsAppDesktop = "WhatsApp"; LinkedInforWindows = "LinkedIn"; SpotifyMusic = "Spotify"
  RobloxGDK = "Roblox"; Claude = "Claude"; Codex = "Codex"; SkypeApp = "Skype"; ZoomUs = "Zoom"; People = "Contactos"; WindowsMaps = "Mapas"
}
$script:PERMISOS_EXT = [ordered]@{
  todas = "leer y cambiar todo lo que ves en cualquier web"; cookies = "leer tus cookies (las sesiones abiertas)"; webRequest = "ver y modificar el tráfico de la navegación"
  webRequestBlocking = "bloquear o cambiar el tráfico de la navegación"; debugger = "controlar el navegador como un depurador"; nativeMessaging = "hablar con programas instalados en el PC"
  proxy = "desviar tu navegación por otro servidor"; history = "leer tu historial"; clipboardRead = "leer el portapapeles"; management = "activar o quitar otras extensiones"
  downloads = "descargar archivos"; tabCapture = "grabar las pestañas"; desktopCapture = "grabar la pantalla"; privacy = "cambiar ajustes de privacidad del navegador"
  browsingData = "borrar datos de navegación"; webNavigation = "seguir cada página que visitas"; tabs = "ver las direcciones de todas tus pestañas"; scripting = "inyectar código en las páginas"
}

function ConvertFrom-FileTime($v) { if ($v -and [long]$v -gt 0) { try { return [DateTime]::FromFileTime([long]$v).ToString("s") } catch { } }; "" }

function Get-UsoDispositivos {
  $base = "HKCU:\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore"
  $out = New-Object System.Collections.Generic.List[object]
  $globales = @{}
  foreach ($cap in "webcam", "microphone", "location") {
    $globales[$cap] = "$((Get-ItemProperty "$base\$cap" -ErrorAction SilentlyContinue).Value)"
    $subs = @(Get-ChildItem "$base\$cap" -ErrorAction SilentlyContinue)
    $todas = @($subs | Where-Object { $_.PSChildName -ne "NonPackaged" } | ForEach-Object { @{ k = $_; tienda = $true } }) + @($subs | Where-Object { $_.PSChildName -eq "NonPackaged" } | ForEach-Object { Get-ChildItem $_.PSPath -ErrorAction SilentlyContinue } | ForEach-Object { @{ k = $_; tienda = $false } })
    foreach ($e in $todas) {
      $p = Get-ItemProperty $e.k.PSPath -ErrorAction SilentlyContinue
      $id = $e.k.PSChildName
      if ($e.tienda) {
        $corto = ($id -split '_')[0] -replace '^[^.]+\.', ''
        if ($id -match '^MicrosoftWindows\.Client\.WebExperience') { $corto = "Client.WebExperience" }
        $nombre = $(if ($script:NOMBRES_APP[$corto]) { $script:NOMBRES_APP[$corto] } else { $corto })
        $ruta = ""
      } else {
        $ruta = $id -replace '#', '\'
        $desc = $(try { (Get-Item -LiteralPath $ruta -ErrorAction Stop).VersionInfo.FileDescription } catch { "" })
        $nombre = $(if ("$desc".Trim()) { "$desc".Trim() } else { Split-Path $ruta -Leaf })
      }
      $ini = ConvertFrom-FileTime $p.LastUsedTimeStart; $fin = ConvertFrom-FileTime $p.LastUsedTimeStop
      $out.Add([pscustomobject]@{
        tipo = $cap; nombre = $nombre; ruta = $ruta; tienda = $e.tienda; permiso = $(if ($e.tienda) { "$($p.Value)" } else { "Allow" })
        ultimoUso = $(if ($fin) { $fin } else { $ini }); enUso = [bool]($ini -and -not $fin)
      })
    }
  }
  [pscustomobject]@{ globales = $globales; apps = $out.ToArray() }
}

# Lee el nombre real de una extensión (los manifiestos traducidos usan __MSG_clave__)
function Get-TextoExt([string]$texto, [string]$dir, [string]$idioma) {
  if ($texto -notmatch '^__MSG_(.+)__$') { return $texto }
  $clave = $Matches[1]
  foreach ($l in @("es", "es_419", $idioma, "en", "en_US") | Where-Object { $_ } | Select-Object -Unique) {
    $f = Join-Path $dir "_locales\$l\messages.json"
    if (Test-Path -LiteralPath $f) {
      try { $m = [IO.File]::ReadAllText($f) | ConvertFrom-Json; $p = $m.PSObject.Properties | Where-Object { $_.Name -ieq $clave } | Select-Object -First 1; if ($p) { return $p.Value.message } } catch { }
    }
  }
  $texto
}

function Get-RiesgoExt([string[]]$permisos, [bool]$fueraTienda) {
  $todas = @($permisos | Where-Object { $_ -match '^(<all_urls>|\*://\*/\*|https?://\*/\*|\*://\*/|https?://\*/)$' }).Count -gt 0
  $claves = @($permisos | Where-Object { $script:PERMISOS_EXT.Contains("$_") } | Select-Object -Unique)
  $graves = @($claves | Where-Object { $_ -in "cookies", "webRequest", "webRequestBlocking", "debugger", "nativeMessaging", "proxy" })
  $riesgo = $(if ($fueraTienda -or ($todas -and $graves.Count) -or "debugger" -in $claves) { "alta" } elseif ($todas -or $graves.Count -or $claves.Count -ge 3) { "media" } else { "baja" })
  $puede = @(); if ($todas) { $puede += $script:PERMISOS_EXT.todas }
  $puede += @($claves | ForEach-Object { $script:PERMISOS_EXT["$_"] })
  @{ riesgo = $riesgo; puede = $puede; todas = $todas }
}

function Get-Extensiones([hashtable]$navegadores) {
  if (-not $navegadores) {
    $navegadores = @{ "Google Chrome" = "$env:LOCALAPPDATA\Google\Chrome\User Data"; "Microsoft Edge" = "$env:LOCALAPPDATA\Microsoft\Edge\User Data"
      "Brave" = "$env:LOCALAPPDATA\BraveSoftware\Brave-Browser\User Data"; "Vivaldi" = "$env:LOCALAPPDATA\Vivaldi\User Data"; "Opera" = "$env:APPDATA\Opera Software" }
  }
  $out = New-Object System.Collections.Generic.List[object]
  foreach ($nav in $navegadores.GetEnumerator()) {
    if (-not (Test-Path -LiteralPath $nav.Value)) { continue }
    foreach ($perfil in @(Get-ChildItem -LiteralPath $nav.Value -Directory -ErrorAction SilentlyContinue | Where-Object { Test-Path -LiteralPath (Join-Path $_.FullName "Extensions") })) {
      foreach ($ext in @(Get-ChildItem -LiteralPath (Join-Path $perfil.FullName "Extensions") -Directory -ErrorAction SilentlyContinue)) {
        # Cada extensión guarda una carpeta por versión: se toma la más nueva
        $ver = Get-ChildItem -LiteralPath $ext.FullName -Directory -ErrorAction SilentlyContinue | Where-Object { Test-Path -LiteralPath (Join-Path $_.FullName "manifest.json") } | Sort-Object LastWriteTime -Descending | Select-Object -First 1
        if (-not $ver) { continue }
        try { $m = [IO.File]::ReadAllText((Join-Path $ver.FullName "manifest.json")) | ConvertFrom-Json } catch { continue }
        $permisos = @(@($m.permissions) + @($m.host_permissions) + @($m.content_scripts | ForEach-Object { $_.matches }) | Where-Object { $_ -is [string] })
        $fuera = -not ("$($m.update_url)" -match 'clients2\.google\.com|edge\.microsoft\.com|extensionwebstorecontent|opera\.com|brave\.com')
        $r = Get-RiesgoExt $permisos $fuera
        $out.Add([pscustomobject]@{
          navegador = $nav.Key; perfil = $(if ($perfil.Name -eq "Default") { "Perfil principal" } else { $perfil.Name }); id = $ext.Name
          nombre = (Get-TextoExt "$($m.name)" $ver.FullName "$($m.default_locale)"); descripcion = (Get-TextoExt "$($m.description)" $ver.FullName "$($m.default_locale)")
          version = "$($m.version)"; manifiesto = [int]$m.manifest_version; fueraTienda = $fuera; riesgo = $r.riesgo; puede = $r.puede; todasLasWebs = $r.todas
          instalada = $ver.LastWriteTime.ToString("s")
        })
      }
    }
  }
  # Firefox guarda la lista de complementos en extensions.json
  foreach ($f in @(Get-ChildItem "$env:APPDATA\Mozilla\Firefox\Profiles\*\extensions.json" -ErrorAction SilentlyContinue)) {
    try { $j = [IO.File]::ReadAllText($f.FullName) | ConvertFrom-Json } catch { continue }
    foreach ($a in @($j.addons | Where-Object { $_.type -eq "extension" -and $_.location -eq "app-profile" })) {
      $permisos = @(@($a.userPermissions.permissions) + @($a.userPermissions.origins) | Where-Object { $_ })
      $r = Get-RiesgoExt $permisos ($a.signedState -lt 2)
      $out.Add([pscustomobject]@{ navegador = "Firefox"; perfil = $f.Directory.Name; id = $a.id; nombre = "$($a.defaultLocale.name)"; descripcion = "$($a.defaultLocale.description)"
        version = "$($a.version)"; manifiesto = 0; fueraTienda = ($a.signedState -lt 2); riesgo = $r.riesgo; puede = $r.puede; todasLasWebs = $r.todas; activa = [bool]$a.active
        instalada = $(if ($a.installDate) { [DateTimeOffset]::FromUnixTimeMilliseconds([long]$a.installDate).LocalDateTime.ToString("s") } else { "" }) })
    }
  }
  $out.ToArray()
}

function Get-AjustesPrivacidad {
  $reg = { param($r, $n) try { (Get-ItemProperty -Path $r -ErrorAction Stop).$n } catch { $null } }
  $l = New-Object System.Collections.Generic.List[object]
  $pub = & $reg "HKCU:\Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo" "Enabled"
  $l.Add([pscustomobject]@{ nombre = "ID de publicidad"; activo = ($pub -ne 0); detalle = "Las apps lo usan para mostrarte anuncios según lo que haces."; donde = "Configuración > Privacidad y seguridad > General" })
  $act = & $reg "HKLM:\SOFTWARE\Policies\Microsoft\Windows\System" "PublishUserActivities"
  $l.Add([pscustomobject]@{ nombre = "Historial de actividad"; activo = ($act -ne 0); detalle = "Windows guarda qué apps, archivos y webs usas."; donde = "Configuración > Privacidad y seguridad > Historial de actividad" })
  $tel = & $reg "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\DataCollection" "AllowTelemetry"
  $telPol = & $reg "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection" "AllowTelemetry"
  $nivel = $(if ($null -ne $telPol) { $telPol } else { $tel })
  $l.Add([pscustomobject]@{ nombre = "Datos de diagnóstico opcionales"; activo = ($nivel -ge 3); detalle = "Envía a Microsoft datos extra sobre cómo usas el equipo y las webs que visitas en Edge."; donde = "Configuración > Privacidad y seguridad > Diagnóstico y comentarios" })
  $exp = & $reg "HKCU:\Software\Microsoft\Windows\CurrentVersion\Privacy" "TailoredExperiencesWithDiagnosticDataEnabled"
  $l.Add([pscustomobject]@{ nombre = "Experiencias personalizadas"; activo = ($exp -eq 1); detalle = "Usa tus datos de diagnóstico para mostrarte consejos y anuncios."; donde = "Configuración > Privacidad y seguridad > Diagnóstico y comentarios" })
  $ub = & $reg "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location" "Value"
  $l.Add([pscustomobject]@{ nombre = "Ubicación del equipo"; activo = ("$ub" -ne "Deny"); detalle = "Permite que Windows y las apps sepan dónde estás."; donde = "Configuración > Privacidad y seguridad > Ubicación" })
  $l.ToArray()
}

function Get-Privacidad {
  $u = Get-UsoDispositivos
  [pscustomobject]@{ hora = (Get-Date).ToString("s"); globales = $u.globales; apps = $u.apps; extensiones = @(Get-Extensiones); ajustes = Get-AjustesPrivacidad }
}
