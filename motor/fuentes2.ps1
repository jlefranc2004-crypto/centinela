# Fuentes nuevas del motor: programas de acceso remoto, certificados raíz instalados por el usuario, minería de
# criptomonedas, proxy del sistema, archivo hosts y exclusiones del antivirus. Reglas CEN-061 a CEN-066.

$script:ACCESO_REMOTO = [ordered]@{
  "AnyDesk" = "^anydesk"; "TeamViewer" = "^(teamviewer|tv_w32|tv_x64)"; "RustDesk" = "^rustdesk"; "ScreenConnect / ConnectWise" = "^(screenconnect|connectwisecontrol)"
  "Remote Utilities" = "^(rutserv|rfusclient)"; "Ammyy Admin" = "^aa_v3|^ammyy"; "Supremo" = "^supremo"; "Splashtop" = "^(srservice|splashtop)"
  "LogMeIn" = "^(logmein|lmiguardian)"; "MeshCentral" = "^meshagent"; "Atera" = "^ateraagent"; "Action1" = "^action1"; "VNC" = "^(winvnc|tvnserver|vncserver|uvnc)"
  "DameWare" = "^dwrcs"; "Zoho Assist" = "^zaservice"; "Chrome Remote Desktop" = "^remoting_host"; "NetSupport" = "^client32$"; "Radmin" = "^r(server3|admin)"
}
$script:PUERTOS_MINERIA = 3333, 4444, 5555, 7777, 8888, 9999, 14433, 14444, 45560, 45700
$script:cpuAntes = @{}; $script:cpuHora = $null

function Get-SenalesExtra {
  $l = New-Object System.Collections.Generic.List[object]
  $ahora = Get-Date
  $procs = @(Get-Process -ErrorAction SilentlyContinue)
  # Acceso remoto abierto
  foreach ($p in $procs) {
    foreach ($k in $script:ACCESO_REMOTO.Keys) {
      if ($p.ProcessName -match $script:ACCESO_REMOTO[$k]) { $l.Add((New-Senal "sistema.remoto" $ahora @{ programa = $k; proceso = $p.ProcessName; ruta = "$($p.Path)" } $true)); break }
    }
  }
  # Certificados raíz agregados por el usuario (almacén propio del usuario, no los de Windows)
  foreach ($k in @(Get-ChildItem "HKCU:\Software\Microsoft\SystemCertificates\Root\Certificates" -ErrorAction SilentlyContinue)) {
    $c = $null; try { $c = Get-Item "Cert:\CurrentUser\Root\$($k.PSChildName)" -ErrorAction Stop } catch { }
    $l.Add((New-Senal "sistema.certificado" $ahora @{ huella = $k.PSChildName; sujeto = $(if ($c) { $c.GetNameInfo("SimpleName", $false) } else { "" }); emisor = $(if ($c) { $c.GetNameInfo("SimpleName", $true) } else { "" }); vence = $(if ($c) { $c.NotAfter.ToString("dd-MM-yyyy") } else { "" }) } $true))
  }
  # Minería: uso de procesador entre dos revisiones + conexiones a puertos de pools de minería
  $segundos = $(if ($script:cpuHora) { ($ahora - $script:cpuHora).TotalSeconds } else { 0 })
  $nucleos = [Environment]::ProcessorCount
  $conexMina = @{}
  foreach ($c in @(Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue | Where-Object { $_.RemotePort -in $script:PUERTOS_MINERIA -and $_.RemoteAddress -notmatch '^(127\.|10\.|192\.168\.|::1)' })) { $conexMina[[int]$c.OwningProcess] = "$($c.RemoteAddress):$($c.RemotePort)" }
  $nuevo = @{}
  foreach ($p in $procs) {
    $t = 0; try { $t = $p.TotalProcessorTime.TotalSeconds } catch { continue }
    $nuevo[$p.Id] = $t
    if ($segundos -lt 30 -or -not $script:cpuAntes.ContainsKey($p.Id)) { continue }
    $uso = [int](100 * ($t - $script:cpuAntes[$p.Id]) / ($segundos * $nucleos))
    $motivo = @()
    if ($p.ProcessName -match '^(xmrig|xmr-stak|nheqminer|ethminer|t-rex|lolminer|nbminer|phoenixminer|gminer|nanominer|cpuminer|minerd|nicehash)') { $motivo += "nombre de programa de minería" }
    if ($conexMina.ContainsKey($p.Id)) { $motivo += "conectado a $($conexMina[$p.Id]) (puerto de minería)" }
    if ($motivo.Count -and ($uso -ge 40 -or $motivo -match "nombre")) { $l.Add((New-Senal "sistema.mineria" $ahora @{ proceso = $p.ProcessName; ruta = "$($p.Path)"; cpu = "$uso"; motivo = ($motivo -join " y ") } $false)) }
  }
  $script:cpuAntes = $nuevo; $script:cpuHora = $ahora
  # Proxy del sistema (quien controla el proxy ve todo lo que se navega)
  $is = Get-ItemProperty "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings" -ErrorAction SilentlyContinue
  if ($is -and ($is.ProxyEnable -eq 1 -or $is.AutoConfigURL)) { $l.Add((New-Senal "sistema.proxy" $ahora @{ valor = $(if ($is.AutoConfigURL) { "script $($is.AutoConfigURL)" } else { "$($is.ProxyServer)" }); activo = "si" } $true)) }
  # Archivo hosts: cada línea que redirige un nombre
  foreach ($x in @(Get-Content (Join-Path $env:windir "System32\drivers\etc\hosts") -ErrorAction SilentlyContinue)) {
    $x = "$x".Trim(); if (-not $x -or $x.StartsWith("#")) { continue }
    $x = ($x -replace '\s+#.*$', '' -replace '\s+', ' ')
    if ($x -match '^(127\.0\.0\.1|::1)\s+localhost$') { continue }
    $l.Add((New-Senal "sistema.hosts" $ahora @{ entrada = $x } $true))
  }
  # Exclusiones de Microsoft Defender (sin administrador Windows no las muestra)
  try {
    $mp = Get-MpPreference -ErrorAction Stop
    foreach ($par in @(@("carpeta", $mp.ExclusionPath), @("programa", $mp.ExclusionProcess), @("extensión", $mp.ExclusionExtension))) {
      foreach ($v in @($par[1] | Where-Object { $_ -and $_ -notmatch '^N/A' })) { $l.Add((New-Senal "sistema.exclusion" $ahora @{ tipo = $par[0]; valor = "$v" } $true)) }
    }
  } catch { }
  $l.ToArray()
}
