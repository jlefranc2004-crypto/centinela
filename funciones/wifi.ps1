# Redes Wi-Fi: las que se ven alrededor (con su seguridad), las que tienen el mismo nombre con distinta seguridad
# (posible red falsa o «gemelo malvado») y las redes guardadas abiertas que este PC usa solo.
# Usa netsh (funciona en español y en inglés). Antes pide a Windows una búsqueda nueva con la API de Wi-Fi.

function Start-BusquedaWifi {
  if (-not ("CentinelaWlan" -as [type])) {
    Add-Type -TypeDefinition @"
using System; using System.Runtime.InteropServices;
public static class CentinelaWlan {
  [DllImport("wlanapi.dll")] static extern uint WlanOpenHandle(uint v, IntPtr r, out uint nv, out IntPtr h);
  [DllImport("wlanapi.dll")] static extern uint WlanScan(IntPtr h, ref Guid g, IntPtr s, IntPtr ie, IntPtr r);
  [DllImport("wlanapi.dll")] static extern uint WlanCloseHandle(IntPtr h, IntPtr r);
  public static uint Buscar(Guid g) { uint nv; IntPtr h; uint e = WlanOpenHandle(2, IntPtr.Zero, out nv, out h); if (e != 0) return e; e = WlanScan(h, ref g, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero); WlanCloseHandle(h, IntPtr.Zero); return e; }
}
"@ -ErrorAction Stop
  }
  $n = 0
  foreach ($a in @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object { $_.NdisPhysicalMedium -eq 9 -and $_.Status -ne "Disabled" })) {
    try { if ([CentinelaWlan]::Buscar([Guid]$a.InterfaceGuid) -eq 0) { $n++ } } catch { }
  }
  $n
}

function Get-SeguridadWifi([string]$auth, [string]$cifrado) {
  $a = "$auth $cifrado"
  if ($a -match '(?i)abiert|open' -and $a -notmatch '(?i)owe') { return @{ nivel = "abierta"; texto = "Sin contraseña: cualquiera cerca puede ver lo que envías sin cifrar"; g = "alta" } }
  if ($a -match '(?i)wep') { return @{ nivel = "wep"; texto = "WEP: se rompe en minutos"; g = "alta" } }
  if ($a -match '(?i)tkip' -or $auth -match '^(?i)wpa-(personal|empresa|enterprise)') { return @{ nivel = "debil"; texto = "WPA antiguo (TKIP): débil"; g = "media" } }
  # Si admite WPA2 y WPA3 a la vez (modo de transición), cuenta la más débil
  if ($a -match '(?i)wpa2') { return @{ nivel = "buena"; texto = $(if ($a -match '(?i)wpa3') { "WPA2/WPA3: buena" } else { "WPA2 con AES: buena" }); g = "" } }
  if ($a -match '(?i)wpa3|sae|owe') { return @{ nivel = "fuerte"; texto = "WPA3: la más segura"; g = "" } }
  @{ nivel = "otra"; texto = $auth; g = "" }
}

function Get-WifiCercanas {
  $lineas = @(netsh wlan show networks mode=bssid 2>$null)
  $redes = New-Object System.Collections.Generic.List[object]
  $r = $null; $b = $null
  foreach ($l in $lineas) {
    if ($l -match '^SSID \d+\s*:\s*(.*)$') { $r = [pscustomobject]@{ ssid = $Matches[1].Trim(); auth = ""; cifrado = ""; bssids = New-Object System.Collections.Generic.List[object] }; $redes.Add($r); $b = $null }
    elseif (-not $r) { continue }
    elseif ($l -match '^\s+(Autenticaci\S*n|Authentication)\s*:\s*(.+)$') { $r.auth = $Matches[2].Trim() }
    elseif ($l -match '^\s+(Cifrado|Encryption)\s*:\s*(.+)$') { $r.cifrado = $Matches[2].Trim() }
    elseif ($l -match '^\s+BSSID \d+\s*:\s*([0-9a-fA-F:]{17})') { $b = [pscustomobject]@{ bssid = $Matches[1].ToUpper(); senal = 0; canal = 0; banda = ""; radio = "" }; $r.bssids.Add($b) }
    elseif ($b -and $l -match '^\s+(Se\S{1,2}al|Signal)\s*:\s*(\d+)\s*%') { $b.senal = [int]$Matches[2] }
    elseif ($b -and $l -match '^\s+(Canal|Channel)\s*:\s*(\d+)') { $b.canal = [int]$Matches[2] }
    elseif ($b -and $l -match '^\s+(Banda|Band)\s*:\s*(.+)$') { $b.banda = $Matches[2].Trim() }
    elseif ($b -and $l -match '^\s+(Tipo de radio|Radio type)\s*:\s*(.+)$') { $b.radio = $Matches[2].Trim() }
  }
  foreach ($x in $redes) { $x.bssids = $x.bssids.ToArray() }
  $redes.ToArray()
}

function Get-WifiActual {
  $d = @{}
  foreach ($l in @(netsh wlan show interfaces 2>$null)) {
    if ($l -match '^\s+SSID\s*:\s*(.+)$') { $d.ssid = $Matches[1].Trim() }
    elseif ($l -match '^\s+(AP BSSID|BSSID)\s*:\s*([0-9a-fA-F:]{17})') { $d.bssid = $Matches[2].ToUpper() }
    elseif ($l -match '^\s+(Autenticaci\S*n|Authentication)\s*:\s*(.+)$') { $d.auth = $Matches[2].Trim() }
    elseif ($l -match '^\s+(Cifrado|Cipher)\s*:\s*(.+)$') { $d.cifrado = $Matches[2].Trim() }
    elseif ($l -match '^\s+(Se\S{1,2}al|Signal)\s*:\s*(\d+)\s*%') { $d.senal = [int]$Matches[2] }
    elseif ($l -match '^\s+(Canal|Channel)\s*:\s*(\d+)') { $d.canal = [int]$Matches[2] }
  }
  if ($d.ssid) { [pscustomobject]$d } else { $null }
}

function Get-WifiGuardadas {
  $nombres = @(netsh wlan show profiles 2>$null | Where-Object { $_ -match '^\s+(Perfil de todos los usuarios|Perfil de usuario actual|All User Profile|Current User Profile)\s*:\s*(.+)$' } | ForEach-Object { ($_ -split ':', 2)[1].Trim() })
  foreach ($n in $nombres) {
    # Un perfil puede admitir varias combinaciones (WPA3 y WPA2): se guardan todas
    $auths = @(); $cifs = @(); $auto = $false
    foreach ($l in @(netsh wlan show profile "name=$n" 2>$null)) {
      if ($l -match '^\s+(Autenticaci\S*n|Authentication)\s*:\s*(.+)$') { $auths += $Matches[2].Trim() }
      elseif ($l -match '^\s+(Cifrado|Cipher)\s*:\s*(.+)$') { $cifs += $Matches[2].Trim() }
      elseif ($l -match '^\s+(Modo de conexi\S*n|Connection mode)\s*:\s*(.+)$') { $auto = $Matches[2] -match '(?i)autom' }
    }
    $auth = (@($auths | Select-Object -Unique) -join " / "); $cif = (@($cifs | Select-Object -Unique) -join " / ")
    $s = Get-SeguridadWifi $auth $cif
    [pscustomobject]@{ nombre = $n; auth = $auth; cifrado = $cif; automatica = $auto; nivel = $s.nivel; texto = $s.texto
      riesgo = $(if ($s.nivel -in "abierta", "wep" -and $auto) { "media" } elseif ($s.nivel -in "abierta", "wep") { "baja" } else { "" }) }
  }
}

function Get-Wifi {
  $buscadas = 0; try { $buscadas = Start-BusquedaWifi } catch { }
  if ($buscadas) { Start-Sleep -Seconds 4 }          # la búsqueda tarda unos segundos en completarse
  $cercanas = @(Get-WifiCercanas)
  $actual = Get-WifiActual
  foreach ($r in $cercanas) {
    $s = Get-SeguridadWifi $r.auth $r.cifrado
    $r | Add-Member -NotePropertyName nivel -NotePropertyValue $s.nivel
    $r | Add-Member -NotePropertyName texto -NotePropertyValue $s.texto
    $r | Add-Member -NotePropertyName riesgo -NotePropertyValue $s.g
    $r | Add-Member -NotePropertyName conectada -NotePropertyValue ([bool]($actual -and $r.ssid -eq $actual.ssid))
    $r | Add-Member -NotePropertyName senal -NotePropertyValue ([int](@($r.bssids | ForEach-Object senal) | Measure-Object -Maximum).Maximum)
  }
  # Mismo nombre con distinta seguridad: alguien puede estar imitando una red para que los equipos se conecten a la suya
  $gemelos = @($cercanas | Where-Object ssid | Group-Object ssid | Where-Object { @($_.Group | ForEach-Object nivel | Sort-Object -Unique).Count -gt 1 } | ForEach-Object {
    [pscustomobject]@{ ssid = $_.Name; variantes = @($_.Group | ForEach-Object { "$($_.auth) ($(@($_.bssids).Count) antena$(if (@($_.bssids).Count -ne 1) { 's' }))" }); tuya = [bool]($actual -and $_.Name -eq $actual.ssid) } })
  [pscustomobject]@{
    hora = (Get-Date).ToString("s"); buscada = [bool]$buscadas; actual = $actual
    cercanas = @($cercanas | Sort-Object { -not $_.conectada }, { -$_.senal }); gemelos = $gemelos; guardadas = @(Get-WifiGuardadas)
    permisoUbicacion = -not (@(netsh wlan show networks 2>$null) -join " " -match '(?i)ubicaci|location permission')
  }
}

# Olvida una red guardada (como «Olvidar» en Configuración). Solo a pedido desde la interfaz.
function Remove-WifiGuardada([string]$nombre) {
  if (-not $nombre -or $nombre.Length -gt 64) { return @{ ok = $false; mensaje = "Nombre de red no válido." } }
  $actual = Get-WifiActual
  if ($actual -and $actual.ssid -eq $nombre) { return @{ ok = $false; mensaje = "Es la red a la que estás conectado ahora: desconéctate primero." } }
  $salida = (netsh wlan delete profile "name=$nombre" 2>&1 | Out-String).Trim()
  @{ ok = ($LASTEXITCODE -eq 0); mensaje = $salida }
}
