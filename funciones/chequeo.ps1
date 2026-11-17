# Chequeo de Windows: protección, arranque seguro, cifrado, cuentas, actualizaciones, red y copias de seguridad.
# Todo se lee sin permisos de administrador (si los hay, se usan para ver más detalle). No cambia nada.

# Fin del soporte de seguridad de Windows 11 Home/Pro por compilación (fuente: ciclo de vida de Microsoft)
$script:FIN_SOPORTE = @{ 22000 = "2023-10-10"; 22621 = "2024-10-08"; 22631 = "2025-11-11"; 26100 = "2026-10-13"; 26200 = "2027-10-12" }

function Get-Salud {
  $l = New-Object System.Collections.Generic.List[object]
  $admin = Test-Admin
  # estado: ok, aviso, mal o nose (no se pudo saber). peso: cuánto cuenta en el puntaje.
  function C([string]$id, [string]$grupo, [string]$nombre, [string]$estado, [string]$valor, [string]$detalle, [string]$arreglo = "", [int]$peso = 2, [string]$comando = "") {
    $l.Add([pscustomobject]@{ id = $id; grupo = $grupo; nombre = $nombre; estado = $estado; valor = $valor; detalle = $detalle; arreglo = $arreglo; peso = $peso; comando = $comando })
  }
  $reg = { param($ruta, $nombre) try { (Get-ItemProperty -Path $ruta -ErrorAction Stop).$nombre } catch { $null } }

  # ---------- Protección ----------
  $avs = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction SilentlyContinue)
  $activos = @($avs | Where-Object { ($_.productState -band 0x1000) -ne 0 })
  if ($activos.Count) {
    $viejo = @($activos | Where-Object { ($_.productState -band 0x10) -ne 0 })
    C "antivirus" "Protección" "Antivirus" "ok" (($activos | ForEach-Object displayName) -join ", ") "Hay un antivirus encendido vigilando en tiempo real."
    if ($viejo.Count) { C "firmas" "Protección" "Base de virus" "mal" "desactualizada" "El antivirus avisa que su base de virus está vieja: no reconoce las amenazas nuevas." "Abre el antivirus y actualízalo." 3 }
  } elseif ($avs.Count) {
    C "antivirus" "Protección" "Antivirus" "mal" "apagado" "Hay antivirus instalado ($(($avs | ForEach-Object displayName) -join ', ')) pero ninguno está protegiendo en tiempo real." "Abre Seguridad de Windows > Protección antivirus y enciende la protección en tiempo real." 4
  } else { C "antivirus" "Protección" "Antivirus" "nose" "sin datos" "Windows no informó ningún antivirus (puede pasar en Windows Server)." }
  try {
    $mp = Get-MpComputerStatus -ErrorAction Stop
    if ($activos | Where-Object { $_.displayName -match 'Defender' }) {
      $dias = [int]((Get-Date) - $mp.AntivirusSignatureLastUpdated).TotalDays
      C "firmas" "Protección" "Base de virus de Defender" $(if ($dias -le 3) { "ok" } elseif ($dias -le 7) { "aviso" } else { "mal" }) $(if ($dias -eq 0) { "actualizada hoy" } else { "hace $dias días" }) "Defender descarga firmas nuevas varias veces al día cuando hay Internet." "Abre Seguridad de Windows > Protección antivirus > Buscar actualizaciones." 3 "Update-MpSignature"
      C "alteraciones" "Protección" "Protección contra alteraciones" $(if ($mp.IsTamperProtected) { "ok" } else { "aviso" }) $(if ($mp.IsTamperProtected) { "activada" } else { "desactivada" }) "Impide que un programa malicioso apague Defender por su cuenta." "Seguridad de Windows > Protección antivirus > Administrar la configuración > Protección contra alteraciones." 2
    }
  } catch { }
  try {
    $perf = @(Get-NetFirewallProfile -ErrorAction Stop)
    $off = @($perf | Where-Object { -not $_.Enabled } | ForEach-Object { @{ Domain = "Dominio"; Private = "Privada"; Public = "Pública" }["$($_.Name)"] })
    C "firewall" "Protección" "Firewall de Windows" $(if ($off.Count) { "mal" } else { "ok" }) $(if ($off.Count) { "apagado en: " + ($off -join ", ") } else { "encendido en las 3 redes" }) "El firewall bloquea las conexiones que llegan sin que las pidas." "Seguridad de Windows > Firewall y protección de red: enciéndelo en cada red." 4 "Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True"
  } catch { C "firewall" "Protección" "Firewall de Windows" "nose" "sin datos" "No se pudo leer el estado del firewall." }
  $ss = & $reg "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer" "SmartScreenEnabled"
  $ssPol = & $reg "HKLM:\SOFTWARE\Policies\Microsoft\Windows\System" "EnableSmartScreen"
  $ssOff = "$ss" -eq "Off" -or "$ssPol" -eq "0"
  C "smartscreen" "Protección" "SmartScreen" $(if ($ssOff) { "aviso" } else { "ok" }) $(if ($ssOff) { "desactivado" } else { "activado" }) "Avisa antes de abrir programas descargados que nadie conoce." "Seguridad de Windows > Control de aplicaciones y navegador > Protección basada en la reputación." 1

  # ---------- Equipo ----------
  $sb = & $reg "HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State" "UEFISecureBootEnabled"
  if ($null -eq $sb) { C "secureboot" "Equipo" "Arranque seguro (Secure Boot)" "aviso" "no disponible" "El equipo arranca en modo antiguo (BIOS/Legacy) o no informa Secure Boot. Sin él, un malware puede cargarse antes que Windows." "Si la placa es UEFI, actívalo desde la configuración del firmware (BIOS)." 2 }
  else { C "secureboot" "Equipo" "Arranque seguro (Secure Boot)" $(if ($sb -eq 1) { "ok" } else { "aviso" }) $(if ($sb -eq 1) { "activado" } else { "desactivado" }) "Impide que se cargue software sin firmar antes que Windows (rootkits de arranque)." "Actívalo en la configuración del firmware (BIOS/UEFI), sección Boot o Security." 2 }
  $tpm = @(Get-CimInstance Win32_PnPEntity -Filter "PNPClass='SecurityDevices'" -ErrorAction SilentlyContinue | Where-Object { $_.Name -match 'TPM|Trusted Platform|plataforma segura' })
  if ($tpm.Count) { $v = $(if ($tpm[0].Name -match '(\d\.\d)') { $Matches[1] } else { "" }); C "tpm" "Equipo" "Chip de seguridad TPM" $(if ($v -and [double]$v -lt 2) { "aviso" } else { "ok" }) $(if ($v) { "TPM $v" } else { "presente" }) "Guarda las claves de cifrado y de Windows Hello en un chip aparte." "" 1 }
  else { C "tpm" "Equipo" "Chip de seguridad TPM" "aviso" "no encontrado" "No se ve un TPM: sin él no hay cifrado de disco automático ni Windows Hello seguro." "Muchas placas lo traen apagado: búscalo como TPM, PTT (Intel) o fTPM (AMD) en la BIOS." 1 }
  $portatil = [bool](Get-CimInstance Win32_Battery -ErrorAction SilentlyContinue)
  $bl = $null; try { $bl = (New-Object -ComObject Shell.Application).NameSpace("$env:SystemDrive\").Self.ExtendedProperty('System.Volume.BitLockerProtection') } catch { }
  switch ("$bl") {
    { $_ -in "1", "3", "6" } { C "cifrado" "Equipo" "Cifrado del disco" "ok" $(if ($_ -eq "3") { "cifrando…" } else { "activado (BitLocker)" }) "Si roban o pierdes el equipo, no se pueden leer tus archivos sacando el disco." "" 3 }
    "5" { C "cifrado" "Equipo" "Cifrado del disco" "aviso" "suspendido" "El cifrado está pausado (suele pasar durante una actualización de BIOS)." "Panel de control > Cifrado de unidad BitLocker > Reanudar la protección." 3 "manage-bde -protectors -enable $env:SystemDrive" }
    "8" { C "cifrado" "Equipo" "Cifrado del disco" "aviso" "esperando activación" "El disco está preparado para cifrarse, pero falta activarlo." "Inicia sesión con una cuenta Microsoft o ve a Configuración > Privacidad y seguridad > Cifrado del dispositivo." 3 }
    "2" { C "cifrado" "Equipo" "Cifrado del disco" $(if ($portatil) { "mal" } else { "aviso" }) "desactivado" "$(if ($portatil) { 'Es un portátil: si lo roban, cualquiera puede leer tus archivos conectando el disco a otro equipo.' } else { 'Si alguien se lleva el disco, puede leer tus archivos desde otro equipo.' })" "Configuración > Privacidad y seguridad > Cifrado del dispositivo (Windows Home) o BitLocker (Pro)." 3 }
    default { C "cifrado" "Equipo" "Cifrado del disco" "nose" "sin datos" "Windows no informó el estado del cifrado." }
  }
  try {
    $malos = @(Get-PhysicalDisk -ErrorAction Stop | Where-Object { "$($_.HealthStatus)" -ne "Healthy" })
    $discos = @(Get-PhysicalDisk -ErrorAction Stop)
    C "disco" "Equipo" "Salud de los discos" $(if ($malos | Where-Object { "$($_.HealthStatus)" -eq "Unhealthy" }) { "mal" } elseif ($malos.Count) { "aviso" } else { "ok" }) $(if ($malos.Count) { ($malos | ForEach-Object { "$($_.FriendlyName): $($_.HealthStatus)" }) -join ", " } else { "$($discos.Count) $(if ($discos.Count -eq 1) { 'disco sano' } else { 'discos sanos' })" }) "Lo informa el propio disco (SMART). Un disco que falla puede perder todo de un día para otro." "Haz una copia de tus archivos YA y cambia el disco." 2
  } catch { }
  $vol = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$env:SystemDrive'" -ErrorAction SilentlyContinue
  if ($vol -and $vol.Size) {
    $pct = [math]::Round($vol.FreeSpace / $vol.Size * 100); $gb = [math]::Round($vol.FreeSpace / 1GB)
    C "espacio" "Equipo" "Espacio libre en $env:SystemDrive" $(if ($pct -lt 5 -or $gb -lt 10) { "mal" } elseif ($pct -lt 12) { "aviso" } else { "ok" }) "$gb GB libres ($pct %)" "Sin espacio, Windows no puede instalar las actualizaciones de seguridad." "Configuración > Sistema > Almacenamiento > Recomendaciones de limpieza." 1
  }
  $hvci = & $reg "HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity" "Enabled"
  C "hvci" "Equipo" "Integridad de memoria" $(if ($hvci -eq 1) { "ok" } else { "aviso" }) $(if ($hvci -eq 1) { "activada" } else { "desactivada" }) "Aísla el núcleo de Windows para que un driver malicioso no pueda tomar el control." "Seguridad de Windows > Seguridad del dispositivo > Aislamiento del núcleo." 1
  $lsa = & $reg "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" "RunAsPPL"
  C "lsa" "Equipo" "Protección de contraseñas en memoria (LSA)" $(if ($lsa -in 1, 2) { "ok" } else { "aviso" }) $(if ($lsa -in 1, 2) { "activada" } else { "desactivada" }) "Evita que herramientas como Mimikatz lean las contraseñas guardadas en memoria." "Seguridad de Windows > Seguridad del dispositivo > Aislamiento del núcleo > Protección de la autoridad de seguridad local." 1

  # ---------- Cuentas ----------
  $lua = & $reg "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" "EnableLUA"
  $cpa = & $reg "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" "ConsentPromptBehaviorAdmin"
  if ($lua -eq 0) { C "uac" "Cuentas" "Control de cuentas (UAC)" "mal" "desactivado" "Cualquier programa se ejecuta con todos los permisos sin preguntarte." "Panel de control > Cuentas de usuario > Cambiar configuración de Control de cuentas: déjalo en el nivel recomendado." 3 }
  elseif ($cpa -eq 0) { C "uac" "Cuentas" "Control de cuentas (UAC)" "mal" "nunca avisa" "Los programas obtienen permisos de administrador sin que aparezca ninguna pregunta." "Sube el control de cuentas al nivel recomendado (tercer nivel)." 3 }
  else { C "uac" "Cuentas" "Control de cuentas (UAC)" "ok" $(if ($cpa -eq 2) { "siempre avisa" } else { "nivel recomendado" }) "Windows pregunta antes de que un programa haga cambios en el equipo." "" 3 }
  try {
    $users = @(Get-LocalUser -ErrorAction Stop)
    $inv = $users | Where-Object { $_.SID.Value -match '-501$' }
    C "invitado" "Cuentas" "Cuenta de invitado" $(if ($inv.Enabled) { "mal" } else { "ok" }) $(if ($inv.Enabled) { "activada" } else { "desactivada" }) "La cuenta de invitado deja entrar sin contraseña." "Ejecuta como administrador: net user Invitado /active:no" 2 "Disable-LocalUser -SID $($inv.SID.Value)"
    $adm = $users | Where-Object { $_.SID.Value -match '-500$' }
    C "admin500" "Cuentas" "Administrador integrado" $(if ($adm.Enabled) { "aviso" } else { "ok" }) $(if ($adm.Enabled) { "activado" } else { "desactivado" }) "Es la primera cuenta que prueban los ataques de contraseñas, porque su nombre siempre es el mismo." "Desactívala si no la usas." 1 "Disable-LocalUser -SID $($adm.SID.Value)"
    $sinPw = @($users | Where-Object { $_.Enabled -and -not $_.PasswordRequired -and $_.SID.Value -notmatch '-50[0-4]$' })
    C "sinclave" "Cuentas" "Cuentas sin contraseña obligatoria" $(if ($sinPw.Count) { "mal" } else { "ok" }) $(if ($sinPw.Count) { ($sinPw | ForEach-Object Name) -join ", " } else { "ninguna" }) "Una cuenta activa que no exige contraseña permite entrar al equipo sin saber nada." "Ponle contraseña o PIN en Configuración > Cuentas > Opciones de inicio de sesión." 3
  } catch { C "cuentas" "Cuentas" "Cuentas locales" "nose" "sin datos" "No se pudieron leer las cuentas: $($_.Exception.Message)" }
  try {
    # Con UAC, el grupo Administradores aparece «solo para denegar» mientras no se eleva: whoami lo muestra igual
    $esAdmin = [bool](@(whoami /groups /fo csv 2>$null | ConvertFrom-Csv -ErrorAction SilentlyContinue) | Where-Object { $_.PSObject.Properties.Value -contains "S-1-5-32-544" })
    C "diario" "Cuentas" "Cuenta del día a día" $(if ($esAdmin) { "aviso" } else { "ok" }) $(if ($esAdmin) { "es administradora" } else { "cuenta estándar" }) "Si un malware se cuela mientras usas una cuenta de administrador, consigue más permisos." "En empresas, usa una cuenta estándar para trabajar y una aparte para instalar programas." 1
  } catch { }

  # ---------- Actualizaciones ----------
  $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue
  $build = [int]$cv.CurrentBuild
  $nombreWin = $(if ($build -ge 22000) { "Windows 11" } else { "Windows 10" }) + " $($cv.DisplayVersion)"
  if ($build -lt 22000) {
    C "version" "Actualizaciones" "Versión de Windows" "mal" "$nombreWin (compilación $build)" "Windows 10 dejó de recibir actualizaciones de seguridad gratuitas el 14 de octubre de 2025." "Pasa a Windows 11 si el equipo lo permite, o activa las actualizaciones extendidas (ESU)." 4
  } else {
    $fin = $script:FIN_SOPORTE[$build]
    if ($fin) {
      $f = [datetime]$fin; $dias = ($f - (Get-Date)).Days
      C "version" "Actualizaciones" "Versión de Windows" $(if ($dias -lt 0) { "mal" } elseif ($dias -lt 90) { "aviso" } else { "ok" }) "$nombreWin ($build.$($cv.UBR))" $(if ($dias -lt 0) { "Esta versión dejó de recibir parches de seguridad el $($f.ToString('d \de MMMM \de yyyy'))." } else { "Recibe parches de seguridad hasta el $($f.ToString('d \de MMMM \de yyyy'))." }) "Configuración > Windows Update: instala la versión más reciente de Windows 11." 4
    } else { C "version" "Actualizaciones" "Versión de Windows" "ok" "$nombreWin ($build.$($cv.UBR))" "Es una versión reciente de Windows 11." "" 4 }
  }
  try {
    $bus = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
    $total = $bus.GetTotalHistoryCount()
    $hist = @($bus.QueryHistory(0, [Math]::Min(150, $total)) | Where-Object { $_.ResultCode -eq 2 -and $_.Title -match 'KB\d{6,}' -and $_.Title -notmatch 'KB2267602|KB890830|KB4052623|Security Intelligence|inteligencia de seguridad|Defender|\.NET' })
    $ult = $hist | Sort-Object Date -Descending | Select-Object -First 1
    if ($ult) {
      $d = [int]((Get-Date).ToUniversalTime() - $ult.Date).TotalDays
      C "parches" "Actualizaciones" "Último parche de Windows" $(if ($d -le 40) { "ok" } elseif ($d -le 75) { "aviso" } else { "mal" }) $(if ($d -eq 0) { "hoy" } elseif ($d -eq 1) { "ayer" } else { "hace $d días" }) "$($ult.Title -replace '\s+', ' ')" "Configuración > Windows Update > Buscar actualizaciones. Microsoft publica parches el segundo martes de cada mes." 4
    } else { C "parches" "Actualizaciones" "Último parche de Windows" "aviso" "sin registro" "No hay parches instalados en el historial de Windows Update." "Configuración > Windows Update > Buscar actualizaciones." 4 }
  } catch { C "parches" "Actualizaciones" "Último parche de Windows" "nose" "sin datos" "No se pudo leer el historial de Windows Update." }
  $reinicio = Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
  C "reinicio" "Actualizaciones" "Reinicio pendiente" $(if ($reinicio) { "aviso" } else { "ok" }) $(if ($reinicio) { "hay que reiniciar" } else { "no" }) "Los parches descargados no protegen hasta que reinicias el equipo." "Guarda tu trabajo y reinicia." 2

  # ---------- Red ----------
  $smb1 = Test-Path "HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb10"
  $smb1srv = & $reg "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters" "SMB1"
  C "smb1" "Red" "SMBv1 (carpetas compartidas antiguas)" $(if ($smb1 -or $smb1srv -eq 1) { "mal" } else { "ok" }) $(if ($smb1 -or $smb1srv -eq 1) { "instalado" } else { "no instalado" }) "SMBv1 es el protocolo que usó el ransomware WannaCry para saltar de un equipo a otro." "Panel de control > Programas > Activar o desactivar características > desmarca «Compatibilidad con el protocolo SMB 1.0»." 3 "Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol"
  $rdp = & $reg "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server" "fDenyTSConnections"
  if ($rdp -eq 0) {
    $nla = & $reg "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" "UserAuthentication"
    C "rdp" "Red" "Escritorio remoto" $(if ($nla -eq 0) { "mal" } else { "aviso" }) $(if ($nla -eq 0) { "activado sin NLA" } else { "activado" }) "Otros equipos pueden pedir entrar a este por el puerto 3389.$(if ($nla -eq 0) { ' Sin NLA, la pantalla de inicio de sesión queda expuesta antes de comprobar la contraseña.' })" "Desactívalo si no lo usas: Configuración > Sistema > Escritorio remoto." 2
  } else { C "rdp" "Red" "Escritorio remoto" "ok" "desactivado" "Nadie puede conectarse a este equipo por Escritorio remoto." "" 2 }
  $llmnr = & $reg "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient" "EnableMulticast"
  C "llmnr" "Red" "Resolución de nombres LLMNR" $(if ($llmnr -eq 0) { "ok" } else { "aviso" }) $(if ($llmnr -eq 0) { "desactivada" } else { "activada (por defecto)" }) "En redes compartidas, un atacante puede responder a esas consultas y robar el hash de tu contraseña (Responder)." "En empresas, desactívala por directiva: Configuración del equipo > Plantillas administrativas > Red > Cliente DNS." 1

  # ---------- Copias de seguridad ----------
  $docs = [Environment]::GetFolderPath('MyDocuments'); $esc = [Environment]::GetFolderPath('Desktop')
  $od = @($docs, $esc) | Where-Object { $_ -match '\\OneDrive' }
  $fh = Test-Path "$env:LOCALAPPDATA\Microsoft\Windows\FileHistory\Configuration"
  $donde = @(); if ($od.Count) { $donde += "OneDrive ($(@($od).Count) de 2 carpetas)" }; if ($fh) { $donde += "Historial de archivos" }
  C "copia" "Copias de seguridad" "Copia de tus archivos" $(if ($od.Count -eq 2 -or $fh) { "ok" } elseif ($od.Count) { "aviso" } else { "mal" }) $(if ($donde.Count) { $donde -join " + " } else { "sin copia" }) $(if ($donde.Count) { "Tus documentos tienen una copia fuera de este disco. Recuerda que OneDrive sincroniza: si un ransomware cifra los archivos, usa «Restaurar OneDrive» para volver a una fecha anterior." } else { "Si el disco falla, te roban el equipo o un ransomware cifra tus archivos, se pierden para siempre." }) "Configuración > Cuentas > Copia de seguridad de Windows, o Historial de archivos con un disco externo." 4
  $sr = & $reg 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore' "RPSessionInterval"
  $srOff = (& $reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\SystemRestore' "DisableSR") -eq 1
  if ($admin) {
    $pts = @(Get-ComputerRestorePoint -ErrorAction SilentlyContinue)
    $u = $pts | Sort-Object SequenceNumber -Descending | Select-Object -First 1
    if ($u) { $d = [int]((Get-Date) - $u.ConvertToDateTime($u.CreationTime)).TotalDays; C "restaurar" "Copias de seguridad" "Puntos de restauración" $(if ($d -le 30) { "ok" } else { "aviso" }) "$($pts.Count) · el último hace $d días" "Permiten volver Windows a un estado anterior si un programa o driver lo daña (no guardan tus documentos)." "Busca «Crear un punto de restauración» en el menú Inicio." 2 "Checkpoint-Computer -Description 'Centinela' -RestorePointType MODIFY_SETTINGS" }
    else { C "restaurar" "Copias de seguridad" "Puntos de restauración" "aviso" "ninguno" "No hay puntos de restauración para volver atrás si una actualización o un programa daña Windows." "Busca «Crear un punto de restauración» en el menú Inicio, activa la protección en $env:SystemDrive y crea uno." 2 }
  } else {
    C "restaurar" "Copias de seguridad" "Protección del sistema" $(if ($srOff -or $sr -ne 1) { "aviso" } else { "ok" }) $(if ($srOff -or $sr -ne 1) { "desactivada" } else { "activada" }) "Crea puntos de restauración para volver Windows a un estado anterior. Abre Centinela como administrador para ver cuándo fue el último." "Busca «Crear un punto de restauración» en el menú Inicio y activa la protección en $env:SystemDrive." 2
  }

  # ---------- Puntaje ----------
  $conocidos = @($l | Where-Object { $_.estado -ne "nose" })
  $max = ($conocidos | Measure-Object peso -Sum).Sum
  $pts = ($conocidos | ForEach-Object { $_.peso * @{ ok = 1; aviso = 0.5; mal = 0 }[$_.estado] } | Measure-Object -Sum).Sum
  [pscustomobject]@{
    puntaje = $(if ($max) { [int][math]::Round($pts / $max * 100) } else { 0 })
    admin = $admin; equipo = $env:COMPUTERNAME; windows = $nombreWin; portatil = $portatil; hora = (Get-Date).ToString("s")
    chequeos = $l.ToArray()
  }
}

# Programas con versión nueva disponible, según winget (el gestor de paquetes de Windows). Solo lee: no instala nada.
function Get-ProgramasViejos {
  $w = Get-Command winget -ErrorAction SilentlyContinue
  if (-not $w) { return [pscustomobject]@{ disponible = $false; programas = @(); mensaje = "winget no está instalado. Instala «Instalador de aplicación» desde Microsoft Store." } }
  try {
    $psi = New-Object Diagnostics.ProcessStartInfo $w.Source, "upgrade --source winget --include-unknown --disable-interactivity"
    $psi.UseShellExecute = $false; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true; $psi.CreateNoWindow = $true
    $psi.StandardOutputEncoding = [Text.Encoding]::UTF8
    $p = [Diagnostics.Process]::Start($psi)
    $lee = $p.StandardOutput.ReadToEndAsync()
    if (-not $p.WaitForExit(120000)) { try { $p.Kill() } catch { }; throw "winget tardó más de 2 minutos." }
    $texto = $lee.Result
  } catch { return [pscustomobject]@{ disponible = $true; programas = @(); mensaje = "No se pudo ejecutar winget: $($_.Exception.Message)" } }
  # La salida es una tabla de ancho fijo; las barras de progreso usan retornos de carro
  $lineas = @($texto -split "`n" | ForEach-Object { ($_ -split "`r" | Where-Object { $_.Trim() } | Select-Object -Last 1) } | Where-Object { $_ })
  $i = -1; for ($k = 0; $k -lt $lineas.Count; $k++) { if ($lineas[$k] -match '^-{10,}') { $i = $k; break } }
  if ($i -lt 1) { return [pscustomobject]@{ disponible = $true; programas = @(); mensaje = $(if ($texto -match 'No (se encontr|installed package|hay)') { "" } else { ($lineas | Select-Object -Last 2) -join " " }) } }
  $cab = $lineas[$i - 1] -replace '^[^\p{L}]+', ''
  $pos = @([regex]::Matches($cab, '(?<=^|\s)\S+') | ForEach-Object { $_.Index })
  $desfase = $lineas[$i - 1].Length - $cab.Length
  $pos = @($pos | ForEach-Object { $_ + $desfase })
  $lista = New-Object System.Collections.Generic.List[object]
  for ($k = $i + 1; $k -lt $lineas.Count; $k++) {
    $f = $lineas[$k]
    if ($f -match '^\d+\s+\S' -and $f -notmatch '\s{2,}') { break }        # «5 actualizaciones disponibles.»
    if ($f.Length -lt $pos[-1]) { continue }
    $col = for ($c = 0; $c -lt $pos.Count; $c++) { $ini = $pos[$c]; $fin = $(if ($c + 1 -lt $pos.Count) { $pos[$c + 1] } else { $f.Length }); if ($ini -lt $f.Length) { $f.Substring($ini, [Math]::Min($fin, $f.Length) - $ini).Trim() } else { "" } }
    if ($col.Count -ge 4 -and $col[1]) { $lista.Add([pscustomobject]@{ nombre = $col[0]; id = $col[1]; version = $col[2]; nueva = $col[3] }) }
  }
  [pscustomobject]@{ disponible = $true; programas = $lista.ToArray(); mensaje = "" }
}
