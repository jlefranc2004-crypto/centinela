# Seguridad propia de Centinela: usuarios con contraseña y roles, sesiones con clave secreta, bloqueo tras
# intentos fallidos, inicio con Windows y registro de las veces que Centinela se cerró.
# Las contraseñas nunca se guardan: solo un hash PBKDF2-SHA256 con sal y 200 000 vueltas.
# Mientras no exista ningún usuario, Centinela funciona como hasta ahora (sin pedir contraseña) en este PC.

$script:dirCentinelaA = Join-Path $env:LOCALAPPDATA "Centinela"
$script:archivoAcceso = Join-Path $script:dirCentinelaA "acceso.json"
$script:ROLES = @{ admin = "Administrador"; lector = "Solo ver" }
$script:VUELTAS = 200000

function Read-Usuarios {
  if (-not (Test-Path $script:archivoAcceso)) { return @() }
  try { $d = [IO.File]::ReadAllText($script:archivoAcceso) | ConvertFrom-Json; @($d.usuarios | Where-Object { $_ }) } catch { @() }
}
function Save-Usuarios($lista) {
  New-Item -ItemType Directory -Force -Path $script:dirCentinelaA | Out-Null
  [IO.File]::WriteAllText($script:archivoAcceso, (ConvertTo-Json -InputObject @{ version = 1; usuarios = @($lista) } -Depth 4), [Text.Encoding]::UTF8)
}
function Get-HashClave([string]$clave, [byte[]]$sal, [int]$vueltas) {
  $k = New-Object Security.Cryptography.Rfc2898DeriveBytes -ArgumentList $clave, $sal, $vueltas, ([Security.Cryptography.HashAlgorithmName]::SHA256)
  try { [Convert]::ToBase64String($k.GetBytes(32)) } finally { $k.Dispose() }
}
function Test-IgualSeguro([string]$a, [string]$b) {
  # Compara sin cortar en la primera diferencia, para no dar pistas por el tiempo de respuesta
  if ($a.Length -ne $b.Length) { return $false }
  $d = 0; for ($i = 0; $i -lt $a.Length; $i++) { $d = $d -bor ([int][char]$a[$i] -bxor [int][char]$b[$i]) }
  $d -eq 0
}

function Get-Usuarios { @(Read-Usuarios | ForEach-Object { [pscustomobject]@{ usuario = $_.usuario; rol = $_.rol; rolNombre = $script:ROLES[$_.rol]; creado = $_.creado } }) }

function Set-UsuarioCentinela([string]$usuario, [string]$clave, [string]$rol) {
  $usuario = "$usuario".Trim().ToLower()
  if ($usuario -notmatch '^[a-z0-9._-]{3,32}$') { return @{ ok = $false; mensaje = "El usuario debe tener de 3 a 32 letras, números, puntos o guiones." } }
  if ($rol -notin $script:ROLES.Keys) { return @{ ok = $false; mensaje = "Rol no válido." } }
  $lista = @(Read-Usuarios)
  $existe = $lista | Where-Object usuario -eq $usuario | Select-Object -First 1
  if ($clave) {
    if ($clave.Length -lt 10) { return @{ ok = $false; mensaje = "La contraseña debe tener al menos 10 caracteres." } }
  } elseif (-not $existe) { return @{ ok = $false; mensaje = "Escribe una contraseña para el usuario nuevo." } }
  # Siempre tiene que quedar al menos un administrador
  if ($existe -and $existe.rol -eq "admin" -and $rol -ne "admin" -and @($lista | Where-Object { $_.rol -eq "admin" }).Count -le 1) { return @{ ok = $false; mensaje = "Tiene que quedar al menos un administrador." } }
  if (-not $existe -and -not $lista.Count -and $rol -ne "admin") { return @{ ok = $false; mensaje = "El primer usuario tiene que ser administrador." } }
  $sal = $null; $hash = $null
  if ($clave) { $sal = New-Object byte[] 16; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($sal); $hash = Get-HashClave $clave $sal $script:VUELTAS }
  $nuevo = [pscustomobject]@{ usuario = $usuario; rol = $rol
    sal = $(if ($sal) { [Convert]::ToBase64String($sal) } else { $existe.sal }); hash = $(if ($hash) { $hash } else { $existe.hash })
    vueltas = $(if ($hash) { $script:VUELTAS } else { $existe.vueltas }); creado = $(if ($existe) { $existe.creado } else { (Get-Date).ToString("s") }) }
  Save-Usuarios (@($lista | Where-Object usuario -ne $usuario) + $nuevo)
  @{ ok = $true; mensaje = $(if ($existe) { "Usuario «$usuario» actualizado." } else { "Usuario «$usuario» creado." }) }
}
function Remove-UsuarioCentinela([string]$usuario) {
  $lista = @(Read-Usuarios); $u = $lista | Where-Object usuario -eq $usuario | Select-Object -First 1
  if (-not $u) { return @{ ok = $false; mensaje = "No existe ese usuario." } }
  $resto = @($lista | Where-Object usuario -ne $usuario)
  if ($u.rol -eq "admin" -and $resto.Count -and -not ($resto | Where-Object rol -eq "admin")) { return @{ ok = $false; mensaje = "No se puede borrar el último administrador mientras haya otros usuarios." } }
  Save-Usuarios $resto
  @{ ok = $true; mensaje = $(if ($resto.Count) { "Usuario «$usuario» borrado." } else { "Se borró el último usuario: Centinela ya no pide contraseña." }) }
}

# ---------- Sesiones (en memoria, compartidas por todos los hilos del servidor) ----------
function New-SesionCentinela([string]$usuario, [string]$rol) {
  $b = New-Object byte[] 32; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
  $token = ($b | ForEach-Object { $_.ToString("x2") }) -join ""
  if (-not $compartido.sesiones) { $compartido.sesiones = [hashtable]::Synchronized(@{}) }
  $compartido.sesiones[$token] = @{ usuario = $usuario; rol = $rol; vence = (Get-Date).AddHours(12) }
  $token
}
function Get-SesionCentinela($ctx) {
  $t = "$($ctx.Request.Headers['X-Sesion'])"
  if (-not $t -or -not $compartido.sesiones) { return $null }
  $s = $compartido.sesiones[$t]
  if (-not $s) { return $null }
  if ($s.vence -lt (Get-Date)) { $compartido.sesiones.Remove($t); return $null }
  $s.vence = (Get-Date).AddHours(12)
  $s
}
# Inicio de sesión con usuario y contraseña. Tras 5 fallos seguidos, espera 60 segundos.
function Invoke-EntrarCentinela([string]$usuario, [string]$clave) {
  if ($compartido.bloqueoHasta -and (Get-Date) -lt $compartido.bloqueoHasta) { return @{ ok = $false; mensaje = "Demasiados intentos. Espera $([int]($compartido.bloqueoHasta - (Get-Date)).TotalSeconds) segundos."; espera = $true } }
  $u = Read-Usuarios | Where-Object usuario -eq ("$usuario".Trim().ToLower()) | Select-Object -First 1
  $bien = $false
  if ($u) { $bien = Test-IgualSeguro (Get-HashClave $clave ([Convert]::FromBase64String($u.sal)) ([int]$u.vueltas)) $u.hash }
  else { [void](Get-HashClave $clave ([byte[]]::new(16)) $script:VUELTAS) }     # mismo tiempo exista o no el usuario
  if (-not $bien) {
    $compartido.fallos = [int]$compartido.fallos + 1
    if ($compartido.fallos -ge 5) { $compartido.bloqueoHasta = (Get-Date).AddSeconds(60); $compartido.fallos = 0 }
    Add-RegistroAcceso "Inicio de sesión fallido para «$usuario»."
    return @{ ok = $false; mensaje = "Usuario o contraseña incorrectos." }
  }
  $compartido.fallos = 0
  Add-RegistroAcceso "Entró «$($u.usuario)» ($($script:ROLES[$u.rol]))."
  @{ ok = $true; token = (New-SesionCentinela $u.usuario $u.rol); usuario = $u.usuario; rol = $u.rol }
}
function Add-RegistroAcceso([string]$texto) {
  try {
    $f = Join-Path $script:dirCentinelaA "accesos.log"
    New-Item -ItemType Directory -Force -Path $script:dirCentinelaA | Out-Null
    [IO.File]::AppendAllText($f, "$((Get-Date).ToString('s'))  $texto`r`n", [Text.Encoding]::UTF8)
  } catch { }
}

# ---------- Inicio con Windows (solo para este usuario, sin permisos de administrador) ----------
$script:CLAVE_INICIO = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
function Get-InicioWindows {
  $v = (Get-ItemProperty $script:CLAVE_INICIO -ErrorAction SilentlyContinue).Centinela
  $exe = Join-Path $root "Centinela.exe"
  $existe = Test-Path $exe
  # Smart App Control (Windows 11) no deja abrir programas sin la firma de una entidad de confianza
  $firmado = $existe -and ((Get-AuthenticodeSignature $exe -ErrorAction SilentlyContinue).Status -eq "Valid")
  $sac = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy" -ErrorAction SilentlyContinue).VerifiedAndReputablePolicyState -eq 1
  @{ activo = [bool]$v; comando = "$v"; exeExiste = $existe; firmado = [bool]$firmado; bloqueado = [bool]($existe -and $sac -and -not $firmado) }
}
function Set-InicioWindows([bool]$activar) {
  $exe = Join-Path $root "Centinela.exe"
  if ($activar) {
    if (-not (Test-Path $exe)) { return @{ ok = $false; mensaje = "Falta Centinela.exe en la carpeta del programa." } }
    if ((Get-InicioWindows).bloqueado) { return @{ ok = $false; mensaje = "Smart App Control de Windows no deja abrir Centinela.exe porque todavía no está firmado." } }
    New-ItemProperty -Path $script:CLAVE_INICIO -Name "Centinela" -Value "`"$exe`" --segundo-plano" -PropertyType String -Force | Out-Null
    Add-RegistroAcceso "Se activó el inicio con Windows."
    return @{ ok = $true; mensaje = "Centinela se abrirá solo al iniciar sesión en Windows." }
  }
  Remove-ItemProperty -Path $script:CLAVE_INICIO -Name "Centinela" -ErrorAction SilentlyContinue
  Add-RegistroAcceso "Se desactivó el inicio con Windows."
  @{ ok = $true; mensaje = "Centinela ya no se abrirá solo con Windows." }
}

# ---------- Cierres de Centinela (los registra el motor al arrancar; ver motor.ps1) ----------
function Get-Cierres {
  $f = Join-Path $script:dirCentinelaA "cierres.json"
  if (-not (Test-Path $f)) { return @() }
  try { $d = [IO.File]::ReadAllText($f) | ConvertFrom-Json; @($d | Sort-Object hasta -Descending | Select-Object -First 30) } catch { @() }
}
function Get-Ajustes {
  [pscustomobject]@{ usuarios = @(Get-Usuarios); inicio = (Get-InicioWindows); cierres = @(Get-Cierres); admin = (Test-Admin)
    # Get-Content le pega a cada línea datos de PowerShell (ruta, unidad...) que ConvertTo-Json también enviaría: se pasan a texto simple
    accesos = [string[]]@(try { Get-Content (Join-Path $script:dirCentinelaA "accesos.log") -Tail 15 -Encoding UTF8 -ErrorAction Stop | ForEach-Object { "$_" } } catch { }) }
}
