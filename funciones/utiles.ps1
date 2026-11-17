# Herramientas: verificar un archivo descargado, borrar un archivo sin que se pueda recuperar, guardar la bóveda de
# contraseñas (llega ya cifrada desde el navegador) y auditar un sitio web y su dominio (DNS, correo, TLS, cabeceras).

# ---------- Verificar un archivo del equipo ----------
function Get-VerificarRuta($d) {
  $ruta = "$($d.ruta)".Trim().Trim('"')
  if (-not $ruta -or -not (Test-Path -LiteralPath $ruta -PathType Leaf)) { return @{ ok = $false; mensaje = "No se encuentra el archivo «$ruta»." } }
  $f = Get-Item -LiteralPath $ruta -Force
  $hash = (Get-FileHash -LiteralPath $ruta -Algorithm SHA256).Hash
  $firma = $null
  try {
    $s = Get-AuthenticodeSignature -LiteralPath $ruta -ErrorAction Stop
    $firma = [pscustomobject]@{ estado = "$($s.Status)"; mensaje = "$($s.StatusMessage)"; firmante = $(if ($s.SignerCertificate) { $s.SignerCertificate.GetNameInfo("SimpleName", $false) } else { "" })
      emisor = $(if ($s.SignerCertificate) { $s.SignerCertificate.GetNameInfo("SimpleName", $true) } else { "" }); sello = $(if ($s.TimeStamperCertificate) { "sí" } else { "no" }) }
  } catch { }
  $origen = Get-OrigenArchivo $ruta
  $vi = $f.VersionInfo
  $avisos = @()
  if ($vi -and $vi.OriginalFilename -and $vi.OriginalFilename -notlike "$([IO.Path]::GetFileNameWithoutExtension($f.Name))*" -and $f.Extension -in ".exe", ".dll", ".scr") {
    $avisos += "El programa dice llamarse «$($vi.OriginalFilename)» pero el archivo se llama «$($f.Name)». El malware suele cambiarse el nombre."
  }
  $defender = ""
  if ($d.defender) {
    try {
      $t0 = Get-Date; Start-MpScan -ScanType CustomScan -ScanPath $ruta -ErrorAction Stop
      $det = @(Get-MpThreatDetection -ErrorAction SilentlyContinue | Where-Object { $_.InitialDetectionTime -ge $t0.AddMinutes(-1) -and (@($_.Resources) -join " ") -like "*$($f.Name)*" })
      $defender = $(if ($det.Count) { "Microsoft Defender encontró una amenaza en el archivo." } else { "Microsoft Defender no encontró amenazas." })
    } catch { $defender = "Microsoft Defender no pudo analizarlo: $($_.Exception.Message)" }
  }
  @{ ok = $true; nombre = $f.Name; tam = $f.Length; sha256 = $hash; creado = $f.CreationTime.ToString("s"); cambiado = $f.LastWriteTime.ToString("s")
    firma = $firma; internet = $origen.internet; url = $origen.url; producto = "$($vi.ProductName)"; empresa = "$($vi.CompanyName)"; version = "$($vi.FileVersion)"
    original = "$($vi.OriginalFilename)"; avisos = $avisos; defender = $defender }
}

# ---------- Borrado seguro ----------
function Remove-ArchivoSeguro($d) {
  $ruta = "$($d.ruta)".Trim().Trim('"')
  if ("$($d.confirmar)" -ne "BORRAR") { return @{ ok = $false; mensaje = "Falta la confirmación." } }
  if (-not $ruta -or -not (Test-Path -LiteralPath $ruta -PathType Leaf)) { return @{ ok = $false; mensaje = "No se encuentra el archivo «$ruta»." } }
  $full = [IO.Path]::GetFullPath($ruta)
  $prohibidas = @($env:windir, $env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramData, $root, (Join-Path $env:LOCALAPPDATA "Centinela")) | Where-Object { $_ }
  if ($prohibidas | Where-Object { $full.StartsWith($_.TrimEnd('\') + '\', "OrdinalIgnoreCase") }) { return @{ ok = $false; mensaje = "Ese archivo es de Windows, de un programa o de Centinela: no se borra desde aquí." } }
  $f = Get-Item -LiteralPath $full -Force
  if ($f.Length -gt 4GB) { return @{ ok = $false; mensaje = "El archivo pesa más de 4 GB." } }
  # ¿Disco SSD? En un SSD el disco reparte las escrituras y no se puede garantizar que se pise el mismo lugar
  $ssd = $false
  try { $letra = $full.Substring(0, 1); $ssd = [bool](Get-Partition -DriveLetter $letra -ErrorAction Stop | Get-Disk | Get-PhysicalDisk -ErrorAction Stop | Where-Object MediaType -eq "SSD") } catch { }
  try {
    if ($f.IsReadOnly) { $f.IsReadOnly = $false }
    $rnd = [Security.Cryptography.RandomNumberGenerator]::Create(); $buf = New-Object byte[] 1048576
    $fs = [IO.File]::Open($full, "Open", "Write", "None")
    try {
      $resta = $fs.Length
      while ($resta -gt 0) { $n = [int][Math]::Min($buf.Length, $resta); $rnd.GetBytes($buf); $fs.Write($buf, 0, $n); $resta -= $n }
      $fs.Flush($true); $fs.SetLength(0); $fs.Flush($true)
    } finally { $fs.Dispose() }
    $otro = Join-Path $f.DirectoryName ([guid]::NewGuid().ToString("N") + ".tmp")
    [IO.File]::Move($full, $otro); [IO.File]::Delete($otro)
    Add-RegistroAcceso "Borrado seguro de un archivo ($($f.Length) bytes)."
    @{ ok = $true; ssd = $ssd; mensaje = "Se sobrescribió con datos al azar y se borró «$($f.Name)»." + $(if ($ssd) { " Ojo: está en un disco SSD, donde el borrado seguro no es garantizado; para lo más delicado usa el cifrado de disco (BitLocker)." } else { "" }) }
  } catch { @{ ok = $false; mensaje = "No se pudo borrar: $($_.Exception.Message)" } }
}

# ---------- Bóveda de contraseñas (el navegador la cifra; aquí solo se guarda) ----------
function Get-ArchivoBoveda([string]$usuario) { Join-Path $env:LOCALAPPDATA ("Centinela\boveda-{0}.json" -f ($usuario -replace '[^\w.-]', '_')) }
function Get-Boveda($d) {
  $f = Get-ArchivoBoveda "$($d.autor)"
  if (-not (Test-Path $f)) { return @{ existe = $false } }
  try { $j = [IO.File]::ReadAllText($f) | ConvertFrom-Json; @{ existe = $true; datos = "$($j.datos)"; cambio = "$($j.cambio)" } } catch { @{ existe = $false; error = "La bóveda está dañada." } }
}
function Set-Boveda($d) {
  $datos = "$($d.datos)"
  if ($datos.Length -gt 5MB -or $datos -notmatch '^CENV1\.[A-Za-z0-9+/=]+\.[A-Za-z0-9+/=]+\.[A-Za-z0-9+/=]+$') { return @{ ok = $false; mensaje = "Los datos de la bóveda no tienen el formato esperado." } }
  $f = Get-ArchivoBoveda "$($d.autor)"
  New-Item -ItemType Directory -Force -Path (Split-Path $f) | Out-Null
  if (Test-Path $f) { Copy-Item $f ($f -replace '\.json$', '.anterior.json') -Force }
  [IO.File]::WriteAllText($f, (ConvertTo-Json -Compress -InputObject @{ datos = $datos; cambio = (Get-Date).ToString("s") }), [Text.Encoding]::UTF8)
  @{ ok = $true; cambio = (Get-Date).ToString("s") }
}

# ---------- Auditoría de un sitio web y su dominio ----------
function Get-TxtDns([string]$nombre) { try { @(Resolve-DnsName -Name $nombre -Type TXT -DnsOnly -ErrorAction Stop | Where-Object { $_.Type -eq "TXT" } | ForEach-Object { ($_.Strings -join "") }) } catch { @() } }
function Get-PaginaWeb([string]$url, [int]$ms = 10000) {
  try {
    $q = [Net.HttpWebRequest]::Create($url); $q.AllowAutoRedirect = $false; $q.Timeout = $ms; $q.ReadWriteTimeout = $ms; $q.UserAgent = "Centinela-Auditoria/1.0"; $q.Proxy = $null
    $q.ServerCertificateValidationCallback = { $true }
    $r = $null; try { $r = $q.GetResponse() } catch [Net.WebException] { $r = $_.Exception.Response; if (-not $r) { throw } }
    $sr = New-Object IO.StreamReader($r.GetResponseStream()); $cuerpo = ""; try { $buf = New-Object char[] 65536; $n = $sr.Read($buf, 0, $buf.Length); $cuerpo = New-Object string($buf, 0, $n) } catch { }
    $h = @{}; foreach ($k in $r.Headers.AllKeys) { $h[$k.ToLower()] = $r.Headers[$k] }
    $res = [pscustomobject]@{ estado = [int]$r.StatusCode; cabeceras = $h; cuerpo = $cuerpo; cookies = @($r.Headers.GetValues("Set-Cookie")) }
    $r.Close(); $res
  } catch { $null }
}

function Get-AuditoriaWeb([string]$dominio) {
  $dominio = $dominio.Trim().ToLower().TrimEnd(".")
  if ($dominio -notmatch '^(?=.{3,253}$)([a-z0-9](-*[a-z0-9])*\.)+[a-z]{2,63}$') { throw "Escribe un dominio como miempresa.com (sin https://)." }
  [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
  $h = New-Object System.Collections.Generic.List[object]
  $add = { param($sev, $t, $d, $f, $r) $h.Add([pscustomobject]@{ sev = $sev; t = $t; d = $d; f = $f; r = $r }) }
  $info = [ordered]@{ dominio = $dominio }

  # --- DNS y correo ---
  $ips = @(); try { $ips = @(Resolve-DnsName $dominio -DnsOnly -ErrorAction Stop | Where-Object { $_.Type -in "A", "AAAA" } | ForEach-Object IPAddress) } catch { }
  if (-not $ips.Count) { throw "El dominio $dominio no existe o no tiene dirección (DNS)." }
  $info.ips = $ips
  $mx = @(); try { $mx = @(Resolve-DnsName $dominio -Type MX -DnsOnly -ErrorAction Stop | Where-Object Type -eq "MX" | Sort-Object Preference | ForEach-Object NameExchange) } catch { }
  $info.mx = $mx
  $ns = @(); try { $ns = @(Resolve-DnsName $dominio -Type NS -DnsOnly -ErrorAction Stop | Where-Object Type -eq "NS" | ForEach-Object NameHost) } catch { }
  $info.ns = $ns
  $spf = @(Get-TxtDns $dominio | Where-Object { $_ -match '^v=spf1' })
  $info.spf = $spf
  if (-not $spf.Count) { & $add $(if ($mx.Count) { "alta" } else { "media" }) "Sin registro SPF" "Cualquiera puede mandar correos haciéndose pasar por @${dominio} y los servidores no tienen cómo saber que es falso." "Crea un registro TXT «v=spf1 include:(tu proveedor de correo) -all». Si el dominio no envía correo: «v=spf1 -all»." "SPF · RFC 7208" }
  elseif ($spf.Count -gt 1) { & $add "alta" "Hay $($spf.Count) registros SPF" "Con más de un registro SPF, los servidores lo consideran un error y el SPF deja de proteger." "Junta todo en un solo registro SPF." "SPF · RFC 7208" }
  else {
    $s = $spf[0]
    if ($s -match '\+all') { & $add "critica" "El SPF permite enviar a cualquiera (+all)" "«+all» autoriza a todos los servidores del mundo a enviar correo como @${dominio}." "Cambia «+all» por «-all» (o «~all» mientras pruebas)." "SPF" }
    elseif ($s -match '\?all') { & $add "media" "El SPF es neutral (?all)" "No dice qué hacer con el correo falso, así que no protege." "Usa «-all» o «~all»." "SPF" }
    elseif ($s -notmatch '[-~]all') { & $add "media" "El SPF no termina en -all" "Sin «-all» al final, el correo de servidores no autorizados no se rechaza." "Agrega «-all» al final." "SPF" }
    $consultas = ([regex]::Matches($s, '\b(include|a|mx|ptr|exists|redirect)[:=]?')).Count
    if ($consultas -gt 10) { & $add "media" "El SPF hace demasiadas consultas ($consultas)" "Con más de 10 consultas DNS, el SPF falla y deja de proteger." "Simplifica el SPF quitando «include» que no se usen." "SPF · RFC 7208 4.6.4" }
  }
  $dmarc = @(Get-TxtDns "_dmarc.$dominio" | Where-Object { $_ -match '^v=DMARC1' })
  $info.dmarc = $dmarc
  if (-not $dmarc.Count) { & $add "alta" "Sin registro DMARC" "Sin DMARC, los proveedores de correo no saben qué hacer con los correos falsos de tu dominio y tú no te enteras." "Crea un TXT en _dmarc.${dominio}: «v=DMARC1; p=quarantine; rua=mailto:dmarc@${dominio}» y súbelo a p=reject cuando todo esté bien." "DMARC · RFC 7489" }
  else {
    if ($dmarc[0] -match 'p=none') { & $add "media" "DMARC solo observa (p=none)" "Los correos falsos todavía llegan a la bandeja de entrada." "Cuando revises los informes, cambia a p=quarantine y luego a p=reject." "DMARC" }
    if ($dmarc[0] -notmatch 'rua=') { & $add "baja" "DMARC sin informes (rua)" "No recibes avisos de quién está enviando correo con tu dominio." "Agrega «rua=mailto:...» al registro DMARC." "DMARC" }
  }
  $dkim = @(foreach ($sel in "default", "google", "selector1", "selector2", "k1", "k2", "s1", "s2", "dkim", "mail", "smtp", "mxvault") { if (@(Get-TxtDns "$sel._domainkey.$dominio" | Where-Object { $_ -match 'p=' }).Count) { $sel } })
  $info.dkim = $dkim
  if ($mx.Count -and -not $dkim.Count) { & $add "baja" "No se encontró DKIM con los nombres habituales" "Puede que use otro nombre (selector). Sin DKIM, tus correos se pueden alterar y llegan más a spam." "Activa DKIM en tu proveedor de correo (Google Workspace, Microsoft 365...)." "DKIM · RFC 6376" }
  $caa = @(); try { $caa = @(Resolve-DnsName $dominio -Type CAA -DnsOnly -ErrorAction Stop | Where-Object { "$($_.Type)" -in "CAA", "257" }) } catch { }
  if (-not $caa.Count) { & $add "baja" "Sin registro CAA" "Cualquier autoridad de certificados puede emitir certificados para tu dominio." "Crea un registro CAA con la autoridad que usas (por ejemplo «0 issue \"letsencrypt.org\"»)." "RFC 8659" }

  # --- Certificado y TLS ---
  $tls = $null
  $c = New-Object System.Net.Sockets.TcpClient
  try {
    if ($c.ConnectAsync($dominio, 443).Wait(6000)) {
      $script:errTlsWeb = ""
      $ssl = New-Object System.Net.Security.SslStream($c.GetStream(), $false, ([System.Net.Security.RemoteCertificateValidationCallback] { param($s, $ce, $ch, $e) $script:errTlsWeb = "$e"; $true }))
      $ssl.AuthenticateAsClient($dominio)
      $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 $ssl.RemoteCertificate
      $dias = [int]($cert.NotAfter - (Get-Date)).TotalDays
      $tls = [pscustomobject]@{ protocolo = "$($ssl.SslProtocol)"; emisor = $cert.GetNameInfo("SimpleName", $true); vence = $cert.NotAfter.ToString("s"); dias = $dias; errores = $script:errTlsWeb }
      if ($dias -lt 0) { & $add "critica" "El certificado está vencido" "Venció el $($cert.NotAfter.ToString('dd-MM-yyyy')). Los navegadores muestran un aviso de peligro." "Renueva el certificado ya y configura la renovación automática." "TLS" }
      elseif ($dias -lt 15) { & $add "alta" "El certificado vence en $dias días" "Si no se renueva, el sitio mostrará un aviso de peligro." "Renuévalo y activa la renovación automática." "TLS" }
      elseif ($dias -lt 30) { & $add "media" "El certificado vence en $dias días" "Conviene renovarlo antes." "Revisa que la renovación automática funcione." "TLS" }
      if ($script:errTlsWeb -match 'RemoteCertificateNameMismatch') { & $add "alta" "El certificado no es para $dominio" "El navegador muestra un aviso porque el certificado es de otro nombre." "Pon un certificado que incluya $dominio (y www.$dominio)." "TLS" }
      if ($script:errTlsWeb -match 'RemoteCertificateChainErrors') { & $add "alta" "Certificado no confiable" "La cadena del certificado no llega a una autoridad conocida (o falta el certificado intermedio)." "Instala la cadena completa del certificado en el servidor." "TLS" }
      if ("$($ssl.SslProtocol)" -in "Tls", "Tls11", "Ssl3") { & $add "media" "El sitio usa TLS antiguo ($($ssl.SslProtocol))" "Es una versión retirada por insegura." "Configura TLS 1.2 y 1.3." "TLS" }
    } else { & $add "media" "No hay HTTPS (puerto 443 cerrado)" "El sitio no acepta conexiones cifradas: todo viaja en texto claro." "Activa HTTPS con un certificado gratuito (Let's Encrypt)." "TLS" }
  } catch { & $add "alta" "No se pudo establecer HTTPS" "$($_.Exception.InnerException.Message) $($_.Exception.Message)".Trim() "Revisa el certificado y la configuración TLS del servidor." "TLS" } finally { $c.Close() }
  $info.tls = $tls

  # --- HTTP: redirección, cabeceras, cookies y archivos expuestos ---
  $http = Get-PaginaWeb "http://$dominio/"
  if ($http -and -not ($http.estado -in 301, 302, 307, 308 -and "$($http.cabeceras['location'])" -match '^https://')) { & $add "media" "HTTP no lleva a HTTPS" "Quien escribe $dominio sin https entra a la versión sin cifrar." "Redirige todo http:// a https:// con un 301." "OWASP · Transport Layer Protection" }
  $web = Get-PaginaWeb "https://$dominio/"
  if ($web -and $web.estado -in 301, 302, 307, 308 -and "$($web.cabeceras['location'])" -match "^https://([^/]+)") { $otro = $Matches[1]; if ($otro -like "*$dominio" -or $dominio -like "*$otro") { $w2 = Get-PaginaWeb "https://$otro/"; if ($w2) { $web = $w2 } } }
  $info.web = $(if ($web) { [pscustomobject]@{ estado = $web.estado; servidor = "$($web.cabeceras['server'])" } } else { $null })
  if ($web) {
    $cb = $web.cabeceras
    $hsts = "$($cb['strict-transport-security'])"
    if (-not $hsts) { & $add "media" "Falta HSTS" "Sin HSTS, alguien en la misma red Wi-Fi puede quitarle el HTTPS a la visita (ataque de degradación)." "Agrega la cabecera Strict-Transport-Security: max-age=31536000; includeSubDomains." "OWASP Secure Headers" }
    elseif ($hsts -match 'max-age=(\d+)' -and [int64]$Matches[1] -lt 15552000) { & $add "baja" "HSTS dura poco" "max-age es menor a 6 meses." "Usa max-age=31536000." "OWASP Secure Headers" }
    $csp = "$($cb['content-security-policy'])"
    if (-not $csp) { & $add "media" "Falta la política de contenido (CSP)" "Sin CSP, una falla de XSS permite cargar código de cualquier sitio." "Define Content-Security-Policy empezando por default-src 'self'." "OWASP Secure Headers" }
    if (-not $cb['x-frame-options'] -and $csp -notmatch 'frame-ancestors') { & $add "media" "El sitio se puede meter dentro de otra página" "Permite el «clickjacking»: engañar al usuario para que haga clic en tu sitio escondido." "Agrega X-Frame-Options: DENY o frame-ancestors 'none' en la CSP." "OWASP Clickjacking" }
    if (-not $cb['x-content-type-options']) { & $add "baja" "Falta X-Content-Type-Options" "El navegador puede adivinar el tipo de archivo y ejecutar algo que no debía." "Agrega X-Content-Type-Options: nosniff." "OWASP Secure Headers" }
    if (-not $cb['referrer-policy']) { & $add "baja" "Falta Referrer-Policy" "Las direcciones completas de tu sitio (que pueden llevar datos) se mandan a otros sitios." "Agrega Referrer-Policy: strict-origin-when-cross-origin." "OWASP Secure Headers" }
    foreach ($k in "server", "x-powered-by", "x-aspnet-version") { if ("$($cb[$k])" -match '\d') { & $add "baja" "El servidor dice su versión (${k}: $($cb[$k]))" "Ayuda a buscar fallas conocidas de esa versión." "Oculta la versión en la configuración del servidor." "OWASP · Information Disclosure" } }
    foreach ($ck in @($web.cookies | Where-Object { $_ })) {
      $n = ($ck -split '=')[0]; $faltan = @()
      if ($ck -notmatch ';\s*secure') { $faltan += "Secure" }; if ($ck -notmatch ';\s*httponly') { $faltan += "HttpOnly" }; if ($ck -notmatch ';\s*samesite') { $faltan += "SameSite" }
      if ($faltan.Count) { & $add $(if ($faltan -contains "Secure" -or $faltan -contains "HttpOnly") { "media" } else { "baja" }) "La cookie «$n» no tiene $($faltan -join ', ')" "Sin esos atributos la cookie puede viajar sin cifrar, leerse desde JavaScript o enviarse desde otros sitios." "Marca las cookies con Secure; HttpOnly; SameSite=Lax." "OWASP Session Management" }
    }
    $base = "https://$dominio"
    $git = Get-PaginaWeb "$base/.git/HEAD" 6000
    if ($git -and $git.estado -eq 200 -and $git.cuerpo -match '^ref:\s*refs/') { & $add "critica" "La carpeta .git está publicada" "Cualquiera puede descargar todo el código del sitio, con sus contraseñas y claves." "Bloquea el acceso a /.git en el servidor y cambia las claves que hubiera en el código." "OWASP · Source code disclosure" }
    $envf = Get-PaginaWeb "$base/.env" 6000
    if ($envf -and $envf.estado -eq 200 -and $envf.cuerpo -match '(?m)^[A-Z_]{3,}=' -and $envf.cuerpo -notmatch '<html') { & $add "critica" "El archivo .env está publicado" "Suele tener las contraseñas de la base de datos y claves de servicios." "Bloquea el acceso a .env y cambia todas las claves que contenía." "OWASP · Sensitive data exposure" }
    $sec = Get-PaginaWeb "$base/.well-known/security.txt" 6000
    if (-not ($sec -and $sec.estado -eq 200 -and $sec.cuerpo -match '(?im)^Contact:')) { & $add "baja" "Sin security.txt" "Quien encuentre una falla en tu sitio no sabe a quién avisar." "Publica /.well-known/security.txt con una dirección de contacto." "RFC 9116" }
  }
  [pscustomobject]@{ hora = (Get-Date).ToString("s"); info = [pscustomobject]$info; hallazgos = $h.ToArray() }
}
