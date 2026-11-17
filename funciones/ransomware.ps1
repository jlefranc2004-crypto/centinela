# Ransomware: (1) trampa: archivos señuelo en tus carpetas; si algo los cambia o los borra, el motor da la alarma
# (regla CEN-060) y las copias se detienen para no guardar archivos ya cifrados; (2) copias versionadas: copia tus
# carpetas a otro disco y guarda las versiones anteriores de cada archivo durante los días que elijas.

$script:archivoRansom = Join-Path $env:LOCALAPPDATA "Centinela\ransomware.json"
$script:SENUELOS = "!Centinela-trampa (no borrar).docx", "!Centinela-trampa (no borrar).xlsx", "~Centinela-trampa (no borrar).pdf"

function Get-ConfigRansom {
  $c = [pscustomobject]@{ trampa = [pscustomobject]@{ activa = $false; carpetas = @(); archivos = @(); disparada = "" }
    copias = [pscustomobject]@{ origenes = @(); destino = ""; cadaHoras = 24; guardarDias = 30; ultima = ""; resultado = $null } }
  if (Test-Path $script:archivoRansom) {
    try {
      $j = [IO.File]::ReadAllText($script:archivoRansom) | ConvertFrom-Json
      foreach ($s in "trampa", "copias") { if ($j.$s) { foreach ($p in $j.$s.PSObject.Properties) { $c.$s.($p.Name) = $p.Value } } }
    } catch { }
  }
  $c.trampa.carpetas = @($c.trampa.carpetas | Where-Object { $_ }); $c.trampa.archivos = @($c.trampa.archivos | Where-Object { $_ })
  $c.copias.origenes = @($c.copias.origenes | Where-Object { $_ })
  $c
}
function Save-ConfigRansom($c) {
  New-Item -ItemType Directory -Force -Path (Split-Path $script:archivoRansom) | Out-Null
  [IO.File]::WriteAllText($script:archivoRansom, (ConvertTo-Json -InputObject $c -Depth 6), [Text.Encoding]::UTF8)
}
function Get-HashCorto([string]$f) { try { (Get-FileHash -LiteralPath $f -Algorithm SHA256 -ErrorAction Stop).Hash } catch { "" } }

# ---------- Trampa ----------
function New-Senuelos([string]$carpeta) {
  $rnd = [Security.Cryptography.RandomNumberGenerator]::Create()
  foreach ($n in $script:SENUELOS) {
    $f = Join-Path $carpeta $n
    if (-not (Test-Path -LiteralPath $f)) {
      # Contenido parecido a un documento de verdad: el ransomware elige por extensión y tamaño
      $b = New-Object byte[] (40000 + (Get-Random -Maximum 30000)); $rnd.GetBytes($b)
      $cab = [Text.Encoding]::ASCII.GetBytes("Archivo trampa de Centinela. Si este archivo cambia, Centinela da la alarma de ransomware. No lo borres ni lo edites.`r`n")
      [Array]::Copy($cab, $b, $cab.Length)
      [IO.File]::WriteAllBytes($f, $b)
    }
    $i = Get-Item -LiteralPath $f
    [pscustomobject]@{ ruta = $f; hash = (Get-HashCorto $f); tam = $i.Length; cambio = $i.LastWriteTimeUtc.ToString("o") }
  }
}
function Get-EstadoSenuelo($a) {
  if (-not (Test-Path -LiteralPath $a.ruta)) { return "borrado" }
  $i = Get-Item -LiteralPath $a.ruta
  if ($i.Length -ne [long]$a.tam -or $i.LastWriteTimeUtc.ToString("o") -ne $a.cambio) { if ((Get-HashCorto $a.ruta) -ne $a.hash) { return "cambiado" } }
  "intacto"
}

function Get-Ransomware($d) {
  $c = Get-ConfigRansom
  $cfa = $null; try { $cfa = [int](Get-MpPreference -ErrorAction Stop).EnableControlledFolderAccess } catch { }
  $sombras = $null; if (Test-Admin) { try { $sombras = @(Get-CimInstance Win32_ShadowCopy -ErrorAction Stop).Count } catch { } }
  [pscustomobject]@{
    trampa = [pscustomobject]@{ activa = [bool]$c.trampa.activa; carpetas = @($c.trampa.carpetas); disparada = "$($c.trampa.disparada)"
      archivos = @($c.trampa.archivos | ForEach-Object { [pscustomobject]@{ ruta = $_.ruta; estado = (Get-EstadoSenuelo $_) } }) }
    copias = $c.copias
    carpetasControladas = $(switch ($cfa) { 1 { "activado" } 2 { "auditoria" } 0 { "apagado" } default { "desconocido" } })
    instantaneas = $sombras; admin = (Test-Admin)
    sugeridas = @([Environment]::GetFolderPath("MyDocuments"), [Environment]::GetFolderPath("Desktop"), [Environment]::GetFolderPath("MyPictures")) | Where-Object { $_ -and (Test-Path $_) }
  }
}

function Test-CarpetaUsuario([string]$c) {
  if (-not $c -or -not (Test-Path -LiteralPath $c -PathType Container)) { return $false }
  $full = [IO.Path]::GetFullPath($c).TrimEnd('\')
  -not ($full -match '^[A-Za-z]:$' -or $full.StartsWith($env:windir, "OrdinalIgnoreCase") -or $full.StartsWith($env:ProgramFiles, "OrdinalIgnoreCase") -or $full.StartsWith(${env:ProgramFiles(x86)}, "OrdinalIgnoreCase"))
}

function Set-Ransomware($d) {
  $c = Get-ConfigRansom
  if ("$($d.accion)" -eq "trampa") {
    if ($d.activa) {
      $carpetas = @($d.carpetas | ForEach-Object { "$_".Trim().Trim('"') } | Where-Object { $_ } | Select-Object -Unique -First 10)
      if (-not $carpetas.Count) { return @{ ok = $false; mensaje = "Elige al menos una carpeta." } }
      foreach ($x in $carpetas) { if (-not (Test-CarpetaUsuario $x)) { return @{ ok = $false; mensaje = "La carpeta «$x» no existe o es del sistema. Usa carpetas tuyas, como Documentos o Escritorio." } } }
      # Quita los señuelos de carpetas que ya no se vigilan
      foreach ($a in @($c.trampa.archivos | Where-Object { $carpetas -notcontains (Split-Path $_.ruta) })) { if ((Get-EstadoSenuelo $a) -eq "intacto") { Remove-Item -LiteralPath $a.ruta -Force -ErrorAction SilentlyContinue } }
      $c.trampa.archivos = @($carpetas | ForEach-Object { New-Senuelos $_ })
      $c.trampa.carpetas = $carpetas; $c.trampa.activa = $true; $c.trampa.disparada = ""
      Save-ConfigRansom $c; Add-RegistroAcceso "Trampa de ransomware activada en $($carpetas.Count) carpetas."
      return @{ ok = $true; mensaje = "Trampa activada: $(@($c.trampa.archivos).Count) archivos señuelo en $($carpetas.Count) carpetas." }
    }
    foreach ($a in @($c.trampa.archivos)) { if ((Get-EstadoSenuelo $a) -eq "intacto") { Remove-Item -LiteralPath $a.ruta -Force -ErrorAction SilentlyContinue } }
    $c.trampa.archivos = @(); $c.trampa.activa = $false; $c.trampa.disparada = ""
    Save-ConfigRansom $c; Add-RegistroAcceso "Trampa de ransomware desactivada."
    return @{ ok = $true; mensaje = "Trampa desactivada y señuelos quitados." }
  }
  if ("$($d.accion)" -eq "rearmar") {
    if ($c.trampa.activa) { $c.trampa.archivos = @($c.trampa.carpetas | ForEach-Object { New-Senuelos $_ }) }; $c.trampa.disparada = ""
    Save-ConfigRansom $c; Add-RegistroAcceso "Trampa de ransomware rearmada."
    return @{ ok = $true; mensaje = "Trampa rearmada. Las copias vuelven a funcionar." }
  }
  if ("$($d.accion)" -eq "copias") {
    $origenes = @($d.origenes | ForEach-Object { "$_".Trim().Trim('"') } | Where-Object { $_ } | Select-Object -Unique -First 10)
    $destino = "$($d.destino)".Trim().Trim('"')
    foreach ($x in $origenes) { if (-not (Test-CarpetaUsuario $x)) { return @{ ok = $false; mensaje = "La carpeta «$x» no existe o es del sistema." } } }
    if ($origenes.Count -and -not (Test-Path -LiteralPath $destino -PathType Container)) { return @{ ok = $false; mensaje = "La carpeta de destino «$destino» no existe. Conecta el disco o crea la carpeta." } }
    foreach ($x in $origenes) { if ([IO.Path]::GetFullPath($destino).StartsWith([IO.Path]::GetFullPath($x).TrimEnd('\') + '\', "OrdinalIgnoreCase")) { return @{ ok = $false; mensaje = "El destino no puede estar dentro de una carpeta que se copia." } } }
    $c.copias.origenes = $origenes; $c.copias.destino = $destino
    $c.copias.cadaHoras = [Math]::Max(0, [Math]::Min(168, [int]$d.cadaHoras)); $c.copias.guardarDias = [Math]::Max(1, [Math]::Min(365, [int]$d.guardarDias))
    Save-ConfigRansom $c; Add-RegistroAcceso "Copias versionadas: $($origenes.Count) carpetas hacia «$destino»."
    return @{ ok = $true; mensaje = $(if ($origenes.Count) { "Guardado. Pulsa «Copiar ahora» para la primera copia." } else { "Copias desactivadas." }) }
  }
  @{ ok = $false; mensaje = "Acción desconocida." }
}

# Hilo vigía: revisa los señuelos cada 3 segundos y avisa al motor una sola vez por disparo
function Start-VigiaTrampa {
  $c = $null; $leida = [datetime]::MinValue; $avisados = @{}; $marca = $null
  while ($true) {
    try {
      # La configuración se vuelve a leer apenas cambia el archivo (y por las dudas cada 20 segundos)
      $m = $(if (Test-Path $script:archivoRansom) { (Get-Item $script:archivoRansom).LastWriteTimeUtc } else { $null })
      if ($m -ne $marca -or ((Get-Date) - $leida).TotalSeconds -ge 20) { $c = Get-ConfigRansom; $leida = Get-Date; $marca = $m; if (-not $c.trampa.disparada) { $avisados = @{} } }
      if ($c -and $c.trampa.activa) {
        foreach ($a in @($c.trampa.archivos)) {
          if ($avisados[$a.ruta]) { continue }
          $e = Get-EstadoSenuelo $a
          if ($e -ne "intacto") {
            $c = Get-ConfigRansom; $leida = Get-Date
            if (-not $c.trampa.activa -or -not (@($c.trampa.archivos) | Where-Object { $_.ruta -eq $a.ruta })) { break }
            $avisados[$a.ruta] = $true
            $hermanos = @(Get-ChildItem -LiteralPath (Split-Path $a.ruta) -File -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -gt (Get-Date).AddMinutes(-2) }).Count
            $s = @{ tipo = "sistema.trampa"; datos = @{ archivo = $a.ruta; carpeta = (Split-Path $a.ruta); cambio = $e; recientes = "$hermanos" } }
            if ($motorDatos) { $motorDatos.cola.Enqueue("senal|" + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $s -Compress)))) }
            $c2 = Get-ConfigRansom; if (-not $c2.trampa.disparada) { $c2.trampa.disparada = (Get-Date).ToString("s"); Save-ConfigRansom $c2 }; $c = $c2
          }
        }
      }
    } catch { }
    Start-Sleep -Seconds 3
  }
}

# ---------- Copias versionadas ----------
function Invoke-CopiaVersionada([string]$arg = "") {
  $c = Get-ConfigRansom
  $o = $c.copias
  if (-not @($o.origenes).Count -or -not $o.destino) { throw "Primero elige qué carpetas copiar y el destino." }
  if ($c.trampa.disparada) { throw "La trampa de ransomware se disparó el $($c.trampa.disparada). Las copias están detenidas para no guardar archivos cifrados. Revisa el equipo y rearma la trampa." }
  if (-not (Test-Path -LiteralPath $o.destino -PathType Container)) { throw "No se encuentra el destino «$($o.destino)». ¿Está conectado el disco?" }
  $marca = (Get-Date).ToString("yyyyMMdd-HHmmss")
  $dirVer = Join-Path $o.destino "_versiones"
  $senuelos = @($c.trampa.archivos | ForEach-Object { $_.ruta })
  $r = [ordered]@{ hora = (Get-Date).ToString("s"); revisados = 0; copiados = 0; nuevos = 0; versiones = 0; bytes = [int64]0; errores = @(); origenes = @(); detenida = "" }
  foreach ($org in @($o.origenes)) {
    if (-not (Test-Path -LiteralPath $org)) { $r.errores += "No existe $org"; continue }
    $nombre = (Split-Path $org -Leaf) -replace '[^\w .-]', '_'
    $base = Join-Path $o.destino $nombre
    $archivos = @(Get-ChildItem -LiteralPath $org -File -Recurse -Force -ErrorAction SilentlyContinue | Where-Object { $_.FullName -notin $senuelos -and $_.Name -notmatch '^(~\$|thumbs\.db$|desktop\.ini$)' -and $_.Length -lt 4GB })
    $cambian = @(); $nuevos = 0
    foreach ($f in $archivos) {
      $rel = $f.FullName.Substring($org.TrimEnd('\').Length).TrimStart('\')
      $dst = Join-Path $base $rel
      if (Test-Path -LiteralPath $dst) { $i = Get-Item -LiteralPath $dst -Force; if ($i.Length -ne $f.Length -or [Math]::Abs(($i.LastWriteTimeUtc - $f.LastWriteTimeUtc).TotalSeconds) -gt 2) { $cambian += , @($f, $rel, $dst, $true) } }
      else { $cambian += , @($f, $rel, $dst, $false); $nuevos++ }
    }
    $r.revisados += $archivos.Count
    # Freno: si cambió más de la mitad de los archivos que ya estaban copiados, puede ser ransomware cifrando todo
    $previos = $archivos.Count - $nuevos
    $cambiados = @($cambian | Where-Object { $_[3] }).Count
    if ($previos -ge 50 -and $cambiados -gt $previos * 0.5) { $r.detenida = "En «$org» cambiaron $cambiados de $previos archivos desde la última copia. Puede ser ransomware: la copia se detuvo para no reemplazar tus versiones buenas."; break }
    foreach ($x in $cambian) {
      $f, $rel, $dst, $existe = $x
      try {
        New-Item -ItemType Directory -Force -Path (Split-Path $dst) | Out-Null
        if ($existe) { $v = Join-Path (Join-Path (Join-Path $dirVer $marca) $nombre) $rel; New-Item -ItemType Directory -Force -Path (Split-Path $v) | Out-Null; Move-Item -LiteralPath $dst -Destination $v -Force; $r.versiones++ }
        Copy-Item -LiteralPath $f.FullName -Destination $dst -Force
        $r.copiados++; $r.bytes += $f.Length
      } catch { if ($r.errores.Count -lt 20) { $r.errores += "$($f.FullName): $($_.Exception.Message)" } }
    }
    $r.nuevos += $nuevos
    $r.origenes += [pscustomobject]@{ carpeta = $org; archivos = $archivos.Count; copiados = $cambian.Count }
  }
  # Borra versiones más viejas que lo elegido
  $limite = (Get-Date).AddDays(-[int]$o.guardarDias)
  foreach ($v in @(Get-ChildItem -LiteralPath $dirVer -Directory -ErrorAction SilentlyContinue)) {
    $t = [datetime]::MinValue
    if ([datetime]::TryParseExact($v.Name, "yyyyMMdd-HHmmss", $null, 0, [ref]$t) -and $t -lt $limite) { Remove-Item -LiteralPath $v.FullName -Recurse -Force -ErrorAction SilentlyContinue }
  }
  $c = Get-ConfigRansom; $c.copias.ultima = $r.hora; $c.copias.resultado = [pscustomobject]$r; Save-ConfigRansom $c
  if ($r.detenida -and $motorDatos) {
    $s = @{ tipo = "sistema.trampa"; datos = @{ archivo = "copia de seguridad"; carpeta = "$($o.destino)"; cambio = "cambio masivo"; recientes = "" } }
    $motorDatos.cola.Enqueue("senal|" + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $s -Compress))))
  }
  [pscustomobject]$r
}

# Versiones guardadas de los archivos cuyo nombre contiene el texto buscado
function Get-VersionesCopia($d) {
  $c = Get-ConfigRansom; $dirVer = Join-Path "$($c.copias.destino)" "_versiones"
  if (-not $c.copias.destino -or -not (Test-Path -LiteralPath $dirVer)) { return @{ versiones = @() } }
  $q = "$($d.buscar)".Trim()
  $l = foreach ($v in @(Get-ChildItem -LiteralPath $dirVer -Directory -ErrorAction SilentlyContinue | Sort-Object Name -Descending)) {
    foreach ($f in @(Get-ChildItem -LiteralPath $v.FullName -File -Recurse -ErrorAction SilentlyContinue | Where-Object { -not $q -or $_.Name -like "*$q*" } | Select-Object -First 200)) {
      [pscustomobject]@{ version = $v.Name; ruta = $f.FullName.Substring($dirVer.Length + 1); tam = $f.Length; cambio = $f.LastWriteTime.ToString("s") }
    }
  }
  @{ versiones = @($l | Select-Object -First 300) }
}

# Restaura una versión en Documentos\Centinela restaurado (nunca encima del archivo actual)
function Restore-Copia($d) {
  $c = Get-ConfigRansom; $dirVer = Join-Path "$($c.copias.destino)" "_versiones"
  $rel = "$($d.ruta)"
  if (-not $rel -or $rel -match '\.\.') { return @{ ok = $false; mensaje = "Ruta no válida." } }
  $src = Join-Path $dirVer $rel
  if (-not (Test-Path -LiteralPath $src -PathType Leaf)) { return @{ ok = $false; mensaje = "No se encuentra esa versión." } }
  $dst = Join-Path ([Environment]::GetFolderPath("MyDocuments")) ("Centinela restaurado\" + $rel)
  New-Item -ItemType Directory -Force -Path (Split-Path $dst) | Out-Null
  Copy-Item -LiteralPath $src -Destination $dst -Force
  Add-RegistroAcceso "Se restauró una versión: $rel"
  @{ ok = $true; mensaje = "Restaurado en $dst"; ruta = $dst }
}
