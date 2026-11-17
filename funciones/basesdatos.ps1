# Escáner de bases de datos: busca en este PC y en la red interna bases de datos que respondan a otros equipos
# y revisa, SIN usar ni adivinar contraseñas y SIN leer datos, si piden contraseña, si cifran y si su versión
# sigue recibiendo parches. Solo acepta direcciones de redes internas (10.x, 172.16-31.x, 192.168.x y este PC).

$script:PUERTOS_BD = [ordered]@{
  1433 = "SQL Server"; 3306 = "MySQL / MariaDB"; 5432 = "PostgreSQL"; 27017 = "MongoDB"; 6379 = "Redis"; 9200 = "Elasticsearch / OpenSearch"
  5984 = "CouchDB"; 11211 = "Memcached"; 1521 = "Oracle"; 8086 = "InfluxDB"; 9042 = "Cassandra"; 8123 = "ClickHouse"
}

function Test-IpInterna([string]$ip) {
  if ($ip -notmatch '^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$') { return $false }
  $a = [int]$Matches[1]; $b = [int]$Matches[2]
  if (@([int]$Matches[1], [int]$Matches[2], [int]$Matches[3], [int]$Matches[4]) | Where-Object { $_ -gt 255 }) { return $false }
  ($a -eq 10) -or ($a -eq 127) -or ($a -eq 192 -and $b -eq 168) -or ($a -eq 172 -and $b -ge 16 -and $b -le 31)
}

# Lista de equipos a revisar: una IP, un rango /24 a /32, o (vacío) este PC más los equipos del último escaneo de la red
function Get-ObjetivosBD([string]$objetivo) {
  $objetivo = "$objetivo".Trim()
  if (-not $objetivo) {
    $l = @("127.0.0.1")
    if ($tareas -and $tareas["red"] -and $tareas["red"].json) { try { $l += @(($tareas["red"].json | ConvertFrom-Json).equipos | ForEach-Object { "$($_.ip)" } | Where-Object { $_ }) } catch { } }
    return @($l | Select-Object -Unique)
  }
  if ($objetivo -match '^([\d.]+)/(\d{1,2})$') {
    $base = $Matches[1]; $bits = [int]$Matches[2]
    if ($bits -lt 24 -or $bits -gt 32) { throw "El rango puede ir de /24 (256 direcciones) a /32 (una sola)." }
    if (-not (Test-IpInterna $base)) { throw "Solo se pueden revisar redes internas (10.x, 172.16-31.x, 192.168.x) o este PC." }
    # Cuentas con enteros de 64 bits: en PowerShell, 192 desplazado 24 bits desborda un entero normal
    $o = $base.Split('.') | ForEach-Object { [int64]$_ }
    $n = $o[0] * 16777216 + $o[1] * 65536 + $o[2] * 256 + $o[3]
    $cant = [int64][math]::Pow(2, 32 - $bits); $red = $n - ($n % $cant)
    $l = for ($i = 0; $i -lt $cant; $i++) {
      if ($cant -gt 2 -and ($i -eq 0 -or $i -eq $cant - 1)) { continue }          # sin la dirección de red ni la de difusión
      $x = $red + $i
      "{0}.{1}.{2}.{3}" -f [math]::Floor($x / 16777216), ([math]::Floor($x / 65536) % 256), ([math]::Floor($x / 256) % 256), ($x % 256)
    }
    return @($l)
  }
  if (Test-IpInterna $objetivo) { return @($objetivo) }
  throw "Escribe una IP o un rango como 192.168.1.0/24. Solo redes internas: Centinela no revisa equipos de Internet."
}

# Conecta, envía (si hace falta) y lee lo que responda el servicio, con tiempo límite
function Send-SondaBD([string]$h, [int]$p, [byte[]]$enviar, [int]$ms = 1500) {
  $c = New-Object System.Net.Sockets.TcpClient
  try {
    $t = $c.ConnectAsync($h, $p)
    if (-not $t.Wait($ms) -or -not $c.Connected) { return $null }
    $s = $c.GetStream(); $s.ReadTimeout = $ms; $s.WriteTimeout = $ms
    if ($enviar) { $s.Write($enviar, 0, $enviar.Length); $s.Flush() }
    $buf = New-Object byte[] 65536; $total = 0; $fin = (Get-Date).AddMilliseconds($ms)
    while ($total -lt $buf.Length -and (Get-Date) -lt $fin) {
      try { $n = $s.Read($buf, $total, $buf.Length - $total) } catch { break }
      if ($n -le 0) { break }
      $total += $n
      Start-Sleep -Milliseconds 80
      if (-not $s.DataAvailable) { break }
    }
    $r = New-Object byte[] $total
    [Array]::Copy($buf, $r, $total)
    , $r
  } catch { $null } finally { $c.Close() }
}

function Get-HttpBD([string]$url) {
  try {
    $r = Invoke-WebRequest $url -UseBasicParsing -TimeoutSec 3 -MaximumRedirection 0 -ErrorAction Stop
    @{ codigo = [int]$r.StatusCode; texto = "$($r.Content)"; cabeceras = $r.Headers }
  } catch {
    $resp = $_.Exception.Response
    if ($resp) { @{ codigo = [int]$resp.StatusCode; texto = ""; cabeceras = @{} } } else { $null }
  }
}

# ---------- BSON mínimo para hablar con MongoDB (solo comandos públicos: hello y listDatabases) ----------
function ConvertTo-BsonBD($pares) {
  $ms = New-Object IO.MemoryStream; $w = New-Object IO.BinaryWriter $ms
  $w.Write([int32]0)
  foreach ($k in $pares.Keys) {
    $v = $pares[$k]; $nombre = [Text.Encoding]::UTF8.GetBytes($k)
    if ($v -is [bool]) { $w.Write([byte]0x08); $w.Write($nombre); $w.Write([byte]0); $w.Write([byte]$(if ($v) { 1 } else { 0 })) }
    elseif ($v -is [int]) { $w.Write([byte]0x10); $w.Write($nombre); $w.Write([byte]0); $w.Write([int32]$v) }
    else { $b = [Text.Encoding]::UTF8.GetBytes("$v"); $w.Write([byte]0x02); $w.Write($nombre); $w.Write([byte]0); $w.Write([int32]($b.Length + 1)); $w.Write($b); $w.Write([byte]0) }
  }
  $w.Write([byte]0); $w.Flush()
  $r = $ms.ToArray(); [BitConverter]::GetBytes([int32]$r.Length).CopyTo($r, 0); , $r
}
function ConvertFrom-BsonBD([byte[]]$b, [int]$i) {
  $largo = [BitConverter]::ToInt32($b, $i); $fin = $i + $largo - 1; $p = $i + 4; $doc = [ordered]@{}
  while ($p -lt $fin) {
    $tipo = $b[$p]; $p++
    $e = $p; while ($b[$e] -ne 0) { $e++ }
    $nombre = [Text.Encoding]::UTF8.GetString($b, $p, $e - $p); $p = $e + 1
    switch ($tipo) {
      0x01 { $doc[$nombre] = [BitConverter]::ToDouble($b, $p); $p += 8 }
      0x02 { $l = [BitConverter]::ToInt32($b, $p); $doc[$nombre] = [Text.Encoding]::UTF8.GetString($b, $p + 4, $l - 1); $p += 4 + $l }
      { $_ -in 0x03, 0x04 } { $l = [BitConverter]::ToInt32($b, $p); $doc[$nombre] = ConvertFrom-BsonBD $b $p; $p += $l }
      0x05 { $l = [BitConverter]::ToInt32($b, $p); $p += 5 + $l }
      0x07 { $p += 12 }
      0x08 { $doc[$nombre] = ($b[$p] -eq 1); $p += 1 }
      { $_ -in 0x09, 0x11, 0x12 } { $doc[$nombre] = [BitConverter]::ToInt64($b, $p); $p += 8 }
      0x0A { $doc[$nombre] = $null }
      0x10 { $doc[$nombre] = [BitConverter]::ToInt32($b, $p); $p += 4 }
      0x13 { $p += 16 }
      { $_ -in 0x7F, 0xFF } { }
      default { return $doc }                 # tipo raro: se devuelve lo leído hasta aquí
    }
  }
  $doc
}
function Send-MongoBD([string]$h, [int]$p, $comando) {
  $doc = ConvertTo-BsonBD $comando
  $ms = New-Object IO.MemoryStream; $w = New-Object IO.BinaryWriter $ms
  $w.Write([int32](16 + 4 + 1 + $doc.Length)); $w.Write([int32](Get-Random -Maximum 100000)); $w.Write([int32]0); $w.Write([int32]2013)
  $w.Write([int32]0); $w.Write([byte]0); $w.Write($doc); $w.Flush()
  $r = Send-SondaBD $h $p $ms.ToArray() 2000
  if (-not $r -or $r.Length -lt 26 -or [BitConverter]::ToInt32($r, 12) -ne 2013) { return $null }
  try { ConvertFrom-BsonBD $r 21 } catch { $null }
}

# ---------- Versiones sin parches de seguridad (ciclo de vida oficial de cada fabricante) ----------
function Get-SoporteBD([string]$motor, [string]$version) {
  $v = "$version"
  switch -Regex ($motor) {
    'MySQL' {
      if ($v -match 'MariaDB') {
        if ($v -match '(\d+)\.(\d+)') { $mm = [double]("$($Matches[1]).$($Matches[2].PadLeft(2,'0'))") ; if ($mm -lt 10.11) { return "MariaDB $($Matches[1]).$($Matches[2]) ya no recibe parches de seguridad." } }
      } elseif ($v -match '^(\d+)\.(\d+)') {
        $ma = [int]$Matches[1]; $mi = [int]$Matches[2]
        if ($ma -lt 8) { return "MySQL $ma.$mi dejó de recibir parches (la 5.7 terminó en octubre de 2023)." }
        if ($ma -eq 8 -and $mi -eq 0) { return "MySQL 8.0 dejó de recibir parches en abril de 2026." }
      }
    }
    'SQL Server' {
      if ($v -match '^(\d+)\.(\d+)') {
        $ma = [int]$Matches[1]
        $fin = @{ 9 = "2005 (sin soporte desde 2016)"; 10 = "2008 (sin soporte desde 2019)"; 11 = "2012 (sin soporte desde julio de 2022)"; 12 = "2014 (sin soporte desde julio de 2024)"; 13 = "2016 (sin soporte desde julio de 2026)" }
        if ($ma -le 13 -and $ma -ge 9) { return "SQL Server $($fin[$ma]): ya no recibe parches de seguridad." }
        if ($ma -lt 9) { return "SQL Server muy antiguo: sin parches desde hace años." }
      }
    }
    'MongoDB' { if ($v -match '^(\d+)\.') { if ([int]$Matches[1] -le 5) { return "MongoDB $v ya no recibe parches (la 5.0 terminó en octubre de 2024)." }; if ($v -like '6.*') { return "MongoDB 6.0 dejó de recibir parches en julio de 2025." } } }
    'Elasticsearch' { if ($v -match '^(\d+)\.') { if ([int]$Matches[1] -le 6) { return "Elasticsearch $v ya no recibe parches de seguridad." } } }
    'CouchDB' { if ($v -match '^(\d+)\.') { if ([int]$Matches[1] -le 2) { return "CouchDB $v ya no recibe parches de seguridad." } } }
  }
  $null
}

# ---------- Revisión de cada base de datos encontrada ----------
function Test-ServicioBD([string]$h, [int]$p, [string]$motor) {
  $r = [pscustomobject]@{ ip = $h; puerto = $p; motor = $motor; version = ""; problemas = New-Object System.Collections.Generic.List[object]; estado = "" }
  $mal = { param($g, $t, $d, $f) $r.problemas.Add([pscustomobject]@{ g = $g; t = $t; d = $d; f = $f }) }
  switch ($p) {
    3306 {
      $b = Send-SondaBD $h $p $null
      if ($b -and $b.Length -gt 5) {
        if ($b[4] -eq 0xFF) { $r.estado = "Solo deja entrar a equipos autorizados"; $r.version = "" }
        else {
          $e = 5; while ($e -lt $b.Length -and $b[$e] -ne 0) { $e++ }
          $r.version = ([Text.Encoding]::ASCII.GetString($b, 5, $e - 5)) -replace '^5\.5\.5-', ''
          $r.estado = "Responde a la red"
        }
      }
    }
    1433 {
      # PRELOGIN de TDS: el saludo inicial de SQL Server, sin usuario ni contraseña
      $pl = [byte[]](0x00,0x00,0x1A,0x00,0x06, 0x01,0x00,0x20,0x00,0x01, 0x02,0x00,0x21,0x00,0x01, 0x03,0x00,0x22,0x00,0x04, 0x04,0x00,0x26,0x00,0x01, 0xFF,
                     0x0F,0x00,0x00,0x00,0x00,0x00, 0x00, 0x00, 0x00,0x00,0x00,0x00, 0x00)
      $cab = [byte[]](0x12, 0x01, 0x00, [byte](8 + $pl.Length), 0x00, 0x00, 0x00, 0x00)
      $b = Send-SondaBD $h $p ([byte[]]($cab + $pl))
      if ($b -and $b.Length -gt 8) {
        $i = 8; $cifrado = $null
        while ($i -lt $b.Length -and $b[$i] -ne 0xFF) {
          $tok = $b[$i]; $off = $b[$i + 1] * 256 + $b[$i + 2]; $len = $b[$i + 3] * 256 + $b[$i + 4]
          if ($tok -eq 0 -and $len -ge 4 -and 8 + $off + 3 -lt $b.Length) { $r.version = "{0}.{1}.{2}" -f $b[8 + $off], $b[8 + $off + 1], ($b[8 + $off + 2] * 256 + $b[8 + $off + 3]) }
          if ($tok -eq 1 -and 8 + $off -lt $b.Length) { $cifrado = $b[8 + $off] }
          $i += 5
        }
        $r.estado = "Responde a la red"
        if ($cifrado -eq 2) { & $mal "alta" "No admite conexiones cifradas" "Las consultas y los datos viajan por la red sin cifrar: cualquiera en la misma red puede leerlos." "Instala un certificado en SQL Server y activa «Forzar cifrado» en el Administrador de configuración." }
        elseif ($cifrado -eq 0) { & $mal "media" "Solo cifra el inicio de sesión" "Después de entrar, los datos viajan sin cifrar si el programa no pide cifrado." "Activa «Forzar cifrado» en el Administrador de configuración de SQL Server." }
      }
    }
    5432 {
      $b = Send-SondaBD $h $p ([byte[]](0x00, 0x00, 0x00, 0x08, 0x04, 0xD2, 0x16, 0x2F))      # SSLRequest
      if ($b -and $b.Length -ge 1) {
        $r.estado = "Responde a la red"
        if ($b[0] -eq [byte][char]'N') { & $mal "media" "No admite conexiones cifradas (SSL)" "Las contraseñas y los datos pueden viajar sin cifrar por la red." "Activa ssl = on en postgresql.conf con un certificado, y exige hostssl en pg_hba.conf." }
      }
    }
    6379 {
      $b = Send-SondaBD $h $p ([Text.Encoding]::ASCII.GetBytes("PING`r`n"))
      if ($b) {
        $t = [Text.Encoding]::ASCII.GetString($b)
        if ($t -like '+PONG*') { $r.estado = "Abierta sin contraseña"; & $mal "critica" "Redis no pide contraseña" "Cualquier equipo de la red puede leer, cambiar o borrar todo lo que guarda. Con Redis abierto, un atacante puede incluso escribir archivos en el servidor y tomar el control." "Pon una contraseña (requirepass o usuarios ACL), haz que escuche solo en 127.0.0.1 (bind) y deja protected-mode activado." }
        elseif ($t -match 'NOAUTH|NOPERM|WRONGPASS|Authentication') { $r.estado = "Pide contraseña" }
        elseif ($t -match 'DENIED') { $r.estado = "Modo protegido: rechaza conexiones de otros equipos" }
        else { $r.estado = "Responde a la red" }
      }
    }
    27017 {
      $hola = Send-MongoBD $h $p ([ordered]@{ hello = 1; '$db' = "admin" })
      if (-not $hola -or $hola["ok"] -ne 1) { $hola = Send-MongoBD $h $p ([ordered]@{ isMaster = 1; '$db' = "admin" }) }
      if ($hola) {
        # La versión del protocolo («maxWireVersion») dice qué versión de MongoDB es
        $mw = [int]$hola["maxWireVersion"]
        $r.version = $(if ($mw -ge 25) { "8.0 o más nueva" } elseif ($mw -ge 21) { "7.0" } elseif ($mw -ge 17) { "6.0" } elseif ($mw -ge 13) { "5.0" } elseif ($mw -ge 9) { "4.4" } elseif ($mw -ge 8) { "4.2" } elseif ($mw -ge 7) { "4.0" } else { "3.x o anterior" })
        $lista = Send-MongoBD $h $p ([ordered]@{ listDatabases = 1; nameOnly = $true; '$db' = "admin" })
        if ($lista -and $lista["ok"] -eq 1) {
          $n = @($lista["databases"].Keys).Count
          $r.estado = "Abierta sin contraseña"
          & $mal "critica" "MongoDB no pide usuario ni contraseña" "Cualquiera en la red puede ver sus $n bases de datos, copiarlas o borrarlas. Es la causa de miles de secuestros de datos (borran todo y piden rescate)." "Activa la autorización (security.authorization: enabled), crea usuarios con contraseña y haz que escuche solo donde haga falta (bindIp)."
        } else { $r.estado = "Pide usuario y contraseña" }
      } else { $r.estado = "Responde, pero no se pudo identificar" }
    }
    { $_ -in 9200 } {
      $x = Get-HttpBD "http://${h}:$p/"
      if ($x) {
        if ($x.codigo -eq 200) {
          try { $j = $x.texto | ConvertFrom-Json; $r.version = "$($j.version.number)"; if ($j.version.distribution -eq "opensearch") { $r.motor = "OpenSearch" } } catch { }
          $r.estado = "Abierta sin contraseña"
          & $mal "critica" "$($r.motor) no pide contraseña" "Cualquiera en la red puede leer, cambiar o borrar todos los índices (y sus datos) con solo abrir una dirección web." "Activa la seguridad (xpack.security.enabled: true en Elasticsearch), crea usuarios y no dejes el puerto 9200 abierto a la red."
        } elseif ($x.codigo -eq 401) { $r.estado = "Pide contraseña" } else { $r.estado = "Responde a la red" }
      }
    }
    5984 {
      $x = Get-HttpBD "http://${h}:$p/"
      if ($x -and $x.codigo -eq 200) {
        try { $r.version = "$(($x.texto | ConvertFrom-Json).version)" } catch { }
        $todas = Get-HttpBD "http://${h}:$p/_all_dbs"
        if ($todas -and $todas.codigo -eq 200) {
          $n = 0; try { $n = @($todas.texto | ConvertFrom-Json).Count } catch { }
          $r.estado = "Abierta sin contraseña"
          & $mal "critica" "CouchDB deja ver sus bases de datos sin contraseña" "Cualquiera en la red puede ver sus $n bases de datos y leer los documentos." "Crea un administrador, exige usuario en todas las bases (require_valid_user) y no expongas el puerto 5984."
        } else { $r.estado = "Pide contraseña" }
      } elseif ($x) { $r.estado = "Responde a la red" }
    }
    11211 {
      $b = Send-SondaBD $h $p ([Text.Encoding]::ASCII.GetBytes("version`r`n"))
      if ($b) {
        $t = [Text.Encoding]::ASCII.GetString($b)
        if ($t -match '^VERSION\s+(\S+)') {
          $r.version = $Matches[1]; $r.estado = "Abierta sin contraseña"
          & $mal "alta" "Memcached abierto a la red" "Memcached no tiene contraseña: cualquiera en la red puede leer lo que guarda en caché (a veces sesiones y datos de usuarios) o borrarlo." "Haz que escuche solo en 127.0.0.1 (-l 127.0.0.1), desactiva UDP (-U 0) o ponle autenticación SASL."
        }
      }
    }
    8086 {
      $x = Get-HttpBD "http://${h}:$p/ping"
      if ($x) { $r.estado = "Responde a la red"; try { $r.version = "$($x.cabeceras['X-Influxdb-Version'])" } catch { } }
    }
    default { $r.estado = "Responde a la red" }
  }
  if (-not $r.estado) { $r.estado = "Puerto abierto" }
  # Escucha en este PC: ¿solo para este PC o para toda la red?
  if ($h -eq "127.0.0.1") {
    $esc = @(Get-NetTCPConnection -LocalPort $p -State Listen -ErrorAction SilentlyContinue | ForEach-Object { "$($_.LocalAddress)" })
    if ($esc | Where-Object { $_ -notin "127.0.0.1", "::1" }) { & $mal "media" "Este PC la deja abierta a toda la red" "La base de datos acepta conexiones de otros equipos, no solo de este PC." "Si solo la usan programas de este PC, haz que escuche en 127.0.0.1. Si otros equipos la necesitan, limita quién entra con el Firewall de Windows." }
    else { $r | Add-Member -NotePropertyName soloLocal -NotePropertyValue $true }
  } elseif (-not ($r.problemas | Where-Object { $_.g -eq "critica" })) {
    & $mal "baja" "Accesible desde la red" "Cualquier equipo de la red puede intentar conectarse a esta base de datos." "Deja entrar solo a los servidores que la usan (firewall del servidor o reglas de red)."
  }
  $sop = Get-SoporteBD $r.motor $r.version
  if ($sop) { & $mal "alta" "Versión sin parches de seguridad" $sop "Actualiza a una versión con soporte: las fallas nuevas que se descubran no se van a corregir." }
  $orden = @{ critica = 0; alta = 1; media = 2; baja = 3 }
  $r | Add-Member -NotePropertyName peor -NotePropertyValue "$(($r.problemas | Sort-Object { $orden[$_.g] } | Select-Object -First 1).g)"
  $r.problemas = $r.problemas.ToArray()
  $r
}

function Get-BasesDatos([string]$objetivo = "") {
  $equipos = @(Get-ObjetivosBD $objetivo)
  if ($equipos.Count -gt 256) { throw "Demasiadas direcciones ($($equipos.Count)). El máximo es un rango /24." }
  # 1) ¿Qué puertos de bases de datos están abiertos? Todas las conexiones a la vez, con tiempo límite.
  $intentos = foreach ($h in $equipos) { foreach ($p in @($script:PUERTOS_BD.Keys)) { $c = New-Object System.Net.Sockets.TcpClient; [pscustomobject]@{ h = $h; p = [int]$p; c = $c; t = $c.ConnectAsync($h, [int]$p) } } }
  Wait-Tareas @($intentos | ForEach-Object t) 2000
  $abiertos = @($intentos | Where-Object { $_.t.Status -eq "RanToCompletion" -and $_.c.Connected })
  foreach ($x in $intentos) { try { $x.c.Close() } catch { } }
  # 2) Revisión de cada base de datos encontrada (sin contraseñas y sin leer datos)
  $nombres = @{}
  if ($tareas -and $tareas["red"] -and $tareas["red"].json) { try { foreach ($e in ($tareas["red"].json | ConvertFrom-Json).equipos) { $nombres["$($e.ip)"] = "$($e.nombre)" } } catch { } }
  $res = foreach ($a in $abiertos) {
    # Ojo: en una lista ordenada, [número] busca por posición; por eso se busca la clave recorriendo la lista
    $motor = ($script:PUERTOS_BD.GetEnumerator() | Where-Object { [int]$_.Key -eq $a.p } | Select-Object -First 1).Value
    $x = Test-ServicioBD $a.h $a.p $motor
    $x | Add-Member -NotePropertyName equipo -NotePropertyValue $(if ($a.h -eq "127.0.0.1") { "Este PC" } elseif ($nombres[$a.h]) { $nombres[$a.h] } else { "" })
    $x
  }
  [pscustomobject]@{
    hora = (Get-Date).ToString("s"); objetivo = $(if ($objetivo) { $objetivo } else { "Este PC y los equipos de tu red" })
    equipos = $equipos.Count; puertos = $script:PUERTOS_BD.Count; encontradas = @($res)
  }
}
