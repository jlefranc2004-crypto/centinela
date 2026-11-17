# Compila Centinela.exe con el compilador de C# que trae Windows (no hace falta instalar nada).
# Uso:  powershell -ExecutionPolicy Bypass -File lanzador\compilar.ps1
# Si hay un certificado de firma de código en Cert:\CurrentUser\My, el programa se firma (Windows y Smart App Control
# solo dejan abrir programas firmados por una entidad de confianza).
$ErrorActionPreference = "Stop"
Add-Type -AssemblyName System.Drawing
$aqui = $PSScriptRoot
$destino = Join-Path (Split-Path $aqui -Parent) "Centinela.exe"
$csc = Join-Path $env:WINDIR "Microsoft.NET\Framework64\v4.0.30319\csc.exe"
if (-not (Test-Path $csc)) { $csc = Join-Path $env:WINDIR "Microsoft.NET\Framework\v4.0.30319\csc.exe" }
if (-not (Test-Path $csc)) { throw "No se encontró el compilador de C# de .NET Framework 4." }

# ---------- 1) El icono: el mismo escudo de la interfaz, en varios tamaños ----------
function New-Imagen([int]$t) {
  $bmp = New-Object Drawing.Bitmap $t, $t, ([Drawing.Imaging.PixelFormat]::Format32bppArgb)
  $g = [Drawing.Graphics]::FromImage($bmp)
  $g.SmoothingMode = "AntiAlias"; $g.PixelOffsetMode = "HighQuality"; $g.Clear([Drawing.Color]::Transparent)
  $s = $t / 32.0; $r = 7 * $s; $d = 2 * $r
  $f = New-Object Drawing.Drawing2D.GraphicsPath
  $f.AddArc(0, 0, $d, $d, 180, 90); $f.AddArc($t - $d, 0, $d, $d, 270, 90); $f.AddArc($t - $d, $t - $d, $d, $d, 0, 90); $f.AddArc(0, $t - $d, $d, $d, 90, 90); $f.CloseFigure()
  $g.FillPath((New-Object Drawing.SolidBrush ([Drawing.Color]::FromArgb(0x17, 0x17, 0x19))), $f)
  $e = New-Object Drawing.Drawing2D.GraphicsPath
  $e.AddLine(16 * $s, 5 * $s, 25 * $s, 8.6 * $s); $e.AddLine(25 * $s, 8.6 * $s, 25 * $s, 15.6 * $s)
  $e.AddBezier(25 * $s, 15.6 * $s, 25 * $s, 21.6 * $s, 21.1 * $s, 25.6 * $s, 16 * $s, 28 * $s)
  $e.AddBezier(16 * $s, 28 * $s, 10.9 * $s, 25.6 * $s, 7 * $s, 21.6 * $s, 7 * $s, 15.6 * $s)
  $e.AddLine(7 * $s, 15.6 * $s, 7 * $s, 8.6 * $s); $e.CloseFigure()
  $azul = [Drawing.Color]::FromArgb(0x4a, 0x8a, 0xd6)
  if ($t -ge 32) { $g.FillPath((New-Object Drawing.SolidBrush ([Drawing.Color]::FromArgb(40, $azul))), $e) }
  $pen = New-Object Drawing.Pen $azul, ([Math]::Max(1.0, 2 * $s)); $pen.LineJoin = "Round"
  $g.DrawPath($pen, $e)
  $rd = 2.6 * $s
  $g.FillEllipse([Drawing.Brushes]::White, 16 * $s - $rd, 15 * $s - $rd, 2 * $rd, 2 * $rd)
  $g.Dispose(); $bmp
}
function ConvertTo-Dib([Drawing.Bitmap]$b) {
  $t = $b.Width; $fila = [int][Math]::Floor(($t + 31) / 32) * 4
  $datos = $b.LockBits((New-Object Drawing.Rectangle 0, 0, $t, $t), "ReadOnly", "Format32bppArgb")
  $px = New-Object byte[] ($datos.Stride * $t); [Runtime.InteropServices.Marshal]::Copy($datos.Scan0, $px, 0, $px.Length)
  $paso = $datos.Stride; $b.UnlockBits($datos)
  $ms = New-Object IO.MemoryStream; $w = New-Object IO.BinaryWriter $ms
  $w.Write([int]40); $w.Write([int]$t); $w.Write([int]($t * 2)); $w.Write([int16]1); $w.Write([int16]32)
  $w.Write([int]0); $w.Write([int]($t * $t * 4 + $fila * $t)); $w.Write([int]0); $w.Write([int]0); $w.Write([int]0); $w.Write([int]0)
  for ($y = $t - 1; $y -ge 0; $y--) { $w.Write($px, $y * $paso, $t * 4) }
  for ($y = $t - 1; $y -ge 0; $y--) {
    $m = New-Object byte[] $fila
    for ($x = 0; $x -lt $t; $x++) { if ($px[$y * $paso + $x * 4 + 3] -eq 0) { $m[[int][Math]::Floor($x / 8)] = $m[[int][Math]::Floor($x / 8)] -bor (0x80 -shr ($x % 8)) } }
    $w.Write($m)
  }
  $w.Flush(); $ms.ToArray()
}
$ico = Join-Path $aqui "centinela.ico"
$tamanos = 16, 20, 24, 32, 40, 48, 64, 256
$imagenes = foreach ($t in $tamanos) {
  $b = New-Imagen $t
  if ($t -eq 256) { $ms = New-Object IO.MemoryStream; $b.Save($ms, [Drawing.Imaging.ImageFormat]::Png); , $ms.ToArray() } else { , (ConvertTo-Dib $b) }
  $b.Dispose()
}
$fs = [IO.File]::Create($ico); $w = New-Object IO.BinaryWriter $fs
$w.Write([int16]0); $w.Write([int16]1); $w.Write([int16]$tamanos.Count)
$pos = 6 + 16 * $tamanos.Count
for ($i = 0; $i -lt $tamanos.Count; $i++) {
  $t = $tamanos[$i]; $lado = $(if ($t -ge 256) { 0 } else { $t })
  $w.Write([byte]$lado); $w.Write([byte]$lado); $w.Write([byte]0); $w.Write([byte]0); $w.Write([int16]1); $w.Write([int16]32)
  $w.Write([int]$imagenes[$i].Length); $w.Write([int]$pos); $pos += $imagenes[$i].Length
}
foreach ($d in $imagenes) { $w.Write([byte[]]$d) }
$w.Close()
# Vista previa en PNG (para revisar el dibujo)
$p = New-Imagen 256; $p.Save((Join-Path $aqui "centinela.png"), [Drawing.Imaging.ImageFormat]::Png); $p.Dispose()

# ---------- 2) El programa con su icono ----------
& $csc /nologo /codepage:65001 /target:winexe /platform:anycpu /optimize+ "/win32manifest:$(Join-Path $aqui 'Centinela.manifest')" "/win32icon:$ico" `
  "/out:$destino" /reference:System.Windows.Forms.dll /reference:System.Drawing.dll (Join-Path $aqui "Centinela.cs")
if ($LASTEXITCODE) { throw "Falló la compilación." }

# ---------- 3) Firma (si hay certificado de firma de código) ----------
# Solo certificados RSA: Smart App Control todavía no acepta firmas con curvas elípticas (ECC)
$cert = @(Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert -ErrorAction SilentlyContinue |
  Where-Object { $_.NotAfter -gt (Get-Date) -and $_.PublicKey.Oid.FriendlyName -eq "RSA" } | Sort-Object NotAfter -Descending)[0]
if ($cert) {
  $r = Set-AuthenticodeSignature -FilePath $destino -Certificate $cert -HashAlgorithm SHA256 -TimestampServer "http://timestamp.digicert.com"
  Write-Host "Firmado con «$($cert.Subject)»: $($r.Status)"
} else {
  Write-Host "Sin firmar: no hay certificado de firma de código. En equipos con Smart App Control, Windows no lo dejará abrir hasta firmarlo."
}
Write-Host "Listo: $destino"
