# «Nube en la sombra»: servicios de Internet que se usan en este PC sin que la empresa los controle
# (IA, envío de archivos, acceso remoto, túneles, mensajería…). Sin administrador mira los programas
# instalados y abiertos; con administrador también los sitios visitados (caché DNS de Windows).
# Solo guarda el NOMBRE del servicio y cuándo se vio, nunca direcciones completas ni contenidos.

$script:archivoNube = Join-Path $env:LOCALAPPDATA "Centinela\nube.json"
$script:CATEGORIAS_NUBE = [ordered]@{
  remoto = @{ nombre = "Acceso remoto"; riesgo = "alta"; consejo = "Permite controlar este PC desde fuera. Si no lo usa tu soporte técnico, puede ser un intruso o una estafa de «soporte técnico»." }
  tunel  = @{ nombre = "Túneles y VPN"; riesgo = "alta"; consejo = "Saca el tráfico por fuera de los controles de la empresa o publica servicios internos en Internet." }
  ia     = @{ nombre = "Inteligencia artificial"; riesgo = "media"; consejo = "Lo que se pega en una IA sale de la empresa. Define qué datos se pueden usar y prefiere cuentas de empresa." }
  archivos = @{ nombre = "Almacenamiento y envío de archivos"; riesgo = "media"; consejo = "Los archivos de la empresa pueden terminar en cuentas personales que nadie controla." }
  pegado = @{ nombre = "Sitios para pegar texto"; riesgo = "media"; consejo = "Se usan para compartir código o texto… y también para sacar datos." }
  chat   = @{ nombre = "Mensajería"; riesgo = "baja"; consejo = "Archivos y datos de clientes pueden salir por chats personales." }
  cripto = @{ nombre = "Criptomonedas"; riesgo = "baja"; consejo = "Billeteras y casas de cambio: confirma que no se usen equipos de la empresa." }
}
# n = nombre, c = categoría, d = dominios (web), p = procesos, i = programas instalados, x = apps de la Tienda, soloAbierto = viene con Windows
$script:CATALOGO_NUBE = @(
  @{ n = "ChatGPT"; c = "ia"; d = "chatgpt.com|openai.com|oaiusercontent.com"; p = "ChatGPT"; i = "^ChatGPT"; x = "OpenAI\.ChatGPT" }
  @{ n = "Codex de OpenAI"; c = "ia"; d = ""; p = "Codex"; i = ""; x = "OpenAI\.Codex" }
  @{ n = "Claude"; c = "ia"; d = "claude.ai|anthropic.com"; p = "claude"; i = "^Claude"; x = "AnthropicPBC\.Claude" }
  @{ n = "Gemini"; c = "ia"; d = "gemini.google.com|bard.google.com|aistudio.google.com"; p = ""; i = ""; x = "" }
  @{ n = "Microsoft Copilot"; c = "ia"; d = "copilot.microsoft.com"; p = ""; i = ""; x = "Microsoft\.Copilot$" }
  @{ n = "Perplexity"; c = "ia"; d = "perplexity.ai"; p = "Perplexity"; i = "Perplexity"; x = "" }
  @{ n = "DeepSeek"; c = "ia"; d = "deepseek.com"; p = ""; i = ""; x = "" }
  @{ n = "Grok"; c = "ia"; d = "grok.com|x.ai"; p = ""; i = ""; x = "" }
  @{ n = "Mistral"; c = "ia"; d = "chat.mistral.ai"; p = ""; i = ""; x = "" }
  @{ n = "Meta AI"; c = "ia"; d = "meta.ai"; p = ""; i = ""; x = "" }
  @{ n = "Poe"; c = "ia"; d = "poe.com"; p = ""; i = ""; x = "" }
  @{ n = "Cursor"; c = "ia"; d = "cursor.com|cursor.sh"; p = "Cursor"; i = "^Cursor"; x = "" }
  @{ n = "Dropbox"; c = "archivos"; d = "dropbox.com|dropboxusercontent.com"; p = "Dropbox"; i = "^Dropbox"; x = "" }
  @{ n = "Google Drive"; c = "archivos"; d = "drive.google.com|drive.usercontent.google.com"; p = "GoogleDriveFS"; i = "^Google Drive"; x = "" }
  @{ n = "OneDrive personal"; c = "archivos"; d = "onedrive.live.com|1drv.ms"; p = ""; i = ""; x = "" }
  @{ n = "MEGA"; c = "archivos"; d = "mega.nz|mega.io|mega.co.nz"; p = "MEGAsync"; i = "^MEGAsync"; x = "" }
  @{ n = "WeTransfer"; c = "archivos"; d = "wetransfer.com|we.tl"; p = ""; i = ""; x = "" }
  @{ n = "Box"; c = "archivos"; d = "box.com|boxcloud.com"; p = "Box|BoxSync"; i = "^Box( Drive| Sync)?$"; x = "" }
  @{ n = "pCloud"; c = "archivos"; d = "pcloud.com"; p = "pCloud"; i = "^pCloud"; x = "" }
  @{ n = "MediaFire"; c = "archivos"; d = "mediafire.com"; p = ""; i = ""; x = "" }
  @{ n = "iCloud"; c = "archivos"; d = "icloud.com"; p = "iCloudDrive|iCloudServices"; i = "^iCloud"; x = "AppleInc\.iCloud" }
  @{ n = "Sitios para enviar archivos"; c = "archivos"; d = "gofile.io|file.io|transfer.sh|sendspace.com|filemail.com|wormhole.app|swisstransfer.com"; p = ""; i = ""; x = "" }
  @{ n = "AnyDesk"; c = "remoto"; d = "anydesk.com|net.anydesk.com"; p = "AnyDesk"; i = "^AnyDesk"; x = "" }
  @{ n = "TeamViewer"; c = "remoto"; d = "teamviewer.com"; p = "TeamViewer|TeamViewer_Service"; i = "^TeamViewer"; x = "" }
  @{ n = "RustDesk"; c = "remoto"; d = "rustdesk.com"; p = "rustdesk"; i = "^RustDesk"; x = "" }
  @{ n = "Escritorio remoto de Chrome"; c = "remoto"; d = "remotedesktop.google.com"; p = "remoting_host"; i = "Chrome Remote Desktop"; x = "" }
  @{ n = "Splashtop"; c = "remoto"; d = "splashtop.com"; p = "SRService|SRManager|Splashtop"; i = "^Splashtop"; x = "" }
  @{ n = "UltraViewer"; c = "remoto"; d = "ultraviewer.net"; p = "UltraViewer.*"; i = "^UltraViewer"; x = "" }
  @{ n = "Supremo"; c = "remoto"; d = "supremocontrol.com"; p = "Supremo.*"; i = "^Supremo"; x = "" }
  @{ n = "ScreenConnect"; c = "remoto"; d = "screenconnect.com"; p = "ScreenConnect.*"; i = "ScreenConnect"; x = "" }
  @{ n = "LogMeIn"; c = "remoto"; d = "logmein.com"; p = "LogMeIn.*|LMIGuardianSvc"; i = "^LogMeIn"; x = "" }
  @{ n = "Asistencia rápida de Windows"; c = "remoto"; d = ""; p = "QuickAssist"; i = ""; x = ""; soloAbierto = $true }   # viene con Windows: solo cuenta si está abierta
  @{ n = "Parsec"; c = "remoto"; d = "parsec.app"; p = "parsecd"; i = "^Parsec"; x = "" }
  @{ n = "ngrok"; c = "tunel"; d = "ngrok.com|ngrok.io|ngrok-free.app|ngrok.app"; p = "ngrok"; i = ""; x = "" }
  @{ n = "Túnel de Cloudflare"; c = "tunel"; d = "trycloudflare.com"; p = "cloudflared"; i = "cloudflared"; x = "" }
  @{ n = "Tailscale"; c = "tunel"; d = "tailscale.com|ts.net"; p = "tailscaled|tailscale-ipn"; i = "^Tailscale"; x = "" }
  @{ n = "ZeroTier"; c = "tunel"; d = "zerotier.com"; p = "zerotier.*"; i = "^ZeroTier"; x = "" }
  @{ n = "Tor"; c = "tunel"; d = "torproject.org"; p = "tor"; i = "Tor Browser"; x = "" }
  @{ n = "NordVPN"; c = "tunel"; d = "nordvpn.com"; p = "NordVPN.*|nordvpn-service"; i = "^NordVPN"; x = "" }
  @{ n = "Proton VPN"; c = "tunel"; d = "protonvpn.com"; p = "ProtonVPN.*"; i = "Proton ?VPN"; x = "" }
  @{ n = "ExpressVPN"; c = "tunel"; d = "expressvpn.com"; p = "ExpressVPN.*"; i = "^ExpressVPN"; x = "" }
  @{ n = "Hola VPN"; c = "tunel"; d = "hola.org"; p = "hola.*"; i = "^Hola"; x = "" }
  @{ n = "Psiphon"; c = "tunel"; d = "psiphon.ca|psiphon3.com"; p = "psiphon.*"; i = "^Psiphon"; x = "" }
  @{ n = "WhatsApp"; c = "chat"; d = "web.whatsapp.com|whatsapp.net"; p = "WhatsApp|WhatsApp\.Root"; i = "^WhatsApp"; x = "WhatsAppDesktop" }
  @{ n = "Telegram"; c = "chat"; d = "telegram.org|t.me|web.telegram.org"; p = "Telegram"; i = "^Telegram"; x = "TelegramMessengerLLP" }
  @{ n = "Discord"; c = "chat"; d = "discord.com|discord.gg|discordapp.com"; p = "Discord"; i = "^Discord"; x = "" }
  @{ n = "Signal"; c = "chat"; d = "signal.org"; p = "Signal"; i = "^Signal"; x = "" }
  @{ n = "Pastebin y parecidos"; c = "pegado"; d = "pastebin.com|hastebin.com|controlc.com|justpaste.it|paste.ee|privatebin.net|rentry.co|dpaste.org"; p = ""; i = ""; x = "" }
  @{ n = "Binance"; c = "cripto"; d = "binance.com"; p = "Binance"; i = "^Binance"; x = "" }
  @{ n = "Coinbase"; c = "cripto"; d = "coinbase.com"; p = ""; i = ""; x = "" }
  @{ n = "Exodus"; c = "cripto"; d = "exodus.com"; p = "Exodus"; i = "^Exodus"; x = "" }
)

function Get-NubeSombra {
  $admin = Test-Admin
  $ahora = Get-Date
  # Lo que se puede ver sin permisos: procesos abiertos, programas instalados y apps de la Tienda
  $procesos = @(Get-Process -ErrorAction SilentlyContinue | ForEach-Object ProcessName | Sort-Object -Unique)
  $instalados = @(foreach ($k in "HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*", "HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*", "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*") { Get-ItemProperty $k -ErrorAction SilentlyContinue | ForEach-Object { "$($_.DisplayName)" } | Where-Object { $_ } })
  $tienda = @(try { Get-AppxPackage -ErrorAction Stop | ForEach-Object Name } catch { })
  # Con administrador: los dominios que Windows resolvió hace poco (sitios web visitados)
  $dominios = @(if ($admin) { Get-DnsClientCache -ErrorAction SilentlyContinue | ForEach-Object { "$($_.Entry)".ToLower() } | Sort-Object -Unique })
  $hist = @{}
  if (Test-Path $script:archivoNube) { try { foreach ($p in ([IO.File]::ReadAllText($script:archivoNube) | ConvertFrom-Json).PSObject.Properties) { $hist[$p.Name] = $p.Value } } catch { } }
  $lista = foreach ($s in $script:CATALOGO_NUBE) {
    $abierto = $s.p -and @($procesos | Where-Object { $_ -match "^($($s.p))$" }).Count -gt 0
    $instalado = ($s.i -and @($instalados | Where-Object { $_ -match $s.i }).Count -gt 0) -or ($s.x -and @($tienda | Where-Object { $_ -match $s.x }).Count -gt 0)
    $web = $false
    if ($s.d -and $dominios.Count) {
      $re = "(^|\.)(" + (($s.d -split '\|' | ForEach-Object { [regex]::Escape($_) }) -join '|') + ")$"
      $web = @($dominios | Where-Object { $_ -match $re }).Count -gt 0
    }
    $h = $hist[$s.n]
    if (-not ($abierto -or $instalado -or $web -or $h)) { continue }
    $ultimaVezActivo = $(if ($abierto -or $web) { $ahora.ToString("s") } elseif ($h) { "$($h.ultima)" } else { "" })
    $cat = $script:CATEGORIAS_NUBE[$s.c]
    $hist[$s.n] = [pscustomobject]@{ primera = $(if ($h -and $h.primera) { "$($h.primera)" } else { $ahora.ToString("s") }); ultima = $ultimaVezActivo; web = [bool]($web -or ($h -and $h.web)) }
    [pscustomobject]@{
      nombre = $s.n; categoria = $s.c; categoriaNombre = $cat.nombre; riesgo = $cat.riesgo; consejo = $cat.consejo
      abierto = [bool]$abierto; instalado = [bool]$instalado; web = [bool]($web -or ($h -and $h.web)); webAhora = [bool]$web
      primera = $hist[$s.n].primera; ultima = $ultimaVezActivo
    }
  }
  try { New-Item -ItemType Directory -Force -Path (Split-Path $script:archivoNube) | Out-Null; [IO.File]::WriteAllText($script:archivoNube, (ConvertTo-Json -InputObject $hist -Depth 3), [Text.Encoding]::UTF8) } catch { }
  [pscustomobject]@{ hora = $ahora.ToString("s"); admin = $admin; servicios = @($lista) }
}
