// Centinela.exe: abre Centinela como un programa normal, sin ventanas de PowerShell y con su icono junto al reloj.
//  - Arranca el servidor (servidor.ps1) sin ventana y lo vuelve a abrir si alguien lo cierra de golpe (queda registrado
//    en reinicios.log y el motor lo avisa con la regla CEN-051).
//  - Abre la interfaz en una ventana propia (Edge o Chrome en modo aplicación; si no hay, el navegador predeterminado).
//  - «--segundo-plano»: solo el icono, sin ventana (así arranca con Windows).
// Se compila con compilar.ps1, que usa el compilador de C# que ya trae Windows. Escrito en C# 5 por ese compilador.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.IO;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Windows.Forms;
using Microsoft.Win32;

[assembly: System.Reflection.AssemblyTitle("Centinela")]
[assembly: System.Reflection.AssemblyProduct("Centinela")]
[assembly: System.Reflection.AssemblyDescription("Centinela: vigilancia de seguridad de este equipo")]
[assembly: System.Reflection.AssemblyVersion("1.0.0.0")]
[assembly: System.Reflection.AssemblyFileVersion("1.0.0.0")]

namespace Centinela
{
    static class Programa
    {
        internal static string Raiz = AppDomain.CurrentDomain.BaseDirectory;
        internal static int Puerto = 8765;
        internal static string Datos;

        [STAThread]
        static int Main(string[] args)
        {
            bool segundoPlano = false;
            for (int i = 0; i < args.Length; i++)
            {
                if (args[i] == "--segundo-plano") segundoPlano = true;
            }
            int p;
            string ep = Environment.GetEnvironmentVariable("PORT");
            if (!string.IsNullOrEmpty(ep) && int.TryParse(ep, out p) && p > 0 && p < 65536) Puerto = p;
            string la = Environment.GetEnvironmentVariable("LOCALAPPDATA");
            if (string.IsNullOrEmpty(la)) la = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            Datos = Path.Combine(la, "Centinela");
            try { Directory.CreateDirectory(Datos); } catch { }

            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);

            if (!File.Exists(Path.Combine(Raiz, "servidor.ps1")))
            {
                Aviso.Error("No se encontró servidor.ps1 junto a Centinela.exe.\n\nCentinela.exe tiene que estar dentro de la carpeta de Centinela.");
                return 2;
            }

            // Un solo icono de Centinela por usuario y puerto
            string nombre = "Local\\Centinela.Lanzador." + Puerto;
            Mutex unico = null;
            bool primero = false;
            try { unico = new Mutex(true, nombre, out primero); } catch (UnauthorizedAccessException) { primero = false; }

            if (!primero)
            {
                Servidor.Estado e = Servidor.Preguntar(2500);
                if (EsAdmin() && e.Vivo && !e.Admin)
                {
                    // Se abrió como administrador y el Centinela que ya funciona no lo es: se cambia, si se puede
                    if (e.Protegido) { Aviso.Info(Textos.ProtegidoAdmin); Ventana.Abrir("ajustes"); return 0; }
                    if (Servidor.Apagar() != 200) { Aviso.Error("No se pudo cerrar el Centinela que ya estaba abierto para volver a abrirlo como administrador."); return 1; }
                    bool tengo = false;
                    try
                    {
                        if (unico == null) unico = new Mutex(false, nombre);
                        tengo = unico.WaitOne(20000);
                    }
                    catch (AbandonedMutexException) { tengo = true; }
                    catch { tengo = false; }
                    if (!tengo) return 1;
                }
                else
                {
                    if (!segundoPlano && !SenalAbrir() && (e.Vivo || e.Ocupado)) Ventana.Abrir(null);
                    return 0;
                }
            }

            try { Application.Run(new Bandeja(segundoPlano)); }
            finally { try { unico.ReleaseMutex(); } catch { } }
            return 0;
        }

        internal static bool EsAdmin()
        {
            try { return new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator); }
            catch { return false; }
        }

        internal static string NombreEvento { get { return "Local\\Centinela.Abrir." + Puerto; } }

        // Le pide al icono que ya está abierto que muestre la ventana
        static bool SenalAbrir()
        {
            try
            {
                using (EventWaitHandle ev = EventWaitHandle.OpenExisting(NombreEvento))
                {
                    Nativo.AllowSetForegroundWindow(-1);
                    ev.Set();
                    return true;
                }
            }
            catch { return false; }
        }
    }

    static class Textos
    {
        internal const string ProtegidoAdmin = "Centinela ya está abierto sin permisos de administrador y tiene contraseña.\n\n" +
            "Para usarlo como administrador: entra en Ajustes, pulsa «Cerrar Centinela» y vuelve a abrir Centinela.exe como administrador.";
        internal const string Protegido = "Centinela tiene contraseña, así que solo un administrador de Centinela puede cerrarlo.\n\n" +
            "Se abrirá Ajustes: entra con tu usuario y pulsa «Cerrar Centinela».";
    }

    // ---------- Conversación con el servidor (http://localhost:puerto) ----------
    static class Servidor
    {
        internal class Estado
        {
            public bool Vivo, Ocupado, OtraApp, Admin, Protegido;
            public int Pid;
        }

        static string Url(string ruta) { return "http://localhost:" + Programa.Puerto + "/" + ruta; }

        internal static Estado Preguntar(int espera)
        {
            Estado e = new Estado();
            try
            {
                HttpWebRequest req = (HttpWebRequest)WebRequest.Create(Url("api/ping"));
                req.Proxy = null; req.Timeout = espera; req.ReadWriteTimeout = espera; req.KeepAlive = false;
                using (HttpWebResponse r = (HttpWebResponse)req.GetResponse())
                using (StreamReader sr = new StreamReader(r.GetResponseStream(), Encoding.UTF8))
                {
                    string t = sr.ReadToEnd();
                    bool esCentinela = Regex.IsMatch(t, "\"app\"\\s*:\\s*\"centinela\"") || Regex.IsMatch(t, "^\\s*\\{\\s*\"ok\"\\s*:\\s*true\\s*\\}\\s*$");
                    if (!esCentinela) { e.OtraApp = true; return e; }
                    e.Vivo = true;
                    e.Admin = Regex.IsMatch(t, "\"admin\"\\s*:\\s*true");
                    e.Protegido = Regex.IsMatch(t, "\"protegido\"\\s*:\\s*true");
                    Match m = Regex.Match(t, "\"pid\"\\s*:\\s*(\\d+)");
                    if (m.Success) e.Pid = int.Parse(m.Groups[1].Value);
                }
            }
            catch (WebException ex)
            {
                // Sin respuesta a tiempo = el servidor vive pero está ocupado. Error de conexión o respuesta de Windows = no hay servidor.
                if (ex.Status == WebExceptionStatus.Timeout) e.Ocupado = true;
            }
            catch { }
            return e;
        }

        // 200 = se cerró; 401 = Centinela tiene contraseña; otro = no se pudo
        internal static int Apagar()
        {
            try
            {
                string token = File.ReadAllText(Path.Combine(Programa.Datos, "lanzador.token")).Trim();
                HttpWebRequest req = (HttpWebRequest)WebRequest.Create(Url("api/apagar"));
                req.Method = "POST"; req.Proxy = null; req.Timeout = 8000; req.KeepAlive = false; req.ContentLength = 0;
                req.Headers["X-Lanzador"] = token;
                req.Headers["X-Centinela"] = "1";
                using (HttpWebResponse r = (HttpWebResponse)req.GetResponse()) return (int)r.StatusCode;
            }
            catch (WebException ex)
            {
                HttpWebResponse r = ex.Response as HttpWebResponse;
                return r != null ? (int)r.StatusCode : 0;
            }
            catch { return 0; }
        }

        internal static string PowerShell()
        {
            string win = Environment.GetEnvironmentVariable("SystemRoot") ?? "C:\\Windows";
            string sistema = (!Environment.Is64BitProcess && Environment.Is64BitOperatingSystem) ? "Sysnative" : "System32";
            return Path.Combine(win, sistema, "WindowsPowerShell\\v1.0\\powershell.exe");
        }
    }

    // ---------- La ventana de Centinela ----------
    static class Ventana
    {
        internal static void Abrir(string pantalla)
        {
            if (pantalla == null)
            {
                IntPtr h = Buscar();
                if (h != IntPtr.Zero)
                {
                    if (Nativo.IsIconic(h)) Nativo.ShowWindow(h, 9);
                    Nativo.SetForegroundWindow(h);
                    return;
                }
            }
            string url = "http://localhost:" + Programa.Puerto + "/?fuente=real" + (pantalla != null ? "#" + pantalla : "");
            string nav = Navegador();
            if (nav != null)
            {
                Size t = Tamano();
                try
                {
                    ProcessStartInfo psi = new ProcessStartInfo(nav, "--app=\"" + url + "\" --window-size=" + t.Width + "," + t.Height);
                    psi.UseShellExecute = false;
                    Process.Start(psi);
                    return;
                }
                catch { }
            }
            try { Process.Start(url); } catch { }
        }

        // Una ventana de Centinela ya abierta (Edge y Chrome en modo aplicación muestran solo el título de la página)
        static IntPtr Buscar()
        {
            IntPtr encontrada = IntPtr.Zero;
            Nativo.EnumWindows(delegate (IntPtr h, IntPtr l)
            {
                if (!Nativo.IsWindowVisible(h)) return true;
                StringBuilder c = new StringBuilder(64), t = new StringBuilder(256);
                Nativo.GetClassName(h, c, c.Capacity);
                if (c.ToString() != "Chrome_WidgetWin_1") return true;
                Nativo.GetWindowText(h, t, t.Capacity);
                string s = t.ToString();
                if (s.StartsWith("Centinela") && !s.Contains("Edge") && !s.Contains("Chrome")) { encontrada = h; return false; }
                return true;
            }, IntPtr.Zero);
            return encontrada;
        }

        static string Navegador()
        {
            foreach (string exe in new string[] { "msedge.exe", "chrome.exe" })
            {
                foreach (RegistryKey raiz in new RegistryKey[] { Registry.CurrentUser, Registry.LocalMachine })
                {
                    try
                    {
                        using (RegistryKey k = raiz.OpenSubKey("SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\" + exe))
                        {
                            string v = k != null ? k.GetValue("") as string : null;
                            if (!string.IsNullOrEmpty(v)) { v = v.Trim('"'); if (File.Exists(v)) return v; }
                        }
                    }
                    catch { }
                }
                foreach (string pf in new string[] { Environment.GetEnvironmentVariable("ProgramFiles(x86)"), Environment.GetEnvironmentVariable("ProgramFiles") })
                {
                    if (string.IsNullOrEmpty(pf)) continue;
                    string v = exe == "msedge.exe" ? Path.Combine(pf, "Microsoft\\Edge\\Application\\msedge.exe") : Path.Combine(pf, "Google\\Chrome\\Application\\chrome.exe");
                    if (File.Exists(v)) return v;
                }
            }
            return null;
        }

        // Tamaño de la ventana en píxeles lógicos, sin pasarse de la pantalla
        static Size Tamano()
        {
            Rectangle wa = Screen.PrimaryScreen.WorkingArea;
            float escala = 1f;
            try { using (Graphics g = Graphics.FromHwnd(IntPtr.Zero)) escala = g.DpiX / 96f; } catch { }
            int w = (int)Math.Min(1440, wa.Width / escala - 60), h = (int)Math.Min(940, wa.Height / escala - 40);
            return new Size(Math.Max(900, w), Math.Max(600, h));
        }
    }

    // ---------- El icono junto al reloj y la vigilancia del servidor ----------
    class Bandeja : ApplicationContext
    {
        readonly bool segundoPlano;
        readonly NotifyIcon icono;
        readonly Icon icVivo, icParado;
        readonly SynchronizationContext ui;
        readonly AutoResetEvent despertar = new AutoResetEvent(false);
        readonly List<DateTime> reinicios = new List<DateTime>();
        readonly object candado = new object();
        EventWaitHandle abrirEv;
        StreamWriter registro;
        long escrito;

        volatile bool salir, terminandoSesion, pedirArranque, abrirAlArrancar;
        Process proceso;          // el servidor, si lo abrió este icono
        bool adoptado;            // el servidor ya estaba abierto: se vigila preguntándole
        DateTime desde;           // desde cuándo se vigila esta vuelta del servidor (para reconocer un cierre ordenado)
        int fallos;
        bool cerrado;

        internal Bandeja(bool segundoPlano)
        {
            this.segundoPlano = segundoPlano;
            SynchronizationContext.SetSynchronizationContext(new WindowsFormsSynchronizationContext());
            ui = SynchronizationContext.Current;

            int t = SystemInformation.SmallIconSize.Width;
            icVivo = Dibujo.Icono(t, false);
            icParado = Dibujo.Icono(t, true);

            ContextMenuStrip menu = new ContextMenuStrip();
            ToolStripItem abrir = menu.Items.Add("Abrir Centinela", null, delegate { Abrir(null); });
            abrir.Font = new Font(abrir.Font, FontStyle.Bold);
            menu.Items.Add("Ajustes de Centinela", null, delegate { Abrir("ajustes"); });
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add("Cerrar Centinela", null, delegate { Cerrar(); });

            icono = new NotifyIcon();
            icono.Icon = icParado;
            icono.Text = "Centinela · arrancando…";
            icono.ContextMenuStrip = menu;
            icono.MouseClick += delegate (object s, MouseEventArgs e) { if (e.Button == MouseButtons.Left) Abrir(null); };
            icono.Visible = true;

            SystemEvents.SessionEnding += delegate { terminandoSesion = true; };

            // Otro Centinela.exe (por ejemplo, doble clic de nuevo) pide mostrar la ventana
            try
            {
                abrirEv = new EventWaitHandle(false, EventResetMode.AutoReset, Programa.NombreEvento);
                ThreadPool.RegisterWaitForSingleObject(abrirEv, delegate { ui.Post(delegate { Abrir(null); }, null); }, null, -1, false);
            }
            catch { }

            abrirAlArrancar = !segundoPlano;
            Thread vigia = new Thread(Vigilar);
            vigia.IsBackground = true;
            vigia.Start();
        }

        // ----- Acciones del menú (hilo de la interfaz) -----
        void Abrir(string pantalla)
        {
            if (proceso != null || adoptado) { Ventana.Abrir(pantalla); return; }
            abrirAlArrancar = true; pedirArranque = true; despertar.Set();   // está detenido: se arranca y luego se abre
        }

        void Cerrar()
        {
            Servidor.Estado e = Servidor.Preguntar(2500);
            if (!e.Vivo && !e.Ocupado) { Salir(); return; }
            if (e.Protegido) { Aviso.Info(Textos.Protegido); Ventana.Abrir("ajustes"); return; }
            if (!Aviso.Pregunta("¿Cerrar Centinela?\n\nEl motor dejará de vigilar este equipo hasta que vuelvas a abrirlo. Quedará registrado.")) return;
            int r = Servidor.Apagar();
            if (r == 200) { Thread.Sleep(800); Salir(); }
            else if (r == 401) { Aviso.Info(Textos.Protegido); Ventana.Abrir("ajustes"); }
            else Aviso.Error("No se pudo cerrar Centinela (respuesta " + r + ").");
        }

        void Salir()
        {
            if (cerrado) return;
            cerrado = true; salir = true; despertar.Set();
            icono.Visible = false;
            icono.Dispose();
            lock (candado) { if (registro != null) { try { registro.Dispose(); } catch { } registro = null; } }
            ExitThread();
        }

        void Mostrar(string texto, bool vivo)
        {
            ui.Post(delegate
            {
                if (salir) return;
                icono.Text = texto.Length > 63 ? texto.Substring(0, 63) : texto;
                icono.Icon = vivo ? icVivo : icParado;
            }, null);
        }

        void Globo(string texto, bool error)
        {
            ui.Post(delegate { if (!salir) icono.ShowBalloonTip(8000, "Centinela", texto, error ? ToolTipIcon.Warning : ToolTipIcon.Info); }, null);
        }

        // ----- Vigilancia (hilo propio) -----
        void Vigilar()
        {
            bool primera = true;
            while (!salir)
            {
                if (proceso == null && !adoptado && (primera || pedirArranque))
                {
                    primera = false; pedirArranque = false;
                    if (Asegurar() && abrirAlArrancar) { abrirAlArrancar = false; ui.Post(delegate { Ventana.Abrir(null); }, null); }
                    continue;
                }
                if (proceso != null)
                {
                    Process p = proceso;
                    if (p.WaitForExit(1000))
                    {
                        int codigo = -1;
                        try { codigo = p.ExitCode; } catch { }
                        proceso = null;
                        AlCaer(codigo);
                    }
                }
                else if (adoptado)
                {
                    despertar.WaitOne(3000);
                    if (salir) break;
                    Servidor.Estado e = Servidor.Preguntar(2500);
                    if (e.Vivo) { fallos = 0; Mostrar(TextoVivo(e.Admin), true); }
                    else if (!e.Ocupado && ++fallos >= 2) { adoptado = false; fallos = 0; AlCaer(null); }
                }
                else despertar.WaitOne(1000);
            }
        }

        static string TextoVivo(bool admin) { return admin ? "Centinela · vigilando (administrador)" : "Centinela · vigilando este equipo"; }

        // Deja el servidor funcionando: usa el que ya está abierto o abre uno nuevo
        bool Asegurar()
        {
            Mostrar("Centinela · arrancando…", false);
            Servidor.Estado e = Servidor.Preguntar(2500);
            if (e.Vivo && Programa.EsAdmin() && !e.Admin)
            {
                // Este icono es administrador y el servidor no: se reabre con permisos, salvo que tenga contraseña
                if (e.Protegido) ui.Post(delegate { Aviso.Info(Textos.ProtegidoAdmin); }, null);
                else if (Servidor.Apagar() == 200 && EsperarQueSeCierre()) return Arrancar();
            }
            if (e.Vivo || e.Ocupado)
            {
                adoptado = true; fallos = 0; desde = DateTime.UtcNow;
                Mostrar(e.Vivo ? TextoVivo(e.Admin) : "Centinela · ocupado", true);
                return true;
            }
            if (e.OtraApp)
            {
                Mostrar("Centinela · detenido", false);
                Globo("Otro programa está usando el puerto " + Programa.Puerto + ". Ciérralo y vuelve a abrir Centinela.", true);
                return false;
            }
            return Arrancar();
        }

        bool EsperarQueSeCierre()
        {
            for (int i = 0; i < 40; i++)
            {
                Thread.Sleep(500);
                Servidor.Estado e = Servidor.Preguntar(1500);
                if (!e.Vivo && !e.Ocupado) return true;
            }
            return false;
        }

        bool Arrancar()
        {
            Process p = new Process();
            ProcessStartInfo psi = p.StartInfo;
            psi.FileName = Servidor.PowerShell();
            psi.Arguments = "-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"" + Path.Combine(Programa.Raiz, "servidor.ps1") + "\"";
            psi.WorkingDirectory = Programa.Raiz;
            psi.UseShellExecute = false;
            psi.CreateNoWindow = true;
            psi.RedirectStandardOutput = true;
            psi.RedirectStandardError = true;
            Encoding oem = Encoding.Default;
            try { oem = Encoding.GetEncoding((int)Nativo.GetOEMCP()); } catch { }
            psi.StandardOutputEncoding = oem;
            psi.StandardErrorEncoding = oem;
            p.OutputDataReceived += delegate (object s, DataReceivedEventArgs a) { Anotar(a.Data); };
            p.ErrorDataReceived += delegate (object s, DataReceivedEventArgs a) { Anotar(a.Data); };
            AbrirRegistro();
            try { p.Start(); }
            catch (Exception ex)
            {
                Mostrar("Centinela · detenido", false);
                Globo("No se pudo abrir el servidor de Centinela: " + ex.Message, true);
                return false;
            }
            p.BeginOutputReadLine();
            p.BeginErrorReadLine();
            proceso = p; desde = DateTime.UtcNow;

            // Espera a que conteste (la primera vez PowerShell tarda unos segundos)
            for (int i = 0; i < 150 && !salir; i++)
            {
                if (p.HasExited) return false;   // el bucle de vigilancia ve el cierre y decide
                Servidor.Estado e = Servidor.Preguntar(1500);
                if (e.Vivo) { Mostrar(TextoVivo(e.Admin), true); return true; }
                Thread.Sleep(400);
            }
            return false;
        }

        // El servidor se cerró: ¿lo cerraron desde Centinela o de golpe?
        void AlCaer(int? codigo)
        {
            if (salir || terminandoSesion) return;
            Thread.Sleep(1500);                       // por si Windows está cerrando la sesión
            if (salir || terminandoSesion) return;
            Mostrar("Centinela · detenido", false);
            if (CierreOrdenado()) { ui.Post(delegate { Salir(); }, null); return; }
            if (codigo == 3)
            {
                Globo("Otro programa está usando el puerto " + Programa.Puerto + ". Centinela no pudo abrirse.", true);
                return;
            }
            Registrar(codigo);
            DateTime ahora = DateTime.UtcNow;
            reinicios.RemoveAll(delegate (DateTime d) { return (ahora - d).TotalMinutes > 10; });
            if (reinicios.Count >= 5)
            {
                Globo("Centinela se cerró varias veces seguidas y no se volverá a abrir solo. Ábrelo desde este icono; si sigue pasando, mira servidor.log en " + Programa.Datos + ".", true);
                return;
            }
            reinicios.Add(ahora);
            Globo("Centinela se cerró de golpe y volvió a abrirse. Quedó registrado en Ajustes.", true);
            pedirArranque = true;
        }

        bool CierreOrdenado()
        {
            try
            {
                string f = Path.Combine(Programa.Datos, "apagado.json");
                return File.Exists(f) && File.GetLastWriteTimeUtc(f) >= desde.AddSeconds(-5);
            }
            catch { return false; }
        }

        // Una línea por cierre de golpe: el motor la lee al arrancar (tipo «reiniciado», regla CEN-051)
        static void Registrar(int? codigo)
        {
            try
            {
                File.AppendAllText(Path.Combine(Programa.Datos, "reinicios.log"),
                    DateTime.Now.ToString("s") + "|" + (codigo.HasValue ? codigo.Value.ToString() : "?") + "\r\n", new UTF8Encoding(false));
            }
            catch { }
        }

        // Lo que escribe el servidor queda en servidor.log (solo la última vez que se abrió, hasta 1 MB)
        void AbrirRegistro()
        {
            lock (candado)
            {
                try
                {
                    if (registro != null) registro.Dispose();
                    FileStream fs = new FileStream(Path.Combine(Programa.Datos, "servidor.log"), FileMode.Create, FileAccess.Write, FileShare.ReadWrite);
                    registro = new StreamWriter(fs, new UTF8Encoding(false));
                    registro.AutoFlush = true;
                    escrito = 0;
                    registro.WriteLine(DateTime.Now.ToString("s") + "  Centinela.exe abre el servidor" + (Programa.EsAdmin() ? " (administrador)" : ""));
                }
                catch { registro = null; }
            }
        }

        void Anotar(string linea)
        {
            if (linea == null) return;
            lock (candado)
            {
                if (registro == null || escrito > 1024 * 1024) return;
                try { registro.WriteLine(DateTime.Now.ToString("HH:mm:ss") + "  " + linea); escrito += linea.Length + 12; } catch { }
            }
        }
    }

    // ---------- Mensajes ----------
    static class Aviso
    {
        static DialogResult Mostrar(string texto, MessageBoxButtons b, MessageBoxIcon i)
        {
            using (Form dueno = new Form())
            {
                dueno.TopMost = true; dueno.ShowInTaskbar = false; dueno.StartPosition = FormStartPosition.Manual;
                dueno.Location = new Point(-2000, -2000); dueno.Size = new Size(1, 1);
                dueno.Show(); dueno.Activate();
                return MessageBox.Show(dueno, texto, "Centinela", b, i);
            }
        }
        internal static void Info(string t) { Mostrar(t, MessageBoxButtons.OK, MessageBoxIcon.Information); }
        internal static void Error(string t) { Mostrar(t, MessageBoxButtons.OK, MessageBoxIcon.Warning); }
        internal static bool Pregunta(string t) { return Mostrar(t, MessageBoxButtons.YesNo, MessageBoxIcon.Question) == DialogResult.Yes; }
    }

    // ---------- El icono: escudo azul con el punto del centinela (el mismo de la interfaz) ----------
    static class Dibujo
    {
        static readonly Color Fondo = Color.FromArgb(0x17, 0x17, 0x19);
        static readonly Color Azul = Color.FromArgb(0x4a, 0x8a, 0xd6);
        static readonly Color Gris = Color.FromArgb(0x6e, 0x73, 0x7c);

        internal static Bitmap Pintar(int t, bool apagado)
        {
            Bitmap bmp = new Bitmap(t, t, PixelFormat.Format32bppArgb);
            using (Graphics g = Graphics.FromImage(bmp))
            {
                g.SmoothingMode = SmoothingMode.AntiAlias;
                g.PixelOffsetMode = PixelOffsetMode.HighQuality;
                g.Clear(Color.Transparent);
                float s = t / 32f;
                using (GraphicsPath f = Redondeado(t, 7 * s))
                using (SolidBrush b = new SolidBrush(Fondo)) g.FillPath(b, f);
                Color c = apagado ? Gris : Azul;
                using (GraphicsPath e = Escudo(s))
                {
                    if (t >= 32) using (SolidBrush r = new SolidBrush(Color.FromArgb(40, c))) g.FillPath(r, e);
                    using (Pen pen = new Pen(c, Math.Max(1f, 2f * s)))
                    {
                        pen.LineJoin = LineJoin.Round;
                        g.DrawPath(pen, e);
                    }
                }
                float rd = 2.6f * s;
                using (SolidBrush b = new SolidBrush(apagado ? Color.FromArgb(0x9a, 0xa0, 0xa8) : Color.White))
                    g.FillEllipse(b, 16 * s - rd, 15 * s - rd, 2 * rd, 2 * rd);
            }
            return bmp;
        }

        static GraphicsPath Redondeado(float t, float r)
        {
            GraphicsPath p = new GraphicsPath();
            float d = 2 * r;
            p.AddArc(0, 0, d, d, 180, 90);
            p.AddArc(t - d, 0, d, d, 270, 90);
            p.AddArc(t - d, t - d, d, d, 0, 90);
            p.AddArc(0, t - d, d, d, 90, 90);
            p.CloseFigure();
            return p;
        }

        // M16 5 l9 3.6 v7 c0 6 -3.9 10 -9 12.4 C10.9 25.6 7 21.6 7 15.6 v-7 z (en una cuadrícula de 32)
        static GraphicsPath Escudo(float s)
        {
            GraphicsPath p = new GraphicsPath();
            p.AddLine(16 * s, 5 * s, 25 * s, 8.6f * s);
            p.AddLine(25 * s, 8.6f * s, 25 * s, 15.6f * s);
            p.AddBezier(25 * s, 15.6f * s, 25 * s, 21.6f * s, 21.1f * s, 25.6f * s, 16 * s, 28 * s);
            p.AddBezier(16 * s, 28 * s, 10.9f * s, 25.6f * s, 7 * s, 21.6f * s, 7 * s, 15.6f * s);
            p.AddLine(7 * s, 15.6f * s, 7 * s, 8.6f * s);
            p.CloseFigure();
            return p;
        }

        internal static Icon Icono(int t, bool apagado)
        {
            using (Bitmap b = Pintar(t, apagado)) return Icon.FromHandle(b.GetHicon());
        }
    }

    static class Nativo
    {
        internal delegate bool EnumWindowsProc(IntPtr h, IntPtr l);
        [DllImport("user32.dll")] internal static extern bool EnumWindows(EnumWindowsProc cb, IntPtr l);
        [DllImport("user32.dll", CharSet = CharSet.Unicode)] internal static extern int GetWindowText(IntPtr h, StringBuilder s, int n);
        [DllImport("user32.dll", CharSet = CharSet.Unicode)] internal static extern int GetClassName(IntPtr h, StringBuilder s, int n);
        [DllImport("user32.dll")] internal static extern bool IsWindowVisible(IntPtr h);
        [DllImport("user32.dll")] internal static extern bool IsIconic(IntPtr h);
        [DllImport("user32.dll")] internal static extern bool ShowWindow(IntPtr h, int cmd);
        [DllImport("user32.dll")] internal static extern bool SetForegroundWindow(IntPtr h);
        [DllImport("user32.dll")] internal static extern bool AllowSetForegroundWindow(int pid);
        [DllImport("kernel32.dll")] internal static extern uint GetOEMCP();
    }
}
