using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net.NetworkInformation;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading.Tasks;

namespace SingBoxEveryProxy
{
    internal static class WireGuardConnection
    {
        internal static Process StartCore(string exe, string action, string json)
        {
            if (!File.Exists(exe)) throw new FileNotFoundException("Установите ядро sing-box из комплекта приложения.");
            var info = new ProcessStartInfo {
                FileName = exe, Arguments = action + " --disable-color -c stdin",
                WorkingDirectory = Path.GetDirectoryName(exe),
                UseShellExecute = false, CreateNoWindow = true,
                RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true
            };
            var process = Process.Start(info);
            try
            {
                process.BeginErrorReadLine();
                process.BeginOutputReadLine();
                var bytes = Encoding.UTF8.GetBytes(json);
                try
                {
                    using (var stream = process.StandardInput.BaseStream)
                        stream.Write(bytes, 0, bytes.Length);
                }
                finally { Array.Clear(bytes, 0, bytes.Length); }
                return process;
            }
            catch
            {
                StopProcess(process);
                process.Dispose();
                throw new IOException("Ядро не смогло принять профиль WireGuard.");
            }
        }

        internal static void Validate(string exe, string json)
        {
            using (var process = StartCore(exe, "check", json))
            {
                if (!process.WaitForExit(10000))
                {
                    StopProcess(process);
                    throw new TimeoutException("Истекло время проверки WireGuard.");
                }
                if (process.ExitCode != 0)
                    throw new InvalidDataException("Проверка sing-box не прошла. Проверьте формат .conf и версию ядра.");
            }
        }

        internal static void Import(string path)
        {
            if (!string.Equals(Path.GetExtension(path), ".conf", StringComparison.OrdinalIgnoreCase) ||
                new FileInfo(path).Length > 65536)
                throw new InvalidDataException("Выберите файл .conf до 64 КБ.");
            string text = File.ReadAllText(path);
            var profile = WireGuardProfile.Parse(text);
            Validate(ConfigManager.ResolveCoreExePath(), profile.BuildConfig());
            WireGuardStore.Save(text, WireGuardStore.FilePath);
        }

        private static bool AdapterUp()
        {
            return NetworkInterface.GetAllNetworkInterfaces().Any(n =>
                n.OperationalStatus == OperationalStatus.Up && string.Equals(n.Name,
                    WireGuardProfile.InterfaceName, StringComparison.OrdinalIgnoreCase));
        }

        private static void StopProcess(Process process)
        {
            try
            {
                if (process.HasExited) return;
                process.Kill();
                if (!process.WaitForExit(5000)) throw new TimeoutException("Ядро VPN не завершило работу.");
            }
            catch (InvalidOperationException) { if (!process.HasExited) throw; }
        }

        // После закрытия окна приложение может управлять только ранее запущенным им процессом.
        private static Process OwnedProcess(AppSettings settings)
        {
            if (settings.WireGuardPid <= 0) return null;
            Process process;
            try { process = Process.GetProcessById(settings.WireGuardPid); }
            catch (ArgumentException) { return null; }
            try
            {
                if (!process.HasExited && process.StartTime.ToUniversalTime().Ticks == settings.WireGuardStarted &&
                    string.Equals(process.MainModule.FileName, ConfigManager.ResolveCoreExePath(), StringComparison.OrdinalIgnoreCase))
                    return process;
            }
            catch (InvalidOperationException) { }
            catch (System.ComponentModel.Win32Exception) { }
            process.Dispose();
            return null;
        }

        internal static bool IsRunning(AppSettings settings)
        {
            using (var process = OwnedProcess(settings)) return process != null;
        }

        internal static void Stop(AppSettings settings)
        {
            using (var process = OwnedProcess(settings))
                if (process != null) StopProcess(process);
            settings.WireGuardPid = 0;
            settings.WireGuardStarted = 0;
            settings.ConnectOnFirstLaunch = false;
            ConfigManager.SaveSettings(settings);
            SystemController.FlushDnsCache();
        }

        internal static async Task<ConnectionStatus> ConnectAsync(AppSettings settings, Action<string> log)
        {
            if (IsRunning(settings)) return await StatusAsync(settings).ConfigureAwait(false);
            string conflict;
            if (SystemController.IsSingBoxProcessRunning() || SystemController.GetActiveTunInterface() != null ||
                SystemController.IsAnyConflictingVpnRunning(out conflict) || AdapterUp())
                throw new InvalidOperationException("Сначала отключите активный VPN или прокси sing-box.");
            var profile = WireGuardStore.Load(WireGuardStore.FilePath);
            string exe = ConfigManager.ResolveCoreExePath();
            var json = profile.BuildConfig();
            await Task.Run(() => Validate(exe, json)).ConfigureAwait(false);
            if (log != null) log("Профиль проверен. Запуск WireGuard на ПК...");
            using (var process = StartCore(exe, "run", json))
            {
                try
                {
                    for (int i = 0; i < 50 && !process.HasExited && !AdapterUp(); i++)
                        await Task.Delay(200).ConfigureAwait(false);
                    if (process.HasExited || !AdapterUp())
                        throw new IOException("Не удалось запустить WireGuard. Проверьте адрес сервера и наличие других VPN.");
                    settings.WireGuardPid = process.Id;
                    settings.WireGuardStarted = process.StartTime.ToUniversalTime().Ticks;
                    settings.ConnectOnFirstLaunch = false;
                    ConfigManager.SaveSettings(settings);
                    SystemController.FlushDnsCache();
                }
                catch
                {
                    StopProcess(process);
                    throw;
                }
            }
            return await StatusAsync(settings).ConfigureAwait(false);
        }

        private static async Task<ExternalIpInfo> CheckIPv4Async()
        {
            var result = new ExternalIpInfo();
            var request = (HttpWebRequest)WebRequest.Create("https://api.ipify.org/");
            request.Proxy = null;
            request.AllowAutoRedirect = false;
            request.KeepAlive = false;
            request.ConnectionGroupName = "WireGuard-v4";
            var service = request.ServicePoint;
            var previous = service.BindIPEndPointDelegate;
            service.BindIPEndPointDelegate = (point, remote, retry) =>
            {
                if (retry > 0 || remote.AddressFamily != AddressFamily.InterNetwork)
                    throw new IOException("Недоступен IPv4 туннеля.");
                return new IPEndPoint(IPAddress.Parse(WireGuardProfile.TunIPv4), 0);
            };
            try
            {
                using (var deadline = new System.Threading.CancellationTokenSource(8000))
                using (deadline.Token.Register(request.Abort))
                using (var response = (HttpWebResponse)await request.GetResponseAsync().ConfigureAwait(false))
                using (var reader = new StreamReader(response.GetResponseStream()))
                {
                    IPAddress ip;
                    string value = (await reader.ReadToEndAsync().ConfigureAwait(false)).Trim();
                    if (response.StatusCode == HttpStatusCode.OK && IPAddress.TryParse(value, out ip) &&
                        ip.AddressFamily == AddressFamily.InterNetwork)
                    {
                        result.Success = true;
                        result.Ip = ip.ToString();
                    }
                }
            }
            catch (WebException) { }
            catch (IOException) { }
            finally { service.BindIPEndPointDelegate = previous; }
            return result;
        }

        internal static async Task<ConnectionStatus> StatusAsync(AppSettings settings)
        {
            bool running = IsRunning(settings);
            bool up = running && AdapterUp();
            var state = new ConnectionStatus {
                IsWireGuard = true, IsCoreProcessRunning = running, IsTunUp = up,
                TunName = WireGuardProfile.InterfaceName, ActiveMode = up ? WireGuardProfile.Mode : "off",
                EngineName = up ? "sing-box / WireGuard" : "WireGuard отключён"
            };
            if (up)
            {
                var profile = WireGuardStore.Load(WireGuardStore.FilePath);
                state.ActiveDns = profile.Dns.Length > 0 ? profile.Dns[0] : "Системный";
                state.FullIPv4 = profile.AllIPv4;
                if (profile.AllIPv4) state.ExternalIp = await CheckIPv4Async().ConfigureAwait(false);
                state.IsTunUp = IsRunning(settings) && AdapterUp();
                state.IsProxyReachable = state.IsTunUp && state.ExternalIp != null && state.ExternalIp.Success &&
                    !string.IsNullOrEmpty(state.ExternalIp.Ip);
            }
            return state;
        }
    }
}
