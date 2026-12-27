using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.ServiceProcess;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using TimeoutException = System.TimeoutException;

namespace SingBoxEveryProxy
{
    public static class NativeMethods
    {
        [DllImport("dnsapi.dll", EntryPoint = "DnsFlushResolverCache")]
        public static extern uint DnsFlushResolverCache();

        [DllImport("iphlpapi.dll", SetLastError = true)]
        private static extern int GetIpNetTable(IntPtr pIpNetTable, ref int pdwSize, bool bOrder);

        internal static Dictionary<string, string> GetArpTable(int interfaceIndex)
        {
            var result = new Dictionary<string, string>();
            int bytesNeeded = 0;
            GetIpNetTable(IntPtr.Zero, ref bytesNeeded, false);
            if (bytesNeeded <= 0) return result;

            IntPtr buffer = Marshal.AllocCoTaskMem(bytesNeeded);
            try
            {
                int err = GetIpNetTable(buffer, ref bytesNeeded, false);
                if (err != 0) return result;

                int count = Marshal.ReadInt32(buffer);
                IntPtr rowPtr = IntPtr.Add(buffer, 4);
                int rowSize = 24; // sizeof(MIB_IPNETROW)

                for (int i = 0; i < count; i++)
                {
                    // MIB_IPNETROW: dwIndex(0), dwPhysAddrLen(4), bPhysAddr[8](8), dwAddr(16), dwType(20)
                    uint addrVal = (uint)Marshal.ReadInt32(rowPtr, 16);
                    int dwType = Marshal.ReadInt32(rowPtr, 20);
                    if (Marshal.ReadInt32(rowPtr) == interfaceIndex && (dwType == 3 || dwType == 4)) // Dynamic or Static
                    {
                        byte[] bytes = BitConverter.GetBytes(addrVal);
                        string ip = new IPAddress(bytes).ToString();
                        int size = Marshal.ReadInt32(rowPtr, 4);
                        if (size > 0 && size <= 8)
                        {
                            var mac = new byte[size];
                            Marshal.Copy(IntPtr.Add(rowPtr, 8), mac, 0, size);
                            if (mac.Any(x => x != 0)) result[ip] = BitConverter.ToString(mac);
                        }
                    }
                    rowPtr = IntPtr.Add(rowPtr, rowSize);
                }
            }
            catch { }
            finally
            {
                Marshal.FreeCoTaskMem(buffer);
            }
            return result;
        }
    }

    public static class Socks5Helper
    {
        internal static async Task<bool> AcceptsNoAuthAsync(Stream stream, int timeoutMs)
        {
            try
            {
                var hello = new byte[] { 5, 1, 0 };
                await stream.WriteAsync(hello, 0, hello.Length).ConfigureAwait(false);
                var resp = new byte[2];
                await ReadExactAsync(stream, resp, 2, timeoutMs).ConfigureAwait(false);
                return resp[0] == 5 && resp[1] == 0;
            }
            catch (IOException) { return false; }
            catch (TimeoutException) { return false; }
        }

        public static async Task<long> MeasureSocks5Async(string ip, int port, int timeoutMs)
        {
            var sw = Stopwatch.StartNew();
            var client = new TcpClient();
            try
            {
                var connectTask = client.ConnectAsync(ip, port);
                var finished = await Task.WhenAny(connectTask, Task.Delay(timeoutMs)).ConfigureAwait(false);
                if (finished != connectTask || !client.Connected) return -1;
                await connectTask.ConfigureAwait(false);

                var stream = client.GetStream();
                if (await AcceptsNoAuthAsync(stream, timeoutMs).ConfigureAwait(false))
                {
                    sw.Stop();
                    return Math.Max(1, sw.ElapsedMilliseconds);
                }
                return -1;
            }
            catch
            {
                return -1;
            }
            finally
            {
                try { client.Close(); } catch { }
            }
        }

        private static async Task<TcpClient> ConnectTargetViaSocks5Async(string proxyIp, int proxyPort, string targetHost, int targetPort, bool targetIsIp, int timeoutMs)
        {
            var client = new TcpClient();
            try
            {
                var connectTask = client.ConnectAsync(proxyIp, proxyPort);
                if (await Task.WhenAny(connectTask, Task.Delay(timeoutMs)).ConfigureAwait(false) != connectTask || !client.Connected)
                {
                    client.Close();
                    throw new TimeoutException("Таймаут подключения к SOCKS5-прокси");
                }
                await connectTask.ConfigureAwait(false);

                var stream = client.GetStream();
                if (!await AcceptsNoAuthAsync(stream, timeoutMs).ConfigureAwait(false))
                    throw new IOException("SOCKS5 отклонил приветствие без авторизации");

                byte[] req;
                if (targetIsIp)
                {
                    byte[] ipBytes = IPAddress.Parse(targetHost).GetAddressBytes();
                    req = new byte[10];
                    req[0] = 0x05; req[1] = 0x01; req[2] = 0x00; req[3] = 0x01;
                    Buffer.BlockCopy(ipBytes, 0, req, 4, 4);
                    req[8] = (byte)((targetPort >> 8) & 0xFF);
                    req[9] = (byte)(targetPort & 0xFF);
                }
                else
                {
                    byte[] hostBytes = Encoding.ASCII.GetBytes(targetHost);
                    req = new byte[7 + hostBytes.Length];
                    req[0] = 0x05; req[1] = 0x01; req[2] = 0x00; req[3] = 0x03;
                    req[4] = (byte)hostBytes.Length;
                    Buffer.BlockCopy(hostBytes, 0, req, 5, hostBytes.Length);
                    req[5 + hostBytes.Length] = (byte)((targetPort >> 8) & 0xFF);
                    req[6 + hostBytes.Length] = (byte)(targetPort & 0xFF);
                }

                await stream.WriteAsync(req, 0, req.Length).ConfigureAwait(false);

                byte[] head = new byte[4];
                await ReadExactAsync(stream, head, 4, timeoutMs).ConfigureAwait(false);
                if (head[0] != 0x05 || head[1] != 0x00)
                    throw new IOException("SOCKS5 отказ соединения, код: " + head[1].ToString());

                int addrLen = 0;
                if (head[3] == 0x01) addrLen = 4;
                else if (head[3] == 0x04) addrLen = 16;
                else if (head[3] == 0x03)
                {
                    byte[] lenBuf = new byte[1];
                    await ReadExactAsync(stream, lenBuf, 1, timeoutMs).ConfigureAwait(false);
                    addrLen = lenBuf[0];
                }
                byte[] rest = new byte[addrLen + 2];
                await ReadExactAsync(stream, rest, rest.Length, timeoutMs).ConfigureAwait(false);
                return client;
            }
            catch
            {
                try { client.Close(); } catch { }
                throw;
            }
        }

        public static async Task<string> HttpGetViaSocks5Async(string proxyIp, int proxyPort, string host, string path, bool useTls, int timeoutMs, string extraHeader = null)
        {
            using (var client = await ConnectTargetViaSocks5Async(proxyIp, proxyPort, host, useTls ? 443 : 80, false, timeoutMs).ConfigureAwait(false))
            {
                Stream ioStream = client.GetStream();
                if (useTls)
                {
                    var ssl = new SslStream(ioStream, false);
                    var authTask = ssl.AuthenticateAsClientAsync(host);
                    if (await Task.WhenAny(authTask, Task.Delay(timeoutMs)).ConfigureAwait(false) != authTask)
                        throw new TimeoutException("Таймаут TLS рукопожатия");
                    await authTask.ConfigureAwait(false);
                    ioStream = ssl;
                }

                var reqSb = new StringBuilder();
                reqSb.AppendFormat("GET {0} HTTP/1.0\r\n", path);
                reqSb.AppendFormat("Host: {0}\r\n", host);
                reqSb.Append("User-Agent: SingBoxEveryProxy/2.0\r\n");
                if (!string.IsNullOrEmpty(extraHeader))
                    reqSb.Append(extraHeader + "\r\n");
                reqSb.Append("Connection: close\r\n\r\n");

                byte[] reqBytes = Encoding.ASCII.GetBytes(reqSb.ToString());
                await ioStream.WriteAsync(reqBytes, 0, reqBytes.Length).ConfigureAwait(false);
                await ioStream.FlushAsync().ConfigureAwait(false);

                using (var ms = new MemoryStream())
                {
                    byte[] buf = new byte[4096];
                    var deadline = DateTime.UtcNow.AddMilliseconds(timeoutMs);
                    while (true)
                    {
                        int left = (int)(deadline - DateTime.UtcNow).TotalMilliseconds;
                        if (left <= 0) break;
                        var readTask = ioStream.ReadAsync(buf, 0, buf.Length);
                        if (await Task.WhenAny(readTask, Task.Delay(left)).ConfigureAwait(false) != readTask)
                            break;
                        int n = await readTask.ConfigureAwait(false);
                        if (n <= 0) break;
                        ms.Write(buf, 0, n);
                    }
                    string raw = Encoding.UTF8.GetString(ms.ToArray());
                    int sep = raw.IndexOf("\r\n\r\n", StringComparison.Ordinal);
                    if (sep < 0) return raw;
                    string headers = raw.Substring(0, sep);
                    string body = raw.Substring(sep + 4);
                    if (!headers.StartsWith("HTTP/1.0 200", StringComparison.OrdinalIgnoreCase) &&
                        !headers.StartsWith("HTTP/1.1 200", StringComparison.OrdinalIgnoreCase))
                    {
                        string firstLine = headers.Split('\n')[0].Trim();
                        throw new IOException("HTTP ошибка: " + firstLine);
                    }
                    return body.Trim();
                }
            }
        }

        public static async Task<bool> TestTcpDnsViaSocks5Async(string proxyIp, int proxyPort, string dnsIp, int dnsPort, int timeoutMs)
        {
            try
            {
                using (var client = await ConnectTargetViaSocks5Async(proxyIp, proxyPort, dnsIp, dnsPort, true, timeoutMs).ConfigureAwait(false))
                {
                    var stream = client.GetStream();
                    // DNS TCP запрос для example.com (type A, class IN), ID=0x12,0x34
                    byte[] query = new byte[] {
                        0x00, 0x1D, // length 29
                        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x07, 0x65, 0x78, 0x61, 0x6D, 0x70, 0x6C, 0x65, // example
                        0x03, 0x63, 0x6F, 0x6D, // com
                        0x00, 0x00, 0x01, 0x00, 0x01
                    };
                    await stream.WriteAsync(query, 0, query.Length).ConfigureAwait(false);

                    byte[] lenBuf = new byte[2];
                    await ReadExactAsync(stream, lenBuf, 2, timeoutMs).ConfigureAwait(false);
                    int msgLen = (lenBuf[0] << 8) | lenBuf[1];
                    if (msgLen < 12 || msgLen > 4096) return false;

                    byte[] dnsResp = new byte[msgLen];
                    await ReadExactAsync(stream, dnsResp, msgLen, timeoutMs).ConfigureAwait(false);
                    bool idMatch = (dnsResp[0] == 0x12 && dnsResp[1] == 0x34);
                    int rcode = dnsResp[3] & 0x0F;
                    int ancount = (dnsResp[6] << 8) | dnsResp[7];
                    return idMatch && rcode == 0 && ancount >= 1;
                }
            }
            catch
            {
                return false;
            }
        }

        public static async Task<bool> TestDohViaSocks5Async(string proxyIp, int proxyPort, string host, string path, int timeoutMs)
        {
            try
            {
                string queryUrl = path + "?dns=AAABAAABAAAAAAAAA3d3dwdleGFtcGxlA2NvbQAAAQAB";
                string resp = await HttpGetViaSocks5Async(proxyIp, proxyPort, host, queryUrl, true, timeoutMs, "Accept: application/dns-message").ConfigureAwait(false);
                return !string.IsNullOrEmpty(resp);
            }
            catch
            {
                return false;
            }
        }

        public static async Task<GoogleEndpointCheckResult> ProbeHttpsViaSocks5Async(string proxyIp, int proxyPort, string host, int timeoutMs)
        {
            var res = new GoogleEndpointCheckResult { Host = host };
            var sw = Stopwatch.StartNew();
            try
            {
                using (var client = await ConnectTargetViaSocks5Async(proxyIp, proxyPort, host, 443, false, timeoutMs).ConfigureAwait(false))
                using (var ssl = new SslStream(client.GetStream(), false))
                {
                    var authTask = ssl.AuthenticateAsClientAsync(host);
                    if (await Task.WhenAny(authTask, Task.Delay(timeoutMs)).ConfigureAwait(false) != authTask)
                        throw new TimeoutException("Таймаут TLS");
                    await authTask.ConfigureAwait(false);

                    string req = string.Format("HEAD / HTTP/1.1\r\nHost: {0}\r\nUser-Agent: SingBoxEveryProxy/2.1\r\nConnection: close\r\n\r\n", host);
                    byte[] reqBytes = Encoding.ASCII.GetBytes(req);
                    await ssl.WriteAsync(reqBytes, 0, reqBytes.Length).ConfigureAwait(false);
                    await ssl.FlushAsync().ConfigureAwait(false);

                    byte[] buf = new byte[1024];
                    int read = await ReadWithTimeoutAsync(ssl, buf, 0, buf.Length, timeoutMs).ConfigureAwait(false);
                    sw.Stop();
                    if (read <= 0) throw new EndOfStreamException("Пустой ответ");

                    string head = Encoding.ASCII.GetString(buf, 0, read);
                    string firstLine = head.Split('\n')[0].Trim();
                    int code = 0;
                    string[] parts = firstLine.Split(' ');
                    if (parts.Length >= 2) int.TryParse(parts[1], out code);

                    res.Reachable = code > 0;
                    res.StatusCode = code;
                    res.LatencyMs = Math.Max(1, sw.ElapsedMilliseconds);
                    if (!res.Reachable) res.Error = firstLine;
                }
            }
            catch (Exception ex)
            {
                sw.Stop();
                res.Reachable = false;
                res.LatencyMs = Math.Max(1, sw.ElapsedMilliseconds);
                res.Error = ex.Message;
            }
            return res;
        }

        public static async Task<GoogleEndpointCheckResult> ProbeHttpsDirectAsync(string host, int timeoutMs)
        {
            var res = new GoogleEndpointCheckResult { Host = host };
            var sw = Stopwatch.StartNew();
            try
            {
                ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12 | SecurityProtocolType.Tls11 | SecurityProtocolType.Tls;
                var req = (HttpWebRequest)WebRequest.Create("https://" + host + "/");
                req.Method = "HEAD";
                req.Timeout = timeoutMs;
                req.ReadWriteTimeout = timeoutMs;
                req.UserAgent = "SingBoxEveryProxy/2.1";
                req.AllowAutoRedirect = false;
                try
                {
                    using (var resp = (HttpWebResponse)await req.GetResponseAsync().ConfigureAwait(false))
                    {
                        sw.Stop();
                        res.Reachable = true;
                        res.StatusCode = (int)resp.StatusCode;
                        res.LatencyMs = Math.Max(1, sw.ElapsedMilliseconds);
                    }
                }
                catch (WebException wex)
                {
                    var httpResp = wex.Response as HttpWebResponse;
                    if (httpResp != null)
                    {
                        sw.Stop();
                        res.Reachable = true;
                        res.StatusCode = (int)httpResp.StatusCode;
                        res.LatencyMs = Math.Max(1, sw.ElapsedMilliseconds);
                        httpResp.Close();
                    }
                    else
                    {
                        throw;
                    }
                }
            }
            catch (Exception ex)
            {
                sw.Stop();
                res.Reachable = false;
                res.LatencyMs = Math.Max(1, sw.ElapsedMilliseconds);
                res.Error = ex.Message;
            }
            return res;
        }

        private static async Task<int> ReadWithTimeoutAsync(Stream s, byte[] buf, int offset, int count, int timeoutMs)
        {
            var t = s.ReadAsync(buf, offset, count);
            if (await Task.WhenAny(t, Task.Delay(timeoutMs)).ConfigureAwait(false) != t)
                throw new TimeoutException("Таймаут чтения");
            return await t.ConfigureAwait(false);
        }

        private static async Task ReadExactAsync(Stream s, byte[] buf, int total, int timeoutMs)
        {
            int pos = 0;
            var deadline = DateTime.UtcNow.AddMilliseconds(timeoutMs);
            while (pos < total)
            {
                int left = (int)(deadline - DateTime.UtcNow).TotalMilliseconds;
                if (left <= 0) throw new TimeoutException("Таймаут чтения ответа");
                int n = await ReadWithTimeoutAsync(s, buf, pos, total - pos, left).ConfigureAwait(false);
                if (n <= 0) throw new EndOfStreamException();
                pos += n;
            }
        }
    }

    public static class DnsTester
    {
        public static List<DnsOption> GetAllOptions()
        {
            return new List<DnsOption>
            {
                new DnsOption { Id = "doh_cf", Label = "cloudflare-dns.com (DoH)", IsDoh = true, Server = "cloudflare-dns.com", Port = 443, Path = "/dns-query" },
                new DnsOption { Id = "doh_google", Label = "dns.google (DoH)", IsDoh = true, Server = "dns.google", Port = 443, Path = "/dns-query" },
                new DnsOption { Id = "tcp_1111", Label = "1.1.1.1:53 (TCP)", IsDoh = false, Server = "1.1.1.1", Port = 53 },
                new DnsOption { Id = "tcp_8888", Label = "8.8.8.8:53 (TCP)", IsDoh = false, Server = "8.8.8.8", Port = 53 },
                new DnsOption { Id = "tcp_9999", Label = "9.9.9.9:53 (TCP)", IsDoh = false, Server = "9.9.9.9", Port = 53 }
            };
        }

        public static async Task<DnsOption> PickBestWorkingDnsAsync(string proxyIp, int proxyPort, string mode, Action<string> log, bool requireWorking = false)
        {
            var options = GetAllOptions();
            if (!string.IsNullOrEmpty(mode) && mode != "auto")
            {
                var exact = options.FirstOrDefault(o => o.Id == mode);
                if (exact != null)
                {
                    if (log != null) log("Используется выбранный DNS: " + exact.Label);
                    return exact;
                }
            }

            if (log != null) log("Автоподбор рабочего DNS через Every Proxy...");
            foreach (var opt in options)
            {
                bool ok = opt.IsDoh
                    ? await Socks5Helper.TestDohViaSocks5Async(proxyIp, proxyPort, opt.Server, opt.Path, 2200).ConfigureAwait(false)
                    : await Socks5Helper.TestTcpDnsViaSocks5Async(proxyIp, proxyPort, opt.Server, opt.Port, 2200).ConfigureAwait(false);

                if (ok)
                {
                    if (log != null) log("[OK] Рабочий DNS найден: " + opt.Label);
                    return opt;
                }
                if (log != null) log("     Пропуск (не отвечает): " + opt.Label);
            }

            if (requireWorking) throw new InvalidOperationException("Не удалось подобрать DNS через телефон. Проверьте интернет и VPN на телефоне.");

            // Fallback по умолчанию
            var fallback = options.First(o => o.Id == "tcp_1111");
            if (log != null) log("[ИНФО] Используется DNS по умолчанию: " + fallback.Label);
            return fallback;
        }
    }

    public static class ConfigManager
    {
        internal static readonly string LegacyInstallDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "sing-box-tools");
        internal static readonly string ProtectedInstallDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "SingBox EveryProxy");
        public static readonly string InstallDir = ResolveInstallDirectory(AppDomain.CurrentDomain.BaseDirectory);

        internal static string ResolveInstallDirectory(string appDirectory)
        {
            return string.Equals(appDirectory.TrimEnd(Path.DirectorySeparatorChar), ProtectedInstallDir, StringComparison.OrdinalIgnoreCase)
                ? ProtectedInstallDir : LegacyInstallDir;
        }
        public static readonly string SettingsPath = Path.Combine(InstallDir, "settings.json");
        public static readonly string ConfigPath = Path.Combine(InstallDir, "config.json");
        public static readonly string BackupConfigPath = Path.Combine(InstallDir, "config.json.bak");
        public static readonly string BypassDomainsPath = Path.Combine(InstallDir, "bypass-domains.txt");
        public static readonly string CoreExePath = Path.Combine(InstallDir, "sing-box-core.exe");
        internal static bool DesktopProfileUpdated { get; private set; }
        public static readonly string DesktopProfilesDir = @"C:\ProgramData\sing-box\profiles";

        private static readonly UTF8Encoding Utf8NoBom = new UTF8Encoding(false);

        public static string ResolveCoreExePath()
        {
            if (File.Exists(CoreExePath)) return CoreExePath;
            string local = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "sing-box-core.exe");
            if (File.Exists(local)) return local;
            return CoreExePath;
        }

        public static string NormalizeMode(string mode)
        {
            if (string.Equals(mode, WireGuardProfile.Mode, StringComparison.OrdinalIgnoreCase)) return WireGuardProfile.Mode;
            if (string.Equals(mode, "local_proxy", StringComparison.OrdinalIgnoreCase)) return "local_proxy";
            if (string.Equals(mode, "tun_proxy", StringComparison.OrdinalIgnoreCase)) return "tun_proxy";
            return "tun";
        }

        public static bool ModeUsesTun(string mode)
        {
            string m = NormalizeMode(mode);
            return m == "tun" || m == "tun_proxy" || m == WireGuardProfile.Mode;
        }

        public static bool ModeUsesLocalProxy(string mode)
        {
            string m = NormalizeMode(mode);
            return m == "local_proxy" || m == "tun_proxy";
        }

        public static string GetLocalProxyUrl(int port)
        {
            int p = (port > 0 && port <= 65535) ? port : 10808;
            return string.Format("socks5://127.0.0.1:{0}", p);
        }

        public static AppSettings LoadSettings()
        {
            try
            {
                if (File.Exists(SettingsPath))
                {
                    string json = File.ReadAllText(SettingsPath, Encoding.UTF8);
                    var s = JsonHelper.Deserialize<AppSettings>(json);
                    if (s != null)
                    {
                        s.ProxyMode = NormalizeMode(s.ProxyMode);
                        if (s.LocalProxyPort <= 0 || s.LocalProxyPort > 65535) s.LocalProxyPort = 10808;
                        return s;
                    }
                }
            }
            catch { }
            return new AppSettings();
        }

        public static void SaveSettings(AppSettings settings)
        {
            Directory.CreateDirectory(InstallDir);
            settings.ProxyMode = NormalizeMode(settings.ProxyMode);
            if (settings.LocalProxyPort <= 0 || settings.LocalProxyPort > 65535) settings.LocalProxyPort = 10808;
            File.WriteAllText(SettingsPath, JsonHelper.SerializePretty(settings), Utf8NoBom);
        }

        public static List<string> LoadBypassDomains()
        {
            var list = new List<string>();
            if (!File.Exists(BypassDomainsPath)) return list;
            foreach (var raw in File.ReadAllLines(BypassDomainsPath, Encoding.UTF8))
            {
                string line = raw.Trim();
                if (string.IsNullOrEmpty(line) || line.StartsWith("#")) continue;
                list.Add(line);
            }
            return list;
        }

        public static void SaveBypassDomains(IEnumerable<string> domains)
        {
            Directory.CreateDirectory(InstallDir);
            var lines = new List<string> { "# Домены и суффиксы (по одному в строке), которые идут напрямую мимо телефона (например .ru или gosuslugi.ru)" };
            foreach (var d in domains)
            {
                string t = (d ?? "").Trim();
                if (!string.IsNullOrEmpty(t) && !t.StartsWith("#")) lines.Add(t);
            }
            File.WriteAllLines(BypassDomainsPath, lines.ToArray(), Utf8NoBom);
        }

        public static string BuildConfigJson(string proxyIp, int proxyPort, int mtu, DnsOption dns, List<string> bypassDomains, string logOutputPath = null)
        {
            return BuildConfigJson(proxyIp, proxyPort, mtu, dns, bypassDomains, logOutputPath, "tun", 10808);
        }

        public static string BuildConfigJson(string proxyIp, int proxyPort, int mtu, DnsOption dns, List<string> bypassDomains, string logOutputPath, string proxyMode, int localProxyPort)
        {
            string mode = NormalizeMode(proxyMode);
            bool useTun = ModeUsesTun(mode);
            bool useLocalProxy = ModeUsesLocalProxy(mode);
            int localPort = (localProxyPort > 0 && localProxyPort <= 65535) ? localProxyPort : 10808;

            var dnsServers = new List<Dictionary<string, object>>();
            if (dns.IsDoh)
            {
                dnsServers.Add(new Dictionary<string, object>
                {
                    { "type", "https" },
                    { "tag", "remote-dns" },
                    { "server", dns.Server },
                    { "server_port", dns.Port },
                    { "path", dns.Path },
                    { "detour", "proxy-out" },
                    { "domain_resolver", "bootstrap-dns" }
                });
                dnsServers.Add(new Dictionary<string, object>
                {
                    { "type", "tcp" },
                    { "tag", "bootstrap-dns" },
                    { "server", "1.1.1.1" },
                    { "server_port", 53 },
                    { "detour", "proxy-out" }
                });
            }
            else
            {
                dnsServers.Add(new Dictionary<string, object>
                {
                    { "type", "tcp" },
                    { "tag", "remote-dns" },
                    { "server", dns.Server },
                    { "server_port", dns.Port },
                    { "detour", "proxy-out" }
                });
            }

            var inbounds = new List<Dictionary<string, object>>();
            if (useTun)
            {
                inbounds.Add(new Dictionary<string, object> {
                    { "type", "tun" },
                    { "tag", "tun-in" },
                    { "interface_name", "sb-tun" },
                    { "address", new string[] { "172.19.0.1/30" } },
                    { "mtu", mtu },
                    { "auto_route", true },
                    { "route_exclude_address", new[] { proxyIp + "/32" } },
                    { "strict_route", true },
                    { "stack", "mixed" }
                });
            }
            if (useLocalProxy)
            {
                inbounds.Add(new Dictionary<string, object> {
                    { "type", "mixed" },
                    { "tag", "mixed-in" },
                    { "listen", "127.0.0.1" },
                    { "listen_port", localPort }
                });
            }

            var rules = new List<Dictionary<string, object>>
            {
                new Dictionary<string, object> { { "action", "sniff" } }
            };
            if (useTun)
            {
                rules.Add(new Dictionary<string, object> { { "protocol", "dns" }, { "action", "hijack-dns" } });
                rules.Add(new Dictionary<string, object> { { "protocol", "quic" }, { "action", "reject" } });
            }
            rules.Add(new Dictionary<string, object> { { "ip_is_private", true }, { "action", "route" }, { "outbound", "direct" } });

            if (bypassDomains != null && bypassDomains.Count > 0)
            {
                rules.Add(new Dictionary<string, object>
                {
                    { "domain_suffix", bypassDomains.ToArray() },
                    { "action", "route" },
                    { "outbound", "direct" }
                });
            }

            var logObj = new Dictionary<string, object> { { "level", "info" }, { "timestamp", true } };
            if (!string.IsNullOrEmpty(logOutputPath))
                logObj["output"] = logOutputPath;

            var routeObj = new Dictionary<string, object> {
                { "rules", rules.ToArray() },
                { "final", "proxy-out" },
                { "default_domain_resolver", dns.IsDoh ? "bootstrap-dns" : "remote-dns" }
            };
            if (useTun)
            {
                routeObj["auto_detect_interface"] = true;
            }

            var root = new Dictionary<string, object>
            {
                { "log", logObj },
                { "dns", new Dictionary<string, object> {
                    { "servers", dnsServers.ToArray() },
                    { "final", "remote-dns" },
                    { "strategy", "ipv4_only" }
                }},
                { "inbounds", inbounds.ToArray() },
                { "outbounds", new object[] {
                    new Dictionary<string, object> {
                        { "type", "socks" },
                        { "tag", "proxy-out" },
                        { "server", proxyIp },
                        { "server_port", proxyPort },
                        { "version", "5" }
                    },
                    new Dictionary<string, object> { { "type", "direct" }, { "tag", "direct" } }
                }},
                { "route", routeObj }
            };

            return JsonHelper.SerializePretty(root);
        }

        public static bool ValidateAndSaveConfig(string newJson, string desktopProfileJson, Action<string> log)
        {
            Directory.CreateDirectory(InstallDir);
            string tempFile = Path.Combine(InstallDir, "config.tmp.json");
            File.WriteAllText(tempFile, newJson, Utf8NoBom);

            string coreExe = ResolveCoreExePath();
            if (File.Exists(coreExe))
            {
                string output;
                int code = SystemController.RunHiddenProcess(coreExe, string.Format("check -c \"{0}\"", tempFile), InstallDir, 10000, out output);
                if (code != 0)
                {
                    try { File.Delete(tempFile); } catch { }
                    if (log != null) log("[ОШИБКА] Конфигурация не прошла проверку sing-box check: " + output);
                    return false;
                }
            }

            if (File.Exists(ConfigPath))
            {
                try { File.Copy(ConfigPath, BackupConfigPath, true); } catch { }
            }
            File.Copy(tempFile, ConfigPath, true);
            try { File.Delete(tempFile); } catch { }

            DesktopProfileUpdated = false;
            // Синхронизация с sing-box for Desktop (только при наличии TUN-профиля)
            if (Directory.Exists(DesktopProfilesDir) && !string.IsNullOrEmpty(desktopProfileJson))
            {
                try
                {
                    var mainProfile = Path.Combine(DesktopProfilesDir, "9e313d19-d6f8-4705-89fa-3d0a176a6ea8.json");
                    if (File.Exists(mainProfile))
                    {
                        File.WriteAllText(mainProfile, desktopProfileJson, Utf8NoBom);
                        DesktopProfileUpdated = true;
                    }
                }
                catch { }
            }
            return true;
        }
    }

    public static class SystemController
    {
        public static readonly string WatchdogTaskName = "SingBoxEveryProxyWatchdog";

        public static int RunHiddenProcess(string exe, string args, string workingDir, int timeoutMs, out string output)
        {
            output = "";
            try
            {
                var psi = new ProcessStartInfo
                {
                    FileName = exe,
                    Arguments = args,
                    WorkingDirectory = string.IsNullOrEmpty(workingDir) ? ConfigManager.InstallDir : workingDir,
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true
                };
                using (var p = Process.Start(psi))
                {
                    var stdout = p.StandardOutput.ReadToEndAsync();
                    var stderr = p.StandardError.ReadToEndAsync();
                    if (!p.WaitForExit(timeoutMs) || !Task.WaitAll(new Task[] { stdout, stderr }, 2000))
                    {
                        try { p.Kill(); } catch { }
                        output = "Таймаут выполнения команды";
                        return -1;
                    }
                    output = (stdout.Result + "\n" + stderr.Result).Trim();
                    return p.ExitCode;
                }
            }
            catch (Exception ex)
            {
                output = ex.Message;
                return -1;
            }
        }

        public static NetworkInterface GetActiveTunInterface()
        {
            foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (ni.OperationalStatus != OperationalStatus.Up) continue;
                string name = (ni.Name ?? "").ToLowerInvariant();
                string desc = (ni.Description ?? "").ToLowerInvariant();
                if (desc.Contains("sing-tun") || (desc.Contains("wintun") && !desc.Contains("wireguard") && !desc.Contains("amnezia")) ||
                    name == "sb-tun" || name == "tun0")
                {
                    return ni;
                }
            }
            return null;
        }

        public static bool IsAnyConflictingVpnRunning(out string runningNames)
        {
            var list = new List<string>();
            foreach (var sc in ServiceController.GetServices())
            {
                if (sc.Status == ServiceControllerStatus.Running &&
                    (sc.ServiceName.StartsWith("AmneziaWGTunnel$", StringComparison.OrdinalIgnoreCase) ||
                     sc.ServiceName.StartsWith("WireGuardTunnel$", StringComparison.OrdinalIgnoreCase)))
                {
                    list.Add(sc.ServiceName);
                }
            }
            runningNames = string.Join(", ", list.ToArray());
            return list.Count > 0;
        }

        public static void StopConflictingVpns(Action<string> log)
        {
            foreach (var sc in ServiceController.GetServices())
            {
                if ((sc.ServiceName.StartsWith("AmneziaWGTunnel$", StringComparison.OrdinalIgnoreCase) ||
                     sc.ServiceName.StartsWith("WireGuardTunnel$", StringComparison.OrdinalIgnoreCase)) &&
                    sc.Status != ServiceControllerStatus.Stopped)
                {
                    try
                    {
                        if (log != null) log("Остановка конфликтующей службы " + sc.ServiceName + "...");
                        sc.Stop();
                        sc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(8));
                    }
                    catch { }
                }
            }
        }

        public static void StopSingBox(Action<string> log)
        {
            foreach (var proc in Process.GetProcessesByName("sing-box-core"))
            {
                try
                {
                    if (log != null) log("Остановка процесса sing-box-core...");
                    proc.Kill();
                    proc.WaitForExit(3000);
                }
                catch { }
            }

            try
            {
                var daemon = ServiceController.GetServices().FirstOrDefault(s => s.ServiceName.Equals("sing-box-daemon", StringComparison.OrdinalIgnoreCase));
                if (daemon != null && daemon.Status == ServiceControllerStatus.Running)
                {
                    if (log != null) log("Остановка службы sing-box-daemon...");
                    daemon.Stop();
                    daemon.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(8));
                }
            }
            catch { }
        }

        public static bool IsSingBoxProcessRunning()
        {
            return Process.GetProcessesByName("sing-box-core").Length > 0;
        }

        public static bool IsPortInUse(int port)
        {
            try
            {
                using (var client = new TcpClient())
                {
                    var ar = client.BeginConnect("127.0.0.1", port, null, null);
                    if (ar.AsyncWaitHandle.WaitOne(250) && client.Connected)
                    {
                        client.EndConnect(ar);
                        return true;
                    }
                }
            }
            catch { }
            return false;
        }

        public static Task<string> StartSingBoxAsync(Action<string> log)
        {
            return StartSingBoxAsync("tun", 10808, log);
        }

        public static async Task<string> StartSingBoxAsync(string proxyMode, int localProxyPort, Action<string> log, bool firstLaunch = false)
        {
            string mode = ConfigManager.NormalizeMode(proxyMode);
            bool useTun = ConfigManager.ModeUsesTun(mode);
            bool useLocalProxy = ConfigManager.ModeUsesLocalProxy(mode);

            // Сначала останавливаем старый процесс ядра
            if (firstLaunch)
            {
                if (IsSingBoxProcessRunning() || (useTun && GetActiveTunInterface() != null))
                    throw new InvalidOperationException("На ПК уже работает sing-box или TUN. Отключите его перед первым подключением.");
            }
            else
            {
                foreach (var proc in Process.GetProcessesByName("sing-box-core"))
                {
                    try { proc.Kill(); proc.WaitForExit(3000); } catch { }
                }
            }

            if (useLocalProxy && IsPortInUse(localProxyPort))
            {
                throw new Exception(string.Format("Локальный порт 127.0.0.1:{0} уже занят другой программой.\r\nВыберите другой порт локального прокси в настройках.", localProxyPort));
            }

            // В чистом TUN-режиме можно использовать установленную службу sing-box-daemon (если она есть)
            var daemon = ServiceController.GetServices().FirstOrDefault(s => s.ServiceName.Equals("sing-box-daemon", StringComparison.OrdinalIgnoreCase));
            if (firstLaunch && daemon != null && daemon.Status != ServiceControllerStatus.Stopped)
                throw new InvalidOperationException("На ПК уже работает служба sing-box. Отключите её перед первым подключением.");

            if (!firstLaunch && mode == "tun" && daemon != null && ConfigManager.DesktopProfileUpdated)
            {
                try
                {
                    if (log != null) log("Перезапуск службы sing-box-daemon...");
                    if (daemon.Status == ServiceControllerStatus.Running)
                    {
                        daemon.Stop();
                        daemon.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(8));
                    }
                    daemon.Start();
                    daemon.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(8));

                    if (await WaitForTunUpAsync(3500).ConfigureAwait(false))
                        return "sing-box-daemon";
                }
                catch { }
            }
            else if (!firstLaunch && daemon != null && daemon.Status == ServiceControllerStatus.Running)
            {
                // В режимах tun_proxy или local_proxy останавливаем sing-box-daemon, чтобы не конфликтовал с config.json
                try
                {
                    if (log != null) log("Остановка службы sing-box-daemon...");
                    daemon.Stop();
                    daemon.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(8));
                }
                catch { }
            }

            // Запускаем автономное ядро sing-box-core.exe
            string coreExe = ConfigManager.ResolveCoreExePath();
            if (!File.Exists(coreExe))
                throw new FileNotFoundException("Не найден файл " + coreExe);

            RotateLogIfTooLarge(Path.Combine(ConfigManager.InstallDir, "sing-box-core.log"), 1024 * 1024);

            if (log != null) log("Запуск ядра sing-box-core.exe (" + mode + ")...");
            var psi = new ProcessStartInfo
            {
                FileName = coreExe,
                Arguments = string.Format("run --disable-color -c \"{0}\"", ConfigManager.ConfigPath),
                WorkingDirectory = ConfigManager.InstallDir,
                UseShellExecute = false,
                CreateNoWindow = true
            };
            using (var started = Process.Start(psi))
            {
                bool tunOk = !useTun || await WaitForTunUpAsync(5000).ConfigureAwait(false);
                bool proxyOk = !useLocalProxy || await WaitForLocalProxyUpAsync(localProxyPort, 5000).ConfigureAwait(false);
                if (tunOk && proxyOk && !started.HasExited)
                    return mode == "local_proxy" ? "sing-box-core.exe (local proxy)" : "sing-box-core.exe";

                try
                {
                    if (!started.HasExited) { started.Kill(); started.WaitForExit(3000); }
                }
                catch (InvalidOperationException) { }
            }

            return null;
        }

        public static async Task<bool> WaitForLocalProxyUpAsync(int port, int maxWaitMs)
        {
            int elapsed = 0;
            while (elapsed < maxWaitMs)
            {
                long ping = await Socks5Helper.MeasureSocks5Async("127.0.0.1", port, 400).ConfigureAwait(false);
                if (ping > 0) return true;
                await Task.Delay(200).ConfigureAwait(false);
                elapsed += 200;
            }
            return false;
        }

        public static async Task<bool> WaitForTunUpAsync(int maxWaitMs)
        {
            int elapsed = 0;
            while (elapsed < maxWaitMs)
            {
                if (GetActiveTunInterface() != null)
                {
                    await Task.Delay(500).ConfigureAwait(false); // Дать Windows завершить применение маршрута
                    return true;
                }
                await Task.Delay(250).ConfigureAwait(false);
                elapsed += 250;
            }
            return false;
        }

        public static void FlushDnsCache()
        {
            try { NativeMethods.DnsFlushResolverCache(); } catch { }
        }

        public static void RotateLogIfTooLarge(string path, long maxBytes)
        {
            try
            {
                if (File.Exists(path) && new FileInfo(path).Length > maxBytes)
                {
                    string bak = path + ".old";
                    if (File.Exists(bak)) File.Delete(bak);
                    File.Move(path, bak);
                }
            }
            catch { }
        }

        public static void EnsureFirewallRules()
        {
            string dummy;
            string core = ConfigManager.ResolveCoreExePath();
            string app = Path.Combine(ConfigManager.InstallDir, "SingBoxEveryProxy.exe");
            if (!File.Exists(app))
            {
                string currentExe = System.Reflection.Assembly.GetExecutingAssembly().Location;
                if (File.Exists(currentExe)) app = currentExe;
            }
            if (File.Exists(core))
            {
                RunHiddenProcess("netsh", "advfirewall firewall delete rule name=\"SingBoxEveryProxy Core\"", null, 5000, out dummy);
                RunHiddenProcess("netsh", string.Format("advfirewall firewall add rule name=\"SingBoxEveryProxy Core\" dir=in action=allow program=\"{0}\" enable=yes", core), null, 5000, out dummy);
                RunHiddenProcess("netsh", string.Format("advfirewall firewall add rule name=\"SingBoxEveryProxy Core\" dir=out action=allow program=\"{0}\" enable=yes", core), null, 5000, out dummy);
            }
            if (File.Exists(app))
            {
                RunHiddenProcess("netsh", "advfirewall firewall delete rule name=\"SingBoxEveryProxy UI\"", null, 5000, out dummy);
                RunHiddenProcess("netsh", string.Format("advfirewall firewall add rule name=\"SingBoxEveryProxy UI\" dir=out action=allow program=\"{0}\" enable=yes", app), null, 5000, out dummy);
            }
        }

        public static void RemoveFirewallRules()
        {
            string dummy;
            RunHiddenProcess("netsh", "advfirewall firewall delete rule name=\"SingBoxEveryProxy Core\"", null, 5000, out dummy);
            RunHiddenProcess("netsh", "advfirewall firewall delete rule name=\"SingBoxEveryProxy UI\"", null, 5000, out dummy);
            RunHiddenProcess("netsh", "advfirewall firewall delete rule name=\"sing-box-core (Every Proxy TUN)\"", null, 5000, out dummy);
        }

        public static void SetWatchdogTask(bool enabled)
        {
            string output;
            if (!enabled)
            {
                RunHiddenProcess("schtasks", string.Format("/Delete /TN \"{0}\" /F", WatchdogTaskName), null, 5000, out output);
                return;
            }

            string exePath = Path.Combine(ConfigManager.InstallDir, "SingBoxEveryProxy.exe");
            string xml = string.Format(@"<?xml version=""1.0"" encoding=""UTF-16""?>
<Task version=""1.2"" xmlns=""http://schemas.microsoft.com/windows/2004/02/mit/task"">
  <Triggers>
    <TimeTrigger>
      <Repetition>
        <Interval>PT1M</Interval>
        <StopAtDurationEnd>false</StopAtDurationEnd>
      </Repetition>
      <StartBoundary>2025-01-01T00:00:00</StartBoundary>
      <Enabled>true</Enabled>
    </TimeTrigger>
    <LogonTrigger>
      <Enabled>true</Enabled>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id=""Author"">
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>PT2M</ExecutionTimeLimit>
    <Hidden>true</Hidden>
  </Settings>
  <Actions Context=""Author"">
    <Exec>
      <Command>{0}</Command>
      <Arguments>--watchdog</Arguments>
      <WorkingDirectory>{1}</WorkingDirectory>
    </Exec>
  </Actions>
</Task>", System.Security.SecurityElement.Escape(exePath), System.Security.SecurityElement.Escape(ConfigManager.InstallDir));

            string xmlPath = Path.Combine(Path.GetTempPath(), "sb_watchdog.xml");
            File.WriteAllText(xmlPath, xml, Encoding.Unicode);
            try
            {
                RunHiddenProcess("schtasks", string.Format("/Create /TN \"{0}\" /XML \"{1}\" /F", WatchdogTaskName, xmlPath), null, 8000, out output);
            }
            finally
            {
                try { File.Delete(xmlPath); } catch { }
            }
        }

        public static void CreateShortcut(string lnkPath, string targetPath, string workDir, string iconLocation, string description)
        {
            Type shellType = Type.GetTypeFromProgID("WScript.Shell");
            object shell = Activator.CreateInstance(shellType);
            object sc = shellType.InvokeMember("CreateShortcut", System.Reflection.BindingFlags.InvokeMethod, null, shell, new object[] { lnkPath });
            Type scType = sc.GetType();
            scType.InvokeMember("TargetPath", System.Reflection.BindingFlags.SetProperty, null, sc, new object[] { targetPath });
            scType.InvokeMember("WorkingDirectory", System.Reflection.BindingFlags.SetProperty, null, sc, new object[] { workDir });
            if (!string.IsNullOrEmpty(iconLocation))
                scType.InvokeMember("IconLocation", System.Reflection.BindingFlags.SetProperty, null, sc, new object[] { iconLocation });
            if (!string.IsNullOrEmpty(description))
                scType.InvokeMember("Description", System.Reflection.BindingFlags.SetProperty, null, sc, new object[] { description });
            scType.InvokeMember("Save", System.Reflection.BindingFlags.InvokeMethod, null, sc, null);
        }
    }

    public static class GoogleChecker
    {
        public static readonly string[] GoogleEndpoints = new[]
        {
            "www.google.com",
            "www.youtube.com",
            "accounts.google.com"
        };

        public static async Task<GoogleCheckReport> CheckViaSocks5Async(string proxyIp, int proxyPort, string label)
        {
            var extTask = VpnOrchestrator.FetchProxyIpInfoAsync(proxyIp, proxyPort);
            var probeTasks = GoogleEndpoints.Select(h => Socks5Helper.ProbeHttpsViaSocks5Async(proxyIp, proxyPort, h, 4500)).ToArray();

            await Task.WhenAll(extTask, Task.WhenAll(probeTasks)).ConfigureAwait(false);
            var results = probeTasks.Select(t => t.Result).ToList();
            var ext = extTask.Result;

            return new GoogleCheckReport
            {
                TargetLabel = label,
                ExternalIp = ext,
                Results = results,
                PassedCount = results.Count(r => r.Reachable),
                TotalCount = results.Count
            };
        }

        public static async Task<GoogleCheckReport> CheckDirectAsync(string label)
        {
            var extTask = VpnOrchestrator.FetchDirectIpAsync();
            var probeTasks = GoogleEndpoints.Select(h => Socks5Helper.ProbeHttpsDirectAsync(h, 4500)).ToArray();

            await Task.WhenAll(extTask, Task.WhenAll(probeTasks)).ConfigureAwait(false);
            var results = probeTasks.Select(t => t.Result).ToList();
            var ext = extTask.Result;

            return new GoogleCheckReport
            {
                TargetLabel = label,
                ExternalIp = ext,
                Results = results,
                PassedCount = results.Count(r => r.Reachable),
                TotalCount = results.Count
            };
        }
    }

    public static class VpnOrchestrator
    {
        public static async Task<ExternalIpInfo> FetchDirectIpAsync()
        {
            var info = new ExternalIpInfo();
            try
            {
                ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12 | SecurityProtocolType.Tls11 | SecurityProtocolType.Tls;
                using (var wc = new WebClient { Encoding = Encoding.UTF8 })
                {
                    wc.Headers.Add("User-Agent", "SingBoxEveryProxy/2.0");
                    var task = wc.DownloadStringTaskAsync("https://ipinfo.io/json");
                    if (await Task.WhenAny(task, Task.Delay(5000)).ConfigureAwait(false) != task)
                        throw new TimeoutException("Таймаут запроса ipinfo.io");
                    string json = await task.ConfigureAwait(false);
                    var d = JsonHelper.DeserializeDict(json);
                    info.Success = true;
                    info.Ip = d.ContainsKey("ip") ? Convert.ToString(d["ip"]) : "";
                    info.Country = d.ContainsKey("country") ? Convert.ToString(d["country"]) : "";
                    info.City = d.ContainsKey("city") ? Convert.ToString(d["city"]) : "";
                    info.Org = d.ContainsKey("org") ? Convert.ToString(d["org"]) : "";
                }
            }
            catch (Exception ex)
            {
                info.Success = false;
                info.Error = ex.Message;
            }
            return info;
        }

        public static async Task<ExternalIpInfo> FetchProxyIpInfoAsync(string proxyIp, int proxyPort)
        {
            var info = new ExternalIpInfo();
            bool needFallback = false;
            try
            {
                string json = await Socks5Helper.HttpGetViaSocks5Async(proxyIp, proxyPort, "ipinfo.io", "/json", true, 5000).ConfigureAwait(false);
                var d = JsonHelper.DeserializeDict(json);
                info.Success = true;
                info.Ip = d.ContainsKey("ip") ? Convert.ToString(d["ip"]) : "";
                info.Country = d.ContainsKey("country") ? Convert.ToString(d["country"]) : "";
                info.City = d.ContainsKey("city") ? Convert.ToString(d["city"]) : "";
                info.Org = d.ContainsKey("org") ? Convert.ToString(d["org"]) : "";
            }
            catch
            {
                needFallback = true;
            }

            if (needFallback)
            {
                try
                {
                    string ip = await Socks5Helper.HttpGetViaSocks5Async(proxyIp, proxyPort, "api.ipify.org", "/", true, 4000).ConfigureAwait(false);
                    info.Success = !string.IsNullOrEmpty(ip);
                    info.Ip = ip;
                }
                catch (Exception ex2)
                {
                    info.Success = false;
                    info.Error = ex2.Message;
                }
            }
            return info;
        }

        public static async Task<ConnectionStatus> GetStatusAsync()
        {
            var settings = ConfigManager.LoadSettings();
            if (settings.ProxyMode == WireGuardProfile.Mode || WireGuardConnection.IsRunning(settings))
                return await WireGuardConnection.StatusAsync(settings).ConfigureAwait(false);
            var tun = SystemController.GetActiveTunInterface();
            bool coreRunning = SystemController.IsSingBoxProcessRunning();
            bool localProxyUp = coreRunning && (await Socks5Helper.MeasureSocks5Async("127.0.0.1", settings.LocalProxyPort, 600).ConfigureAwait(false) > 0);
            string vez;
            bool isVez = SystemController.IsAnyConflictingVpnRunning(out vez);

            string activeMode = "off";
            if (tun != null && localProxyUp) activeMode = "tun_proxy";
            else if (tun != null) activeMode = "tun";
            else if (localProxyUp) activeMode = "local_proxy";

            var st = new ConnectionStatus
            {
                IsTunUp = tun != null,
                TunName = tun != null ? tun.Name : "",
                IsLocalProxyUp = localProxyUp,
                LocalProxyPort = settings.LocalProxyPort,
                LocalProxyUrl = ConfigManager.GetLocalProxyUrl(settings.LocalProxyPort),
                ActiveMode = activeMode,
                IsCoreProcessRunning = coreRunning,
                IsVezarusRunning = isVez,
                ProxyIp = settings.LastProxyIp,
                ProxyPort = settings.LastProxyPort > 0 ? settings.LastProxyPort : settings.ProxyPort,
                ActiveDns = settings.LastDnsLabel,
                DirectIp = settings.LastKnownDirectIp
            };

            if (st.IsTunUp)
            {
                st.EngineName = coreRunning ? "sing-box-core.exe" : "sing-box-daemon";
            }
            else if (st.IsLocalProxyUp)
            {
                st.EngineName = "sing-box-core.exe (mixed)";
            }

            if (!ProxyScanner.CanUseLast(settings)) st.ProxyIp = "";
            if (!string.IsNullOrEmpty(st.ProxyIp))
            {
                st.ProxyPingMs = await Socks5Helper.MeasureSocks5Async(st.ProxyIp, st.ProxyPort, 1200).ConfigureAwait(false);
                st.IsProxyReachable = st.ProxyPingMs > 0;
            }


            if (st.IsTunUp)
            {
                st.ExternalIp = await FetchDirectIpAsync().ConfigureAwait(false);
            }
            else if (st.IsLocalProxyUp)
            {
                if (!st.IsVezarusRunning)
                {
                    var direct = await FetchDirectIpAsync().ConfigureAwait(false);
                    if (direct.Success && !string.IsNullOrEmpty(direct.Ip))
                    {
                        st.DirectIp = direct.Ip;
                        settings.LastKnownDirectIp = direct.Ip;
                        ConfigManager.SaveSettings(settings);
                    }
                }
                st.ExternalIp = await FetchProxyIpInfoAsync("127.0.0.1", st.LocalProxyPort).ConfigureAwait(false);
            }
            else if (st.IsProxyReachable)
            {
                if (!st.IsVezarusRunning)
                {
                    var direct = await FetchDirectIpAsync().ConfigureAwait(false);
                    if (direct.Success && !string.IsNullOrEmpty(direct.Ip))
                    {
                        st.DirectIp = direct.Ip;
                        settings.LastKnownDirectIp = direct.Ip;
                        ConfigManager.SaveSettings(settings);
                    }
                }
                st.ExternalIp = await FetchProxyIpInfoAsync(st.ProxyIp, st.ProxyPort).ConfigureAwait(false);
            }
            else
            {
                st.ExternalIp = await FetchDirectIpAsync().ConfigureAwait(false);
            }

            if (st.ExternalIp != null && st.ExternalIp.Success && !string.IsNullOrEmpty(st.DirectIp))
            {
                st.PossibleLeak = (st.IsTunUp || st.IsLocalProxyUp || st.IsProxyReachable) && (st.ExternalIp.Ip == st.DirectIp);
            }

            return st;
        }

        public static async Task<ConnectionStatus> ConnectOrUpdateAsync(Action<string> log, Func<string, bool> confirmOnLeak, bool firstLaunch = false)
        {
            var settings = ConfigManager.LoadSettings();
            if (settings.ProxyMode == WireGuardProfile.Mode)
                return await WireGuardConnection.ConnectAsync(settings, log).ConfigureAwait(false);
            if (WireGuardConnection.IsRunning(settings))
                throw new InvalidOperationException("Сначала отключите WireGuard.");
            string mode = ConfigManager.NormalizeMode(settings.ProxyMode);
            bool useTun = ConfigManager.ModeUsesTun(mode);
            bool useLocalProxy = ConfigManager.ModeUsesLocalProxy(mode);
            int localPort = settings.LocalProxyPort;

            string vez;
            if (firstLaunch && useTun && (SystemController.GetActiveTunInterface() != null ||
                SystemController.IsSingBoxProcessRunning() || SystemController.IsAnyConflictingVpnRunning(out vez)))
                throw new InvalidOperationException("На ПК уже работает VPN. Проверьте его перед подключением Every Proxy.");

            // Если сейчас нет активных VPN, обновим эталонный прямой IP ПК
            if (SystemController.GetActiveTunInterface() == null && !SystemController.IsAnyConflictingVpnRunning(out vez))
            {
                var d = await FetchDirectIpAsync().ConfigureAwait(false);
                if (d.Success && !string.IsNullOrEmpty(d.Ip))
                {
                    settings.LastKnownDirectIp = d.Ip;
                    if (log != null) log("Прямой IP ПК: " + d.Ip);
                }
            }

            // 1. Поиск телефона с Every Proxy
            var endpoint = await ProxyScanner.FindProxyAsync(settings, log).ConfigureAwait(false);
            if (endpoint == null)
                throw new Exception(ProxyScanner.NotFound);

            if (log != null) log(string.Format("[OK] Найден Every Proxy: {0}:{1} (пинг {2} мс)", endpoint.Ip, endpoint.Port, endpoint.PingMs));

            ProxyScanner.EnsureSameNetwork(endpoint);
            // 2. Проверка выходного IP через телефон ДО запуска ядра
            if (log != null) log("Проверка работы VPN на телефоне через SOCKS5...");
            var proxyExt = await FetchProxyIpInfoAsync(endpoint.Ip, endpoint.Port).ConfigureAwait(false);
            if (!proxyExt.Success)
            {
                if (log != null) log("[ПРЕДУПРЕЖДЕНИЕ] Не удалось проверить внешний IP через телефон: " + proxyExt.Error);
                if (firstLaunch)
                {
                    var web = await Socks5Helper.ProbeHttpsViaSocks5Async(endpoint.Ip, endpoint.Port, "www.microsoft.com", 4000).ConfigureAwait(false);
                    if (!web.Reachable)
                        throw new InvalidOperationException("SOCKS5 отвечает, но нет доступа к интернету через телефон. Проверьте интернет и VPN на телефоне.");
                }
            }
            else
            {
                if (log != null) log("[OK] Внешний IP телефона: " + proxyExt.FormatSummary());
                if (!string.IsNullOrEmpty(settings.LastKnownDirectIp) && proxyExt.Ip == settings.LastKnownDirectIp)
                {
                    if (log != null) log("[ВНИМАНИЕ] Внешний IP телефона совпадает с прямым IP компьютера!");
                    if (confirmOnLeak != null && !confirmOnLeak(proxyExt.Ip))
                    {
                        throw new OperationCanceledException("Подключение отменено пользователем (VPN на телефоне не активен).");
                    }
                }
            }

            // 3. Автоподбор рабочего DNS
            var dns = await DnsTester.PickBestWorkingDnsAsync(endpoint.Ip, endpoint.Port, settings.DnsMode, log, firstLaunch).ConfigureAwait(false);

            ProxyScanner.EnsureSameNetwork(endpoint);
            // 4. Сборка, валидация и сохранение config.json
            var bypass = ConfigManager.LoadBypassDomains();
            string logOut = Path.Combine(ConfigManager.InstallDir, "sing-box-core.log");
            string newConfigJson = ConfigManager.BuildConfigJson(endpoint.Ip, endpoint.Port, settings.Mtu, dns, bypass, logOut, mode, localPort);
            string desktopConfigJson = useTun && !firstLaunch ? ConfigManager.BuildConfigJson(endpoint.Ip, endpoint.Port, settings.Mtu, dns, bypass, null, "tun", localPort) : null;
            if (!ConfigManager.ValidateAndSaveConfig(newConfigJson, desktopConfigJson, log))
                throw new Exception("Ошибка проверки конфигурации sing-box check.");

            if (log != null) log("[OK] Конфиг проверен и сохранён (режим: " + mode + ").");

            ProxyScanner.Remember(settings, endpoint);
            settings.LastDnsLabel = dns.Label;
            ConfigManager.SaveSettings(settings);

            // 5. Остановка конфликтующих WireGuard/Amnezia служб (только если нужен TUN) и запуск sing-box
            if (firstLaunch && useTun && SystemController.IsAnyConflictingVpnRunning(out vez))
                throw new InvalidOperationException("На ПК уже работает другой VPN. Проверьте его перед подключением Every Proxy.");
            if (useTun && !firstLaunch) SystemController.StopConflictingVpns(log);
            SystemController.FlushDnsCache();

            string engine = await SystemController.StartSingBoxAsync(mode, localPort, log, firstLaunch).ConfigureAwait(false);
            if (string.IsNullOrEmpty(engine))
            {
                throw new Exception(useTun
                    ? "TUN-адаптер или локальный прокси не запустился. Проверьте журнал sing-box-core.log."
                    : "Локальный прокси не запустился на порту " + localPort + ". Проверьте журнал sing-box-core.log.");
            }

            if (settings.ConnectOnFirstLaunch)
            {
                settings.ConnectOnFirstLaunch = false;
                ConfigManager.SaveSettings(settings);
            }

            if (useLocalProxy && log != null)
            {
                log(string.Format("[OK] Локальный прокси (HTTP + SOCKS5) запущен: 127.0.0.1:{0}", localPort));
            }
            if (useTun && log != null)
            {
                log("[OK] TUN-адаптер запущен (" + engine + ").");
            }

            var finalExt = useTun
                ? await FetchDirectIpAsync().ConfigureAwait(false)
                : await FetchProxyIpInfoAsync("127.0.0.1", localPort).ConfigureAwait(false);
            if (finalExt.Success && log != null)
            {
                log("[OK] Итоговый внешний IP" + (useTun ? " ПК: " : " через локальный прокси: ") + finalExt.FormatSummary());
            }

            return await GetStatusAsync().ConfigureAwait(false);
        }

        public static void DisconnectAll(Action<string> log)
        {
            var settings = ConfigManager.LoadSettings();
            if (settings.ProxyMode == WireGuardProfile.Mode || WireGuardConnection.IsRunning(settings))
            {
                WireGuardConnection.Stop(settings);
                return;
            }
            if (settings.ConnectOnFirstLaunch)
            {
                settings.ConnectOnFirstLaunch = false;
                ConfigManager.SaveSettings(settings);
            }
            SystemController.StopSingBox(log);
            SystemController.FlushDnsCache();
        }

        public static async Task<GoogleCheckReport> CheckGoogleAsync(Action<string> log)
        {
            var settings = ConfigManager.LoadSettings();
            if (settings.ProxyMode == WireGuardProfile.Mode || WireGuardConnection.IsRunning(settings))
            {
                var state = await WireGuardConnection.StatusAsync(settings).ConfigureAwait(false);
                if (!state.IsTunUp) throw new InvalidOperationException("Сначала подключите WireGuard.");
                return await GoogleChecker.CheckDirectAsync("Маршруты Windows при активном WireGuard").ConfigureAwait(false);
            }
            var tun = SystemController.GetActiveTunInterface();
            bool coreRunning = SystemController.IsSingBoxProcessRunning();
            bool localProxyUp = coreRunning && (await Socks5Helper.MeasureSocks5Async("127.0.0.1", settings.LocalProxyPort, 600).ConfigureAwait(false) > 0);

            GoogleCheckReport report;
            if (localProxyUp)
            {
                if (log != null) log(string.Format("Проверка Google-узлов через локальный прокси 127.0.0.1:{0}...", settings.LocalProxyPort));
                report = await GoogleChecker.CheckViaSocks5Async("127.0.0.1", settings.LocalProxyPort, "Локальный прокси 127.0.0.1:" + settings.LocalProxyPort).ConfigureAwait(false);
            }
            else if (tun != null)
            {
                if (log != null) log("Проверка Google-узлов через активный TUN (" + tun.Name + ")...");
                report = await GoogleChecker.CheckDirectAsync("TUN " + tun.Name).ConfigureAwait(false);
            }
            else
            {
                int phonePort = settings.LastProxyPort > 0 ? settings.LastProxyPort : settings.ProxyPort;
                if (ProxyScanner.CanUseLast(settings) && await Socks5Helper.MeasureSocks5Async(settings.LastProxyIp, phonePort, 1000).ConfigureAwait(false) > 0)
                {
                    if (log != null) log(string.Format("Проверка Google-узлов напрямую через телефон {0}:{1}...", settings.LastProxyIp, phonePort));
                    report = await GoogleChecker.CheckViaSocks5Async(settings.LastProxyIp, phonePort, "Телефон " + settings.LastProxyIp + ":" + phonePort).ConfigureAwait(false);
                }
                else
                {
                    if (log != null) log("Прокси и TUN не запущены. Проверка Google-узлов через текущее прямое подключение ПК...");
                    report = await GoogleChecker.CheckDirectAsync("Прямое подключение ПК").ConfigureAwait(false);
                }
            }

            if (log != null)
            {
                if (report.ExternalIp != null && report.ExternalIp.Success)
                {
                    log("[ИНФО] Внешний IP (" + report.TargetLabel + "): " + report.ExternalIp.FormatSummary());
                }
                foreach (var r in report.Results)
                {
                    if (r.Reachable)
                        log(string.Format("  [OK] {0} -> HTTP {1} ({2} мс)", r.Host, r.StatusCode, r.LatencyMs));
                    else
                        log(string.Format("  [ОШИБКА] {0} -> {1}", r.Host, r.Error));
                }
                log(string.Format("Итог проверки Google: {0} из {1} узлов доступны.", report.PassedCount, report.TotalCount));
            }

            return report;
        }

        public static async Task RunWatchdogAsync()
        {
            string logFile = Path.Combine(ConfigManager.InstallDir, "watchdog.log");
            SystemController.RotateLogIfTooLarge(logFile, 512 * 1024);
            Action<string> writeLog = msg =>
            {
                try { File.AppendAllText(logFile, string.Format("[{0:yyyy-MM-dd HH:mm:ss}] {1}\r\n", DateTime.Now, msg), Encoding.UTF8); } catch { }
            };

            var settings = ConfigManager.LoadSettings();
            if (!settings.WatchdogEnabled || settings.ProxyMode == WireGuardProfile.Mode || WireGuardConnection.IsRunning(settings)) return;

            string mode = ConfigManager.NormalizeMode(settings.ProxyMode);
            bool needTun = ConfigManager.ModeUsesTun(mode);
            bool needLocalProxy = ConfigManager.ModeUsesLocalProxy(mode);

            int port = settings.LastProxyPort > 0 ? settings.LastProxyPort : settings.ProxyPort;
            bool tunUp = SystemController.GetActiveTunInterface() != null;
            bool coreRunning = SystemController.IsSingBoxProcessRunning();
            bool localProxyUp = coreRunning && (await Socks5Helper.MeasureSocks5Async("127.0.0.1", settings.LocalProxyPort, 600).ConfigureAwait(false) > 0);
            long ping = ProxyScanner.CanUseLast(settings)
                ? await Socks5Helper.MeasureSocks5Async(settings.LastProxyIp, port, 1200).ConfigureAwait(false)
                : -1;

            bool modeHealthy = (!needTun || tunUp) && (!needLocalProxy || localProxyUp);
            if (modeHealthy && ping > 0) return;

            // В режиме TUN, если работает сторонний WireGuard/VezarusPro и sing-box не запущен — не мешаем
            string vez;
            if (needTun && !tunUp && SystemController.IsAnyConflictingVpnRunning(out vez)) return;

            writeLog("Обнаружен сбой связи (mode=" + mode + ", TUN=" + tunUp + ", localProxy=" + localProxyUp + ", ping=" + ping + "). Запуск автообновления...");
            try
            {
                await ConnectOrUpdateAsync(writeLog, null).ConfigureAwait(false);
                writeLog("Автообновление успешно завершено.");
            }
            catch (Exception ex)
            {
                writeLog("Автообновление не удалось: " + ex.Message);
            }
        }
    }
}
