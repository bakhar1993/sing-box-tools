using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Threading.Tasks;

namespace SingBoxEveryProxy
{
    // Диапазон Wi-Fi не определяет маршрут. Учитываем адрес и маску интерфейса.
    internal sealed class HomeLan
    {
        internal readonly string Name, LocalIp, Key, Mask;
        internal readonly int Index;
        internal readonly bool HasGateway;
        private readonly uint local, mask;
        private readonly HashSet<string> excluded;

        private static uint Number(IPAddress ip)
        {
            byte[] b = ip.GetAddressBytes();
            return ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
        }

        internal static bool IsPrivate(string value)
        {
            IPAddress ip;
            if (!IPAddress.TryParse(value, out ip) || ip.AddressFamily != AddressFamily.InterNetwork ||
                ip.ToString() != value) return false;
            var b = ip.GetAddressBytes();
            return b[0] == 10 || (b[0] == 172 && b[1] >= 16 && b[1] <= 31) ||
                   (b[0] == 192 && b[1] == 168);
        }

        internal HomeLan(string name, int index, string ip, string netmask, IEnumerable<string> skip, string gatewayId = "")
        {
            Name = name;
            Index = index;
            HasGateway = gatewayId == null || !gatewayId.StartsWith("local-");
            LocalIp = ip;
            Mask = netmask;
            local = Number(IPAddress.Parse(ip));
            mask = Number(IPAddress.Parse(netmask));
            excluded = new HashSet<string>(skip);
            excluded.Add(ip);
            Key = gatewayId == null ? null : (local & mask).ToString("X8") + "-" + mask.ToString("X8") + "-" + gatewayId;
        }

        internal bool CanTarget(string ip)
        {
            if (!IsPrivate(ip) || excluded.Contains(ip)) return false;
            uint n = Number(IPAddress.Parse(ip));
            return (n & mask) != (local & mask) || Accepts(ip);
        }

        internal bool Accepts(string ip)
        {
            if (!IsPrivate(ip) || excluded.Contains(ip) || mask == 0) return false;
            uint n = Number(IPAddress.Parse(ip));
            return (n & mask) == (local & mask) && (n & ~mask) != 0 && (n & ~mask) != ~mask;
        }

        // Не расширяем старый поиск на всю крупную подсеть. Для неё есть ARP и явные адреса.
        internal IEnumerable<string> Nearby()
        {
            string prefix = LocalIp.Substring(0, LocalIp.LastIndexOf('.') + 1);
            for (int i = 1; i < 255; ++i)
                if (Accepts(prefix + i)) yield return prefix + i;
        }

        [DllImport("iphlpapi.dll")]
        private static extern int SendARP(uint destination, uint source, [Out] byte[] mac, ref int length);

        private static string IdentifyGateway(int index, string gateway, IPAddress source)
        {
            if (string.IsNullOrEmpty(gateway)) return "local-" + index;
            string mac;
            if (!NativeMethods.GetArpTable(index).TryGetValue(gateway, out mac))
            {
                // На новом подключении кэш соседей ещё пуст. Не создаём временный профиль.
                byte[] bytes = new byte[8];
                int size = bytes.Length;
                if (SendARP(BitConverter.ToUInt32(IPAddress.Parse(gateway).GetAddressBytes(), 0),
                    BitConverter.ToUInt32(source.GetAddressBytes(), 0), bytes, ref size) != 0 ||
                    size < 1 || size > bytes.Length || !bytes.Take(size).Any(x => x != 0)) return null;
                mac = BitConverter.ToString(bytes, 0, size);
            }
            using (var hash = System.Security.Cryptography.SHA256.Create())
                return gateway + "-" + BitConverter.ToString(hash.ComputeHash(System.Text.Encoding.ASCII.GetBytes(mac)), 0, 8);
        }

        internal static List<HomeLan> Current()
        {
            var result = new List<HomeLan>();
            var skip = new HashSet<string>();
            foreach (var adapter in NetworkInterface.GetAllNetworkInterfaces()
                .Where(a => a.OperationalStatus == OperationalStatus.Up)
                .OrderBy(a => a.NetworkInterfaceType == NetworkInterfaceType.Wireless80211 ? 0 : 1))
            {
                try
                {
                    var p = adapter.GetIPProperties();
                    foreach (var a in p.UnicastAddresses) skip.Add(a.Address.ToString());
                    if (adapter.NetworkInterfaceType != NetworkInterfaceType.Wireless80211 &&
                        adapter.NetworkInterfaceType != NetworkInterfaceType.Ethernet) continue;
                    string desc = (adapter.Name + " " + adapter.Description).ToLowerInvariant();
                    if (new[] { "wintun", "sb-tun", "sing-tun", "wireguard", "tailscale", "vezarus",
                                "bluetooth", "virtual", "vpn", "tap-windows", "zerotier" }.Any(desc.Contains)) continue;
                    var gateways = p.GatewayAddresses.Where(g => g.Address.AddressFamily == AddressFamily.InterNetwork)
                        .Select(g => g.Address.ToString()).ToList();
                    foreach (var a in p.UnicastAddresses)
                    {
                        if (!IsPrivate(a.Address.ToString()) || a.IPv4Mask == null) continue;
                        string id = IdentifyGateway(p.GetIPv4Properties().Index, gateways.FirstOrDefault(), a.Address);
                        result.Add(new HomeLan(adapter.Name, p.GetIPv4Properties().Index, a.Address.ToString(),
                            a.IPv4Mask.ToString(), gateways, id));
                    }
                }
                catch (NetworkInformationException) { } // интерфейс исчез во время переключения
            }
            foreach (var lan in result) lan.excluded.UnionWith(skip);
            return result.OrderBy(n => n.HasGateway ? 0 : 1).ToList();
        }
    }

    public static class ProxyScanner
    {
        public const string NotFound = "Every Proxy не отвечает. Проверьте адрес и порт SOCKS5 на телефоне. " +
            "Проверьте связь между диапазонами и изоляцию клиентов на роутере. " +
            "Если адрес изменился, откройте вкладку «Сеть Wi-Fi».";

        internal static string[] ParseAddresses(string text)
        {
            var ips = (text ?? "").Split(new[] { ',', ';', ' ', '\r', '\n', '\t' },
                StringSplitOptions.RemoveEmptyEntries).Distinct().ToArray();
            if (ips.Length > 2 || ips.Any(ip => !HomeLan.IsPrivate(ip)))
                throw new ArgumentException("Укажите один или два локальных IPv4-адреса через запятую, без порта.");
            return ips;
        }

        internal static List<int> Ports(AppSettings settings)
        {
            var ports = new List<int> { settings.ProxyPort };
            foreach (var str in (settings.FallbackPorts ?? "").Split(',', ';', ' '))
            {
                int port;
                if (int.TryParse(str, out port) && port > 0 && port <= 65535 && !ports.Contains(port))
                    ports.Add(port);
            }
            return ports;
        }

        internal static PhoneProfile Profile(AppSettings settings, string key)
        {
            if (settings.PhoneNetworks == null) settings.PhoneNetworks = new Dictionary<string, PhoneProfile>();
            PhoneProfile saved;
            if (settings.PhoneNetworks.TryGetValue(key, out saved) && saved != null) return saved;
            return new PhoneProfile();
        }

        internal static void SetAddresses(AppSettings settings, HomeLan lan, string input)
        {
            var addresses = ParseAddresses(input);
            if (addresses.Any(ip => !lan.CanTarget(ip)))
                throw new ArgumentException("Введите IP телефона. Адрес ПК или роутера не подходит.");
            var profile = Profile(settings, lan.Key);
            profile.Addresses = string.Join(", ", addresses);
            settings.PhoneNetworks[lan.Key] = profile;
        }

        internal static void Remember(AppSettings settings, ProxyEndpoint endpoint)
        {
            var profile = Profile(settings, endpoint.NetworkKey);
            profile.LastIp = endpoint.Ip;
            profile.LastPort = endpoint.Port;
            settings.PhoneNetworks[endpoint.NetworkKey] = profile;
            settings.LastNetwork = endpoint.NetworkKey;
            settings.LastProxyIp = endpoint.Ip;
            settings.LastProxyPort = endpoint.Port;
        }

        internal static HomeLan Active()
        {
            var lan = HomeLan.Current().FirstOrDefault();
            if (lan == null) throw new InvalidOperationException("Нет домашнего IPv4-адреса на Wi-Fi или Ethernet.");
            if (lan.Key == null) throw new InvalidOperationException("Роутер не отвечает. Проверьте Wi-Fi и повторите попытку.");
            return lan;
        }

        internal static void EnsureSameNetwork(ProxyEndpoint endpoint)
        {
            var current = Active();
            if (current.Key != endpoint.NetworkKey)
                throw new InvalidOperationException("Сеть изменилась во время подключения. Повторите проверку.");
        }

        internal static bool CanUseLast(AppSettings settings)
        {
            var lan = HomeLan.Current().FirstOrDefault();
            if (lan == null || lan.Key == null || (!string.IsNullOrEmpty(settings.LastNetwork) && settings.LastNetwork != lan.Key)) return false;
            var allowed = ParseAddresses(Profile(settings, lan.Key).Addresses);
            return (allowed.Length == 0 || allowed.Contains(settings.LastProxyIp)) &&
                   Ports(settings).Contains(settings.LastProxyPort > 0 ? settings.LastProxyPort : settings.ProxyPort) &&
                   (allowed.Length > 0 ? lan.CanTarget(settings.LastProxyIp) : lan.Accepts(settings.LastProxyIp));
        }

        public static Task<ProxyEndpoint> FindProxyAsync(AppSettings settings, Action<string> log)
        {
            return FindOnLanAsync(settings, HomeLan.Current(), index => NativeMethods.GetArpTable(index).Keys.ToList(),
                Socks5Helper.MeasureSocks5Async, log);
        }

        internal static async Task<ProxyEndpoint> FindOnLanAsync(AppSettings settings, List<HomeLan> networks,
            Func<int, List<string>> neighbors, Func<string, int, int, Task<long>> measure, Action<string> log)
        {
            if (networks.Count == 0) throw new InvalidOperationException("Нет домашнего IPv4-адреса на Wi-Fi или Ethernet.");
            var lan = networks[0];
            if (lan.Key == null) throw new InvalidOperationException("Роутер не отвечает. Проверьте Wi-Fi и повторите попытку.");
            var profile = Profile(settings, lan.Key);
            var allowed = ParseAddresses(profile.Addresses);
            string last = profile.LastIp;
            if (string.IsNullOrEmpty(last) && string.IsNullOrEmpty(settings.LastNetwork))
                last = settings.LastProxyIp;
            var known = (allowed.Length > 0 ? allowed.Where(lan.CanTarget) : new[] { last }.Where(lan.Accepts))
                .OrderByDescending(ip => ip == last).ToList();
            if (allowed.Length > 0 && known.Count == 0)
                throw new InvalidOperationException("Адрес ПК, роутера или служебный адрес не подходит. " +
                    "Проверьте IP в Every Proxy или очистите поле для автопоиска.");
            if (log != null) log("Сеть ПК: " + lan.Name + " (" + lan.LocalIp + ").");
            if (log != null && known.Any(ip => !lan.Accepts(ip)))
                log("Телефон в другой подсети. Для связи нужен маршрут через роутер и доступ к порту SOCKS5.");
            var ports = Ports(settings);
            for (int attempt = 0; attempt < 2; ++attempt)
            {
                foreach (int port in ports)
                {
                    foreach (var ip in known)
                    {
                        long ping = await measure(ip, port, 2200).ConfigureAwait(false);
                        if (ping > 0) return new ProxyEndpoint { NetworkKey = lan.Key, Ip = ip, Port = port, PingMs = ping };
                    }
                }
                if (allowed.Length > 0) continue;

                var nearby = neighbors(lan.Index).Where(lan.Accepts).Distinct().Take(254).Except(known).ToList();
                var remaining = lan.Nearby().Except(nearby).Except(known).ToList();
                if (log != null) log("Поиск телефона в домашней сети, попытка " + (attempt + 1) + " из 2.");
                foreach (int port in ports)
                {
                    var result = await ProbeAsync(lan, nearby, port, 1200, measure).ConfigureAwait(false);
                    if (result != null) return result;
                    if (attempt == 0 && port != settings.ProxyPort) continue;
                    result = await ProbeAsync(lan, remaining, port, 1500, measure).ConfigureAwait(false);
                    if (result != null) return result;
                }
            }
            return null;
        }

        private static async Task<ProxyEndpoint> ProbeAsync(HomeLan lan, List<string> ips, int port, int timeout,
            Func<string, int, int, Task<long>> measure)
        {
            for (int i = 0; i < ips.Count; i += 48)
            {
                var tasks = ips.Skip(i).Take(48).Select(async ip =>
                {
                    long ping = await measure(ip, port, timeout).ConfigureAwait(false);
                    return ping > 0 ? new ProxyEndpoint { NetworkKey = lan.Key, Ip = ip, Port = port, PingMs = ping } : null;
                }).ToList();
                while (tasks.Count > 0)
                {
                    var done = await Task.WhenAny(tasks).ConfigureAwait(false);
                    tasks.Remove(done);
                    var result = await done.ConfigureAwait(false);
                    if (result != null) return result;
                }
            }
            return null;
        }
    }
}
