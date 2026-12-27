using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.IO;
using System.Security.Cryptography;

namespace SingBoxEveryProxy
{
    internal sealed class WireGuardProfile
    {
        internal const string Mode = "wireguard";
        internal const string InterfaceName = "sb-wg";
        internal const string TunIPv4 = "172.29.231.1";
        internal const string EndpointTag = "vpn-wg";
        internal readonly Dictionary<string, object> Endpoint;
        internal readonly string[] Routes;
        internal readonly string[] Dns;
        internal readonly int Mtu;
        internal bool AllIPv4 { get { return Routes.Contains("0.0.0.0/0") ||
            (Routes.Contains("0.0.0.0/1") && Routes.Contains("128.0.0.0/1")); } }

        private WireGuardProfile(Dictionary<string, string> local, Dictionary<string, string> peer)
        {
            var addresses = Prefixes(Required(local, "Address"), true);
            Routes = Prefixes(Required(peer, "AllowedIPs"), false);
            var families = addresses.Select(a => a.Contains(":")).Distinct().ToArray();
            Routes = Routes.Where(r => families.Contains(r.Contains(":"))).ToArray();
            if (Routes.Length == 0) throw new FormatException("Сети AllowedIPs не подходят к адресам Interface.");
            Mtu = OptionalNumber(local, "MTU", 1400, 1280, 9000);
            string dns;
            Dns = local.TryGetValue("DNS", out dns)
                ? Items(dns).Where(IsAddress).Where(ip => families.Contains(ip.Contains(":"))).ToArray()
                : new string[0];
            if (local.ContainsKey("DNS") && Dns.Length == 0)
                throw new FormatException("В DNS нужен IP-адрес, доступный через этот профиль.");
            if (Dns.Length == 0 && AllIPv4) Dns = new[] { "1.1.1.1" };
            Dns = Dns.Where(ip => Routes.Any(route => Covers(route, ip))).ToArray();
            if (local.ContainsKey("DNS") && Dns.Length == 0)
                throw new FormatException("DNS из профиля недоступен через сети AllowedIPs. Проверьте адрес DNS и маршруты у провайдера.");

            string remote = Required(peer, "Endpoint");
            int last = remote.LastIndexOf(':');
            if (last < 1) throw new FormatException("В Endpoint нужны адрес сервера и порт.");
            string host = remote.Substring(0, last);
            if (host.StartsWith("[") && host.EndsWith("]"))
                host = host.Substring(1, host.Length - 2);
            if (Uri.CheckHostName(host) == UriHostNameType.Unknown)
                throw new FormatException("Некорректный адрес сервера в Endpoint.");

            var remotePeer = new Dictionary<string, object> {
                { "address", host }, { "port", Number(remote.Substring(last + 1), "Endpoint", 1, 65535) },
                { "public_key", Key(peer, "PublicKey") }, { "allowed_ips", Routes }
            };
            if (peer.ContainsKey("PresharedKey")) remotePeer["pre_shared_key"] = Key(peer, "PresharedKey");
            string interval;
            if (peer.TryGetValue("PersistentKeepalive", out interval) &&
                !string.Equals(interval, "off", StringComparison.OrdinalIgnoreCase))
                remotePeer["persistent_keepalive_interval"] = Number(interval, "PersistentKeepalive", 0, 65535);

            Endpoint = new Dictionary<string, object> {
                { "type", "wireguard" }, { "tag", EndpointTag }, { "system", false },
                { "address", addresses }, { "mtu", Mtu }, { "private_key", Key(local, "PrivateKey") },
                { "peers", new[] { remotePeer } }
            };
            if (local.ContainsKey("ListenPort")) Endpoint["listen_port"] = Number(local["ListenPort"], "ListenPort", 0, 65535);
            if (!IsAddress(host)) Endpoint["domain_resolver"] = "bootstrap";
        }

        internal static WireGuardProfile Parse(string source)
        {
            if (string.IsNullOrWhiteSpace(source) || source.Length > 65536)
                throw new FormatException("Ожидается текстовый профиль WireGuard до 64 КБ.");
            var local = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            var peer = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            Dictionary<string, string> section = null;
            bool seenLocal = false, seenPeer = false;
            using (var input = new StringReader(source.TrimStart('\uFEFF')))
            {
                string raw;
                while ((raw = input.ReadLine()) != null)
                {
                    var line = raw.Split('#')[0].Trim();
                    if (line.Length == 0 || line.StartsWith(";")) continue;
                    if (line.Equals("[Interface]", StringComparison.OrdinalIgnoreCase))
                    {
                        if (seenLocal) throw new FormatException("Профиль должен содержать один раздел Interface.");
                        seenLocal = true;
                        section = local;
                        continue;
                    }
                    if (line.Equals("[Peer]", StringComparison.OrdinalIgnoreCase))
                    {
                        if (seenPeer) throw new FormatException("Для подключения выберите профиль с одним сервером Peer.");
                        seenPeer = true;
                        section = peer;
                        continue;
                    }
                    int pos = line.IndexOf('=');
                    if (section == null || pos < 1) throw new FormatException("Проверьте разделы Interface и Peer в файле WireGuard.");
                    string name = line.Substring(0, pos).Trim();
                    string value = line.Substring(pos + 1).Trim();
                    var fields = section == local
                        ? new[] { "PrivateKey", "Address", "ListenPort", "MTU", "DNS" }
                        : new[] { "PublicKey", "PresharedKey", "Endpoint", "AllowedIPs", "PersistentKeepalive" };
                    if (!fields.Contains(name, StringComparer.OrdinalIgnoreCase))
                        throw new FormatException("Нужен стандартный профиль WireGuard без команд, специальных таблиц маршрутов и расширений AmneziaWG.");
                    if (section.ContainsKey(name))
                    {
                        if (!new[] { "Address", "AllowedIPs", "DNS" }.Contains(name, StringComparer.OrdinalIgnoreCase))
                            throw new FormatException("В профиле повторяется параметр " + name + ".");
                        value = section[name] + "," + value;
                    }
                    section[name] = value;
                }
            }
            return new WireGuardProfile(local, peer);
        }

        private static string Required(Dictionary<string,string> values, string name)
        {
            string value;
            if (!values.TryGetValue(name, out value) || value.Length == 0)
                throw new FormatException("В профиле отсутствует " + name + ".");
            return value;
        }

        private static string Key(Dictionary<string,string> values, string name)
        {
            string key = Required(values, name);
            byte[] bytes;
            try { bytes = Convert.FromBase64String(key); }
            catch (FormatException) { bytes = new byte[0]; }
            bool valid = bytes.Length == 32 && bytes.Any(b => b != 0);
            Array.Clear(bytes, 0, bytes.Length);
            if (!valid) throw new FormatException("Некорректный ключ " + name + ".");
            return key;
        }

        private static int Number(string value, string name, int min, int max)
        {
            int n;
            if (!int.TryParse(value, out n) || n < min || n > max)
                throw new FormatException("Проверьте значение " + name + ".");
            return n;
        }

        private static int OptionalNumber(Dictionary<string,string> values, string name, int fallback, int min, int max)
        {
            string value;
            return values.TryGetValue(name, out value) ? Number(value, name, min, max) : fallback;
        }

        private static bool Covers(string route, string address)
        {
            string[] parts = route.Split('/');
            byte[] network = IPAddress.Parse(parts[0]).GetAddressBytes();
            byte[] ip = IPAddress.Parse(address).GetAddressBytes();
            if (network.Length != ip.Length) return false;
            int bits = int.Parse(parts[1]);
            for (int i = 0; i < network.Length && bits > 0; i++, bits -= 8)
            {
                int mask = 255 << (8 - Math.Min(bits, 8));
                if ((network[i] & mask) != (ip[i] & mask)) return false;
            }
            return true;
        }

        private static bool IsAddress(string value)
        {
            IPAddress ip;
            return IPAddress.TryParse(value, out ip) && (ip.AddressFamily == AddressFamily.InterNetworkV6 ||
                ip.ToString() == value);
        }

        private static IEnumerable<string> Items(string value)
        {
            return value.Split(',').Select(x => x.Trim()).Where(x => x.Length > 0);
        }

        private static string[] Prefixes(string input, bool host)
        {
            var values = new List<string>();
            foreach (var item in Items(input))
            {
                var parts = item.Split('/');
                if (parts.Length > 2 || !IsAddress(parts[0]) || (!host && parts.Length < 2))
                    throw new FormatException("Проверьте адреса и маски в Address и AllowedIPs.");
                int max = parts[0].Contains(":") ? 128 : 32;
                int prefix = parts.Length == 2 ? Number(parts[1], "маски сети", 0, max) : max;
                values.Add(IPAddress.Parse(parts[0]) + "/" + prefix);
            }
            if (values.Count == 0) throw new FormatException("Заполните Address и AllowedIPs.");
            return values.Distinct().ToArray();
        }

        internal string BuildConfig()
        {
            var v4 = Routes.Any(x => !x.Contains(":"));
            var v6 = Routes.Any(x => x.Contains(":"));
            var tunAddresses = new List<string>();
            bool blockIPv6 = AllIPv4 && !v6;
            if (v4) tunAddresses.Add(TunIPv4 + "/30");
            if (v6 || blockIPv6) tunAddresses.Add("fd36:ab92:4371::1/126");
            var inbound = new Dictionary<string,object> {
                { "type", "tun" }, { "tag", "vpn-in" }, { "interface_name", InterfaceName },
                { "address", tunAddresses }, { "mtu", Mtu }, { "auto_route", true },
                { "strict_route", Dns.Length > 0 }, { "dns_mode", Dns.Length > 0 ? "hijack" : "disabled" },
                { "route_address", blockIPv6 ? Routes.Concat(new[] { "::/0" }).ToArray() : Routes }, { "stack", "mixed" }
            };
            var servers = new List<object> { new { type = "local", tag = "bootstrap" } };
            var rules = new List<object>();
            for (int i = 0; i < Dns.Length; i++)
                servers.Add(new { type = "udp", tag = "wg-dns-" + i, server = Dns[i], detour = EndpointTag });
            if (Dns.Length > 0)
                rules.Add(new { port = 53, action = "hijack-dns" });
            if (blockIPv6)
                rules.Add(new { ip_version = 6, action = "reject" });
            return JsonHelper.SerializePretty(new {
                log = new { disabled = true },
                endpoints = new[] { Endpoint },
                inbounds = new[] { inbound },
                dns = new { servers, final = Dns.Length > 0 ? "wg-dns-0" : "bootstrap",
                    strategy = v4 && v6 ? "prefer_ipv4" : v4 ? "ipv4_only" : "ipv6_only" },
                route = new { auto_detect_interface = true, default_domain_resolver = "bootstrap", rules, final = EndpointTag }
            });
        }
    }

    internal static class WireGuardStore
    {
        internal static readonly string FilePath = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SingBoxEveryProxy", "profile.dpapi");

        internal static void Save(string profile, string path)
        {
            var bytes = Encoding.UTF8.GetBytes(profile);
            string temporary = path + "." + Guid.NewGuid().ToString("N");
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(path));
                File.WriteAllBytes(temporary, ProtectedData.Protect(bytes, null, DataProtectionScope.CurrentUser));
                if (File.Exists(path)) File.Replace(temporary, path, null);
                else File.Move(temporary, path);
            }
            finally
            {
                Array.Clear(bytes, 0, bytes.Length);
                if (File.Exists(temporary)) File.Delete(temporary);
            }
        }

        internal static WireGuardProfile Load(string path)
        {
            if (!File.Exists(path)) throw new InvalidOperationException("Выберите файл .conf на вкладке «WireGuard».");
            var data = ProtectedData.Unprotect(File.ReadAllBytes(path), null, DataProtectionScope.CurrentUser);
            try { return WireGuardProfile.Parse(Encoding.UTF8.GetString(data)); }
            finally { Array.Clear(data, 0, data.Length); }
        }
    }
}
