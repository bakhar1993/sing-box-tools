using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading.Tasks;
using SingBoxEveryProxy;

class NetworkTests
{
    static int count;

    static void Check(bool ok, string description)
    {
        if (!ok) throw new Exception(description);
        ++count;
        Console.WriteLine("OK " + description);
    }

    static ProxyEndpoint Find(AppSettings settings, HomeLan lan, string ip, int port, string[] neighbors, HashSet<string> calls)
    {
        return ProxyScanner.FindOnLanAsync(settings, new List<HomeLan> { lan },
            index => neighbors.ToList(), (candidate, p, timeout) =>
            {
                calls.Add(candidate);
                return Task.FromResult(candidate == ip && port == p ? 12L : -1L);
            }, null).GetAwaiter().GetResult();
    }

    static async Task<long> Greeting(byte method)
    {
        var server = new TcpListener(IPAddress.Loopback, 0);
        server.Start();
        try
        {
            var ping = Socks5Helper.MeasureSocks5Async("127.0.0.1", ((IPEndPoint)server.LocalEndpoint).Port, 1500);
            using (var client = await server.AcceptTcpClientAsync())
            {
                var stream = client.GetStream();
                for (int i = 0; i < 3; i++) if (stream.ReadByte() < 0) throw new EndOfStreamException();
                stream.WriteByte(5);
                await Task.Delay(80);
                stream.WriteByte(method);
                return await ping;
            }
        }
        finally { server.Stop(); }
    }

    static void Main(string[] args)
    {
        var a = new HomeLan("wifi", 1, "192.168.1.10", "255.255.255.0", new[] { "192.168.1.1" }, "routerA");
        var b = new HomeLan("wifi", 1, "192.168.1.11", "255.255.255.0", new[] { "192.168.1.1" }, "routerB");
        var small = new HomeLan("wifi", 1, "10.0.0.67", "255.255.255.192", new[] { "10.0.0.65" });
        var large = new HomeLan("wifi", 1, "172.19.2.90", "255.255.254.0", new string[0]);
        Check(a.Key != b.Key, "two routers with identical subnets");
        Check(!a.Accepts("192.168.1.10") && !a.Accepts("192.168.1.1") && !a.Accepts("192.168.1.255") && !a.Accepts("192.168.1.0"), "host exclusions");
        Check(small.Nearby().Count() == 60 && !small.Accepts("10.0.0.64") && !small.Accepts("10.0.0.127"), "/26 bounds");
        Check(large.Accepts("172.19.3.22") && !large.Accepts("172.19.4.22"), "/23 mask");
        var s = JsonHelper.Deserialize<AppSettings>("{\"LastProxyIp\":\"192.168.1.20\",\"ProxyPort\":1080}");
        var calls = new HashSet<string>();
        var none = new string[0];
        var first = Find(s, a, "192.168.1.20", 1080, none, calls);
        Check(first != null && calls.Count == 1, "legacy settings");
        var legacyGateway = JsonHelper.Deserialize<AppSettings>("{\"GatewayDir\":\"unused\",\"AutoSyncGateway\":true,\"ProxyMode\":\"tun_proxy\",\"LocalProxyPort\":10809}");
        Check(legacyGateway.ProxyMode == "tun_proxy" && legacyGateway.LocalProxyPort == 10809 &&
            !JsonHelper.SerializePretty(legacyGateway).Contains("Gateway"), "legacy settings without removed integration");
        ProxyScanner.Remember(s, first);
        ProxyScanner.SetAddresses(s, a, "192.168.1.20, 192.168.3.25");
        calls.Clear();
        var second = Find(s, a, "192.168.3.25", 1081, none, calls);
        Check(second != null && second.Port == 1081 && calls.Count == 2, "explicit routed phone on fallback port");
        Check(Find(s, a, "192.168.1.81", 1080, new[] { "192.168.1.81" }, calls) == null && calls.Count == 2, "isolation and pinned list");
        var third = Find(s, b, "192.168.1.55", 1080, new[] { "192.168.1.55" }, calls);
        Check(third != null, "other router ignores pinned list");
        ProxyScanner.Remember(s, third);
        s = JsonHelper.Deserialize<AppSettings>(JsonHelper.SerializePretty(s));
        Check(ProxyScanner.Profile(s, a.Key).LastIp == first.Ip && ProxyScanner.Profile(s, b.Key).LastIp == third.Ip, "save and restore both routers");
        Check(Find(s, b, "192.168.1.51", 1080, none, calls) != null, "DHCP address changed");
        Check(Find(s, large, "172.19.3.22", 1080, new[] { "172.19.3.22" }, calls) != null, "ARP outside local /24");
        calls.Clear();
        Check(Find(s, small, null, 1080, new[] { "10.0.1.55" }, calls) == null && calls.Count == 60, "no automatic search outside subnet");
        foreach (var ip in new[] { "127.0.0.1", "8.8.8.8", "192.168.1.10", "192.168.1.1", "192.168.1.0", "10.0.1", "::1", "x", "10.1.1.1 10.1.1.2 10.1.1.3" })
        {
            bool refused = false;
            try { ProxyScanner.SetAddresses(s, a, ip); } catch (ArgumentException) { refused = true; }
            Check(refused, "reject " + ip);
        }
        var pending = new HomeLan("wifi", 1, "10.0.0.5", "255.255.255.0", none, null);
        bool failedClosed = false;
        calls.Clear();
        try { Find(s, pending, "10.0.0.12", 1080, none, calls); } catch (InvalidOperationException) { failedClosed = true; }
        Check(failedClosed && calls.Count == 0, "missing gateway identity");
        ProxyScanner.Remember(s, second);
        var order = new List<string>();
        var winner = ProxyScanner.FindOnLanAsync(s, new List<HomeLan> { a }, index => none.ToList(),
            (candidate, p, timeout) => { order.Add(candidate + ":" + p); return Task.FromResult(1L); }, null).GetAwaiter().GetResult();
        Check(order.Count == 1 && order[0] == "192.168.3.25:1080" && winner.Port == 1080, "preferred phone and primary port");
        Check(Greeting(0).GetAwaiter().GetResult() > 0, "fragmented SOCKS5 greeting");
        Check(Greeting(2).GetAwaiter().GetResult() < 0, "authentication required");
        foreach (string mode in new[] { "tun", "tun_proxy", "local_proxy" })
        {
            var json = ConfigManager.BuildConfigJson(second.Ip, second.Port, 1400,
                DnsTester.GetAllOptions().First(x => x.Id == "tcp_1111"), new List<string>(), null, mode, 10808);
            string raw = json.Replace("\\/", "/");
            Check(raw.Contains(second.Ip + "/32") == (mode != "local_proxy") &&
                raw.Contains("127.0.0.1") == (mode != "tun") && raw.Contains("\"server_port\": 1081"), mode);
            File.WriteAllText("build/" + mode + ".json", json, new UTF8Encoding(false));
        }
        WireGuardTests.Run(Check);
        if (args.Contains("--live"))
        {
            var lan = ProxyScanner.Active();
            var live = ConfigManager.LoadSettings();
            ProxyScanner.SetAddresses(live, lan, live.LastProxyIp);
            live.ProxyPort = live.LastProxyPort;
            live.FallbackPorts = "";
            var result = ProxyScanner.FindProxyAsync(live, Console.WriteLine).GetAwaiter().GetResult();
            Check(result != null, "saved endpoint handshake");
            ProxyScanner.EnsureSameNetwork(result);
            Check(NetworkCheck.RunAsync(lan, result.Ip, result.Port, Console.WriteLine).GetAwaiter().GetResult(), "live HTTPS");
        }
        Console.WriteLine("Passed: " + count);
    }
}
