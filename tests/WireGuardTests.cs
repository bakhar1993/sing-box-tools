using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading.Tasks;
using SingBoxEveryProxy;

internal static class WireGuardTests
{
    private static string[] GeneratePair(string exe)
    {
        string output;
        if (SystemController.RunHiddenProcess(exe, "generate wg-keypair", Environment.CurrentDirectory, 10000, out output) != 0)
            throw new Exception("Test key generation failed.");
        var keys = output.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries)
            .Select(line => line.Substring(line.IndexOf(':') + 1).Trim()).ToArray();
        if (keys.Length != 2 || keys.Any(k => k.Length != 44)) throw new Exception("Unexpected key format.");
        return keys;
    }

    private static int FreePort()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        try { return ((IPEndPoint)listener.LocalEndpoint).Port; }
        finally { listener.Stop(); }
    }

    private static void Shutdown(Process p)
    {
        if (p == null) return;
        try { if (!p.HasExited) { p.Kill(); p.WaitForExit(3000); } }
        finally { p.Dispose(); }
    }

    internal static void Run(Action<bool,string> check)
    {
        string exe = Path.GetFullPath("sing-box-core.exe");
        var client = GeneratePair(exe);
        var server = GeneratePair(exe);
        int udpPort;
        using (var udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0)))
            udpPort = ((IPEndPoint)udp.Client.LocalEndPoint).Port;
        var source = "[Interface]\nPrivateKey = " + client[0] +
            "\nAddress = 10.77.0.2/32\nDNS = 10.77.0.1\nMTU=1380\n[Peer]\nPublicKey=" + server[1] +
            "\nEndpoint = 127.0.0.1:" + udpPort + "\nAllowedIPs=0.0.0.0/0, ::/0\nPersistentKeepalive=25\n";
        var profile = WireGuardProfile.Parse(source);
        var config = profile.BuildConfig();
        WireGuardConnection.Validate(exe, config);
        check(profile.AllIPv4 && !config.Contains("socks") && !config.Contains("proxy-out"), "WireGuard config via stdin without phone");
        check(config.Contains("\"ip_version\": 6") && config.Contains("\"action\": \"reject\"") &&
            config.Contains("fd36:ab92:4371::1"), "IPv4-only full tunnel blocks IPv6");
        var dual = WireGuardProfile.Parse(source.Replace("10.77.0.2/32", "10.77.0.2/32,fd00:77::2/128")
            .Replace("127.0.0.1", "vpn.example.org") + "PresharedKey=" + client[1] + "\n");
        WireGuardConnection.Validate(exe, dual.BuildConfig());
        check(dual.Routes.Length == 2 && !dual.BuildConfig().Contains("\"action\": \"reject\""), "dual stack, preshared key and hostname");
        var split = WireGuardProfile.Parse(source.Replace("0.0.0.0/0, ::/0", "10.77.0.0/24").Replace("DNS = 10.77.0.1", "").Replace("127.0.0.1", "[::1]"));
        WireGuardConnection.Validate(exe, split.BuildConfig());
        check(!split.AllIPv4 && split.Dns.Length == 0 && split.BuildConfig().Contains("\"dns_mode\": \"disabled\"")
            && split.BuildConfig().Contains("\"strict_route\": false"), "split routes without DNS and IPv6 server");
        var narrow = WireGuardProfile.Parse(source.Replace("0.0.0.0/0, ::/0", "10.77.0.0/25")
            .Replace("DNS = 10.77.0.1", "DNS = 10.77.0.130, 10.77.0.1"));
        check(narrow.Dns.Length == 1 && narrow.Dns[0] == "10.77.0.1", "split DNS must be in AllowedIPs");
        foreach (var invalid in new[] { source + "\n[Peer]", source.Replace("0.0.0.0/0, ::/0", "10.77.0.128/25"), source.Replace(client[0], "INVALID-SECRET"),
            source.Replace("AllowedIPs", "PostUp"), source.Replace("MTU", "Jmin"), source.Replace("Endpoint", "Missing") })
        {
            bool refused = false;
            try { WireGuardProfile.Parse(invalid); }
            catch (FormatException e) { refused = !e.Message.Contains(client[0]) && !e.Message.Contains("INVALID-SECRET"); }
            check(refused, "reject unsupported profile without disclosing keys");
        }
        var path = Path.GetFullPath("build/test-" + Guid.NewGuid().ToString("N") + ".dpapi");
        try
        {
            WireGuardStore.Save(source, path);
            check(!Encoding.ASCII.GetString(File.ReadAllBytes(path)).Contains(client[0]) &&
                WireGuardStore.Load(path).BuildConfig() == config, "DPAPI import and reload");
        }
        finally { if (File.Exists(path)) File.Delete(path); }

        var service = new TcpListener(IPAddress.Loopback, 0);
        service.Start();
        int servicePort = ((IPEndPoint)service.LocalEndpoint).Port;
        int localPort = FreePort();
        var serverConfig = JsonHelper.SerializePretty(new {
            log = new { disabled = true },
            endpoints = new[] { new {
                type = "wireguard", tag = "test-server", address = new[] { "10.77.0.1/32" },
                private_key = server[0], listen_port = udpPort,
                peers = new[] { new { public_key = client[1], allowed_ips = new[] { "10.77.0.2/32" } } }
            } },
            outbounds = new[] { new { type = "direct", tag = "test-out" } },
            route = new { rules = new[] { new {
                inbound = "test-server", network = "tcp", port = servicePort,
                action = "route", outbound = "test-out", override_address = "127.0.0.1"
            } } }
        });
        var testConfig = JsonHelper.DeserializeDict(config);
        testConfig["inbounds"] = new[] { new { type = "mixed", listen = "127.0.0.1", listen_port = localPort } };
        ((Dictionary<string,object>)testConfig["route"])["auto_detect_interface"] = false;
        Process remote = null, local = null;
        try
        {
            WireGuardConnection.Validate(exe, serverConfig);
            remote = WireGuardConnection.StartCore(exe, "run", serverConfig);
            local = WireGuardConnection.StartCore(exe, "run", JsonHelper.SerializePretty(testConfig));
            if (!SystemController.WaitForLocalProxyUpAsync(localPort, 4000).GetAwaiter().GetResult() || remote.HasExited)
                throw new Exception("WireGuard test processes failed to start.");
            using (var socket = new TcpClient("127.0.0.1", localPort))
            {
                var stream = socket.GetStream();
                stream.ReadTimeout = 8000;
                var request = Encoding.ASCII.GetBytes("CONNECT 10.77.0.1:" + servicePort + " HTTP/1.1\r\nHost: 10.77.0.1:" + servicePort + "\r\n\r\n");
                stream.Write(request, 0, request.Length);
                var accept = service.AcceptTcpClientAsync();
                if (!accept.Wait(8000)) throw new Exception("No connection across WireGuard.");
                using (var accepted = accept.Result)
                {
                    accepted.GetStream().WriteByte(88);
                    var reader = new StreamReader(stream, Encoding.ASCII);
                    if (!reader.ReadLine().Contains("200")) throw new Exception("Tunnel handshake failed.");
                    while (!string.IsNullOrEmpty(reader.ReadLine())) { }
                    check(reader.Read() == 88, "live data via two local WireGuard endpoints");
                }
            }
        }
        finally { service.Stop(); Shutdown(local); Shutdown(remote); }
    }
}
