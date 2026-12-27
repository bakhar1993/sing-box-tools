using System;
using System.Collections.Generic;
using System.Text;
using System.Web.Script.Serialization;

namespace SingBoxEveryProxy
{
    public class AppSettings
    {
        public int ProxyPort { get; set; }
        public string FallbackPorts { get; set; }
        public int Mtu { get; set; }
        public string DnsMode { get; set; } // auto, tcp_1111, tcp_8888, doh_cf, doh_google
        public Dictionary<string, PhoneProfile> PhoneNetworks { get; set; }
        public string LastNetwork { get; set; }
        public string LastProxyIp { get; set; }
        public int LastProxyPort { get; set; }
        public string LastDnsLabel { get; set; }
        public string LastKnownDirectIp { get; set; }
        public bool MinimizeToTrayOnClose { get; set; }
        public bool WatchdogEnabled { get; set; }
        public bool ConnectOnFirstLaunch { get; set; }
        public int WireGuardPid { get; set; }
        public long WireGuardStarted { get; set; }

        // Режимы работы
        public string ProxyMode { get; set; } // tun, tun_proxy, local_proxy
        public int LocalProxyPort { get; set; }

        public AppSettings()
        {
            PhoneNetworks = new Dictionary<string, PhoneProfile>();
            ProxyPort = 1080;
            FallbackPorts = "10808, 1081";
            Mtu = 1400;
            DnsMode = "auto";
            LastProxyIp = "";
            LastProxyPort = 1080;
            LastDnsLabel = "1.1.1.1:53 (TCP)";
            LastKnownDirectIp = "";
            MinimizeToTrayOnClose = true;
            WatchdogEnabled = false;
            ProxyMode = "tun";
            LocalProxyPort = 10808;
        }
    }

    public class PhoneProfile
    {
        public string Addresses { get; set; }
        public string LastIp { get; set; }
        public int LastPort { get; set; }
    }

    public class ProxyEndpoint
    {
        public string Ip { get; set; }
        public int Port { get; set; }
        public string NetworkKey { get; set; }
        public long PingMs { get; set; }
    }

    public class ExternalIpInfo
    {
        public bool Success { get; set; }
        public string Ip { get; set; }
        public string Country { get; set; }
        public string City { get; set; }
        public string Org { get; set; }
        public string Error { get; set; }

        public string FormatSummary()
        {
            if (!Success || string.IsNullOrEmpty(Ip))
                return "Не определено";
            var parts = new List<string>();
            if (!string.IsNullOrEmpty(Country)) parts.Add(Country);
            if (!string.IsNullOrEmpty(City)) parts.Add(City);
            string loc = parts.Count > 0 ? string.Join(", ", parts.ToArray()) : "";
            string orgPart = !string.IsNullOrEmpty(Org) ? " (" + Org + ")" : "";
            if (!string.IsNullOrEmpty(loc))
                return string.Format("{0} — {1}{2}", Ip, loc, orgPart);
            return Ip + orgPart;
        }
    }

    public class DnsOption
    {
        public string Id { get; set; }
        public string Label { get; set; }
        public bool IsDoh { get; set; }
        public string Server { get; set; }
        public int Port { get; set; }
        public string Path { get; set; }
    }

    public class GoogleEndpointCheckResult
    {
        public string Host { get; set; }
        public bool Reachable { get; set; }
        public int StatusCode { get; set; }
        public long LatencyMs { get; set; }
        public string Error { get; set; }
    }

    public class GoogleCheckReport
    {
        public string TargetLabel { get; set; }
        public ExternalIpInfo ExternalIp { get; set; }
        public List<GoogleEndpointCheckResult> Results { get; set; }
        public int PassedCount { get; set; }
        public int TotalCount { get; set; }
    }

    public class ConnectionStatus
    {
        public bool IsWireGuard { get; set; }
        public bool FullIPv4 { get; set; }
        public bool IsTunUp { get; set; }
        public string TunName { get; set; }
        public bool IsLocalProxyUp { get; set; }
        public int LocalProxyPort { get; set; }
        public string LocalProxyUrl { get; set; }
        public string ActiveMode { get; set; } // off, tun, tun_proxy, local_proxy
        public bool IsCoreProcessRunning { get; set; }
        public string EngineName { get; set; }
        public bool IsVezarusRunning { get; set; }
        public string ProxyIp { get; set; }
        public int ProxyPort { get; set; }
        public long ProxyPingMs { get; set; }
        public bool IsProxyReachable { get; set; }
        public string ActiveDns { get; set; }
        public ExternalIpInfo ExternalIp { get; set; }
        public string DirectIp { get; set; }
        public bool PossibleLeak { get; set; }
    }

    public static class JsonHelper
    {
        private static readonly JavaScriptSerializer Serializer = new JavaScriptSerializer { MaxJsonLength = 4 * 1024 * 1024 };

        public static T Deserialize<T>(string json)
        {
            return Serializer.Deserialize<T>(json);
        }

        public static Dictionary<string, object> DeserializeDict(string json)
        {
            return Serializer.Deserialize<Dictionary<string, object>>(json);
        }

        public static string SerializePretty(object obj)
        {
            string compact = Serializer.Serialize(obj);
            return FormatJson(compact);
        }

        public static string FormatJson(string json)
        {
            if (string.IsNullOrEmpty(json)) return json;
            var sb = new StringBuilder(json.Length * 2);
            int indent = 0;
            bool inQuotes = false;
            bool escaped = false;

            for (int i = 0; i < json.Length; i++)
            {
                char ch = json[i];
                if (escaped)
                {
                    sb.Append(ch);
                    escaped = false;
                    continue;
                }
                if (ch == '\\')
                {
                    sb.Append(ch);
                    if (inQuotes) escaped = true;
                    continue;
                }
                if (ch == '"')
                {
                    sb.Append(ch);
                    inQuotes = !inQuotes;
                    continue;
                }
                if (inQuotes)
                {
                    sb.Append(ch);
                    continue;
                }

                if (ch == '{' || ch == '[')
                {
                    sb.Append(ch);
                    // Проверяем пустые {} или []
                    int next = i + 1;
                    while (next < json.Length && char.IsWhiteSpace(json[next])) next++;
                    if (next < json.Length && ((ch == '{' && json[next] == '}') || (ch == '[' && json[next] == ']')))
                    {
                        sb.Append(json[next]);
                        i = next;
                    }
                    else
                    {
                        indent++;
                        sb.AppendLine();
                        sb.Append(' ', indent * 2);
                    }
                }
                else if (ch == '}' || ch == ']')
                {
                    indent = Math.Max(0, indent - 1);
                    sb.AppendLine();
                    sb.Append(' ', indent * 2);
                    sb.Append(ch);
                }
                else if (ch == ',')
                {
                    sb.Append(ch);
                    sb.AppendLine();
                    sb.Append(' ', indent * 2);
                }
                else if (ch == ':')
                {
                    sb.Append(": ");
                }
                else if (!char.IsWhiteSpace(ch))
                {
                    sb.Append(ch);
                }
            }
            return sb.ToString();
        }
    }
}
