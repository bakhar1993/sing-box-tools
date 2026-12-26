using System;
using System.IO;
using System.Net.Sockets;
using System.Threading.Tasks;

namespace SingBoxEveryProxy
{
    internal static class NetworkCheck
    {
        internal static async Task<bool> RunAsync(HomeLan lan, string ip, int port, Action<string> log)
        {
            if (!lan.CanTarget(ip) || port < 1 || port > 65535)
                throw new ArgumentException("Укажите локальный IPv4 телефона и порт от 1 до 65535.");
            log("ПК: " + lan.LocalIp + ", маска " + lan.Mask + ". Телефон: " + ip + ":" + port + ".");
            bool same = lan.Accepts(ip);
            log(same ? "ПК и телефон в одной подсети." :
                "Разные подсети. Связь возможна, если роутер пропускает трафик между ними.");
            using (var client = new TcpClient())
            {
                try
                {
                    var connect = client.ConnectAsync(ip, port);
                    if (await Task.WhenAny(connect, Task.Delay(4000)).ConfigureAwait(false) != connect)
                        throw new TimeoutException();
                    await connect.ConfigureAwait(false);
                }
                catch (Exception ex)
                {
                    var socket = ex as SocketException;
                    if (socket != null && socket.SocketErrorCode == SocketError.ConnectionRefused)
                        log("Соединение отклонено. Проверьте порт, запуск SOCKS5 и адрес прослушивания в Every Proxy.");
                    else
                    {
                        log("Нет ответа на подключение. Сверьте IP и порт в Every Proxy. Проверьте, что телефон не уснул.");
                        log(same ? "Проверьте гостевую сеть и изоляцию клиентов на роутере. Сравните с работой на одном диапазоне." :
                            "Проверьте маршрут и разрешение связи между подсетями. Для проверки подключите оба устройства к основной сети.");
                    }
                    return false;
                }

                log("TCP работает.");
                if (!await Socks5Helper.AcceptsNoAuthAsync(client.GetStream(), 3500).ConfigureAwait(false))
                {
                    log("Нет ответа SOCKS5 без авторизации. Проверьте, что выбран порт SOCKS5, а не HTTP, и режим доступа.");
                    return false;
                }
            }

            log("SOCKS5 ответил. Проверяю HTTPS через телефон.");
            foreach (var host in new[] { "www.google.com", "www.microsoft.com" })
            {
                var response = await Socks5Helper.ProbeHttpsViaSocks5Async(ip, port, host, 5000).ConfigureAwait(false);
                if (response.Reachable)
                {
                    log(host + " ответил через телефон (HTTP " + response.StatusCode + "). Связь работает.");
                    return true;
                }
            }
            log("Связь с прокси есть, но оба сайта недоступны. Проверьте интернет, DNS и VPN на телефоне.");
            return false;
        }
    }
}
