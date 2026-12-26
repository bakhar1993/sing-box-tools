using System;

namespace SingBoxEveryProxy
{
    internal static class CheckProgram
    {
        static int Main(string[] args)
        {
            bool interactive = args.Length == 0;
            try
            {
                Console.WriteLine("Every Proxy | Проверка Wi-Fi 2,4 и 5 ГГц");
                Console.WriteLine("Проверка обращается к Google и при необходимости к Microsoft через телефон.");
                Console.WriteLine("Настройки Windows и VPN останутся без изменений.");
                var lan = ProxyScanner.Active();
                Console.WriteLine("Сеть ПК: " + lan.Name + ", " + lan.LocalIp);
                string ip, value;
                if (interactive)
                {
                    Console.Write("IPv4 телефона из Every Proxy (без порта): ");
                    ip = (Console.ReadLine() ?? "").Trim();
                    Console.Write("Порт SOCKS5 (Enter для 1080): ");
                    value = (Console.ReadLine() ?? "").Trim();
                }
                else
                {
                    ip = args[0];
                    value = args.Length > 1 ? args[1] : "";
                }
                int port = value.Length == 0 ? 1080 : int.Parse(value);
                return NetworkCheck.RunAsync(lan, ip, port, Console.WriteLine).GetAwaiter().GetResult() ? 0 : 1;
            }
            catch (Exception ex)
            {
                Console.WriteLine("Ошибка проверки. " + ex.Message);
                return 2;
            }
            finally
            {
                if (interactive)
                {
                    Console.WriteLine("Нажмите Enter для выхода.");
                    Console.ReadLine();
                }
            }
        }
    }
}
