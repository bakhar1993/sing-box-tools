using System;
using System.Linq;
using System.Threading;
using System.Windows.Forms;

namespace SingBoxEveryProxy
{
    static class Program
    {
        [STAThread]
        static int Main(string[] args)
        {
            bool isWatchdog = args.Any(a => a.Equals("--watchdog", StringComparison.OrdinalIgnoreCase));
            bool isMinimized = args.Any(a => a.Equals("--minimized", StringComparison.OrdinalIgnoreCase));

            if (isWatchdog)
            {
                bool createdWd;
                using (var wdMutex = new Mutex(true, "Local\\SingBoxEveryProxy_Watchdog", out createdWd))
                {
                    if (!createdWd) return 0;
                    VpnOrchestrator.RunWatchdogAsync().GetAwaiter().GetResult();
                    return 0;
                }
            }

            bool createdUi;
            using (var uiMutex = new Mutex(true, "Local\\SingBoxEveryProxy_UI", out createdUi))
            {
                if (!createdUi)
                {
                    MessageBox.Show("Программа SingBox EveryProxy уже запущена (проверьте значок в системном трее).",
                        "SingBox EveryProxy", MessageBoxButtons.OK, MessageBoxIcon.Information);
                    return 0;
                }

                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);
                Application.Run(new MainForm(isMinimized));
                return 0;
            }
        }
    }
}
