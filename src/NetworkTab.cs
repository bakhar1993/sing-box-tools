using System;
using System.Drawing;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace SingBoxEveryProxy
{
    public partial class MainForm
    {
        private Label _lanInfo;
        private TextBox _phoneIps, _checkResult;
        private Button _saveLan, _testLan;
        private HomeLan _displayedLan;

        private void BuildNetworkTab()
        {
            var tab = new TabPage("Сеть Wi-Fi") { BackColor = BgColor };
            var card = new Panel { Location = new Point(10, 8), Size = new Size(660, 622),
                BackColor = CardColor, BorderStyle = BorderStyle.FixedSingle };
            card.Controls.Add(new Label { Location = new Point(16, 16), Size = new Size(630, 32),
                Font = new Font("Segoe UI", 12, FontStyle.Bold), Text = "Телефон и ПК на 2,4 и 5 ГГц" });
            _lanInfo = new Label { Location = new Point(16, 56), Size = new Size(628, 52), ForeColor = MutedText };
            card.Controls.Add(_lanInfo);
            card.Controls.Add(new Label { Location = new Point(16, 114), Size = new Size(625, 48),
                Text = "Адрес телефона из Every Proxy без порта. Если для двух диапазонов адреса разные, " +
                    "укажите оба через запятую. Оставьте поле пустым для автопоиска." });
            _phoneIps = new TextBox { Location = new Point(16, 168), Width = 625, MaxLength = 72 };
            card.Controls.Add(_phoneIps);
            _testLan = CreateButton("Проверить связь", new Point(16, 210), new Size(225, 38), AccentBlue, Color.White, true);
            _saveLan = CreateButton("Сохранить для этой сети", new Point(254, 210), new Size(260, 38), Color.White, AccentBlue, true);
            card.Controls.Add(_testLan);
            card.Controls.Add(_saveLan);
            card.Controls.Add(new Label { Location = new Point(16, 263), Size = new Size(628, 68), ForeColor = MutedText,
                Text = "Порт задаётся в настройках. Проверка открывает сайты Google или Microsoft через телефон. " +
                    "VPN на ПК останется в текущем состоянии. Для подключения после сохранения вернитесь на первую вкладку." });
            _checkResult = new TextBox { Location = new Point(16, 338), Size = new Size(625, 262),
                Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical, BackColor = BgColor, BorderStyle = BorderStyle.FixedSingle };
            card.Controls.Add(_checkResult);
            tab.Controls.Add(card);
            _tabs.TabPages.Add(tab);
            _tabs.Selected += (o, e) => { if (e.TabPage == tab) LoadNetworkTab(); };
            _saveLan.Click += (o, e) => SaveNetwork();
            _testLan.Click += async (o, e) => await TestNetworkAsync();
        }

        private void LoadNetworkTab()
        {
            _checkResult.Clear();
            _displayedLan = null;
            _phoneIps.Clear();
            try
            {
                _displayedLan = ProxyScanner.Active();
                var settings = ConfigManager.LoadSettings();
                var profile = ProxyScanner.Profile(settings, _displayedLan.Key);
                _phoneIps.Text = profile.Addresses ?? "";
                string last = profile.LastIp;
                if (string.IsNullOrEmpty(last) && ProxyScanner.CanUseLast(settings)) last = settings.LastProxyIp;
                _lanInfo.Text = _displayedLan.Name + "   |   ПК: " + _displayedLan.LocalIp + "   |   Маска: " + _displayedLan.Mask +
                    "\r\nПоследний адрес телефона: " + (last ?? "пока неизвестен") + "   |   Основной порт: " + settings.ProxyPort;
            }
            catch (Exception ex) { _lanInfo.Text = ex.Message; }
        }

        private AppSettings CurrentNetworkSettings()
        {
            if (_displayedLan == null || ProxyScanner.Active().Key != _displayedLan.Key)
            {
                LoadNetworkTab();
                throw new InvalidOperationException("Сеть изменилась. Проверьте адрес телефона ещё раз.");
            }
            var settings = ConfigManager.LoadSettings();
            ProxyScanner.SetAddresses(settings, _displayedLan, _phoneIps.Text);
            return settings;
        }

        private void SaveNetwork()
        {
            if (_isBusy) return;
            try
            {
                var settings = CurrentNetworkSettings();
                ConfigManager.SaveSettings(settings);
                _checkResult.Text = "Сохранено для этой сети. Нажмите «Подключить / Обновить IP» на первой вкладке.";
            }
            catch (Exception ex) { _checkResult.Text = ex.Message; }
        }

        private async Task TestNetworkAsync()
        {
            if (_isBusy) return;
            SetBusy(true);
            _checkResult.Clear();
            Action<string> log = message => AppendCheckLine(message);
            try
            {
                var settings = CurrentNetworkSettings();
                var lan = _displayedLan;
                var ips = ProxyScanner.ParseAddresses(_phoneIps.Text);
                var found = await ProxyScanner.FindProxyAsync(settings, log);
                if (found == null)
                {
                    if (ips.Length == 1) await NetworkCheck.RunAsync(lan, ips[0], settings.ProxyPort, log);
                    else log(ProxyScanner.NotFound);
                    return;
                }
                ProxyScanner.EnsureSameNetwork(found);
                await NetworkCheck.RunAsync(lan, found.Ip, found.Port, log);
            }
            catch (Exception ex) { log(ex.Message); }
            finally { SetBusy(false); }
        }

        private void AppendCheckLine(string message)
        {
            if (IsDisposed || Disposing) return;
            if (InvokeRequired) { BeginInvoke(new Action<string>(AppendCheckLine), message); return; }
            _checkResult.AppendText(message + Environment.NewLine);
        }
    }
}
