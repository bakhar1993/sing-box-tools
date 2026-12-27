using System;
using System.Drawing;
using System.IO;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace SingBoxEveryProxy
{
    public partial class MainForm
    {
        private TabPage _wireGuardTab;
        private Button _chooseProfile, _connectProfile, _forgetProfile;
        private Label _profileInfo;

        private void BuildWireGuardTab()
        {
            _wireGuardTab = new TabPage("WireGuard") { BackColor = BgColor };
            var box = new Panel { Location = new Point(10, 8), Size = new Size(660, 420),
                BackColor = CardColor, BorderStyle = BorderStyle.FixedSingle };
            box.Controls.Add(new Label {
                Location = new Point(18, 18), Size = new Size(620, 36),
                Font = new Font("Segoe UI", 13, FontStyle.Bold), Text = "Прямое подключение к VPN" });
            box.Controls.Add(new Label {
                Location = new Point(18, 66), Size = new Size(620, 58),
                Text = "Выберите файл .conf от вашего VPN-провайдера. Программа проверит его и запустит WireGuard на ПК. Телефон для этого режима не нужен." });
            _chooseProfile = CreateButton("Выбрать .conf и подключить", new Point(18, 132),
                new Size(275, 42), AccentBlue, Color.White, true);
            _chooseProfile.Click += async (s, e) => await ImportWireGuardAsync();
            _connectProfile = CreateButton("Подключить сохранённый профиль", new Point(303, 132),
                new Size(328, 42), Color.White, AccentBlue, true);
            _connectProfile.FlatAppearance.BorderSize = 1;
            _connectProfile.Click += async (s, e) => await UseWireGuardAsync();
            box.Controls.Add(_chooseProfile);
            box.Controls.Add(_connectProfile);
            _profileInfo = new Label { Location = new Point(18, 193), Size = new Size(620, 76), ForeColor = MutedText };
            box.Controls.Add(_profileInfo);
            box.Controls.Add(new Label {
                Location = new Point(18, 270), Size = new Size(620, 80), ForeColor = MutedText,
                Text = "Поддерживается стандартный WireGuard с одним сервером. Маршруты задаёт AllowedIPs. При полном туннеле только для IPv4 программа блокирует IPv6. " +
                    "Программа хранит зашифрованную копию профиля в вашей учётной записи Windows." });
            _forgetProfile = CreateButton("Забыть сохранённый профиль", new Point(18, 358),
                new Size(275, 35), Color.White, RedColor, false);
            _forgetProfile.Click += (s, e) => ForgetWireGuard();
            box.Controls.Add(_forgetProfile);
            _wireGuardTab.Controls.Add(box);
            _tabs.TabPages.Add(_wireGuardTab);
            _tabs.Selected += (s, e) => { if (e.TabPage == _wireGuardTab) UpdateWireGuardTab(); };
            UpdateWireGuardTab();
        }

        private void UpdateWireGuardTab()
        {
            bool exists = File.Exists(WireGuardStore.FilePath);
            _profileInfo.Text = exists ? "Профиль сохранён для текущего пользователя." :
                "Для первого подключения нужен файл .conf. После импорта профиль можно выбрать в главном окне.";
            _connectProfile.Enabled = _forgetProfile.Enabled = exists && !_isBusy;
            _chooseProfile.Enabled = !_isBusy;
        }

        private bool CanSwitchMode(AppSettings settings, string next)
        {
            if (next == settings.ProxyMode ||
                (next != WireGuardProfile.Mode && settings.ProxyMode != WireGuardProfile.Mode)) return true;
            if (!SystemController.IsSingBoxProcessRunning() && SystemController.GetActiveTunInterface() == null) return true;
            MessageBox.Show(this, "Перед сменой режима отключите активный туннель или локальный прокси.",
                "Смена режима", MessageBoxButtons.OK, MessageBoxIcon.Information);
            return false;
        }

        private async Task ImportWireGuardAsync()
        {
            if (_isBusy) return;
            if (WireGuardConnection.IsRunning(ConfigManager.LoadSettings()))
            {
                _profileInfo.Text = "Отключите текущий профиль в главном окне перед заменой.";
                return;
            }
            if (!CanSwitchMode(ConfigManager.LoadSettings(), WireGuardProfile.Mode)) return;
            using (var dialog = new OpenFileDialog {
                Title = "Профиль WireGuard", Filter = "WireGuard (*.conf)|*.conf", CheckFileExists = true,
                RestoreDirectory = true, Multiselect = false })
            {
                if (dialog.ShowDialog(this) != DialogResult.OK) return;
                SetBusy(true);
                try
                {
                    var path = dialog.FileName;
                    await Task.Run(() => WireGuardConnection.Import(path));
                }
                catch (Exception ex)
                {
                    _profileInfo.Text = ex is FormatException || ex is InvalidDataException
                        ? ex.Message : "Не удалось прочитать или сохранить профиль. Проверьте файл и права доступа.";
                    return;
                }
                finally { SetBusy(false); }
            }
            UpdateWireGuardTab();
            await UseWireGuardAsync();
        }

        private async Task UseWireGuardAsync()
        {
            if (_isBusy) return;
            var settings = ConfigManager.LoadSettings();
            if (!CanSwitchMode(settings, WireGuardProfile.Mode)) return;
            settings.ProxyMode = WireGuardProfile.Mode;
            settings.ConnectOnFirstLaunch = false;
            try { ConfigManager.SaveSettings(settings); }
            catch (Exception ex) { _profileInfo.Text = "Ошибка сохранения настроек. " + ex.Message; return; }
            _suppressModeChange = true;
            SelectComboByValue(_cmbSettingsMode, settings.ProxyMode);
            SelectComboByValue(_cmbQuickMode, settings.ProxyMode);
            _suppressModeChange = false;
            _tabs.SelectedIndex = 0;
            await RunConnectAsync();
        }

        private void ForgetWireGuard()
        {
            if (_isBusy) return;
            if (WireGuardConnection.IsRunning(ConfigManager.LoadSettings()))
            {
                _profileInfo.Text = "Перед удалением сохранённой копии отключите WireGuard.";
                return;
            }
            if (MessageBox.Show(this, "Удалить зашифрованную копию профиля? Исходный файл .conf сохранится.",
                "WireGuard", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;
            try { File.Delete(WireGuardStore.FilePath); UpdateWireGuardTab(); }
            catch (Exception ex) { _profileInfo.Text = ex.Message; }
        }

        private void ShowWireGuardStatus(ConnectionStatus state)
        {
            bool up = state.IsTunUp;
            bool internet = state.IsProxyReachable;
            var color = up ? (internet ? GreenColor : AmberColor) : MutedText;
            _lblMainStatus.Text = !up ? "WireGuard отключён" :
                internet ? "WireGuard на ПК. Доступ в интернет есть" :
                state.FullIPv4 ? "WireGuard запущен. Проверьте доступ в интернет" : "Туннель запущен. Связь с сервером не проверена";
            _statusAccentBar.BackColor = _lblMainStatus.ForeColor = color;
            _lblProxyValue.Text = "WireGuard на ПК";
            _lblLocalProxyValue.Text = "Выключен";
            _lblExternalIpValue.Text = internet ? state.ExternalIp.FormatSummary() : "Нет подтверждённого адреса";
            _lblLeakValue.Text = !up ? "Отключён" : state.FullIPv4 ? "IPv4 через WireGuard" : "По списку AllowedIPs";
            _lblProxyValue.ForeColor = _lblExternalIpValue.ForeColor = _lblLeakValue.ForeColor = color;
            _lblLocalProxyValue.ForeColor = MutedText;
            _lblDnsValue.Text = state.ActiveDns ?? "-";
            _lblEngineValue.Text = state.EngineName;
            _trayStatusItem.Text = _lblMainStatus.Text;
            UpdateTrayVisual(internet);
        }
    }
}
