using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace SingBoxEveryProxy
{
    public partial class MainForm : Form
    {
        private TabControl _tabs;
        private Panel _statusAccentBar;
        private Label _lblMainStatus;
        private Label _lblProxyValue;
        private Label _lblLocalProxyValue;
        private Label _lblExternalIpValue;
        private Label _lblLeakValue;
        private Label _lblDnsValue;
        private Label _lblEngineValue;

        private ComboBox _cmbQuickMode;
        private Button _btnCopyLocalProxy;
        private Button _btnConnect;
        private Button _btnDisconnect;
        private Button _btnRefresh;

        private Button _btnCheckGoogle;
        private TextBox _txtLog;
        private Button _btnClearLog;

        private NumericUpDown _numPort;
        private TextBox _txtFallbackPorts;
        private ComboBox _cmbSettingsMode;
        private NumericUpDown _numLocalPort;
        private ComboBox _cmbMtu;
        private ComboBox _cmbDnsMode;
        private CheckBox _chkWatchdog;
        private CheckBox _chkTray;

        private TextBox _txtBypassDomains;
        private Button _btnSaveSettings;
        private Button _btnOpenFolder;
        private Button _btnUninstall;

        private NotifyIcon _trayIcon;
        private ToolStripMenuItem _trayStatusItem;
        private bool _allowClose;
        private bool _trayHintShown;
        private bool _isBusy;
        private bool _suppressModeChange;

        private static readonly Color BgColor = Color.FromArgb(243, 245, 249);
        private static readonly Color CardColor = Color.White;
        private static readonly Color BorderColor = Color.FromArgb(220, 224, 232);
        private static readonly Color AccentBlue = Color.FromArgb(0, 103, 192);
        private static readonly Color GreenColor = Color.FromArgb(16, 124, 16);
        private static readonly Color AmberColor = Color.FromArgb(185, 110, 0);
        private static readonly Color RedColor = Color.FromArgb(196, 43, 28);
        private static readonly Color MutedText = Color.FromArgb(95, 102, 115);

        public MainForm(bool startMinimized)
        {
            InitializeUi();
            LoadSettingsToUi();

            if (startMinimized)
            {
                WindowState = FormWindowState.Minimized;
                ShowInTaskbar = false;
            }

            Shown += async (s, e) =>
            {
                if (startMinimized) Hide();
                var settings = ConfigManager.LoadSettings();
                if (settings.ProxyMode == WireGuardProfile.Mode && !File.Exists(WireGuardStore.FilePath))
                {
                    _tabs.SelectedTab = _wireGuardTab;
                    await RefreshStatusUiAsync();
                }
                else if (!startMinimized && settings.ConnectOnFirstLaunch) await RunConnectAsync(true);
                else await RefreshStatusUiAsync();
            };
        }

        private void InitializeUi()
        {
            Text = "SingBox EveryProxy";
            Size = new Size(730, 745);
            MinimumSize = new Size(730, 745);
            FormBorderStyle = FormBorderStyle.FixedSingle;
            MaximizeBox = false;
            StartPosition = FormStartPosition.CenterScreen;
            BackColor = BgColor;
            Font = new Font("Segoe UI", 9.5f);
            Icon = CreateBadgeIcon(AccentBlue, "S");

            _tabs = new TabControl
            {
                Location = new Point(12, 12),
                Size = new Size(690, 682),
                Font = new Font("Segoe UI", 9.5f)
            };

            var tabMain = new TabPage("Статус и управление") { BackColor = BgColor, Padding = new Padding(8) };
            var tabSettings = new TabPage("Настройки и исключения") { BackColor = BgColor, Padding = new Padding(8) };

            BuildMainTab(tabMain);
            BuildSettingsTab(tabSettings);

            _tabs.TabPages.Add(tabMain);
            _tabs.TabPages.Add(tabSettings);
            BuildNetworkTab();
            BuildWireGuardTab();
            Controls.Add(_tabs);

            // Трей
            var menu = new ContextMenuStrip();
            _trayStatusItem = new ToolStripMenuItem("Статус: проверка...") { Enabled = false };
            var itemOpen = new ToolStripMenuItem("Открыть окно", null, (s, e) => RestoreFromTray());
            var itemConnect = new ToolStripMenuItem("Подключить / Обновить", null, async (s, e) => { RestoreFromTray(); await RunConnectAsync(); });
            var itemCheckGoogle = new ToolStripMenuItem("Проверить Google", null, async (s, e) => { RestoreFromTray(); await RunCheckGoogleAsync(); });
            var itemStop = new ToolStripMenuItem("Отключить прокси / VPN", null, async (s, e) => await RunDisconnectAsync());
            var itemExit = new ToolStripMenuItem("Выход (оставить в фоне)", null, (s, e) => { _allowClose = true; Close(); });

            menu.Items.Add(_trayStatusItem);
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add(itemOpen);
            menu.Items.Add(itemConnect);
            menu.Items.Add(itemCheckGoogle);
            menu.Items.Add(itemStop);
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add(itemExit);

            _trayIcon = new NotifyIcon
            {
                Icon = CreateBadgeIcon(Color.Gray, "S"),
                Text = "SingBox EveryProxy",
                Visible = true,
                ContextMenuStrip = menu
            };
            _trayIcon.DoubleClick += (s, e) => RestoreFromTray();

            FormClosing += MainForm_FormClosing;
        }

        private void BuildMainTab(TabPage tab)
        {
            // Карточка статуса
            var card = new Panel
            {
                Location = new Point(10, 8),
                Size = new Size(660, 232),
                BackColor = CardColor,
                BorderStyle = BorderStyle.FixedSingle
            };

            _statusAccentBar = new Panel
            {
                Location = new Point(0, 0),
                Size = new Size(6, 232),
                BackColor = Color.Gray
            };
            card.Controls.Add(_statusAccentBar);

            _lblMainStatus = new Label
            {
                Location = new Point(18, 10),
                Size = new Size(625, 28),
                Font = new Font("Segoe UI", 12f, FontStyle.Bold),
                Text = "Проверка состояния...",
                ForeColor = Color.FromArgb(30, 35, 45),
                AutoEllipsis = true
            };
            card.Controls.Add(_lblMainStatus);

            int y = 46;
            _lblProxyValue = AddStatusRow(card, "Подключение:", y); y += 29;
            _lblLocalProxyValue = AddStatusRow(card, "Локальный прокси:", y); y += 29;
            _lblExternalIpValue = AddStatusRow(card, "Внешний IP / страна:", y); y += 29;
            _lblLeakValue = AddStatusRow(card, "Маршрут:", y); y += 29;
            _lblDnsValue = AddStatusRow(card, "Активный DNS:", y); y += 29;
            _lblEngineValue = AddStatusRow(card, "Движок / режим:", y);

            tab.Controls.Add(card);

            // Выбор режима работы
            tab.Controls.Add(new Label
            {
                Location = new Point(10, 252),
                Size = new Size(115, 22),
                Text = "Режим работы:",
                ForeColor = Color.FromArgb(45, 50, 60),
                Font = new Font("Segoe UI", 9.5f, FontStyle.Bold)
            });

            _cmbQuickMode = new ComboBox
            {
                Location = new Point(130, 249),
                Size = new Size(340, 26),
                DropDownStyle = ComboBoxStyle.DropDownList
            };
            PopulateModeCombo(_cmbQuickMode);
            _cmbQuickMode.SelectedIndexChanged += async (s, e) => await QuickModeChangedAsync();
            tab.Controls.Add(_cmbQuickMode);

            _btnCopyLocalProxy = CreateButton("Копировать локальный прокси", new Point(480, 248), new Size(190, 28), Color.White, Color.FromArgb(40, 45, 55), false);
            _btnCopyLocalProxy.Font = new Font("Segoe UI", 8.5f);
            _btnCopyLocalProxy.FlatAppearance.BorderColor = BorderColor;
            _btnCopyLocalProxy.FlatAppearance.BorderSize = 1;
            _btnCopyLocalProxy.Click += (s, e) =>
            {
                var st = ConfigManager.LoadSettings();
                string url = ConfigManager.GetLocalProxyUrl(st.LocalProxyPort);
                Clipboard.SetText(url);
                AppendLog("[OK] Адрес локального прокси скопирован в буфер обмена: " + url + " (также доступен HTTP на этом же порту)");
            };
            tab.Controls.Add(_btnCopyLocalProxy);

            // Главные кнопки управления
            _btnConnect = CreateButton("Подключить / Обновить", new Point(10, 285), new Size(240, 40), AccentBlue, Color.White, true);
            _btnConnect.Click += async (s, e) => await RunConnectAsync();

            _btnDisconnect = CreateButton("Отключить прокси / VPN", new Point(260, 285), new Size(195, 40), Color.White, RedColor, false);
            _btnDisconnect.FlatAppearance.BorderColor = BorderColor;
            _btnDisconnect.FlatAppearance.BorderSize = 1;
            _btnDisconnect.Click += async (s, e) => await RunDisconnectAsync();

            _btnRefresh = CreateButton("Проверить статус", new Point(465, 285), new Size(205, 40), Color.White, Color.FromArgb(40, 45, 55), false);
            _btnRefresh.FlatAppearance.BorderColor = BorderColor;
            _btnRefresh.FlatAppearance.BorderSize = 1;
            _btnRefresh.Click += async (s, e) => await RefreshStatusUiAsync();

            tab.Controls.Add(_btnConnect);
            tab.Controls.Add(_btnDisconnect);
            tab.Controls.Add(_btnRefresh);

            _btnCheckGoogle = CreateButton("Проверить Google", new Point(10, 335), new Size(205, 30), Color.White, AccentBlue, false);
            _btnCheckGoogle.FlatAppearance.BorderColor = BorderColor;
            _btnCheckGoogle.FlatAppearance.BorderSize = 1;
            _btnCheckGoogle.Click += async (s, e) => await RunCheckGoogleAsync();
            tab.Controls.Add(_btnCheckGoogle);

            // Заголовок лога и кнопка очистки
            var lblLog = new Label
            {
                Location = new Point(10, 381),
                Size = new Size(200, 20),
                Text = "Журнал событий:",
                ForeColor = MutedText,
                Font = new Font("Segoe UI", 9f, FontStyle.Bold)
            };
            tab.Controls.Add(lblLog);

            _btnClearLog = new Button
            {
                Location = new Point(565, 378),
                Size = new Size(105, 24),
                Text = "Очистить",
                FlatStyle = FlatStyle.Flat,
                BackColor = BgColor,
                ForeColor = MutedText,
                Font = new Font("Segoe UI", 8.5f),
                Cursor = Cursors.Hand
            };
            _btnClearLog.FlatAppearance.BorderSize = 0;
            _btnClearLog.Click += (s, e) => _txtLog.Clear();
            tab.Controls.Add(_btnClearLog);

            _txtLog = new TextBox
            {
                Location = new Point(10, 405),
                Size = new Size(660, 229),
                Multiline = true,
                ReadOnly = true,
                ScrollBars = ScrollBars.Vertical,
                BackColor = Color.FromArgb(250, 251, 253),
                ForeColor = Color.FromArgb(35, 40, 50),
                Font = new Font("Consolas", 8.8f),
                BorderStyle = BorderStyle.FixedSingle
            };
            tab.Controls.Add(_txtLog);
        }

        private void BuildSettingsTab(TabPage tab)
        {
            // Карточка 1: Параметры подключения
            var cardNet = new Panel
            {
                Location = new Point(10, 8),
                Size = new Size(660, 208),
                BackColor = CardColor,
                BorderStyle = BorderStyle.FixedSingle
            };

            cardNet.Controls.Add(new Label
            {
                Location = new Point(14, 8),
                Size = new Size(450, 22),
                Text = "Параметры подключения, локального прокси и автоматизации",
                Font = new Font("Segoe UI", 10f, FontStyle.Bold)
            });

            cardNet.Controls.Add(new Label { Location = new Point(16, 40), Size = new Size(175, 22), Text = "Основной порт Every Proxy:", ForeColor = MutedText });
            _numPort = new NumericUpDown { Location = new Point(196, 37), Size = new Size(90, 24), Minimum = 1, Maximum = 65535, Value = 1080 };
            cardNet.Controls.Add(_numPort);

            cardNet.Controls.Add(new Label { Location = new Point(310, 40), Size = new Size(125, 22), Text = "Резервные порты:", ForeColor = MutedText });
            _txtFallbackPorts = new TextBox { Location = new Point(440, 37), Size = new Size(204, 24) };
            cardNet.Controls.Add(_txtFallbackPorts);

            cardNet.Controls.Add(new Label { Location = new Point(16, 73), Size = new Size(175, 22), Text = "Режим по умолчанию:", ForeColor = MutedText });
            _cmbSettingsMode = new ComboBox { Location = new Point(196, 70), Size = new Size(235, 24), DropDownStyle = ComboBoxStyle.DropDownList };
            PopulateModeCombo(_cmbSettingsMode);
            cardNet.Controls.Add(_cmbSettingsMode);

            cardNet.Controls.Add(new Label { Location = new Point(445, 73), Size = new Size(115, 22), Text = "Локальный порт:", ForeColor = MutedText });
            _numLocalPort = new NumericUpDown { Location = new Point(564, 70), Size = new Size(80, 24), Minimum = 1024, Maximum = 65535, Value = 10808 };
            cardNet.Controls.Add(_numLocalPort);

            cardNet.Controls.Add(new Label { Location = new Point(16, 106), Size = new Size(175, 22), Text = "MTU интерфейса sb-tun:", ForeColor = MutedText });
            _cmbMtu = new ComboBox { Location = new Point(196, 103), Size = new Size(90, 24), DropDownStyle = ComboBoxStyle.DropDownList };
            _cmbMtu.Items.AddRange(new object[] { "1280", "1380", "1400", "1420", "1500" });
            cardNet.Controls.Add(_cmbMtu);

            cardNet.Controls.Add(new Label { Location = new Point(310, 106), Size = new Size(125, 22), Text = "Режим DNS:", ForeColor = MutedText });
            _cmbDnsMode = new ComboBox { Location = new Point(440, 103), Size = new Size(204, 24), DropDownStyle = ComboBoxStyle.DropDownList };
            _cmbDnsMode.DisplayMember = "Text";
            _cmbDnsMode.ValueMember = "Value";
            _cmbDnsMode.Items.Add(new ComboItem("Автоподбор (лучший)", "auto"));
            _cmbDnsMode.Items.Add(new ComboItem("DoH Cloudflare", "doh_cf"));
            _cmbDnsMode.Items.Add(new ComboItem("DoH Google", "doh_google"));
            _cmbDnsMode.Items.Add(new ComboItem("TCP 1.1.1.1:53", "tcp_1111"));
            _cmbDnsMode.Items.Add(new ComboItem("TCP 8.8.8.8:53", "tcp_8888"));
            _cmbDnsMode.Items.Add(new ComboItem("TCP 9.9.9.9:53", "tcp_9999"));
            cardNet.Controls.Add(_cmbDnsMode);

            _chkWatchdog = new CheckBox
            {
                Location = new Point(16, 140),
                Size = new Size(625, 24),
                Text = "Фоновый Watchdog: автоматически искать новый IP телефона каждую минуту в фоне"
            };
            cardNet.Controls.Add(_chkWatchdog);

            _chkTray = new CheckBox
            {
                Location = new Point(16, 169),
                Size = new Size(625, 24),
                Text = "Сворачивать программу в системный трей при закрытии окна"
            };
            cardNet.Controls.Add(_chkTray);

            tab.Controls.Add(cardNet);

            var cardBypass = new Panel
            {
                Location = new Point(10, 224),
                Size = new Size(660, 354),
                BackColor = CardColor,
                BorderStyle = BorderStyle.FixedSingle
            };

            cardBypass.Controls.Add(new Label
            {
                Location = new Point(14, 8),
                Size = new Size(630, 22),
                Text = "Исключения — сайты напрямую мимо телефона (по одному домену в строке)",
                Font = new Font("Segoe UI", 10f, FontStyle.Bold)
            });

            cardBypass.Controls.Add(new Label
            {
                Location = new Point(14, 31),
                Size = new Size(630, 18),
                Text = "Например: .ru, gosuslugi.ru, sberbank.ru, ozon.ru (поддомены учитываются автоматически)",
                ForeColor = MutedText,
                Font = new Font("Segoe UI", 8.5f)
            });

            _txtBypassDomains = new TextBox
            {
                Location = new Point(14, 54),
                Size = new Size(632, 288),
                Multiline = true,
                ScrollBars = ScrollBars.Vertical,
                Font = new Font("Consolas", 9.5f),
                BorderStyle = BorderStyle.FixedSingle
            };
            cardBypass.Controls.Add(_txtBypassDomains);
            tab.Controls.Add(cardBypass);

            // Нижние кнопки настроек
            _btnSaveSettings = CreateButton("Сохранить настройки", new Point(10, 588), new Size(215, 40), AccentBlue, Color.White, true);
            _btnSaveSettings.Click += async (s, e) => await SaveSettingsFromUiAsync();

            _btnOpenFolder = CreateButton("Открыть папку программы", new Point(235, 588), new Size(215, 40), Color.White, Color.FromArgb(40, 45, 55), false);
            _btnOpenFolder.FlatAppearance.BorderColor = BorderColor;
            _btnOpenFolder.FlatAppearance.BorderSize = 1;
            _btnOpenFolder.Click += (s, e) =>
            {
                Directory.CreateDirectory(ConfigManager.InstallDir);
                Process.Start("explorer.exe", ConfigManager.InstallDir);
            };

            _btnUninstall = CreateButton("Удалить программу", new Point(460, 588), new Size(210, 40), Color.White, RedColor, false);
            _btnUninstall.FlatAppearance.BorderColor = BorderColor;
            _btnUninstall.FlatAppearance.BorderSize = 1;
            _btnUninstall.Click += (s, e) => UninstallProgram();

            tab.Controls.Add(_btnSaveSettings);
            tab.Controls.Add(_btnOpenFolder);
            tab.Controls.Add(_btnUninstall);
        }

        private static void PopulateModeCombo(ComboBox cmb)
        {
            cmb.DisplayMember = "Text";
            cmb.ValueMember = "Value";
            cmb.Items.Add(new ComboItem("WireGuard на ПК", WireGuardProfile.Mode));
            cmb.Items.Add(new ComboItem("Через телефон (TUN)", "tun"));
            cmb.Items.Add(new ComboItem("Телефон + локальный прокси", "tun_proxy"));
            cmb.Items.Add(new ComboItem("Локальный прокси через телефон", "local_proxy"));
        }

        private static void SelectComboByValue(ComboBox cmb, string value)
        {
            for (int i = 0; i < cmb.Items.Count; i++)
            {
                var item = cmb.Items[i] as ComboItem;
                if (item != null && string.Equals(item.Value, value, StringComparison.OrdinalIgnoreCase))
                {
                    cmb.SelectedIndex = i;
                    return;
                }
            }
            if (cmb.Items.Count > 0) cmb.SelectedIndex = 0;
        }

        private Label AddStatusRow(Panel parent, string title, int y)
        {
            var lblKey = new Label
            {
                Location = new Point(18, y),
                Size = new Size(175, 22),
                Text = title,
                ForeColor = MutedText
            };
            var lblVal = new Label
            {
                Location = new Point(200, y),
                Size = new Size(445, 22),
                Text = "...",
                Font = new Font("Segoe UI", 9.5f, FontStyle.Bold),
                ForeColor = Color.FromArgb(30, 35, 45),
                AutoEllipsis = true
            };
            parent.Controls.Add(lblKey);
            parent.Controls.Add(lblVal);
            return lblVal;
        }

        private Button CreateButton(string text, Point loc, Size size, Color back, Color fore, bool bold)
        {
            var btn = new Button
            {
                Location = loc,
                Size = size,
                Text = text,
                BackColor = back,
                ForeColor = fore,
                FlatStyle = FlatStyle.Flat,
                Font = new Font("Segoe UI", 9.5f, bold ? FontStyle.Bold : FontStyle.Regular),
                Cursor = Cursors.Hand
            };
            btn.FlatAppearance.BorderSize = 0;
            return btn;
        }

        private void LoadSettingsToUi()
        {
            var s = ConfigManager.LoadSettings();
            _numPort.Value = Math.Max(1, Math.Min(65535, s.ProxyPort));
            _txtFallbackPorts.Text = s.FallbackPorts ?? "10808, 1081";
            _numLocalPort.Value = Math.Max(1024, Math.Min(65535, s.LocalProxyPort));

            _suppressModeChange = true;
            SelectComboByValue(_cmbQuickMode, s.ProxyMode);
            SelectComboByValue(_cmbSettingsMode, s.ProxyMode);
            _suppressModeChange = false;

            int mtuIdx = _cmbMtu.Items.IndexOf(s.Mtu.ToString());
            _cmbMtu.SelectedIndex = mtuIdx >= 0 ? mtuIdx : 2; // 1400

            SelectComboByValue(_cmbDnsMode, s.DnsMode);

            _chkWatchdog.Checked = s.WatchdogEnabled;
            _chkTray.Checked = s.MinimizeToTrayOnClose;

            var domains = ConfigManager.LoadBypassDomains();
            _txtBypassDomains.Text = string.Join(Environment.NewLine, domains.ToArray());
        }

        private void AppendLog(string msg)
        {
            if (InvokeRequired)
            {
                BeginInvoke(new Action<string>(AppendLog), msg);
                return;
            }
            _txtLog.AppendText(string.Format("[{0:HH:mm:ss}] {1}{2}", DateTime.Now, msg, Environment.NewLine));
        }

        private void SetBusy(bool busy)
        {
            _isBusy = busy;
            _btnConnect.Enabled = !busy;
            _btnDisconnect.Enabled = !busy;
            _btnRefresh.Enabled = !busy;
            _btnCheckGoogle.Enabled = !busy;
            _btnSaveSettings.Enabled = !busy;
            _saveLan.Enabled = _testLan.Enabled = _phoneIps.Enabled = !busy;
            _cmbQuickMode.Enabled = !busy;
            _chooseProfile.Enabled = !busy;
            _connectProfile.Enabled = _forgetProfile.Enabled = !busy && File.Exists(WireGuardStore.FilePath);
            UseWaitCursor = busy;
        }

        private async Task QuickModeChangedAsync()
        {
            if (_suppressModeChange || _isBusy) return;
            var item = _cmbQuickMode.SelectedItem as ComboItem;
            if (item == null) return;

            var s = ConfigManager.LoadSettings();
            if (string.Equals(s.ProxyMode, item.Value, StringComparison.OrdinalIgnoreCase)) return;

            if (!CanSwitchMode(s, item.Value))
            {
                _suppressModeChange = true;
                SelectComboByValue(_cmbQuickMode, s.ProxyMode);
                _suppressModeChange = false;
                return;
            }
            s.ProxyMode = ConfigManager.NormalizeMode(item.Value);
            s.ConnectOnFirstLaunch = false;
            ConfigManager.SaveSettings(s);

            _suppressModeChange = true;
            SelectComboByValue(_cmbSettingsMode, s.ProxyMode);
            _suppressModeChange = false;

            AppendLog("Выбран режим работы: " + item.Text);
            if (s.ProxyMode == WireGuardProfile.Mode)
            {
                if (!File.Exists(WireGuardStore.FilePath)) _tabs.SelectedTab = _wireGuardTab;
                await RefreshStatusUiAsync();
                return;
            }

            bool active = SystemController.GetActiveTunInterface() != null || SystemController.IsSingBoxProcessRunning();
            if (active)
            {
                var r = MessageBox.Show("Режим изменён. Переподключить SingBox EveryProxy прямо сейчас, чтобы применить новый режим?",
                    "Смена режима", MessageBoxButtons.YesNo, MessageBoxIcon.Question);
                if (r == DialogResult.Yes)
                {
                    await RunConnectAsync();
                }
            }
        }

        private void ApplyStatusToUi(ConnectionStatus st)
        {
            if (st.IsWireGuard) { ShowWireGuardStatus(st); return; }
            bool anyConnected = st.IsTunUp || st.IsLocalProxyUp;
            if (anyConnected && !st.IsProxyReachable)
            {
                _statusAccentBar.BackColor = AmberColor;
                _lblMainStatus.Text = "Нет связи с телефоном. Проверьте вкладку «Сеть Wi-Fi».";
                _lblMainStatus.ForeColor = AmberColor;
                UpdateTrayVisual(false);
            }
            else if (st.IsTunUp && st.IsLocalProxyUp)
            {
                _statusAccentBar.BackColor = st.PossibleLeak ? AmberColor : GreenColor;
                _lblMainStatus.Text = string.Format("VPN + локальный прокси активны ({0}, 127.0.0.1:{1})", st.TunName, st.LocalProxyPort);
                _lblMainStatus.ForeColor = st.PossibleLeak ? AmberColor : GreenColor;
                UpdateTrayVisual(true);
            }
            else if (st.IsTunUp)
            {
                _statusAccentBar.BackColor = st.PossibleLeak ? AmberColor : GreenColor;
                _lblMainStatus.Text = string.Format("VPN подключён ({0})", st.TunName);
                _lblMainStatus.ForeColor = st.PossibleLeak ? AmberColor : GreenColor;
                UpdateTrayVisual(true);
            }
            else if (st.IsLocalProxyUp)
            {
                _statusAccentBar.BackColor = st.PossibleLeak ? AmberColor : GreenColor;
                _lblMainStatus.Text = string.Format("Локальный прокси активен (127.0.0.1:{0}, без TUN)", st.LocalProxyPort);
                _lblMainStatus.ForeColor = st.PossibleLeak ? AmberColor : GreenColor;
                UpdateTrayVisual(true);
            }
            else if (st.IsVezarusRunning)
            {
                _statusAccentBar.BackColor = AmberColor;
                _lblMainStatus.Text = "Активен сторонний VPN (VezarusPro / WireGuard)";
                _lblMainStatus.ForeColor = AmberColor;
                UpdateTrayVisual(false);
            }
            else
            {
                _statusAccentBar.BackColor = RedColor;
                _lblMainStatus.Text = "Отключён (прямое подключение)";
                _lblMainStatus.ForeColor = RedColor;
                UpdateTrayVisual(false);
            }

            if (st.IsProxyReachable)
            {
                _lblProxyValue.Text = string.Format("{0}:{1} (пинг {2} мс)", st.ProxyIp, st.ProxyPort, st.ProxyPingMs);
                _lblProxyValue.ForeColor = GreenColor;
            }
            else if (!string.IsNullOrEmpty(st.ProxyIp))
            {
                _lblProxyValue.Text = string.Format("{0}:{1} — не отвечает", st.ProxyIp, st.ProxyPort);
                _lblProxyValue.ForeColor = RedColor;
            }
            else
            {
                _lblProxyValue.Text = "Не настроен";
                _lblProxyValue.ForeColor = MutedText;
            }

            if (st.IsLocalProxyUp)
            {
                _lblLocalProxyValue.Text = string.Format("socks5 / http://127.0.0.1:{0} (активен)", st.LocalProxyPort);
                _lblLocalProxyValue.ForeColor = GreenColor;
            }
            else
            {
                _lblLocalProxyValue.Text = string.Format("127.0.0.1:{0} — выключен", st.LocalProxyPort);
                _lblLocalProxyValue.ForeColor = MutedText;
            }

            if (st.ExternalIp != null && st.ExternalIp.Success)
            {
                string suffix = (!st.IsTunUp && st.IsLocalProxyUp) ? " [через прокси]" : "";
                _lblExternalIpValue.Text = st.ExternalIp.FormatSummary() + suffix;
                _lblExternalIpValue.ForeColor = Color.FromArgb(30, 35, 45);
            }
            else
            {
                _lblExternalIpValue.Text = "Не удалось определить";
                _lblExternalIpValue.ForeColor = MutedText;
            }

            if (st.PossibleLeak)
            {
                _lblLeakValue.Text = string.Format("ВНИМАНИЕ: совпадает с прямым IP ({0})!", st.DirectIp);
                _lblLeakValue.ForeColor = RedColor;
            }
            else if (anyConnected && !string.IsNullOrEmpty(st.DirectIp))
            {
                _lblLeakValue.Text = string.Format("Защита активна (прямой IP: {0})", st.DirectIp);
                _lblLeakValue.ForeColor = GreenColor;
            }
            else if (st.IsTunUp)
            {
                _lblLeakValue.Text = "Весь трафик направлен в TUN";
                _lblLeakValue.ForeColor = GreenColor;
            }
            else if (st.IsLocalProxyUp)
            {
                _lblLeakValue.Text = "Изолированный прокси-маршрут активен";
                _lblLeakValue.ForeColor = GreenColor;
            }
            else
            {
                _lblLeakValue.Text = !string.IsNullOrEmpty(st.DirectIp) ? "Прямой IP ПК: " + st.DirectIp : "—";
                _lblLeakValue.ForeColor = MutedText;
            }

            _lblDnsValue.Text = string.IsNullOrEmpty(st.ActiveDns) ? "—" : st.ActiveDns;
            _lblEngineValue.Text = string.IsNullOrEmpty(st.EngineName) ? "не запущен" : st.EngineName;
            _trayStatusItem.Text = "Статус: " + _lblMainStatus.Text;

        }

        private void UpdateTrayVisual(bool connected)
        {
            var old = _trayIcon.Icon;
            _trayIcon.Icon = CreateBadgeIcon(connected ? GreenColor : RedColor, "S");
            if (old != null) old.Dispose();
        }

        private async Task RefreshStatusUiAsync()
        {
            if (_isBusy) return;
            SetBusy(true);
            try
            {
                var st = await VpnOrchestrator.GetStatusAsync().ConfigureAwait(true);
                ApplyStatusToUi(st);
            }
            catch (Exception ex)
            {
                AppendLog("[ОШИБКА] Проверка статуса: " + ex.Message);
            }
            finally
            {
                SetBusy(false);
            }
        }

        private async Task RunConnectAsync(bool firstLaunch = false)
        {
            if (_isBusy) return;
            bool direct = ConfigManager.LoadSettings().ProxyMode == WireGuardProfile.Mode;
            if (direct && !File.Exists(WireGuardStore.FilePath))
            {
                _tabs.SelectedTab = _wireGuardTab;
                return;
            }
            SetBusy(true);
            AppendLog(direct ? "Подключение WireGuard на ПК..." : "Поиск телефона и подключение Every Proxy.");
            try
            {
                Func<string, bool> leakPrompt = ip =>
                {
                    bool allow = false;
                    Invoke(new Action(() =>
                    {
                        var r = MessageBox.Show(
                            string.Format("Внешний IP через телефон ({0}) совпадает с прямым IP вашего ПК.\n\nПохоже, на телефоне выключен VPN или Every Proxy идёт мимо VPN.\nВсё равно подключиться?", ip),
                            "Предупреждение об утечке VPN",
                            MessageBoxButtons.YesNo,
                            MessageBoxIcon.Warning);
                        allow = (r == DialogResult.Yes);
                    }));
                    return allow;
                };

                var st = await VpnOrchestrator.ConnectOrUpdateAsync(AppendLog, leakPrompt, firstLaunch).ConfigureAwait(true);
                ApplyStatusToUi(st);
                if (direct) AppendLog(_lblMainStatus.Text);
                else AppendLog(st.IsProxyReachable ? "Подключение активно." : "Ядро запущено, но телефон не отвечает.");
            }
            catch (OperationCanceledException ex)
            {
                AppendLog(ex.Message);
            }
            catch (Exception ex)
            {
                AppendLog("[ОШИБКА] " + ex.Message);
                if (direct)
                {
                    _tabs.SelectedTab = _wireGuardTab;
                    _profileInfo.Text = ex.Message;
                }
                else if (firstLaunch)
                {
                    _tabs.SelectedIndex = 2;
                    _checkResult.AppendText(ex.Message + Environment.NewLine +
                        "Проверьте Wi-Fi и SOCKS5 на телефоне. Можно указать IP телефона на этой вкладке или повторить подключение в главном окне.");
                }
                else MessageBox.Show(ex.Message, "Ошибка подключения", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
            finally
            {
                SetBusy(false);
            }
        }

        private async Task RunDisconnectAsync()
        {
            if (_isBusy) return;
            SetBusy(true);
            AppendLog("Отключение sing-box...");
            try
            {
                await Task.Run(() => VpnOrchestrator.DisconnectAll(AppendLog));
                await Task.Delay(800).ConfigureAwait(true);
                var st = await VpnOrchestrator.GetStatusAsync().ConfigureAwait(true);
                ApplyStatusToUi(st);
                AppendLog("[OK] SingBox EveryProxy отключён.");
            }
            catch (Exception ex)
            {
                AppendLog("[ОШИБКА] При отключении: " + ex.Message);
            }
            finally
            {
                SetBusy(false);
            }
        }

        private async Task RunCheckGoogleAsync()
        {
            if (_isBusy) return;
            SetBusy(true);
            AppendLog("Проверка доступности Google");
            try
            {
                var report = await VpnOrchestrator.CheckGoogleAsync(AppendLog).ConfigureAwait(true);
                var st = await VpnOrchestrator.GetStatusAsync().ConfigureAwait(true);
                ApplyStatusToUi(st);

                string ipText = (report.ExternalIp != null && report.ExternalIp.Success) ? report.ExternalIp.FormatSummary() : "не определён";
                MessageBox.Show(
                    string.Format("Канал: {0}\nВнешний IP: {1}\nУзлы Google: {2} из {3} доступны.\n\nПодробности записаны в журнал событий.",
                        report.TargetLabel, ipText, report.PassedCount, report.TotalCount),
                    "Проверка Google",
                    MessageBoxButtons.OK,
                    report.PassedCount == report.TotalCount ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
            }
            catch (Exception ex)
            {
                AppendLog("[ОШИБКА] Проверка Google: " + ex.Message);
                MessageBox.Show("Ошибка при проверке: " + ex.Message, "Ошибка", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
            finally
            {
                SetBusy(false);
            }
        }

        private async Task SaveSettingsFromUiAsync()
        {
            var s = ConfigManager.LoadSettings();
            s.ProxyPort = (int)_numPort.Value;
            s.FallbackPorts = _txtFallbackPorts.Text.Trim();
            s.LocalProxyPort = (int)_numLocalPort.Value;

            var modeItem = _cmbSettingsMode.SelectedItem as ComboItem;
            if (modeItem != null)
            {
                if (!CanSwitchMode(s, modeItem.Value)) return;
                if (s.ProxyMode != modeItem.Value) s.ConnectOnFirstLaunch = false;
                s.ProxyMode = ConfigManager.NormalizeMode(modeItem.Value);
            }

            int mtuVal;
            if (int.TryParse(Convert.ToString(_cmbMtu.SelectedItem), out mtuVal))
                s.Mtu = mtuVal;

            var dnsItem = _cmbDnsMode.SelectedItem as ComboItem;
            if (dnsItem != null) s.DnsMode = dnsItem.Value;

            bool watchdogChanged = (s.WatchdogEnabled != _chkWatchdog.Checked);
            s.WatchdogEnabled = _chkWatchdog.Checked;
            s.MinimizeToTrayOnClose = _chkTray.Checked;

            var domains = _txtBypassDomains.Lines
                .Select(l => l.Trim())
                .Where(l => !string.IsNullOrEmpty(l) && !l.StartsWith("#"))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();

            ConfigManager.SaveSettings(s);
            ConfigManager.SaveBypassDomains(domains);

            _suppressModeChange = true;
            SelectComboByValue(_cmbQuickMode, s.ProxyMode);
            _suppressModeChange = false;

            if (watchdogChanged)
            {
                SystemController.SetWatchdogTask(s.WatchdogEnabled);
                AppendLog(s.WatchdogEnabled ? "[OK] Фоновый Watchdog включён в Планировщике заданий." : "[OK] Фоновый Watchdog отключён.");
            }

            AppendLog("[OK] Настройки и исключения сохранены.");

            if (s.ProxyMode == WireGuardProfile.Mode)
            {
                if (!File.Exists(WireGuardStore.FilePath)) _tabs.SelectedTab = _wireGuardTab;
                await RefreshStatusUiAsync();
                return;
            }
            if (SystemController.GetActiveTunInterface() != null || SystemController.IsSingBoxProcessRunning())
            {
                var r = MessageBox.Show("Настройки сохранены. Переподключить SingBox EveryProxy прямо сейчас, чтобы применить изменения?",
                    "Применение настроек", MessageBoxButtons.YesNo, MessageBoxIcon.Question);
                if (r == DialogResult.Yes)
                {
                    _tabs.SelectedIndex = 0;
                    await RunConnectAsync();
                    return;
                }
            }
            else
            {
                MessageBox.Show("Настройки сохранены.", "SingBox EveryProxy", MessageBoxButtons.OK, MessageBoxIcon.Information);
            }

            await RefreshStatusUiAsync();
        }

        private void UninstallProgram()
        {
            var confirm = MessageBox.Show(
                "Удалить программу SingBox EveryProxy, отключить VPN, удалить задачу Watchdog, правила брандмауэра и ярлыки?",
                "Удаление программы",
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Warning);

            if (confirm != DialogResult.Yes) return;

            try
            {
                VpnOrchestrator.DisconnectAll(null);
                SystemController.SetWatchdogTask(false);
                SystemController.RemoveFirewallRules();
                SystemController.FlushDnsCache();

                string desktop = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
                string startMenu = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Programs), "SingBox EveryProxy");
                foreach (var name in new[] { "SingBox EveryProxy.lnk", "Обновить IP Every Proxy.lnk", "Остановить sing-box VPN.lnk" })
                {
                    try { File.Delete(Path.Combine(desktop, name)); } catch { }
                }
                var commonDesktop = Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory);
                var commonStart = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms), "SingBox EveryProxy");
                foreach (var folder in new[] { startMenu, commonDesktop, commonStart }.Where(path => !string.IsNullOrEmpty(path)))
                    File.Delete(Path.Combine(folder, "SingBox EveryProxy.lnk"));

                // Самоудаление папки установки после завершения процесса
                var psi = new ProcessStartInfo
                {
                    FileName = "cmd.exe",
                    Arguments = string.Format("/c ping 127.0.0.1 -n 3 >nul & rmdir /s /q \"{0}\"", ConfigManager.InstallDir),
                    UseShellExecute = false,
                    CreateNoWindow = true
                };
                Process.Start(psi);

                MessageBox.Show("Программа и все её компоненты успешно удалены.", "Удаление завершено", MessageBoxButtons.OK, MessageBoxIcon.Information);
                _allowClose = true;
                Close();
            }
            catch (Exception ex)
            {
                MessageBox.Show("Ошибка при удалении: " + ex.Message, "Ошибка", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private void RestoreFromTray()
        {
            Show();
            WindowState = FormWindowState.Normal;
            ShowInTaskbar = true;
            Activate();
        }

        private void MainForm_FormClosing(object sender, FormClosingEventArgs e)
        {
            if (!_allowClose && e.CloseReason == CloseReason.UserClosing && _chkTray.Checked)
            {
                e.Cancel = true;
                Hide();
                ShowInTaskbar = false;
                if (!_trayHintShown)
                {
                    _trayHintShown = true;
                    _trayIcon.ShowBalloonTip(2500, "SingBox EveryProxy", "Программа свёрнута в трей. Нажмите правой кнопкой по значку для управления.", ToolTipIcon.Info);
                }
                return;
            }
            if (_trayIcon != null) _trayIcon.Visible = false;
        }

        private static Icon CreateBadgeIcon(Color bg, string letter)
        {
            using (var bmp = new Bitmap(32, 32))
            using (var g = Graphics.FromImage(bmp))
            {
                g.SmoothingMode = SmoothingMode.AntiAlias;
                using (var brush = new SolidBrush(bg))
                {
                    g.FillEllipse(brush, 2, 2, 28, 28);
                }
                using (var font = new Font("Segoe UI", 14f, FontStyle.Bold, GraphicsUnit.Pixel))
                using (var sf = new StringFormat { Alignment = StringAlignment.Center, LineAlignment = StringAlignment.Center })
                {
                    g.DrawString(letter, font, Brushes.White, new RectangleF(2, 1, 28, 29), sf);
                }
                return Icon.FromHandle(bmp.GetHicon());
            }
        }

        private class ComboItem
        {
            public string Text { get; private set; }
            public string Value { get; private set; }
            public ComboItem(string text, string value) { Text = text; Value = value; }
            public override string ToString() { return Text; }
        }
    }
}
