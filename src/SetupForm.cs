using System;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace SingBoxEveryProxy
{
    public class SetupForm : Form
    {
        private ProgressBar _progress;
        private Label _lblStep;
        private Label _lblInstallDirectory;
        private CheckBox _chkShortcuts;
        private bool _installing;
        private CheckBox _chkLaunchAfter;
        private Button _btnInstall;
        private Button _btnCancel;

        private static readonly Color AccentBlue = Color.FromArgb(0, 103, 192);
        private static readonly Color BgColor = Color.FromArgb(243, 245, 249);
        private static readonly Color GreenColor = Color.FromArgb(16, 124, 16);

        public SetupForm()
        {
            Text = "Установка SingBox EveryProxy";
            Size = new Size(520, 425);
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            StartPosition = FormStartPosition.CenterScreen;
            BackColor = BgColor;
            Font = new Font("Segoe UI", 9.5f);
            Icon = CreateBadgeIcon(AccentBlue, "S");

            var header = new Panel
            {
                Location = new Point(0, 0),
                Size = new Size(520, 74),
                BackColor = Color.White
            };
            header.Controls.Add(new Label
            {
                Location = new Point(20, 12),
                Size = new Size(460, 26),
                Text = "Установка SingBox EveryProxy",
                Font = new Font("Segoe UI", 13f, FontStyle.Bold),
                ForeColor = Color.FromArgb(25, 30, 40)
            });
            header.Controls.Add(new Label
            {
                Location = new Point(20, 40),
                Size = new Size(470, 20),
                Text = "Подключение ПК через Every Proxy на телефоне",
                ForeColor = Color.FromArgb(95, 102, 115)
            });
            Controls.Add(header);

            var card = new Panel
            {
                Location = new Point(18, 90),
                Size = new Size(468, 225),
                BackColor = Color.White,
                BorderStyle = BorderStyle.FixedSingle
            };

            _lblInstallDirectory = new Label
            {
                Location = new Point(16, 14),
                Size = new Size(435, 44),
                Text = "Включены ядро sing-box и проверка Wi-Fi.",
                ForeColor = Color.FromArgb(60, 68, 80)
            };
            card.Controls.Add(_lblInstallDirectory);

            _chkShortcuts = new CheckBox
            {
                Location = new Point(16, 66),
                Size = new Size(435, 24),
                Checked = true,
                Text = "Создать ярлык «SingBox EveryProxy» на Рабочем столе и в Пуск"
            };
            _chkLaunchAfter = new CheckBox
            {
                Location = new Point(16, 96),
                Size = new Size(435, 24),
                Checked = true,
                Text = "Открыть программу после установки"
            };

            _lblStep = new Label
            {
                Location = new Point(16, 164),
                Size = new Size(435, 20),
                Text = "Готово к установке.",
                ForeColor = Color.FromArgb(95, 102, 115)
            };

            _progress = new ProgressBar
            {
                Location = new Point(16, 188),
                Size = new Size(434, 20),
                Minimum = 0,
                Maximum = 100,
                Value = 0
            };

            card.Controls.Add(_chkShortcuts);
            card.Controls.Add(new Label
            {
                Location = new Point(16, 130),
                Size = new Size(435, 30),
                Text = "Перед первым запуском включите SOCKS5 в Every Proxy на телефоне."
            });
            card.Controls.Add(_chkLaunchAfter);
            card.Controls.Add(_lblStep);
            card.Controls.Add(_progress);
            Controls.Add(card);

            _btnInstall = new Button
            {
                Location = new Point(236, 332),
                Size = new Size(135, 38),
                Text = "Установить",
                BackColor = AccentBlue,
                ForeColor = Color.White,
                FlatStyle = FlatStyle.Flat,
                Font = new Font("Segoe UI", 9.5f, FontStyle.Bold),
                Cursor = Cursors.Hand
            };
            _btnInstall.FlatAppearance.BorderSize = 0;
            _btnInstall.Click += async (s, e) => await RunInstallAsync();

            _btnCancel = new Button
            {
                Location = new Point(381, 332),
                Size = new Size(105, 38),
                Text = "Отмена",
                BackColor = Color.White,
                ForeColor = Color.FromArgb(40, 45, 55),
                FlatStyle = FlatStyle.Flat,
                Cursor = Cursors.Hand
            };
            _btnCancel.FlatAppearance.BorderColor = Color.FromArgb(210, 215, 224);
            _btnCancel.FlatAppearance.BorderSize = 1;
            _btnCancel.Click += (s, e) => Close();

            Controls.Add(_btnInstall);
            Controls.Add(_btnCancel);
            FormClosing += (s, e) => { if (_installing) e.Cancel = true; };
        }

        private void SetProgress(int value, string text)
        {
            if (InvokeRequired)
            {
                BeginInvoke(new Action<int, string>(SetProgress), value, text);
                return;
            }
            _progress.Value = Math.Max(0, Math.Min(100, value));
            _lblStep.Text = text;
        }

        private async Task RunInstallAsync()
        {
            _installing = true;
            _btnInstall.Enabled = _btnCancel.Enabled = _chkShortcuts.Enabled = _chkLaunchAfter.Enabled = false;
            bool shortcuts = _chkShortcuts.Checked;
            bool launch = _chkLaunchAfter.Checked;
            bool installed = false;
            string directory = null;
            string app = null;

            try
            {
                directory = SetupFiles.SelectInstallDirectory(ConfigManager.ProtectedInstallDir, ConfigManager.LegacyInstallDir);
                app = Path.Combine(directory, SetupFiles.AppName);
                _lblInstallDirectory.Text = directory + "\nВключены ядро sing-box и проверка Wi-Fi.";
                await Task.Run(() =>
                {
                    if (!Environment.Is64BitOperatingSystem)
                        throw new PlatformNotSupportedException("Нужна Windows 10 или 11 для процессора x64.");

                    SetupFiles.CheckInstalledProcesses(directory);
                    if (directory != ConfigManager.LegacyInstallDir && Directory.Exists(ConfigManager.LegacyInstallDir))
                        SetupFiles.CheckInstalledProcesses(ConfigManager.LegacyInstallDir);
                    SetupFiles.PrepareProtectedDirectory(directory);
                    SetProgress(20, "Распаковка и проверка компонентов...");
                    using (var payload = SetupFiles.OpenPackage())
                        SetupFiles.Install(payload, directory, SetupFiles.ValidateCore);
                });
                installed = true;
                if (shortcuts)
                {
                    SetProgress(90, "Создание ярлыков...");
                    CreateShortcuts(app, Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory),
                        Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms));
                }
                SetProgress(100, "Установка завершена.");
                _lblStep.ForeColor = GreenColor;
                if (launch)
                    Process.Start(new ProcessStartInfo { FileName = app, WorkingDirectory = directory, UseShellExecute = true });
            }
            catch (Exception ex)
            {
                _lblStep.ForeColor = Color.FromArgb(196, 43, 28);
                _lblStep.Text = installed ? "Файлы программы установлены." : "Установка прервана.";
                string message = installed ? ex.Message + "\n\nПрограмму можно открыть из папки установки:\n" + app : ex.Message;
                MessageBox.Show(message, "Установка SingBox EveryProxy", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                _btnInstall.Enabled = _chkShortcuts.Enabled = _chkLaunchAfter.Enabled = true;
                return;
            }
            finally
            {
                _installing = false;
                _btnCancel.Enabled = true;
            }

            _btnCancel.Text = "Готово";
            if (launch) Close();
        }

        internal static void CreateShortcuts(string app, string desktop, string programs)
        {
            string start = Path.Combine(programs, "SingBox EveryProxy");
            string directory = Path.GetDirectoryName(app);
            Directory.CreateDirectory(desktop);
            Directory.CreateDirectory(start);
            foreach (var folder in new[] { desktop, start })
                SystemController.CreateShortcut(Path.Combine(folder, "SingBox EveryProxy.lnk"), app, directory, app + ",0", "Подключение ПК через Every Proxy");
        }

        private static Icon CreateBadgeIcon(Color bg, string letter)
        {
            using (var bmp = new Bitmap(32, 32))
            using (var g = Graphics.FromImage(bmp))
            {
                g.SmoothingMode = SmoothingMode.AntiAlias;
                using (var brush = new SolidBrush(bg)) g.FillEllipse(brush, 2, 2, 28, 28);
                using (var font = new Font("Segoe UI", 14f, FontStyle.Bold, GraphicsUnit.Pixel))
                using (var sf = new StringFormat { Alignment = StringAlignment.Center, LineAlignment = StringAlignment.Center })
                    g.DrawString(letter, font, Brushes.White, new RectangleF(2, 1, 28, 29), sf);
                return Icon.FromHandle(bmp.GetHicon());
            }
        }

        [STAThread]
        static void Main()
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            bool created;
            using (var mutex = new Mutex(true, "Global\\SingBoxEveryProxy_Setup", out created))
            {
                if (created) Application.Run(new SetupForm());
                else MessageBox.Show("Установщик уже открыт.", "SingBox EveryProxy");
            }
        }
    }
}
