using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Reflection;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;

namespace SingBoxEveryProxy
{
    internal static class SetupFiles
    {
        internal const string AppName = "SingBoxEveryProxy.exe";
        internal const string CoreName = "sing-box-core.exe";
        internal static readonly string[] PayloadNames =
        {
            AppName, CoreName, "libcronet.dll", "Check-WiFi.exe", "WiFi.txt",
            "sing-box-LICENSE.txt", "GPL-3.0.txt", "Components.txt"
        };

        internal static string SelectInstallDirectory(string preferred, string legacy)
        {
            if (Directory.Exists(preferred) || !Directory.Exists(legacy))
                return preferred;

            try
            {
                ValidateProtectedDirectory(legacy);
                return legacy;
            }
            catch (IOException) { return preferred; }
            catch (UnauthorizedAccessException) { return preferred; }
        }

        // Код и конфигурация запускаются с правами администратора.
        internal static void PrepareProtectedDirectory(string directory)
        {
            var admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            var users = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
            var security = new DirectorySecurity();
            security.SetOwner(admins);
            security.SetAccessRuleProtection(true, false);
            var inheritance = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
            security.AddAccessRule(new FileSystemAccessRule(admins, FileSystemRights.FullControl, inheritance, PropagationFlags.None, AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(system, FileSystemRights.FullControl, inheritance, PropagationFlags.None, AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(users, FileSystemRights.ReadAndExecute, inheritance, PropagationFlags.None, AccessControlType.Allow));
            Directory.CreateDirectory(directory, security);
            ValidateProtectedDirectory(directory);
        }

        private static void ValidateProtectedDirectory(string directory)
        {
            var admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            RequireProtected(directory, admins, system, Directory.GetAccessControl(directory));
            foreach (var name in PayloadNames.Concat(new[] { "settings.json", "config.json", "config.tmp.json", "config.json.bak", "bypass-domains.txt" }))
                if (Directory.Exists(Path.Combine(directory, name)))
                    throw new IOException("Ожидался файл в папке установки. " + name);

            foreach (var path in Directory.EnumerateFiles(directory))
                RequireProtected(path, admins, system, File.GetAccessControl(path));
        }

        private static void RequireProtected(string path, SecurityIdentifier admins, SecurityIdentifier system, FileSystemSecurity security)
        {
            var owner = (SecurityIdentifier)security.GetOwner(typeof(SecurityIdentifier));
            var current = WindowsIdentity.GetCurrent().User;
            const FileSystemRights write = FileSystemRights.Write | FileSystemRights.Delete |
                FileSystemRights.DeleteSubdirectoriesAndFiles | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership;
            if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0 ||
                (!owner.Equals(admins) && !owner.Equals(system) && !owner.Equals(current)))
                throw new IOException("Недоверенный владелец или ссылка в папке установки. " + path);

            foreach (FileSystemAccessRule rule in security.GetAccessRules(true, true, typeof(SecurityIdentifier)))
            {
                if (rule.AccessControlType == AccessControlType.Allow &&
                    (rule.PropagationFlags & PropagationFlags.InheritOnly) == 0 && (rule.FileSystemRights & write) != 0 &&
                    !rule.IdentityReference.Equals(admins) && !rule.IdentityReference.Equals(system) &&
                    !rule.IdentityReference.Equals(current))
                    throw new IOException("Проверьте права записи в папке установки. " + path);
            }
        }

        internal static Stream OpenPackage()
        {
            var payload = typeof(SetupFiles).Assembly.GetManifestResourceStream("payload.zip");
            if (payload == null) throw new InvalidDataException("В установщике отсутствуют файлы программы.");
            return payload;
        }

        internal static void ExtractPackage(Stream payload, string staging)
        {
            using (var zip = new ZipArchive(payload, ZipArchiveMode.Read, true))
            {
                var files = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (var entry in zip.Entries)
                {
                    if (!PayloadNames.Contains(entry.FullName, StringComparer.Ordinal) ||
                        !files.Add(entry.FullName) || entry.Length == 0)
                        throw new InvalidDataException("Установочный архив повреждён.");
                    entry.ExtractToFile(Path.Combine(staging, entry.FullName));
                }
                if (files.Count != PayloadNames.Length)
                    throw new InvalidDataException("В установочном архиве не хватает файлов.");
            }
        }

        internal static void Install(Stream payload, string directory, Action<string> validateCore)
        {
            string staging = Path.Combine(directory, "setup-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(staging);
            var committed = new List<string>();
            bool preserveStaging = false;
            try
            {
                ExtractPackage(payload, staging);
                validateCore(staging);
                string settings = Path.Combine(directory, "settings.json");
                var names = PayloadNames.ToList();
                if (!File.Exists(settings))
                {
                    var defaults = new AppSettings { ConnectOnFirstLaunch = true, ProxyMode = WireGuardProfile.Mode };
                    File.WriteAllText(Path.Combine(staging, "settings.json"), JsonHelper.SerializePretty(defaults), new UTF8Encoding(false));
                    names.Add("settings.json");
                }

                foreach (string name in names)
                {
                    string source = Path.Combine(staging, name);
                    string target = Path.Combine(directory, name);
                    if (File.Exists(target))
                        File.Replace(source, target, Path.Combine(staging, name + ".old"));
                    else
                        File.Move(source, target);
                    committed.Add(name);
                }
            }
            catch (Exception ex)
            {
                try
                {
                    foreach (string name in Enumerable.Reverse(committed))
                    {
                        string backup = Path.Combine(staging, name + ".old");
                        string target = Path.Combine(directory, name);
                        if (File.Exists(backup)) File.Replace(backup, target, null);
                        else File.Delete(target);
                    }
                }
                catch (Exception rollbackError)
                {
                    preserveStaging = true;
                    throw new IOException("Установка прервалась. Копии файлов остались в " + staging,
                        new AggregateException(ex, rollbackError));
                }
                throw;
            }
            finally
            {
                if (!preserveStaging)
                {
                    try { Directory.Delete(staging, true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
                }
            }
        }

        internal static void ValidateCore(string directory)
        {
            string output;
            int code = SystemController.RunHiddenProcess(Path.Combine(directory, CoreName), "version", directory, 15000, out output);
            if (code != 0 || !output.Contains("windows/amd64"))
                throw new IOException("Не удалось запустить ядро sing-box для Windows x64. " + output);
        }

        internal static void CheckInstalledProcesses(string directory)
        {
            foreach (string name in new[] { AppName, CoreName })
            {
                foreach (var process in Process.GetProcessesByName(Path.GetFileNameWithoutExtension(name)))
                {
                    using (process)
                    {
                        string path;
                        try { path = process.MainModule.FileName; }
                        catch (InvalidOperationException) { continue; }
                        if (string.Equals(path, Path.Combine(directory, name), StringComparison.OrdinalIgnoreCase))
                            throw new IOException("Отключите VPN в SingBox EveryProxy и закройте программу через значок в трее. Затем повторите установку.");
                    }
                }
            }
        }
    }
}
