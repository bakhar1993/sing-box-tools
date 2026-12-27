param([string]$Installer = (Join-Path $PSScriptRoot '..\EveryProxy-Setup-x64-v2.2.0.exe'))
$ErrorActionPreference = 'Stop'
$binary = (Resolve-Path -LiteralPath $Installer).Path
$asm = [Reflection.Assembly]::LoadFrom($binary)
$setup = $asm.GetType('SingBoxEveryProxy.SetupFiles', $true)
$flags = [Reflection.BindingFlags]'Static,NonPublic'
$install = $setup.GetMethod('Install', $flags)
$validate = $setup.GetMethod('ValidateCore', $flags)
$validator = [Delegate]::CreateDelegate([Action[string]],$validate)

$root = Join-Path (Split-Path -Parent $binary) 'build'
$folderName = 'install-test-' + [Guid]::NewGuid().ToString('N')
$testDir = Join-Path $root $folderName
[void][IO.Directory]::CreateDirectory($testDir)

function Install-TestPackage {
    $payload = $asm.GetManifestResourceStream('payload.zip')
    if (!$payload) { throw 'Пакет не встроен в установщик' }
    try { [void]$install.Invoke($null, @($payload, $testDir.PSObject.BaseObject, $validator)) }
    finally { $payload.Dispose() }
}

try {
    Install-TestPackage
    "Чистая установка завершена"
    foreach ($name in $setup.GetField('PayloadNames',$flags).GetValue($null)) {
        if (!(Test-Path -LiteralPath (Join-Path $testDir $name) -PathType Leaf)) { throw "Отсутствует $name" }
    }
    $settingsFile = Join-Path $testDir 'settings.json'
    $settings = Get-Content -LiteralPath $settingsFile -Raw | ConvertFrom-Json
    if (!$settings.ConnectOnFirstLaunch -or $settings.LastProxyIp -or $settings.WatchdogEnabled -or $settings.ProxyMode -ne 'wireguard') {
        throw 'Неверные настройки чистой установки'
    }

    $core = Join-Path $testDir 'sing-box-core.exe'
    foreach ($mode in 'tun','tun_proxy','local_proxy') {
        & $core check -c (Join-Path $root "$mode.json")
        if ($LASTEXITCODE) { throw "Установленное ядро не проверило $mode" }
    }

    $app = Join-Path $testDir 'SingBoxEveryProxy.exe'
    $desktop = Join-Path $testDir 'Общий рабочий стол'
    $programs = Join-Path $testDir 'Общие программы'
    $setupForm = $asm.GetType('SingBoxEveryProxy.SetupForm',$true)
    $createShortcuts = $setupForm.GetMethod('CreateShortcuts',$flags)
    $arguments = @($app.PSObject.BaseObject, $desktop.PSObject.BaseObject, $programs.PSObject.BaseObject)
    $shell = New-Object -ComObject WScript.Shell
    foreach ($attempt in 1,2) {
        $createShortcuts.Invoke($null,$arguments)
        foreach ($linkPath in (Join-Path $desktop 'SingBox EveryProxy.lnk'),
                              (Join-Path $programs 'SingBox EveryProxy\SingBox EveryProxy.lnk')) {
            if (!(Test-Path -LiteralPath $linkPath -PathType Leaf)) { throw "Отсутствует ярлык $linkPath" }
            $link = $shell.CreateShortcut($linkPath)
            if ($link.TargetPath -ne $app -or $link.WorkingDirectory -ne $testDir -or
                $link.IconLocation -ne "$app,0") { throw "Неверные свойства ярлыка $linkPath" }
        }
    }

    "Ярлык и настройки проверены"

    $preferred = Join-Path $testDir 'ProtectedInstall'
    $legacyParent = Join-Path $testDir 'LegacyParent'
    [void][IO.Directory]::CreateDirectory($legacyParent)
    $legacy = Join-Path $legacyParent 'LegacyInstall'
    $selectDirectory = $setup.GetMethod('SelectInstallDirectory', $flags)
    $currentSid = [Security.Principal.WindowsIdentity]::GetCurrent().User
    $usersSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-545')
    $acl = [IO.Directory]::GetAccessControl($legacyParent,[Security.AccessControl.AccessControlSections]::Access)
    $acl.SetAccessRuleProtection($true,$false)
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
        $currentSid,'FullControl','ContainerInherit,ObjectInherit','None','Allow'))
    [IO.Directory]::SetAccessControl($legacyParent,$acl)
    if ($selectDirectory.Invoke($null,@($preferred.PSObject.BaseObject,$legacy.PSObject.BaseObject)) -ne $preferred) {
        throw 'Для чистой установки ожидалась защищённая папка'
    }
    [void][IO.Directory]::CreateDirectory($legacy)
    if ($selectDirectory.Invoke($null,@($preferred.PSObject.BaseObject,$legacy.PSObject.BaseObject)) -ne $legacy) {
        throw 'Защищённую старую папку можно было использовать для обновления'
    }
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
        $usersSid,'Write','ContainerInherit','None','Allow'))
    [IO.Directory]::SetAccessControl($legacyParent,$acl)
    $beforeAcl = (Get-Acl -LiteralPath $legacy).Sddl
    if ($selectDirectory.Invoke($null,@($preferred.PSObject.BaseObject,$legacy.PSObject.BaseObject)) -ne $preferred) {
        throw 'Унаследованная запись обычных пользователей должна переключить установку на защищённую папку'
    }
    if ((Get-Acl -LiteralPath $legacy).Sddl -ne $beforeAcl -or (Test-Path -LiteralPath $preferred)) {
        throw 'Проверка пути изменила старую папку или преждевременно создала новую'
    }
    $config = $asm.GetType('SingBoxEveryProxy.ConfigManager',$true)
    $resolve = $config.GetMethod('ResolveInstallDirectory',$flags)
    $programFilesInstall = $config.GetField('ProtectedInstallDir',$flags).GetValue($null)
    $legacyInstall = $config.GetField('LegacyInstallDir',$flags).GetValue($null)
    if ($resolve.Invoke($null,@($programFilesInstall + '\')) -ne $programFilesInstall -or
        $resolve.Invoke($null,@($legacyInstall)) -ne $legacyInstall) {
        throw 'Программа не выбрала свою папку настроек'
    }
    "Выбор папки и унаследованные права записи проверены"
    $settingsFileHash = (Get-FileHash -LiteralPath $settingsFile).Hash
    [IO.File]::WriteAllText($app,'Проверочный файл прежней версии')
    $before = (Get-FileHash -LiteralPath $app).Hash
    $lockedCore = [IO.File]::Open($core,'Open','Read','None')
    try {
        $blocked = $false
        try { Install-TestPackage } catch [System.IO.IOException] { $blocked = $true }
        if (!$blocked) { throw 'Ожидался отказ при занятом ядре' }
        if ((Get-FileHash -LiteralPath $app).Hash -ne $before) { throw 'Предыдущая версия приложения не восстановлена' }
    } finally { $lockedCore.Dispose() }

    "Откат проверен"
    Install-TestPackage
    if ((Get-FileHash -LiteralPath $settingsFile).Hash -ne $settingsFileHash) { throw 'Установка изменила настройки' }
    if ((Get-FileHash -LiteralPath $app).Hash -ne (Get-FileHash -LiteralPath (Join-Path $root 'SingBoxEveryProxy.exe')).Hash) { throw 'Установленная сборка отличается от исходной' }
    'Проверены чистая установка, ярлык, три конфигурации, повторная установка и откат при занятом ядре.'
} finally {
    $resolved = (Resolve-Path -LiteralPath $testDir).Path
    if ($resolved -eq (Join-Path $root $folderName) -and $folderName -match '^install-test-[0-9a-f]{32}$') {
        Remove-Item -LiteralPath $resolved -Recurse -Force
    }
}
