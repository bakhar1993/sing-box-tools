param([switch]$Test, [switch]$Live, [switch]$Package, [switch]$Setup)
$ErrorActionPreference = 'Stop'
Push-Location $PSScriptRoot
try {
    $compiler = "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
    [void][IO.Directory]::CreateDirectory((Join-Path $pwd 'build'))
    $common = @('/nologo','/codepage:65001','/optimize+','/r:System.Web.Extensions.dll',
        '/r:System.ServiceProcess.dll','/r:System.Windows.Forms.dll','/r:System.Drawing.dll',
        '/r:System.IO.Compression.dll','/r:System.IO.Compression.FileSystem.dll',
        'src\Models.cs','src\CoreEngine.cs','src\HomeLan.cs','src\NetworkCheck.cs','/r:System.Security.dll','src\WireGuardProfile.cs','src\WireGuardConnection.cs')
    & $compiler /target:winexe /platform:x64 /win32manifest:src\app.manifest /win32icon:src\app.ico /out:build\SingBoxEveryProxy.exe @common src\MainForm.cs src\NetworkTab.cs src\WireGuardTab.cs src\Program.cs
    if ($LASTEXITCODE) { throw 'Ошибка сборки приложения' }
    & $compiler /target:exe /win32icon:src\app.ico /out:build\Check-WiFi.exe @common src\CheckProgram.cs
    if ($LASTEXITCODE) { throw 'Ошибка сборки диагностики' }
    if ($Test -or $Live -or $Package -or $Setup) {
        & $compiler /target:exe /out:build\NetworkTests.exe @common tests\NetworkTests.cs tests\WireGuardTests.cs
        if ($LASTEXITCODE) { throw 'Ошибка сборки тестов' }
        if ($Live) { & .\build\NetworkTests.exe --live } else { & .\build\NetworkTests.exe }
        if ($LASTEXITCODE) { throw 'Ошибка проверки сети' }
        foreach ($mode in 'tun','tun_proxy','local_proxy') {
            & .\sing-box-core.exe check -c "build\$mode.json"
            if ($LASTEXITCODE) { throw "Ошибка конфигурации $mode" }
        }
    }
    if ($Package) {
        Compress-Archive -LiteralPath 'build\SingBoxEveryProxy.exe','build\Check-WiFi.exe','WiFi.txt' -DestinationPath 'EveryProxy-WiFi.zip' -Force
    }
    if ($Setup) {
        Add-Type -AssemblyName System.IO.Compression,System.IO.Compression.FileSystem
        $expected = @{
            'sing-box-core.exe' = '8F30682EE198855440D2A7FE070D5D3653793B2D01BB8C85EEA88F93BBE7C8B9'
            'libcronet.dll' = '3217C6260FBCA5F16072E0B79735742F40109A63BB0FF88FD6B96DD6B54A2928'
        }
        foreach ($name in $expected.Keys) {
            if ((Get-FileHash -LiteralPath $name).Hash -ne $expected[$name]) {
                throw "Файл $name отличается от выпуска sing-box 1.14.4 для Windows x64"
            }
        }
        $payloadPath = Join-Path $pwd 'build\setup-payload.zip'
        $output = [IO.File]::Create($payloadPath)
        try {
            $payload = [IO.Compression.ZipArchive]::new($output, [IO.Compression.ZipArchiveMode]::Create)
            try {
                $paths = 'build\SingBoxEveryProxy.exe','sing-box-core.exe','libcronet.dll',
                    'build\Check-WiFi.exe','WiFi.txt','sing-box-LICENSE.txt','GPL-3.0.txt','Components.txt'
                foreach ($path in $paths) {
                    $name = Split-Path -Leaf $path
                    [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($payload, (Join-Path $pwd $path),
                        $name, [IO.Compression.CompressionLevel]::Optimal)
                }
            } finally { $payload.Dispose() }
        } finally { $output.Dispose() }
        & $compiler /target:winexe /platform:x64 /win32manifest:src\app.manifest /win32icon:src\app.ico /resource:build\setup-payload.zip,payload.zip /out:EveryProxy-Setup-x64-v2.2.0.exe @common src\SetupFiles.cs src\SetupForm.cs
        if ($LASTEXITCODE) { throw 'Ошибка сборки установщика' }
    }
} finally { Pop-Location }
