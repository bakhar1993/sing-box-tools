# SingBox EveryProxy for Windows

[Русский](#русский) · [English](#english)

## Русский

Приложение для Windows подключает ПК к интернету через SOCKS5-сервер на телефоне. Телефон и ПК могут работать на разных диапазонах Wi-Fi одного роутера, если между устройствами доступен порт SOCKS5.

- Режим TUN для системного трафика, локальный прокси HTTP/SOCKS5 или оба режима одновременно.
- Автопоиск телефона, отдельные профили роутеров и ручной ввод одного или двух IP.
- Диагностика TCP, SOCKS5 и HTTPS через телефон, в том числе через отдельную утилиту.

### Установка

1. Скачайте x64-установщик со [страницы выпусков](https://github.com/bakhar1993/sing-box-tools/releases). Поддерживаются Windows 10 и 11 x64. Windows запрашивает права администратора.
2. Запустите SOCKS5 в Every Proxy на телефоне. Подключите телефон и ПК к домашней сети.
3. Откройте SingBox EveryProxy. При первом запуске приложение попробует найти телефон и подобрать DNS. Если поиск не удался, укажите IPv4 телефона на вкладке «Сеть Wi-Fi». Порт задаётся в настройках.

Если роутер изолирует клиентов или использует отдельные подсети без маршрута между ними, проверьте соединение на одной основной сети. Диагностика показывает, на каком этапе прервалось подключение.

### Сборка

Скачайте [официальный выпуск sing-box 1.14.4 для Windows amd64](https://github.com/SagerNet/sing-box/releases/tag/v1.14.4). Положите в корень проекта файлы `sing-box.exe` (переименуйте в `sing-box-core.exe`) и `libcronet.dll`. Сборка сверяет хеши этих компонентов перед упаковкой. Ссылки на исходники и лицензии указаны в [Components.txt](Components.txt).

```powershell
powershell.exe -NoProfile -File .\build.ps1 -Setup
powershell.exe -NoProfile -File .\tests\Test-Installer.ps1
```

Первая команда собирает установщик и проверяет сетевую логику. Вторая распаковывает его в тестовую папку и проверяет настройки, откат и оба ярлыка.

## English

This Windows app connects a PC to the internet through a SOCKS5 server running on a phone. The PC and phone can use different Wi-Fi bands on the same router as long as the SOCKS5 port is reachable.

- System-wide TUN, a local HTTP/SOCKS5 proxy, or both.
- Phone discovery, per-router profiles, and an option to enter one or two IP addresses.
- TCP, SOCKS5, and HTTPS diagnostics, including a standalone tool.

### Installation

1. Download the x64 installer from the [Releases page](https://github.com/bakhar1993/sing-box-tools/releases). It supports 64-bit Windows 10 and 11. Windows prompts for administrator access.
2. Start the SOCKS5 server in Every Proxy on your phone. Connect the phone and PC to your home network.
3. Open SingBox EveryProxy. It tries to find the phone and select a working DNS resolver on first launch. If discovery fails, enter the phone's IPv4 address on the Wi-Fi tab. Set the SOCKS5 port in Settings.

If your router isolates clients or uses separate subnets without a route between them, try connecting both devices to the primary network. The diagnostics show where the connection fails.

### Build

Download the official [sing-box 1.14.4 release for Windows amd64](https://github.com/SagerNet/sing-box/releases/tag/v1.14.4). Place `sing-box.exe` (renamed to `sing-box-core.exe`) and `libcronet.dll` in the project root. The build checks both hashes before packaging. See [Components.txt](Components.txt) for source and license information.

```powershell
powershell.exe -NoProfile -File .\build.ps1 -Setup
powershell.exe -NoProfile -File .\tests\Test-Installer.ps1
```

The first command builds the installer and runs the network tests. The second extracts it into a test directory and verifies the settings, rollback, and both shortcuts.
