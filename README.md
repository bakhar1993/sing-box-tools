# SingBox EveryProxy for Windows

[Русский](#русский) · [English](#english) · [Windows x64](https://github.com/bakhar1993/sing-box-tools/releases/latest)

## Русский

Подключите компьютер к VPN напрямую по файлу WireGuard `.conf` или используйте SOCKS5-сервер на телефоне. Приложение работает на Windows 10 и 11 x64. Ядро sing-box входит в установщик.

### Прямое подключение WireGuard

1. Скачайте [установщик для Windows x64](https://github.com/bakhar1993/sing-box-tools/releases/latest). Для установки и запуска туннеля нужны права администратора.
2. Откройте вкладку **WireGuard** и нажмите **Выбрать .conf и подключить**. На чистой установке эта вкладка открывается автоматически. При обновлении выбранный ранее режим сохраняется.
3. Выберите профиль от VPN-провайдера. При следующем подключении нажмите **Подключить сохранённый профиль**. Кнопка отключения находится в главном окне и в меню значка рядом с часами.

Поддерживается стандартный WireGuard с одним сервером `[Peer]`. Программа читает адреса, маршруты `AllowedIPs`, DNS, MTU, ключи и интервал поддержания соединения. Профили с командами, особыми таблицами маршрутизации и расширениями AmneziaWG отклоняются.

Если DNS в профиле не указан, полный туннель IPv4 использует 1.1.1.1 через VPN, а раздельный туннель сохраняет системный DNS. При полном IPv4-туннеле программа проверяет доступ через интерфейс VPN запросом к api.ipify.org. Если для полного IPv4-туннеля нет маршрутов IPv6, трафик IPv6 блокируется в TUN. Для раздельных маршрутов проверяйте доступ к ресурсу из нужной сети. Запуск адаптера сам по себе не подтверждает связь с сервером.

Копия профиля защищена Windows DPAPI для текущей учётной записи. Кнопка **Забыть сохранённый профиль** удаляет эту копию. Сохраняйте исходный файл в безопасном месте. Настройки телефона, исключения сайтов и фоновый поиск телефона действуют только в режимах Every Proxy.

### Подключение через телефон

Запустите SOCKS5 в Every Proxy и выберите режим через телефон в главном окне. ПК и телефон могут работать на разных диапазонах Wi-Fi одного роутера, если между ними доступен порт SOCKS5. При необходимости задайте IP телефона на вкладке **Сеть Wi-Fi**. Порт задаётся в настройках. Доступны режимы TUN, локального прокси и их сочетание.

### Сборка и проверка

Скачайте [sing-box 1.14.4 для Windows amd64](https://github.com/SagerNet/sing-box/releases/tag/v1.14.4). Поместите в корень проекта `sing-box.exe` под именем `sing-box-core.exe` и `libcronet.dll`. Сборка сверяет хеши этих компонентов перед упаковкой. Ссылки на исходники и лицензии указаны в [Components.txt](Components.txt).

```powershell
powershell.exe -NoProfile -File .\build.ps1 -Setup
powershell.exe -NoProfile -File .\tests\Test-Installer.ps1
```

Первая команда выполняет сетевые проверки и собирает установщик. Вторая распаковывает его в тестовую папку и проверяет настройки, откат и оба ярлыка.

## English

Connect your Windows PC directly to a VPN with a WireGuard `.conf` file or use a SOCKS5 server on your phone. The offline installer includes sing-box and supports Windows 10 and 11 x64. The user interface is in Russian.

### Direct WireGuard connection

1. Download the [Windows x64 installer](https://github.com/bakhar1993/sing-box-tools/releases/latest). Installation and tunnel startup require administrator access.
2. Open **WireGuard** and click **Выбрать .conf и подключить** (Choose a .conf file and connect). A fresh install opens this tab automatically. Upgrades keep your previous mode.
3. Select the profile from your VPN provider. Next time, click **Подключить сохранённый профиль** (Connect saved profile). Disconnect from the main window or the system tray.

Use a standard WireGuard profile with one `[Peer]`. The app reads addresses, `AllowedIPs`, DNS, MTU, keys and keepalive settings. It rejects scripts, custom routing tables and AmneziaWG extensions.

If the profile omits DNS, full IPv4 tunnels use 1.1.1.1 through the VPN and split tunnels keep system DNS. For a full IPv4 tunnel the app checks connectivity via the VPN adapter using api.ipify.org. If a full IPv4 tunnel has no IPv6 routes, the TUN blocks IPv6 traffic. For split tunneling, test a service inside a configured network. The adapter status alone cannot confirm a handshake.

Windows DPAPI protects the saved profile for the current Windows user. Click **Забыть сохранённый профиль** to remove the encrypted copy. Keep the original file secure. Phone discovery, site exclusions and the phone watchdog apply only to Every Proxy modes.

### Phone mode

Start SOCKS5 in Every Proxy and select a phone mode from the main window. The PC and phone can use different Wi-Fi bands on the same router if the SOCKS5 port is reachable. Enter the phone's IP on the **Сеть Wi-Fi** tab if needed. Set the port in Settings. You can use TUN, a local HTTP/SOCKS5 proxy, or both.

### Build and test

Download [sing-box 1.14.4 for Windows amd64](https://github.com/SagerNet/sing-box/releases/tag/v1.14.4). Place `sing-box.exe` (renamed to `sing-box-core.exe`) and `libcronet.dll` in the project root. The build checks both hashes before packaging. See [Components.txt](Components.txt) for source and license information.

```powershell
powershell.exe -NoProfile -File .\build.ps1 -Setup
powershell.exe -NoProfile -File .\tests\Test-Installer.ps1
```

The first command runs the network tests and builds the installer. The second extracts it into a test directory and verifies the settings, rollback and both shortcuts.
