# Контракты совместимости v0.4.0

**Русский** · [English](COMPATIBILITY.en.md)

Эталон для проверки обновления и отката — [выпуск v0.4.0](https://github.com/ERGFT/vpn-core/releases/tag/v0.4.0), [исходники 289ca06](https://github.com/ERGFT/vpn-core/tree/289ca0635e1f57ae80d01bce076db3087ddac366). Новые имена в таблице предложены для перехода. В выпущенной версии используйте первый столбец.

## Ответственность и срок поддержки

Компонент во втором столбце отвечает за проверку. Сохраняйте старые публичные интерфейсы как минимум до отдельного решения при выпуске v1.0.0. Установленные службы, блокировки и данные должны оставаться доступными при откате. Смена адресов требует отдельной проверки перенаправлений.

| В v0.4.0 | Компонент | Цель | Проверка перехода |
|---|---|---|---|
| `ERGFT/vpn-core`, `VPN Core`, `vpn-core` | GitHub · docs | `ERGFT/Yggavel-Core`, `Yggavel Core` | Сверить ID репозитория и SHA, clone и fetch по обоим адресам |
| `ergft.github.io/vpn-core/`, `open-map.cmd`, `docs/project-map.html` | Pages · docs | `ergft.github.io/Yggavel-Core/` | Проверить опубликованную карту, локальный запуск и обе языковые ссылки |
| `README.md`, `README.en.md`, `docs/*.md`, `docs/*.en.md` | Docs | `README.ru.md`, `README.md`, `docs/ru/`, `docs/en/` | Проверить переход со старых страниц и якорей, повторную генерацию и ссылки в распакованном SDK |
| `reality-core` (`core/`), `reality_core` | Rust | `yggavel-core`, `yggavel_core` | Сохранить прежний путь. Проверить path и git, передачу типов между импортами и объединение фич без второго runtime |
| `reality-{net,errors,relay,transport}`, `reality-fuzz` | Rust · fuzz | `yggavel-*` | Проверить прямых потребителей, оба lock-файла, сборку без default и отдельный запуск fuzz |
| `reality-client`, `reality-client.exe` | CLI | `yggavel-cli` → `yggavel` | Сравнить старые конфиги, флаги, коды выхода и машинный вывод при запуске обеих команд |
| `REALITY_SERVER`, `REALITY_SOCKS_AUTH` | CLI | `YGGAVEL_SERVER`, `YGGAVEL_SOCKS_AUTH` | Файлы `--server-file` и `--auth-file` приоритетнее окружения. Проверить пустые, равные и конфликтующие значения без вывода секретов |
| `RealityClient`, `Reality Client`, `%ProgramData%\RealityClient`, `config.json`, `reality-client.log` | Windows | `Yggavel Core` | Сохранить идентификатор службы, путь и права прежней установки. Проверить обновление и откат без второй службы |
| `reality-client.service`, `/usr/local/bin/reality-client`, `/etc/reality-client/config.json` | Linux | `yggavel` | Проверить прежний unit, перезагрузку по SIGHUP и очистку через `--tun-cleanup` |
| `reality-tun`, `reality-client/auto_route`, `auto_route.lock`, WFP | TUN | Сохранить | Одновременно запустить старый и новый клиент. Второй не должен захватить те же маршруты. Проверить очистку после сбоя |
| `reality-ffi`, `reality.h`, `rc_*`, `RcCore`, `RC_ERROR_*` | C ABI | `yggavel-ffi`, `yggavel.h`, `yggavel_*` | Проверить старые бинарники, оба заголовка, экспорты, callbacks и однократное освобождение через API владельца |
| `reality.dll`, `reality.dll.lib`, `reality.lib`, `libreality.*` | SDK | `yggavel.dll`, `yggavel.dll.lib`, `yggavel.lib`, `libyggavel.*` | Загрузить оба имени в разном порядке в одном процессе без дублирования runtime. Проверить изоляцию экземпляров |
| `vpn-core::vpn-core`, `vpn-core::shared`, `vpn-core::static`, `vpn-core.pc`, `-lreality` | SDK | `yggavel-core`, `-lyggavel` | Проверить `find_package(vpn-core CONFIG)`, pkg-config, динамическую загрузку и перелинковку старых объектов |
| `vpn-core-sdk-*`, `reality-client-*`, `reality-ffi.sbom.cdx.json`, `reality-client.sbom.cdx.json` | Release | `yggavel-core-sdk-*`, `yggavel` | Проверить прежние URL скачивания, состав, SHA-256 и происхождение обоих профилей |
| `.github/workflows/`, `actions/workflows/`, `badge.svg`, `shields.io` | CI · docs | `ERGFT/Yggavel-Core` | Сверить фильтры путей, имена проверок, бейджи, права публикации, запуск Pages и генераторов. Сохранить внешние `uses:` и их SHA |
| `VPN_CORE_*`, `REALITY_GO_SERVER`, `REALITY_SHA` | SDK · CI | Сохранить | Отделить переменные CMake, тестов и фиксацию внешней ревизии от настроек клиента. Проверить внешнюю сборку и interop |

## Что поставлялось

Два профиля используют одинаковые платформы. Для стандартного замените `{suffix}` пустой строкой, для экспериментального — `-multi-tunnel`. Распаковывайте SDK в разные каталоги.

- `reality-client-linux-x86_64{suffix}`
- `reality-client-windows-x86_64{suffix}.exe`
- `vpn-core-sdk-{platform}{suffix}.zip`

Для каждого из 14 файлов приложен `.sha256`. Вместе с двумя CycloneDX SBOM, `LICENSE` и `THIRD-PARTY-LICENSES.html` это 32 файла именно в v0.4.0. Проверяйте происхождение через `gh attestation verify FILE -R ERGFT/vpn-core --source-ref refs/tags/v0.4.0 --source-digest 289ca0635e1f57ae80d01bce076db3087ddac366`.

| Платформа | Файлы в `vpn-core-sdk/lib/` |
|---|---|
| `android-arm64-v8a` | `libreality.a`, `libreality.so` |
| `ios-arm64` | `libreality.a` |
| `linux-x86_64` | `libreality.a`, `libreality.so`, `pkgconfig/vpn-core.pc` |
| `macos-arm64` | `libreality.a`, `libreality.dylib`, `pkgconfig/vpn-core.pc` |
| `windows-x86_64` | `reality.dll`, `reality.dll.lib`, `reality.lib`, `windows.0.53.0.lib` |

В `vpn-core-sdk/` проверьте `manifest.json` (version, release_tag, platform, multi_tunnel, files), `include/reality.h`, `examples/minimal.c`, `cmake/vpn-core/`, `LICENSE`, `README.md` и `docs/`. Только в экспериментальном SDK добавлены оба руководства MULTI_TUNNEL и примеры `multi-tunnel-local.json` и `multi-tunnel-remote.json`.

## Как проверить совместимость

1. Проверьте конфиги из `examples/` через `--config` и `--check`. Для `sing-box.json` и `xray.json` положите рядом [базы GeoSite и GeoIP](docs/CONFIG.md). Стандартная сборка должна отклонить многотуннельные примеры, экспериментальная — принять. Проверка конфигурации не устанавливает VPN-соединение.

2. Сравните с [эталоном ABI](https://github.com/ERGFT/vpn-core/blob/v0.4.0/ffi/abi-baseline.json) 17 функций, 4 объявления типов и 10 значений `rc_error_code`. Скомпилируйте `minimal.c` со старым заголовком. Запустите тот же исполняемый файл с новой динамической библиотекой и обратно со старой. Для статической библиотеки повторите линковку сохранённого объектного файла.

3. Проверьте метаданные загрузчика обоих профилей. В v0.4.0 у Linux и Android нет `DT_SONAME`. В macOS `LC_ID_DYLIB` содержит абсолютный путь сборочной машины. [Тест потребителя](https://github.com/ERGFT/vpn-core/blob/v0.4.0/scripts/test_ffi_sdk_consumer.py) задаёт `DYLD_LIBRARY_PATH`. Для проверки переноса запустите приложение из другого каталога без этой переменной.

## Исключения из переименования

Сохраните протокол REALITY, `security=reality`, `reality-opts`, `RealityClientHook`, внешние пакеты, патчи и их лицензии. Проверяйте их через тесты совместимости протокола и сравнение с исходной версией. В истории, старых выпусках, тегах и подтверждениях происхождения сохраняйте исходные названия и ссылки. Эти исключения не имеют срока удаления.
