# vpn-core

**Компактное VLESS-ядро на Rust** для локального прокси, TUN-клиента и встраивания в приложения через C ABI.

Поддерживает **REALITY** и **XTLS Vision**, работает с совместимыми серверами Xray-core. Проект экспериментальный: мобильную интеграцию и отдельные функции нужно оценивать по таблице ниже и подробной [матрице возможностей](docs/FEATURES.md).

Это именно библиотека-ядро для интеграции в чужие приложения. Репозиторий
содержит `reality-client` как CLI-клиент и пример использования, но не готовое
графическое VPN-приложение. Встраивающее приложение само отвечает за интерфейс,
разрешения ОС и платформенный жизненный цикл; точки интеграции описаны в
[руководстве C ABI](docs/LIBRARY.md).

**Русский** | [English](README.en.md)

[![CI](https://github.com/ERGFT/vpn-core/actions/workflows/ci.yml/badge.svg)](https://github.com/ERGFT/vpn-core/actions/workflows/ci.yml)
[![License: GPL v3+](https://img.shields.io/badge/license-GPL--3.0--or--later-blue.svg)](LICENSE)
[![Rust 1.89+](https://img.shields.io/badge/rust-1.89%2B-orange.svg?logo=rust)](https://www.rust-lang.org/)

**[Карта проекта](docs/PROJECT_MAP.md)** · [Открыть интерактивную карту](https://ergft.github.io/vpn-core/)

**Готовим 0.4.0.** В стандартной сборке сохраняется прежняя конфигурация. В экспериментальной доступны [несколько туннелей через один TUN](docs/MULTI_TUNNEL.md). См. [переход на новую версию](CHANGELOG.md) или скачайте [v0.3.0](https://github.com/ERGFT/vpn-core/releases/tag/v0.3.0).

## С чего начать

| Ваша задача | Куда перейти |
|---|---|
| Запустить клиент на своём компьютере | [Быстрый старт](#быстрый-старт) |
| Встроить ядро в своё приложение | [SDK и C ABI](#для-разработчиков) · [руководство по библиотеке](docs/LIBRARY.md) |
| Проверить поддержку протоколов и ограничения | [Возможности и статус](#возможности-и-статус) · [полная матрица](docs/FEATURES.md) |
| Разобраться в устройстве и тестировании | [Документация](#документация) |

## Проект в двух словах

| Компонент | Назначение |
|---|---|
| `reality-core` (`core/`) | Библиотека: протоколы, маршрутизация, DNS и TUN |
| `reality-client` (`bin/client/`) | CLI-клиент с SOCKS5/HTTP-прокси и TUN |
| `reality-ffi` (`ffi/`, `libreality`) | C ABI для встраивания ядра в приложения на других языках |

### Платформы и готовность

| Платформа | CLI-клиент | SDK для интеграции | Статус |
|---|---:|---:|---|
| Linux x86_64 | Да | Да | Клиент и библиотека проверяются CI |
| Windows x86_64 | Да | Да | Клиент и библиотека проверяются CI; часть системных функций имеет отдельные ограничения |
| macOS arm64 | Нет | Да | SDK собирается для релизного пакета; работа приложения на устройстве отдельно не подтверждена |
| Android arm64-v8a | Нет | Да | Экспериментальная интеграция; приложению нужно самостоятельно подключить TUN |
| iOS arm64 | Нет | Да | Проверяется кросс-компоновка SDK; адаптера `NEPacketTunnelFlow` нет, VPN-приложение на устройстве не проверено |

Release workflow собирает SDK-архивы для перечисленных ABI после versioned tag. В архив входят библиотека, `reality.h`, минимальный пример на C и документация API. [Откройте Releases](https://github.com/ERGFT/vpn-core/releases), чтобы проверить доступность опубликованных пакетов; если нужного SDK там нет, используйте сборку из исходников по [руководству](docs/LIBRARY.md).

На странице релизов могут быть предварительные сборки для интеграционного
тестирования. Перед загрузкой проверьте тег и пометку **Pre-release**: такие
пакеты не являются стабильным выпуском и относятся к конкретному коммиту, а не
к текущей ветке `main`.

## Быстрый старт

Требуется Rust **1.89 или новее**. На Windows также нужны [Visual Studio Build Tools](https://visualstudio.microsoft.com/visual-cpp-build-tools/) с компонентом *Desktop development with C++* и [Git](https://git-scm.com/download/win). Инструкции для [Windows](docs/WINDOWS.md).

**Linux**

```sh
sudo apt install build-essential git curl
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
git clone https://github.com/ERGFT/vpn-core.git
cd vpn-core
cargo build --release -p reality-client
```

**Windows (PowerShell)**

```powershell
git clone https://github.com/ERGFT/vpn-core.git
cd vpn-core
powershell -ExecutionPolicy Bypass -File scripts\build_windows.ps1
```

Сохраните выданную сервером ссылку `vless://…` в `server.txt`. Она содержит UUID: ограничьте доступ к файлу и не публикуйте его.

```sh
./target/release/reality-client --server-file server.txt
```

На Windows запустите `.\target\release\reality-client.exe --server-file server.txt --system-proxy`. Прокси слушает `127.0.0.1:1080` (SOCKS5 и HTTP на одном порту). Проверка:

```sh
curl --socks5-hostname 127.0.0.1:1080 https://example.com
```

На Linux исполняемый файл находится в `target/release/`, на Windows — в `target\release\`. Подробности и остальные параметры — в [CLI](docs/CLI.md), [конфигурации](docs/CONFIG.md) и [руководстве Windows](docs/WINDOWS.md).

## Для разработчиков

SDK позволяет встроить `vpn-core` как сетевое ядро приложения. Оно может подключаться к VLESS- и Trojan-серверам; основной внешний интерфейс — C ABI. Подробности по владению памятью, потокам, callback-ам и платформенным интеграциям находятся в [руководстве библиотеки](docs/LIBRARY.md) и заголовке [`reality.h`](ffi/include/reality.h).

| API | Для чего нужен |
|---|---|
| `rc_validate` | Проверить конфигурацию до запуска; вернуть успех или ошибку без раскрытия её значений |
| `rc_start` / `rc_stop` | Создать экземпляр ядра, запустить его и корректно остановить |
| `rc_request` | Вызывать API ядра напрямую, без сетевого HTTP-сервера и токена |
| `rc_reload` | Применить новую конфигурацию без пересоздания всего приложения |
| `rc_network_changed` | Сообщить ядру о смене сети, обнаруженной встраивающим приложением |
| `rc_is_alive` / `rc_last_error_code` | Проверить, работает ли экземпляр; после его завершения получить категорию ошибки |
| Callbacks | Получать события/журнал и предоставлять платформенные функции: защиту сокетов или определение UID приложения |

В [руководстве по библиотеке](docs/LIBRARY.md) описаны CMake и pkg-config,
платформенные варианты shared/static linking, проверка checksum/manifest и
пример подключения SDK из распакованного ZIP. Публичный заголовок и примеры —
[каталог `ffi/`](ffi/).

## Возможности и статус

См. [автоматическую таблицу флагов](docs/ARCHITECTURE.md) и [примеры сборки](docs/FEATURES.md). В обычную сборку входит экспериментальный VMess AEAD. Флаг `tuic` включает TUIC v5, `anytls` — AnyTLS для TCP, `masque` — CONNECT-UDP через HTTP/3. Для WireGuard и OpenVPN 3 предусмотрены отдельные пакетные интерфейсы Rust.

| Слой | Возможности |
|---|---|
| Протоколы и flow | VLESS, Trojan, VMess AEAD, Hysteria 2, Shadowsocks AEAD (classic и SIP022/2022) и XTLS Vision |
| Защита соединения | REALITY и TLS |
| Транспорты | TCP, WebSocket, gRPC, HTTPUpgrade и XHTTP |
| Входы | SOCKS5, HTTP и mixed |
| Выходы | Включают VLESS, Trojan, VMess AEAD, Hysteria 2, Shadowsocks (classic и SIP022/2022), direct, block, DNS и группы серверов. SOCKS5 и HTTP CONNECT поддерживаются только для TCP и только в формате sing-box; там же доступны цепочки `detour` |
| Конфигурация | Поддерживаемые подмножества форматов Xray-core и sing-box; правила, группы серверов и подписки |
| Сеть и маршрутизация | UDP в VLESS через XUDP, Hysteria 2, Shadowsocks classic и SIP022/2022, DNS (DoH/DoT/DoQ), TUN, kill switch и выбор IPv4/IPv6 (Happy Eyeballs) |
| Управление и платформенная интеграция | Локальный Clash API, панели metacubexd и yacd, systemd и служба Windows; Android/iOS через C ABI остаются экспериментальными, адаптер iOS `NEPacketTunnelFlow` не поставляется |
| Экспериментально | `fragment`, `noises` и интеграция с правилами приложений |
| Не поддерживается | Транспорт KCP; ICMP/ping через TUN |
Импорт конфигурации Xray-core или sing-box не означает поддержку каждого параметра этих форматов. Classic Shadowsocks и SIP022/2022 принимают TCP и нативный UDP; для 2022 доступны `2022-blake3-aes-128-gcm` и `2022-blake3-aes-256-gcm`. PR #206 включён в `main`; полный CI и Xray interop прошли на head `2c0d14e`. SIP003 plugins, UDP-over-TCP и detour не поддерживаются. См. [план Shadowsocks](docs/SHADOWSOCKS_IMPLEMENTATION_PLAN.md).
Hysteria 2 TCP/UDP runtime подключён к outbound factory, sing-box-конфигурации и URI-подпискам. CI #819 прошёл 8/8 jobs, включая официальный v2.13.0 interop: TCP/UDP echo после `Running::network_changed()`; PR #212 слит как `5b3d258`. Новый interop-сценарий использует серверный диапазон из двух портов и непрерывный TCP echo через 30-секундный hop. CI #823 выявил смену remote QUIC endpoint после hop; нормализация peer address не устранила heartbeat timeout в CI #828. В PR #213 добавлен явный Quinn endpoint rebind при замене локального UDP-сокета. Linux job CI #833 подтвердил heartbeat через hop и новые TCP/UDP relay на официальном сервере v2.13.0; Windows test job прошёл при повторном запуске после единичного `WSAEACCES` при bind локального сокета. Это loopback проверка: она не подтверждает реальный переход между интерфейсами, production readiness или loss/reordering. См. [план Hysteria 2](docs/HYSTERIA2_IMPLEMENTATION_PLAN.md).

Полный перечень возможностей, их зрелость и конкретные проверки приведены в [матрице возможностей](docs/FEATURES.md). Сценарии и результаты тестирования описаны в [руководстве по тестированию](docs/TESTING.md).

## Как выбрать ядро

Проекты решают задачи разного масштаба; таблица сравнивает их назначение, а не качество или скорость.

| Проект | Сильная сторона | Когда рассмотреть |
|---|---|---|
| **vpn-core** | Узкое Rust-ядро для VLESS-клиента; CLI и C ABI для встраивания | Когда нужны VLESS/REALITY и собственная интеграция в приложение |
| [Xray-core](https://github.com/XTLS/Xray-core) | Широкая платформа для прокси-протоколов и сетевых сценариев | Когда важна широкая экосистема Xray или требуется больше протоколов |
| [sing-box](https://github.com/SagerNet/sing-box) | Многопротокольный прокси с большим набором входов, выходов и сетевых функций | Когда нужна универсальная прокси-платформа или готовая интеграция sing-box |

В [результатах тестирования](docs/TESTING.md) описаны локальное сравнение с Xray-core и отдельная воспроизводимая методика для `xray-rust`, включая измерение восстановления после остановки тестового сервера. Результаты двух сравнений относятся только к своим конфигурациям и не доказывают общего превосходства.

## Документация

| Тема | Документы |
|---|---|
| Запуск и настройка | [CLI](docs/CLI.md) · [конфигурация](docs/CONFIG.md) · [параметры `vless://`](docs/LINK.md) |
| Сеть | [DNS](docs/DNS.md) · [TUN](docs/TUN.md) · [Несколько туннелей](docs/MULTI_TUNNEL.md) · [маршрутизация приложений](docs/APPLICATION_ROUTING.md) |
| Разработка | [ядро как библиотека](docs/LIBRARY.md) · [API](docs/API.md) · [внутреннее устройство](docs/README.md) |
| Надёжность и безопасность | [возможности и тесты](docs/FEATURES.md) · [сравнение и методика](docs/TESTING.md) · [модель безопасности](docs/SECURITY-MODEL.md) |

Внутреннее [ревью REALITY](docs/reviews/2026-11-04-reality-internal-review.md)
описывает объём проверки и её ограничения. Это внутренний отчёт, а не
независимый внешний аудит.

## Безопасность и ограничения

Это учебно-исследовательский проект без независимого внешнего аудита безопасности. REALITY прошёл только внутреннее ревью; его границы описаны в [отчёте](docs/stage5-crypto-review-and-interop.md). Подробная модель угроз, DNS и поведения при ошибках приведена в [модели безопасности](docs/SECURITY-MODEL.md). Наличие функции не гарантирует безопасность любой конфигурации.

- При `security=none` трафик не шифруется; для CLI требуется явный `--allow-insecure`. Настройка `allow_insecure` для sing-box описана в [руководстве по конфигурации](docs/CONFIG.md).
- При REALITY UUID передаётся только после проверки REALITY; при TLS сервер должен предъявить действительный сертификат.
- По умолчанию локальный прокси слушает только `127.0.0.1`. DNS-поведение зависит от типа трафика и конфигурации; подробности — в [модели безопасности](docs/SECURITY-MODEL.md).
- Сообщайте об уязвимостях приватно по инструкции в [SECURITY.md](SECURITY.md).
- Лицензия проекта — [GPL-3.0-or-later](LICENSE); перед встраиванием проверьте её применение к своему приложению и распространению.

## Участие и лицензия

Исправления и обсуждения: [CONTRIBUTING.md](CONTRIBUTING.md) · [SUPPORT.md](SUPPORT.md) · [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) · [CHANGELOG.md](CHANGELOG.md).

Copyright (C) 2026 ERGFT. Основной код распространяется по GNU GPL v3 или более поздней версии. Патч в `vendor/rustls-reality-patch` сохраняет лицензии rustls; перечень лицензий зависимостей формируется скриптом [`scripts/third_party_licenses.sh`](scripts/third_party_licenses.sh).
