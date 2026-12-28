# Карта проекта

[Русский](PROJECT_MAP.md) · [English](PROJECT_MAP.en.md)

[Открыть интерактивную карту](https://ergft.github.io/vpn-core/). Для работы без интернета дважды нажмите `open-map.cmd` в корне проекта на Windows или откройте локальный [project-map.html](project-map.html) в браузере. На GitHub сам HTML отображается как код. Для перехода к исходникам нужен интернет.

## Путь соединения

Сплошные стрелки показывают путь запроса. Пунктир обозначает условный переход или обращение за данными. Вход DNS и перехват порта 53 используют DNS ядра. Выход для DNS выбирается отдельно.

```mermaid
flowchart TB
    P["SOCKS5 · HTTP · mixed"] --> R{"Router"}
    T["TUN"] --> R
    T -. "UID" .-> H["Host"]
    T -. "53" .-> D["DNS · FakeIP"]
    DI["DNS UDP / TCP"] --> D
    R -.-> M["Domain · IP · Geo · UID"]
    R -. "IP / FakeIP" .-> D
    R --> O["Outbound"]
    R --> G["Selector · URLTest · Fallback"] --> O
    D -. "detour" .-> O
    O --> B["Direct · Block · DNS"]
    O --> F["SOCKS5 · HTTP CONNECT"]
    O --> V["VLESS · Vision / Trojan"] --> C["TCP · WS · gRPC · HTTPUpgrade · XHTTP"]
    O --> SS["Shadowsocks"]
    O --> HY["Hysteria 2"] --> Q["QUIC"]
    C -. "HTTP/3" .-> Q
    C -.-> TLS["TLS · REALITY"]
```

## Управление и время жизни

```mermaid
flowchart LR
    CLI["CLI"] --> A["App"]
    SDK["C ABI"] --> A
    C["Config"] --> A
    A --> L["Running"]
    L --> K["Controller"]
    API["API · Clash"] --> K
    K --> P["prepare_reload"] --> U["publish_reload"] --> R["RouterHandle"]
    K --> G["Groups"]
    S["Subscriptions"] --> G
    R --> T["Tracker"] --> E["Events"] --> API
```

При ошибке подготовки продолжают работать старые правила. Успешная замена меняет маршрут новых соединений. Установленные TCP-соединения сохраняют свой выход.

## Зависимости Cargo

Стрелка идёт от потребителя к локальной зависимости. Внешние пакеты опущены.

<!-- generated:map -->
```mermaid
flowchart TD
    pkg0["bench"]
    pkg0 --> pkg3
    pkg1["fpcheck"]
    pkg1 --> pkg3
    pkg2["reality-client"]
    pkg2 --> pkg3
    pkg3["reality-core"]
    pkg3 --> pkg4
    pkg3 --> pkg6
    pkg3 --> pkg7
    pkg3 --> pkg8
    pkg4["reality-errors"]
    pkg5["reality-ffi"]
    pkg5 --> pkg3
    pkg6["reality-net"]
    pkg6 --> pkg4
    pkg7["reality-relay"]
    pkg7 --> pkg4
    pkg8["reality-transport"]
    pkg8 --> pkg4
```

## Запуск и управление

| Компонент | Назначение | Исходники |
|---|---|---|
| CLI | Запуск клиента и службы | [`bin/client/src/main.rs`](../bin/client/src/main.rs) |
| SDK · C ABI | Жизненный цикл встраиваемого ядра и вызовы хоста | [`ffi/src/lib.rs`](../ffi/src/lib.rs) · [`ffi/include/reality.h`](../ffi/include/reality.h) |
| Конфигурация | Разбор файлов и ссылок | [`core/src/app/config/mod.rs`](../core/src/app/config/mod.rs) · [`core/src/app/config/link.rs`](../core/src/app/config/link.rs) |
| Подписки | Импорт, кеш и расписание обновлений | [`core/src/app/subscription.rs`](../core/src/app/subscription.rs) · [`core/src/app/subscription/formats.rs`](../core/src/app/subscription/formats.rs) · [`core/src/app/subscription/schedule.rs`](../core/src/app/subscription/schedule.rs) |
| Управление | Локальный API и совместимые операции Clash | [`core/src/app/api.rs`](../core/src/app/api.rs) · [`core/src/app/clash.rs`](../core/src/app/clash.rs) |

## Приём трафика

| Компонент | Назначение | Исходники |
|---|---|---|
| App · Controller | Сборка, запуск, замена конфигурации и остановка | [`core/src/app/mod.rs`](../core/src/app/mod.rs) · [`core/src/app/composition.rs`](../core/src/app/composition.rs) · [`core/src/app/outbound_factory.rs`](../core/src/app/outbound_factory.rs) |
| SOCKS5 · HTTP | Приём соединений и обработка смешанного входа | [`core/src/app/proxy_in.rs`](../core/src/app/proxy_in.rs) · [`core/src/app/http_in.rs`](../core/src/app/http_in.rs) · [`core/src/socks5`](../core/src/socks5) |
| TUN | TCP и UDP из виртуального интерфейса | [`core/src/app/tun/mod.rs`](../core/src/app/tun/mod.rs) · [`core/src/app/tun/udp.rs`](../core/src/app/tun/udp.rs) |
| ОС и хост | Дескриптор, UID, защита сокета и маршруты | [`core/src/app/tun/host.rs`](../core/src/app/tun/host.rs) · [`core/src/connection_owner.rs`](../core/src/connection_owner.rs) · [`core/src/net_protect.rs`](../core/src/net_protect.rs) · [`core/src/app/tun/route/linux.rs`](../core/src/app/tun/route/linux.rs) · [`core/src/app/tun/route/windows.rs`](../core/src/app/tun/route/windows.rs) · [`core/src/app/tun/wfp.rs`](../core/src/app/tun/wfp.rs) |
| Анализ трафика | Имя назначения из первых пакетов | [`core/src/app/sniff.rs`](../core/src/app/sniff.rs) · [`core/src/app/sniff_quic.rs`](../core/src/app/sniff_quic.rs) |

## Решения и состояние

| Компонент | Назначение | Исходники |
|---|---|---|
| Маршрутизация | Первое совпадение или выход по умолчанию | [`core/src/app/router.rs`](../core/src/app/router.rs) · [`core/src/app/rules.rs`](../core/src/app/rules.rs) |
| Условия правил | Домены, IP, геоданные и наборы правил | [`core/src/app/matchers.rs`](../core/src/app/matchers.rs) · [`core/src/app/geo.rs`](../core/src/app/geo.rs) · [`core/src/app/ruleset.rs`](../core/src/app/ruleset.rs) |
| DNS · FakeIP | Выбор сервера, кеш ответа, bootstrap и detour | [`core/src/app/dns_in.rs`](../core/src/app/dns_in.rs) · [`core/src/app/dns/mod.rs`](../core/src/app/dns/mod.rs) · [`core/src/app/dns/policy.rs`](../core/src/app/dns/policy.rs) · [`core/src/app/dns/cache.rs`](../core/src/app/dns/cache.rs) · [`core/src/app/dns/fakeip.rs`](../core/src/app/dns/fakeip.rs) · [`core/src/app/dns/upstream.rs`](../core/src/app/dns/upstream.rs) |
| Группы | Выбор участника и измерение задержки | [`core/src/app/group.rs`](../core/src/app/group.rs) · [`core/src/app/http_client.rs`](../core/src/app/http_client.rs) |
| Учёт и события | Счётчики, снимки и уведомления | [`core/src/app/stats.rs`](../core/src/app/stats.rs) · [`core/src/app/stats/view.rs`](../core/src/app/stats/view.rs) · [`core/src/app/events.rs`](../core/src/app/events.rs) |

## Выходы и протоколы

| Компонент | Назначение | Исходники |
|---|---|---|
| Выходы | Прямой выход, блокировка, DNS и прокси | [`core/src/app/outbound.rs`](../core/src/app/outbound.rs) · [`core/src/app/outbound`](../core/src/app/outbound) · [`core/src/app/socks_out.rs`](../core/src/app/socks_out.rs) · [`core/src/app/http_connect_out.rs`](../core/src/app/http_connect_out.rs) |
| VLESS · Vision | Команда, Vision, мультиплексирование и XUDP | [`core/src/app/vless_out.rs`](../core/src/app/vless_out.rs) · [`core/src/vless/dial.rs`](../core/src/vless/dial.rs) · [`core/src/vless/protocol.rs`](../core/src/vless/protocol.rs) · [`core/src/vless/vision.rs`](../core/src/vless/vision.rs) · [`core/src/vless/mux.rs`](../core/src/vless/mux.rs) · [`core/src/vless/xudp.rs`](../core/src/vless/xudp.rs) |
| Trojan | Протокол поверх общего канала | [`core/src/app/trojan_out.rs`](../core/src/app/trojan_out.rs) · [`core/src/trojan.rs`](../core/src/trojan.rs) |
| Shadowsocks | Классический AEAD и SIP022 | [`core/src/app/shadowsocks_out.rs`](../core/src/app/shadowsocks_out.rs) · [`core/src/shadowsocks_protocol.rs`](../core/src/shadowsocks_protocol.rs) |
| Hysteria 2 | Общий сеанс QUIC и передача UDP | [`core/src/app/hysteria2_out.rs`](../core/src/app/hysteria2_out.rs) · [`core/src/hysteria2_transport.rs`](../core/src/hysteria2_transport.rs) · [`core/src/hysteria2_socket.rs`](../core/src/hysteria2_socket.rs) · [`core/src/hysteria2_udp.rs`](../core/src/hysteria2_udp.rs) |

## Сетевой слой

| Компонент | Назначение | Исходники |
|---|---|---|
| Каналы | TCP, WebSocket, gRPC, HTTPUpgrade и XHTTP | [`core/src/transport/mod.rs`](../core/src/transport/mod.rs) · [`core/src/transport/config.rs`](../core/src/transport/config.rs) · [`core/src/transport/ws.rs`](../core/src/transport/ws.rs) · [`core/src/transport/grpc.rs`](../core/src/transport/grpc.rs) · [`core/src/transport/httpupgrade.rs`](../core/src/transport/httpupgrade.rs) · [`core/src/transport/xhttp.rs`](../core/src/transport/xhttp.rs) · [`core/src/transport/xhttp_settings.rs`](../core/src/transport/xhttp_settings.rs) |
| TLS · REALITY | Подключение, профиль клиента и проверка сервера | [`core/src/transport/tcp_tls.rs`](../core/src/transport/tcp_tls.rs) · [`core/src/reality`](../core/src/reality) · [`core/src/fingerprint`](../core/src/fingerprint) · [`vendor/rustls-reality-patch`](../vendor/rustls-reality-patch) |
| QUIC | Адаптеры UDP для HTTP/3, DoQ и Hysteria 2 | [`core/src/transport/quic.rs`](../core/src/transport/quic.rs) |
| reality-transport | Пулы, границы записей и фрагментация | [`crates/transport/src/h2pool.rs`](../crates/transport/src/h2pool.rs) · [`crates/transport/src/raw.rs`](../crates/transport/src/raw.rs) · [`crates/transport/src/fragment.rs`](../crates/transport/src/fragment.rs) |
| Общие крейты | Сетевые контракты, ошибки и передача данных | [`crates/net/src/lib.rs`](../crates/net/src/lib.rs) · [`crates/errors/src/lib.rs`](../crates/errors/src/lib.rs) · [`crates/relay/src/lib.rs`](../crates/relay/src/lib.rs) |

## Разработка и доставка

| Компонент | Назначение | Исходники |
|---|---|---|
| Проверки | Интеграция и совместимость | [`core/tests`](../core/tests) · [`scripts/interop_xray.sh`](../scripts/interop_xray.sh) · [`scripts/interop_hysteria2.sh`](../scripts/interop_hysteria2.sh) · [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) |
| Исследования | VMess вне рабочих выходов и анализ ClientHello | [`core/src/vmess.rs`](../core/src/vmess.rs) · [`core/src/vmess`](../core/src/vmess) · [`bin/fpcheck`](../bin/fpcheck) |
| Нагрузка | Измерения и фаззинг | [`bench`](../bench) · [`fuzz`](../fuzz) · [`.github/workflows/fuzz.yml`](../.github/workflows/fuzz.yml) |
| SDK и выпуск | Упаковка, проверка C ABI и публикация | [`scripts/package_ffi_sdk.py`](../scripts/package_ffi_sdk.py) · [`scripts/check_ffi_abi.py`](../scripts/check_ffi_abi.py) · [`scripts/test_ffi_sdk_consumer.py`](../scripts/test_ffi_sdk_consumer.py) · [`.github/workflows/release.yml`](../.github/workflows/release.yml) |
| Зависимости | Рабочее пространство и локальные патчи | [`Cargo.toml`](../Cargo.toml) · [`Cargo.lock`](../Cargo.lock) · [`vendor/smoltcp-window-patch`](../vendor/smoltcp-window-patch) |
<!-- /generated:map -->

[Архитектура](ARCHITECTURE.md) · [Репозиторий](REPOSITORY.md) · [Документация](README.md)
