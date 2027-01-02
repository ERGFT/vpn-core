# Возможности и ограничения

**Русский** | [English](FEATURES.en.md)

[Несколько туннелей](MULTI_TUNNEL.md) — экспериментальный режим, выключенный по умолчанию. Нужен один TUN с перехватом DNS и fake-IP. В руководстве есть два примера с проверкой через CLI и SDK.

Полный список возможностей ядра `vpn-core`, его SDK/C ABI и отдельного CLI-клиента `reality-client`, а также сведения о том, как проверена каждая возможность. Коротко — в [README](../README.md#возможности-и-статус).

См. [карту проекта](PROJECT_MAP.md) для перехода от функции к исходникам. В версии `0.3.0` готовые CLI и SDK используют стандартный набор протоколов. Для `tuic`, `anytls` и `masque` соберите нужный пакет с соответствующими флагами. Параметр [`require_hybrid_tls`](CONFIG.md) по умолчанию выключен.

## Выбор протоколов при сборке

Собирайте один пакет за раз. Cargo объединяет возможности выбранных пакетов.
По умолчанию включены `shadowsocks`, `hysteria2` и экспериментальная библиотека `vmess`.
Чтобы из этих трёх оставить только Shadowsocks, выполните команду ниже.

```sh
cargo build --locked --release -p reality-ffi --no-default-features --features shadowsocks
```

Для CLI выберите пакет `reality-client`, для Rust — `reality-core`. Уберите `--features shadowsocks`, чтобы исключить все три модуля. VLESS, Trojan, HTTP CONNECT, SOCKS5 и общий QUIC остаются. Отключённые выходы недоступны. Экспериментальный выход VMess AEAD принимает `type` со значением `vmess` и ссылку `vmess://` (base64 JSON) через `link` или `link_file`. Поддерживается список ссылок в подписке. На ассоциацию UDP доступны до 32 направлений и датаграммы длиной 1–16368 байт. Импорт структурированных полей VMess и совместимость с V2Ray не подтверждены.

### TUIC v5

Для включения выполните `cargo build -p reality-ffi --locked --no-default-features --features tuic`. Укажите `type` со значением `tuic` и поле `link` или `link_file`. Поддерживается список ссылок в подписке. Формат ссылки — `tuic://UUID:PASSWORD@host:443?sni=example.org&alpn=h3&udp_relay_mode=quic`. Специальные символы пароля кодируйте через проценты. Проверка сертификата обязательна. Потоки TCP используют общее соединение QUIC. Каждая ассоциация UDP получает отдельное соединение с одним пакетом на однонаправленный поток. Не поддерживаются нативные датаграммы, фрагментация TUIC и 0-RTT. Обмен проверяется локально с sing-box.

### AnyTLS

Сборка — `cargo build -p reality-ffi --locked --no-default-features --features anytls`. Выход `anytls` принимает `link`, `link_file` и ссылки из подписок. Пример формата — `anytls://PASSWORD@host:443?sni=example.org`. Специальные символы пароля кодируйте через проценты. Обязательна проверка TLS. Экспериментальный режим открывает отдельную сессию на каждое TCP-соединение. UDP и повторное использование сессий пока не поддерживаются.

### MASQUE CONNECT-UDP

Сборка — `cargo build -p reality-ffi --locked --no-default-features --features masque`. Экспериментальный выход `masque` принимает `masque://host:443` через `link`, `link_file` и списки ссылок. Используются HTTP/3, проверка сертификата, стандартный путь RFC 9298 и HTTP Datagrams. Настройте правило только для UDP. TCP возвращает ошибку, CONNECT-IP и авторизация прокси пока не реализованы. На ассоциацию доступно 32 назначения. Обмен проверен локально между клиентом и сервером одной библиотеки.

### WireGuard для приложений на Rust

Сборка — `cargo build --locked -p reality-core --no-default-features --features wireguard`.
В [Peer::connect](../core/src/wireguard.rs) передайте IP и порт узла, локальный закрытый и удалённый открытый ключи, опциональные общий ключ и интервал keepalive в секундах, непустой список разрешённых сетей. Передайте в `Peer::run` ограниченные каналы Tokio. Приложение отправляет IP-пакеты и получает пакеты от разрешённых источников. Настройка интерфейса, DNS, MTU и маршрутов остаётся в приложении. Для остановки закройте канал или отмените задачу. При смене сети создайте подключение заново.

Экспериментальный интерфейс для одного узла по умолчанию отключён. CLI, C ABI и JSON-выхода пока нет. В локальном тесте обе стороны используют `nordisk-boringtun 0.8.0`. В эмуляторе Android x86_64 дополнительно проверен обмен UDP через IPv4 с независимым узлом sing-box 1.12.8.

### OpenVPN 3

Модуль Rust включается командой `cargo build --locked -p reality-core --no-default-features --features openvpn`. Для сборки нужны CMake, C++ и libclang. На Android дополнительно задайте NDK, `ANDROID_PLATFORM` и пути системных заголовков для bindgen. В сборку по умолчанию нативная библиотека не входит.

Реализуйте [Platform](../core/src/openvpn.rs) для защищённых сокетов, настройки L3-интерфейса по параметрам сервера, доставки пакетов и событий. Передайте самодостаточный `.ovpn` в `Session::prepare`, при необходимости вызовите `credentials`. Запускайте блокирующий `connect` в отдельном потоке, сохраните копию для `send`, `network_changed` и `stop`. Настройка адресов, DNS и маршрутов лежит на приложении. Экспериментальный интерфейс доступен только на Rust. CI проверяет разбор профиля и состояние до подключения. В эмуляторе Android x86_64 установлено локальное TCP-соединение с OpenVPN 2.7.10 на виртуальном устройстве null. Сервер зарегистрировал пакет данных. Обратный IP-трафик и системный TUN пока не проверены.

## Что умеет и чего нет

Статусы:

- **готово** — работает и проверено тестами (где сказано — против настоящего Xray-core);
- **экспериментально** — работает, но проверено мало или результат зависит от сети;
- **не поддерживается** — возможность недоступна в текущей версии или указанном
  сценарии. Статус не описывает планы проекта;
- **проверено частично** — проверена конкретная часть платформенной интеграции, но не полноценный клиент или VPN-сценарий;
- **не проверено на этой платформе** — код есть, но на этой ОС не проверялся по-настоящему.

| Возможность | Статус | Как проверено |
|---|---|---|
| `security=none` / `tls` / `reality` | готово | все три проверены против настоящего Xray-core |
| Транспорт `type=tcp` (он же `raw`) | готово | интероп с Xray-core |
| Транспорты `type=ws` (`path=`, `host=`), `type=grpc` (`serviceName=`, режим «gun»), `type=httpupgrade` | готово | проверены против настоящего Xray-core; HTTP-заголовки запроса — как у Chrome (как у Xray) |
| Транспорт `type=xhttp` (SplitHTTP): режимы `packet-up`, `stream-up`, `stream-one`, HTTP/2, HTTP/1.1 и HTTP/3 (`alpn=h3`, QUIC), `extra=` | готово | режимы HTTP/1.1 и h2 проверены против Xray-core с TLS и REALITY; все три режима HTTP/3 — с TLS. HTTP/3 требует `security=tls`, REALITY работает поверх TCP |
| XHTTP `downloadSettings`: отдельное направление скачивания | готово | отдельные адрес/порт и HTTP-сеансы проверяются интеропом с Xray; HTTP/3 и `downloadSettings` проверены вместе с TLS; HTTP/3 поверх REALITY не поддерживается |
| Dual-stack TCP dialer (Happy Eyeballs) | готово | IPv4/IPv6 чередуются; виртуальные часы проверяют быстрый fallback, немедленный переход после отказа и лимиты попыток |
| `flow=xtls-rprx-vision` (XTLS Vision) | готово | padding, распознавание внутреннего TLS, прямая передача в обе стороны; проверено против Xray-core. Как и в Xray — только `type=tcp` с `tls`/`reality` |
| REALITY: X25519MLKEM768, ShortId, `minClientVer`/`maxClientVer`, HMAC-сертификат | готово | гибридная группа предлагается; классический X25519 тоже принимается, поэтому post-quantum TLS не гарантируется; стороннего крипто-ревью не было |
| REALITY: ML-DSA-65 (`pqv=`) | готово | проверено против Xray-core, включая отказ при чужом ключе; сценарий `pqv=` с HelloRetryRequest (HRR) тестом не покрыт |
| TLS-отпечаток как у Chrome 133 | готово | REALITY — совпадает полностью, включая JA4 `t13d1516h2_8daaf6152771_d8a2da3f94cd`; обычный TLS — без legacy cipher suite'ов и ALPS (см. ниже) |
| `fp=firefox` (Firefox 148), `safari`/`ios` (Safari 26.3), `edge`/`android` (как Chrome), `random`, `randomized` | готово | cipher suites, расширения в порядке браузера, группы, доли ключа (у Firefox — настоящая P-256), подписи, сжатие сертификата (zlib, brotli, zstd — с распаковкой), GREASE — сверены с utls; HTTP-заголовки ws/httpupgrade/xhttp — того же браузера; проверено против REALITY-сервера Xray (tcp, Vision, xhttp, gRPC) |
| UDP (SOCKS5 UDP ASSOCIATE) через XUDP — как у клиента Xray: все назначения в одном потоке, Full Cone NAT | готово | в том числе с Vision (другого способа UDP Vision-аккаунт у Xray не принимает); `--no-xudp` — поток на каждое назначение |
| Логин/пароль на SOCKS5 (`--auth`) | готово | smoke-тест бинарника против Xray-core |
| Файл настроек (`--config`) с поддерживаемым подмножеством **sing-box или Xray-core** (JSON, формат определяется сам): несколько входов и выходов | готово | поля, которые парсер помечает как неподдерживаемые, дают ошибку с путём до ключа; отдельные служебные поля источника явно игнорируются — см. [CONFIG](CONFIG.md) |
| Группы серверов `selector`, `urltest`, `fallback` (проверка по HTTP, переход к следующему при отказе); подписки: base64/текст/JSON sing-box/YAML Clash, кеш на диске | готово | проверено с панелью на HTTPS и сервером Xray |
| Входы SOCKS5, HTTP-прокси (CONNECT и обычные запросы) и `mixed` — оба на одном порту | готово | smoke-тест: SOCKS5 и HTTP CONNECT на одном порту |
| SOCKS5 outbound (`type: socks`, `network: tcp`) и HTTP CONNECT outbound (`type: http`) из sing-box, включая TCP-цепочки через `detour` | готово | тесты цепочки, cycle detection, fail-closed, cancellation, Basic auth и TLS validation; UDP и Xray-формат не поддерживаются |
| Маршрутизация: домен (точно, суффикс, подстрока, regex), IP/подсеть, частные адреса, порт, сеть, вход, базы `geosite.dat`/`geoip.dat` (v2fly), наборы правил sing-box (`.srs` и `.json`) | готово | разбор `.srs` сверен с `sing-box rule-set decompile` на настоящих наборах SagerNet и MetaCubeX; в наборах — только домены и адреса |
| Sniffing: домен по TLS SNI и HTTP Host, когда приложение прислало IP; в TUN — и по QUIC (HTTP/3, v1 и v2) | готово | QUIC проверен на векторах RFC 9001/9369 и настоящих пакетах Chromium (ClientHello на два пакета, перемешанные CRYPTO-кадры) |
| Системный прокси Windows (`--system-proxy`) | не проверено на этой платформе | проверен под Wine |
| Автозапуск: служба Windows (`--service-install`, настройки в закрытой папке ProgramData), запуск при входе (`--autostart-install`), systemd на Linux | готово | служба — на настоящей Windows (CI: установка, права папки ProgramData, остановка и запуск, удаление); автозапуск при входе — под Wine |
| TUN — маршрутизация системного трафика через ядро: TCP и UDP, свой TCP/IP-стек, `auto_route`, перехват DNS, fake-IP, `route_exclude`, kill switch `strict_route`; ICMP (включая ping), broadcast и multicast не поддерживаются | готово с ограничениями протоколов | Linux — изолированный netns против Xray: TCP, UDP, DNS, fake-IP; пять прогонов по 32 МиБ full-duplex через локальный veth — около 200 МиБ/с; устойчивость к потерям пакетов не проверялась. Windows (Wintun) — на настоящей Windows (CI: служба, `auto_route`, HTTPS через TUN, kill switch: процесс убит — сеть закрыта) |
| Свой DNS: серверы UDP, TCP, DoT, DoH, DNS over QUIC (`quic://`), системный; выбор сервера по доменам и geosite; кеш; вход DNS-сервера; перехват DNS (`hijack-dns`); fake-IP; `domain_strategy`: `ip_if_non_match` | готово | DoH/DoT/DoQ проверены на своих серверах, UDP-DNS и DoQ — через Xray (XUDP) |
| Mux.Cool для TCP (`"mux": 8` у выхода или подписки; не вместе с Vision) | готово | проверен против Xray-core |
| Общие HTTP/2-соединения: gRPC — все потоки в одном соединении (как у Xray), xhttp — `xmux` (умолчания Xray: 16–32 сессии на соединение; и для HTTP/2, и для HTTP/3) | готово | проверено против Xray-core (счёт соединений) |
| Против DPI: дробление ClientHello (`fragment`: TLS-рекорды и/или TCP-сегменты с паузами) у `vless` и `direct`, шум перед UDP (`noises`) у `direct` | экспериментально | дробление проверено против REALITY-сервера Xray (в т.ч. рекорды по 1–3 байта и Vision); по умолчанию выключено |
| Локальное API: перечисленное подмножество Clash API (127.0.0.1 + токен) и собственные расширения; выходы и группы, выбор сервера, проверка задержки, соединения и их закрытие, правила, подписки, режимы rule/global/direct, DNS-запрос; потоки событий, трафика, памяти и журнала (WebSocket); веб-панель из папки (`external_ui`); перечитывание настроек без разрыва соединений (API, SIGHUP); пресеты правил | готово | ответы указанного подмножества сверены с sing-box 1.12; metacubexd и yacd проверены в браузере; полная совместимость со всеми маршрутами API и панелями не заявляется |
| Выход `trojan` (ссылка `trojan://`, TLS или REALITY, все транспорты VLESS, TCP и UDP); серверы Trojan в подписках | готово | проверен против Xray-core (tcp, ws, REALITY, UDP) |
| Классический Shadowsocks AEAD (`ss://`, sing-box, Xray и Clash YAML): TCP и нативный UDP; `aes-128-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305` | реализовано; Xray interop и CI пройдены в PR #204 | используется официальный Rust crate; тест Xray проверяет TCP/UDP echo. Stream-cipher методы отклоняются; SIP003 plugins, UDP-over-TCP, ограничения `network` и `detour` явно не поддерживаются |
| Shadowsocks SIP022 / Shadowsocks 2022 | реализовано; PR #206 влит, CI и Xray interop пройдены | AES-128/256-GCM, PSK validation, TCP/UDP replay/session handling; полный CI и 28 Xray interop тестов прошли на head `2c0d14e`. SIP003 plugins, UDP-over-TCP, `network` и `detour` не поддерживаются. См. [план Shadowsocks](SHADOWSOCKS_IMPLEMENTATION_PLAN.md) |
| Hysteria 2 outbound | экспериментально; официальный interop port hopping с непрерывным TCP heartbeat и TCP/UDP relay пройден в Linux job CI #833 | PR #213 вызывает Quinn endpoint rebind при замене локального UDP-сокета; Windows тесты прошли при повторном запуске после единичного `WSAEACCES` на bind. Проверка loopback не подтверждает реальную смену интерфейса, production readiness или loss/reordering |
| Hysteria 2 URI (`hysteria2://`, `hy2://`) и импорт поддерживаемого подмножества sing-box/подписок | разбор и построение реализованы; runtime interop пройден для URI в основном конфиге | секреты маскируются; неподдерживаемые sing-box опции отклоняются явно; локальный `ca_file` доступен только из основной конфигурации, поскольку ссылка и запись подписки не могут хранить путь; runtime-сценарии перечислены в [плане Hysteria 2](HYSTERIA2_IMPLEMENTATION_PLAN.md) |
| Транспорт `kcp` | не поддерживается | не поддерживается (почему — ниже); `quic`/`h2` удалены из самого Xray-core — ошибка подсказывает `xhttp` |
| Linux | готово | собирается и проверен |
| Windows | готово | CI на настоящей Windows: все тесты, сборка `.exe`, служба и TUN с настоящим трафиком; smoke против Xray-core — под Wine ([`docs/WINDOWS.md`](WINDOWS.md)) |
| Режим библиотеки (C ABI): Android, iOS, десктоп — [LIBRARY.md](LIBRARY.md) | экспериментально | release workflow запускает C/C++ consumer из SDK на Linux, Windows и macOS; Android/iOS consumer проверяется кросс-компоновкой; VPN-приложение на устройстве не запускалось; адаптера iOS `NEPacketTunnelFlow` нет |
| ICMP (ping) через TUN | не поддерживается | — |
| macOS | проверено частично | release workflow собирает и запускает C/C++ consumer из SDK на macOS arm64; `reality-client` и полноценный VPN/TUN-сценарий на macOS не проверены |

Стороннее крипто-ревью реализации REALITY не проводилось (подробности —
`PLAN.md`, Этап 5).

## Что осталось открытым

- Mux.Cool — только без Vision (Xray-сервер рвёт Vision-потоки с TCP
  внутри); полузакрытие соединения через Mux.Cool не передаётся (как у
  Xray). UDP идёт через XUDP отдельным потоком.
- `kcp` (mKCP — свой надёжный протокол поверх UDP, ~2,5 тыс. строк в Xray)
  не сделан: редкий и заметный для DPI транспорт.
- xhttp `downloadSettings`: поддерживается отдельный XHTTP-канал скачивания;
  в `downloadSettings` принимаются `address`, `port`, `network=xhttp`,
  `security=none|tls|reality`, `tlsSettings.serverName`/`alpn`,
  `realitySettings.serverName`/`publicKey`/`shortId` и
  `xhttpSettings.host`/`path`. Путь обязан совпадать с основным каналом;
  `stream-one` с разделением отклоняется. Другие вложенные параметры пока
  отклоняются с ошибкой. Через HTTP/1.1 соединения не переиспользуются
  между сессиями (h2 и h3 — `xmux`). ClientHello внутри
  QUIC (HTTP/3, DoQ) — от rustls, не как у Chrome (у Xray — quic-go, тоже
  не Chrome); `fp=` на QUIC не действует.
- Обычный TLS (`security=tls`) отличается от Chrome двумя вещами — осознанно:
  не заявляются 6 legacy cipher suite'ов (сервер с откатом на TLS 1.2 мог бы
  выбрать такой) и ALPS (если CDN на BoringSSL его согласует, клиент обязан
  ответить, а rustls этого не умеет). В REALITY совпадение полное.
- На настоящей Windows (CI) проверены тесты, служба и TUN; системный прокси, автозапуск при входе и интероп с Xray-core — пока только под Wine.
- Независимое стороннее крипто-ревью REALITY не проводилось. В релизных
  заметках это ограничение указано прямо; отчёт и список вопросов для эксперта:
  `docs/stage5-crypto-review-and-interop.md`.
