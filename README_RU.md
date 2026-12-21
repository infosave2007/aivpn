<p>
<sub><strong>Экспериментальный проект.</strong> AIVPN - инженерное исследование сетевых протоколов и способов защиты передачи данных. Проект не гарантирует обход сетевых ограничений, анонимность или невозможность обнаружения и блокировки. Его разработка не преследует политических целей.</sub><br>
<sub>Проект не предназначен для нарушения законодательства. Пользователь должен соблюдать законодательство, применимое в месте его нахождения, и использует программное обеспечение на свой риск. Автор не одобряет противоправное применение проекта.</sub><br>
<sub>Заявления третьих лиц о гарантированной эффективности или политическом предназначении проекта не отражают позицию автора.</sub>
</p>

🌐 [English](README.md) | [中文](README_CN.md) | [日本語](README_JA.md)

# AIVPN

[![CI](https://github.com/infosave2007/aivpn/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/infosave2007/aivpn/actions/workflows/ci.yml)
[![Crates.io Server](https://img.shields.io/crates/v/aivpn-server.svg?label=aivpn-server)](https://crates.io/crates/aivpn-server)
[![Crates.io Client](https://img.shields.io/crates/v/aivpn-client.svg?label=aivpn-client)](https://crates.io/crates/aivpn-client)
![Rust](https://img.shields.io/badge/rust-1.97%2B-blue.svg)
![Platforms](https://img.shields.io/badge/platforms-Linux%20%7C%20macOS%20%7C%20Windows%20%7C%20Android%20%7C%20iOS%20%7C%20MikroTik-informational)

---

## Обзор

AIVPN совмещает шифрование UDP-туннеля с маскировкой трафика. Маски задают внешний протокол, размеры пакетов и интервалы отправки. Распознавание как STUN или QUIC само по себе не доказывает статистическую неотличимость от конкретного приложения.

Ключевые технические характеристики:

- **InitialV2 и PFS** - данные и управляющие команды передаются после подтверждения свежего ключа сервера. Для привязанного или привилегированного устройства требуется доказательство постоянного ключа, при обязательном mTLS - действующий сертификат.
- **O(1) поиск сессий** — идентификатор сессии не передаётся в открытом виде. Каждый пакет несёт 8-байтовый *резонансный тег*, выведенный из временной метки и ключа сессии. Сервер находит сессию за константное время через `DashMap`.
- **Совершенная прямая секретность** — ротация ключей сессии по X25519 в режиме рэтчет. Компрометация ключа сервера не раскрывает прошлый трафик.
- **Модуль Neural Resonance** — micro-MLP (~66 КБ) на каждую маску следит за статистикой трафика; высокая ошибка реконструкции (MSE) запускает автоматическую ротацию маски без разрыва соединения клиента.
- **Генеративные распределения масок** - профили поддерживают мультимодальные распределения размеров пакетов и интервалов, обучаемые по записанному трафику смесью гауссиан с выбором числа компонент по BIC. Клиенты используют сохраненную модель; само ее наличие не доказывает сходство с конкретным приложением.
- **Написан на Rust** — нет GC, нет утечек памяти. Клиентский бинарник ≈ 2,5 МБ. Работает на VPS за $5.

---

## Архитектура

### Структура воркспейса

```
crates/aivpn-common/     — общая крипто, протокол, маски (без I/O)
crates/aivpn-server/     — VPN-шлюз и управляющий CLI (только Linux)
crates/aivpn-client/     — кроссплатформенный клиент (Linux / macOS / Windows)
crates/aivpn-android-core/ — JNI-мост для Android (Rust → Kotlin via C FFI)
crates/aivpn-ios-core/   - библиотека Rust и C ABI для приложения iOS и PacketTunnelProvider
crates/aivpn-windows/    — Windows GUI (egui/eframe 0.31, включает CLI и служебные режимы)
crates/aivpn-linux/      - Linux GUI (Iced 0.14), запускает свой исполняемый файл в режиме CLI
platforms/android/       — Android Kotlin (MVVM: MainViewModel + RecyclerView)
platforms/ios/           — iOS SwiftUI + NetworkExtension PacketTunnelProvider
platforms/macos/         — macOS SwiftUI в строке меню + привилегированный демон
platforms/aivpn-web/     — Веб-панель управления (Hono 4 + SvelteKit 2, SQLite/PostgreSQL)
platforms/linux/         — упаковка для Linux (AppImage, .desktop)
platforms/linux-kernel/  — необязательный модуль ядра для пути данных
platforms/openwrt/       — пакет для OpenWrt
platforms/mikrotik/      — контейнер для MikroTik RouterOS
assets/masks/            — встроенные профили мимикрии (JSON)
assets/brand/            — иконки и брендовые материалы
deploy/                  — установщик сервера, systemd-юнит, Dockerfile
deploy/ci/               — гейты CI, запускаемые из Makefile (см. `make help`)
```

### Ключевые модули

| Модуль | Расположение | Назначение |
|--------|-------------|-----------|
| `crypto.rs` | `aivpn-common` | X25519, ChaCha20-Poly1305, BLAKE3/HMAC, генерация резонансных тегов |
| `protocol.rs` | `aivpn-common` | Wire-формат: `[8-byte tag][pad_len][inner_header][encrypted payload][poly1305 tag]` |
| `mask.rs` | `aivpn-common` | `MaskProfile` — шейпинг трафика: шаблоны заголовков, FSM, IAT-распределения |
| `gateway.rs` | `aivpn-server` | Центральный event loop: UDP-приём, диспетчер сессий, NAT, нейронные проверки |
| `session.rs` | `aivpn-server` | `SessionManager` — O(1) через `DashMap`, окно воспроизведения на 256 записей |
| `neural.rs` | `aivpn-server` | Neural Resonance: MLP 64→16→64, резервная проекция 64→128→64 на маску, прогрев: предупреждение 0,35, ротация 0,50; далее калибровка |
| `client.rs` | `aivpn-client` | Машина состояний: Unprovisioned → Connecting → Connected |
| `tunnel.rs` | `aivpn-client` | TUN: `/dev/net/tun` (Linux), `utun` (macOS), Wintun (Windows) |
| `mimicry.rs` | `aivpn-client` | `MimicryEngine` — применяет `MaskProfile` к исходящим пакетам |

### Состояние масок и совместимость

QUIC-маска обслуживает двусторонний QUIC v1/TLS 1.3: сохраняет CID и номера пакетов, обрабатывает ACK, потери, таймеры и закрытие. Движок работает внутри общего слоя масок поверх прежнего UDP/DatagramTransport. Холодный Initial имеет пустой Token. Начальный пакет AIVPN передается внутри зашифрованного HTTP DATAGRAM после TLS, HTTP/3 SETTINGS и CONNECT-UDP; до этого полезные данные ожидают в ограниченной очереди. При заполнении локального буфера клиент ждет свободного места, продолжая обработку ACK и управляющих сообщений. Логический UDP peer заканчивается внутри маски, proxy-сокеты не открываются. Обычный GET и посторонний CONNECT-UDP получают HTTP 403. CONNECT-UDP не равнозначен обычным HTTP/3-запросам Avito или VK Video и сам по себе не доказывает сходство с ними. До внутренней аутентификации сервер держит отдельное ограниченное состояние TLS, которое не дает доступа к VPN и не заменяет действующую сессию. Глобально разрешены до 128 таких состояний, до двух на UDP peer и не более десяти секунд на установление; обработка оплачивается общим бюджетом CPU. До подтверждения адреса ответ ограничен тремя размерами принятого трафика. TLS проверяет подпись handshake и владение ключом сертификата, но не публичный PKI: доверие к серверу обеспечивает внутренний подписанный обмен AIVPN. 0-RTT и миграция адреса выключены.

Предел входящих пакетов до аутентификации задается серверным `--per-ip-pps-limit` / `AIVPN_PER_IP_PPS_LIMIT`, по умолчанию 5000 пакетов в секунду с IP. Для текущего QUIC-поколения с допущенной PFS-сессией действует отдельный конечный предел `--per-ip-authenticated-pps-limit` / `AIVPN_PER_IP_AUTHENTICATED_PPS_LIMIT`, по умолчанию 100000. Очереди и счетчики обоих классов ограничены независимо; pending TLS, plain и RTC сохраняют первый предел. CID выбирает маршрут и квоту, но не подтверждает подлинность пакета: Quinn AEAD и внутренние проверки AIVPN остаются обязательными, в том числе при известном CID.

Семь профилей начинают обмен с выровненного необязательного атрибута STUN Binding Indication. После PFS защищенное сообщение `MaskState` связывает параметры внешнего протокола с профилем и поколением соединения. Zoom и `webrtc_yandex_telemost_v1` используют ICE/DTLS/SRTP; SberJazz и Telegram-звонки добавляют TURN Allocate, Permission, ChannelBind и ChannelData. WhatsApp использует ICE/SRTP без DTLS, с отдельными ключами направлений через защищенный обмен. Ключи, ICE credentials и сертификаты создаются заново для каждого поколения. Все состояния работают в общем слое масок поверх прежнего UDP-сокета; очереди и время установления ограничены. VK Teams и Салют пока используют ограниченный STUN-носитель. Имена масок и корректность внешнего протокола не гарантируют неотличимости от конкретного приложения. Старые внешние подписанные профили с 20-байтным заголовком необходимо перевыпустить; автоматически менять подписанные данные клиент не будет.

Профиль `telegram_calls_v1` ориентирован на UDP-звонки Telegram, не на MTProto. Прежний `telegram_mtproto_v1`, ошибочно использовавший QUIC, удален из каталога. В настройках явного выбора маски нужно заменить его ID; старый ID не является псевдонимом нового. TURN/ICE/DTLS/SRTP воспроизводят наблюдаемые этапы медиаканала, но не служебный протокол Telegram.

Профиль `yandex_alice_v1` временно исключен из встроенного каталога и комплекта установки. Голосовой RPC проверенной мобильной версии Алисы использует TLS/TCP, а не текущий STUN/UDP-носитель. Протокол колонки отдельно не подтвержден.

Клиент выбирает размер и IAT одной парой и планирует отправку данных без блокировки управляющих сообщений. Сервер использует отдельную ограниченную очередь для каждой сессии и параметры обратного профиля, если он задан. В обоих направлениях IP-потоки чередуются, сохраняя порядок своих пакетов: большая фоновая передача не занимает всю очередь перед DNS и новыми соединениями.

По умолчанию действует `adaptive`. Для QUIC темп задают настоящий congestion control и планировщик протокола; второй таймер IAT на каждый IP-пакет не добавляется. Для остальных масок при небольшой нагрузке сохраняются интервалы профиля, при устойчивом ожидании в очереди темп плавно повышается и после разгрузки возвращается к исходному. Регулятор учитывает возраст старейшего пакета и минимум этого возраста за окно 100 мс. Ожидание свыше 5 мс повышает темп в 1,5 раза за окно, ниже 1 мс возвращает его к исходному с коэффициентом 0,8. Ускорение ограничено 4096 разами. Короткие ускоренные интервалы объединяются в квант 1 мс с пределом 64 исходных IP-пакета; после задержки старые кванты не дают кредита. Фрагментация может создать больше внешних кадров. Истекший срок готов к обработке сразу, будущий сохраняет ожидание. Смена профиля сбрасывает регулятор. Это локальная регулировка очереди, а не измерение емкости физического канала.

Клиентский `upload_shaping: "full"` сохраняет исходные интервалы при любой нагрузке. Серверный `downlink_shaping: "full"` сохраняет padding профиля без дополнительных пауз между IP-пакетами, возвращая историческое поведение; собственные congestion control и pacing транспорта продолжают действовать. Чтобы сохранить строгие интервалы профиля на сервере, явно выберите `downlink_shaping: "strict"`. Клиентский `off` отключает паузы, сохраняя padding и формат маски. Серверный `off` по прежним правилам отключает также padding; серверный `light` ограничивает задержку двумя миллисекундами и сохраняет небольшой бюджет padding. В `adaptive` padding не меняется, но интервалы под нагрузкой отличаются от исходного профиля. Сохранение формата и шифрования само по себе не доказывает устойчивость против DPI. Padding увеличивает короткие пакеты, но не уменьшает длинные: размеры и скорость реальной нагрузки ограничивают достижимое сходство с профилем.

Политика задается локально и не импортируется из ключа подключения:

- Клиент: `"upload_shaping": "adaptive"`, `"full"` или `"off"` в общем `config.json`; CLI также читает это поле из явно выбранного `--config`. При явном `--config` стандартный файл не объединяется с ним. На Linux стандартный путь - `$XDG_CONFIG_HOME/aivpn/config.json` либо `$HOME/.config/aivpn/config.json`, при отсутствии обоих каталогов - `/etc/aivpn/config.json`. У запущенного через sudo или службу клиента учитывается окружение этого процесса. На Windows используется `%APPDATA%/aivpn/config.json` с резервом `C:\ProgramData\aivpn\config.json`; на macOS и iOS - `$HOME/Library/Application Support/aivpn/config.json`. На Android - `filesDir/config.json` приложения, в том числе для прямого UDP.
- Сервер: `"downlink_shaping": "adaptive"` в `server.json` либо `--shaping-level adaptive`. Также поддерживаются `full`, `strict`, `light`, `off` и старые bool: `true` означает `full` с padding без дополнительных IP-пауз, `false` означает `off`. Если вы намеренно использовали строгие интервалы `full`, появившиеся при разработке 1.2.0, теперь выберите `strict`. По умолчанию остается `adaptive`.

Для применения новой настройки перезапустите клиентский процесс или серверную службу. Неверное значение вызывает ошибку конфигурации, а не скрытый возврат к режиму по умолчанию.

На Linux полный туннель без назначенного IPv6 блокирует IPv6 двумя собственными blackhole-маршрутами, в том числе при IPv4 MTU ниже 1280. При назначенном IPv6 MTU интерфейса не бывает ниже 1280. Явное отключение удаляет собственные маршруты; после аварийного завершения `aivpn-client kill-switch clear` снимает firewall и оставшиеся собственные IPv6-блокировки. Автоматическая очистка оставшихся IPv6-маршрутов не выполняется при обычном запуске: их удаляет только явная команда оператора. Сетевой помощник встроен в выбранный CLI или GUI; отдельный `aivpn-ip-helper` больше не требуется.

Все 10 встроенных профилей доступны через `--preferred-mask` и `--polymorphic-base`; неизвестный ID отклоняется. Предпочтение выбирает исходный кандидат нужной базы из проверенного bootstrap. Если такого кандидата нет, клиент сохраняет доверенное открытие и запрашивает нужную базу после PFS. `--polymorphic-base` имеет приоритет; дальнейшие автоматические ротации сервера сохраняются. Повторы начального обмена сохраняют временный ключ одной попытки, но получают свежий nonce. Полный срок попытки ограничен 10 секундами. Смена семейства маски STUN/QUIC не требует новой сессии. Внешние QUIC и SRTP пакеты ограничены 1380 байтами, QUIC начинает с 1200 байт UDP и проверяет MTU пути до 1380; внутренний пакет QUIC ограничен 1140 байтами, ICE/DTLS/SRTP - 1324, ICE/SRTP - 1358. Padding учитывает заголовки, AEAD и выравнивание выбранного носителя. Управляющие сообщения фрагментируются до шифрования. QUIC и RTC работают в userspace в обоих направлениях, обычный STUN TX также остается в userspace; ABI 7 не меняется. Нативная установка и systemd остаются прежними.

По умолчанию MTU TUN равен 1280 байтам; явное значение до 1500 сохраняется. DATA и ремонтные пакеты FEC, которые не помещаются в носитель, делятся на отдельно зашифрованные фрагменты и собираются на принимающей стороне. В FEC каждый исходный IP-пакет учитывается один раз. Принимающая сторона должна поддерживать формат фрагментов 1.2.0. Каждый участник FEC несет защищенные номер группы и позицию, включая короткие пакеты. Перестановки и пауза FEC не смешивают группы; поздние оригиналы завершенной группы отбрасываются до выделения памяти под фрагменты. Кадры FEC проходят userspace и при включении FEC после установки сессии в ядре.

Новый формат QUIC-маски и версии встроенных STUN-профилей требуют согласованного обновления клиентов и серверов, включая pool/site/chain и мобильные ядра. Формат ключа подключения, PSK и межсерверные управляющие сообщения не меняются. `make mask-gate` запускает настоящий клиент и gateway через UDP с потерями, задержками и дубликатами, проверяет PFS и обратный обмен, затем разбирает двусторонние PCAP через TShark и nDPI, отдельно проверяя первые пакеты. Это проверка структуры и классификации, не доказательство устойчивости против произвольного DPI или активного зондирования.

### Проверка ML-DPI

GBDT получает отобранные внешние кадры QUIC, RTC и STUN после допуска клиента и проверки подлинности. Снятые внутренние пакеты не используются как внешний трафик. В признаках QUIC 1-RTT не учитываются spin bit и защищенные биты первого байта; байты на проводе не меняются. Веса обучения уравнивают классы, маски и исходные сессии, чтобы длинный захват одного семейства не вытеснял остальные. Обучение и контроль разделены по сессиям; nDPI размечает полный обмен. Его метки описывают соответствие целевому протоколу, а не вероятность обнаружения VPN провайдером. Инструменты находятся в [tools/dpi](tools/dpi/README.md), метрики и ограничения - в [отчете модели](assets/dpi/report.md). Контроль на общей схеме генерации нагрузки не доказывает устойчивость против произвольного DPI.

### Синхронизация пула

Синхронизация клиентских баз между серверами пула использует `ControlPayload::PoolSync` внутри обычных VPN UDP-пакетов — неотличима от клиентского трафика. Отдельный TCP-порт и правило файрволла не нужны.

---

## Поддерживаемые платформы

| Платформа | Сервер | Клиент | GUI | TUN-драйвер |
|-----------|:------:|:------:|:---:|-------------|
| Linux CLI | ✅ | ✅ | — | `/dev/net/tun` |
| Linux GUI | — | ✅ | ✅ iced AppImage + трей | `/dev/net/tun` |
| macOS | — | ✅ | ✅ строка меню | `utun` |
| Windows | — | ✅ | ✅ egui GUI | [Wintun](https://www.wintun.net/) |
| Android | — | ✅ | ✅ нативный Kotlin | `VpnService` API |
| iOS | — | ✅ | ✅ SwiftUI | `NetworkExtension` |
| MikroTik RouterOS 7.6+ | — | ✅ | — | контейнер veth + TUN |
| Entware-роутеры (ARMv7 / MIPSel) | — | ✅ | — | статический musl-бинарник |

### Таблица функциональных возможностей

| Функция | Linux CLI | Linux GUI | Win | Mac | Android | iOS |
|---------|:---------:|:---------:|:---:|:---:|:-------:|:---:|
| Маскировка трафика | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Адаптивный режим (4 уровня) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Качество соединения (live) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Split Tunnel | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| DNS Proxy | ✅ | ✅ | ✅ | ✅ | Н/Д* | ❌ |
| Kill Switch | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| mTLS сертификат | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| FEC (помехоустойчивость) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Запись трафика | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Device Key / JIT | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| SOCKS5 Proxy | ✅ | ✅ | ✅ | ✅ | ❌ | ❌ |
| Полный туннель | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Диагностика / тест | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Обнаружение bootstrap-дескрипторов | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Полиморфные маски | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Краудсорсинговая обратная связь по маскам (опционально) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Управление клиентами, ролями, отзывом и аудитом | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Топология пула и выбор выходного узла клиента | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Установка сервера по SSH | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Живые графики метрик† | — | — | — | — | — | — |

В macOS Kill Switch блокирует новые соединения вне VPN. Соединения, открытые до его включения, сохраняются.

\* API `VpnService` в Android маршрутизирует весь трафик устройства (включая DNS) через зашифрованный туннель по умолчанию — отдельный локальный DNS-прокси не нужен, исключения split tunnel и настройки always-on VPN/блокировки в Android определяют доступ к физической сети.

† Живые графики метрик — функция сервера и [веб-панели управления](#веб-панель-управления), а не возможность клиента: требует сборки сервера с `--features metrics` и просматривается в веб-дашборде, а не в клиентах из этой таблицы.

---

## Веб-панель управления

`platforms/aivpn-web/` — полнофункциональный веб-интерфейс для управления aivpn-сервером.

**Стек:** Hono 4 + Bun (бэкенд) · SvelteKit 2 + Svelte 5 + TailwindCSS 4 (фронтенд) · Layerchart · SQLite (по умолчанию) или PostgreSQL

**Возможности:**
- JWT-аутентификация (access-токен 15 мин + refresh httpOnly cookie 7 дней), пароли на argon2id
- TOTP 2FA (секреты шифруются AES-256-GCM) и WebAuthn passkeys
- Роли: `admin` (полный доступ) и `viewer` (только чтение)
- Страницы: Dashboard (live-графики), Clients, Config, Masks, Backup, Logs, Settings
- Все `/api/v1/*` проксируются к Unix-сокету aivpn (`/run/aivpn/api.sock`)
- Realtime SSE-поток событий на `/web/events`
- **Живые графики метрик** — Dashboard отображает live time-series графики (активные сессии, входящая/исходящая полоса пропускания, скорость пакетов, задержка p50/p95 обработки пакетов), а также пульсирующие бейджи ротаций маски/ключа и счётчика обнаруженных DPI-атак; всё это передаётся через тот же поток `/web/events` SSE из кольцевого буфера в памяти (~10 минут), без новой постоянной БД. Требует сборки сервера с `--features metrics` (см. [Опциональные возможности (Cargo features)](#опциональные-возможности-cargo-features)); если у сервера нет этой фичи, вместо графиков дашборд показывает подсказку.

**Быстрый старт:**

```bash
# 1. Сгенерировать секреты
JWT_SECRET=$(openssl rand -base64 48)
TOTP_KEY=$(openssl rand -base64 32)

# 2. Запустить через Docker (самый простой способ)
docker run -d --name aivpn-web \
  -v /run/aivpn:/run/aivpn \
  -e JWT_SECRET="$JWT_SECRET" \
  -e TOTP_ENCRYPTION_KEY="$TOTP_KEY" \
  -e ORIGIN=https://vpn.example.com \
  -p 8080:8080 \
  ghcr.io/infosave2007/aivpn-web:latest

# 3. Получить одноразовый пароль администратора из лога запуска
docker logs aivpn-web 2>&1 | grep -A4 "FIRST-TIME SETUP"

# 4. Открыть https://vpn.example.com, войти с логином "admin"
```

Или через `docker compose up -d aivpn-web` (секреты указываются в `platforms/aivpn-web/.env`).

**Запуск (Bun, из исходников):**
```bash
cd platforms/aivpn-web
cp .env.example .env          # заполнить JWT_SECRET, TOTP_ENCRYPTION_KEY, ORIGIN
bun install && bun run build
bun run start                 # слушает PORT (по умолчанию 8080)
```

**Основные переменные окружения:**

| Переменная | По умолчанию | Описание |
|------------|-------------|---------|
| `DATABASE_URL` | `file:./data/aivpn-web.db` | Путь к SQLite или `postgres://...` |
| `JWT_SECRET` | — | Длинная случайная строка для подписи токенов |
| `TOTP_ENCRYPTION_KEY` | — | 32-байтный base64-ключ (`openssl rand -base64 32`) |
| `ORIGIN` | — | Публичный HTTPS-URL (обязателен для WebAuthn / CSRF) |
| `UNIX_SOCK` | `/run/aivpn/api.sock` | Путь к сокету управления aivpn |
| `PORT` | `8080` | HTTP-порт |

**Цели Makefile:**
```bash
make web           # установить зависимости + собрать фронтенд
make web-docker    # собрать Docker-образ aivpn-web:latest
make web-dev       # запустить dev-серверы (hot reload)
```

Пример конфигурации nginx-реверс-прокси: `deploy/nginx/aivpn-web.conf`.

**Учётные данные по умолчанию (первый запуск):**

При первом старте с пустой базой данных генерируется случайный пароль администратора и выводится **один раз** в консоль сервера:

```
╔══════════════════════════════════════════════════╗
║         FIRST-TIME SETUP — SAVE THESE NOW        ║
╠══════════════════════════════════════════════════╣
║  Username : admin                                 ║
║  Password : <случайная строка ~22 символа>        ║
╚══════════════════════════════════════════════════╝
```

Сохраните этот пароль немедленно — он отображается только один раз. После входа смените пароль в **Настройки → Безопасность** или зарегистрируйте passkey.

**OIDC / SSO (опционально):**

| Переменная | Описание |
|------------|---------|
| `OIDC_ISSUER` | Базовый URL IdP (например `https://accounts.google.com`) |
| `OIDC_CLIENT_ID` | OAuth2 Client ID |
| `OIDC_CLIENT_SECRET` | Секрет клиента (не нужен для публичных PKCE-клиентов) |
| `OIDC_MODE` | `disabled` (по умолчанию) · `enabled` (добавляет кнопку SSO) · `exclusive` (только SSO) |
| `OIDC_ROLE_CLAIM` | Claim ID-токена, из которого читается роль (например `role`) |
| `OIDC_ADMIN_VALUE` | Значение claim для роли `admin` (по умолчанию: `admin`) |

Роль из OIDC применяется только при **первом** SSO-входе; в дальнейшем администратор может изменить её через веб-панель.

---

## Быстрый старт

### Сервер (Linux)

#### Docker (рекомендуется)

```bash
mkdir -p config
docker compose up -d aivpn-server
```

Контейнер автоматически генерирует `server.key` и `server.json` при первом запуске. Работает в режиме `network_mode: host`, монтирует `./config` → `/etc/aivpn`.

Открыть UDP-порт 443:

```bash
# UFW
sudo ufw allow 443/udp
# firewalld
sudo firewall-cmd --add-port=443/udp --permanent && sudo firewall-cmd --reload
```

#### Bare metal

```bash
sudo mkdir -p /etc/aivpn
openssl rand 32 | sudo tee /etc/aivpn/server.key > /dev/null
sudo chmod 600 /etc/aivpn/server.key
sudo ./aivpn-server --listen 0.0.0.0:443 --key-file /etc/aivpn/server.key
```

Сервер автоматически включает переадресацию IPv4 и устанавливает NAT-правила (nftables при наличии, иначе iptables). Ручная настройка файрволла для туннеля не нужна.

#### Добавить клиента

```bash
# Docker
docker compose exec aivpn-server aivpn-server \
    --add-client "Alice Phone" \
    --key-file /etc/aivpn/server.key \
    --clients-db /etc/aivpn/clients.json \
    --server-ip ВАШ_ПУБЛИЧНЫЙ_IP:443

# Bare metal
aivpn-server \
    --add-client "Alice Phone" \
    --key-file /etc/aivpn/server.key \
    --clients-db /etc/aivpn/clients.json \
    --server-ip ВАШ_ПУБЛИЧНЫЙ_IP:443
```

Вывод содержит ключ подключения (`aivpn://…`) — передать клиенту.

Другие команды управления: `--list-clients`, `--show-client`, `--remove-client`.

---

### Клиент — Linux

```bash
sudo ./aivpn-client -k "aivpn://..."
# Полный туннель (весь трафик через VPN)
sudo ./aivpn-client -k "aivpn://..." --full-tunnel
```

### Клиент — macOS

Откройте `aivpn-macos.dmg` из раздела [Releases](https://github.com/infosave2007/aivpn/releases) и запустите **AIVPN Installer.pkg**. Установщик добавляет приложение, клиент и привилегированную службу. Запустите AIVPN из папки «Программы», вставьте ключ подключения и нажмите **Connect**.

CLI:
```bash
sudo ./aivpn-client -k "aivpn://..."
```

> Для установки нужны права администратора. При подключении VPN-интерфейс создает установленная служба.

### Клиент — Windows

**Установщик (рекомендуется):** скачать `aivpn-windows-installer.exe`, запустить от имени Администратора, открыть **AIVPN** из меню Пуск.

**Портативная версия:** извлечь из `aivpn-windows-gui.zip` и запустить `aivpn.exe` со встроенным Wintun. При подключении GUI запросит повышение прав, если оно нужно.

CLI (PowerShell, с правами Администратора):
```powershell
.\aivpn.exe cli -k "aivpn://..."
```

> Требуются права Администратора для создания сетевого адаптера Wintun.

### Клиент — Android

1. Установить `aivpn-client.apk`
2. Вставить ключ подключения (`aivpn://…`)
3. Нажать **Connect**

### Клиент — iOS

Сборка на macOS (требуется Xcode 15+):

```bash
make ios TEAM_ID=ВАШ_TEAM_ID
```

Установка `releases/aivpn-ios.ipa`:
```bash
xcrun devicectl device install app --device <UDID> releases/aivpn-ios.ipa
```

> Достаточно бесплатного Apple Developer аккаунта. Сайдлоад-сборки истекают через 7 дней.

### Клиент — Entware-роутеры (ARMv7 / MIPSel)

```bash
scp aivpn-client-linux-armv7-musleabihf root@router:/opt/bin/aivpn-client
ssh root@router 'chmod +x /opt/bin/aivpn-client && /opt/bin/aivpn-client -k "aivpn://..."'
```

### Клиент — MikroTik RouterOS 7.6+

```routeros
/system/device-mode/update container=yes   # затем перезагрузка
/interface/veth/add name=veth-aivpn address=172.31.0.2/30 gateway=172.31.0.1
/ip/address/add address=172.31.0.1/30 interface=veth-aivpn
/container/mounts/add name=aivpn-tun src=/dev/net/tun dst=/dev/net/tun type=bind
/container/envs/add list=aivpn-env name=AIVPN_KEY value="aivpn://..."
/container/add remote-image=infosave2007/aivpn-mikrotik:latest \
    interface=veth-aivpn start-on-boot=yes envlist=aivpn-env mounts=aivpn-tun
/container/start [find remote-image~"aivpn-mikrotik"]
/ip/route/add dst-address=0.0.0.0/0 gateway=172.31.0.2
```

Подробнее: [platforms/mikrotik/README.md](platforms/mikrotik/README.md).

### Режим SOCKS5-прокси (без root)

```bash
aivpn-client -k "aivpn://..." --proxy-listen 127.0.0.1:1080
```

Настроить Firefox / Chrome / curl на `SOCKS5 127.0.0.1:1080`. TUN-устройство и права Администратора не нужны.

Для нескольких клиентов задайте каждому отдельные SOCKS- и admin-порты. Каждому клиенту нужен свой ключ доступа. Адрес управления принимает только `127.0.0.1` и ненулевой порт:

```bash
AIVPN_CONNECTION_KEY="$KEY_ONE" aivpn-client --proxy-listen 127.0.0.1:1080 --admin-listen 127.0.0.1:44301
AIVPN_CONNECTION_KEY="$KEY_TWO" aivpn-client --proxy-listen 127.0.0.1:1081 --admin-listen 127.0.0.1:44302

aivpn-client --admin-listen 127.0.0.1:44302 record status
aivpn-client --admin-listen 127.0.0.1:44302 role
aivpn-client --admin-listen 127.0.0.1:44302 mgmt --method GET --path /api/v1/clients
```

Вместо флага можно задать `AIVPN_ADMIN_LISTEN`. Токены, статус записи и счетчики разделены по admin-порту. GUI использует основной адрес `127.0.0.1:44301`; дополнительные CLI-клиенты должны выбирать другие порты. Занятый адрес вызывает ошибку до создания туннеля, без замены токена работающего клиента.

---

## Формат ключа подключения

Ключ подключения кодирует все параметры сервера и клиента в одну строку:

```
aivpn://<base64url(JSON)>
```

Поля JSON:

| Поле | Тип | Описание |
|------|-----|---------|
| `s` | `string` | Адрес сервера, напр. `"1.2.3.4:443"` |
| `k` | `string` | Публичный ключ X25519 сервера (base64) |
| `p` | `string` | Предварительный общий ключ (PSK) клиента (base64) |
| `i` | `string` | Статический VPN-IP клиента, напр. `"10.0.0.2"` |
| `n` | `object` | *(необязательно)* Bootstrap `network_config` (см. ниже) |

Объект `network_config` (`n`):

| Поле | Описание |
|------|---------|
| `client_ip` | TUN-IP клиента |
| `server_vpn_ip` | TUN-IP сервера |
| `prefix_len` | Длина префикса подсети |
| `mtu` | Внутренний MTU |

Приоритет при подключении:

1. Параметры из `ServerHello` (авторитетный источник)
2. Bootstrap `network_config` из ключа
3. Устаревший фолбэк `10.0.0.0/24`

Ключи без `network_config` полностью поддерживаются.

Выпустить ключ:
```bash
aivpn-server --add-client "Имя" --key-file /etc/aivpn/server.key \
    --clients-db /etc/aivpn/clients.json --server-ip IP:PORT
```

Повторно показать существующий ключ:
```bash
aivpn-server --show-client "Имя" --key-file /etc/aivpn/server.key \
    --clients-db /etc/aivpn/clients.json --server-ip IP:PORT
```

---

## Справочник конфигурации сервера

Приоритет постоянных настроек: явные флаги CLI > переменные окружения > JSON-файл > встроенные значения. Явные `false`, `0` и значения, совпадающие со встроенными, тоже перекрывают нижние слои.

Любое поле JSON доступно через env: имя переводится в верхний регистр с префиксом `AIVPN_`, вложенные поля разделяются двойным подчеркиванием. Например, `pool.peers` соответствует `AIVPN_POOL__PEERS`, а `network_config.server_vpn_ip` соответствует `AIVPN_NETWORK_CONFIG__SERVER_VPN_IP`. Объекты и массивы передаются как JSON; вложенный объект дополняет нижний слой, массив заменяет его целиком. Ошибка типа или неизвестное вложенное поле env останавливают запуск с именем настройки, без вывода значения.

```bash
AIVPN_CONFIG=/etc/aivpn/server.json \
AIVPN_SERVER_IP=vpn.example.com:443 \
AIVPN_KEY_FILE=/etc/aivpn/server.key \
AIVPN_CLIENTS_DB=/var/lib/aivpn/clients.json \
AIVPN_POOL__PEERS='["edge.example.com:443"]' \
AIVPN_NEURAL_ENABLED=false \
aivpn-server
```

Пути `key_file`, `clients_db`, `audit_log`, публичный адрес `server_ip`, ограничение `per_ip_pps_limit`, `pool_config`, `log_level`, `event_webhook`, `event_stdout`, `kernel_downlink` и `enable_nat` задаются в том же JSON, что и сетевые настройки. `public_endpoint` служит алиасом `server_ip`. Публичный адрес принимает DNS-имя, IPv4 или IPv6; если порт отсутствует, используется порт `listen_addr`.

Существующие имена `AIVPN_LISTEN`, `AIVPN_SHAPING_LEVEL` и `RUST_LOG` сохраняются. Канонические варианты: `AIVPN_LISTEN_ADDR`, `AIVPN_DOWNLINK_SHAPING` и `AIVPN_LOG_LEVEL`. Путь конфигурации выбирается через `--config`, `AIVPN_CONFIG` или автоматически из `/etc/aivpn/server.json` и `deploy/config/server.json`.

В Kubernetes эти же имена задаются в `env`/`envFrom`; JSON-файл и файлы ключей можно монтировать в контейнер. Разовые действия, например `--add-client` и `--remove-client`, остаются командами CLI.

Запросы администрирования всех клиентов используют общую очередь: интервал отправки 210 мс соблюдает серверный лимит 200 мс. GET после явного `429` повторяется не более двух раз в пределах исходного таймаута. Изменяющие запросы и таймауты автоматически не повторяются. Пробы `/diagnostics/v1/*` и команды измерений `/diagnostics/v2/*` используют отдельный лимит и не ждут административную паузу. Только идемпотентные команды согласования и очистки v2 повторяются один раз после таймаута; порции данных повторно не запрашиваются. Ошибки управления содержат `code`, `message` и необязательный `retry_after_ms`; HTTP API сохраняет также поле `error` для существующей веб-панели.


```json
{
  "listen_addr": "0.0.0.0:443",
  "tun_name": "aivpn0",
  "tun_mtu": "auto",
  "mask_dir": "/var/lib/aivpn/masks",
  "bootstrap_mask_files": [],
  "session_timeout_secs": 0,
  "idle_timeout_secs": 300,
  "allow_peer_routing": false,
  "network_config": {
    "server_vpn_ip": "10.0.0.1",
    "prefix_len": 24,
    "mtu": 1280,
    "keepalive_secs": 8,
    "ipv6_enabled": false,
    "ipv6_prefix": "fd10:cafe::/48"
  },
  "pool": null
}
```

| Параметр | По умолчанию | Описание |
|----------|-------------|---------|
| `listen_addr` | `0.0.0.0:443` | UDP-адрес. Порт автоматически встраивается в ключи подключения |
| `tun_name` | случайное | Имя TUN-интерфейса |
| `tun_mtu` | _(не задан)_ | `"auto"` = физический MTU минус 64 байта, не более 1280 (резервное значение 1280); или целое число до 1500 |
| `mask_dir` | `/var/lib/aivpn/masks` | Директория с `.json` профилями масок |
| `bootstrap_mask_files` | `[]` | Маски, предзагружаемые при старте |
| `session_timeout_secs` | `0` | Жёсткий лимит сессии; `0` = без лимита |
| `idle_timeout_secs` | `300` | Разрыв молчащих сессий (секунды) |
| `allow_peer_routing` | `false` | Маршрутизация пакетов между VPN-клиентами |
| `network_config.server_vpn_ip` | `10.0.0.1` | TUN-IP сервера |
| `network_config.prefix_len` | `24` | Префикс VPN-подсети |
| `network_config.mtu` | `1280` | Внутренний MTU, отправляемый клиентам в `ServerHello` |
| `network_config.keepalive_secs` | `8` | Интервал keepalive |
| `network_config.ipv6_enabled` | `false` | Включить IPv6 NAT66 |
| `network_config.ipv6_prefix` | `fd10:cafe::/48` | ULA /48 префикс для клиентских IPv6-адресов |
| `pool.peers` | `[]` | Адреса узлов пула для синхронизации БД |
| `pool.sync_key` | `""` | Общий 32-байтный ключ BLAKE3 (base64). Генерация: `openssl rand -base64 32` |
| `pool.node_id` | не задан | Обязательный уникальный ID узла при настроенном `pool`; для одиночного сервера задайте `"pool": null` |
| `pool.transport` | `"masked"` | Пустое значение или `"masked"`: защищенные сессии пула. `"legacy"` отклоняется |

### Опциональные возможности (Cargo features)

| Feature | Что включает |
|---------|-------------|
| `neural` | GBDT для внешнего трафика. Neural Resonance собирается всегда и управляется `neural_enabled` |
| `management-api` | HTTP API на Unix-сокете `/run/aivpn/api.sock` |
| `metrics` | Экспортёр Prometheus, а также живые метрики времени выполнения (активные сессии, полоса пропускания, ротации маски/ключа, обнаруженные DPI-атаки, задержка обработки пакетов) через SSE `/web/events` для [живых графиков веб-панели](#веб-панель-управления) |
| `passive-distribution` | Каналы распространения bootstrap-дескрипторов |
| `bootstrap-publish` | Авто-публикация ротированных bootstrap-дескрипторов в S3/GitHub/Telegram (см. [Распространение bootstrap-дескрипторов](#распространение-bootstrap-дескрипторов)) |

```bash
cargo build --release --bin aivpn-server --features "management-api,metrics,neural"
```

---

### Обучение эталонных моделей

Сервер использует обученные веса из `assets/neural/models.json`, если совпадают ID маски и хеш ее сигнатуры. Параметр `neural.trained_models_file` выбирает другую проверяемую библиотеку. Для неизвестных сигнатур сохраняется проекция с живой калибровкой. Текущие эталоны описывают семейства WebRTC и QUIC, но не подтверждают отдельные сервисы или устойчивость к DPI.

Подготовка признаков из classic PCAP с RAW IP, обучение и проверка зафиксированной модели:

```bash
cargo run --release -p aivpn-server --example neural_dataset -- mask.json reference.pcap 40 > dataset.json
cargo run --release -p aivpn-server --example neural_train -- dataset.json model.json evaluation.json
cargo run --release -p aivpn-server --example neural_evaluate -- dataset.json model.json
```

`40` явно задает надбавку к размеру внутреннего IP-пакета для наблюдения сервером, как при подготовке встроенных эталонов. Размеры и время берутся из записи, энтропия шифрованной части моделируется равномерными байтами той же длины. Экспортер не публикует содержимое пакетов и адреса. Он разделяет train, validation и test по времени, сбрасывает статистику между частями и оставляет на каждой границе пропуск 256 пакетов. Каждая часть должна вмещать серверную выборку с шагом 16 и хотя бы 32 образца в окне. Формат библиотеки: `schema_version: 1`, `feature_version: 1`, `models: [{"mask_id": "...", "model": <model.json>, "evaluation": <evaluation.json>}]`. Хеш сигнатуры и размер скрытого слоя должны совпадать у модели и отчета. Отчет содержит хеш весов, хеш всех трех частей набора и параметры Adam; библиотека проверяет его связь с конкретными весами. Поврежденная библиотека вызывает ошибку загрузки вместо незаметной подмены запрошенных моделей.

Пороги прогрева сохраняются из конфигурации. После 500 проверок MSE маски включаются адаптивные пороги по живой статистике. Новое обучение не снижает их автоматически. Агрегированные отложенные окна в `assets/neural/heldout.json` позволяют проверять встроенные веса без приватных записей.

## Сборка из исходников

Требования: Rust 1.97+, `cargo`, `make`.

```bash
git clone https://github.com/infosave2007/aivpn
cd aivpn
make help          # показать все доступные цели
```

### Серверные сборки (Linux)

```bash
make server        # x86_64 → releases/aivpn-server-linux-x86_64
make server-arm64  # ARM64  → releases/aivpn-server-linux-arm64
make server-docker # через Docker (минимальные зависимости на хосте)
```

### Клиентские сборки

```bash
make client        # Linux x86_64
```

### Статические musl-сборки (для роутеров)

```bash
make server-musl-armv7    # ARMv7
make server-musl-mipsel   # MIPSel
make server-musl-aarch64  # AArch64
```

### Платформенные сборки

```bash
make windows              # Windows GUI + zip (кросс-компиляция с Linux)
make windows-docker       # Windows GUI через Docker (без mingw-w64)
make ios [TEAM_ID=XX]     # iOS IPA (только macOS + Xcode 15+)
make macos                # macOS .app + .pkg + .dmg (только macOS)
make linux                 # Linux GUI бинарник (без доп. инструментов)
make linux-appimage        # Linux GUI как AppImage (требует appimagetool)
```

### Деплой

```bash
make deploy               # VPS: скачать бинарник + запустить docker compose
make server-deploy HOST=vps.example.com  # SSH: загрузить локальный бинарник на VPS
```

### Тесты и разработка

```bash
make test           # cargo test --workspace
make clippy         # cargo clippy
make check          # cargo check (быстро)
make test-docker    # интеграционный тест: сервер + клиент в Docker
```

### Android

```bash
export ANDROID_SDK_ROOT=/opt/android-sdk
export ANDROID_NDK_ROOT=/opt/android-ndk
echo "sdk.dir=$ANDROID_SDK_ROOT" > platforms/android/local.properties

make android
```

Подписанная сборка: создать `platforms/android/keystore.properties` перед запуском скрипта.

### Установка из crates.io

```bash
cargo install aivpn-client
cargo install aivpn-server
```

---

## Расширенные возможности

### Привязка устройства (JIT-зачисление)

Ключ подключения может быть одноразовым: первое подключившееся устройство привязывает свой статический X25519-ключ, последующие подключения с другого устройства отклоняются.

```bash
# Создать слот зачисления
aivpn-server --add-client-one-time "Alice-Phone" \
    --key-file /etc/aivpn/server.key \
    --clients-db /etc/aivpn/clients.json \
    --server-ip IP:PORT

# Сбросить привязку (повторное зачисление)
aivpn-server --reset-device "Alice-Phone" \
    --clients-db /etc/aivpn/clients.json
```

При создании клиента через `--add-client` или `--add-client-one-time` можно указать роль `--role viewer` или `--role admin`. Для этого сразу передайте публичный ключ устройства через `--device-pubkey`. Без него создавайте обычного пользователя и назначайте роль в веб-панели после привязки устройства. Повторное добавление клиента с тем же именем не меняет его роль.

В туннеле `viewer` может просматривать список клиентов, состояние сервера, пул и журнал. Выдавать ключи подключения и изменять настройки может только `admin`. Назначение ролей доступно через локальный API и веб-панель. Сброс привязки возвращает клиенту роль `user`.

Хранение ключа устройства:

| Платформа | Путь |
|-----------|------|
| Linux / macOS | `~/.config/aivpn/device.key` (режим 600, автогенерация) |
| Windows | `%APPDATA%\aivpn\device.key` |
| Android | Android Keystore через `EncryptedSharedPreferences` |
| iOS | Keychain, `kSecAttrAccessibleAfterFirstUnlock` |

### Оценка качества соединения и адаптивный режим

AIVPN вычисляет **оценку качества сети 0-100** из RTT, джиттера и потерь с весами 40:20:30, нормированными до 100. Соответствие модели показывается отдельно: защищенное измерение содержит маску, модель, окно выборки, направление и пороги. Оно описывает выборку исходящих пакетов после снятия внешней оболочки и не доказывает неотличимость туннеля для DPI. Отсутствующее или устаревшее измерение означает неизвестный результат. Срок актуальности - 30 секунд, минимум - 32 образца. Адаптивный уровень выбирает keepalive; FEC начинает с настройки ниже, затем следует свежим отчетам приемника.

Совместимые версии подтверждают смену маски по поколению и хешу профиля с повторами потерянных сообщений. Неподтвержденная смена не фиксируется по таймеру. Со старыми сторонами сохраняется прежний обмен. После серии неудачных handshake авторежим сначала пробует другое семейство внешнего протокола, затем остальные пресеты; явное предпочтение маски сохраняется.

| Оценка | Уровень | Keepalive | Начальная / прежняя FEC |
|--------|---------|-----------|-----------|
| 80–100 | Выкл. | 8 с | выключено |
| 50–79 | Лёгкий | 6 с | 1/16 |
| 20–49 | Агрессивный | 4 с | 1/8 |
| 0–19 | Спутниковый | 15 с | 1/4 |

```bash
aivpn-client -k "aivpn://..." --adaptive
```

### Прямая коррекция ошибок (FEC)

Каждые N исходных IP-пакетов клиента дополняются одним пакетом XOR для восстановления одной потери в группе. Приемник на сервере оценивает пропуски счетчиков в отдельном окне 4096 и передает отчет после установки PFS. Статистика появляется после диапазона не менее 32 счетчиков. Отчет управляет FEC исходящего направления клиента; его собственные RTT и джиттер продолжают выбирать keepalive.

| Потери по свежему отчету приемника | FEC |
|----------------------------------|-----|
| 0 | выключено |
| больше 0, меньше 1% | 1/16 |
| от 1% до менее 5% | 1/8 |
| от 5% | 1/4 |

Это оценка счетчиков, а не гарантия восстановления при любом распределении потерь. Отчет действует 30 секунд; более старый счетчик отчета не заменяет новый. Повторное подключение и полный PFS сбрасывают оценку. При старом сервере, неполном наблюдении kernel RX или истекшем отчете остается прежняя настройка по адаптивному уровню. Сервер ограничивает обработку и отправку отчетов одной операцией в секунду на сессию. Отчеты для межсерверных сессий не отправляются в ответ на такой же отчет. Формат фрагментов сохраняет размер 900 байт: при активной FEC IP-пакет больше 900 байт требует нескольких защищенных кадров. Обратный FEC на серверной отправке не реализован.

### Синхронизация пула (multi-server)

```json
{
  "pool": {
    "node_id": "node1.example.com:443",
    "peers": ["node2.example.com:443"],
    "sync_key": "<base64-32-byte-key>"
  }
}
```

### Многоузловая цепочка (multi-hop)

Клиент подключается только к входному узлу; интернет видит IP выходного узла.

**Входной узел:**
```json
{ "pool": { "node_id": "entry.example.com:443", "sync_key": "<ключ>", "exit_node": "exit.example.com:443" } }
```
**Выходной узел:**
```json
{ "pool": { "node_id": "exit.example.com:443", "sync_key": "<тот же ключ>", "exit_node_enabled": true } }
```

### Восстановление резервной копии

Восстановление выполняется при остановленных процессах, использующих ту же БД, конфигурацию или каталог масок: `aivpn-server --import /path/backup.bin --config /path/server.json --clients-db /path/clients.json --mask-dir /path/masks`. HTTP допускает только проверку архива через `dry_run=true`.

Журнал рядом с файлами назначения позволяет завершить прерванный импорт до чтения данных сервером. До состояния prepared возвращается прежний набор файлов; начиная с prepared устанавливается новый. Промежуточные файлы создаются на каждой целевой файловой системе. После прерванного импорта не удаляйте журнал и промежуточные файлы вручную.

### Распространение bootstrap-дескрипторов

Подписанные (ed25519) bootstrap-дескрипторы позволяют совершенно новому клиенту — у которого ещё нет рабочего ключа `aivpn://` — найти рабочую конфигурацию маски через те же резервные каналы (CDN/GitHub/Telegram), которые клиентский `bootstrap_loader.rs` уже умеет опрашивать. Сервер собирает, подписывает и ротирует эти дескрипторы каждые 24 часа автоматически, рассылая свежие копии уже подключённым клиентам прямо в рамках активной сессии.

**Экспорт через CLI** — вывести или сохранить текущие подписанные дескрипторы предыдущей/текущей/следующей эпохи в формате JSON для ручной загрузки на любой хостинг:
```bash
aivpn-server --export-bootstrap-descriptor --key-file /etc/aivpn/server.key
aivpn-server --export-bootstrap-descriptor --key-file /etc/aivpn/server.key --bootstrap-output /path/to/bootstrap.json
```
Требуется настоящий `--key-file` — эфемерный (случайный) ключ сервера отклоняется, поскольку ни один клиент не станет доверять дескриптору, подписанному одноразовым ключом.

**Экспорт через management API** — тот же JSON-массив доступен по адресу `GET /api/v1/bootstrap/export` (фича `management-api`, та же модель аутентификации через Unix-сокет, что и у остальных эндпоинтов API). В любом прокси-слое веб-панели этот эндпоинт следует считать доступным только администратору — как и `/config`, `/backup/*`.

**Авто-публикация при ротации** — соберите сервер с `--features bootstrap-publish` и добавьте секцию `bootstrap_publish` в `server.json`, чтобы автоматически публиковать свежеротированные дескрипторы при каждом реальном продвижении 24-часовой эпохи:
```json
{
  "bootstrap_publish": {
    "enabled": true,
    "channels": [
      { "type": "s3", "endpoint": "https://s3.us-east-1.amazonaws.com", "region": "us-east-1", "bucket": "my-aivpn-bootstrap", "key": "bootstrap.json", "access_key": "...", "secret_key": "..." },
      { "type": "github", "repo": "owner/repo", "asset_name": "bootstrap-descriptors.json", "tag_name": "bootstrap", "token": "..." },
      { "type": "telegram", "bot_token": "...", "chat_id": "..." }
    ]
  }
}
```

- **S3** — любой S3-совместимый провайдер (AWS S3, Cloudflare R2, MinIO), адресация в path-style (`{endpoint}/{bucket}/{key}`), подпись AWS SigV4.
- **GitHub** — публикуется как release-ассет под фиксированным `tag_name` (обновляется при каждой ротации, поскольку клиенты всегда запрашивают `/releases/latest`). Используйте fine-grained personal access token с доступом только к этому одному репозиторию.
- **Telegram** — отправляется как документ через бота (`sendDocument`). Ограничьте бота одним чатом/каналом.

Каждый канал независим (сбой одного не блокирует остальные) и повторяет попытку 3 раза с задержкой (5с / 30с / 120с) перед тем как залогировать ошибку. Без фичи `bootstrap-publish` значение `enabled: true` просто логирует предупреждение и ничего не делает — сама секция конфига при этом всегда остаётся валидным JSON, поэтому конфиги переносимы между сборками.

**Замечание по безопасности:** если приватный ключ сервера скомпрометирован, атакующий и так может подделать валидные bootstrap-дескрипторы (ключ подписи детерминированно выводится из него). Учётные данные авто-публикации не добавляют этой возможности подделки, но позволяют скомпрометированному серверу протолкнуть поддельный дескриптор через реальные, доверенные каналы распространения оператора — то есть достичь не только уже подключённых, но и совершенно новых пользователей. Относитесь к этим данным в `server.json` с той же осторожностью, что и к любому другому секрету (права `0600`, доступ только пользователю, от которого запущен `aivpn-server`).

### Split по приложениям в Linux и Windows

В Linux выбранный `aivpn-client` или `aivpn-linux`, а в Windows `aivpn.exe` содержит обычный клиент, управление split и служебные режимы. Отдельные программы службы и worker не требуются. Процессы и права разделены: GUI работает от пользователя, сетевой помощник получает только сетевые операции, служба запускает ограниченные worker. Сервер и формат VPN-протокола остаются общими. На роутерах сохраняется split по сетям.

Публичная Cargo feature `app-routing` выключена по умолчанию; стандартные `make client`, `make linux`, `make linux-appimage` и `make windows` включают ее явно. Без этой feature обычный VPN работает, но управление split по приложениям недоступно. Такая сборка отказывается заменять установленный комплект с действующей службой. `--capabilities` показывает состав сборки, а готовность системного backend проверяется отдельно. libbpf встроена статически; устанавливать отдельный runtime-пакет libbpf для запуска клиента не нужно. Системные libelf и zlib требуются по-прежнему. Уведомление о лицензии находится в `licenses/libbpf-BSD-2-Clause`.

В Linux `aivpn-client setup install` или `aivpn-linux setup install` устанавливает выбранный образ в `/usr/libexec/aivpn/aivpn` и точную политику Polkit. GUI предлагает эту установку при необходимости. На GUI не назначается `CAP_NET_ADMIN`: ограниченный процесс того же образа создает TUN и передает дескриптор через проверенный локальный канал. Для split по приложениям выполните `aivpn-client app-routing install` или `aivpn-linux app-routing install`; команда запрашивает права и устанавливает systemd units из встроенных ресурсов. Нужны eBPF/BTF и системные компоненты маршрутизации. После первой установки службы перезагрузите компьютер, чтобы наследование правил учитывало историю процессов с начала сеанса.

В Windows установщик и переносимый EXE используют встроенную команду `aivpn.exe setup install`. Wintun извлекается из EXE автоматически. GUI сохраняет права пользователя; при обычном TUN-подключении UAC повышает отдельный процесс того же образа с закрытым каналом профиля и статуса. Для `aivpn.exe app-routing install` нужен включенный в EXE или уже установленный проверенный подписанный WFP-драйвер. При сборке задайте `AIVPN_WINTUN_DLL`, а для комплекта драйвера также пару `AIVPN_ROUTING_DRIVER` и `AIVPN_ROUTING_ALTITUDE`. Комплект без драйвера не включает split по приложениям автоматически.

Команды общего образа: `cli ...` для обычного CLI, `app-routing ...` для split по приложениям, `setup install|uninstall` для базовой установки. Удаление split - `app-routing uninstall`; общий образ остается доступен для обычного VPN. Обновление установленной службы сохраняет ее политики, профили и общий DNS; измененные незарегистрированные файлы установщик не удаляет.

В GUI используйте редактор правил приложений и выберите нужный VPN-профиль. Можно направлять выбранные приложения через VPN, оставлять исключения в системной сети или блокировать их. Правило может дополнительно ограничивать адрес назначения. При недоступном VPN действие VPN блокирует трафик, а не переключает его в физическую сеть. Правила другого пользователя не меняются. Уже открытые соединения не переносятся; браузеру с общим работающим экземпляром может потребоваться перезапуск или отдельный экземпляр.

Служба классифицирует собственные сетевые соединения процесса, включая TCP, UDP и прямые ICMP-сокеты. У общих системных посредников свой сетевой контекст: Windows ICMP API отправляет запросы от `System`, поэтому обычный `ping.exe` следует политике системного процесса. Для проверки маршрута приложения используйте его собственное TCP/UDP-соединение.

DNS общий для всей системы и проходит через выбранный VPN-профиль, в том числе для приложений с системным маршрутом. При разрыве этого VPN разрешение имен может перестать работать во всех приложениях. mDNS и LLMNR в физической сети блокируются, поэтому локальные имена могут быть недоступны. Собственный DoH приложения остается его сетевым трафиком и подчиняется правилу приложения. Противоречащие общие DNS-профили не объединяются молча.

Split включается отдельным переключателем и не зависит от наличия сохраненных списков. В редакторе приложений измените **Split по приложениям** и нажмите **Применить**; команды CLI - `aivpn-client app-routing split off` и `aivpn-client app-routing split on`. При выключении новые соединения этого пользователя идут через VPN-профиль общего DNS. Правила и исключения сохраняются для повторного включения; уже открытые соединения автоматически не переносятся.

Для сетевого split используйте переключатель GUI, `aivpn-client --split-enabled=false` (`true` для включения) или `"split_enabled": false` в JSON конфигурации клиента. При TUN-подключении выключение включает полный туннель; сохраненные списки включений и исключений для этого подключения не применяются. Переключатели мобильных клиентов и macOS также сохраняют списки; изменяйте их при отключенном VPN и подключайтесь повторно. Отсутствующее поле в старой конфигурации сохраняет прежнее поведение. Эта настройка клиента не редактирует отдельно заданные правила маршрутизации RouterOS.

CLI работает через ту же службу:

```bash
aivpn-client app-routing status
aivpn-client app-routing register personal
aivpn-client app-routing profiles
aivpn-client app-routing dns set PROFILE_ID --acknowledge-outage
aivpn-client app-routing start PROFILE_ID --connection-file connection.json
aivpn-client app-routing check policy.json
aivpn-client app-routing apply policy.json
aivpn-client app-routing run /usr/bin/firefox --new-instance
```

`PROFILE_ID` берется из ответа регистрации. `connection.json` содержит декодированный JSON ключа `aivpn://...` с полями подключения (`s`, `k`, `p`, `sk`, `n`) и хранится с правами `0600`. `policy.json` - документ правил текущего пользователя; GUI применяет правила через собственный редактор. При изменении существующей политики передайте `--expected-generation` с поколением из `aivpn-client app-routing get`. Команда `stop PROFILE_ID` останавливает VPN, сохраняя защиту правил. Для возврата системного DNS служит `dns clear`, для удаления политики - `remove --generation N`. Удаление всей службы предварительно снимает правила всех пользователей и требует прав администратора.

Пример `policy.json` для Linux. Укажите свой UID, путь к приложению и `PROFILE_ID`. Для обратного шаблона задайте `default_action` как `{"route":"vpn","profile":"PROFILE_ID"}`, а нужным исключениям - `{"route":"system"}`.

```json
{
  "version": 1,
  "id": "desktop-app-routing",
  "generation": 1,
  "platform": "linux",
  "owner": {
    "kind": "linux_user",
    "uid": 1000
  },
  "default_action": {
    "route": "system"
  },
  "dns": {
    "kind": "shared_vpn",
    "profile": "PROFILE_ID",
    "acknowledge_outage": true
  },
  "rules": [
    {
      "id": "browser",
      "application": {
        "kind": "executable",
        "path": "/usr/bin/firefox"
      },
      "destination": null,
      "inherit_children": true,
      "action": {
        "route": "vpn",
        "profile": "PROFILE_ID"
      }
    }
  ]
}
```

### Локальный DNS-прокси

```bash
aivpn-client -k "aivpn://..." --dns-proxy 127.0.0.1:5300 --dns-upstream 1.1.1.1:53
```

### Запись трафика — создание собственных масок

```bash
aivpn-client record start --service myapp
# ... работать с приложением 60+ секунд ...
aivpn-client record stop
```

Сервер анализирует гистограммы размеров пакетов и IAT, генерирует `MaskProfile`, валидирует через самотестирование и распространяет на активные сессии.

### Полиморфные маски

Каждая сессия может использовать уникально искажённый лично для неё вариант базовой маски, чтобы наблюдатель, сравнивающий трафик разных пользователей и сессий, не мог отфингерпринтить один статический профиль маски. Сервер детерминированно выводит вариант из ключевого материала самой сессии и отправляет его клиенту через существующий канал `MaskUpdate` — клиент лишь применяет его, новой криптографии на стороне клиента не требуется. Искажение ограничено для каждой маски (масштаб джиттера IAT, сдвиг паддинга, байты зазора заголовка, масштаб времени пребывания FSM), так что трафик по-прежнему правдоподобно соответствует имитируемому протоколу; граф состояний FSM, имитируемый протокол и длина эфемерного ключа никогда не изменяются. Начальное рукопожатие всегда использует резервную bootstrap-маску (а не именованный пресет), поэтому его нельзя отфингерпринтить до отправки варианта для конкретной сессии.

```bash
aivpn-client -k "aivpn://..." --polymorphic-base webrtc_yandex_telemost_v1
```

Соответствующий чекбокс «Polymorphic» доступен в GUI на Linux, Windows, macOS, iOS и Android рядом с выбором маски.

Профили масок могут опционально задавать `perturbation_bounds`, ограничивая, насколько далеко полиморфный вариант может отклониться от базового профиля:

```json
{
  "mask_id": "webrtc_yandex_telemost_v1",
  "perturbation_bounds": {
    "iat_jitter_scale": 0.15,
    "padding_shift_bytes": 8,
    "header_gap_bytes": 4,
    "fsm_dwell_scale": 0.2
  }
}
```

### Краудсорсинговая обратная связь по маскам (опционально)

Клиенты могут по желанию (по умолчанию выключено) делиться тем, какие маски у них сработали, и получать от сервера подсказки о масках, хорошо работающих в их регионе. Отчёты агрегируются по грубому, задаваемому пользователем двухбуквенному коду страны ISO-3166 — более точное местоположение никогда не покидает клиент. Сервер агрегирует отчёт по маске/региону только после того, как накопится минимум K=20 уникальных источников (отслеживается через HyperLogLog-скетч, не хранящий идентичность источников), сворачивая малочисленные страны до уровня континента, как только соседние страны того же континента преодолевают порог k-анонимности; память для агрегатов ограничена жёстким лимитом с вытеснением и периодической зачисткой. Лимит «голосов» на одного источника дополнительно ограничивает, насколько сильно один источник может исказить рейтинг региона.

Десктопные клиенты фиксируют как *успешные, так и неудачные* применения масок: неудачные попытки подключения до хендшейка накапливаются пакетом, привязываются к использовавшейся маске, сохраняются на диске между перезапусками в `~/.config/aivpn/mask_feedback.json` и передаются агрегированно при следующем успешном подключении. Когда включён `--receive-mask-hints`, клиент мягко смещает выбор начальной маски в сторону маски с наивысшей оценкой, полученной для его региона — это никогда не переопределяет явные `--preferred-mask`/`--polymorphic-base` и никогда не применяется, если начальная маска обязана оставаться подписанным bootstrap-дескриптором (например, в сборках `--no-fallback`/production-secure), так что безопасность bootstrap-механизма не ослабляется. `--share-mask-feedback` и `--receive-mask-hints` — полностью независимые переключатели: клиент может получать региональные подсказки, ни разу не поделившись собственной обратной связью.

Сервер передаёт опт-ин клиентам параметры частоты отчётности через управляющее сообщение `FeedbackConfig`, настраиваемое опциональным блоком `"feedback"` в `server.json`:

```json
{
  "feedback": {
    "report_failure_threshold": 3,
    "report_interval_secs": 3600
  }
}
```

`report_failure_threshold` — минимальное число подряд идущих неудач на маске, после которого она помечается как неудачная; `report_interval_secs` — минимальный интервал между отправками обратной связи клиентом. Оба параметра опциональны и по умолчанию равны `3` и `3600` соответственно, если блок (или ключ) не задан.

```bash
aivpn-client -k "aivpn://..." --share-mask-feedback --receive-mask-hints --country-code DE
```

Оба переключателя и поле кода страны также доступны в настройках GUI на Linux, Windows, macOS, iOS и Android.

### Бенчмарк соединения

Тест использует уже подключенный локальный клиент. Задержка и потери проб измеряются по подтвержденным ответам внутри этой сессии. Если сервер поддерживает v2, отдача и загрузка передают проверяемые блоки по 1024 байта как обычные DATA через шифрование, формат маски, padding, FEC, QoS и настроенные очереди шейпинга. Результат показывает полезную скорость DATA для этой нагрузки, а не емкость физического канала или гарантированную скорость загрузки по TCP. Переподключение прерывает тест; время, память и объем данных ограничены.

Сервер генерирует не более 8 МиБ/с полезных данных для теста скачивания на сессию, с начальным запасом 2 МиБ. Перезапуск теста не восстанавливает запас. Сервер сообщает этот предел клиенту, который помечает близкий к нему результат как ограниченный. Обычный VPN-трафик этот бюджет не расходует.

В JSON есть `throughput_method` (`data` или `rpc_window_limited`) и `throughput_limited`. DATA-тест работает на QUIC-масках, у транспорта которых есть собственное управление потоком. На остальных масках и со старым сервером сохраняется RPC-тест v1 с явной пометкой ограничения: окно из 64 блоков по 768 байт не может превысить примерно 3,9 Мбит/с при RTT 100 мс. Если метод может ограничивать результат, клиент показывает предупреждение. Обновление только клиента не снимает ограничение теста на старом сервере.

```bash
aivpn-client bench -k "aivpn://..."
# P50: 12ms  P95: 28ms  Up: 47 Mbps  Down: 52 Mbps  Score: 94/100
aivpn-client bench -k "aivpn://..." --json
```

---

### Подпись и верификация масок (провенанс)

Маска задаёт, как формируется трафик и — что критично — *как разбираются пакеты*
(`tag_offset`, раскладка заголовка, `spoof_protocol`). Поэтому вредоносная или
повреждённая маска, дошедшая до сервера или клиента, — реальная поверхность
атаки. Маски aivpn несут ed25519-подпись по **всему** профилю; сервер может
подписывать раздаваемые маски операторским ключом, а сервер и клиент — проверять
эту подпись при загрузке.

Верификация имеет три режима (`mask_verify_mode`, или `--mask-verify-mode`, env
`AIVPN_MASK_VERIFY_MODE`):

| Режим | Поведение |
|-------|-----------|
| `off` | Проверка подписи отключена. |
| `warn` | **По умолчанию.** Проверить и залогировать предупреждение при неудаче, но всё равно загрузить маску — ничего не ломается, если корпус ещё не подписан. |
| `enforce` | Отклонять любую маску, чья подпись не проверяется операторским публичным ключом. Требует, чтобы весь корпус масок был предварительно подписан. |

Порядок действий оператора для включения `enforce`:

```bash
# 1. Сгенерировать операторский ключ подписи (выводит публичный ключ для раздачи).
aivpn-server --gen-mask-signing-key /etc/aivpn/mask-signing.key

# 2. Подписать весь корпус масок на месте (один раз; повторять после добавления масок).
aivpn-server --sign-mask-dir /var/lib/aivpn/masks --mask-signing-key /etc/aivpn/mask-signing.key

# 3. Сервер: указать ключ подписи (авто-подпись новых генерируемых масок) и enforce.
#    server.json:  "mask_signing_key": "/etc/aivpn/mask-signing.key", "mask_verify_mode": "enforce"

# 4. Клиенты: раздать им ПУБЛИЧНЫЙ ключ оператора и включить enforce.
#    client:  --mask-operator-pubkey <BASE64_PUBKEY> --mask-verify-mode enforce
```

Публичный ключ независимо проверяется и для downlink-профиля `reverse_profile`.
Поскольку `enforce` отклоняет неподписанные маски, раскатывайте его поэтапно —
оставайтесь на `warn`, пока каталог масок каждого сервера не подписан, а клиенты
не получили публичный ключ. Ключ подписи — секрет: храните `0600`, доступным на
чтение только оператору.

## Модель безопасности

| Свойство | Механизм |
|----------|---------|
| Шифрование | ChaCha20-Poly1305 AEAD |
| Обмен ключами | X25519 ECDH |
| Аутентификация сессии | PSK на клиента (опционально — привязка устройства) |
| Прямая секретность | X25519 рэтчет в полёте |
| Защита от повтора | Скользящее окно на 256 записей на сессию |
| Анонимность сессии | 8-байтовый BLAKE3-тег; идентификатор сессии не передаётся |
| Мимикрия трафика | FSM `MaskProfile`: инъекция заголовков, IAT-шейпинг |
| Целостность маски | Neural Resonance: прогрев 0,35 для предупреждения и 0,50 для ротации; затем калибровка |
| NAT | Сервер: nftables/iptables; клиент: `SO_REUSEPORT` |

Подробная модель угроз и анализ: [THREAT_MODEL.md](THREAT_MODEL.md).

---

## Структура проекта

```
aivpn/
├── crates/aivpn-common/src/
│   ├── crypto.rs          # X25519, ChaCha20-Poly1305, BLAKE3
│   ├── mask.rs            # Профили мимикрии (WebRTC, QUIC, DNS)
│   ├── protocol.rs        # Формат пакетов и управляющий протокол
│   └── fec.rs             # XOR Forward Error Correction
├── crates/aivpn-client/src/
│   ├── client.rs          # Ядро машины состояний
│   ├── tunnel.rs          # Кроссплатформенный TUN
│   ├── kill_switch.rs     # Kill-switch (nftables / pfctl / WFP)
│   └── mimicry.rs         # Движок шейпинга трафика
├── crates/aivpn-server/src/
│   ├── gateway.rs         # UDP-шлюз, диспетчер сессий
│   ├── neural.rs          # Модуль Neural Resonance
│   ├── nat.rs             # NAT (IPv4 + IPv6 NAT66)
│   ├── client_db.rs       # База клиентов
│   └── pool_sync.rs       # Внутрипротокольная синхронизация пула
├── platforms/android/         # Android Kotlin-приложение
├── platforms/ios/             # iOS SwiftUI + NEPacketTunnelProvider
├── crates/aivpn-windows/      # Windows egui GUI
├── platforms/macos/           # macOS SwiftUI в строке меню
├── assets/masks/          # Встроенные профили мимикрии (JSON)
├── deploy/ci/             # Гейты CI, вызываемые из Makefile
├── deploy/docker/             # Dockerfiles и точка входа
├── Dockerfile
├── docker-compose.yml
└── THREAT_MODEL.md
```

---

## Лицензия

MIT — см. [LICENSE](LICENSE).
