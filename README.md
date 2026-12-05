# UnderMine Auth Mod

Мод авторизации для **NeoForge 1.21.1**. Сборка выполняется против **21.1.262**,
заявлена совместимость со всей линейкой **21.1.x** (21.1.1–21.1.267).
Работает на клиенте и на сервере:
проверяет bearer-токен от внешнего API авторизации, пускает авторизованных игроков в мир, а
неавторизованных держит в ограниченном режиме (limbo) до входа или регистрации.

- Адрес API по умолчанию (заглушка): `https://api.example.com` — укажите свой в конфиге.
- Внешний API модом не изменяется — используются только эндпоинты
  `/api/v1.0/login`, `/api/v1.0/register`, `/api/v1.0/validate-token`.
- Интеграция с лаунчером UnderMine: токен, адрес API и device id передаются в игру.
- Опциональный серверный репортинг игрового чата в UnderMine API (без RCON).

### Персональная настройка API

`https://api.example.com` — только пример. У каждого клиента и сервера должен быть свой
адрес API:

- клиент: `apiBaseUrl` в `config/authmod-client.toml`;
- сервер: `apiBaseUrl` в `config/authmod-server.toml`;
- лаунчер: `Api:BaseUrl` в `appsettings.json` или `API__BaseUrl` в `.env`;
- переменная `UNDERMINE_API_URL` (от лаунчера) имеет приоритет на клиенте.

Клиент и сервер должны указывать на один и тот же API.

---

## Содержание

1. [Возможности](#возможности)
2. [Как проходит авторизация](#как-проходит-авторизация)
3. [Команды `/log` и `/reg`](#команды-log-и-reg)
4. [Экран аккаунта в игре](#экран-аккаунта-в-игре)
5. [Режим limbo](#режим-limbo)
6. [Таймер авторизации](#таймер-авторизации)
7. [Конфиги](#конфиги)
8. [Интеграция с лаунчером](#интеграция-с-лаунчером)
9. [Файлы и данные](#файлы-и-данные)
10. [Сборка и тесты](#сборка-и-тесты)
11. [Безопасность](#безопасность)
12. [Ограничения и устранение неполадок](#ограничения-и-устранение-неполадок)
13. [Устройство проекта](#устройство-проекта)

---

## Возможности

- **Проверка токена до входа в мир** — в configuration-фазе, до спавна игрока.
- **Шифрованная передача токена** между клиентом и сервером: одноразовый ECDH X25519,
  HKDF-SHA256 и AES-256-GCM. Токен не идёт открытым текстом.
- **Проверка через API**: подпись, издатель, срок действия, бан, роль и `token_version`
  (смена пароля инвалидирует старые сессии).
- **Привязка токена к игроку**: ник из JWT должен совпадать с ником в игре.
- **Вход и регистрация без лаунчера** — команды `/log`, `/reg` и графический экран
  «Аккаунт UnderMine» на титульном экране и в меню паузы.
- **Пароль не попадает на игровой сервер**: команды и экран обращаются к API напрямую
  с клиента по HTTPS, а серверу отправляется только готовый токен (в зашифрованном виде).
- **Limbo для неавторизованных**: заморозка, слепота, защита инвентаря, блокировка
  чата/команд/урона и напоминания.
- **Таймер авторизации** с обратным отсчётом и отключением по истечении.
- **Адаптивная подсказка** `/log` или `/reg` в зависимости от того, известен ли аккаунт.
- **Настраиваемый адрес API** в конфигах клиента/сервера и через переменную окружения.
- Локализация `en_us` / `ru_ru`; экран конфигурации в меню модов.

---

## Как проходит авторизация

1. Лаунчер логинится в API и получает JWT (живёт 30 дней).
2. Лаунчер передаёт токен в игру: через `${accessToken}` и переменную
   `UNDERMINE_AUTH_TOKEN`.
3. Мод ищет токен по порядку:
   1. системное свойство `authmod.token` (только разработка);
   2. переменная `UNDERMINE_AUTH_TOKEN`;
   3. аргументы игры `--accessToken`, `--authSession` (подстановка лаунчера);
   4. сохранённая сессия в `config/authmod-session.json` (после `/log` или экрана аккаунта);
   5. ванильная сессия Minecraft.
4. При подключении, в **configuration-фазе**, сервер отправляет одноразовый публичный
   ключ X25519 и nonce. Клиент шифрует токен и отвечает зашифрованным payload'ом.
5. Сервер расшифровывает токен, проверяет `exp`, привязку к игроку и валидирует токен
   через API.
6. Если токен валиден — игрок входит в мир. Если нет — либо отключается
   (`allowUnauthenticatedJoin = false`), либо попадает в limbo и авторизуется командами.
7. После `/log`/`/reg` клиент отправляет полученный токен по тому же шифрованному
   сессионному каналу; сервер проверяет его и снимает ограничения.

Валидные токены кэшируются на сервере на `validationCacheSeconds` (по умолчанию 300 с),
чтобы не обращаться к API на каждый вход.

---

## Команды `/log` и `/reg`

Обе команды — **клиентские**: они перехватываются до отправки на сервер, поэтому пароль
уходит только в API по HTTPS и не попадает в логи игрового сервера.

```text
/log <пароль>
/reg <пароль> <подтверждение пароля>
```

- `/log` принимает **весь остаток строки** как пароль: можно использовать `!`, `@`, `$`,
  пробелы и другие символы.
- `/reg` принимает два токена без пробелов; спецсимволы разрешены. Если пароль содержит
  пробелы, используйте экран аккаунта.
- Логин всегда равен нику игрока в игре (`GameProfile`), потому что сервер привязывает
  токен к нику.
- Пароль при регистрации: **8–72 байта** (как в API).
- После успеха токен сохраняется в `config/authmod-session.json` и отправляется текущему
  серверу (если он поддерживает мод и `sendTokenToServers = true`).
- Если сервер не поддерживает мод, токен всё равно сохраняется и будет использован при
  следующем входе на сервер с модом.
- Повторные попытки ограничены: клиентская пауза 1.5 с, серверная
  `authAttemptCooldownSeconds` (по умолчанию 3 с).

### Подтверждение через Telegram

Если API требует подтверждение аккаунта, после `/reg` или `/log` мод показывает ссылку
на Telegram-бота. Откройте её, получите 6-значный код и выполните:

```text
/verify <код>
```

Если ссылка истекла или код не пришёл, запросите новую ссылку:

```text
/resend
```

Токен сохраняется только после успешного `/verify` и сразу отправляется текущему серверу.

### Подсказка `/log` или `/reg`

API намеренно не сообщает, существует ли аккаунт (защита от перебора), поэтому мод
использует безопасные подсказки:

- клиент запоминает успешно использованные аккаунты в `config/authmod-accounts.json`
  и при входе сообщает серверу, известен ли аккаунт;
- **аккаунт известен** → напоминания говорят только про `/log`;
- **аккаунт неизвестен** → напоминания предлагают `/reg` и дополнительно подсказывают
  «уже есть аккаунт? `/log`»;
- если `/reg` вернул `USERNAME_TAKEN` → сообщение «аккаунт уже существует, используйте
  `/log`», и подсказка сразу переключается на `/log`;
- если `/log` вернул 401 → сообщение предлагает `/reg`, если аккаунта ещё нет.

На новом устройстве с существующим аккаунтом первая подсказка будет про `/reg`
(API не позволяет проверить существование), но `/log` указан рядом.

---

## Экран аккаунта в игре

Кнопка **«Аккаунт UnderMine»** добавляется на титульный экран и в меню паузы.

Экран позволяет:

- войти по логину и паролю;
- зарегистрироваться и подтвердить аккаунт через Telegram;
- открыть Telegram, скопировать команду для бота или запросить новую ссылку;
- выйти из аккаунта (удаляет сохранённую сессию);
- увидеть текущий адрес API и статус.

Вход на экране также отправляет токен текущему серверу, если он поддерживает authmod.
Если игра запущена лаунчером, токен лаунчера имеет приоритет над внутриигровой сессией:
ник и UUID уже привязаны к аккаунту лаунчера.

---

## Режим limbo

Игрок без валидного токена заходит на сервер (если `allowUnauthenticatedJoin = true`)
и находится в ограниченном режиме:

- **движение** — заморожен на точке входа (позиция возвращается каждый тик);
- **слепота** — эффект blindness постоянно обновляется;
- **инвентарь**:
  - нельзя выбрасывать предметы (выброшенный предмет возвращается в инвентарь);
  - нельзя подбирать предметы;
  - нельзя использовать предметы, атаковать, ломать/ставить блоки, открывать контейнеры;
- **чат и команды** — сообщения в чат и серверные команды блокируются;
- **урон** — не получает урон (нельзя убить в limbo);
- **напоминания** — в чат и над хотбаром раз в `reminderSeconds` секунд;
- **таймер** — обратный отсчёт до отключения (см. ниже).

Клиентские команды `/log`, `/reg`, `/verify` и `/resend` работают даже при заблокированном
чате, потому что обрабатываются локально.

На встроенном сервере (singleplayer/LAN-хост) ограничения по умолчанию **не применяются**
(`enforceOnIntegratedServer = false`), чтобы не ломать одиночную игру. На выделенном
сервере limbo включён по умолчанию.

---

## Таймер авторизации

```toml
# config/authmod-server.toml
authTimeoutSeconds = 120   # 0 — таймер выключен
```

- Таймер стартует при входе игрока в limbo.
- Каждую секунду в action bar показывается остаток:
  `Осталось: 42 с • Регистрация: /reg <пароль> <пароль>` (или `/log`, если аккаунт известен).
- Напоминания в чате также содержат остаток времени: `... Осталось: 42 с.`
- За 10 секунд текст становится красным.
- По истечении игрок отключается с сообщением:
  `UnderMine: вы не авторизовались за 120 с. Переподключитесь и введите /log ...`.
- При успешном `/log` или `/reg` таймер снимается.
- Диапазон: `0–3600`; `0` полностью отключает таймер и отсчёт.

---

## Конфиги

Файлы создаются автоматически:

- клиент: `config/authmod-client.toml`
- сервер: `config/authmod-server.toml` (на выделенном сервере; у встроенного сервера —
  в папке мира `serverconfig`)

Экран настроек: **«Моды» → UnderMine Auth → Config**.

### Клиент

```toml
apiBaseUrl = "https://api.example.com"
loginEndpoint = "/api/v1.0/login"
registerEndpoint = "/api/v1.0/register"
validateEndpoint = "/api/v1.0/validate-token"
httpTimeoutSeconds = 15
requireToken = true
kickOnExpiredToken = true
disconnectWhenInvalid = true
disconnectOnValidationError = false
notifyOnJoin = true
sendTokenToServers = true
```

| Параметр | По умолчанию | Описание |
|---|---|---|
| `apiBaseUrl` | `https://api.example.com` | Адрес API; переопределяется `UNDERMINE_API_URL` от лаунчера |
| `loginEndpoint` | `/api/v1.0/login` | Путь входа |
| `registerEndpoint` | `/api/v1.0/register` | Путь регистрации |
| `validateEndpoint` | `/api/v1.0/validate-token` | Путь проверки токена |
| `telegramConfirmEndpoint` | `/api/v1.0/auth/telegram/confirm` | Подтверждение кода из Telegram |
| `telegramResendEndpoint` | `/api/v1.0/auth/telegram/resend` | Перевыпуск ссылки Telegram |
| `httpTimeoutSeconds` | `15` | Таймаут запросов к API |
| `requireToken` | `true` | Кикать без токена **на серверах без мода** |
| `kickOnExpiredToken` | `true` | Кикать при истёкшем `exp` |
| `disconnectWhenInvalid` | `true` | Кикать, если API отклонил токен (сервер без мода) |
| `disconnectOnValidationError` | `false` | Кикать, если проверка недоступна |
| `notifyOnJoin` | `true` | Писать в чат статус токена при входе |
| `sendTokenToServers` | `true` | Участвовать в handshake и отправлять токен после `/log`, `/reg` или `/verify` |

### Сервер

```toml
enabled = true
allowUnauthenticatedJoin = true
enforceOnIntegratedServer = false
allowClientsWithoutMod = false
validateWithApi = true
bindTokenToPlayer = true
apiBaseUrl = "https://api.example.com"
validateEndpoint = "/api/v1.0/validate-token"
httpTimeoutSeconds = 10
validationCacheSeconds = 300
disconnectOnValidationError = false
reminderSeconds = 8
authTimeoutSeconds = 120
authAttemptCooldownSeconds = 3
chatReportEnabled = false
chatReportEndpoint = "/api/v1.0/server-chat"
chatReportServerId = 0
chatReportToken = ""
chatReportTimeoutSeconds = 5
```

| Параметр | По умолчанию | Описание |
|---|---|---|
| `enabled` | `true` | Включить handshake и limbo |
| `allowUnauthenticatedJoin` | `true` | Пускать без токена в limbo; `false` — отключать |
| `enforceOnIntegratedServer` | `false` | Ограничивать также singleplayer/LAN-хост |
| `allowClientsWithoutMod` | `false` | Пускать клиентов без мода (они не смогут авторизоваться) |
| `validateWithApi` | `true` | Проверять токены через API |
| `bindTokenToPlayer` | `true` | Требовать совпадения ника из токена с ником игрока |
| `apiBaseUrl` | `https://api.example.com` | Адрес API для проверки токенов (задайте свой) |
| `validateEndpoint` | `/api/v1.0/validate-token` | Путь проверки |
| `httpTimeoutSeconds` | `10` | Таймаут проверки |
| `validationCacheSeconds` | `300` | Кэш принятых токенов; `0` — без кэша |
| `disconnectOnValidationError` | `false` | Отключать, если API недоступен при входе |
| `reminderSeconds` | `8` | Период напоминаний |
| `authTimeoutSeconds` | `120` | Таймер авторизации; `0` — выключен |
| `authAttemptCooldownSeconds` | `3` | Пауза между попытками `/log` |
| `chatReportEnabled` | `false` | Отправлять чат авторизованных игроков в UnderMine API |
| `chatReportEndpoint` | `/api/v1.0/server-chat` | Путь chat ingest, добавляется к `apiBaseUrl` |
| `chatReportServerId` | `0` | `server_manifests.id` этого сервера в API (виден в админке) |
| `chatReportToken` | — | Общий `X-Internal-Token`; лучше задавать через `UNDERMINE_CHAT_TOKEN` |
| `chatReportTimeoutSeconds` | `5` | Таймаут HTTP-запроса chat ingest |

> Клиент и сервер должны использовать один и тот же API: клиент получает токен там, где
> логинится, а сервер проверяет его через свой `apiBaseUrl`.

### Репортинг чата

Серверный listener ловит `ServerChatEvent` после проверки limbo и отправляет только
сообщения авторизованных игроков (если `enabled = true`; при выключенной авторизации —
всех игроков). Сообщения уходят асинхронно в API:

```json
{ "serverId": 1, "playerUuid": "…", "playerName": "Steve",
  "message": "hello", "sentAt": 1796400000123 }
```

- HTTP-заголовок: `X-Internal-Token: <chatReportToken>`.
- Очередь ограничена 1024 сообщениями; при недоступном API старые сообщения
  отбрасываются, серверный тик не блокируется.
- В API должны быть включены `ServerChat__Enabled=true` и тот же
  `ServerChat__InternalToken`, иначе ingest вернёт `503`/`401`.
- Токен удобно сгенерировать командой `openssl rand -hex 32` (64 символа).
- `UNDERMINE_CHAT_TOKEN` и `UNDERMINE_CHAT_SERVER_ID` имеют приоритет над TOML — удобно
  для секретов в контейнере/Pterodactyl.
- Сообщения хранятся в `server_chat_messages` и видны в админке на вкладке **Chat**;
  срок хранения задаётся `ServerChat__RetentionDays`.

---

## Интеграция с лаунчером

Лаунчер (репозиторий `undermine-launcher`) уже передаёт в игру:

| Переменная | Назначение |
|---|---|
| `UNDERMINE_AUTH_TOKEN` | JWT, полученный при входе в лаунчере |
| `UNDERMINE_API_URL` | Адрес API из настроек лаунчера |
| `UNDERMINE_DEVICE_ID` | Хешированный id устройства для регистрации |

Дополнительно токен подставляется в стандартный аргумент `${accessToken}`.
Токен маскируется (`***`) в логе команды запуска.

Настройка API в лаунчере:

- `appsettings.json` → `Api:BaseUrl`
- или `.env` → `API__BaseUrl` (например, `https://api.example.com`)

Мод можно использовать и без лаунчера: тогда токен вводится командами `/log`/`/reg` или
через экран аккаунта; адрес API задаётся в `authmod-client.toml`.

---

## Файлы и данные

| Файл | Где | Что хранит |
|---|---|---|
| `authmod-client.toml` | `config/` | Клиентский конфиг |
| `authmod-server.toml` | `config/` или `saves/<мир>/serverconfig/` | Серверный конфиг |
| `authmod-session.json` | `config/` | Токен последнего успешного входа в этом инстансе (POSIX `600`) |
| `authmod-messages.json` | `config/` | Тексты уведомлений и цвета (см. раздел «Уведомления и цвета») |
| `authmod-accounts.json` | `%AppData%/UnderMine/` | Имена аккаунтов для подсказки `/log` vs `/reg` (общие для всех инстансов) |
| `device-id` | `%AppData%/UnderMine/` | Fallback id устройства, общий с лаунчером |

На Linux используется `~/.config/UnderMine/`, на macOS — `~/Library/Application Support/UnderMine/`.
Старый per-instance файл `config/authmod-device.json` больше не используется: device id
теперь общий для всей машины.

## Устройство и лимиты API

API по умолчанию разрешает **2 аккаунта на устройство** (`Registration__MaxAccountsPerDevice`)
и **4 аккаунта на IP/подсеть** (`Registration__MaxAccountsPerIp`). Раньше device id мода
хранился в `config` каждого инстанса, поэтому каждый новый Prism-инстанс получал новый id
и мог обойти лимит. Теперь id определяется так (в порядке приоритета):

1. `UNDERMINE_DEVICE_ID` от лаунчера;
2. OS machine id (Windows MachineGuid, Linux `/etc/machine-id`, macOS IOPlatformUUID),
   захешированный SHA-256 — **точно так же, как в лаунчере**;
3. общий fallback `%AppData%/UnderMine/device-id`.

Один компьютер → один device id, независимо от количества инстансов. При превышении
лимита API вернёт `429 DEVICE_LIMIT` или `429 IP_LIMIT`; мод покажет короткое сообщение,
а в лог запишет код, request id и замаскированный device id.

## Логи и диагностика

Логи пишутся в обычные `logs/latest.log` (INFO) и `logs/debug.log` (DEBUG). Все сообщения
мода начинаются с `[auth]`; пароли и токены **никогда** не логируются, device id
маскируется (`первые 8 символов…(длина)`).

Что искать:

```text
[auth] Client start: api=..., device=4f3a2c1d…(64) (OS machine id)
[auth] Known accounts on this device: 2
[auth] Registration attempt: login=player, device=4f3a2c1d…(64), endpoint=...
[auth] Registration failed: login=player, device=..., http=429, code=DEVICE_LIMIT,
       message=Account limit exceeded for this device (2)., requestId=...
[auth] Login OK: login=player, userId=3, http=200, requestId=...
[auth] Handshake: player=player, uuid=..., tokenPresent=true, knownAccount=true
[auth] Handshake token claims: player=player, name=player userId=3 role=user expires=...
[auth] Token validation: valid, http=200, requestId=..., durationMs=...
[auth] Authenticated (handshake): player=player, ...
[auth] Player entered limbo: player=player, uuid=..., timeout=120s
```

Если непонятно, почему аккаунт не создаётся: проверьте `device=` в строках
`Registration attempt` и `Registration failed` — он должен совпадать у всех инстансов.
Если в логе `DEVICE_LIMIT`, на этом устройстве уже достигнут лимит API (по умолчанию 2):
используйте `/log` для существующего аккаунта. Если `IP_LIMIT` — ограничение сети.

## Уведомления и цвета

Все информационные сообщения и цвета вынесены в
**`config/authmod-messages.json`**. Файл создаётся при первом запуске со всеми ключами
и пустыми значениями. Пустая строка означает «использовать встроенный локализованный
текст»; заполненная — свой текст.

```json
{
  "colors": {
    "info": "#FFFF55",
    "warning": "#FFAA00",
    "error": "#FF5555",
    "success": "#55FF55"
  },
  "client": {
    "noServer": "Сначала подключитесь к серверу.",
    "errorDeviceLimit": "Лимит аккаунтов на устройстве. Войдите: /log <пароль>.",
    "joinValidated": "Вы вошли как %s, токен до %s."
  },
  "server": {
    "loginReminder": "Вход: /log <пароль>",
    "registerReminder": "Регистрация: /reg <пароль> <пароль>",
    "countdownLogin": "Осталось: %s с • /log <пароль>",
    "countdownRegister": "Осталось: %s с • /reg <пароль> <пароль>",
    "timeout": "Время авторизации истекло (%s с)."
  }
}
```

- **Цвета**: `#RRGGBB` или названия Minecraft (`yellow`, `gold`, `red`, `green`,
  `aqua`, `white`, ...). Категории: `info`, `warning`, `error`, `success`;
  они применяются к соответствующим уведомлениям.
- **`client`** — сообщения команд `/log`/`/reg`, ошибки API, вход через экран аккаунта.
- **`server`** — сообщения limbo, напоминания, countdown, причины отказа, таймаут
  (их видит игрок; правятся на сервере).
- **`%s`** — подстановки. Для напоминаний/таймера это секунды, для входа/аккаунта —
  имя аккаунта, для ошибок — текст ошибки. Лишние `%s` безопасно игнорируются.
- Файл перечитывается автоматически при изменении — перезапуск не обязателен.
- Серверные сообщения цветные с точки зрения сервера; клиентский файл не влияет на
  сообщения, присланные сервером.


---

## Сборка и тесты

```bash
./gradlew build                         # build/libs/authmod-<version>.jar
./gradlew test                          # unit-тесты
./gradlew client -PauthmodToken="<jwt>" # dev-клиент с токеном
./gradlew client -PquickPlayServer=localhost:25565
./gradlew runServer
```

Покрыто тестами:

- декодирование JWT, включая claims в виде полных Microsoft XML-URI
  (`.../claims/name`, `.../claims/role`);
- шифрование ECDH + AES-GCM, сессионный ключ, защита от подмены;
- разбор ответов API (`200`, `401`, `403`, `409`, `429`, `0` — сеть);
- сборка URL и live-проверка логина/валидации (по желанию):

```bash
AUTHMOD_LIVE_API=https://api.example.com \
AUTHMOD_LIVE_LOGIN=user \
AUTHMOD_LIVE_PASSWORD=pass \
./gradlew test --tests '*AuthApiLiveTest'
```

`AUTHMOD_LIVE_API` обязателен — укажите адрес своего API.

> На Windows с не-ASCII символами в пути Gradle не запускает test-worker (проблема
> кодировки argfile). Запускайте тесты из ASCII-пути, например через junction:
>
> ```powershell
> cmd /c mklink /J C:\authmod-test "C:\Users\<user>\source\repos\authmod"
> cd C:\authmod-test
> gradlew.bat test
> ```

---

## CI и защита ветки `main`

В репозитории настроены GitHub Actions:

| Проверка | Что делает |
|---|---|
| `Build & unit tests` | `gradlew build`: компиляция, unit-тесты и проверка содержимого jar |
| `NeoForge 21.1.x compatibility` | Сборка и тесты против минимальной поддерживаемой версии NeoForge (21.1.1) |
| `Server smoke test` | Поднимает dev-сервер и проверяет, что мод загружается без ошибок |
| `Gradle wrapper validation` | Проверяет целостность `gradle-wrapper.jar` |
| `CodeQL analysis` | Анализ Java (`security-and-quality`); SARIF сохраняется в артефакт |
| `Secret scan` | gitleaks: токены, ключи и пароли в истории коммитов |
| `Dependency review` | Уязвимые зависимости в PR (опционально, требует GHAS для приватного репозитория) |

CodeQL-анализ и gitleaks работают без GitHub Advanced Security. Чтобы публиковать
результаты CodeQL в Security tab, включите code scanning и задайте переменную
`CODEQL_UPLOAD=true`; для `Dependency review` на приватном репозитории нужна
переменная `DEPENDENCY_REVIEW=true` и GHAS.

Как включить обязательные проверки, CODEOWNERS, secret scanning, Dependabot и
push protection — см. [`.github/BRANCH_PROTECTION.md`](.github/BRANCH_PROTECTION.md).

---

## Безопасность

- **Пароль** передаётся только с клиента в API по HTTPS. Игровой сервер его не получает
  и не может залогировать.
- **Токен** до сервера идёт в AES-256-GCM поверх ECDH X25519 с одноразовыми ключами.
  Пассивный перехват трафика не даёт токен.
- **Валидация** выполняется сервером через API: подпись, срок, бан, роль, `token_version`.
  Смена пароля инвалидирует старые токены (кроме окна серверного кэша).
- **Привязка к игроку**: токен другого аккаунта не подойдёт, даже если его украсть.
- Внутриигровая сессия хранится в файле; на POSIX выставляются права `600`, на Windows
  действуют ACL профиля пользователя.
- Команда `/log` может остаться в локальной истории ввода клиента; если это критично,
  используйте экран аккаунта.
- `sendTokenToServers = false` полностью запрещает отправку токена серверам.

### Ограничения

- В offline-mode у Minecraft нет аутентифицированной личности сервера, поэтому активный
  MITM теоретически возможен (такой сервер мог бы просто попросить пароль). Для критичных
  случаев используйте TLS-прокси или online-mode.
- API не раскрывает существование аккаунта, поэтому подсказка `/log`/`/reg` на новом
  устройстве может сначала предложить `/reg`; `/log` указан рядом.
- Кэш сервера (`validationCacheSeconds`, по умолчанию 5 минут) задерживает реакцию на
  отзыв токена через `token_version`.
- Лимиты API: вход/валидация ограничены по IP; клиентские `/log`/`/reg` идут с IP игрока,
  а серверная валидация — с IP сервера, поэтому кэш особенно полезен при массовых входах.
- API разрешает 2 аккаунта на устройство и 4 на IP/подсеть (значения по умолчанию).
  Device id теперь общий для машины, поэтому лимит нельзя обойти новым инстансом.

---

## Ограничения и устранение неполадок

| Симптом | Причина / решение |
|---|---|
| `UnderMine: no authorization token` | Игра запущена не через лаунчер. Войдите через `/log`/`/reg` или экран аккаунта |
| `Account limit reached for this device` | API уже видит 2 аккаунта на этом устройстве. Войдите существующим аккаунтом через `/log`; подробности — в `[auth] Registration failed` |
| `Too many registrations from this network` | Достигнут лимит API на IP/подсеть; попробуйте позже или с другой сети |
| `did not authenticate within N seconds` | Истёк `authTimeoutSeconds`; увеличьте значение или войдите быстрее |
| `token belongs to the account X, but the game is logged in as Y` | Ник в игре не совпадает с аккаунтом. Запускайте через лаунчер или задайте тот же ник |
| `the server rejected your token` | Токен истёк/отозван/забанен — войдите заново |
| `secure authorization handshake failed` | Перезапустите игру; убедитесь, что версии мода на клиенте и сервере совпадают |
| `this server requires the UnderMine Auth mod` | Установите мод на клиент (обычно через лаунчер) |
| Сервер без мода кикает без токена | Клиентский `requireToken = true`; отключите для таких серверов |
| Singleplayer заморожен/слепой | `enforceOnIntegratedServer = false` (по умолчанию) |
| API недоступен | Проверьте `apiBaseUrl`/`UNDERMINE_API_URL` и сеть; при желании включите `disconnectOnValidationError` |
| Клиенты без мода не заходят | `allowClientsWithoutMod = false`; такие клиенты не могут авторизоваться |
| `/reg`: «пароль не подходит» | Требования API: 8–72 байта; `/reg` не принимает пароли с пробелами |

---

## Устройство проекта

```text
src/main/java/ru/undermine/authmod/
├── AuthMod.java                 # общий вход, регистрация конфигов и сети
├── AuthModClient.java           # клиентские события, кнопка аккаунта, проверки
├── auth/
│   ├── AuthConfig.java          # клиентский конфиг
│   ├── AuthServerConfig.java    # серверный конфиг
│   ├── ApiEndpoints.java        # адрес/эндпоинты API, UNDERMINE_API_URL
│   ├── AuthApiClient.java       # /login и /register
│   ├── HttpJson.java            # асинхронный HTTP-клиент
│   ├── JwtDecoder.java          # разбор payload JWT (без проверки подписи)
│   ├── TokenValidator.java      # /validate-token и разбор ответов
│   ├── TokenInfo.java
│   ├── AuthGuard.java           # локальные проверки на клиенте
│   ├── LauncherTokenProvider.java # источники токена
│   ├── SessionStore.java        # сохранённая сессия
│   ├── GlobalStorage.java       # общий каталог, machine id, SHA-256
│   ├── DeviceIdProvider.java    # общий deviceID для регистрации
│   ├── AuthLog.java             # логи и маскирование
│   ├── MessageConfig.java       # authmod-messages.json: тексты и цвета
│   ├── ChatReportPayload.java   # JSON для chat ingest
│   └── HttpJson.java            # асинхронный HTTP-клиент (без логирования тел)
├── net/
│   ├── AuthCrypto.java          # X25519 + HKDF + AES-GCM
│   ├── AuthChallengePayload.java
│   ├── AuthTokenPayload.java
│   ├── AuthSessionPayload.java  # токен после /log//reg
│   ├── AuthAccountHintPayload.java
│   ├── AuthConfigurationTask.java
│   ├── AuthNetwork.java         # регистрация payload'ов и config task
│   ├── ClientAuth.java
│   └── ServerAuth.java          # проверка токена, сессионный ключ, limbo-переходы
├── server/
│   ├── AuthState.java           # состояние авторизации, таймеры, якоря
│   ├── AuthEnforcement.java     # слепота, заморозка, защита, напоминания
│   └── ServerChatReporter.java  # очередь и отправка чата в API
└── client/
    ├── AuthCommands.java        # клиентские /log и /reg
    ├── PasswordArgument.java
    ├── AccountHints.java
    └── gui/AuthScreen.java      # экран аккаунта
```

Сетевой протокол версионирован (`AuthCrypto.PROTOCOL_VERSION = 2`); при несовпадении
версий соединение отклоняется с сообщением о сбое рукопожатия.

---

## Проверено

- Регистрация, вход и `validate-token` на тестовом API (адрес задаётся в конфиге).
- Полный вход через лаунчер-токен и через сохранённую внутриигровую сессию.
- Limbo без токена: слепота, напоминания, таймер и отключение по истечении.
- `/reg` на существующем аккаунте → подсказка переключается на `/log`.
- `/log` с паролем, содержащим `!`, → успешная авторизация, слепота снимается.
- `gradlew build` и unit-тесты проходят; артефакт: `build/libs/authmod-1.0.0.jar`.
