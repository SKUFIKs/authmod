# UnderMine Auth Mod

Мод авторизации для **NeoForge 1.21.1**. Сборка выполняется против **21.1.262**;
в метаданных заявлен диапазон `[21.1.1,21.2.0)`, то есть вся линейка **21.1.x**.
Работает на клиенте и на сервере:
проверяет bearer-токен от внешнего API авторизации, пускает авторизованных игроков в мир, а
неавторизованных держит в ограниченном режиме (limbo) до входа или регистрации.

- Адрес API по умолчанию (заглушка): `https://api.example.com` — укажите свой в конфиге.
- Внешний API модом не изменяется. Используются `POST /api/v1.0/login`,
  `/api/v1.0/register`, `/api/v1.0/validate-token`, эндпоинты подтверждения Telegram
  и (опционально) `/api/v1.0/server-chat`.
- Интеграция с лаунчером UnderMine: токен, адрес API и device id передаются в игру.
- Опциональный серверный репортинг игрового чата в UnderMine API (без RCON).
- Четыре игровых чат-канала (`[G]`, `[L]`, `[C]`, `[A]`) с вкладками в экране чата
  и клиентской командой `/chat`.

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
3. [Команды входа и регистрации](#команды-входа-и-регистрации)
4. [Подтверждение через Telegram](#подтверждение-через-telegram)
5. [Экран аккаунта в игре](#экран-аккаунта-в-игре)
6. [Режим limbo](#режим-limbo)
7. [Таймер авторизации](#таймер-авторизации)
8. [Чат-каналы](#чат-каналы)
9. [Конфиги](#конфиги)
10. [Репортинг чата](#репортинг-чата)
11. [Интеграция с лаунчером](#интеграция-с-лаунчером)
12. [Файлы и данные](#файлы-и-данные)
13. [Устройство и лимиты API](#устройство-и-лимиты-api)
14. [Логи и диагностика](#логи-и-диагностика)
15. [Уведомления и цвета](#уведомления-и-цвета)
16. [Сборка и тесты](#сборка-и-тесты)
17. [CI и защита ветки `main`](#ci-и-защита-ветки-main)
18. [Безопасность](#безопасность)
19. [Ограничения и устранение неполадок](#ограничения-и-устранение-неполадок)
20. [Устройство проекта](#устройство-проекта)
21. [Состояние проверки](#состояние-проверки)

---

## Возможности

- **Проверка токена до входа в мир** — в configuration-фазе, до спавна игрока.
- **Шифрованная передача токена** между клиентом и сервером: одноразовый ECDH X25519,
  HKDF-SHA256 и AES-256-GCM. Токен не идёт открытым текстом.
- **Проверка через API**: подпись, издатель, срок действия, бан, роль и `token_version`
  (смена пароля инвалидирует старые сессии).
- **Привязка токена к игроку**: ник из JWT должен совпадать с ником в игре.
- **Вход и регистрация без лаунчера** — команды `/log` (`/login`), `/reg` (`/register`)
  и графический экран «Аккаунт UnderMine» на титульном экране и в меню паузы.
- **Подтверждение аккаунта через Telegram** — `/verify` и `/resend`, если этого требует API.
- **Пароль не попадает на игровой сервер**: команды и экран обращаются к API напрямую
  с клиента по HTTPS, а серверу отправляется только готовый токен (в зашифрованном виде).
- **Limbo для неавторизованных**: заморозка, слепота, защита инвентаря, блокировка
  чата/команд/урона и напоминания.
- **Таймер авторизации** с обратным отсчётом и отключением по истечении.
- **Адаптивная подсказка** `/log` или `/reg` в зависимости от того, известен ли аккаунт.
- **Чат-каналы**: глобальный, локальный (по радиусу), страна/команда и админ-канал
  для связи с операторами; история по каналам и вкладки в экране чата.
- **Настраиваемый адрес API** в конфигах клиента/сервера и через переменную окружения.
- **Редактируемые уведомления и цвета** в `config/authmod-messages.json`.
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
4. При подключении, в **configuration-фазе**, сервер отправляет подписанный Ed25519
   challenge: `serverId`, nonce, временный публичный ключ X25519 и свой публичный ключ.
   Клиент обменивает этот challenge через API на короткоживущий `server_proof`,
   привязанный к `serverId` и nonce, и отправляет серверу только зашифрованный proof.
   Пользовательский bearer-токен игровому серверу не передаётся.
5. Сервер расшифровывает proof, проверяет его через API, срок сессии и привязку к игроку.
6. Если токен валиден — игрок входит в мир. Если нет — либо отключается
   (`allowUnauthenticatedJoin = false`), либо попадает в limbo и авторизуется командами.
7. После `/log`/`/reg` сервер выдаёт новый challenge, клиент получает новый proof через
   API и отправляет его в зашифрованном виде; сервер проверяет proof и снимает ограничения.

Legacy-режим v2 с передачей bearer-токена серверу выключен на клиенте по умолчанию
(`allowLegacyBearerHandshake = false`). Для его включения нужны одновременно старый
сервер без `serverId` и явное разрешение в клиентском конфиге. Полный контракт v3 для
API/лаунчера: [`docs/SERVER_PROOF_PROTOCOL.md`](docs/SERVER_PROOF_PROTOCOL.md).

В v3 proof погашается API ровно один раз (по умолчанию TTL 60 с) и привязан к
`serverId` и nonce challenge. После успешного входа сессия игрока живёт до отключения;
отзыв активных proof-сессий выполняется средствами игрового сервера/плагинов. Legacy
bearer-токены кэшируются и периодически перепроверяются на сервере с интервалом
`validationCacheSeconds`.

На выделенном сервере (или при `enforceOnIntegratedServer = true`) limbo блокирует и
обычный глобальный чат. Каналы `[L]`, `[C]`, `[A]` требуют авторизации при `enabled = true`.

### Ответы API

- `validate-token` при отказе возвращает `401`/`403` и код: `TOKEN_REVOKED`,
  `ACCOUNT_BANNED`, `ROLE_CHANGED`, `USER_NOT_FOUND`. Сервер показывает причину и,
  если включено, отключает игрока.
- `register`/`login`: `409 USERNAME_TAKEN`, `429 DEVICE_LIMIT` / `IP_LIMIT` /
  `RATE_LIMITED`, `400 WEAK_PASSWORD` / `INVALID_DEVICE_ID`.
- В ошибках API есть `request_id`; мод пишет его в лог (`requestId=...`) и в сообщении
  пользователю не показывает, чтобы не раскрывать внутренние детали.
- После `/register` API может не вернуть токен, а потребовать Telegram-подтверждение;
  мод сохраняет токен только после `/verify`.

---

## Команды входа и регистрации

Все команды ниже — **клиентские**: они перехватываются до отправки на сервер, поэтому пароль
уходит только в API по HTTPS и не попадает в логи игрового сервера.

```text
/log <пароль>              (алиас: /login <пароль>)
/reg <пароль> <подтверждение>  (алиас: /register <пароль> <подтверждение>)
/verify <код>
/resend
```

- `/log` и `/login` полностью эквивалентны; `/reg` и `/register` — тоже.
- `/log` принимает **весь остаток строки** как пароль: можно использовать `!`, `@`, `$`,
  пробелы и другие символы.
- `/reg` принимает два токена без пробелов; спецсимволы разрешены. Если пароль содержит
  пробелы, используйте экран аккаунта.
- Логин всегда равен нику игрока в игре (`GameProfile`), потому что сервер привязывает
  токен к нику.
- Пароль при регистрации: **не короче 8 символов и не длиннее 72 байт** (как в API).
- После успеха токен сохраняется в `config/authmod-session.json`; текущему серверу
  отправляется только `server_proof` (если он поддерживает v3 и `sendTokenToServers = true`).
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

- клиент запоминает успешно использованные аккаунты в
  `%AppData%/UnderMine/authmod-accounts.json` (общий файл для всех инстансов)
  и при входе сообщает серверу, известен ли аккаунт;
- **аккаунт известен** → напоминания и кликабельная подсказка предлагают `/login`
  (он же `/log`);
- **аккаунт неизвестен** → напоминания предлагают `/register` (он же `/reg`), но `/log`
  можно ввести вручную в любой момент;
- если `/reg` вернул `USERNAME_TAKEN` → мод запоминает аккаунт и переключает подсказку
  на `/login`;
- ошибка входа не раскрывает, существует ли аккаунт: показывается общее сообщение
  «неверный логин или пароль».

На новом устройстве с существующим аккаунтом первая подсказка будет про `/reg`
(API не позволяет проверить существование), поэтому используйте `/log` вручную.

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

На встроенном сервере локальный хост одиночной/LAN-игры по умолчанию не ограничивается
(`enforceOnIntegratedServer = false`), чтобы не ломать одиночную игру. Удалённые
LAN-игроки ограничиваются всегда; `enforceOnIntegratedServer = true` включает limbo и для
локального хоста. На выделенном сервере limbo включён по умолчанию.

---

## Таймер авторизации

```toml
# config/authmod-server.toml
authTimeoutSeconds = 120   # 0 — таймер выключен
```

- Таймер стартует при входе игрока в limbo.
- Раз в секунду в action bar показывается остаток: `Выполните вход. Осталось времени: 42 сек.`
  (или `Выполните регистрацию...`, если аккаунт ещё не известен). Текст можно
  переопределить ключами `countdownLogin` / `countdownRegister` в `authmod-messages.json`.
- Напоминания в чате приходят раз в `reminderSeconds` и также содержат остаток:
  `... До отключения осталось: 42 сек.`
- За 10 секунд текст окрашивается цветом ошибки (`error`, по умолчанию `#FF5555`).
- По истечении игрок отключается с сообщением `timeout` (по умолчанию
  `Время на авторизацию истекло.`; текст и цвет настраиваются на сервере).
- При успешном `/log` или `/reg` таймер снимается.
- Диапазон: `0–3600`; `0` полностью отключает таймер и отсчёт.

---

## Чат-каналы

Мод добавляет четыре канала. Глобальный работает поверх ванильного чата (сервер добавляет
маркер `[G]`), остальные передаются отдельным payload'ом. История хранится на клиенте
отдельно для каждого канала (до 300 строк) и очищается при выходе с сервера.

| Канал | Маркер | Кто видит | Как отправить |
|---|---|---|---|
| Глобальный | `[G]` | все игроки | обычный чат или `/chat global`, затем сообщение |
| Локальный | `[L]` | игроки в радиусе `chatLocalRadius` (по умолчанию 100 блоков) | `/chat local`, затем сообщение |
| Страна | `[C]` | игроки той же scoreboard-команды | `/chat country`, затем сообщение |
| Админ | `[A]` | операторы (permission level 2); автор видит своё сообщение | `/chat admin`, затем сообщение |

- `/chat all` показывает общую ленту, `/chat` повторяет текущий канал.
- В экране чата (клавиша `T`) в нижней части появляются вкладки
  `Все / Глобальный / Локальный / Страна / Админ`; клик переключает канал, история
  прокручивается колесом мыши.
- Пока выбран не глобальный канал, обычный ввод отправляется в него. Команды с `/`
  по-прежнему уходят на сервер как команды. Вернуться в глобальный: `/chat global`.
- На серверах с `enabled = true` каналы `[L]`, `[C]`, `[A]` доступны только
  авторизованным игрокам; иначе сервер отвечает `authmod.chat.auth_required`.
- Если сервер не поддерживает мод, клиент покажет `authmod.chat.unsupported`.
- Канал «Страна» использует scoreboard-команду игрока: без команды сервер ответит
  `authmod.chat.no_country`.
- Админ-канал — канал поддержки: писать может любой игрок, читают только операторы.
  Ответ оператора доставляется операторам и последнему обратившемуся игроку. Если
  операторов нет, игрок увидит `authmod.chat.no_admins`.
- Служебные тексты каналов находятся в локализациях (`en_us`/`ru_ru`), а не в
  `authmod-messages.json`: это часть интерфейса чата, а не уведомления авторизации.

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
telegramConfirmEndpoint = "/api/v1.0/auth/telegram/confirm"
telegramResendEndpoint = "/api/v1.0/auth/telegram/resend"
serverAssertionEndpoint = "/api/v1.0/auth/server-assertion"
httpTimeoutSeconds = 15
requireToken = true
kickOnExpiredToken = true
disconnectWhenInvalid = true
disconnectOnValidationError = false
notifyOnJoin = true
sendTokenToServers = true
allowLegacyBearerHandshake = false
```

| Параметр | По умолчанию | Описание |
|---|---|---|
| `apiBaseUrl` | `https://api.example.com` | Адрес API; переопределяется `UNDERMINE_API_URL` от лаунчера |
| `loginEndpoint` | `/api/v1.0/login` | Путь входа |
| `registerEndpoint` | `/api/v1.0/register` | Путь регистрации |
| `validateEndpoint` | `/api/v1.0/validate-token` | Путь проверки токена |
| `telegramConfirmEndpoint` | `/api/v1.0/auth/telegram/confirm` | Подтверждение кода из Telegram |
| `telegramResendEndpoint` | `/api/v1.0/auth/telegram/resend` | Перевыпуск ссылки Telegram |
| `serverAssertionEndpoint` | `/api/v1.0/auth/server-assertion` | Обмен подписанного challenge на server proof |
| `httpTimeoutSeconds` | `15` | Таймаут запросов к API |
| `requireToken` | `true` | Кикать без токена **на серверах без мода** |
| `kickOnExpiredToken` | `true` | Кикать при истёкшем `exp` |
| `disconnectWhenInvalid` | `true` | Кикать, если API отклонил токен (сервер без мода) |
| `disconnectOnValidationError` | `false` | Кикать, если проверка недоступна |
| `notifyOnJoin` | `true` | Писать в чат статус токена при входе |
| `sendTokenToServers` | `true` | Отправлять server proof при handshake и после `/log`, `/reg` или `/verify` |
| `allowLegacyBearerHandshake` | `false` | Разрешить небезопасную передачу bearer-токена старым серверам v2 |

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
serverId = ""
serverKeyFile = "authmod-server-key.json"
autoRegisterServerKey = true
serverKeyRegistrationToken = ""
registerServerKeyEndpoint = "/api/v1.0/servers/{serverId}/auth-keys"
validateServerProofEndpoint = "/api/v1.0/auth/server-assertion/validate"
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
chatLocalRadius = 100
```

| Параметр | По умолчанию | Описание |
|---|---|---|
| `enabled` | `true` | Включить handshake и limbo |
| `allowUnauthenticatedJoin` | `true` | Пускать без токена в limbo; `false` — отключать |
| `enforceOnIntegratedServer` | `false` | Ограничивать также локального хоста LAN/одиночной игры (удалённые LAN-игроки ограничиваются всегда) |
| `allowClientsWithoutMod` | `false` | Пускать клиентов без мода (они не смогут авторизоваться) |
| `validateWithApi` | `true` | Проверять токены через API |
| `bindTokenToPlayer` | `true` | Требовать совпадения ника из токена с ником игрока |
| `apiBaseUrl` | `https://api.example.com` | Адрес API для проверки токенов (задайте свой) |
| `validateEndpoint` | `/api/v1.0/validate-token` | Путь проверки |
| `serverId` | пусто | Числовой `server_manifests.id`; задаёт proof-режим v3 (env `UNDERMINE_AUTH_SERVER_ID`) |
| `serverKeyFile` | `authmod-server-key.json` | Ed25519-ключ сервера в `config/` |
| `autoRegisterServerKey` | `true` | Автоматически отправлять публичный ключ в API при старте сервера |
| `serverKeyRegistrationToken` | — | Общий `X-Internal-Token` для регистрации ключа; env `UNDERMINE_SERVER_AUTH_TOKEN`; fallback на `chatReportToken` / `UNDERMINE_CHAT_TOKEN` |
| `registerServerKeyEndpoint` | `/api/v1.0/servers/{serverId}/auth-keys` | Шаблон эндпоинта автоматической регистрации ключа |
| `validateServerProofEndpoint` | `/api/v1.0/auth/server-assertion/validate` | Погашение server proof через API |
| `httpTimeoutSeconds` | `10` | Таймаут проверки |
| `validationCacheSeconds` | `300` | Кэш/интервал перепроверки legacy bearer-сессий; `0` — без кэша (срок сессии всё равно соблюдается) |
| `disconnectOnValidationError` | `false` | Отключать, если API недоступен при входе |
| `reminderSeconds` | `8` | Период напоминаний |
| `authTimeoutSeconds` | `120` | Таймер авторизации; `0` — выключен |
| `authAttemptCooldownSeconds` | `3` | Пауза между попытками `/log` и `/reg` |
| `chatReportEnabled` | `false` | Отправлять чат авторизованных игроков в UnderMine API |
| `chatReportEndpoint` | `/api/v1.0/server-chat` | Путь chat ingest, добавляется к `apiBaseUrl` |
| `chatReportServerId` | `0` | `server_manifests.id` этого сервера в API (виден в админке) |
| `chatReportToken` | — | Общий `X-Internal-Token`; лучше задавать через `UNDERMINE_CHAT_TOKEN` |
| `chatReportTimeoutSeconds` | `5` | Таймаут HTTP-запроса chat ingest |
| `chatLocalRadius` | `100` | Радиус локального чат-канала в блоках (`1–10000`) |

> Клиент и сервер должны использовать один и тот же API: клиент получает токен там, где
> логинится, а сервер проверяет его через свой `apiBaseUrl`.

---

## Репортинг чата

Серверный listener ловит `ServerChatEvent` после проверки limbo и отправляет только
сообщения авторизованных игроков (если `enabled = true`; при выключенной авторизации —
всех игроков). Сообщения уходят асинхронно в API:

```json
{ "serverId": 1, "playerUuid": "…", "playerName": "Steve",
  "message": "hello", "sentAt": 1796400000123 }
```

- Репортятся только сообщения глобального/ванильного чата. Каналы `[L]`, `[C]` и `[A]`
  идут отдельным payload'ом и в chat ingest не попадают.
- В API уходит исходный текст сообщения (до 1000 символов), без префикса `[G]`.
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
| `UNDERMINE_SERVER_ASSERTION_ENDPOINT` | Путь API для выпуска server proof |
| `UNDERMINE_SERVER_ID` | ID выбранного сервера для клиентской проверки challenge |
| `UNDERMINE_SERVER_PUBLIC_KEY` | Raw 32-byte Ed25519 public key выбранного сервера (base64url) |
| `UNDERMINE_SERVER_KEY_FINGERPRINT` | SHA-256 fingerprint выбранного сервера (64 hex) |
| `UNDERMINE_TRUSTED_SERVERS` | JSON-массив `{serverId, serverName, serverPublicKey, serverKeyFingerprint}` |

Клиентские переменные читаются при запуске; `UNDERMINE_API_URL` имеет приоритет над
`apiBaseUrl` в TOML. Для серверного репортинга чата используются отдельные переменные
`UNDERMINE_CHAT_TOKEN` и `UNDERMINE_CHAT_SERVER_ID` (см. раздел «Репортинг чата»).

`UNDERMINE_DEVICE_ID` должен содержать 16–128 символов из набора `[A-Za-z0-9._:-]`;
некорректное значение игнорируется с предупреждением в логе, и мод переходит к
machine id.

Лаунчер передаёт JWT только через `UNDERMINE_AUTH_TOKEN`; в legacy-плейсхолдеры
`${accessToken}` в аргументах подставляется безопасная заглушка `0`. Сам токен и
JWT-подобные аргументы маскируются (`***`) в логе запуска.

Для dedicated-сервера `serverId` задаётся в `authmod-server.toml` или через отдельную
переменную `UNDERMINE_AUTH_SERVER_ID` (она не конфликтует с клиентской
`UNDERMINE_SERVER_ID`, которую выставляет лаунчер).
При включённом `autoRegisterServerKey` сервер сам регистрирует публичный ключ в API
через `POST /api/v1.0/servers/{serverId}/auth-keys` с заголовком
`X-Internal-Token` (`UNDERMINE_SERVER_AUTH_TOKEN`, `serverKeyRegistrationToken` или
fallback `UNDERMINE_CHAT_TOKEN` / `chatReportToken`). Повторный запуск идемпотентен;
приватный ключ остаётся только в `authmod-server-key.json`.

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
| `authmod-server-key.json` | `config/` | Ed25519-ключ сервера для proof-режима v3 (POSIX `600`) |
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
3. общий fallback: случайный id из `%AppData%/UnderMine/device-id`, захешированный
   SHA-256 так же, как остальные варианты.

Один компьютер → один device id, независимо от количества инстансов. При превышении
лимита API вернёт `429 DEVICE_LIMIT` или `429 IP_LIMIT`; мод покажет короткое сообщение,
а в лог запишет код, request id и замаскированный device id.

## Логи и диагностика

Логи пишутся в обычные `logs/latest.log` (INFO) и `logs/debug.log` (DEBUG). Сообщения
авторизации начинаются с `[auth]`, серверный репортинг чата — с `[chat]`; пароли и токены
**никогда** не логируются, device id маскируется (`первые 8 символов…(длина)`).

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
[chat] Message reported: player=player, serverId=1
[chat] Reporting is disabled: set chatReportServerId and chatReportToken ...
```

Если непонятно, почему аккаунт не создаётся: проверьте `device=` в строках
`Registration attempt` и `Registration failed` — он должен совпадать у всех инстансов.
Если в логе `DEVICE_LIMIT`, на этом устройстве уже достигнут лимит API (по умолчанию 2):
используйте `/log` для существующего аккаунта. Если `IP_LIMIT` — ограничение сети.

## Уведомления и цвета

Все уведомления авторизации и их цвета вынесены в
**`config/authmod-messages.json`**. Файл создаётся при первом запуске со всеми ключами
и пустыми значениями. Пустая строка означает «использовать встроенный локализованный
текст»; заполненная — свой текст. Ниже — сокращённый пример; в реальном файле перечислены
все ключи.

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
- **`client`** — сообщения команд `/log`/`/reg`, ошибки API, подтверждение Telegram,
  статус токена при входе и экран аккаунта.
- **`server`** — сообщения limbo, напоминания, countdown, причины отказа, таймаут
  (их видит игрок; правятся на сервере).
- Служебные сообщения чат-каналов (`authmod.chat.*`) сюда не входят — они меняются
  через файлы локализации.
- **`%s`** — подстановки. Для напоминаний/таймера это секунды, для входа/аккаунта —
  имя аккаунта, для ошибок — текст ошибки. Лишние `%s` безопасно игнорируются.
- Файл перечитывается автоматически при изменении — перезапуск не обязателен.
- При ошибке JSON мод пишет `[auth] Invalid notification config` и использует встроенные
  тексты; игра не падает.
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

### Сборка по тегам

Workflow `Release` запускается на теги формата `vX.Y.Z` (например, `v1.2.3` или
`v1.2.3-rc1`):

```bash
git tag v1.0.0
git push origin v1.0.0
```

Он собирает `build/libs/authmod-<версия>.jar` с версией из тега, проверяет содержимое
jar, прикладывает `.sha256`, загружает artifact и создаёт GitHub Release с jar и
sha256-файлом.

Покрыто тестами (без обращения к сети):

- декодирование JWT, включая claims в виде полных Microsoft XML-URI
  (`.../claims/name`, `.../claims/role`);
- шифрование ECDH + AES-GCM, сессионный ключ, защита от подмены;
- разбор ответов API (`200`, `401`, `403`, `409`, `429`, `0` — сеть);
- стабильность device id и маскирование;
- ссылки и ответы Telegram-подтверждения;
- payload серверного репортинга чата;
- сборка URL API и переопределение через `UNDERMINE_API_URL`.

### Живая проверка (вручную)

Живые тесты **отключены по умолчанию** и не входят в CI. Они запускаются только при
наличии тестового аккаунта и всех переменных:

```bash
AUTHMOD_LIVE_API=https://api.example.com \
AUTHMOD_LIVE_LOGIN=user \
AUTHMOD_LIVE_PASSWORD=secret \
./gradlew test --tests '*AuthApiLiveTest'
```

`AUTHMOD_LIVE_API` и `AUTHMOD_LIVE_LOGIN` обязательны; без них тест пропускается.
Не используйте боевой аккаунт и не запускайте живой тест в автоматических проверках.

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

- **Пароль** передаётся только с клиента в API по HTTPS (HTTP разрешён только для
  loopback при локальной разработке); HTTP-редиректы не выполняются. Игровой сервер
  пароль не получает и не может залогировать.
- **Токен**: в v3 пользовательский bearer-токен отправляется только в API. Серверу идёт
  `server_proof`, привязанный к `serverId`, nonce и сроку действия, в AES-256-GCM поверх
  ECDH X25519 с одноразовыми ключами. Сервер не может переиспользовать proof как
  пользовательский токен или на другом сервере.
- **Валидация** выполняется сервером через API: подпись, срок, бан, роль, `token_version`.
  Proof погашается API ровно один раз; legacy bearer-сессии периодически перепроверяются.
- **Привязка к игроку**: в игре proof/token с другим ником не подойдёт. При
  `allowLegacyBearerHandshake = true` старый режим снова передаёт bearer-токен серверу —
  оставляйте его выключенным.
- **Секрет chat ingest** (`chatReportToken` / `UNDERMINE_CHAT_TOKEN`) — общий секрет
  сервера и API; храните его в переменной окружения, а не в репозитории. Значение
  не логируется.
- **Репортинг чата** отправляет в API UUID, ник и текст сообщений; включайте его
  осознанно и предупредите игроков.
- **Коды Telegram** и пароли не пишутся в логи; в `authmod-messages.json` не следует
  вставлять секреты — файл предназначен только для текстов и цветов.
- Внутриигровая сессия хранится в файле; на POSIX выставляются права `600`, на Windows
  действуют ACL профиля пользователя.
- Команда `/log` может остаться в локальной истории ввода клиента; если это критично,
  используйте экран аккаунта.
- `sendTokenToServers = false` полностью запрещает отправку proof/токена серверам.

### Ограничения

- В v3 личность сервера подтверждается Ed25519-подписью и регистрацией raw 32-byte
  публичного ключа в API. Клиент проверяет подпись локально по ключам из лаунчера или
  `/api/v1.0/servers/{serverId}/auth-keys`; активный MITM не получит proof для
  официального сервера. Для дополнительной защиты канала используйте online-mode/TLS-прокси.
- Если сервер работает в legacy-режиме без `serverId` и клиент включил
  `allowLegacyBearerHandshake`, сохраняется старый риск передачи bearer-токена серверу.
- API не раскрывает существование аккаунта, поэтому подсказка `/log`/`/reg` на новом
  устройстве может сначала предложить `/reg`; используйте `/log` вручную.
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
| `Authentication token is missing. Please log in.` | Игра запущена не через лаунчер, а токена нет. Войдите через `/log`/`/login` или экран аккаунта |
| `Account limit exceeded for this device` | API уже видит 2 аккаунта на этом устройстве. Войдите существующим аккаунтом через `/log`; подробности — в `[auth] Registration failed` |
| `Account limit exceeded for your IP address` | Достигнут лимит API на IP/подсеть; попробуйте позже или с другой сети |
| `Время на авторизацию истекло.` | Истёк `authTimeoutSeconds`; увеличьте значение, отключите таймер (`0`) или войдите быстрее |
| `Token does not match this account.` | Ник в игре не совпадает с аккаунтом. Запускайте через лаунчер или задайте тот же ник |
| `Invalid token. Access denied.` | Токен истёк/отозван/забанен — войдите заново |
| `Authentication handshake failed with client.` | Перезапустите игру; убедитесь, что версии мода на клиенте и сервере совпадают |
| `You must install the authentication mod to join this server.` | Установите мод на клиент (обычно через лаунчер) |
| Сервер без мода кикает без токена | Клиентский `requireToken = true`; отключите для таких серверов |
| Singleplayer заморожен/слепой | `enforceOnIntegratedServer = false` (по умолчанию) |
| API недоступен | Проверьте `apiBaseUrl`/`UNDERMINE_API_URL` и сеть; при желании включите `disconnectOnValidationError` |
| Клиенты без мода не заходят | `allowClientsWithoutMod = false`; такие клиенты не могут авторизоваться |
| `/reg`: «пароль не подходит» | Требования API: не короче 8 символов и не длиннее 72 байт; `/reg` не принимает пароли с пробелами |
| `Вы не подключены к серверу.` | `/log`, `/reg`, `/verify` работают только в игре на сервере |
| `This server does not support chat channels.` | Сервер без authmod; используйте обычный чат |
| `Сначала авторизуйтесь, чтобы использовать каналы чата.` | Каналы доступны только после входа на сервер с `enabled = true` |
| `Вы не состоите в стране/команде.` | Для канала «Страна» нужна scoreboard-команда (`/team`) |
| `Сейчас нет админов онлайн.` | В админ-канале нет операторов с permission level 2 |
| Chat ingest не получает сообщения | Проверьте `chatReportEnabled`, `chatReportServerId > 0`, токен и строки `[chat]` в логе |
| Тексты/цвета не применились | Проверьте JSON в `authmod-messages.json`; при ошибке в логе будет `[auth] Invalid notification config` |

---

## Устройство проекта

```text
src/main/java/ru/undermine/authmod/
├── AuthMod.java                 # общий вход, регистрация конфигов и сети
├── AuthModClient.java           # клиентские события, кнопка аккаунта, проверки
├── auth/
│   ├── ApiEndpoints.java        # адрес/эндпоинты API, UNDERMINE_API_URL
│   ├── AuthApiClient.java       # вход, регистрация, Telegram
│   ├── AuthConfig.java          # клиентский конфиг
│   ├── AuthGuard.java           # локальные проверки на клиенте
│   ├── AuthLog.java             # логи и маскирование
│   ├── AuthServerConfig.java    # серверный конфиг
│   ├── ChatReportPayload.java   # JSON для chat ingest
│   ├── DeviceIdProvider.java    # общий deviceID для регистрации
│   ├── GlobalStorage.java       # общий каталог, machine id, SHA-256
│   ├── HttpJson.java            # асинхронный HTTP-клиент
│   ├── JwtDecoder.java          # разбор payload JWT (без проверки подписи)
│   ├── LauncherTokenProvider.java # источники токена
│   ├── MessageConfig.java       # authmod-messages.json: тексты и цвета
│   ├── SessionStore.java        # сохранённая сессия
│   ├── TelegramLink.java        # разбор ссылок/команд Telegram
│   ├── TokenInfo.java
│   └── TokenValidator.java      # /validate-token и разбор ответов
├── chat/
│   └── ChatChannel.java         # G/L/C/A: id, маркер, цвет
├── client/
│   ├── AccountHints.java        # подсказка /log vs /reg
│   ├── AuthCommands.java        # клиентские /log, /reg, /verify, /resend
│   ├── AuthMessages.java        # сопоставление ошибок API текстам
│   ├── ChannelChatScreen.java   # экран чата с вкладками каналов
│   ├── ChatChannelClient.java   # история, выбранный канал, перехват ввода
│   ├── ChatChannelCommands.java # клиентская /chat
│   ├── PasswordArgument.java
│   └── gui/AuthScreen.java      # экран аккаунта
├── net/
│   ├── AuthCrypto.java          # X25519 + HKDF + AES-GCM
│   ├── AuthChallengePayload.java
│   ├── AuthTokenPayload.java
│   ├── AuthSessionPayload.java  # токен после /log//reg
│   ├── AuthAccountHintPayload.java
│   ├── ChatChannelPayload.java  # сообщение неглобального канала
│   ├── AuthConfigurationTask.java
│   ├── AuthNetwork.java         # регистрация payload'ов и config task
│   ├── ClientAuth.java
│   └── ServerAuth.java          # проверка токена, сессионный ключ, limbo-переходы
└── server/
    ├── AuthState.java           # состояние авторизации, таймеры, якоря
    ├── AuthEnforcement.java     # слепота, заморозка, защита, напоминания
    ├── ChatChannelService.java  # broadcast локального/страны/админ-канала
    └── ServerChatReporter.java  # очередь и отправка чата в API
```

Сетевой протокол версионирован (`AuthCrypto.PROTOCOL_VERSION = 2`); при несовпадении
версий соединение отклоняется с сообщением о сбое рукопожатия.

---

## Состояние проверки

- `gradlew build` собирает jar, запускает unit-тесты и проверяет содержимое артефакта;
  артефакт: `build/libs/authmod-1.0.0.jar`.
- CI собирает проект против `21.1.262` и против минимальной поддерживаемой `21.1.1`,
  поднимает dev-сервер и проверяет загрузку мода.
- Живые тесты API в CI **не запускаются**. Они включаются только вручную переменными
  `AUTHMOD_LIVE_*` (см. раздел [Сборка и тесты](#сборка-и-тесты)).
- Перед релизом вручную проверяются сценарии: limbo и таймер, `/log`/`/reg`,
  подтверждение Telegram, чат-каналы и (при включении) chat ingest.
