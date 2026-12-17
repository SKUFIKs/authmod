# UnderMine Auth: синхронизированный протокол server-proof v3

Контракт синхронизирован с `undermine-api/SERVER_AUTH.md` и env-переменными
`undermine-launcher`.

## Цель

Пользовательский bearer-токен UnderMine передаётся только в API. Игровой сервер
получает короткоживущий `server_proof`, выпущенный API для конкретного
`server_manifests.id` и nonce challenge. Proof погашается API ровно один раз.

## Идентификаторы и ключи

- `serverId` — положительный числовой `server_manifests.id` в десятичной записи
  (`"1"`, `"42"`).
- У сервера постоянная Ed25519-пара ключей.
- В API регистрируется **raw 32-byte public key** (base64url или hex).
- `serverKeyFingerprint` — SHA-256 от raw 32-byte public key, lowercase hex (64 символа).
- Приватный ключ хранится только на сервере в `config/authmod-server-key.json` (POSIX `600`).

Сервер при старте с заданным `serverId` печатает в лог:

```text
[auth] Server proof identity ready: serverId=<numeric id>, publicKey=<base64url raw 32 bytes>, fingerprint=<64-char lowercase hex>, keyFile=<path>
```

При `autoRegisterServerKey = true` сервер автоматически отправляет публичный ключ в API:

```http
POST /api/v1.0/servers/{serverId}/auth-keys
X-Internal-Token: <shared server token>
Content-Type: application/json
```

```json
{
  "publicKey": "<base64url raw 32-byte Ed25519 public key>",
  "fingerprint": "<64-char lowercase SHA-256>",
  "label": "authmod-auto"
}
```

API проверяет fingerprint, сохраняет канонический base64url 32-byte public key и
идемпотентно подтверждает повторную регистрацию того же ключа. Отозванный ключ или
ключ, уже привязанный к другому серверу, не перерегистрируется.

Общий токен берётся из `serverKeyRegistrationToken` / env
`UNDERMINE_SERVER_AUTH_TOKEN`; если он пуст, используется `chatReportToken` /
`UNDERMINE_CHAT_TOKEN`. На API это `ServerAuth__KeyRegistrationToken`, с fallback на
`ServerChat__InternalToken`. Ручная регистрация через
`POST /api/v1.0/admin/servers/{serverId}/auth-keys` остаётся доступной для ротации.

Публичный список активных ключей:

```http
GET /api/v1.0/servers/{serverId}/auth-keys
```

## Challenge

Сервер отправляет клиенту в configuration-фазе (или в play-фазе после `/log`/`/reg`):

```json
{
  "version": 3,
  "serverId": "1",
  "nonce": "<32 raw bytes; на проводе base64url без padding>",
  "serverPublicKey": "<32 raw bytes; base64url без padding>",
  "ephemeralPublicKey": "<32 raw X25519 bytes; base64url без padding>",
  "signature": "<64 raw Ed25519 signature bytes; base64url без padding>"
}
```

Внутри NeoForge payload поля передаются сырыми байтами.

Каноническая подпись Ed25519:

```text
UTF8(decimal serverId) || rawNonceBytes(32) || rawEphemeralPublicKeyBytes(32)
```

Без разделителей и без X.509-заголовков.

## Проверка challenge на клиенте

Клиент обязан до запроса proof проверить:

1. `serverId` — положительный числовой id;
2. `serverPublicKey` зарегистрирован для этого `serverId`;
3. fingerprint совпадает с SHA-256 raw public key;
4. Ed25519-подпись валидна по каноническому transcript.

Источники доверенных ключей:

- переменные лаунчера:
  - `UNDERMINE_TRUSTED_SERVERS` — JSON-массив
    `{serverId, serverName, serverPublicKey, serverKeyFingerprint}`;
  - `UNDERMINE_SERVER_ID`, `UNDERMINE_SERVER_PUBLIC_KEY`,
    `UNDERMINE_SERVER_KEY_FINGERPRINT` — выбранный сервер;
- запасной вариант: `GET /api/v1.0/servers/{serverId}/auth-keys` (мод кеширует ответ).

Если локальный список устарел или пуст, мод получает активные ключи из API и
повторно проверяет challenge. Непроверенный challenge не отправляется в API, а
proof не отправляется серверу.

## Выпуск proof

```http
POST /api/v1.0/auth/server-assertion
Authorization: Bearer <user API token>
Content-Type: application/json
```

Тело запроса (ровно эти поля):

```json
{
  "serverId": "1",
  "nonce": "<base64url raw 32 bytes>",
  "serverKeyFingerprint": "<64-char lowercase hex>",
  "ephemeralPublicKey": "<base64url raw 32 X25519 bytes>",
  "challengeSignature": "<base64url raw 64 Ed25519 bytes>"
}
```

API проверяет пользовательский JWT, активность сервера, зарегистрированный
fingerprint/key, challenge signature, nonce, ban/role/token_version и возвращает:

```json
{
  "proof": "<compact ES256 JWT>",
  "tokenType": "server_proof",
  "serverId": "1",
  "nonce": "...",
  "jti": "...",
  "serverKeyFingerprint": "...",
  "algorithm": "ES256",
  "issuedAt": 1797429900,
  "expiresAt": 1797429960,
  "expiresIn": 60,
  "jwksUrl": "/api/v1.0/auth/server-assertion/jwks"
}
```

Клиент шифрует серверу только `proof` (X25519 + AES-256-GCM) и никогда не
отправляет игровому серверу пользовательский bearer-токен.

## Проверка и погашение proof

```http
POST /api/v1.0/auth/server-assertion/validate
Content-Type: application/json
```

```json
{
  "serverId": "1",
  "proof": "<proof из handshake>"
}
```

API проверяет ES256-подпись, issuer, `typ=server_proof`, `aud=serverId`, nonce,
срок действия, активность ключа/сервера, текущие ban/role/token_version и
атомарно погашает `jti` ровно один раз.

Успешный ответ:

```json
{
  "valid": true,
  "message": "Server proof is valid.",
  "userId": 42,
  "username": "steve",
  "role": "user",
  "serverId": "1",
  "nonce": "<base64url nonce>",
  "jti": "...",
  "tokenVersion": 0,
  "issuedAt": 1797429900,
  "expiresAt": 1797429960,
  "consumedAt": 1797429902
}
```

Мод дополнительно проверяет, что `nonce` в ответе совпадает с nonce challenge
этого соединения.

Повторное погашение возвращает `409 PROOF_ALREADY_USED`; мод трактует любой
`4xx` (кроме `429`) как отказ proof, `429`/`5xx` — как временную ошибку API.

## Повторная авторизация через `/log` и `/reg`

1. Клиент сохраняет новый пользовательский токен локально.
2. Клиент отправляет серверу `AuthSessionChallengeRequestPayload(version=3)`.
3. Сервер выдаёт новый подписанный challenge с новым nonce.
4. Клиент проверяет challenge и получает новый proof через API.
5. Клиент шифрует proof серверу, сервер погашает его через validate endpoint.

На сервере с настроенным `serverId` legacy `AuthSessionPayload` с bearer-токеном
отклоняется.

## Legacy v2

- Клиент по умолчанию не отправляет bearer-токен старому серверу
  (`allowLegacyBearerHandshake = false`).
- Сервер без `serverId` работает в legacy v2; для совместимости клиент должен
  явно включить `allowLegacyBearerHandshake = true`.
- Legacy `/api/v1.0/validate-token` контролируется API-настройкой
  `ServerAuth__LegacyUserTokenValidationEnabled`.

## Конфигурация мода

Клиент (`authmod-client.toml`):

| Параметр | По умолчанию | Назначение |
|---|---|---|
| `serverAssertionEndpoint` | `/api/v1.0/auth/server-assertion` | Переопределяется `UNDERMINE_SERVER_ASSERTION_ENDPOINT` |
| `sendTokenToServers` | `true` | Отправлять proof |
| `allowLegacyBearerHandshake` | `false` | Разрешить небезопасный legacy v2 |

Сервер (`authmod-server.toml`):

| Параметр | По умолчанию | Назначение |
|---|---|---|
| `serverId` | пусто | Числовой `server_manifests.id`; задаёт v3. Env override: `UNDERMINE_AUTH_SERVER_ID` |
| `serverKeyFile` | `authmod-server-key.json` | Ed25519-ключ относительно `config/` |
| `autoRegisterServerKey` | `true` | Автоматически регистрировать публичный ключ в API при старте |
| `serverKeyRegistrationToken` | пусто | Общий `X-Internal-Token`; env `UNDERMINE_SERVER_AUTH_TOKEN`; fallback на chat token |
| `registerServerKeyEndpoint` | `/api/v1.0/servers/{serverId}/auth-keys` | Шаблон эндпоинта регистрации |
| `validateServerProofEndpoint` | `/api/v1.0/auth/server-assertion/validate` | Погашение proof |

## Ответственность лаунчера

- Передавать пользовательский JWT в игру только через `UNDERMINE_AUTH_TOKEN`
  (не в argv).
- Передавать `UNDERMINE_API_URL`, `UNDERMINE_SERVER_ASSERTION_ENDPOINT` и
  доверенные ключи серверов из метаданных API (`serverPublicKey`,
  `serverKeyFingerprint`).
- Публичные ключи не придумывать: если API не вернул метаданные, переменные с
  ключами не задаются, и мод получает ключи напрямую из API.

## Критерии приёмки

1. Сервер с `serverId` никогда не получает пользовательский bearer-токен.
2. Challenge с подменённым `serverId`, ключом или подписью отклоняется клиентом
   до запроса proof.
3. Proof нельзя использовать на другом сервере, после истечения или повторно.
4. `valid:true` на `5xx`/`4xx` не принимается как успех.
5. `/log` и `/reg` на v3-сервере используют новый challenge/proof.
6. Legacy bearer не отправляется без явного разрешения клиента.
