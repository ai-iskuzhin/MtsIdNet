<table>
  <tr>
    <td width="170" align="center" valign="middle">
      <img src="https://raw.githubusercontent.com/ai-iskuzhin/MtsIdNet/main/assets/icon.png" width="140" alt="Логотип MtsIdNet" />
    </td>
    <td valign="middle">
      <h1>MtsIdNet</h1>
      <p><em>Read this in <a href="./README.en.md">English</a>.</em></p>
      <p>.NET SDK для API <strong>МТС «Мобильный ID» (Mobile ID)</strong> (OIDC/OAuth2): формирование подписанного объекта <code>request</code> для <code>si-authorize</code>, публикация JWKS, серверная (CIBA) аутентификация, обработка SMS-OTP и итоговых нотификаций, валидация <code>id_token</code>, получение данных пользователя (<code>premiuminfo</code>) и верификация (<code>kyc-match-split</code>).</p>
      <p>
        <a href="https://github.com/ai-iskuzhin/MtsIdNet/actions/workflows/ci.yml"><img src="https://github.com/ai-iskuzhin/MtsIdNet/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI" /></a>
        <a href="https://github.com/ai-iskuzhin/MtsIdNet/actions/workflows/release.yml"><img src="https://github.com/ai-iskuzhin/MtsIdNet/actions/workflows/release.yml/badge.svg" alt="Release" /></a>
        <a href="https://github.com/ai-iskuzhin/MtsIdNet/blob/main/LICENSE"><img src="https://img.shields.io/github/license/ai-iskuzhin/MtsIdNet?style=flat-square" alt="License" /></a>
        <a href="https://dotnet.microsoft.com/"><img src="https://img.shields.io/badge/targets-netstandard2.0%20%7C%20net8.0%20%7C%20net10.0-512BD4?logo=dotnet&amp;style=flat-square" alt="Targets" /></a>
      </p>
      <p>
        <a href="https://www.nuget.org/packages/MtsIdNet"><img src="https://img.shields.io/nuget/v/MtsIdNet?logo=nuget&amp;style=flat-square" alt="Версия NuGet" /></a>
        <a href="https://www.nuget.org/packages/MtsIdNet"><img src="https://img.shields.io/nuget/dt/MtsIdNet?style=flat-square" alt="Загрузки NuGet" /></a>
      </p>
    </td>
  </tr>
</table>

Единственная зависимость — `System.Text.Json`. Подпись/проверка RS256, JWKS и шифрование JWE (KYC) сделаны на встроенном `System.Security.Cryptography`, без цепочки `Microsoft.IdentityModel`.

## Установка

```bash
dotnet add package MtsIdNet
```

## Как устроен поток

«Аутентификация» Mobile ID работает по схеме **Server Initiated (SI / CIBA)**: ваш бэкенд общается со шлюзом, пользователь остаётся у вас. Есть два асинхронных коллбэка, **которые размещаете вы**, а Mobile ID их вызывает:

1. Вы формируете **подписанный объект `request`** (JWT, RS256) и отправляете `POST /oidc/si-authorize`.
2. Mobile ID проверяет подпись по **вашему опубликованному JWKS** и отправляет пользователю push (или SMS).
3. При откате на SMS Mobile ID вызывает ваш `sms_otp_notification_uri`; вы запрашиваете код и отправляете его на динамический endpoint проверки.
4. При успехе Mobile ID вызывает ваш `notification_uri` с **`id_token`**; вы его валидируете и читаете `sub`.

> ⚠️ **Зарегистрируйте у Mobile ID все три ваших URL** — `notification_uri`, `sms_otp_notification_uri` и
> адрес JWKS. `sms_otp_notification_uri` регистрируется **отдельно** (не выводится из `notification_uri` и не
> передаётся в запросе — в `MtsIdClientOptions` есть только `NotificationUri`). **Если он не зарегистрирован,
> нотификация SMS-OTP не приходит вовсе:** неподтверждённый push просто истекает как `access_denied` /
> `client timeout`, без отката. Это самая частая ошибка интеграции. Полный поток и диаграммы —
> [`docs/mts-id-api.md`](./docs/mts-id-api.md).

## Быстрый старт

### 1. Конфигурация

```csharp
using System.Security.Cryptography;
using MtsIdNet;

// Ваша пара RSA-ключей. На net8.0+ можно загрузить из PEM:
var signingKey = MtsKeys.RsaFromPem(File.ReadAllText("sp-private.pem"));

var options = new MtsIdClientOptions
{
    ClientId = "mts_test_service",            // выдаётся при регистрации
    SigningKey = signingKey,
    SigningKeyId = "rsa_kid",                  // должен совпадать с kid в вашем JWKS
    NotificationUri = "https://service-provider.io/notification_uri/",
    // BaseAddress по умолчанию https://idgw.mobileid.mts.ru
    // EncryptionKey / EncryptionKeyId — нужны только для KYC (см. ниже)
};

var client = new MtsIdClient(httpClient, options);
```

### 2. Публикация JWKS

Отдавайте этот JSON по адресу JWKS, который вы зарегистрировали, чтобы Mobile ID мог проверить подпись `request` (и зашифровать KYC, если задан `enc`-ключ):

```csharp
string jwksJson = client.BuildPublishedJwks().ToJson();
```

### 3. Запуск аутентификации

```csharp
var result = await client.SiAuthorizeAsync(new RequestObjectParameters
{
    Scope = $"{MtsIdConstants.Scopes.OpenId} {MtsIdConstants.Scopes.Authn}",
    LoginHint = RequestObjectParameters.ForMsisdn("+7 915 000 00 00"),
    ClientNotificationToken = Guid.NewGuid().ToString(),   // проверяйте этот bearer в коллбэках
});

// Сохраните по auth_req_id — понадобится для валидации id_token:
//   result.Request.Nonce, result.Request.CorrelationId, result.Request.AcrValues, result.Request.Scope
//   result.Response.AuthReqId, result.Response.ExpiresIn, result.Response.HheUri (для seamless)
```

### 4. Откат на SMS-OTP (опционально)

Когда Mobile ID вызовет ваш `sms_otp_notification_uri`:

```csharp
var sms = JsonSerializer.Deserialize<MtsSmsOtpNotification>(requestBody)!;
// Перегрузка с нотификацией учитывает шаблон `send` (у оператора имя поля кода может отличаться):
await client.VerifySmsCodeAsync(sms, codeFromUser);
```

### 5. Итоговая нотификация и валидация id_token

Когда Mobile ID вызовет ваш `notification_uri` (`Authorization: bearer {client_notification_token}` — проверьте его):

```csharp
var note = JsonSerializer.Deserialize<MtsNotification>(requestBody)!;

var jwks = await client.GetJwksAsync();   // кешируйте
var idToken = IdTokenValidator.Validate(note.IdToken!, jwks, new IdTokenValidationParameters
{
    ExpectedIssuer = client.Issuer,
    ExpectedClientId = options.ClientId,
    ExpectedNonce = nonceByAuthReqId,
    ExpectedAcrValues = acrValuesByAuthReqId,
});

// Связывайте idToken.Subject (sub) с аккаунтом пользователя — не номер телефона.
```

## Данные пользователя — premiuminfo

С токеном доступа из нотификации (scope `mc_identity_*`):

```csharp
PremiumInfo info = await client.GetPremiumInfoAsync(note.AccessToken!);
// info.GivenName, info.FamilyName, info.Birthdate, info.Email, info.Address, info.Raw
```

## Верификация — kyc-match-split (требует .NET 8+)

Сверка введённых данных с данными оператора (scope `mc_kyc_plain`). Запрос шифруется `enc`-ключом оператора (из `jwks_uri` в KYC-нотификации), ответ расшифровывается вашим `EncryptionKey`:

```csharp
var options = new MtsIdClientOptions
{
    // ... + KYC-ключ:
    EncryptionKey = MtsKeys.RsaFromPem(File.ReadAllText("sp-enc-private.pem")),
    EncryptionKeyId = "enc_kid",
};

var operatorJwks = await client.GetJwksAsync(new Uri(kycNotification.JwksUri!));
KycMatchResult match = await client.KycMatchAsync(note.AccessToken!, new KycMatchRequest
{
    GivenName = "ИВАН", MiddleName = "ИВАНОВИЧ", FamilyName = "ИВАНОВ", Birthdate = "1995-11-28",
}, operatorJwks);

// match.GivenName == MtsMatchStatus.Match, match.Birthdate == MtsMatchStatus.NotMatchAvailable, …
```

> Шифрование JWE `A256GCM` требует `System.Security.Cryptography.AesGcm` (net8.0+). На netstandard2.0 методы KYC бросают `PlatformNotSupportedException`.

## Модель ошибок

Все исключения наследуют `MtsIdException`:

- `MtsIdTransportException` — сеть/TLS/таймаут, ответа нет.
- `MtsIdApiException` — ошибка OAuth2 от шлюза (`Error`, `ErrorDescription`, `StatusCode`).
- `MtsIdProtocolException` — ответ не удалось разобрать.
- `MtsIdTokenValidationException` — id_token не прошёл проверку.
- `MtsIdUnsupportedValueException` — Mobile ID вернул значение перечисления (`amr`/`acr`/статус KYC), которое SDK ещё не поддерживает. Текст ошибки содержит ссылку на issue-трекер — сообщите о новом значении.

Поля с фиксированным набором значений (`amr`, `acr`, статусы KYC) представлены **enum**-ами; `MtsEnum.Parse*` на неизвестном значении бросает `MtsIdUnsupportedValueException` (а не возвращает «тихий» `Unknown`).

Исключение — проверка id_token. `IdTokenValidator` читает `amr` мягко: неизвестное значение становится `MtsAmr.Unknown`, а исходная строка остаётся в `IdToken.AuthenticationMethodsRaw`. `amr` лишь сообщает, каким способом абонент подтвердил вход, и токен к этому моменту уже прошёл проверку подписи, `iss`, `aud`, `nonce` и `exp`, — новое значение оператора не должно стоить завершённой (и оплаченной) верификации. `acr` — уровень доверия, поэтому неизвестное значение по-прежнему не проходит проверку по `acr_values`.

### Замечания по SMS-OTP (важно для продакшена)

- **`amr = OTP_OK`.** Шлюз-агрегатор сообщает об успешном SMS-OTP как `SMS_OTP` для абонентов МТС и как `OTP_OK` для остальных операторов (наблюдалось на Tele2). SDK принимает обе строки как `MtsAmr.SmsOtp`.
- **TLS оператора.** `smsotp_endpoint` ведёт на хост *оператора абонента* (`m-c.t2.ru`, `mobileid.megafon.ru`, `aggrmobileid.beeline.ru`, …), а не на базовый адрес Mobile ID. МегаФон 17.09.2026 перевёл `mobileid.megafon.ru` на корневой сертификат Минцифры (`Russian Trusted Root CA`): среда без российских корней получает `UntrustedRoot` → `MtsIdTransportException` ровно на том запросе, где пользователь уже ввёл верный код. Добавьте этот корень в доверенные **для того `HttpClient`, которым создан `MtsIdClient`**, а не для всей машины.
- **OTP-сессия одноразовая.** После принятого кода повторная отправка отвечает `404` `invalid_request` / «sms session not found» (`MtsIdApiException`). Это мёртвая сессия, а не неверный код — не списывайте за неё попытку пользователя.

## Целевые платформы

`netstandard2.0` (.NET Framework 4.6.1+ и .NET Core 2.0+), `net8.0`, `net10.0`. На `netstandard2.0` загрузите RSA-ключ через `RSAParameters` (`MtsKeys.RsaFromPem` и KYC доступны на net8.0+).

## Лицензия

MIT — см. [LICENSE](./LICENSE).
