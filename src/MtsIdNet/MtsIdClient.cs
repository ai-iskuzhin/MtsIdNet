using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using MtsIdNet.Crypto;

namespace MtsIdNet;

/// <summary>The outcome of <see cref="MtsIdClient.SiAuthorizeAsync"/>: the gateway response plus the signed request (keep its nonce/correlation for id_token validation).</summary>
public sealed record SiAuthorizeResult
{
    /// <summary>The synchronous gateway response.</summary>
    public required SiAuthorizeResponse Response { get; init; }

    /// <summary>The request object that was sent — persist its <c>Nonce</c>/<c>CorrelationId</c> to validate the returned id_token.</summary>
    public required BuiltRequestObject Request { get; init; }

    /// <summary>The <c>X-Mobileid-Request-Id</c> response header, when present — for Mobile ID technical support.</summary>
    public string? RequestId { get; init; }

    /// <summary>The <c>X-Mobileid-Transaction-Id</c> response header, when present — for Mobile ID technical support.</summary>
    public string? TransactionId { get; init; }
}

/// <summary>
/// HTTP client for the MTS Mobile ID server-initiated (CIBA) flow: start authentication
/// (<c>/oidc/si-authorize</c>), submit an SMS code to a dynamic verify endpoint, and fetch the MTS JWKS.
/// The result arrives asynchronously at the SP's notification endpoint (parse it as
/// <see cref="MtsNotification"/> and validate the id_token with <see cref="IdTokenValidator"/>).
/// </summary>
public sealed class MtsIdClient
{
    private static readonly string UserAgent = BuildUserAgent();

    private readonly HttpClient _httpClient;
    private readonly MtsIdClientOptions _options;
    private readonly MtsRequestObjectBuilder _requestBuilder;

    /// <summary>Creates a client over a caller-supplied <see cref="HttpClient"/>.</summary>
    /// <param name="httpClient">The HTTP client (reuse / pool it; configure handlers via DI as needed).</param>
    /// <param name="options">The service-provider configuration.</param>
    public MtsIdClient(HttpClient httpClient, MtsIdClientOptions options)
    {
        _httpClient = httpClient ?? throw new ArgumentNullException(nameof(httpClient));
        _options = options ?? throw new ArgumentNullException(nameof(options));

        if (string.IsNullOrWhiteSpace(options.ClientId))
        {
            throw new ArgumentException("ClientId must be configured.", nameof(options));
        }

        _requestBuilder = new MtsRequestObjectBuilder(options);
    }

    /// <summary>The Mobile ID issuer/base URL (authority), used as the expected id_token issuer.</summary>
    public string Issuer => _options.BaseAddress.GetLeftPart(UriPartial.Authority);

    /// <summary>
    /// Builds the SP's published JWKS for the SP's JWKS endpoint: the public <c>sig</c> key (request
    /// signing) and, when an <see cref="MtsIdClientOptions.EncryptionKey"/> is configured, the public
    /// <c>enc</c> key (KYC).
    /// </summary>
    public MtsJsonWebKeySet BuildPublishedJwks()
    {
        var keys = new List<MtsJsonWebKey> { MtsJsonWebKey.FromRsaPublicKey(_options.SigningKey, _options.SigningKeyId, "sig") };
        if (_options.EncryptionKey is not null && !string.IsNullOrEmpty(_options.EncryptionKeyId))
        {
            keys.Add(MtsJsonWebKey.FromRsaPublicKey(_options.EncryptionKey, _options.EncryptionKeyId!, "enc"));
        }

        return new MtsJsonWebKeySet { Keys = keys };
    }

    /// <summary>
    /// Starts a server-initiated authentication: builds the signed request object and POSTs
    /// <c>/oidc/si-authorize</c>. Mobile ID then contacts the user; the result is delivered to the SP's
    /// notification endpoint.
    /// </summary>
    public async Task<SiAuthorizeResult> SiAuthorizeAsync(RequestObjectParameters parameters, CancellationToken cancellationToken = default)
    {
        var request = _requestBuilder.Build(parameters);

        var body = new Dictionary<string, object?>
        {
            ["client_id"] = _options.ClientId,
            ["response_type"] = MtsIdConstants.ResponseType,
            ["scope"] = request.Scope,
            ["request"] = request.RequestJwt,
            ["correlation_id"] = request.CorrelationId
        };

        var (response, requestId, transactionId) = await PostJsonAsync<SiAuthorizeResponse>(
            new Uri(_options.BaseAddress, MtsIdConstants.SiAuthorizePath), body, cancellationToken).ConfigureAwait(false);

        return new SiAuthorizeResult
        {
            Response = response,
            Request = request,
            RequestId = requestId,
            TransactionId = transactionId
        };
    }

    /// <summary>
    /// Submits the user-entered SMS code to the dynamic <c>smsotp_endpoint</c> from an
    /// <see cref="MtsSmsOtpNotification"/>. Returns when Mobile ID accepts the code (HTTP 200).
    /// </summary>
    /// <remarks>
    /// <para>
    /// The endpoint is <b>not</b> on the Mobile ID base address: the gateway hands out a URL on the
    /// subscriber's own operator (observed: <c>idgw.mobileid.mts.ru</c>, <c>m-c.t2.ru</c>,
    /// <c>mobileid.megafon.ru</c>, <c>aggrmobileid.beeline.ru</c>). Two consequences for the
    /// <c>HttpClient</c> you construct this client with:
    /// </para>
    /// <list type="bullet">
    /// <item><description>
    /// <b>TLS trust.</b> Those hosts are not all on public CAs. MegaFon moved <c>mobileid.megafon.ru</c>
    /// onto the Минцифры <c>Russian Trusted Root CA</c> on 2026-09-17; a container whose trust store
    /// carries only the public roots then fails the handshake with <c>UntrustedRoot</c>, surfacing here as
    /// <see cref="MtsIdTransportException"/> — on the one request where the user has already typed a
    /// correct code. If you serve RU subscribers, add that root as an extra trust anchor for this client
    /// (scope it to this client rather than the machine's store).
    /// </description></item>
    /// <item><description>
    /// <b>The OTP session is single-use.</b> Once Mobile ID accepts a code, the endpoint stops existing:
    /// a resubmission answers <c>404</c> with <c>invalid_request</c> / "sms session not found", raising
    /// <see cref="MtsIdApiException"/>. That is a dead session, not a wrong code — do not spend one of the
    /// user's attempts on it.
    /// </description></item>
    /// </list>
    /// </remarks>
    /// <param name="smsOtpEndpoint">The absolute URL from the SMS-OTP notification.</param>
    /// <param name="verifyCode">The code the user entered.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    public async Task VerifySmsCodeAsync(string smsOtpEndpoint, string verifyCode, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(smsOtpEndpoint))
        {
            throw new ArgumentException("smsOtpEndpoint is required.", nameof(smsOtpEndpoint));
        }

        var body = new Dictionary<string, object?> { ["verify_code"] = verifyCode };
        await PostJsonAsync<JsonElement?>(new Uri(smsOtpEndpoint, UriKind.Absolute), body, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Submits the user-entered SMS code for an <see cref="MtsSmsOtpNotification"/>, honoring its
    /// operator-specific <c>send</c> template (its <c>enter_otp_code</c> placeholder is replaced). Prefer this over
    /// <see cref="VerifySmsCodeAsync(string, string, CancellationToken)"/> when the notification's <c>send</c>
    /// block may use a field name other than <c>verify_code</c>.
    /// </summary>
    /// <param name="notification">The SMS-OTP notification (its <c>smsotp_endpoint</c> and <c>send</c> template are used).</param>
    /// <param name="verifyCode">The code the user entered.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    public async Task VerifySmsCodeAsync(MtsSmsOtpNotification notification, string verifyCode, CancellationToken cancellationToken = default)
    {
        if (notification is null)
        {
            throw new ArgumentNullException(nameof(notification));
        }

        if (string.IsNullOrWhiteSpace(notification.SmsOtpEndpoint))
        {
            throw new ArgumentException("notification.SmsOtpEndpoint is required.", nameof(notification));
        }

        var uri = new Uri(notification.SmsOtpEndpoint!, UriKind.Absolute);
        var body = BuildSmsVerifyBody(notification.Send, verifyCode);

        using var httpRequest = new HttpRequestMessage(HttpMethod.Post, uri)
        {
            Content = new StringContent(body.ToJsonString(MtsIdJson.Options), Encoding.UTF8, "application/json")
        };
        httpRequest.Headers.UserAgent.ParseAdd(UserAgent);

        var http = await SendAsync(httpRequest, cancellationToken).ConfigureAwait(false);
        if (!http.Status.IsSuccess())
        {
            throw ToApiException(uri.AbsolutePath, http);
        }
    }

    /// <summary>
    /// Clones the SMS-OTP <c>send</c> template and substitutes the user's code for the
    /// <see cref="MtsIdConstants.SmsOtpCodePlaceholder"/> wherever it occurs (at any depth), returning the
    /// JSON body to POST. Falls back to <c>{"verify_code": code}</c> when there is no template.
    /// </summary>
    private static JsonNode BuildSmsVerifyBody(JsonNode? send, string verifyCode)
    {
        if (send is null)
        {
            return new JsonObject { ["verify_code"] = verifyCode };
        }

        var body = send.DeepClone();
        ReplacePlaceholder(body, verifyCode);
        return body;
    }

    /// <summary>Recursively replaces every JSON string equal to the code placeholder with the user's code.</summary>
    private static void ReplacePlaceholder(JsonNode? node, string verifyCode)
    {
        switch (node)
        {
            case JsonObject obj:
                foreach (var key in obj.Select(pair => pair.Key).ToList())
                {
                    if (IsPlaceholder(obj[key]))
                    {
                        obj[key] = verifyCode;
                    }
                    else
                    {
                        ReplacePlaceholder(obj[key], verifyCode);
                    }
                }

                break;
            case JsonArray arr:
                for (var i = 0; i < arr.Count; i++)
                {
                    if (IsPlaceholder(arr[i]))
                    {
                        arr[i] = verifyCode;
                    }
                    else
                    {
                        ReplacePlaceholder(arr[i], verifyCode);
                    }
                }

                break;
        }
    }

    private static bool IsPlaceholder(JsonNode? node) =>
        node is JsonValue value && value.TryGetValue<string>(out var text) && text == MtsIdConstants.SmsOtpCodePlaceholder;

    /// <summary>Fetches the MTS public JWKS used to verify id_token signatures.</summary>
    public async Task<MtsJsonWebKeySet> GetJwksAsync(CancellationToken cancellationToken = default)
    {
        var uri = new Uri(_options.BaseAddress, MtsIdConstants.JwksPath);
        using var httpRequest = new HttpRequestMessage(HttpMethod.Get, uri);
        httpRequest.Headers.UserAgent.ParseAdd(UserAgent);

        var http = await SendAsync(httpRequest, cancellationToken).ConfigureAwait(false);
        if (!http.Status.IsSuccess())
        {
            throw ToApiException(MtsIdConstants.JwksPath, http);
        }

        return Deserialize<MtsJsonWebKeySet>(MtsIdConstants.JwksPath, http.Status, http.Body)!;
    }

    /// <summary>Fetches a JWKS from an absolute URL — e.g. the operator's <c>enc</c> keys at the <c>jwks_uri</c> in a KYC notification.</summary>
    /// <param name="jwksUri">The absolute JWKS URL.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    public async Task<MtsJsonWebKeySet> GetJwksAsync(Uri jwksUri, CancellationToken cancellationToken = default)
    {
        if (jwksUri is null)
        {
            throw new ArgumentNullException(nameof(jwksUri));
        }

        using var httpRequest = new HttpRequestMessage(HttpMethod.Get, jwksUri);
        httpRequest.Headers.UserAgent.ParseAdd(UserAgent);

        var http = await SendAsync(httpRequest, cancellationToken).ConfigureAwait(false);
        if (!http.Status.IsSuccess())
        {
            throw ToApiException(jwksUri.AbsolutePath, http);
        }

        return Deserialize<MtsJsonWebKeySet>(jwksUri.AbsolutePath, http.Status, http.Body)!;
    }

    /// <summary>Fetches the OpenID Connect discovery document (<c>/.well-known/openid-configuration</c>).</summary>
    public async Task<MtsOpenIdConfiguration> GetOpenIdConfigurationAsync(CancellationToken cancellationToken = default)
    {
        var uri = new Uri(_options.BaseAddress, MtsIdConstants.OpenIdConfigurationPath);
        using var httpRequest = new HttpRequestMessage(HttpMethod.Get, uri);
        httpRequest.Headers.UserAgent.ParseAdd(UserAgent);

        var http = await SendAsync(httpRequest, cancellationToken).ConfigureAwait(false);
        if (!http.Status.IsSuccess())
        {
            throw ToApiException(MtsIdConstants.OpenIdConfigurationPath, http);
        }

        return Deserialize<MtsOpenIdConfiguration>(MtsIdConstants.OpenIdConfigurationPath, http.Status, http.Body)!;
    }

    /// <summary>
    /// Fetches the user's identity data via <c>POST /oidc/premiuminfo</c> with the access token from the
    /// notification. The returned fields depend on the granted scope; unmapped fields are in
    /// <see cref="PremiumInfo.Raw"/>.
    /// </summary>
    /// <param name="accessToken">The access token from <see cref="MtsNotification.AccessToken"/>.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    public async Task<PremiumInfo> GetPremiumInfoAsync(string accessToken, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(accessToken))
        {
            throw new ArgumentException("accessToken is required.", nameof(accessToken));
        }

        var uri = new Uri(_options.BaseAddress, MtsIdConstants.PremiumInfoPath);
        using var httpRequest = new HttpRequestMessage(HttpMethod.Post, uri)
        {
            Content = new StringContent("{}", Encoding.UTF8, "application/json")
        };
        httpRequest.Headers.UserAgent.ParseAdd(UserAgent);
        httpRequest.Headers.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);

        var http = await SendAsync(httpRequest, cancellationToken).ConfigureAwait(false);
        if (!http.Status.IsSuccess())
        {
            throw ToApiException(MtsIdConstants.PremiumInfoPath, http);
        }

        return Deserialize<PremiumInfo>(MtsIdConstants.PremiumInfoPath, http.Status, http.Body)!;
    }

    /// <summary>
    /// Verifies user data against the operator (<c>POST /oidc/kyc-match-split</c>, scope <c>mc_kyc_plain</c>).
    /// The request is JWE-encrypted with the operator's <c>enc</c> key and the response is decrypted with the
    /// SP's <see cref="MtsIdClientOptions.EncryptionKey"/>. Requires .NET 8+ (A256GCM).
    /// </summary>
    /// <param name="accessToken">The access token from the KYC notification.</param>
    /// <param name="data">The user data to verify.</param>
    /// <param name="operatorEncryptionKeys">The operator JWKS from the notification's <c>jwks_uri</c> (must contain an <c>enc</c> key).</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    public async Task<KycMatchResult> KycMatchAsync(
        string accessToken, KycMatchRequest data, MtsJsonWebKeySet operatorEncryptionKeys, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(accessToken))
        {
            throw new ArgumentException("accessToken is required.", nameof(accessToken));
        }

        if (data is null)
        {
            throw new ArgumentNullException(nameof(data));
        }

        if (_options.EncryptionKey is null)
        {
            throw new InvalidOperationException("MtsIdClientOptions.EncryptionKey must be configured to decrypt KYC responses.");
        }

        var operatorKey = (operatorEncryptionKeys is not null ? MtsJsonWebKey.FindEncryptionKey(operatorEncryptionKeys) : null)
            ?? throw new ArgumentException("The operator JWKS does not contain an 'enc' key.", nameof(operatorEncryptionKeys));

        string requestJwe;
        using (var operatorRsa = operatorKey.ToRsa())
        {
            requestJwe = Jwe.Encrypt(JsonSerializer.Serialize(data, MtsIdJson.Options), operatorRsa);
        }

        var uri = new Uri(_options.BaseAddress, MtsIdConstants.KycMatchPath);
        using var httpRequest = new HttpRequestMessage(HttpMethod.Post, uri)
        {
            Content = new StringContent(requestJwe, Encoding.ASCII, "application/jwt")
        };
        httpRequest.Headers.UserAgent.ParseAdd(UserAgent);
        httpRequest.Headers.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);

        var http = await SendAsync(httpRequest, cancellationToken).ConfigureAwait(false);
        if (!http.Status.IsSuccess())
        {
            throw ToApiException(MtsIdConstants.KycMatchPath, http);
        }

        if (string.IsNullOrWhiteSpace(http.Body))
        {
            throw new MtsIdProtocolException($"MTS Mobile ID {MtsIdConstants.KycMatchPath} returned an empty body.", http.Status);
        }

        var decrypted = Jwe.Decrypt(http.Body, _options.EncryptionKey);
        return KycMatchResult.FromJson(Jwe.ParseJson(decrypted));
    }

    private async Task<(TResponse Response, string? RequestId, string? TransactionId)> PostJsonAsync<TResponse>(
        Uri uri, IReadOnlyDictionary<string, object?> body, CancellationToken cancellationToken)
    {
        using var httpRequest = new HttpRequestMessage(HttpMethod.Post, uri)
        {
            Content = new StringContent(JsonSerializer.Serialize(body, MtsIdJson.Options), Encoding.UTF8, "application/json")
        };
        httpRequest.Headers.UserAgent.ParseAdd(UserAgent);

        var http = await SendAsync(httpRequest, cancellationToken).ConfigureAwait(false);
        if (!http.Status.IsSuccess())
        {
            throw ToApiException(uri.AbsolutePath, http);
        }

        return (Deserialize<TResponse>(uri.AbsolutePath, http.Status, http.Body)!, http.RequestId, http.TransactionId);
    }

    /// <summary>An HTTP response reduced to what the SDK needs: status, body, and Mobile ID's support headers.</summary>
    private readonly record struct MtsHttpResponse(HttpStatusCode Status, string Body, string? RequestId, string? TransactionId);

    private async Task<MtsHttpResponse> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        HttpResponseMessage response;
        try
        {
            response = await _httpClient.SendAsync(request, cancellationToken).ConfigureAwait(false);
        }
        catch (HttpRequestException ex)
        {
            throw new MtsIdTransportException($"MTS Mobile ID request to {request.RequestUri} failed.", ex);
        }
        catch (TaskCanceledException ex) when (!cancellationToken.IsCancellationRequested)
        {
            throw new MtsIdTransportException($"MTS Mobile ID request to {request.RequestUri} timed out.", ex);
        }

        using (response)
        {
#if NETSTANDARD2_0
            var content = await response.Content.ReadAsStringAsync().ConfigureAwait(false);
#else
            var content = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
#endif
            return new MtsHttpResponse(response.StatusCode, content, Header(response, MtsIdConstants.RequestIdHeader), Header(response, MtsIdConstants.TransactionIdHeader));
        }
    }

    private static string? Header(HttpResponseMessage response, string name) =>
        response.Headers.TryGetValues(name, out var values) ? values.FirstOrDefault() : null;

    private TResponse? Deserialize<TResponse>(string endpoint, HttpStatusCode status, string body)
    {
        if (typeof(TResponse) == typeof(JsonElement?))
        {
            return default; // success with an ignored body (e.g. SMS verify 200).
        }

        if (string.IsNullOrWhiteSpace(body))
        {
            throw new MtsIdProtocolException($"MTS Mobile ID {endpoint} returned an empty body.", status);
        }

        try
        {
            return JsonSerializer.Deserialize<TResponse>(body, MtsIdJson.Options)
                ?? throw new MtsIdProtocolException($"MTS Mobile ID {endpoint} deserialized to null.", status);
        }
        catch (JsonException ex)
        {
            throw new MtsIdProtocolException(
                $"MTS Mobile ID {endpoint} returned a non-JSON body. HTTP {(int)status}.",
                status, Preview(body), ex);
        }
    }

    private MtsIdApiException ToApiException(string endpoint, MtsHttpResponse http)
    {
        string? error = null;
        string? description = null;
        int? retryCount = null;
        try
        {
            using var doc = JsonDocument.Parse(http.Body);
            if (doc.RootElement.ValueKind == JsonValueKind.Object)
            {
                if (doc.RootElement.TryGetProperty("error", out var e) && e.ValueKind == JsonValueKind.String)
                {
                    error = e.GetString();
                }

                if (doc.RootElement.TryGetProperty("error_description", out var d) && d.ValueKind == JsonValueKind.String)
                {
                    description = d.GetString();
                }

                // Present on SMS-OTP verify errors — remaining code-entry attempts.
                if (doc.RootElement.TryGetProperty("retry_count", out var r)
                    && r.ValueKind == JsonValueKind.Number && r.TryGetInt32(out var rc))
                {
                    retryCount = rc;
                }
            }
        }
        catch (JsonException)
        {
            // Non-JSON error body — surface the raw preview via the message.
        }

        return new MtsIdApiException(
            $"MTS Mobile ID {endpoint} returned HTTP {(int)http.Status}{(error is null ? string.Empty : $" ({error})")}.",
            error, description ?? (error is null ? Preview(http.Body) : null), http.Status)
        {
            RequestId = http.RequestId,
            TransactionId = http.TransactionId,
            RetryCount = retryCount
        };
    }

    private string? Preview(string body) =>
        !_options.CaptureRawResponseBody ? null : body[..Math.Min(512, body.Length)];

    private static string BuildUserAgent()
    {
        var assembly = typeof(MtsIdClient).Assembly;
        var version = assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion
            ?? assembly.GetName().Version?.ToString() ?? "0.0.0";
        var plus = version.IndexOf('+');
        if (plus >= 0)
        {
            version = version[..plus];
        }

        return $"MtsIdNet/{version} ({RuntimeInformation.FrameworkDescription})";
    }
}

/// <summary>Small helpers.</summary>
internal static class HttpStatusCodeExtensions
{
    public static bool IsSuccess(this HttpStatusCode status) => (int)status is >= 200 and < 300;
}
