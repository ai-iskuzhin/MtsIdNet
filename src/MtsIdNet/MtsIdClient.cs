using System.Net;
using System.Net.Http;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using MtsIdNet.Crypto;

namespace MtsIdNet;

/// <summary>The outcome of <see cref="MtsIdClient.SiAuthorizeAsync"/>: the gateway response plus the signed request (keep its nonce/correlation for id_token validation).</summary>
public sealed record SiAuthorizeResult
{
    /// <summary>The synchronous gateway response.</summary>
    public required SiAuthorizeResponse Response { get; init; }

    /// <summary>The request object that was sent — persist its <c>Nonce</c>/<c>CorrelationId</c> to validate the returned id_token.</summary>
    public required BuiltRequestObject Request { get; init; }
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

    /// <summary>Builds the SP's published JWKS (the public half of the signing key) for the SP's JWKS endpoint.</summary>
    public MtsJsonWebKeySet BuildPublishedJwks() =>
        MtsJsonWebKeySet.ForRsaPublicKey(_options.SigningKey, _options.SigningKeyId);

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

        var response = await PostJsonAsync<SiAuthorizeResponse>(
            new Uri(_options.BaseAddress, MtsIdConstants.SiAuthorizePath), body, cancellationToken).ConfigureAwait(false);

        return new SiAuthorizeResult { Response = response, Request = request };
    }

    /// <summary>
    /// Submits the user-entered SMS code to the dynamic <c>smsotp_endpoint</c> from an
    /// <see cref="MtsSmsOtpNotification"/>. Returns when Mobile ID accepts the code (HTTP 200).
    /// </summary>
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

    /// <summary>Fetches the MTS public JWKS used to verify id_token signatures.</summary>
    public async Task<MtsJsonWebKeySet> GetJwksAsync(CancellationToken cancellationToken = default)
    {
        var uri = new Uri(_options.BaseAddress, MtsIdConstants.JwksPath);
        using var httpRequest = new HttpRequestMessage(HttpMethod.Get, uri);
        httpRequest.Headers.UserAgent.ParseAdd(UserAgent);

        var (status, payload) = await SendAsync(httpRequest, cancellationToken).ConfigureAwait(false);
        if (!status.IsSuccess())
        {
            throw ToApiException(MtsIdConstants.JwksPath, status, payload);
        }

        return Deserialize<MtsJsonWebKeySet>(MtsIdConstants.JwksPath, status, payload)!;
    }

    private async Task<TResponse> PostJsonAsync<TResponse>(Uri uri, IReadOnlyDictionary<string, object?> body, CancellationToken cancellationToken)
    {
        using var httpRequest = new HttpRequestMessage(HttpMethod.Post, uri)
        {
            Content = new StringContent(JsonSerializer.Serialize(body, MtsIdJson.Options), Encoding.UTF8, "application/json")
        };
        httpRequest.Headers.UserAgent.ParseAdd(UserAgent);

        var (status, payload) = await SendAsync(httpRequest, cancellationToken).ConfigureAwait(false);
        if (!status.IsSuccess())
        {
            throw ToApiException(uri.AbsolutePath, status, payload);
        }

        return Deserialize<TResponse>(uri.AbsolutePath, status, payload)!;
    }

    private async Task<(HttpStatusCode Status, string Body)> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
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
            return (response.StatusCode, content);
        }
    }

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

    private MtsIdApiException ToApiException(string endpoint, HttpStatusCode status, string body)
    {
        string? error = null;
        string? description = null;
        try
        {
            using var doc = JsonDocument.Parse(body);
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
            }
        }
        catch (JsonException)
        {
            // Non-JSON error body — surface the raw preview via the message.
        }

        return new MtsIdApiException(
            $"MTS Mobile ID {endpoint} returned HTTP {(int)status}{(error is null ? string.Empty : $" ({error})")}.",
            error, description ?? (error is null ? Preview(body) : null), status);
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
