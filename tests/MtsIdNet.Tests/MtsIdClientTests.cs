using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using MtsIdNet;

namespace MtsIdNet.Tests;

public sealed class MtsIdClientTests
{
    private static MtsIdClient NewClient(HttpMessageHandler handler, RSA rsa) =>
        new(new HttpClient(handler), new MtsIdClientOptions
        {
            ClientId = "mts_test_service",
            SigningKey = rsa,
            SigningKeyId = "rsa_kid",
            NotificationUri = "https://service-provider.io/notification_uri/"
        });

    private static RequestObjectParameters Params() => new()
    {
        Scope = "openid mc_authn",
        LoginHint = "MSISDN:79150000000",
        ClientNotificationToken = "tok"
    };

    [Fact]
    public async Task SiAuthorize_posts_signed_request_object_and_parses_response()
    {
        using var rsa = RSA.Create(2048);
        using var handler = new RecordingHandler("""
            {"auth_req_id":"020ce831-a6cb-495b-b78e-b39753ae9d79","expires_in":140,"correlation_id":"c-1"}
            """);

        var result = await NewClient(handler, rsa).SiAuthorizeAsync(Params());

        Assert.Equal("020ce831-a6cb-495b-b78e-b39753ae9d79", result.Response.AuthReqId);
        Assert.Equal(140, result.Response.ExpiresIn);
        Assert.EndsWith("/oidc/si-authorize", handler.RequestUri!.AbsolutePath);

        using var sent = JsonDocument.Parse(handler.Body!);
        Assert.Equal("mts_test_service", sent.RootElement.GetProperty("client_id").GetString());
        Assert.Equal("mc_si_async_code", sent.RootElement.GetProperty("response_type").GetString());
        Assert.Equal(3, sent.RootElement.GetProperty("request").GetString()!.Split('.').Length); // a JWT
        Assert.Equal(result.Request.CorrelationId, sent.RootElement.GetProperty("correlation_id").GetString());
    }

    [Fact]
    public async Task SiAuthorize_maps_oauth_error_to_api_exception()
    {
        using var rsa = RSA.Create(2048);
        using var handler = new RecordingHandler(
            """{"error":"invalid_request","error_description":"required parameter \"notification_uri\" is missing or empty"}""",
            HttpStatusCode.BadRequest);

        var ex = await Assert.ThrowsAsync<MtsIdApiException>(() => NewClient(handler, rsa).SiAuthorizeAsync(Params()));

        Assert.Equal(HttpStatusCode.BadRequest, ex.StatusCode);
        Assert.Equal("invalid_request", ex.Error);
        Assert.Contains("notification_uri", ex.ErrorDescription);
    }

    [Fact]
    public async Task VerifySmsCode_posts_code_to_the_dynamic_endpoint()
    {
        using var rsa = RSA.Create(2048);
        using var handler = new RecordingHandler("", HttpStatusCode.OK);

        await NewClient(handler, rsa).VerifySmsCodeAsync("https://idgw.mobileid.mts.ru/verify/abc", "8492");

        Assert.Equal("https://idgw.mobileid.mts.ru/verify/abc", handler.RequestUri!.ToString());
        using var sent = JsonDocument.Parse(handler.Body!);
        Assert.Equal("8492", sent.RootElement.GetProperty("verify_code").GetString());
    }

    [Fact]
    public async Task SiAuthorize_exposes_mobileid_support_headers()
    {
        using var rsa = RSA.Create(2048);
        using var handler = new RecordingHandler(
            """{"auth_req_id":"a1","expires_in":140}""",
            HttpStatusCode.OK,
            new Dictionary<string, string>
            {
                ["X-Mobileid-Request-Id"] = "req-123",
                ["X-Mobileid-Transaction-Id"] = "txn-456"
            });

        var result = await NewClient(handler, rsa).SiAuthorizeAsync(Params());

        Assert.Equal("req-123", result.RequestId);
        Assert.Equal("txn-456", result.TransactionId);
    }

    [Fact]
    public async Task VerifySmsCode_maps_error_with_retry_count_and_support_headers()
    {
        using var rsa = RSA.Create(2048);
        using var handler = new RecordingHandler(
            """{"error":"invalid_request","error_description":"invalid otp code","retry_count":2}""",
            HttpStatusCode.BadRequest,
            new Dictionary<string, string>
            {
                ["X-Mobileid-Request-Id"] = "req-9",
                ["X-Mobileid-Transaction-Id"] = "txn-9"
            });

        var ex = await Assert.ThrowsAsync<MtsIdApiException>(
            () => NewClient(handler, rsa).VerifySmsCodeAsync("https://idgw.mobileid.mts.ru/verify/abc", "0000"));

        Assert.Equal("invalid_request", ex.Error);
        Assert.Equal(2, ex.RetryCount);
        Assert.Equal("req-9", ex.RequestId);
        Assert.Equal("txn-9", ex.TransactionId);
    }

    [Fact]
    public void MtsNotification_parses_failure_scenario_and_reports_not_success()
    {
        var note = JsonSerializer.Deserialize<MtsNotification>(
            """{"auth_req_id":"a1","error":"access_denied","error_description":"client timeout","correlation_id":"c1"}""");

        Assert.NotNull(note);
        Assert.False(note!.IsSuccess);
        Assert.Equal("access_denied", note.Error);
        Assert.Equal("client timeout", note.ErrorDescription);
        Assert.Null(note.IdToken);
    }

    [Fact]
    public async Task VerifySmsCode_with_notification_replaces_placeholder_in_flat_send()
    {
        using var rsa = RSA.Create(2048);
        using var handler = new RecordingHandler("", HttpStatusCode.OK);

        var note = JsonSerializer.Deserialize<MtsSmsOtpNotification>(
            """{"auth_req_id":"a1","smsotp_endpoint":"https://idgw.mobileid.mts.ru/verify/xyz","send":{"otp":"enter_otp_code"}}""")!;

        await NewClient(handler, rsa).VerifySmsCodeAsync(note, "4321");

        Assert.Equal("https://idgw.mobileid.mts.ru/verify/xyz", handler.RequestUri!.ToString());
        using var sent = JsonDocument.Parse(handler.Body!);
        Assert.Equal("4321", sent.RootElement.GetProperty("otp").GetString());   // operator's field name preserved, placeholder replaced
        Assert.False(sent.RootElement.TryGetProperty("verify_code", out _));      // not the hardcoded default
    }

    [Fact]
    public async Task VerifySmsCode_with_notification_replaces_placeholder_in_arbitrary_nested_send()
    {
        using var rsa = RSA.Create(2048);
        using var handler = new RecordingHandler("", HttpStatusCode.OK);

        var note = JsonSerializer.Deserialize<MtsSmsOtpNotification>(
            """{"smsotp_endpoint":"https://idgw.mobileid.mts.ru/verify/xyz","send":{"data":{"code":"enter_otp_code"},"channel":"sms"}}""")!;

        await NewClient(handler, rsa).VerifySmsCodeAsync(note, "9876");

        using var sent = JsonDocument.Parse(handler.Body!);
        Assert.Equal("9876", sent.RootElement.GetProperty("data").GetProperty("code").GetString()); // placeholder replaced at depth
        Assert.Equal("sms", sent.RootElement.GetProperty("channel").GetString());                   // sibling fields kept verbatim
    }

    [Fact]
    public async Task Transport_failure_becomes_transport_exception()
    {
        using var rsa = RSA.Create(2048);
        using var handler = new ThrowingHandler();

        await Assert.ThrowsAsync<MtsIdTransportException>(() => NewClient(handler, rsa).SiAuthorizeAsync(Params()));
    }

    private sealed class RecordingHandler(
        string responseBody,
        HttpStatusCode statusCode = HttpStatusCode.OK,
        IReadOnlyDictionary<string, string>? responseHeaders = null) : HttpMessageHandler
    {
        public Uri? RequestUri { get; private set; }
        public string? Body { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            RequestUri = request.RequestUri;
            Body = request.Content is null ? null : await request.Content.ReadAsStringAsync(cancellationToken);
            var response = new HttpResponseMessage(statusCode) { Content = new StringContent(responseBody) };
            if (responseHeaders is not null)
            {
                foreach (var header in responseHeaders)
                {
                    response.Headers.TryAddWithoutValidation(header.Key, header.Value);
                }
            }

            return response;
        }
    }

    private sealed class ThrowingHandler : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            throw new HttpRequestException("connection refused");
    }
}
