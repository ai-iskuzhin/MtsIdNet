using System.Net;

namespace MtsIdNet;

/// <summary>Base type for every error raised by the MtsIdNet SDK.</summary>
public abstract class MtsIdException : Exception
{
    /// <summary>Initializes the exception with a message.</summary>
    /// <param name="message">The error message.</param>
    protected MtsIdException(string message) : base(message)
    {
    }

    /// <summary>Initializes the exception with a message and an inner exception.</summary>
    /// <param name="message">The error message.</param>
    /// <param name="innerException">The underlying cause.</param>
    protected MtsIdException(string message, Exception? innerException) : base(message, innerException)
    {
    }
}

/// <summary>A transport-level failure: DNS, TLS, connection or timeout — no usable HTTP response was received.</summary>
public sealed class MtsIdTransportException : MtsIdException
{
    /// <summary>Initializes the exception.</summary>
    /// <param name="message">The error message.</param>
    /// <param name="innerException">The underlying network exception.</param>
    public MtsIdTransportException(string message, Exception innerException) : base(message, innerException)
    {
    }
}

/// <summary>A protocol-level failure: a response was received but could not be understood (non-JSON, empty, unexpected status).</summary>
public sealed class MtsIdProtocolException : MtsIdException
{
    /// <summary>Initializes the exception.</summary>
    /// <param name="message">The error message.</param>
    /// <param name="statusCode">The HTTP status code, if any.</param>
    /// <param name="responseBodyPreview">A truncated copy of the response body for diagnostics.</param>
    /// <param name="innerException">The underlying parse exception, if any.</param>
    public MtsIdProtocolException(
        string message,
        HttpStatusCode? statusCode = null,
        string? responseBodyPreview = null,
        Exception? innerException = null) : base(message, innerException)
    {
        StatusCode = statusCode;
        ResponseBodyPreview = responseBodyPreview;
    }

    /// <summary>The HTTP status code returned, if a response was received.</summary>
    public HttpStatusCode? StatusCode { get; }

    /// <summary>A truncated copy of the response body, when available.</summary>
    public string? ResponseBodyPreview { get; }
}

/// <summary>
/// A business error returned by Mobile ID — an OAuth2/OIDC error response (e.g. <c>invalid_request</c>).
/// </summary>
public sealed class MtsIdApiException : MtsIdException
{
    /// <summary>Initializes the exception.</summary>
    /// <param name="message">The error message.</param>
    /// <param name="error">The OAuth2 <c>error</c> code.</param>
    /// <param name="errorDescription">The OAuth2 <c>error_description</c>.</param>
    /// <param name="statusCode">The HTTP status code.</param>
    public MtsIdApiException(string message, string? error, string? errorDescription, HttpStatusCode statusCode)
        : base(message)
    {
        Error = error;
        ErrorDescription = errorDescription;
        StatusCode = statusCode;
    }

    /// <summary>The OAuth2 <c>error</c> code (e.g. <c>invalid_request</c>, <c>invalid_client</c>).</summary>
    public string? Error { get; }

    /// <summary>The human-readable <c>error_description</c>.</summary>
    public string? ErrorDescription { get; }

    /// <summary>The HTTP status code returned with the error.</summary>
    public HttpStatusCode StatusCode { get; }

    /// <summary>
    /// The <c>X-Mobileid-Request-Id</c> response header, when present — the per-request id to quote to
    /// Mobile ID technical support.
    /// </summary>
    public string? RequestId { get; init; }

    /// <summary>
    /// The <c>X-Mobileid-Transaction-Id</c> response header, when present — the per-transaction id to
    /// quote to Mobile ID technical support.
    /// </summary>
    public string? TransactionId { get; init; }

    /// <summary>
    /// For an SMS-OTP verify error, the <c>retry_count</c> the gateway reports (remaining code attempts),
    /// when present. Null for endpoints that don't return it.
    /// </summary>
    public int? RetryCount { get; init; }
}

/// <summary>
/// Mobile ID returned a value for a fixed-set field (<c>amr</c>, <c>acr</c>, KYC match status, …) that
/// this SDK version does not map. The message links the issue tracker so the gap can be reported.
/// </summary>
public sealed class MtsIdUnsupportedValueException : MtsIdException
{
    /// <summary>Initializes the exception for an unmapped <paramref name="value"/> of <paramref name="field"/>.</summary>
    /// <param name="field">The protocol field name (e.g. <c>amr</c>).</param>
    /// <param name="value">The unrecognised wire value.</param>
    public MtsIdUnsupportedValueException(string field, string? value)
        : base($"Unsupported {field} value '{value}'. MtsIdNet does not map this Mobile ID value yet — " +
               $"please report it at {MtsIdConstants.IssueUrl}")
    {
        Field = field;
        Value = value;
    }

    /// <summary>The protocol field that carried the unmapped value.</summary>
    public string Field { get; }

    /// <summary>The unrecognised wire value.</summary>
    public string? Value { get; }
}

/// <summary>The id_token failed validation (bad signature, wrong issuer/audience, expired, nonce mismatch, …).</summary>
public sealed class MtsIdTokenValidationException : MtsIdException
{
    /// <summary>Initializes the exception.</summary>
    /// <param name="message">What failed validation.</param>
    public MtsIdTokenValidationException(string message) : base(message)
    {
    }
}
