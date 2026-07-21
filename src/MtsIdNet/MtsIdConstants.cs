namespace MtsIdNet;

/// <summary>
/// Well-known constant values from the MTS Mobile ID API (base URLs, OIDC scopes, <c>acr</c>/<c>amr</c>
/// values and protocol literals).
/// </summary>
public static class MtsIdConstants
{
    /// <summary>The production base URL of the MTS Mobile ID gateway (also the required <c>aud</c> of the request object).</summary>
    public const string ProductionBaseUrl = "https://idgw.mobileid.mts.ru";

    /// <summary>Where to report an unmapped protocol value (e.g. a new <c>amr</c>/<c>acr</c>/match status).</summary>
    public const string IssueUrl = "https://github.com/ai-iskuzhin/MtsIdNet/issues/new";

    /// <summary>The <c>response_type</c> for the server-initiated (CIBA) flow. The only supported value.</summary>
    public const string ResponseType = "mc_si_async_code";

    /// <summary>The Mobile Connect API <c>version</c> claim placed in the request object. The only supported value.</summary>
    public const string Version = "mc_si_r2_v1.0";

    /// <summary>Relative path of the server-initiated authorization endpoint (<c>POST</c>).</summary>
    public const string SiAuthorizePath = "/oidc/si-authorize";

    /// <summary>Relative path of the MTS public JWKS used to verify the <c>id_token</c> signature.</summary>
    public const string JwksPath = "/oidc/jwks";

    /// <summary>Relative path of the OpenID Connect discovery document.</summary>
    public const string OpenIdConfigurationPath = "/.well-known/openid-configuration";

    /// <summary>Relative path of the identity-data (premiuminfo) endpoint.</summary>
    public const string PremiumInfoPath = "/oidc/premiuminfo";

    /// <summary>Relative path of the KYC data-verification endpoint.</summary>
    public const string KycMatchPath = "/oidc/kyc-match-split";

    /// <summary>Response header carrying Mobile ID's per-request id (quote it to Mobile ID technical support).</summary>
    public const string RequestIdHeader = "X-Mobileid-Request-Id";

    /// <summary>Response header carrying Mobile ID's per-transaction id (quote it to Mobile ID technical support).</summary>
    public const string TransactionIdHeader = "X-Mobileid-Transaction-Id";

    /// <summary>
    /// The placeholder value carried in an SMS-OTP <c>send</c> template that the SP replaces with the code
    /// the user entered. This is the value the Mobile ID docs use in their example; the field name (and
    /// nesting) around it is operator-specific.
    /// </summary>
    public const string SmsOtpCodePlaceholder = "enter_otp_code";

    /// <summary>OIDC scopes recognised by Mobile ID. Combine <see cref="OpenId"/> with one tariff scope.</summary>
    public static class Scopes
    {
        /// <summary>Required OpenID Connect base scope.</summary>
        public const string OpenId = "openid";

        /// <summary>Authentication only (returns the user's <c>sub</c>); tariff "Номер телефона".</summary>
        public const string Authn = "mc_authn";

        /// <summary>Phone-number identity.</summary>
        public const string IdentityPhoneNumber = "mc_identity_phonenumber";

        /// <summary>Basic identity: name, birth date, gender, e-mail.</summary>
        public const string IdentityBasic = "mc_identity_basic";

        /// <summary>Basic identity plus postal address.</summary>
        public const string IdentityBasicAddress = "mc_identity_basic_address";

        /// <summary>Full identity: address tier plus passport data.</summary>
        public const string IdentityFull = "mc_identity_full";

        /// <summary>KYC verification: full tier plus passport data.</summary>
        public const string KycPlain = "mc_kyc_plain";
    }

    /// <summary>Authentication trust levels for the <c>acr_values</c> request claim (space-separated, priority order).</summary>
    public static class AcrValues
    {
        /// <summary>Seamless, PUSH-OK, USSD-OK, SMS-OTP, SMS-URL.</summary>
        public const string Standard = "2";

        /// <summary>PUSH-PIN.</summary>
        public const string PushPin = "3";
    }
}
