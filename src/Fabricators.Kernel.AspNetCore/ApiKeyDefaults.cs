namespace Fabricators.Kernel.AspNetCore;

/// <summary>
/// Defaults for the API key authentication scheme. A caller can override both
/// through <see cref="ApiKeyAuthenticationExtensions.AddApiKey(Microsoft.AspNetCore.Authentication.AuthenticationBuilder, string, System.Action{ApiKeyAuthenticationOptions})"/>
/// and <see cref="ApiKeyAuthenticationOptions.HeaderName"/>.
/// </summary>
public static class ApiKeyDefaults
{
    /// <summary>The scheme name registered when <c>AddApiKey</c> is called without one.</summary>
    public const string AuthenticationScheme = "ApiKey";

    /// <summary>The request header the presented key is read from when none is configured.</summary>
    public const string HeaderName = "X-Api-Key";
}
