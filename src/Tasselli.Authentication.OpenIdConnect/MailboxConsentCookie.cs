using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;

namespace Tasselli.Authentication.OpenIdConnect;

// A code nobody has used yet, with what the finish needs to use it.
internal sealed record MailboxConsentReturn(
    MailboxConsentState State,
    string Code,
    string Verifier,
    DateTimeOffset ReturnedAt
)
{
    public override string ToString() => "[mailbox consent return]";
}

// Keeps the code between the callback and the finish, in several cookies when
// it is too large for one. One flow for each browser: a second tab that comes
// back replaces the first.
internal sealed class MailboxConsentCookie(
    IDataProtectionProvider protection,
    TimeProvider clock
)
{
    internal const string Name = "__Host-tasselli.mailbox-finish";

    private const int MaximumLength = 24 * 1024;
    private static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(5);

    private readonly ChunkingCookieManager _cookies = new()
    {
        // A missing part reads as damage and not as an error.
        ThrowForPartialCookies = false,
    };
    private readonly IDataProtector _protector = protection.CreateProtector(
        "Tasselli.MailboxConsent.Finish",
        "v1"
    );

    internal void Write(HttpContext http, MailboxConsentReturn value) =>
        _cookies.AppendResponseCookie(
            http,
            Name,
            _protector.Protect(JsonSerializer.Serialize(value)),
            Options(value.ReturnedAt + Lifetime)
        );

    internal static bool IsPresent(HttpContext http) =>
        http.Request.Cookies.ContainsKey(Name);

    // Null when it is damaged, incomplete or too old.
    internal MailboxConsentReturn? Read(HttpContext http)
    {
        string? value = _cookies.GetRequestCookie(http, Name);
        if (value is null || value.Length > MaximumLength)
        {
            return null;
        }
        try
        {
            return
                JsonSerializer.Deserialize<MailboxConsentReturn>(
                    _protector.Unprotect(value)
                )
                    is { } returned
                && clock.GetUtcNow() - returned.ReturnedAt < Lifetime
                ? returned
                : null;
        }
        catch (Exception error)
            when (error
                    is CryptographicException
                        or JsonException
                        or FormatException
            )
        {
            return null;
        }
    }

    internal void Delete(HttpContext http) =>
        _cookies.DeleteCookie(http, Name, Options(null));

    // As the continuation cookie of a sign-in: the callback is a navigation
    // that began at the provider.
    private static CookieOptions Options(DateTimeOffset? expires) =>
        new()
        {
            HttpOnly = true,
            Secure = true,
            SameSite = SameSiteMode.Lax,
            Path = "/",
            Expires = expires,
            IsEssential = true,
        };
}
