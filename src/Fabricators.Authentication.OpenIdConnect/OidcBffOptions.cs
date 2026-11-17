using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;

namespace Fabricators.Authentication.OpenIdConnect;

/// <summary>
/// Fixed server configuration. The BFF strips PublicPathBase before proxying;
/// it forwards Set-Cookie on the public response without changing host-only scope.
/// </summary>
public sealed record OidcBffOptions(
    Uri PublicOrigin,
    string PublicPathBase = ""
)
{
    internal void Validate()
    {
        if (
            PublicOrigin is null
            || !PublicOrigin.IsAbsoluteUri
            || PublicOrigin.Scheme != Uri.UriSchemeHttps
            || PublicOrigin.AbsolutePath != "/"
            || PublicOrigin.UserInfo.Length != 0
            || PublicOrigin.Query.Length != 0
            || PublicOrigin.Fragment.Length != 0
            || !ValidPathBase(PublicPathBase)
        )
        {
            throw new ArgumentException("Invalid public BFF origin or prefix.");
        }
    }

    internal static bool ValidPathBase(string? value) =>
        value is not null
        && value.Length <= 128
        && (
            value.Length == 0
            || value[0] == '/'
                && value[^1] != '/'
                && !value.Contains("//", StringComparison.Ordinal)
                && value
                    .Skip(1)
                    .All(character =>
                        char.IsAsciiLetterOrDigit(character)
                        || character is '/' or '-' or '_'
                    )
        );
}

public static class OidcBffRegistration
{
    /// <summary>
    /// Install before authentication on the BFF-only pipeline. authenticateProxy
    /// must verify server-to-server provenance (mTLS or a verified credential),
    /// never browser cookies, Origin, Host, or caller-supplied forwarded headers.
    /// No request is passed downstream until that check succeeds. Product CSRF,
    /// callback correlation and local account/session admission remain mandatory.
    /// </summary>
    public static IApplicationBuilder UseFoundationOidcBff(
        this IApplicationBuilder app,
        OidcBffOptions options,
        Func<HttpContext, CancellationToken, ValueTask<bool>> authenticateProxy
    )
    {
        ArgumentNullException.ThrowIfNull(app);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(authenticateProxy);
        options.Validate();
        return app.Use(
            async (http, next) =>
            {
                bool admitted;
                try
                {
                    admitted = await authenticateProxy(
                        http,
                        http.RequestAborted
                    );
                }
                catch (Exception error)
                    when (error is not OperationCanceledException)
                {
                    admitted = false;
                }
                if (!admitted)
                {
                    http.Response.StatusCode = StatusCodes.Status403Forbidden;
                    http.Response.Headers.CacheControl = "no-store";
                    await http.Response.WriteAsJsonAsync(
                        new { code = "Authentication.BffRejected" },
                        http.RequestAborted
                    );
                    return;
                }
                string scheme = http.Request.Scheme;
                HostString host = http.Request.Host;
                PathString pathBase = http.Request.PathBase;
                try
                {
                    http.Request.Scheme = Uri.UriSchemeHttps;
                    http.Request.Host = new HostString(
                        options.PublicOrigin.Authority
                    );
                    http.Request.PathBase = new PathString(
                        options.PublicPathBase
                    );
                    await next(http);
                }
                finally
                {
                    http.Request.Scheme = scheme;
                    http.Request.Host = host;
                    http.Request.PathBase = pathBase;
                }
            }
        );
    }
}
