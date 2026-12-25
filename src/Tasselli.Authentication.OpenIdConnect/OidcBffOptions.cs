using System.Collections.Immutable;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;

namespace Tasselli.Authentication.OpenIdConnect;

/// <summary>
/// Fixed server configuration. The BFF strips PublicPathBase before proxying;
/// it forwards Set-Cookie on the public response without changing host-only scope.
/// </summary>
public sealed record OidcBffOptions(
    Uri PublicOrigin,
    string PublicPathBase = ""
)
{
    /// <summary>Additional trusted public BFF origins sharing PublicPathBase.</summary>
    public ImmutableArray<Uri> AdditionalPublicOrigins { get; init; } = [];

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
            || !ValidOrigins(PublicOrigin, AdditionalPublicOrigins)
        )
        {
            throw new ArgumentException("Invalid public BFF origin or prefix.");
        }
    }

    internal static bool ValidOrigins(
        Uri primary,
        ImmutableArray<Uri> additional
    ) =>
        !additional.IsDefault
        && additional.Length <= 31
        && additional.All(ValidOrigin)
        && additional
            .Prepend(primary)
            .Select(origin => origin.AbsoluteUri)
            .Distinct(StringComparer.Ordinal)
            .Count()
            == additional.Length + 1;

    internal Uri ResolvePublicOrigin(HttpContext http)
    {
        Uri? origin = AdditionalPublicOrigins
            .Prepend(PublicOrigin)
            .FirstOrDefault(candidate =>
                string.Equals(
                    http.Request.Host.Value,
                    candidate.Authority,
                    StringComparison.OrdinalIgnoreCase
                )
            );
        if (
            !http.Request.IsHttps
            || (http.Request.PathBase.Value ?? "") != PublicPathBase
            || origin is null
        )
        {
            throw new InvalidOperationException(
                "Authentication.ExternalRejected"
            );
        }
        return origin;
    }

    internal bool Contains(Uri? origin) =>
        origin is not null
        && AdditionalPublicOrigins
            .Prepend(PublicOrigin)
            .Any(allowed => allowed.AbsoluteUri == origin.AbsoluteUri);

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

    private static bool ValidOrigin(Uri? origin) =>
        origin is { IsAbsoluteUri: true }
        && origin.Scheme == Uri.UriSchemeHttps
        && origin.UserInfo.Length == 0
        && origin.AbsolutePath == "/"
        && origin.Query.Length == 0
        && origin.Fragment.Length == 0
        && origin.AbsoluteUri.Length <= 2048;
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
    public static IApplicationBuilder UseTasselliOidcBff(
        this IApplicationBuilder app,
        OidcBffOptions options,
        Func<HttpContext, CancellationToken, ValueTask<bool>> authenticateProxy
    ) =>
        app.UseTasselliOidcBff(options, authenticateProxy, (_, _) =>
            ValueTask.FromResult(options.PublicOrigin)
        );

    /// <summary>
    /// Select an allowlisted public origin only after authenticating the proxy.
    /// Map each verified BFF credential to its own origin; forwarded browser
    /// headers alone must never choose the public site.
    /// </summary>
    public static IApplicationBuilder UseTasselliOidcBff(
        this IApplicationBuilder app,
        OidcBffOptions options,
        Func<HttpContext, CancellationToken, ValueTask<bool>> authenticateProxy,
        Func<HttpContext, CancellationToken, ValueTask<Uri>> resolvePublicOrigin
    )
    {
        ArgumentNullException.ThrowIfNull(app);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(authenticateProxy);
        ArgumentNullException.ThrowIfNull(resolvePublicOrigin);
        options.Validate();
        return app.Use(
            async (http, next) =>
            {
                bool admitted;
                Uri? selected = null;
                try
                {
                    admitted = await authenticateProxy(
                        http,
                        http.RequestAborted
                    );
                    if (admitted)
                    {
                        selected = await resolvePublicOrigin(
                            http,
                            http.RequestAborted
                        );
                        admitted = options.Contains(selected);
                    }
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
                        new
                        {
                            code = "Authentication.BffRejected",
                            traceId = OidcTraceId.Get(http),
                        },
                        http.RequestAborted
                    );
                    return;
                }
                string scheme = http.Request.Scheme;
                HostString host = http.Request.Host;
                PathString pathBase = http.Request.PathBase;
                // The handlers build redirect_uri from the path base that the
                // authentication middleware saw. A WebApplication that does not
                // place it runs it first, before this one sets the public base.
                IAuthenticationFeature? authentication =
                    http.Features.Get<IAuthenticationFeature>();
                PathString original = authentication?.OriginalPathBase
                    ?? default;
                try
                {
                    http.Request.Scheme = Uri.UriSchemeHttps;
                    http.Request.Host = new HostString(selected!.Authority);
                    http.Request.PathBase = new PathString(
                        options.PublicPathBase
                    );
                    authentication?.OriginalPathBase = http.Request.PathBase;
                    await next(http);
                }
                finally
                {
                    http.Request.Scheme = scheme;
                    http.Request.Host = host;
                    http.Request.PathBase = pathBase;
                    authentication?.OriginalPathBase = original;
                }
            }
        );
    }
}
