using System.Collections.Immutable;
using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.Globalization;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication.OAuth;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Tasselli.Application.Security.OpenIdConnect;

namespace Tasselli.Authentication.OpenIdConnect;

// The item holding the request's CapturedTokens, removed by the bridge in a
// finally and by the handlers' remote failure. Apart from ProviderTokenCapture
// so that a host without retention never creates its meter.
internal static class ProviderTokenItem
{
    internal static readonly object Key = new();

    internal static void Drop(HttpContext http) => http.Items.Remove(Key);
}

// The redirect flow keeps what a token endpoint returned in one private
// request item, from the handler's token event to the bridge, and never
// anywhere else: not the properties, the ticket, a cookie or a log. The
// sinks run after the product's completion returned; nothing here can fail
// a login, and every outcome is counted by code.
internal static partial class ProviderTokenCapture
{
    private const int MaximumToken = 16_384;
    private const int MaximumScopes = 64;
    private const long MaximumExpiresIn = 315_360_000;

    // Each sink runs on its own budget, not on RequestAborted: the tokens of
    // a completed login are delivered even when the client went away.
    private static readonly TimeSpan SinkBudget = TimeSpan.FromSeconds(10);

    private static readonly Meter Telemetry = new("Tasselli.Authentication");

    private static readonly Counter<long> Captures =
        Telemetry.CreateCounter<long>(
            "tasselli.provider_tokens.captures",
            description: "Provider token captures after a completed login or link, by origin and outcome."
        );

    // Called from the handler's token event, after the ID token validated.
    internal static void FromOpenIdConnect(
        TokenValidatedContext context,
        ProviderTokenRetention retention,
        string clientId,
        ImmutableArray<string> requestedScopes
    )
    {
        if (
            retention == ProviderTokenRetention.None
            || OidcLoginBridge.IsReauthentication(context.Properties)
        )
        {
            return;
        }
        OpenIdConnectMessage? response = context.TokenEndpointResponse;
        context.HttpContext.Items[ProviderTokenItem.Key] = new CapturedTokens(
            clientId,
            response?.RefreshToken,
            response?.AccessToken,
            response?.ExpiresIn,
            response?.Scope,
            requestedScopes
        );
    }

    // Called from the OAuth 2 handler's ticket event. Generic OAuth 2
    // providers have no reauthentication.
    internal static void FromOAuth(
        OAuthCreatingTicketContext context,
        ProviderTokenRetention retention,
        string clientId,
        ImmutableArray<string> requestedScopes
    )
    {
        if (retention == ProviderTokenRetention.None)
        {
            return;
        }
        string? scope = null;
        if (
            context.TokenResponse.Response?.RootElement
                is { ValueKind: JsonValueKind.Object } root
            && root.TryGetProperty("scope", out JsonElement value)
            && value.ValueKind == JsonValueKind.String
        )
        {
            scope = value.GetString();
        }
        context.HttpContext.Items[ProviderTokenItem.Key] = new CapturedTokens(
            clientId,
            context.RefreshToken,
            context.AccessToken,
            context.TokenResponse.ExpiresIn,
            scope,
            requestedScopes
        );
    }

    // Called after the product's completion returned, for a Login or Link
    // that completed. Takes the item out of the request first. Never throws.
    internal static async Task DeliverAsync(
        HttpContext http,
        TimeProvider clock,
        ProviderTokenRetention retention,
        ProviderAccountKey account,
        OidcLoginContext context
    )
    {
        if (retention == ProviderTokenRetention.None)
        {
            return;
        }
        http.Items.TryGetValue(ProviderTokenItem.Key, out object? item);
        ProviderTokenItem.Drop(http);
        if (context.Purpose == OidcLoginPurpose.Reauthenticate)
        {
            return;
        }
        await FinishAsync(
            http,
            clock,
            retention,
            account,
            context,
            item as CapturedTokens,
            ProviderTokenOrigin.Redirect
        );
    }

    // Counts, logs and delivers one capture. Never throws.
    private static async Task FinishAsync(
        HttpContext http,
        TimeProvider clock,
        ProviderTokenRetention retention,
        ProviderAccountKey account,
        OidcLoginContext context,
        CapturedTokens? captured,
        ProviderTokenOrigin origin
    )
    {
        string outcome;
        try
        {
            outcome = await RunAsync(
                http,
                clock,
                retention,
                account,
                context,
                captured,
                origin
            );
        }
        catch (Exception)
        {
            outcome = "sink-failed";
        }
        Count(origin, outcome);
        if (outcome != "delivered")
        {
            Log(http, account.ProviderId, outcome);
        }
    }

    private static string OriginTag(ProviderTokenOrigin origin) =>
        origin == ProviderTokenOrigin.Redirect ? "redirect" : "native-code";

    private static void Count(
        ProviderTokenOrigin origin,
        string outcome,
        long value = 1
    ) =>
        Captures.Add(
            value,
            new TagList
            {
                { "origin", OriginTag(origin) },
                { "outcome", outcome },
            }
        );

    private static void Log(HttpContext http, string providerId, string outcome)
    {
        if (Logger(http) is not { } logger)
        {
            return;
        }
        if (outcome == "no-token")
        {
            LogNoToken(logger, providerId);
        }
        else
        {
            LogFailed(logger, providerId, outcome);
        }
    }

    private static async Task<string> RunAsync(
        HttpContext http,
        TimeProvider clock,
        ProviderTokenRetention retention,
        ProviderAccountKey account,
        OidcLoginContext context,
        CapturedTokens? captured,
        ProviderTokenOrigin origin
    )
    {
        if (captured is null)
        {
            return "no-token";
        }
        DateTimeOffset received = clock.GetUtcNow().ToUniversalTime();
        int invalid = 0;
        string? refresh = Bounded(captured.RefreshToken, ref invalid);
        string? access = Bounded(captured.AccessToken, ref invalid);
        bool expires = !string.IsNullOrEmpty(captured.ExpiresIn);
        DateTimeOffset? expiresAt = null;
        ImmutableArray<string> scopes = [];
        if (retention == ProviderTokenRetention.Revocation)
        {
            // A short-lived access token is no revocation material: once it
            // expires the provider answers the revocation as invalid.
            access = refresh is null && !expires ? access : null;
        }
        else
        {
            if (
                expires
                && long.TryParse(
                    captured.ExpiresIn,
                    NumberStyles.None,
                    CultureInfo.InvariantCulture,
                    out long seconds
                )
                && seconds <= MaximumExpiresIn
            )
            {
                expiresAt = received.AddSeconds(seconds);
            }
            else if (expires)
            {
                invalid++;
            }
            scopes = Scopes(captured, ref invalid);
        }
        if (invalid > 0)
        {
            Count(origin, "invalid", invalid);
        }
        if (refresh is null && access is null)
        {
            return "no-token";
        }
        var tokens = new ProviderTokens(
            account,
            captured.ClientId,
            context.Purpose,
            context.ContextId,
            origin,
            received,
            http.RequestServices.GetService<ProviderTokenSubject>()?.Subject,
            refresh,
            access,
            expiresAt,
            scopes
        );
        bool failed = false;
        int called = 0;
        try
        {
            foreach (
                IProviderTokenSink sink in http.RequestServices.GetServices<IProviderTokenSink>()
            )
            {
                called++;
                try
                {
                    using var budget = new CancellationTokenSource(
                        SinkBudget,
                        clock
                    );
                    await sink.AcceptAsync(tokens, budget.Token);
                }
                catch (Exception)
                {
                    failed = true;
                }
            }
        }
        catch (Exception)
        {
            failed = true;
        }
        return failed || called == 0 ? "sink-failed" : "delivered";
    }

    private static string? Bounded(string? value, ref int invalid)
    {
        if (string.IsNullOrEmpty(value))
        {
            return null;
        }
        if (value.Length > MaximumToken || value.Any(char.IsControl))
        {
            invalid++;
            return null;
        }
        return value;
    }

    // The granted scopes, else the requested ones. A granted list outside
    // the bounds is dropped, never replaced by the requested one.
    private static ImmutableArray<string> Scopes(
        CapturedTokens captured,
        ref int invalid
    )
    {
        if (string.IsNullOrEmpty(captured.Scope))
        {
            return captured.RequestedScopes.IsDefault
                ? []
                : captured.RequestedScopes;
        }
        string[] granted = captured.Scope.Split(
            ' ',
            StringSplitOptions.RemoveEmptyEntries
        );
        if (
            granted.Length > MaximumScopes
            || granted.Any(scope => !OidcProvider.ValidScope(scope))
        )
        {
            invalid++;
            return [];
        }
        return [.. granted];
    }

    private static ILogger? Logger(HttpContext http) =>
        http
            .RequestServices.GetService<ILoggerFactory>()
            ?.CreateLogger(
                "Tasselli.Authentication.OpenIdConnect.ProviderTokens"
            );

    [LoggerMessage(
        Level = LogLevel.Information,
        Message = "The token response of {ProviderId} had no token to keep."
    )]
    private static partial void LogNoToken(ILogger logger, string providerId);

    [LoggerMessage(
        Level = LogLevel.Warning,
        Message = "Provider tokens of {ProviderId} were not delivered: {Outcome}."
    )]
    private static partial void LogFailed(
        ILogger logger,
        string providerId,
        string outcome
    );

    // What the token endpoint returned, between the handler's event and the
    // bridge. ToString says nothing about it, and the tokens are not public,
    // so a log that destructures the request items does not read them.
    internal sealed class CapturedTokens(
        string clientId,
        string? refreshToken,
        string? accessToken,
        string? expiresIn,
        string? scope,
        ImmutableArray<string> requestedScopes
    )
    {
        public string ClientId { get; } = clientId;
        public string? ExpiresIn { get; } = expiresIn;
        public string? Scope { get; } = scope;
        public ImmutableArray<string> RequestedScopes { get; } =
            requestedScopes;
        internal string? RefreshToken { get; } = refreshToken;
        internal string? AccessToken { get; } = accessToken;

        public override string ToString() => "[captured provider tokens]";
    }
}
