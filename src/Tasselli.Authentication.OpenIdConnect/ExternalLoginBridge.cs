using System.Globalization;
using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Kernel.Net;

namespace Tasselli.Authentication.OpenIdConnect;

/// <summary>Runtime OIDC/OAuth browser code-flow bridge. Never creates an application session directly.</summary>
public sealed partial class ExternalLoginBridge
{
    private const string IntentProperty = "tasselli.external.intent";
    private const string BindingProperty = "tasselli.external.provider";
    private const string OriginProperty = "tasselli.external.origin";
    private const string CookiePrefix = "__Host-tasselli.external.";
    private const string Scheme = "tasselli.external";
    private static readonly object IdentityKey = new();
    private readonly ExternalLoginHost _host;
    private readonly ExternalProviderTransport _transport;
    private readonly IExternalProviderSource _source;
    private readonly IExternalProviderSecretSource _secrets;
    private readonly IExternalLoginIntentStore _intents;
    private readonly IExternalLoginCompletion _completion;
    private readonly TimeProvider _clock;

    internal ExternalLoginBridge(
        ExternalLoginHost host,
        ExternalProviderTransport transport,
        IExternalProviderSource source,
        IExternalProviderSecretSource secrets,
        IExternalLoginIntentStore intents,
        IExternalLoginCompletion completion,
        TimeProvider clock
    )
    {
        _host = host;
        _transport = transport;
        _source = source;
        _secrets = secrets;
        _intents = intents;
        _completion = completion;
        _clock = clock;
    }

    /// <summary>
    /// The own path of a provider, without PublicPathBase. Its definition uses it when
    /// UseOwnCallback is true.
    /// </summary>
    public static string CallbackPathFor(ExternalProviderKey key) =>
        ExternalLoginRules.OwnCallback(key);

    public Task BeginAsync(
        HttpContext http,
        ExternalProviderKey key,
        OidcLoginContext context
    ) => BeginAsync(http, key, context, OidcBeginOptions.Default);

    /// <summary>
    /// Like the overload without options, which passes the defaults, and with a say in
    /// whether the provider shows the account chooser.
    /// </summary>
    public async Task BeginAsync(
        HttpContext http,
        ExternalProviderKey key,
        OidcLoginContext context,
        OidcBeginOptions options
    )
    {
        ArgumentNullException.ThrowIfNull(http);
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(options);
        Uri origin = RequireBegin(http);
        ValidateContext(context);
        await OidcImpersonation.RefuseLinkAsync(http, context);
        (
            ExternalProviderDefinition definition,
            ExternalProviderDriver driver,
            ExternalProviderBinding binding
        ) = await ResolveAsync(http, key, new());
        if (
            context.Purpose == OidcLoginPurpose.Reauthenticate
            && (
                !definition.SupportsReauthentication
                || driver.Protocol != ExternalLoginProtocol.OpenIdConnect
            )
        )
        {
            throw new InvalidOperationException(
                "Authentication.ReauthenticationUnavailable"
            );
        }

        bool choose = OidcLoginBridge.ChoosesAccount(
            options,
            context,
            definition.SupportsAccountChoice
        );
        await _completion.AuthorizeAsync(binding, context, http.RequestAborted);
        DateTimeOffset now = _clock.GetUtcNow().ToUniversalTime();
        string id = ExternalLoginRules.Secret(),
            browser = ExternalLoginRules.Secret();
        await _intents.CreateAsync(
            new(
                id,
                binding,
                ExternalLoginRules.Hash(browser),
                context,
                now,
                now + ExternalLoginRules.Lifetime
            ),
            http.RequestAborted
        );
        Secure(http);
        http.Response.Cookies.Append(
            CookiePrefix + id,
            browser,
            Cookie(now + ExternalLoginRules.Lifetime)
        );
        var properties = new AuthenticationProperties
        {
            IssuedUtc = now,
            ExpiresUtc = now + ExternalLoginRules.Lifetime,
        };
        properties.Items[IntentProperty] = id;
        properties.Items[OriginProperty] = origin.AbsoluteUri;
        properties.Items[BindingProperty] = JsonSerializer.Serialize(binding);
        properties.Items[OidcLoginBridge.ReauthenticationProperty] =
            context.Purpose == OidcLoginPurpose.Reauthenticate ? "1" : "0";
        if (choose)
        {
            properties.Items[OidcLoginBridge.AccountChoiceProperty] = "1";
        }
        IAuthenticationHandler handler = await HandlerAsync(
            http,
            definition,
            driver,
            binding,
            new()
        );
        await handler.ChallengeAsync(properties);
    }

    internal async Task CallbackAsync(HttpContext http)
    {
        Secure(http);
        bool reauthentication = false;
        ExternalLoginTestRun? test = null;
        ExternalLoginRun? run = null;
        ExternalProviderKey? key = null;
        try
        {
            RequireOrigin(http);
            IQueryCollection query = http.Request.Query;
            if (
                http.Request.ContentLength > CallbackBody.Maximum
                || http.Request.QueryString.Value?.Length > 32_768
                || query.Count > 16
                || query.Any(p =>
                    p.Value.Count != 1 || p.Value.ToString().Length > 16_384
                )
            )
            {
                throw ExternalLoginRules.Rejected();
            }

            string? state;
            // Null when the response names none; empty is a name, and refused.
            string? issuer;
            if (HttpMethods.IsPost(http.Request.Method))
            {
                if (query.Count != 0 || !http.Request.HasFormContentType)
                {
                    throw ExternalLoginRules.Rejected();
                }

                CallbackBody.Limit(http, 16_384);
                IFormCollection form = await http.Request.ReadFormAsync(
                    http.RequestAborted
                );
                if (
                    form.Files.Count != 0
                    || form.Any(p =>
                        p.Value.Count != 1 || p.Value.ToString().Length > 16_384
                    )
                    || form.ContainsKey("id_token")
                    || form.ContainsKey("access_token")
                    || form["code"].ToString().Length > 4096
                    || form.ContainsKey("code") == form.ContainsKey("error")
                )
                {
                    throw ExternalLoginRules.Rejected();
                }

                state = form["state"];
                issuer = form["iss"];
            }
            else
            {
                if (
                    !HttpMethods.IsGet(http.Request.Method)
                    || http.Request.ContentLength > 0
                    || http.Request.Headers.TransferEncoding.Count > 0
                    || query.ContainsKey("id_token")
                    || query.ContainsKey("access_token")
                    || query["code"].ToString().Length > 4096
                    || query.ContainsKey("code") == query.ContainsKey("error")
                )
                {
                    throw ExternalLoginRules.Rejected();
                }

                state = query["state"];
                issuer = query["iss"];
            }
            if (!ExternalLoginRules.Text(state, 16_384))
            {
                throw ExternalLoginRules.Rejected();
            }

            AuthenticationProperties properties = _host.State.Unprotect(state!)
                ?? throw ExternalLoginRules.Rejected();
            if (
                !properties.Items.TryGetValue(
                    OriginProperty,
                    out string? origin
                )
                || origin != RequireOrigin(http).AbsoluteUri
            )
            {
                throw ExternalLoginRules.Rejected();
            }
            reauthentication = OidcLoginBridge.IsReauthentication(properties);
            DateTimeOffset now = _clock.GetUtcNow().ToUniversalTime();
            if (
                properties.IssuedUtc is not { } issued
                || issued > now + ExternalLoginRules.ClockSkew
                || properties.ExpiresUtc is not { } expires
                || expires <= now
                || expires - issued > ExternalLoginRules.Lifetime
                || !properties.Items.TryGetValue(
                    BindingProperty,
                    out string? encoded
                )
                || encoded is null
                || encoded.Length > 4096
            )
            {
                throw ExternalLoginRules.Rejected();
            }

            ExternalProviderBinding expected =
                JsonSerializer.Deserialize<ExternalProviderBinding>(encoded)
                ?? throw ExternalLoginRules.Rejected();
            key = expected.Key;
            run = test = OpenTest(http, properties, expected);
            run ??= new();
            (
                ExternalProviderDefinition definition,
                ExternalProviderDriver driver,
                ExternalProviderBinding binding
            ) = await ResolveAsync(http, expected.Key, run);
            if (binding != expected)
            {
                throw ExternalLoginRules.Rejected();
            }

            run.Step = ExternalLoginTestFailure.Other;
            // The handler declines another path too, but only after the checks
            // of the method and of iss.
            if (!ExternalLoginRules.ArrivedAt(http.Request.Path, definition))
            {
                throw ExternalLoginRules.Rejected();
            }

            if (
                definition.UseFormPost
                != HttpMethods.IsPost(http.Request.Method)
            )
            {
                throw ExternalLoginRules.Rejected();
            }

            if (
                issuer is not null
                && !ExternalLoginRules.Issued(issuer, definition, driver)
            )
            {
                run.Step = ExternalLoginTestFailure.Issuer;
                throw ExternalLoginRules.Rejected();
            }

            IAuthenticationHandler handler = await HandlerAsync(
                http,
                definition,
                driver,
                binding,
                run
            );
            if (
                handler is not IAuthenticationRequestHandler remote
                || !await remote.HandleRequestAsync()
            )
            {
                throw ExternalLoginRules.Rejected();
            }
        }
        catch (Exception error)
            when ((
                    error is not OperationCanceledException
                    || !http.RequestAborted.IsCancellationRequested
                ) && !http.Response.HasStarted
            )
        {
            await (
                test is null
                    ? FailSignInAsync(http, key, run, null, reauthentication)
                    : FailTestAsync(http, test, null)
            );
        }
    }

    // The browser learns only that the sign-in was refused. The log names the
    // provider and the step, both of this host, and nothing the provider or the
    // browser sent. An answer whose state is not of this host names no provider.
    private static Task FailSignInAsync(
        HttpContext http,
        ExternalProviderKey? key,
        ExternalLoginRun? run,
        Exception? error,
        bool reauthentication = false
    )
    {
        if (
            key is not null
            && run is not null
            && !http.RequestAborted.IsCancellationRequested
        )
        {
            ExternalLoginTestFailure reason = Reason(run, error).Failure;
            // A person who changed their mind, or an old page.
            LogLevel level = reason
                is ExternalLoginTestFailure.Refused
                    or ExternalLoginTestFailure.Other
                ? LogLevel.Information
                : LogLevel.Warning;
            ILogger logger = http
                .RequestServices.GetRequiredService<ILoggerFactory>()
                .CreateLogger<ExternalLoginBridge>();
            LogRefused(logger, level, key.ProviderId, key.TenantId, reason);
        }
        return OidcLoginBridge.FailAsync(http, reauthentication);
    }

    [LoggerMessage(
        Message = "A sign-in through the external provider {ProviderId} of tenant '{TenantId}' was refused: {Reason}."
    )]
    private static partial void LogRefused(
        ILogger logger,
        LogLevel level,
        string providerId,
        string tenantId,
        ExternalLoginTestFailure reason
    );

    private async Task<(
        ExternalProviderDefinition,
        ExternalProviderDriver,
        ExternalProviderBinding
    )> ResolveAsync(
        HttpContext http,
        ExternalProviderKey key,
        ExternalLoginRun run
    )
    {
        ExternalLoginRules.ValidateKey(key);
        run.Step = ExternalLoginTestFailure.Other;
        ExternalProviderDefinition? found = await _source.GetAsync(
            key,
            http.RequestAborted
        );
        run.Step = ExternalLoginTestFailure.Configuration;
        return Admit(found, key, allowDisabled: run is ExternalLoginTestRun);
    }

    // Only a connection test may allow a disabled definition: it goes on with an
    // enabled copy, whose binding is the one after enabling.
    private (
        ExternalProviderDefinition,
        ExternalProviderDriver,
        ExternalProviderBinding
    ) Admit(
        ExternalProviderDefinition? definition,
        ExternalProviderKey key,
        bool allowDisabled
    )
    {
        if (
            definition is null
            || definition.Key != key
            || !_host.Drivers.TryGetValue(
                definition.DriverId,
                out ExternalProviderDriver? driver
            )
        )
        {
            throw ExternalLoginRules.Rejected();
        }

        if (definition.Scopes.IsDefault)
        {
            definition = definition with { Scopes = driver.DefaultScopes };
        }
        if (allowDisabled)
        {
            definition = definition with { Enabled = true };
        }
        ExternalLoginRules.Validate(definition, driver);
        if (definition.UseOwnCallback)
        {
            // Refuses an id without an own address before a sign-in begins.
            ExternalLoginRules.OwnCallback(definition.Key);
        }
        return (
            definition,
            driver,
            ExternalLoginRules.Bind(definition, driver)
        );
    }

    private async Task CompleteAsync(
        TicketReceivedContext ticket,
        ExternalProviderDefinition definition,
        ExternalProviderDriver driver,
        ExternalProviderBinding binding,
        ExternalLoginRun run
    )
    {
        try
        {
            await CompleteTicketAsync(ticket, definition, driver, binding, run);
        }
        finally
        {
            ProviderTokenItem.Drop(ticket.HttpContext);
        }
    }

    private async Task CompleteTicketAsync(
        TicketReceivedContext ticket,
        ExternalProviderDefinition definition,
        ExternalProviderDriver driver,
        ExternalProviderBinding binding,
        ExternalLoginRun run
    )
    {
        run.Step = ExternalLoginTestFailure.Other;
        HttpContext http = ticket.HttpContext;
        AuthenticationProperties properties = ticket.Properties
            ?? throw ExternalLoginRules.Rejected();
        if (
            !properties.Items.TryGetValue(IntentProperty, out string? id)
            || !ExternalLoginRules.IsSecret(id)
            || RequestCookies.Single(
                http.Request.Headers.Cookie,
                CookiePrefix + id
            )
                is not { } browser
            || !ExternalLoginRules.IsSecret(browser)
            || http.Items[IdentityKey] is not ExternalLoginIdentity identity
        )
        {
            throw ExternalLoginRules.Rejected();
        }

        (
            ExternalProviderDefinition _,
            ExternalProviderDriver _,
            ExternalProviderBinding? current
        ) = await ResolveAsync(http, definition.Key, run);
        if (current != binding)
        {
            throw ExternalLoginRules.Rejected();
        }

        run.Step = ExternalLoginTestFailure.Other;

        DateTimeOffset now = _clock.GetUtcNow().ToUniversalTime();
        string browserHash = ExternalLoginRules.Hash(browser!);
        // The clock of the node that began the sign-in may be ahead, and every
        // store refuses an intent of the future. The state, whose issue time
        // was checked, has whole seconds only.
        DateTimeOffset asOf = now;
        if (
            properties.IssuedUtc?.AddSeconds(1) is { } issued
            && issued > now
            && issued <= now + ExternalLoginRules.ClockSkew
        )
        {
            asOf = issued;
        }
        ExternalLoginIntent intent = await _intents.TryConsumeAsync(
            id!,
            binding,
            browserHash,
            asOf,
            http.RequestAborted
        ) ?? throw ExternalLoginRules.Rejected();
        if (
            intent.Id != id
            || intent.Provider != binding
            || intent.BrowserBindingHash != browserHash
            || intent.CreatedAt.Offset != TimeSpan.Zero
            || intent.ExpiresAt.Offset != TimeSpan.Zero
            || intent.CreatedAt > asOf
            || intent.ExpiresAt <= asOf
            || intent.ExpiresAt - intent.CreatedAt > ExternalLoginRules.Lifetime
        )
        {
            throw ExternalLoginRules.Rejected();
        }

        ValidateContext(intent.Context);
        ValidateIdentity(identity, definition, driver);
        if (
            OidcLoginBridge.IsReauthentication(properties)
            != (intent.Context.Purpose == OidcLoginPurpose.Reauthenticate)
        )
        {
            throw ExternalLoginRules.Rejected();
        }

        if (intent.Context.Purpose == OidcLoginPurpose.Reauthenticate)
        {
            ValidateReauthentication(definition, driver, intent, identity, now);
        }

        await _completion.AuthorizeAsync(
            binding,
            intent.Context,
            http.RequestAborted
        );
        await _completion.CompleteAsync(
            new(intent, identity, now),
            http.RequestAborted
        );
        await ProviderTokenCapture.DeliverAsync(
            http,
            _clock,
            driver.TokenRetention,
            ProviderAccountKey.Of(identity, driver.Protocol, binding),
            intent.Context
        );
        http.Response.Cookies.Delete(CookiePrefix + id, Cookie(now));
        ticket.HandleResponse();
        http.Response.Redirect(
            OidcReturnPaths.ToLocation(intent.Context.ReturnPath)
        );
    }

    private Uri RequireOrigin(HttpContext http) =>
        _host.Public.ResolvePublicOrigin(http);

    private Uri RequireBegin(HttpContext http)
    {
        Uri origin = RequireOrigin(http);
        if (
            !HttpMethods.IsPost(http.Request.Method)
            || !http.Request.HasJsonContentType()
            || http.Request.Headers.Origin.Count != 1
            || http.Request.Headers.Origin.ToString()
                != origin.GetLeftPart(UriPartial.Authority)
        )
        {
            throw ExternalLoginRules.Rejected();
        }

        return origin;
    }

    private static void ValidateContext(OidcLoginContext context)
    {
        if (
            !Enum.IsDefined(context.Purpose)
            || !ExternalLoginRules.Text(context.ContextId, 256)
            || !ExternalLoginRules.LocalPath(context.ReturnPath)
            || context.Purpose != OidcLoginPurpose.Reauthenticate
                && context.Reauthentication is not null
            || context.Purpose == OidcLoginPurpose.Reauthenticate
                && context.Reauthentication is null
        )
        {
            throw ExternalLoginRules.Rejected();
        }
    }

    private static void ValidateIdentity(
        ExternalLoginIdentity identity,
        ExternalProviderDefinition definition,
        ExternalProviderDriver driver
    )
    {
        if (
            identity.Protocol != driver.Protocol
            || identity.Issuer != definition.Issuer.OriginalString
            || !ExternalLoginRules.Text(identity.Subject, 256)
            || identity.Email is not null
                && !ExternalLoginRules.Text(identity.Email, 320)
            || identity.DisplayName is not null
                && !ExternalLoginRules.Text(identity.DisplayName, 512)
            || identity.PictureUrl is not null
                && !ExternalLoginRules.Https(identity.PictureUrl)
            || driver.Protocol == ExternalLoginProtocol.OAuth2
                && identity.ProviderAuthenticatedAt is not null
        )
        {
            throw ExternalLoginRules.Rejected();
        }
    }

    private static void ValidateReauthentication(
        ExternalProviderDefinition definition,
        ExternalProviderDriver driver,
        ExternalLoginIntent intent,
        ExternalLoginIdentity identity,
        DateTimeOffset now
    )
    {
        OidcReauthenticationContext binding = intent.Context.Reauthentication
            ?? throw ExternalLoginRules.Rejected();
        if (
            !definition.SupportsReauthentication
            || driver.Protocol != ExternalLoginProtocol.OpenIdConnect
            || binding.Subject is null
            || !ExternalLoginRules.Text(binding.Subject.Authority, 128)
            || binding.Subject.UserId == Guid.Empty
            || binding.SessionId == Guid.Empty
            || binding.SessionBindingHash is not { Length: 64 }
            || !binding.SessionBindingHash.All(char.IsAsciiHexDigit)
            || binding.ActionBinding is not { Length: 64 }
            || !binding.ActionBinding.All(char.IsAsciiHexDigit)
            || binding.Issuer != identity.Issuer
            || binding.ExternalSubject != identity.Subject
            || binding.MaximumAuthenticationAge <= TimeSpan.Zero
            || binding.MaximumAuthenticationAge > TimeSpan.FromDays(1)
            || identity.ProviderAuthenticatedAt is not { } at
            || at < intent.CreatedAt.AddSeconds(-30)
            || at > now.AddSeconds(30)
            || now - at > binding.MaximumAuthenticationAge
        )
        {
            throw ExternalLoginRules.Rejected();
        }
    }

    private static ExternalLoginIdentity ReadIdentity(
        ClaimsPrincipal principal,
        string issuer
    )
    {
        string? Read(string name)
        {
            Claim[] claims = [.. principal.FindAll(name)];
            if (claims.Length > 1)
            {
                throw ExternalLoginRules.Rejected();
            }

            return claims.Length == 0 ? null : claims[0].Value;
        }
        bool? Boolean(string name) =>
            Read(name) switch
            {
                null => null,
                "true" => true,
                "false" => false,
                _ => throw ExternalLoginRules.Rejected(),
            };
        string? name = Read("name"),
            picture = Read("picture"),
            authTime = Read("auth_time");
        DateTimeOffset? at = null;
        if (authTime is not null)
        {
            if (
                !long.TryParse(
                    authTime,
                    NumberStyles.None,
                    CultureInfo.InvariantCulture,
                    out long seconds
                )
                || seconds < 0
                || seconds > DateTimeOffset.MaxValue.ToUnixTimeSeconds()
            )
            {
                throw ExternalLoginRules.Rejected();
            }

            at = DateTimeOffset.FromUnixTimeSeconds(seconds);
        }
        if (
            name is not null
                && principal.FindFirst("name")!.ValueType
                    != ClaimValueTypes.String
            || picture is not null
                && principal.FindFirst("picture")!.ValueType
                    != ClaimValueTypes.String
        )
        {
            throw ExternalLoginRules.Rejected();
        }

        return new(
            ExternalLoginProtocol.OpenIdConnect,
            issuer,
            Read("sub") ?? throw ExternalLoginRules.Rejected(),
            Read("email"),
            bool.TryParse(Read("email_verified"), out bool verified)
                && verified,
            name,
            picture is null ? null : new Uri(picture),
            at
        )
        {
            EmailDomainOwnerVerified = Boolean("xms_edov"),
            IsPrivateEmail = Boolean("is_private_email"),
        };
    }

    private static CookieOptions Cookie(DateTimeOffset expires) =>
        new()
        {
            Secure = true,
            HttpOnly = true,
            SameSite = SameSiteMode.None,
            Path = "/",
            Expires = expires,
            IsEssential = true,
        };

    private static void Secure(HttpContext http)
    {
        http.Response.Headers.CacheControl = "no-store";
        http.Response.Headers.Pragma = "no-cache";
        http.Response.Headers["Referrer-Policy"] = "no-referrer";
    }
}
