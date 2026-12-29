using System.Collections.Concurrent;
using System.Collections.Immutable;
using System.Diagnostics.Metrics;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.OpenIdConnect;

namespace Tasselli.Authentication.OpenIdConnect;

// The fixed providers AddTasselliOidc registered, for the revocation.
internal sealed record FixedRevocationProviders(
    ImmutableArray<OidcProvider> Providers,
    ConsentNames? Consent = null
);

// Once per provider and hour, per process: the signal for a provider that
// refused the client authentication of a revocation.
internal sealed class ProviderTokenRevocationSignals
{
    private static readonly TimeSpan Window = TimeSpan.FromHours(1);
    private readonly ConcurrentDictionary<string, DateTimeOffset> _last = new();

    internal bool TryClaim(string provider, DateTimeOffset now)
    {
        if (_last.Count > 1024)
        {
            foreach ((string key, DateTimeOffset at) in _last)
            {
                if (now - at >= Window)
                {
                    _last.TryRemove(key, out _);
                }
            }
        }
        while (true)
        {
            if (!_last.TryGetValue(provider, out DateTimeOffset previous))
            {
                if (_last.TryAdd(provider, now))
                {
                    return true;
                }
                continue;
            }
            if (now - previous < Window && now >= previous)
            {
                return false;
            }
            if (_last.TryUpdate(provider, now, previous))
            {
                return true;
            }
        }
    }
}

// The IProviderTokenRevocation of AddTasselliOidc and
// AddTasselliExternalProviders, one per scope so that a scoped secret source
// resolves from the caller's scope. It never throws for a provider answer:
// every failure is an outcome, counted by strategy and outcome.
internal sealed partial class ProviderTokenRevocation(IServiceProvider services)
    : IProviderTokenRevocation
{
    private const string Rfc7009 = "rfc7009";
    private const string Adapter = "adapter";
    private const string None = "none";

    private static readonly Meter Telemetry = new("Tasselli.Authentication");

    private static readonly Counter<long> Revocations =
        Telemetry.CreateCounter<long>(
            "tasselli.provider_tokens.revocations",
            description: "Provider token revocations, by strategy and outcome."
        );

    private TimeProvider Clock =>
        services.GetService<TimeProvider>() ?? TimeProvider.System;

    public async Task<ProviderTokenRevocationResult> RevokeAsync(
        ProviderTokenRevocationRequest request,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();
        ILogger? created = services
            .GetService<ILoggerFactory>()
            ?.CreateLogger<ProviderTokenRevocation>();
        ILogger logger = created ?? NullLogger.Instance;
        string providerId = Loggable(request.Account.ProviderId);
        Attempt attempt;
        try
        {
            attempt = request.Account.ExternalAccount is { } account
                ? await RuntimeAsync(
                    request,
                    account,
                    providerId,
                    logger,
                    cancellationToken
                )
                : await FixedAsync(
                    request,
                    providerId,
                    logger,
                    cancellationToken
                );
        }
        catch (Exception error)
            when (error is not OperationCanceledException
                || !cancellationToken.IsCancellationRequested
            )
        {
            // Nothing a provider, a source or a host adapter does escapes.
            attempt = new(
                None,
                new(ProviderTokenRevocationOutcome.Unavailable)
            );
        }
        Record(attempt, providerId, logger);
        return attempt.Result;
    }

    // The existing member for the provider's own client id, the new one for
    // any other: a source without the new member throws NotSupportedException
    // rather than answer with another client's secret.
    internal static async Task<string> FixedSecretAsync(
        IOidcClientSecretSource? source,
        string providerId,
        string providerClientId,
        string oauthClientId,
        CancellationToken cancellationToken
    )
    {
        if (source is null)
        {
            throw new InvalidOperationException(
                "No OIDC client secret source is registered."
            );
        }
        string secret = string.Equals(
            oauthClientId,
            providerClientId,
            StringComparison.Ordinal
        )
            ? await source.GetAsync(providerId, cancellationToken)
            : await source.GetAsync(
                providerId,
                oauthClientId,
                cancellationToken
            );
        return ValidSecret(secret);
    }

    private async Task<Attempt> FixedAsync(
        ProviderTokenRevocationRequest request,
        string providerId,
        ILogger logger,
        CancellationToken cancellationToken
    )
    {
        OidcProvider? provider = services
            .GetServices<FixedRevocationProviders>()
            .SelectMany(catalog => catalog.Providers)
            .FirstOrDefault(candidate =>
                string.Equals(
                    candidate.Id,
                    request.Account.ProviderId,
                    StringComparison.Ordinal
                )
            );
        if (provider is null)
        {
            // Not configured in this host: a host that configures it can
            // still revoke, so keep the material.
            return Done(None, ProviderTokenRevocationOutcome.Unavailable);
        }
        IProviderTokenRevocationAdapter? adapter =
            services.GetKeyedService<IProviderTokenRevocationAdapter>(
                provider.Id
            );
        string strategy =
            adapter is not null ? Adapter
            : provider.Profile == OidcProviderProfile.Microsoft ? None
            : Rfc7009;
        bool apple = provider.Profile == OidcProviderProfile.Apple;
        if (
            (adapter is not null || apple)
            && !ConfiguredClientIds(provider)
                .Contains(request.OAuthClientId, StringComparer.Ordinal)
        )
        {
            // The client left the configuration: it can never authenticate
            // again, so this is structural and no secret is asked for.
            // Google takes the token alone, so any client still revokes.
            return Done(strategy, ProviderTokenRevocationOutcome.Unsupported);
        }
        if (adapter is not null)
        {
            return await AdapterAsync(
                adapter,
                new(request, null, null, token =>
                    FixedSecretAsync(
                        services.GetService<IOidcClientSecretSource>(),
                        provider.Id,
                        provider.ClientId,
                        request.OAuthClientId,
                        token
                    )
                ),
                cancellationToken
            );
        }
        if (provider.Profile == OidcProviderProfile.Microsoft)
        {
            return Done(None, ProviderTokenRevocationOutcome.Unsupported);
        }
        string? secret = null;
        if (apple)
        {
            try
            {
                secret = await FixedSecretAsync(
                    services.GetService<IOidcClientSecretSource>(),
                    provider.Id,
                    provider.ClientId,
                    request.OAuthClientId,
                    cancellationToken
                );
            }
            catch (Exception error)
                when (error is not OperationCanceledException
                    || !cancellationToken.IsCancellationRequested
                )
            {
                LogSecretUnavailable(logger, providerId);
                return Done(
                    Rfc7009,
                    ProviderTokenRevocationOutcome.Unavailable
                );
            }
        }
        Uri endpoint = apple
            ? FixedRevocationTransport.Apple
            : FixedRevocationTransport.Google;
        return new(
            Rfc7009,
            await Rfc7009Client.RevokeAsync(
                services
                    .GetRequiredService<FixedRevocationTransport>()
                    .Client(endpoint),
                endpoint,
                request,
                // Google takes the token alone; Apple authenticates with the
                // secret of the request's client id.
                apple
                    ? ExternalClientAuthentication.ClientSecretPost
                    : ExternalClientAuthentication.None,
                sendHint: apple,
                secret,
                Clock,
                cancellationToken
            )
        );
    }

    // The OAuth client ids of a fixed provider that can still authenticate:
    // its own and the CodeRedemptionClientId of each native client.
    private static IEnumerable<string> ConfiguredClientIds(
        OidcProvider provider
    )
    {
        yield return provider.ClientId;
        foreach (OidcNativeClient client in provider.NativeClients)
        {
            if (client.CodeRedemptionClientId is { } clientId)
            {
                yield return clientId;
            }
        }
    }

    private static string ValidSecret(string? secret) =>
        string.IsNullOrWhiteSpace(secret)
        || secret.Length > 16_384
        || secret.Any(char.IsControl)
            ? throw new InvalidOperationException(
                "Invalid OIDC client credential."
            )
            : secret;

    private async Task<Attempt> RuntimeAsync(
        ProviderTokenRevocationRequest request,
        ExternalAccountNamespace account,
        string providerId,
        ILogger logger,
        CancellationToken cancellationToken
    )
    {
        if (
            !string.Equals(
                request.Account.ProviderId,
                account.LinkProviderId,
                StringComparison.Ordinal
            )
        )
        {
            // The key does not belong to its own namespace: never send its
            // token to the namespace's provider.
            return Done(None, ProviderTokenRevocationOutcome.Unavailable);
        }
        ExternalLoginHost? host = services.GetService<ExternalLoginHost>();
        if (
            host is null
            || !host.Drivers.TryGetValue(
                account.DriverId,
                out ExternalProviderDriver? driver
            )
        )
        {
            // A configuration gap or a source outage: keep the material.
            return Done(None, ProviderTokenRevocationOutcome.Unavailable);
        }
        IProviderTokenRevocationAdapter? adapter =
            services.GetKeyedService<IProviderTokenRevocationAdapter>(
                driver.Id
            );
        string strategy =
            adapter is not null ? Adapter
            : driver.RevocationEndpoints.IsDefaultOrEmpty ? None
            : Rfc7009;
        if (strategy == None)
        {
            // A driver that cannot revoke is structural, whatever its
            // definition says: no source answer may keep the row Unavailable.
            return Done(None, ProviderTokenRevocationOutcome.Unsupported);
        }
        var key = new ExternalProviderKey(account.TenantId, account.ProviderId);
        ExternalProviderDefinition? definition = null;
        IExternalProviderSource? source =
            services.GetService<IExternalProviderSource>();
        if (source is not null)
        {
            try
            {
                definition = await source.GetAsync(key, cancellationToken);
            }
            catch (Exception error)
                when (error is not OperationCanceledException
                    || !cancellationToken.IsCancellationRequested
                )
            {
                definition = null;
            }
        }
        if (
            definition is null
            || definition.Key != key
            || definition.DriverId != account.DriverId
            || definition.ClientNamespace != account.ClientNamespace
            || driver.Protocol != account.Protocol
            || request.Account.Issuer != definition.Issuer.OriginalString
        )
        {
            return Done(strategy, ProviderTokenRevocationOutcome.Unavailable);
        }
        if (
            (
                adapter is not null
                || driver.RevocationAuthentication
                    != ExternalClientAuthentication.None
            )
            && !string.Equals(
                definition.ClientId,
                request.OAuthClientId,
                StringComparison.Ordinal
            )
        )
        {
            // The old client can never authenticate again; a token sent
            // alone still revokes.
            return Done(strategy, ProviderTokenRevocationOutcome.Unsupported);
        }
        ExternalProviderBinding binding;
        try
        {
            // Login resolves the binding the same way; a disabled definition
            // still revokes, so the copy is validated as enabled.
            if (definition.Scopes.IsDefault)
            {
                definition = definition with { Scopes = driver.DefaultScopes };
            }
            ExternalProviderDefinition enabled = definition with
            {
                Enabled = true,
            };
            ExternalLoginRules.Validate(enabled, driver);
            binding = ExternalLoginRules.Bind(enabled, driver);
        }
        catch (InvalidOperationException)
        {
            return Done(strategy, ProviderTokenRevocationOutcome.Unavailable);
        }
        ExternalProviderTransport? transport =
            services.GetService<ExternalProviderTransport>();
        HttpClient? client = transport?.FindClient(
            driver,
            ExternalDestination.Revocation
        );
        async Task<string> SecretAsync(CancellationToken token)
        {
            IExternalProviderSecretSource secrets =
                services.GetService<IExternalProviderSecretSource>()
                ?? throw new InvalidOperationException(
                    "No external provider secret source is registered."
                );
            string secret = await secrets.GetAsync(binding, token);
            return ExternalLoginRules.Text(secret, 16_384)
                ? secret
                : throw new InvalidOperationException(
                    "Invalid external provider credential."
                );
        }
        if (adapter is not null)
        {
            return await AdapterAsync(
                adapter,
                new(request, definition, client, SecretAsync),
                cancellationToken
            );
        }
        Uri? endpoint = await PinnedEndpointAsync(
            host,
            transport,
            definition,
            driver,
            binding,
            cancellationToken
        );
        if (endpoint is null || client is null)
        {
            LogEndpointNotPinned(logger, providerId);
            return Done(Rfc7009, ProviderTokenRevocationOutcome.Unavailable);
        }
        string? clientSecret = null;
        if (
            driver.RevocationAuthentication != ExternalClientAuthentication.None
        )
        {
            try
            {
                clientSecret = await SecretAsync(cancellationToken);
            }
            catch (Exception error)
                when (error is not OperationCanceledException
                    || !cancellationToken.IsCancellationRequested
                )
            {
                LogSecretUnavailable(logger, providerId);
                return Done(
                    Rfc7009,
                    ProviderTokenRevocationOutcome.Unavailable
                );
            }
        }
        return new(
            Rfc7009,
            await Rfc7009Client.RevokeAsync(
                client,
                endpoint,
                request,
                driver.RevocationAuthentication,
                sendHint: true,
                clientSecret,
                Clock,
                cancellationToken
            )
        );
    }

    // The discovered revocation_endpoint (OIDC) or the definition's (OAuth 2),
    // only when it equals an entry the driver lists; the entry is returned.
    // Anything else, including a failed discovery, is no endpoint, and the
    // login path is never touched by it.
    private static async Task<Uri?> PinnedEndpointAsync(
        ExternalLoginHost host,
        ExternalProviderTransport? transport,
        ExternalProviderDefinition definition,
        ExternalProviderDriver driver,
        ExternalProviderBinding binding,
        CancellationToken cancellationToken
    )
    {
        string? candidate;
        if (driver.Protocol == ExternalLoginProtocol.OAuth2)
        {
            candidate = definition.RevocationEndpoint?.AbsoluteUri;
        }
        else
        {
            if (transport is null || definition.MetadataAddress is null)
            {
                return null;
            }
            try
            {
                candidate = (
                    await host.Configuration(
                            definition,
                            driver,
                            transport,
                            binding
                        )
                        .GetConfigurationAsync(cancellationToken)
                ).RevocationEndpoint;
            }
            catch (Exception error)
                when (error is not OperationCanceledException
                    || !cancellationToken.IsCancellationRequested
                )
            {
                return null;
            }
        }
        return
            Uri.TryCreate(candidate, UriKind.Absolute, out Uri? uri)
            && ExternalLoginRules.Endpoint(uri, driver.RevocationEndpoints)
            ? driver.RevocationEndpoints.First(entry =>
                entry.AbsoluteUri == uri.AbsoluteUri
            )
            : null;
    }

    private static async Task<Attempt> AdapterAsync(
        IProviderTokenRevocationAdapter adapter,
        ProviderTokenRevocationContext context,
        CancellationToken cancellationToken
    )
    {
        ProviderTokenRevocationResult? result;
        try
        {
            result = await adapter.RevokeAsync(context, cancellationToken);
        }
        catch (Exception error)
            when (error is not OperationCanceledException
                || !cancellationToken.IsCancellationRequested
            )
        {
            result = null;
        }
        // The adapter is trusted code, but the result is held to the same
        // bounds as one of ours.
        return new(
            Adapter,
            result is null || !Enum.IsDefined(result.Outcome)
                ? new(ProviderTokenRevocationOutcome.Unavailable)
                : result with
                {
                    ProviderError = Rfc7009Client.ErrorCode(
                        result.ProviderError
                    ),
                    RetryAfter = Rfc7009Client.Clamp(result.RetryAfter),
                }
        );
    }

    private static Attempt Done(
        string strategy,
        ProviderTokenRevocationOutcome outcome
    ) => new(strategy, new(outcome));

    private void Record(Attempt attempt, string providerId, ILogger logger)
    {
        ProviderTokenRevocationOutcome outcome = attempt.Result.Outcome;
        string code = Code(outcome);
        Revocations.Add(
            1,
            new KeyValuePair<string, object?>("strategy", attempt.Strategy),
            new KeyValuePair<string, object?>("outcome", code)
        );
        switch (outcome)
        {
            case ProviderTokenRevocationOutcome.Rejected:
                LogRejected(logger, providerId, attempt.Strategy);
                break;
            case ProviderTokenRevocationOutcome.Unavailable
            or ProviderTokenRevocationOutcome.Unsupported:
                LogNotRevoked(logger, providerId, attempt.Strategy, code);
                break;
        }
        if (
            outcome == ProviderTokenRevocationOutcome.Rejected
            && attempt.Result.ProviderError == "invalid_client"
        )
        {
            Signal(providerId);
        }
    }

    private void Signal(string providerId)
    {
        if (services.GetService<ISecuritySignalWriter>() is not { } writer)
        {
            return;
        }
        DateTimeOffset now = Clock.GetUtcNow();
        ProviderTokenRevocationSignals? throttle =
            services.GetService<ProviderTokenRevocationSignals>();
        if (throttle is not null && !throttle.TryClaim(providerId, now))
        {
            return;
        }
        try
        {
            writer.TryWrite(
                new SecuritySignal(
                    Guid.NewGuid(),
                    SecurityRules.ProviderTokenRevocationRejected,
                    SecuritySeverity.Medium,
                    now
                )
                {
                    Detail = "provider=" + Loggable(providerId),
                }
            );
        }
        catch (Exception)
        {
            // A broken writer never changes the outcome; it counts what it
            // refuses.
        }
    }

    private static string Code(ProviderTokenRevocationOutcome outcome) =>
        outcome switch
        {
            ProviderTokenRevocationOutcome.Revoked => "revoked",
            ProviderTokenRevocationOutcome.AlreadyInvalid => "already-invalid",
            ProviderTokenRevocationOutcome.Unsupported => "unsupported",
            ProviderTokenRevocationOutcome.Rejected => "rejected",
            _ => "unavailable",
        };

    // A provider id from stored data: bounded and free of control characters
    // before it reaches a log line.
    private static string Loggable(string value) =>
        value.Length <= 64 && !value.Any(char.IsControl)
            ? value
            : "[invalid provider id]";

    [LoggerMessage(
        Level = LogLevel.Warning,
        Message = "A provider token revocation of {ProviderId} was rejected ({Strategy})."
    )]
    private static partial void LogRejected(
        ILogger logger,
        string providerId,
        string strategy
    );

    [LoggerMessage(
        Level = LogLevel.Information,
        Message = "A provider token of {ProviderId} was not revoked ({Strategy}): {Outcome}."
    )]
    private static partial void LogNotRevoked(
        ILogger logger,
        string providerId,
        string strategy,
        string outcome
    );

    [LoggerMessage(
        Level = LogLevel.Warning,
        Message = "The client secret for the revocation of {ProviderId} is unavailable."
    )]
    private static partial void LogSecretUnavailable(
        ILogger logger,
        string providerId
    );

    [LoggerMessage(
        Level = LogLevel.Warning,
        Message = "The revocation endpoint of {ProviderId} is not one the driver lists."
    )]
    private static partial void LogEndpointNotPinned(
        ILogger logger,
        string providerId
    );

    private readonly record struct Attempt(
        string Strategy,
        ProviderTokenRevocationResult Result
    );
}
