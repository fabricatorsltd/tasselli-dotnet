using System.Diagnostics.CodeAnalysis;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Tasselli.Application.Mailing;

namespace Tasselli.Mailing.MicrosoftGraph;

public static class GraphConnectionTokenRegistration
{
    /// <summary>
    /// Requests and caches the app-only Graph token of each connection with the
    /// credential TCredentials opens. Register the host's own
    /// IMailAccessTokenSource before this call: it keeps every other request.
    /// </summary>
    public static IServiceCollection AddTasselliGraphConnectionTokens<
        [DynamicallyAccessedMembers(
            DynamicallyAccessedMemberTypes.PublicConstructors
        )]
            TCredentials
    >(
        this IServiceCollection services,
        Action<GraphConnectionTokenOptions>? configure = null
    )
        where TCredentials : class, IGraphConnectionCredentials
    {
        ArgumentNullException.ThrowIfNull(services);
        if (
            services.Any(service =>
                service.ServiceType == typeof(GraphConnectionTokenCache)
            )
        )
        {
            throw new InvalidOperationException(
                "AddTasselliGraphConnectionTokens is already registered."
            );
        }
        services
            .AddOptions<GraphConnectionTokenOptions>()
            .Configure(options => configure?.Invoke(options))
            .Validate(
                options => options.IsValid(),
                "Invalid Microsoft Graph connection token configuration."
            )
            .ValidateOnStart();
        services
            .AddOptions<GraphConnectionTokenStart>()
            .Validate<IServiceScopeFactory>(
                (_, scopes) =>
                    TokenSourceChain.Reaches<GraphConnectionTokenSource>(
                        scopes
                    ),
                "Another IMailAccessTokenSource replaced the one of AddTasselliGraphConnectionTokens. Register the host's own source before it."
            )
            .ValidateOnStart();
        services.TryAddSingleton(TimeProvider.System);
        services.AddSingleton(provider => new GraphConnectionTokenCache(
            provider.GetRequiredService<IServiceScopeFactory>(),
            provider.GetRequiredService<
                IOptions<GraphConnectionTokenOptions>
            >(),
            provider.GetRequiredService<TimeProvider>()
        ));
        services.AddScoped<IGraphConnectionCredentials, TCredentials>();
        TokenSourceChain.KeepBehind(
            services,
            GraphConnectionTokenSource.HostSource
        );
        services.AddScoped<
            IMailAccessTokenSource,
            GraphConnectionTokenSource
        >();
        return services;
    }
}

/// <summary>Answers app-only Graph requests from the cache and sends every other one to the host's own source.</summary>
internal sealed class GraphConnectionTokenSource(
    GraphConnectionTokenCache cache,
    IServiceProvider services
) : IMailAccessTokenSource, IRefusedTokenSource, ITokenSourceInFront
{
    public static readonly object HostSource = new();

    public IMailAccessTokenSource? Behind =>
        services.GetKeyedService<IMailAccessTokenSource>(HostSource);

    public Task<MailAccessToken> GetAsync(
        MailConnection connection,
        MailTokenAudience audience,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(connection);
        if (IsOwn(connection) && audience == MailTokenAudience.MicrosoftGraph)
        {
            return cache.GetAsync(connection, cancellationToken);
        }
        return Behind is { } host
            ? host.GetAsync(connection, audience, cancellationToken)
            : throw new MailSubmissionException(
                MailFailure.AuthenticationRequired
            );
    }

    public Task<bool?> AllowsLargeMessagesAsync(
        MailConnection connection,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(connection);
        return !IsOwn(connection) && Behind is { } host
            ? host.AllowsLargeMessagesAsync(connection, cancellationToken)
            : Task.FromResult<bool?>(null);
    }

    public Task<bool?> AllowsAsync(
        MailConnection connection,
        MailCapability capability,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(connection);
        return !IsOwn(connection) && Behind is { } host
            ? host.AllowsAsync(connection, capability, cancellationToken)
            : Task.FromResult<bool?>(null);
    }

    public void Invalidate(MailAccessToken token)
    {
        cache.Invalidate(token);
        // The refused token may be one of the host's, of any provider.
        (Behind as IRefusedTokenSource)?.Invalidate(token);
    }

    private static bool IsOwn(MailConnection connection) =>
        connection.Provider == MailProvider.MicrosoftGraph
        && connection.Authentication == MailAuthentication.ApplicationOAuth;
}

/// <summary>Marks a start check; the options hold nothing.</summary>
internal sealed class GraphConnectionTokenStart;
