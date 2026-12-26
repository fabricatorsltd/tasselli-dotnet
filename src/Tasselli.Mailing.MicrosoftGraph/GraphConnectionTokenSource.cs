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
                (_, scopes) => AnswersTokenRequests(scopes),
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
        KeepHostSource(services);
        services.AddScoped<
            IMailAccessTokenSource,
            GraphConnectionTokenSource
        >();
        return services;
    }

    private static bool AnswersTokenRequests(IServiceScopeFactory scopes)
    {
        // The host's services may only have an asynchronous disposal.
        AsyncServiceScope scope = scopes.CreateAsyncScope();
        try
        {
            return scope.ServiceProvider.GetRequiredService<IMailAccessTokenSource>()
                is GraphConnectionTokenSource;
        }
        finally
        {
            scope.DisposeAsync().AsTask().GetAwaiter().GetResult();
        }
    }

    // Moves the host's registration under a key, with its own lifetime.
    private static void KeepHostSource(IServiceCollection services)
    {
        ServiceDescriptor? host = services.LastOrDefault(service =>
            service.ServiceType == typeof(IMailAccessTokenSource)
            && !service.IsKeyedService
        );
        if (host is null)
        {
            return;
        }
        services.Remove(host);
        object key = GraphConnectionTokenSource.HostSource;
        services.Add(
            host switch
            {
                { ImplementationInstance: { } instance } => new(
                    host.ServiceType,
                    key,
                    instance
                ),
                { ImplementationFactory: { } factory } => new(
                    host.ServiceType,
                    key,
                    (provider, _) => factory(provider),
                    host.Lifetime
                ),
                _ => new(
                    host.ServiceType,
                    key,
                    host.ImplementationType!,
                    host.Lifetime
                ),
            }
        );
    }
}

/// <summary>Answers app-only Graph requests from the cache and sends every other one to the host's own source.</summary>
internal sealed class GraphConnectionTokenSource(
    GraphConnectionTokenCache cache,
    IServiceProvider services
) : IMailAccessTokenSource, IRefusedTokenSource
{
    public static readonly object HostSource = new();

    private IMailAccessTokenSource? Host =>
        services.GetKeyedService<IMailAccessTokenSource>(HostSource);

    public Task<MailAccessToken> GetAsync(
        MailConnection connection,
        MailTokenAudience audience,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(connection);
        if (
            connection.Provider == MailProvider.MicrosoftGraph
            && connection.Authentication == MailAuthentication.ApplicationOAuth
            && audience == MailTokenAudience.MicrosoftGraph
        )
        {
            return cache.GetAsync(connection, cancellationToken);
        }
        return Host is { } host
            ? host.GetAsync(connection, audience, cancellationToken)
            : throw new MailSubmissionException(
                MailFailure.AuthenticationRequired
            );
    }

    public void Invalidate(MailAccessToken token)
    {
        cache.Invalidate(token);
        // The refused token may be one of the host's, of any provider.
        (Host as IRefusedTokenSource)?.Invalidate(token);
    }
}

/// <summary>Marks a start check; the options hold nothing.</summary>
internal sealed class GraphConnectionTokenStart;
