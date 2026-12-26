using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Mailing;

namespace Tasselli.Mailing;

// A token source of Tasselli in front of the one registered before it.
internal interface ITokenSourceInFront
{
    IMailAccessTokenSource? Behind { get; }
}

internal static class TokenSourceChain
{
    // Moves the source registered so far under a key, with its own lifetime.
    internal static void KeepBehind(IServiceCollection services, object key)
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

    // Whether requests reach a TSource: it answers itself, or only sources of
    // Tasselli stand in front of it.
    internal static bool Reaches<TSource>(IServiceScopeFactory scopes)
        where TSource : IMailAccessTokenSource
    {
        // The host's services may only have an asynchronous disposal.
        AsyncServiceScope scope = scopes.CreateAsyncScope();
        try
        {
            IMailAccessTokenSource? source =
                scope.ServiceProvider.GetRequiredService<IMailAccessTokenSource>();
            while (source is not null and not TSource)
            {
                source = (source as ITokenSourceInFront)?.Behind;
            }
            return source is not null;
        }
        finally
        {
            scope.DisposeAsync().AsTask().GetAwaiter().GetResult();
        }
    }
}
