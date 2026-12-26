using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Tasselli.Application.Mailing;

namespace Tasselli.Mailing;

public static class MailboxReaderRegistration
{
    /// <summary>
    /// Registers IMailboxReader over the IMailboxProviderReader services of
    /// the host, one for each provider: a second one fails at start. The
    /// readers of Tasselli call it themselves.
    /// </summary>
    public static IServiceCollection AddTasselliMailboxReader(
        this IServiceCollection services
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        services.TryAddTransient<IMailboxReader, ConnectedMailboxReader>();
        services.TryAddSingleton(TimeProvider.System);
        services
            .AddOptions<MailboxReaderStart>()
            .Validate<IServiceScopeFactory>(
                (_, scopes) => HasOneReaderEach(scopes),
                "More than one IMailboxProviderReader answers for one provider."
            )
            .ValidateOnStart();
        return services;
    }

    private static bool HasOneReaderEach(IServiceScopeFactory scopes)
    {
        // The host's services may only have an asynchronous disposal.
        AsyncServiceScope scope = scopes.CreateAsyncScope();
        try
        {
            return scope
                .ServiceProvider.GetServices<IMailboxProviderReader>()
                .GroupBy(reader => reader.Provider)
                .All(readers => readers.Count() == 1);
        }
        finally
        {
            scope.DisposeAsync().AsTask().GetAwaiter().GetResult();
        }
    }
}

/// <summary>Marks a start check; the options hold nothing.</summary>
internal sealed class MailboxReaderStart;
