using Fabricators.Application.Mailing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Fabricators.Mailing;

public sealed class ConnectedMailTransport(
    IMailConnectionAuthority authority,
    IEnumerable<IMailConnectionTransport> transports
) : IConnectedMailTransport
{
    private readonly Dictionary<
        MailProvider,
        IMailConnectionTransport
    > _transports = transports.ToDictionary(transport => transport.Provider);

    public async Task<MailSubmission> SubmitAsync(
        string connectionId,
        OutgoingMail message,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(connectionId);
        if (connectionId.Length > 200 || connectionId.Any(char.IsControl))
        {
            throw new ArgumentException("Invalid connection selector.");
        }
        MailConnection? connection = await authority.ResolveAsync(
            connectionId,
            MailCapability.Send,
            cancellationToken
        );
        if (connection is null || connection.Id != connectionId)
        {
            throw new MailSubmissionException(MailFailure.Unavailable);
        }
        if (
            !_transports.TryGetValue(
                connection.Provider,
                out IMailConnectionTransport? transport
            )
        )
        {
            throw new MailSubmissionException(MailFailure.Unavailable);
        }
        return await transport.SubmitAsync(
            connection,
            message,
            cancellationToken
        );
    }
}

public static class ConnectedMailRegistration
{
    public static IServiceCollection AddFabricatorsConnectedMail(
        this IServiceCollection services
    )
    {
        services.TryAddTransient<
            IConnectedMailTransport,
            ConnectedMailTransport
        >();
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton<IMailTextDeriver, HtmlMailTextDeriver>();
        services.TryAddTransient<
            IConnectedMailConnectionVerifier,
            ConnectedMailConnectionVerifier
        >();
        return services;
    }
}
