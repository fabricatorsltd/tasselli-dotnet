using Tasselli.Application.Mailing;

namespace Tasselli.Mailing;

public sealed class ConnectedMailConnectionVerifier(
    IMailConnectionAuthority authority,
    IEnumerable<IMailConnectionVerifier> verifiers
) : IConnectedMailConnectionVerifier
{
    private readonly Dictionary<
        MailProvider,
        IMailConnectionVerifier
    > _verifiers = verifiers.ToDictionary(verifier => verifier.Provider);

    public async Task<MailConnectionVerification> VerifyAsync(
        string connectionId,
        short? databaseIndex,
        CancellationToken cancellationToken = default
    )
    {
        cancellationToken.ThrowIfCancellationRequested();
        ArgumentException.ThrowIfNullOrWhiteSpace(connectionId);
        if (connectionId.Length > 200 || connectionId.Any(char.IsControl))
        {
            throw new ArgumentException("Invalid connection selector.");
        }
        MailConnection? connection = await authority.ResolveAsync(
            connectionId,
            databaseIndex,
            MailCapability.VerifyConnection,
            cancellationToken
        );
        if (
            connection is null
            || connection.Id != connectionId
            || !_verifiers.TryGetValue(
                connection.Provider,
                out IMailConnectionVerifier? verifier
            )
        )
        {
            throw new MailConnectionVerificationException(
                MailFailure.Unavailable
            );
        }
        if (connection.DatabaseIndex != databaseIndex)
        {
            throw new MailConnectionVerificationException(
                MailFailure.InvalidConfiguration
            );
        }
        return await verifier.VerifyAsync(connection, cancellationToken);
    }
}
