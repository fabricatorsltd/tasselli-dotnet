using Fabricators.Application.Mailing;

namespace Fabricators.Mailing;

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
        return await verifier.VerifyAsync(connection, cancellationToken);
    }
}
