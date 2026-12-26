using Tasselli.Application.Mailing;

namespace Tasselli.Mailing;

/// <summary>The access rules every mailbox reader shares.</summary>
internal static class MailboxAccess
{
    /// <summary>Whether the connection may read this folder; ids are compared exactly.</summary>
    public static bool MayRead(MailConnection connection, string folderId) =>
        !connection.ReadableFolders.IsDefaultOrEmpty
        && connection.ReadableFolders.Any(allowed =>
            allowed == MailConnection.EveryFolder || allowed == folderId
        );

    /// <summary>
    /// The token or password of a call, fetched between two questions to the
    /// authority. Send the first request right after it.
    /// </summary>
    public static async Task<T> AuthorizeAsync<T>(
        IMailConnectionAuthority authority,
        MailConnection connection,
        MailProvider provider,
        MailCapability capability,
        Func<CancellationToken, Task<T>> credential,
        CancellationToken cancellationToken
    )
    {
        cancellationToken.ThrowIfCancellationRequested();
        MailMessageComposer.RequireConnectionSnapshot(
            connection,
            provider,
            capability
        );
        await authority.EnsureCurrentAsync(
            connection,
            capability,
            cancellationToken
        );
        T result = await credential(cancellationToken);
        await authority.EnsureCurrentAsync(
            connection,
            capability,
            cancellationToken
        );
        cancellationToken.ThrowIfCancellationRequested();
        return result;
    }
}
