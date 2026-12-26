using Tasselli.Application.Mailing;

namespace Tasselli.Integrations.Tests;

/// <summary>A message a test puts into the mailbox. MessageId, without angle brackets, names it in every other call.</summary>
public sealed record TestMail(
    string MessageId,
    DateTimeOffset ReceivedAt,
    string Text = "Body",
    string Attachment = "attachment bytes"
);

/// <summary>
/// What MailboxReaderContractTests needs from one provider: a mailbox that is
/// changed from outside the reader, and the reader itself. The optional
/// members say what the server can be made to do; the suite then checks that
/// it really happened.
/// </summary>
public abstract class MailboxReaderHarness : IAsyncDisposable
{
    private string? _expected;

    /// <summary>The mailbox, its provider and its authentication; the suite sets the id, the database, the capabilities and the folders.</summary>
    public abstract MailConnection Connection { get; }

    /// <summary>What a read reports after LosePositionAsync.</summary>
    public abstract MailboxRestart LostPosition { get; }

    /// <summary>Requests that reached the server; sign-in counts, a token or a password does not.</summary>
    public abstract int Requests { get; }

    /// <summary>Connections and responses the reader has not closed.</summary>
    public abstract int OpenConnections { get; }

    /// <summary>The server repeats messages within a page and in the next one.</summary>
    public virtual bool Repeats => false;

    /// <summary>The server gives pages without a message in the middle of a round.</summary>
    public virtual bool GivesEmptyPages => false;

    /// <summary>
    /// The reader against this mailbox. It takes its token from the authority,
    /// or calls authority.TakeCredential where it takes a password.
    /// </summary>
    public abstract IMailboxProviderReader CreateReader(
        MailboxTestAuthority authority
    );

    /// <summary>Creates a folder and gives its id. The id has at least one letter.</summary>
    public Task<string> AddFolderAsync(string name) =>
        ChangeAsync(() => AddFolderCoreAsync(name));

    public Task DeliverAsync(string folderId, TestMail mail) =>
        ChangeAsync(async () =>
        {
            await DeliverCoreAsync(folderId, mail);
            return true;
        });

    public Task MoveAsync(string messageId, string folderId) =>
        ChangeAsync(async () =>
        {
            await MoveCoreAsync(messageId, folderId);
            return true;
        });

    public Task DeleteAsync(string messageId) =>
        ChangeAsync(async () =>
        {
            await DeleteCoreAsync(messageId);
            return true;
        });

    /// <summary>Makes every position saved so far invalid. The messages stay.</summary>
    public Task LosePositionAsync(string folderId) =>
        ChangeAsync(async () =>
        {
            await LosePositionCoreAsync(folderId);
            return true;
        });

    /// <summary>Reading must leave no trace and no open connection.</summary>
    public async Task VerifyUntouchedAsync()
    {
        if (_expected is not null)
        {
            Assert.Equal(_expected, await SnapshotAsync());
        }
        Assert.Equal(0, OpenConnections);
    }

    public virtual ValueTask DisposeAsync()
    {
        GC.SuppressFinalize(this);
        return ValueTask.CompletedTask;
    }

    protected abstract Task<string> AddFolderCoreAsync(string name);

    protected abstract Task DeliverCoreAsync(string folderId, TestMail mail);

    protected abstract Task MoveCoreAsync(string messageId, string folderId);

    protected abstract Task DeleteCoreAsync(string messageId);

    protected abstract Task LosePositionCoreAsync(string folderId);

    /// <summary>Every message with its folder and its flags, asked from the server without the reader.</summary>
    protected abstract Task<string> SnapshotAsync();

    private async Task<T> ChangeAsync<T>(Func<Task<T>> change)
    {
        if (_expected is not null)
        {
            Assert.Equal(_expected, await SnapshotAsync());
        }
        T result = await change();
        _expected = await SnapshotAsync();
        return result;
    }
}

/// <summary>
/// The authority and the token source of the suite. ResolveAsync gives the
/// connection for every capability, so what is refused is refused by the
/// reader.
/// </summary>
public sealed class MailboxTestAuthority(MailConnection connection)
    : IMailConnectionAuthority,
        IMailAccessTokenSource
{
    public MailConnection Connection { get; set; } = connection;

    public bool Revoked { get; set; }

    /// <summary>Tokens and passwords fetched.</summary>
    public int Credentials { get; private set; }

    /// <summary>Runs while the token or password is fetched.</summary>
    public Action? OnCredential { get; set; }

    public void TakeCredential()
    {
        Credentials++;
        OnCredential?.Invoke();
    }

    public Task<MailConnection?> ResolveAsync(
        string connectionId,
        short? databaseIndex,
        MailCapability capability,
        CancellationToken cancellationToken
    ) => Task.FromResult<MailConnection?>(Connection);

    public Task EnsureCurrentAsync(
        MailConnection connection,
        MailCapability capability,
        CancellationToken cancellationToken
    ) =>
        Revoked
        || connection != Connection
        || !connection.Capabilities.HasFlag(capability)
            ? throw new MailSubmissionException(MailFailure.AccessDenied)
            : Task.CompletedTask;

    public Task<MailAccessToken> GetAsync(
        MailConnection connection,
        MailTokenAudience audience,
        CancellationToken cancellationToken
    )
    {
        TakeCredential();
        return Task.FromResult(
            new MailAccessToken(
                connection.Id,
                connection.DatabaseIndex,
                connection.Revision,
                audience,
                DateTimeOffset.UtcNow.AddMinutes(5),
                "runtime-token-canary"
            )
        );
    }
}
