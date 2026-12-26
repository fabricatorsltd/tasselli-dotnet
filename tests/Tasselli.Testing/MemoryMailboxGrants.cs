using System.Collections.Concurrent;
using Tasselli.Application.Mailing;

namespace Tasselli.Integrations.Tests;

// The grants of a host without a database: every write is conditional on the
// version that was read, as the contract asks. BeforeWrite runs between the
// read of a caller and its write, where another node would come in.
internal sealed class MemoryMailboxGrants : IMailboxGrantStore
{
    private readonly ConcurrentDictionary<
        (short?, string),
        MailboxGrant
    > _grants = new();
    private int _reads;
    private int _writes;

    public Func<Task>? BeforeWrite { get; set; }
    public int Reads => _reads;
    public int Writes => _writes;

    // What a completion and a disconnect of the host do.
    public void Save(MailboxGrant grant) =>
        _grants[(grant.DatabaseIndex, grant.ConnectionId)] = grant;

    public void Remove(string connectionId, short? databaseIndex = null) =>
        _grants.TryRemove((databaseIndex, connectionId), out _);

    public MailboxGrant? Get(
        string connectionId,
        short? databaseIndex = null
    ) => _grants.GetValueOrDefault((databaseIndex, connectionId));

    public Task<MailboxGrant?> FindAsync(
        string connectionId,
        short? databaseIndex,
        CancellationToken cancellationToken
    )
    {
        cancellationToken.ThrowIfCancellationRequested();
        Interlocked.Increment(ref _reads);
        return Task.FromResult(Get(connectionId, databaseIndex));
    }

    public Task<bool> TryRenewAsync(
        MailboxGrant grant,
        string protectedPayload,
        DateTimeOffset renewedAt,
        CancellationToken cancellationToken
    ) =>
        WriteAsync(
            grant,
            current =>
                current with
                {
                    Version = current.Version + 1,
                    ProtectedPayload = protectedPayload,
                    RenewedAt = renewedAt,
                },
            cancellationToken
        );

    public Task<bool> TryEndAsync(
        MailboxGrant grant,
        DateTimeOffset endedAt,
        CancellationToken cancellationToken
    ) =>
        WriteAsync(
            grant,
            current =>
                current with
                {
                    Version = current.Version + 1,
                    EndedAt = endedAt,
                },
            cancellationToken
        );

    private async Task<bool> WriteAsync(
        MailboxGrant grant,
        Func<MailboxGrant, MailboxGrant> change,
        CancellationToken cancellationToken
    )
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (BeforeWrite is { } before)
        {
            await before();
        }
        if (
            Get(grant.ConnectionId, grant.DatabaseIndex) is not { } current
            || current.Version != grant.Version
            || current.EndedAt is not null
            || !_grants.TryUpdate(
                (grant.DatabaseIndex, grant.ConnectionId),
                change(current),
                current
            )
        )
        {
            return false;
        }
        Interlocked.Increment(ref _writes);
        return true;
    }
}
