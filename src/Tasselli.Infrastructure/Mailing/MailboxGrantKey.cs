using System.Collections.Concurrent;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Microsoft.EntityFrameworkCore;
using Tasselli.Application.Mailing;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.Secrets;

namespace Tasselli.Infrastructure.Mailing;

// The key of the account hashes of one database: random, wrapped with the
// host's ISecretProtector, in a row of mailbox_grants. It is never replaced:
// under another key a completion would no longer find the revocations of its
// account.
internal sealed class MailboxGrantKey(ISecretProtector protector)
{
    // No hexadecimal text, so no connection has it.
    internal const string RowKey = "account-hash-key";
    private const string RowProvider = "tasselli";
    private const int KeyBytes = 32;

    // By database index; -1 on a host without tenant databases.
    private readonly ConcurrentDictionary<int, byte[]> _keys = [];
    private readonly ConcurrentDictionary<int, bool> _wrapped = [];

    // The key as the caller's context reads it, which writes nothing; null
    // when there is no key row.
    public async Task<byte[]?> FindAsync(
        DbContext context,
        short? index,
        CancellationToken cancellationToken
    )
    {
        if (_keys.TryGetValue(index ?? -1, out byte[]? cached))
        {
            return cached;
        }
        return await RowAsync(context, cancellationToken) is { } row
            ? _keys[index ?? -1] = Unwrap(row, index)
            : null;
    }

    // In a context of its own, or a rollback of the host would take the key
    // away and a lost race would break its transaction.
    public async Task<byte[]> CreateAsync(
        MailboxGrantDatabase database,
        CancellationToken cancellationToken
    )
    {
        await using DbContext context = await database.Open(cancellationToken);
        // Read before the key row: a consent is written only after its key row
        // was committed, so one seen here with no key row after it means that
        // the key was lost, never that another node is making it. A revocation
        // counts too: a completion finds it by its hash.
        bool used =
            await context
                .Set<MailboxGrantRecord>()
                .AnyAsync(row => row.AccountHash != null, cancellationToken)
            || await context
                .Set<MailboxRevocationRecord>()
                .AnyAsync(cancellationToken);
        if (
            await FindAsync(context, database.Index, cancellationToken) is
            { } found
        )
        {
            return found;
        }
        if (used)
        {
            throw new InvalidOperationException(
                "The key of the mailbox account hashes is missing while consents are left; restore its row in mailbox_grants from a backup."
            );
        }
        byte[] fresh = RandomNumberGenerator.GetBytes(KeyBytes);
        context.Add(
            new MailboxGrantRecord
            {
                KeyHash = RowKey,
                Version = 1,
                ProviderId = RowProvider,
                EndedUtcTicks = 0,
                ProtectedPayload = Wrap(fresh, database.Index),
            }
        );
        try
        {
            await context.SaveChangesAsync(cancellationToken);
        }
        catch (DbUpdateException)
        {
            // Another node made it first, or the write failed.
            context.ChangeTracker.Clear();
            if (
                await FindAsync(context, database.Index, cancellationToken) is
                { } winner
            )
            {
                return winner;
            }
            throw;
        }
        return _keys[database.Index ?? -1] = fresh;
    }

    // Wraps the key again once for each process, so that it follows the
    // rotation of the host's keys as the consents do at each renewal. Only the
    // pass does it: a completion may hold the write lock of its database.
    public async Task WrapAgainAsync(
        MailboxGrantDatabase database,
        CancellationToken cancellationToken
    )
    {
        byte[] key = await CreateAsync(database, cancellationToken);
        if (_wrapped.ContainsKey(database.Index ?? -1))
        {
            return;
        }
        await using DbContext context = await database.Open(cancellationToken);
        if (await RowAsync(context, cancellationToken) is not { } row)
        {
            return;
        }
        string payload = Wrap(key, database.Index);
        await context
            .Set<MailboxGrantRecord>()
            .Where(value =>
                value.KeyHash == RowKey && value.Version == row.Version
            )
            .ExecuteUpdateAsync(
                update =>
                    update
                        .SetProperty(value => value.ProtectedPayload, payload)
                        .SetProperty(
                            value => value.Version,
                            value => value.Version + 1
                        ),
                cancellationToken
            );
        _wrapped[database.Index ?? -1] = true;
    }

    // The primary key of a consent.
    internal static string OfConnection(string connectionId) =>
        Convert.ToHexStringLower(
            SHA256.HashData(Encoding.UTF8.GetBytes(connectionId))
        );

    internal static string OfAccount(byte[] key, ProviderAccountKey account) =>
        Convert.ToHexStringLower(
            HMACSHA256.HashData(
                key,
                Encoding.UTF8.GetBytes(
                    OidcIssuers.Canonical(account.Issuer)
                        + "\0"
                        + account.Subject
                )
            )
        );

    // For the recovery, whose operator can accept lost keys: false also for a
    // key ring without keys. Another outage of the protector passes.
    internal static bool CanRead(
        ISecretProtector protector,
        MailboxGrantRecord row,
        short? index
    )
    {
        try
        {
            return Convert
                    .FromBase64String(
                        protector.Unprotect(
                            Scope(index),
                            row.ProtectedPayload ?? ""
                        )
                    )
                    .Length == KeyBytes;
        }
        catch (Exception error) when (MailboxGrantSeal.CannotRead(error, true))
        {
            return false;
        }
    }

    private static Task<MailboxGrantRecord?> RowAsync(
        DbContext context,
        CancellationToken cancellationToken
    ) =>
        context
            .Set<MailboxGrantRecord>()
            .AsNoTracking()
            .SingleOrDefaultAsync(
                row => row.KeyHash == RowKey,
                cancellationToken
            );

    private static SecretProtectionScope Scope(short? index) =>
        new(
            "mailbox-grants",
            [
                RowKey,
                "v1",
                index?.ToString(CultureInfo.InvariantCulture) ?? "none",
            ]
        );

    private string Wrap(byte[] key, short? index) =>
        protector.Protect(Scope(index), Convert.ToBase64String(key));

    private byte[] Unwrap(MailboxGrantRecord row, short? index)
    {
        try
        {
            byte[] key = Convert.FromBase64String(
                protector.Unprotect(Scope(index), row.ProtectedPayload ?? "")
            );
            if (key.Length == KeyBytes)
            {
                return key;
            }
        }
        catch (Exception error)
            when (error is CryptographicException or FormatException)
        {
            // Told below, without the text of the protector.
        }
        throw new InvalidOperationException(
            "The key of the mailbox account hashes cannot be read; check the data protection key ring."
        );
    }
}
