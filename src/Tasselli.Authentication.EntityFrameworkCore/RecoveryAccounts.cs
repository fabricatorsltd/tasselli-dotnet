using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Tasselli.Application.Recovery;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Authentication.EntityFrameworkCore;

// The operations of the account store that the recovery steps call.
internal interface IRecoveryAccounts
{
    // Whether the store can decode a row that was already read. It opens no
    // connection, so a failure of the database never looks like a lost key.
    bool CanRead(AuthenticationAccountRecord row);

    bool CanRead(AuthenticationPasswordRecord row);

    Task<bool> ResetFactorsAsync(
        AuthenticationFactorReset reset,
        CancellationToken cancellationToken
    );

    Task<PasswordWriteReport> WriteReportingAsync(
        PasswordWrite write,
        CancellationToken cancellationToken
    );
}

public sealed partial class EfStrongAuthenticationStore<TContext>
    : IRecoveryAccounts
    where TContext : DbContext
{
    bool IRecoveryAccounts.CanRead(AuthenticationAccountRecord row) =>
        Reads(() => DecodeAccount(row));

    bool IRecoveryAccounts.CanRead(AuthenticationPasswordRecord row) =>
        Reads(() => UnprotectHash(row));

    private static bool Reads(Func<object> decode)
    {
        try
        {
            _ = decode();
            return true;
        }
        catch (Exception error) when (RecoveryKeys.CannotRead(error))
        {
            return false;
        }
    }
}

internal static class RecoveryKeys
{
    // Whether a failure to read a protected value says that its key is lost or
    // the value is damaged. Data Protection reports every failure as
    // cryptographic, with the cause inside: a key store that does not answer
    // passes, because a step deletes what cannot be read. A key ring without
    // keys is an InvalidOperationException.
    public static bool CannotRead(Exception error)
    {
        for (Exception? cause = error; cause is not null; )
        {
            if (
                cause
                is not (
                    CryptographicException
                    or FormatException
                    or JsonException
                    or ArgumentException
                    or InvalidOperationException
                )
            )
            {
                return false;
            }
            cause = cause.InnerException;
        }
        return true;
    }
}

internal static class RecoverySubjects
{
    // The subjects the history names, by account key. A log can repeat an
    // event, so a step takes each key, or each key with its factors, once.
    public static async IAsyncEnumerable<(
        string Key,
        SubjectToSecure Event
    )> ReadAsync(
        RecoveryContext context,
        [System.Runtime.CompilerServices.EnumeratorCancellation]
            CancellationToken cancellationToken
    )
    {
        await foreach (
            RecoveryEvent item in context.HistoryAsync(cancellationToken)
        )
        {
            if (item is SubjectToSecure secure)
            {
                yield return (
                    AuthenticationRules.SubjectKey(secure.Subject),
                    secure
                );
            }
        }
    }

    public static Task<AuthenticationAccountRecord?> AccountAsync(
        DbContext database,
        string key,
        CancellationToken cancellationToken
    ) =>
        database
            .Set<AuthenticationAccountRecord>()
            .AsNoTracking()
            .SingleOrDefaultAsync(row => row.Key == key, cancellationToken);
}
