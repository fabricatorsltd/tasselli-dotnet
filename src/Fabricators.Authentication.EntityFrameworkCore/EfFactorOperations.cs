using System.Security.Cryptography;
using System.Text;
using Fabricators.Application.Security.StrongAuthentication;
using Microsoft.EntityFrameworkCore;

namespace Fabricators.Authentication.EntityFrameworkCore;

public sealed partial class EfStrongAuthenticationStore<TContext>
    where TContext : DbContext
{
    private const string FactorsResetEvent = "Authentication.FactorsReset";

    public async Task<bool> ResetFactorsAsync(
        AuthenticationFactorReset reset,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(reset);
        if (reset.EventId == Guid.Empty)
        {
            throw new ArgumentException(
                "A stable security-event ID is required.",
                nameof(reset)
            );
        }
        if (
            reset.Scope == FactorResetScope.None
            || (reset.Scope & ~FactorResetScope.All) != 0
        )
        {
            throw new ArgumentOutOfRangeException(nameof(reset));
        }
        AuthenticationRules.ActorKey(reset.ActorKey);
        string key = AuthenticationRules.SubjectKey(reset.Subject);
        if (await ReadAsync(reset.Subject, cancellationToken) is null)
        {
            await TryCommitAsync(
                new(
                    AuthenticationRules.Empty(reset.Subject),
                    -1,
                    null,
                    reset.Now,
                    1,
                    "Authentication.SubjectInitialized"
                )
                {
                    ActorKey = reset.ActorKey,
                },
                cancellationToken
            );
        }
        // Separate from the raw event ID so the same security event can also
        // drive InvalidateSubjectAsync, which keys its audit row on it.
        Guid auditId = new(
            SHA256
                .HashData(
                    Encoding.UTF8.GetBytes(
                        "factors-reset\0" + reset.EventId.ToString("N")
                    )
                )
                .AsSpan(0, 16)
        );
        return await SessionTransactionAsync(
            async context =>
            {
                AuthenticationAccountRecord row = await LockAccountAsync(
                    context,
                    key,
                    cancellationToken
                );
                AuthenticationAccount account = DecodeAccount(row);
                AuthenticationAuditRecord? existing = await context
                    .Set<AuthenticationAuditRecord>()
                    .AsNoTracking()
                    .SingleOrDefaultAsync(
                        value => value.Id == auditId,
                        cancellationToken
                    );
                if (existing is not null)
                {
                    if (
                        existing.AccountKey != key
                        || existing.EventCode != FactorsResetEvent
                    )
                    {
                        throw InvalidState();
                    }
                    return false;
                }
                AuthenticationAccount changed = account with
                {
                    Totp = reset.Scope.HasFlag(FactorResetScope.Totp)
                        ? null
                        : account.Totp,
                    Passkeys = reset.Scope.HasFlag(FactorResetScope.Passkeys)
                        ? []
                        : account.Passkeys,
                    RecoveryHashes = reset.Scope.HasFlag(
                        FactorResetScope.Recovery
                    )
                        ? []
                        : account.RecoveryHashes,
                    CredentialVersion = checked(account.CredentialVersion + 1),
                    SecurityVersion = checked(account.SecurityVersion + 1),
                    Completions = [],
                };
                if (changed.Totp is null && changed.Passkeys.IsEmpty)
                {
                    changed = changed with { RecoveryHashes = [] };
                }
                WriteAccount(row, changed);
                await SynchronizeIndexAsync(
                    context,
                    key,
                    changed,
                    cancellationToken
                );
                AuthenticationAuditRecord audit = Audit(
                    reset.Subject.Authority,
                    key,
                    FactorsResetEvent,
                    reset.Now,
                    reset.ActorKey
                );
                audit.Id = auditId;
                context.Add(audit);
                await context.SaveChangesAsync(cancellationToken);
                return true;
            },
            cancellationToken
        );
    }
}
