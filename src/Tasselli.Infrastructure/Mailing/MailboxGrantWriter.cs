using Microsoft.EntityFrameworkCore;
using Tasselli.Application.Mailing;

namespace Tasselli.Infrastructure.Mailing;

/// <summary>
/// Adds the consent of a mailbox to the caller's context, or takes it out.
/// Nothing is written until the caller saves, so it commits or rolls back with
/// the host's own row.
/// </summary>
public interface IMailboxGrantWriter
{
    /// <summary>
    /// Stores the consent in place of the one the mailbox has. Throws
    /// MailboxConsentConflictException while access to the same account is
    /// being ended at the provider, and InvalidOperationException when the
    /// mailbox has a consent of another account, ended or not, that was not
    /// disconnected before or with this context.
    /// </summary>
    Task SaveAsync(
        MailboxConsent consent,
        DbContext context,
        CancellationToken cancellationToken = default
    );

    /// <summary>
    /// Deletes the consent; false when the mailbox has none. With
    /// revokeAtProvider the refresh token waits, sealed, until the background
    /// pass revokes it: Google then ends the access of the whole project to
    /// that account, unless another mailbox of this database still uses it.
    /// Microsoft cannot revoke one consent, so there it stays in force until
    /// the person or an administrator removes it. A token that can never be
    /// read is not revoked, and IMailboxGrantObserver receives
    /// RevocationAbandoned with this context.
    /// </summary>
    Task<bool> DisconnectAsync(
        string connectionId,
        DbContext context,
        bool revokeAtProvider = true,
        CancellationToken cancellationToken = default
    );
}

/// <summary>
/// Receives what happens to a consent when nobody is present, in the
/// transaction that records it. Add tracked changes only: Tasselli saves and
/// commits. A throw rolls the change back, and it is made again later. Connect
/// and disconnect are not reported, because the host does them itself, except
/// a disconnect whose token can never be read: it reports RevocationAbandoned
/// with the context of the host, which saves.
/// </summary>
public interface IMailboxGrantObserver
{
    Task OnChangedAsync(
        MailboxGrantChange change,
        DbContext context,
        CancellationToken cancellationToken
    );
}

/// <summary>What happened to the consent of a mailbox. After a disconnect the connection can be gone, or connected again.</summary>
/// <param name="ConnectionId">The mailbox.</param>
/// <param name="DatabaseIndex">Its database; null on a host without tenant databases.</param>
/// <param name="ProviderId">The id of the provider.</param>
/// <param name="Outcome">What happened.</param>
public sealed record MailboxGrantChange(
    string ConnectionId,
    short? DatabaseIndex,
    string ProviderId,
    MailboxGrantOutcome Outcome
)
{
    public override string ToString() => "[mailbox grant change]";
}

/// <summary>What happened to a consent.</summary>
public enum MailboxGrantOutcome
{
    /// <summary>The provider no longer accepts it. Queued mail waits for the person to connect again.</summary>
    Ended = 1,

    /// <summary>The provider ended it after a disconnect or an erasure, or had already ended it.</summary>
    Revoked = 2,

    /// <summary>The provider cannot end it, as Microsoft: the person or an administrator removes it there.</summary>
    RevocationUnsupported = 3,

    /// <summary>The provider did not end it after every try, or its token can never be read; it may still be in force there.</summary>
    RevocationAbandoned = 4,
}
