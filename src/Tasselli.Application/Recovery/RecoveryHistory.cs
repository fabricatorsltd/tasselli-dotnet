using Tasselli.Application.Security.Erasure;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Application.Recovery;

/// <summary>
/// Reads what the product wrote outside the database, which a restore does not
/// take back. The recovery repeats every event it returns, so protect the log
/// like the records of the erasures.
/// </summary>
public interface IRecoveryHistory
{
    /// <summary>The events since an instant, in any order; a repeated one does no harm. Returns also the erasures that were asked for before it and finished after it. Throws when the log does not reach back that far.</summary>
    IAsyncEnumerable<RecoveryEvent> ReadAsync(
        DateTimeOffset since,
        CancellationToken cancellationToken
    );

    /// <summary>The instant of the newest entry of the log, of any kind and also when it is before the restore point; null, as by default, when the log cannot say. The report shows it, and warns when the old system stopped more than a day after it.</summary>
    Task<DateTimeOffset?> NewestAsync(CancellationToken cancellationToken) =>
        Task.FromResult<DateTimeOffset?>(null);
}

/// <summary>Something that happened after the restore point and that the restored database does not know. ToString is redacted.</summary>
public abstract record RecoveryEvent
{
    /// <summary>Redacted.</summary>
    public sealed override string ToString() => "[recovery event]";
}

/// <summary>A person was erased.</summary>
/// <param name="Request">The original request, with its ErasureId.</param>
public sealed record SubjectErased(SubjectErasureRequest Request)
    : RecoveryEvent;

/// <summary>The password or some factors of a person were replaced, removed or reset, so the old ones must not work again.</summary>
/// <param name="Subject">The person.</param>
/// <param name="Password">Whether the password was changed, reset or removed.</param>
/// <param name="Factors">The kinds of the factors that were replaced, removed or reset; None when only the password was. The recovery resets every factor of these kinds.</param>
public sealed record SubjectToSecure(
    AuthenticationSubject Subject,
    bool Password,
    FactorResetScope Factors
) : RecoveryEvent;

/// <summary>An API key was revoked.</summary>
/// <param name="KeyId">The id of the key, never the key.</param>
public sealed record ApiKeyRevoked(string KeyId) : RecoveryEvent;

/// <summary>A webhook subscription was deleted, disabled or moved to another URL.</summary>
/// <param name="SubscriptionId">The id of the subscription.</param>
public sealed record WebhookWithdrawn(Guid SubscriptionId) : RecoveryEvent;

/// <summary>A connected mailbox was disconnected, or a permission was taken from it: from large to small messages, or no more reading. Only a host that connects mailboxes by consent returns it.</summary>
/// <param name="ConnectionId">The id of the mailbox, the one of MailConnection.Id.</param>
public sealed record MailboxDisconnected(string ConnectionId) : RecoveryEvent;

/// <summary>A calendar connection was disconnected. Only a host that connects calendars by consent returns it.</summary>
/// <param name="ConnectionId">The id of the connection, the one of CalendarConnection.Id.</param>
public sealed record CalendarDisconnected(string ConnectionId) : RecoveryEvent;
