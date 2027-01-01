using Microsoft.EntityFrameworkCore;

namespace Tasselli.Push.EntityFrameworkCore;

/// <summary>
/// The phones and their handles, on the context of the host and inside its
/// current transaction when there is one.
/// </summary>
public interface IPushPhones
{
    /// <summary>
    /// Adds a phone to the context without saving it, so that the host saves its
    /// own row with the same id in the same SaveChanges.
    /// </summary>
    /// <param name="context">The context of the host.</param>
    /// <param name="app">The name of the app in PushOptions.Apps.</param>
    /// <param name="target">Where to push.</param>
    /// <returns>The id of the phone.</returns>
    string Add(DbContext context, string app, PushTarget target);

    /// <summary>Replaces the target and clears the dead mark. The last use stays.</summary>
    /// <param name="context">The context of the host.</param>
    /// <param name="phoneId">The phone.</param>
    /// <param name="target">Where to push from now on.</param>
    /// <param name="cancellationToken">Stops the call.</param>
    /// <returns>False when there is no such phone.</returns>
    Task<bool> ReplaceTargetAsync(
        DbContext context,
        string phoneId,
        PushTarget target,
        CancellationToken cancellationToken = default
    );

    /// <summary>Records today as the day of the last use.</summary>
    /// <param name="context">The context of the host.</param>
    /// <param name="phoneId">The phone.</param>
    /// <param name="cancellationToken">Stops the call.</param>
    /// <returns>False when there is no such phone.</returns>
    Task<bool> MarkUsedAsync(
        DbContext context,
        string phoneId,
        CancellationToken cancellationToken = default
    );

    /// <summary>Removes the phone, its handles and what cascades from it.</summary>
    /// <param name="context">The context of the host.</param>
    /// <param name="phoneId">The phone.</param>
    /// <param name="cancellationToken">Stops the call.</param>
    /// <returns>False when there is no such phone.</returns>
    Task<bool> RemoveAsync(
        DbContext context,
        string phoneId,
        CancellationToken cancellationToken = default
    );

    /// <summary>
    /// Creates a handle and saves it. The context has no unsaved change. The
    /// handle is returned here and nowhere else.
    /// </summary>
    /// <param name="context">The context of the host.</param>
    /// <param name="phoneId">The phone.</param>
    /// <param name="cancellationToken">Stops the call.</param>
    /// <returns>The handle, or why there is none.</returns>
    Task<PushHandleCreation> CreateHandleAsync(
        DbContext context,
        string phoneId,
        CancellationToken cancellationToken = default
    );

    /// <summary>Revokes the handle of the phone that has the tag.</summary>
    /// <param name="context">The context of the host.</param>
    /// <param name="phoneId">The phone.</param>
    /// <param name="tag">The tag given with the handle.</param>
    /// <param name="cancellationToken">Stops the call.</param>
    /// <returns>False when the phone has no such handle.</returns>
    Task<bool> RevokeHandleAsync(
        DbContext context,
        string phoneId,
        string tag,
        CancellationToken cancellationToken = default
    );

    /// <summary>Removes, in batches, the phones silent or dead for longer than the ages.</summary>
    /// <param name="context">The context of the host.</param>
    /// <param name="silentFor">Without a use for more than these whole days; at least one day.</param>
    /// <param name="deadFor">Dead for at least this long.</param>
    /// <param name="cancellationToken">Stops the call.</param>
    /// <returns>The phones removed.</returns>
    Task<int> ForgetAsync(
        DbContext context,
        TimeSpan silentFor,
        TimeSpan deadFor,
        CancellationToken cancellationToken = default
    );
}

/// <summary>How the creation of a handle ended.</summary>
public enum PushHandleStatus
{
    /// <summary>The handle is in the result.</summary>
    Created,

    /// <summary>There is no such phone.</summary>
    UnknownPhone,

    /// <summary>The phone has HandlesPerPhone handles already.</summary>
    TooMany,
}

/// <summary>A new handle, or why there is none.</summary>
/// <param name="Status">How it ended.</param>
/// <param name="Handle">Who has it can push to the phone.</param>
/// <param name="Tag">Names the handle to its phone.</param>
public sealed record PushHandleCreation(
    PushHandleStatus Status,
    string? Handle = null,
    string? Tag = null
)
{
    /// <summary>Redacted.</summary>
    public override string ToString() => $"[push handle {Status}]";
}

/// <summary>The phone behind a handle, for the content of a push.</summary>
/// <param name="PhoneId">The phone.</param>
/// <param name="App">The name of its app.</param>
/// <param name="Platform">Who takes the push.</param>
/// <param name="Tag">The tag of the handle.</param>
public sealed record PushRecipient(
    string PhoneId,
    string App,
    PushPlatform Platform,
    string Tag
)
{
    /// <summary>Redacted.</summary>
    public override string ToString() => "[push recipient]";
}

/// <summary>What a push to a handle carries.</summary>
public sealed class PushContent
{
    /// <summary>See PushRequest.Payload.</summary>
    public required string Payload { get; init; }

    /// <summary>What the push is for; default Alert.</summary>
    public PushKind Kind { get; init; } = PushKind.Alert;

    /// <summary>See PushRequest.CollapseId.</summary>
    public string? CollapseId { get; init; }

    /// <summary>Redacted.</summary>
    public override string ToString() => "[push content]";
}

/// <summary>One push to the phone behind a handle.</summary>
public sealed class PushHandleRequest
{
    /// <summary>The handle, as it was created.</summary>
    public required string Handle { get; init; }

    /// <summary>Builds the content once the phone is known, or answers null to send nothing to it.</summary>
    public required Func<PushRecipient, PushContent?> Content { get; init; }

    /// <summary>See PushRequest.ExpiresAt.</summary>
    public required DateTimeOffset ExpiresAt { get; init; }

    /// <summary>The time for everything, the database included; default 10 seconds.</summary>
    public TimeSpan Budget { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>
    /// Whom the caller pushes for, such as one product: 1 to 128 characters. It
    /// has limits of its own, so take it from who the caller proved to be, never
    /// from the request.
    /// </summary>
    public string? Group { get; init; }

    // Counts against no limit: a removal, of which there is one for each push.
    internal bool IsUncounted { get; init; }

    /// <summary>Redacted.</summary>
    public override string ToString() => "[push handle request]";
}

/// <summary>How a push to a handle ended.</summary>
public enum PushHandleOutcome
{
    /// <summary>The push service took it. It is not delivered yet.</summary>
    Sent,

    /// <summary>The app is no longer there. The phone is marked dead if its target is still the one tried.</summary>
    Gone,

    /// <summary>The target is called invalid, or its address may not be called. Nothing is marked.</summary>
    Rejected,

    /// <summary>A limit of this package, or the push service asks to slow down.</summary>
    Limited,

    /// <summary>ExpiresAt passed before an attempt could start.</summary>
    Expired,

    /// <summary>Content answered null, or the target changed to another platform during the send.</summary>
    Stopped,

    /// <summary>The network, the provider, the configuration or the sealed target; Reason says which.</summary>
    Failed,

    /// <summary>No such handle: never created, revoked, or its phone is removed.</summary>
    UnknownHandle,

    /// <summary>The phone is marked dead until its target is replaced.</summary>
    Asleep,
}

/// <summary>The outcome of a push to a handle.</summary>
/// <param name="Outcome">How it ended.</param>
/// <param name="Reason">A short word, safe to log. With Limited it is "limit" for a limit of this package.</param>
/// <param name="RetryAfter">With Limited, how long to wait.</param>
public sealed record PushHandleResult(
    PushHandleOutcome Outcome,
    string? Reason = null,
    TimeSpan? RetryAfter = null
);

/// <summary>Sends pushes to handles.</summary>
public interface IPushHandleSender
{
    /// <summary>
    /// Sends one push. It reads in contexts of its own, and writes only the dead
    /// mark.
    /// </summary>
    /// <param name="request">The push.</param>
    /// <param name="cancellationToken">Stops the send.</param>
    /// <returns>The outcome.</returns>
    Task<PushHandleResult> SendAsync(
        PushHandleRequest request,
        CancellationToken cancellationToken = default
    );
}
