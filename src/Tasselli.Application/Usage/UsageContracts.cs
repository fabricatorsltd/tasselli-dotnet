using System.Collections.Immutable;
using Tasselli.Application.Scoping;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Application.Usage;

/// <summary>What was used: a page, an action or a record.</summary>
public enum UsageKind
{
    Page = 0,
    Action = 1,
    Record = 2,
}

/// <summary>A kind and an opaque id of 1 to 200 of [A-Za-z0-9._:-]. A surrogate key, never a natural key.</summary>
public readonly record struct UsageKey(UsageKind Kind, string Id);

/// <summary>
/// The authenticated subject and session of a usage call. Build it with
/// UsageCallers.From, which sets Impersonated: a caller built by hand would
/// let staff write into the person's memory. ToString is redacted.
/// </summary>
public sealed record UsageCaller(AuthenticationSubject Subject, Guid SessionId)
{
    /// <summary>True in an impersonation session: nothing is written and reads are empty.</summary>
    public bool Impersonated { get; init; }

    public override string ToString() => "[usage caller]";
}

/// <summary>An item the person may see now, with its display data. ToString is redacted.</summary>
public sealed record UsageItem(UsageKey Key, string Title, string Link)
{
    public string? Subtitle { get; init; }

    public override string ToString() => "[usage item]";
}

/// <summary>The resolver's answer. ToString is redacted.</summary>
public sealed record UsageResolution(IReadOnlyList<UsageItem> Allowed)
{
    /// <summary>
    /// Requested ids the product knows are gone (deleted records); Tasselli
    /// removes their rows. A key that was not requested is ignored.
    /// </summary>
    public IReadOnlyList<UsageKey> Forget { get; init; } = [];

    public override string ToString() => "[usage resolution]";
}

/// <summary>
/// The product callback that takes the stored ids, drops those the person may
/// no longer see and returns the display data for the rest. Called once per
/// read step with every candidate id.
/// </summary>
public interface IUsageItemResolver
{
    ValueTask<UsageResolution> ResolveAsync(
        UsageCaller caller,
        WorkScope scope,
        IReadOnlyList<UsageKey> keys,
        CancellationToken cancellationToken
    );
}

/// <summary>A read's answer. ToString is redacted.</summary>
public sealed record UsageList(
    ImmutableArray<UsageItem> Items,
    bool OptedOut,
    bool Incomplete
)
{
    public override string ToString() => "[usage list]";
}

/// <summary>
/// Usage memory: one aggregate row per person, scope and item, with a
/// frecency score. Failures throw UsageException.
/// </summary>
public interface IUsageMemory
{
    /// <summary>Records one use of each key at the server's clock. Build the caller with UsageCallers.From.</summary>
    Task RecordAsync(
        UsageCaller caller,
        WorkScope scope,
        IReadOnlyList<UsageKey> keys,
        CancellationToken cancellationToken = default
    );

    /// <summary>The items ordered by frecency, after the resolver rechecked every one.</summary>
    Task<UsageList> ReadFrequentAsync(
        UsageCaller caller,
        WorkScope scope,
        UsageKind? kind,
        int limit,
        CancellationToken cancellationToken = default
    );

    /// <summary>The items ordered by last use, after the resolver rechecked every one.</summary>
    Task<UsageList> ReadRecentAsync(
        UsageCaller caller,
        WorkScope scope,
        UsageKind? kind,
        int limit,
        CancellationToken cancellationToken = default
    );

    /// <summary>Deletes the caller's rows for the keys in the scope; answers the same whether rows existed or not.</summary>
    Task ForgetAsync(
        UsageCaller caller,
        WorkScope scope,
        IReadOnlyList<UsageKey> keys,
        CancellationToken cancellationToken = default
    );

    /// <summary>Deletes all of the caller's rows in the scope.</summary>
    Task ForgetScopeAsync(
        UsageCaller caller,
        WorkScope scope,
        CancellationToken cancellationToken = default
    );

    /// <summary>False when the subject has opted out.</summary>
    Task<bool> IsEnabledAsync(
        AuthenticationSubject subject,
        CancellationToken cancellationToken = default
    );

    /// <summary>
    /// Opting out deletes every row of the subject in every scope and keeps a
    /// flag; opting in deletes the rows again before it removes the flag. An
    /// impersonation session throws Impersonation.ActorRefused.
    /// </summary>
    Task SetEnabledAsync(
        UsageCaller caller,
        bool enabled,
        CancellationToken cancellationToken = default
    );
}
