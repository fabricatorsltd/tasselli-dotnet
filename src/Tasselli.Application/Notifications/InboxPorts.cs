using System.Security.Claims;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Application.Notifications;

/// <summary>
/// The product's rights over inbox scopes. Tasselli caches no answer: every
/// read, notice and mail asks again. Group members see notifications created
/// at or after their JoinedAt.
/// </summary>
public interface IInboxAccess
{
    /// <summary>The caller in the scope, or null when the caller may not read it.</summary>
    ValueTask<InboxReader?> ResolveReaderAsync(
        ClaimsPrincipal principal,
        string scope,
        CancellationToken cancellationToken
    );

    /// <summary>One page of the group's members; cursor is null on the first call.</summary>
    ValueTask<InboxGroupPage> ExpandAsync(
        string scope,
        string group,
        string? cursor,
        int limit,
        CancellationToken cancellationToken
    );

    /// <summary>Mail fan-out: which of these subjects may see the audience now, joined at or before createdAt.</summary>
    ValueTask<IReadOnlySet<AuthenticationSubject>> VisibleToAsync(
        string scope,
        InboxAudience audience,
        DateTimeOffset createdAt,
        IReadOnlyCollection<AuthenticationSubject> subjects,
        CancellationToken cancellationToken
    );

    /// <summary>Digest send: the indexes of the items the subject may see now.</summary>
    ValueTask<IReadOnlySet<int>> VisibleItemsAsync(
        AuthenticationSubject subject,
        string scope,
        IReadOnlyList<(InboxAudience Audience, DateTimeOffset CreatedAt)> items,
        CancellationToken cancellationToken
    );

    /// <summary>
    /// VisibleItemsAsync with the type, source and link of each item, for a
    /// product that decides by the resource an item is about. The digest send
    /// calls this one; by default it answers what VisibleItemsAsync answers.
    /// </summary>
    ValueTask<IReadOnlySet<int>> VisibleDigestItemsAsync(
        AuthenticationSubject subject,
        string scope,
        IReadOnlyList<InboxDigestItem> items,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(items);
        return VisibleItemsAsync(
            subject,
            scope,
            [.. items.Select(item => (item.Audience, item.CreatedAt))],
            cancellationToken
        );
    }

    /// <summary>The locales of the group's members, for the texts stored at publish.</summary>
    ValueTask<IReadOnlySet<string>> GroupLocalesAsync(
        string scope,
        string group,
        CancellationToken cancellationToken
    );

    /// <summary>The types the subject may see and set preferences for in the scope.</summary>
    ValueTask<IReadOnlySet<string>> VisibleTypesAsync(
        AuthenticationSubject subject,
        string scope,
        IReadOnlyCollection<string> types,
        CancellationToken cancellationToken
    );

    /// <summary>The scopes the caller may select.</summary>
    ValueTask<IReadOnlyList<InboxScopeChoice>> ScopesAsync(
        ClaimsPrincipal principal,
        CancellationToken cancellationToken
    );
}

/// <summary>One notification of a digest about to be sent. SourceKey is unique for its publisher app in the scope.</summary>
public sealed record InboxDigestItem(
    InboxAudience Audience,
    DateTimeOffset CreatedAt,
    string Type,
    string PublisherApp,
    string SourceKey,
    string? Link
)
{
    public override string ToString() => "[inbox digest item]";
}

public interface IInboxCatalogScope
{
    /// <summary>The catalog tenant whose overrides apply to product types published in a scope; null: base catalogs only.</summary>
    ValueTask<string?> CatalogTenantAsync(
        string scope,
        CancellationToken cancellationToken
    );
}

public interface IInboxRecipientDirectory
{
    /// <summary>Address (null: no mail), locale and IANA time zone per subject; unknown subjects omitted.</summary>
    ValueTask<IReadOnlyList<InboxRecipient>> ResolveAsync(
        string scope,
        IReadOnlyList<AuthenticationSubject> subjects,
        CancellationToken cancellationToken
    );
}
