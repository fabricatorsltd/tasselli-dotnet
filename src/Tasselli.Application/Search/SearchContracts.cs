using System.Collections.Immutable;
using System.Globalization;
using Tasselli.Application.Scoping;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Kernel.Security.Authorization;

namespace Tasselli.Application.Search;

/// <summary>
/// One provider's catalog entry: a module's search over its own data, the
/// permissions a person needs to use it and the hit types it may return.
/// </summary>
public sealed record SearchProviderDescriptor(
    string Id,
    ImmutableArray<string> Permissions,
    ImmutableArray<string> Types
)
{
    /// <summary>
    /// Overrides SearchOptions.ProviderTimeout and is overridden by
    /// SearchOptions.ProviderTimeouts; 100 ms to 15 s, cut to Deadline at use.
    /// </summary>
    public TimeSpan? Timeout { get; init; }
}

/// <summary>
/// Optional. Runs in each provider's own DI scope before the provider is
/// resolved, so request-scoped state (tenant accessors, the current user) can
/// be set from trusted values.
/// </summary>
public interface ISearchProviderScopeInitializer
{
    ValueTask InitializeAsync(
        IServiceProvider services,
        WorkScope scope,
        SearchCaller caller,
        CancellationToken cancellationToken
    );
}

/// <summary>
/// Optional. Resolved from the same scope as ISearch, once per search and
/// only when at least one provider is allowed. Returns the ids that take part
/// in this scope; ids it does not return are off, and a null set is a failure.
/// Not registered: every allowed provider takes part.
/// </summary>
public interface ISearchProviderAvailability
{
    ValueTask<IReadOnlySet<string>> GetEnabledAsync(
        WorkScope scope,
        IReadOnlyCollection<string> providerIds,
        CancellationToken cancellationToken
    );
}

/// <summary>
/// A module's search. It filters rows to what the person may see in the
/// database query itself and returns hits with a score from 0 to 1.
/// </summary>
public interface ISearchProvider
{
    Task<IReadOnlyList<SearchHit>> SearchAsync(
        SearchQuery query,
        CancellationToken cancellationToken
    );
}

/// <summary>What a provider receives. ToString is redacted.</summary>
public sealed record SearchQuery(
    string Text,
    string Residual,
    ImmutableArray<SearchFilter> Filters,
    WorkScope Scope,
    PermissionActor Actor,
    PermissionResource? Resource,
    int Limit
)
{
    public override string ToString() => "[search query]";
}

/// <summary>One hit of a provider. ToString is redacted.</summary>
public sealed record SearchHit(
    string Type,
    string Id,
    string Title,
    double Score
)
{
    public string? Subtitle { get; init; }

    public string Link { get; init; } = "";

    /// <summary>Empty: the provider id.</summary>
    public string Group { get; init; } = "";

    public override string ToString() => "[search hit]";
}

/// <summary>One ranked item of the merged answer. ToString is redacted.</summary>
public sealed record SearchResult(
    string Type,
    string Id,
    string Title,
    string? Subtitle,
    string Link,
    double Score,
    string Group
)
{
    public override string ToString() => "[search result]";
}

/// <summary>
/// The merged answer. Incomplete lists the allowed and enabled providers that
/// timed out, failed or were skipped. ToString is redacted.
/// </summary>
public sealed record SearchAnswer(
    ImmutableArray<SearchResult> Results,
    ImmutableArray<string> Incomplete,
    bool Truncated
)
{
    public override string ToString() => "[search answer]";
}

/// <summary>The authenticated subject, session and permission binding of a search.</summary>
public sealed record SearchCaller(
    AuthenticationSubject Subject,
    Guid SessionId,
    PermissionActor Actor,
    PermissionResource? Resource
)
{
    /// <summary>True in an impersonation session.</summary>
    public bool Impersonated { get; init; }

    public override string ToString() => "[search caller]";
}

/// <summary>
/// Search across the registered providers. Failures throw SearchException;
/// the caller's own cancellation throws OperationCanceledException.
/// </summary>
public interface ISearch
{
    Task<SearchAnswer> SearchAsync(
        SearchCaller caller,
        WorkScope scope,
        string text,
        int limit,
        CancellationToken cancellationToken = default
    );
}

/// <summary>
/// Product code that recognizes a pattern in the query text and turns it into
/// typed filters. Pure and synchronous, with no I/O; every pattern uses
/// RegexOptions.NonBacktracking or a match timeout.
/// </summary>
public interface ISearchInterpreter
{
    /// <summary>Catalog id grammar.</summary>
    string Id { get; }

    /// <summary>Ascending; ties by Id, ordinal.</summary>
    int Order { get; }

    IEnumerable<SearchFilter> Interpret(string text, CultureInfo culture);
}

/// <summary>A typed hint an interpreter found in the query. ToString is redacted.</summary>
public abstract record SearchFilter
{
    public SearchSpan Span { get; init; }

    /// <summary>Set by Tasselli to the id of the interpreter that produced the filter.</summary>
    public string Interpreter { get; internal set; } = "";

    public sealed override string ToString() => "[search filter]";
}

/// <summary>The part of the normalized text a filter was read from.</summary>
public readonly record struct SearchSpan(int Start, int Length);

/// <summary>A document number, a tax code or another identifier.</summary>
public sealed record SearchIdentifierFilter(string Kind, string Value)
    : SearchFilter;

/// <summary>An amount, with its currency when the text named one.</summary>
public sealed record SearchAmountFilter(decimal Value, string? Currency)
    : SearchFilter;

/// <summary>An inclusive range of dates.</summary>
public sealed record SearchDateRangeFilter(DateOnly From, DateOnly To)
    : SearchFilter;
