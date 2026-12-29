using System.Collections.Immutable;
using System.Diagnostics.Metrics;
using System.Security.Claims;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Authentication.OpenIdConnect;

// What the renewal of the consents of one feature needs to know about it.
internal abstract class ConsentFeature(
    ConsentNames names,
    ConsentSeal seal,
    ConsentMetrics metrics
)
{
    public ConsentNames Names { get; } = names;
    public ConsentSeal Seal { get; } = seal;
    public ConsentMetrics Metrics { get; } = metrics;

    // The public flow, which names the log category.
    public abstract Type Flow { get; }

    // What the finish answers. A property, not a key: hosts name the two by
    // different JSON policies.
    public abstract object Answer(string outcome);

    public abstract void LogFailed(
        ILogger logger,
        string providerId,
        string step,
        string reason
    );

    public abstract void LogEnded(
        ILogger logger,
        string providerId,
        string? error
    );

    public abstract void LogNotStored(
        ILogger logger,
        string providerId,
        string errorType
    );

    public override string ToString() => "[consent feature]";
}

// The part of the flow that a feature supplies: one object without state of
// its own, which finds the services of a request in what it is given.
internal abstract class ConsentFeature<TState, TGrant>(
    ConsentNames names,
    ConsentSeal seal,
    ConsentMetrics metrics
) : ConsentFeature(names, seal, metrics)
    where TState : ConsentState
    where TGrant : class, IConsentGrant
{
    // The whole set each time: a later flow replaces it. Throws
    // ArgumentException for what this provider does not offer.
    public abstract ImmutableArray<string> Scopes(
        OidcProvider provider,
        TState state
    );

    public abstract IConsentGrants<TGrant> Grants(IServiceProvider services);

    // The outcome when the stored consent of the same account is for something
    // else than the one of the flow; null when both are for the same.
    public abstract string? OtherTarget(ConsentSecret stored, TState state);

    // What the access token has to prove before anything is saved, and the
    // address of the account.
    public abstract Task<ConsentCheck> CheckAsync(
        ConsentAgreement<TState> agreement,
        ConsentStep step,
        CancellationToken cancellationToken
    );

    public abstract ConsentSecret Secret(
        ConsentAgreement<TState> agreement,
        string refreshToken
    );

    // Calls the completion of the host, and returns the grant it was given;
    // null for one that is not valid, which is not given to the host.
    public abstract Task<TGrant?> CompleteAsync(
        ConsentAgreement<TState> agreement,
        ConsentToStore stored,
        CancellationToken cancellationToken
    );

    // The public exception that a completion lets pass when the account is
    // being disconnected.
    public abstract bool IsConflict(Exception error);
}

// What the provider confirmed about the person who came back.
internal sealed class ConsentAgreement<TState>(
    IServiceProvider services,
    OidcProvider provider,
    TState state,
    ClaimsPrincipal principal,
    ProviderAccountKey account,
    ImmutableArray<string> scopes,
    string accessToken
)
    where TState : ConsentState
{
    public IServiceProvider Services { get; } = services;
    public OidcProvider Provider { get; } = provider;
    public TState State { get; } = state;
    public ClaimsPrincipal Principal { get; } = principal;
    public ProviderAccountKey Account { get; } = account;
    public ImmutableArray<string> Scopes { get; } = scopes;

    public string RevealAccessToken() => accessToken;

    public override string ToString() => "[consent agreement]";
}

// Refused is the outcome of a flow that ends here.
internal readonly record struct ConsentCheck(string? Refused, string Address)
{
    public static ConsentCheck Refuse(string outcome) => new(outcome, "");

    public override string ToString() => "[consent check]";
}

internal sealed record ConsentToStore(
    string Address,
    long Version,
    string SubjectKey,
    DateTimeOffset At,
    string ProtectedPayload
)
{
    public override string ToString() => "[consent to store]";
}

// Where a finish stands, for the log of one that throws.
internal sealed class ConsentStep(
    ConsentFeature feature,
    IServiceProvider services,
    string? providerId
)
{
    public string Name { get; set; } = "flow";

    public string Failed(string reason) => Failed(Name, reason);

    public string Failed(string step, string reason)
    {
        if (
            services.GetService<ILoggerFactory>()?.CreateLogger(feature.Flow) is
            { } logger
        )
        {
            feature.LogFailed(logger, providerId ?? "unknown", step, reason);
        }
        return ConsentOutcomes.Failed;
    }

    // The provider said neither yes nor no.
    public string Unanswered(int? status)
    {
        string failed = Failed(
            status is { } code ? $"HTTP {code}" : "no answer"
        );
        return status is null or 408 or 429 or >= 500
            ? ConsentOutcomes.TryAgain
            : failed;
    }
}

// The words the page reads: the first three from the query, the rest from the
// answer of the finish. A feature can add its own.
internal static class ConsentOutcomes
{
    internal const string Finish = "finish";
    internal const string Denied = "denied";
    internal const string Failed = "failed";
    internal const string Connected = "connected";
    internal const string MissingPermission = "missing-permission";
    internal const string OtherAccount = "other-account";
    internal const string NoAccess = "no-access";
    internal const string TryAgain = "try-again";
    internal const string Repeated = "repeated";

    // Counted only: a callback of another browser gets a refusal.
    internal const string Rejected = "rejected";
}

// Tags are the provider id and an outcome; the id of a row that names no
// provider of this host is not one.
internal sealed class ConsentMetrics(
    Counter<long> flows,
    Counter<long> renewals,
    Counter<long> ended
)
{
    internal void Flow(string? providerId, string outcome) =>
        Count(flows, providerId, outcome);

    internal void Renewed(string? providerId, string outcome) =>
        Count(renewals, providerId, outcome);

    internal void Ended(string providerId) =>
        ended.Add(1, new KeyValuePair<string, object?>("provider", providerId));

    private static void Count(
        Counter<long> counter,
        string? providerId,
        string outcome
    ) =>
        counter.Add(
            1,
            new KeyValuePair<string, object?>(
                "provider",
                providerId ?? "unknown"
            ),
            new KeyValuePair<string, object?>("outcome", outcome)
        );
}

// One flow, as it travels in the state of the handler and then in the cookie
// of the finish. Both are encrypted; nothing of it is read from a query. A
// feature derives its record, which adds what the person agrees to, and fills
// in the connection and the return path; the rest is that of the engine.
internal abstract record ConsentState
{
    public Guid Id { get; init; }
    public string Secret { get; init; } = "";
    public string ProviderId { get; init; } = "";
    public string Origin { get; init; } = "";
    public string ConnectionId { get; init; } = "";
    public short? DatabaseIndex { get; init; }
    public long ConnectionRevision { get; init; }
    public string Authority { get; init; } = "";
    public Guid UserId { get; init; }
    public string Session { get; init; } = "";
    public string Nonce { get; init; } = "";
    public string ReturnPath { get; init; } = "";
    public DateTimeOffset StartedAt { get; init; }

    // Sealed: a derived record would print every member, the secret too.
    public sealed override string ToString() => "[consent state]";

    internal AuthenticationSubject Subject() => new(Authority, UserId);
}
