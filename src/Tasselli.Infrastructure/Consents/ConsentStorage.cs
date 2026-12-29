using System.Collections.Immutable;
using System.Diagnostics.CodeAnalysis;
using System.Diagnostics.Metrics;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Recovery;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Tenancy;

namespace Tasselli.Infrastructure.Consents;

// What happened to a consent with nobody present, or to a token that can
// never be read. The public enum of a feature has the same values.
internal enum ConsentOutcome
{
    Ended = 1,
    Revoked = 2,
    RevocationUnsupported = 3,
    RevocationAbandoned = 4,
}

internal sealed record ConsentChange(
    string ConnectionId,
    short? DatabaseIndex,
    string ProviderId,
    ConsentOutcome Outcome
)
{
    public override string ToString() => "[consent change]";
}

// Renews one unused consent, or leaves it when the host has no such connection
// now.
internal delegate Task ConsentIdleRenewal<TGrant>(
    TGrant row,
    short? databaseIndex,
    CancellationToken cancellationToken
);

// The part of the stored consents that a feature supplies: one object for each
// pair of records, which every service below gets by its closed type.
// logCategory comes before the name of a service in its log category.
internal abstract class ConsentStorage<TGrant, TRevocation>(
    ConsentNames names,
    ConsentSeal seal,
    Counter<long> revocations,
    string logCategory
)
    where TGrant : ConsentGrantRecord, new()
    where TRevocation : ConsentRevocationRecord, new()
{
    public ConsentNames Names { get; } = names;
    public ConsentSeal Seal { get; } = seal;
    public ConsentRevocationLog Log { get; } = new(names.Word, revocations);

    // What a feature keeps beside its consents: nothing, unless it says so.
    // Everything it keeps is in the databases of the consents, by the person
    // who gave one.
    public virtual ImmutableArray<Type> MoreRecords => [];
    public virtual string? MoreTable => null;

    // How long a consent goes unused before the pass renews it; null for never.
    public abstract TimeSpan? RenewIdleAfter(IServiceProvider services);

    // Asked once for a pass, with the scope of the pass.
    public abstract ConsentIdleRenewal<TGrant> Renewal(
        IServiceProvider services
    );

    // What a failed renewal says in the log; null when the consent ended, which
    // the renewal has logged: no later try follows.
    public abstract string? RenewalFailure(Exception error);

    // The public exception for a consent that cannot be saved now.
    public abstract Exception Conflict();

    // The connection of an event that tells of a disconnect of this feature.
    public abstract string? Disconnected(RecoveryEvent item);

    // Deletes what is kept of the person, after their consents ended.
    public virtual Task<int> EraseMoreAsync(
        DbContext context,
        string subject,
        CancellationToken cancellationToken
    ) => Task.FromResult(0);

    // Deletes all of it from a copy; the count for the report.
    public virtual Task<long> DeleteMoreAsync(
        RecoveryContext recovery,
        DbContext context,
        CancellationToken cancellationToken
    ) => Task.FromResult(0L);

    // Saves the first key of the account hashes that context tracks. What an
    // earlier, lost key left can go in the same transaction. A DbUpdateException
    // says that another node was first.
    public virtual Task SaveKeyAsync(
        DbContext context,
        CancellationToken cancellationToken
    ) => context.SaveChangesAsync(cancellationToken);

    // In a scope of its own, so that a try of the execution strategy meets no
    // state of the one before it.
    public async Task ReportAsync(
        IServiceScopeFactory scopes,
        ConsentChange change,
        DbContext context,
        CancellationToken cancellationToken
    )
    {
        await using AsyncServiceScope scope = scopes.CreateAsyncScope();
        await ReportAsync(
            scope.ServiceProvider,
            change,
            context,
            cancellationToken
        );
    }

    public ILogger Logger(ILoggerFactory loggers, string service) =>
        loggers.CreateLogger(logCategory + service);

    public bool IsMapped(DbContext context) =>
        context.Model.FindEntityType(typeof(TGrant)) is not null
        && context.Model.FindEntityType(typeof(TRevocation)) is not null
        && MoreRecords.All(type =>
            context.Model.FindEntityType(type) is not null
        );

    // Reads the model only; no connection is opened. The databases of a router
    // are looked at when the pass opens them.
    public bool IsMappedBy<TContext>(IServiceProvider services)
        where TContext : DbContext
    {
        if (services.GetService<ITenantDatabaseRouter>() is not null)
        {
            return true;
        }
        if (
            services.GetService<IDbContextFactory<TContext>>()
            is not { } factory
        )
        {
            return false;
        }
        using TContext context = factory.CreateDbContext();
        return IsMapped(context);
    }

    public async Task<bool> IsMappedAsync(
        ConsentDatabase database,
        CancellationToken cancellationToken
    )
    {
        await using DbContext context = await database.Open(cancellationToken);
        return IsMapped(context);
    }

    public override string ToString() => "[consent storage]";

    // Tells the observer of the host, when it has one.
    protected abstract Task ReportAsync(
        IServiceProvider services,
        ConsentChange change,
        DbContext context,
        CancellationToken cancellationToken
    );
}

// The tries to end consents at a provider, and the texts about them. The word
// of the feature is part of each template, not one of its values.
[SuppressMessage(
    "Usage",
    "CA2254:Template should be a static expression",
    Justification = "The one variable part is the constant word of the feature."
)]
internal sealed class ConsentRevocationLog(
    string word,
    Counter<long> revocations
)
{
    public void Tried(string provider, string outcome) =>
        revocations.Add(
            1,
            new("provider", provider),
            new KeyValuePair<string, object?>("outcome", outcome)
        );

    // A token that was given up before any row for the pass.
    public void Unreadable(ILogger logger, string provider)
    {
        logger.LogWarning(
            $"The token of a {word} consent at provider {{ProviderId}} cannot be read, so it was not revoked and may still be in force there.",
            provider
        );
        Tried(provider, "abandoned");
    }

    public void Abandoned(ILogger logger, string provider) =>
        logger.LogWarning(
            $"A {word} consent at provider {{ProviderId}} could not be revoked and may still be in force there.",
            provider
        );

    public void RevocationFailed(ILogger logger, Exception error) =>
        logger.LogError(
            $"The revocation of a {word} consent failed with {{ErrorType}}; it is tried again.",
            error.GetType().Name
        );

    public void KeyMissing(ILogger logger, short? index, Exception error) =>
        logger.LogError(
            $"The key of the {word} account hashes of database {{Index}} is not available: {{ErrorType}}.",
            index,
            error.GetType().Name
        );

    public void RenewalFailed(ILogger logger, string failure) =>
        logger.LogWarning(
            $"The renewal of an unused {word} consent failed with {{Failure}}; it is tried again in an hour, then less often, without another warning.",
            failure
        );

    public void ErasureFailed(ILogger logger, short index, Exception error) =>
        logger.LogError(
            $"The erasure of {word} grants in database {{Index}} failed with {{ErrorType}}; rerun the erasure with the same ErasureId.",
            index,
            error.GetType().Name
        );

    public void ErasureFailed(ILogger logger, Exception error) =>
        logger.LogError(
            $"The erasure of a {word} grant failed with {{ErrorType}}; it is tried again at the next run.",
            error.GetType().Name
        );

    public void NotMapped(ILogger logger, short index) =>
        logger.LogWarning(
            $"Database {{Index}} does not map the {word} grants; it is skipped.",
            index
        );

    public void PassFailed(ILogger logger, Exception error) =>
        logger.LogError(
            $"The pass over the {word} grants failed with {{ErrorType}}.",
            error.GetType().Name
        );

    public override string ToString() => "[consent log]";
}
