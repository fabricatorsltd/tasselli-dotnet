using System.Globalization;
using Microsoft.EntityFrameworkCore;
using Tasselli.Application.Auditing;
using Tasselli.Auditing;

namespace Tasselli.Authentication.EntityFrameworkCore;

/// <summary>The access chain over authentication_audit (AddTasselliAccessChain).</summary>
public sealed class AccessChainOptions
{
    public const string RefreshEventCode = "Authentication.SessionRefreshed";

    /// <summary>
    /// Chains Authentication.SessionRefreshed rows; true by default. When
    /// false those rows stay in authentication_audit unchained and the backfill
    /// skips them too. Replay revocations are always chained. A refresh
    /// conflict writes no event.
    /// </summary>
    public bool ChainRefreshEvents { get; set; } = true;

    /// <summary>The backfill only chains rows older than now minus this margin; 1 hour by default, at least 1 minute.</summary>
    public TimeSpan BackfillMargin { get; set; } = TimeSpan.FromHours(1);

    /// <summary>Rows the backfill reads per page, 1 to 5000.</summary>
    public int BackfillBatchSize { get; set; } = 500;

    /// <summary>A chained event older than this with neither seal nor pending row is an orphan; 1 hour by default.</summary>
    public TimeSpan OrphanAge { get; set; } = TimeSpan.FromHours(1);

    /// <summary>How far back the orphan check and the pending cleanup look; 7 days by default.</summary>
    public TimeSpan OrphanWindow { get; set; } = TimeSpan.FromDays(7);

    public bool IsValid() =>
        BackfillMargin >= TimeSpan.FromMinutes(1)
        && BackfillBatchSize is >= 1 and <= 5000
        && OrphanAge >= TimeSpan.FromMinutes(1)
        && OrphanWindow > OrphanAge;

    public bool Chains(string eventCode) =>
        ChainRefreshEvents || eventCode != RefreshEventCode;
}

/// <summary>
/// A backfill run: how many events were chained and the oldest and newest
/// event times among them (null when none).
/// </summary>
public sealed record AccessChainBackfillResult(
    int Chained,
    DateTimeOffset? FromOccurred,
    DateTimeOffset? ToOccurred
);

public sealed partial class EfStrongAuthenticationStore<TContext>
    where TContext : DbContext
{
    // Frozen pre-rename format label: never change it.
    internal const string InspectionAuthority = "fabricators:audit";
    internal const string AccessChainBackfilled = "Audit.AccessChainBackfilled";

    private readonly IAuditPartitionResolver? _partitions;
    private readonly AccessChainOptions _chainOptions = new();
    private bool? _accessChainMapped;
    private bool? _inspectionMapped;
    private bool? _actionMapped;
    private bool? _accessMapped;

    /// <summary>
    /// Writes one Audit.Exported, Audit.Verified, Audit.Revealed,
    /// Audit.Viewed or Audit.Retired event in its own
    /// transaction, with its chain rows when the chain is mapped and an
    /// authentication_audit_inspection row (chain, range, format, protected
    /// flag, performer and on-behalf-of) when that table is mapped; those
    /// details are then also committed into the event's content hash. Like
    /// every impersonation row, an inspection made in an impersonation
    /// session belongs to the impersonated account (AccountKey) and names
    /// the staff member present as ActorKey. Otherwise a Tasselli subject
    /// key is the account; any other performer is kept as ActorKey when it
    /// fits that column. The inspection row keeps performer and on-behalf-of
    /// as given (at most 128 characters), so who inspected is never lost.
    /// The event takes the inspection's EventId when one is given.
    /// </summary>
    internal Task RecordInspectionAsync(
        AuditInspection inspection,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(inspection);
        if (
            inspection.EventCode
            is not (
                AuditInspection.Exported
                or AuditInspection.Verified
                or AuditInspection.Revealed
                or AuditInspection.Viewed
                or AuditInspection.Retired
            )
        )
        {
            throw new ArgumentException(
                "Unknown inspection event.",
                nameof(inspection)
            );
        }
        // A valid chain id never holds '@', so the "{chainId}@{index}"
        // storage of InspectionRow cannot be forged without a database, and
        // a negative index would not read back.
        if (
            !AuditChains.TryParse(inspection.ChainId, out _, out _)
            || inspection.Database < 0
        )
        {
            throw new AuditException(AuditErrorCodes.InvalidPartition);
        }
        string? performer = Bounded(inspection.SubjectKey);
        string? onBehalfOf = Bounded(inspection.OnBehalfOfKey);
        (string? account, string? actor) = (
            SubjectKeyOrNull(onBehalfOf),
            SubjectKeyOrNull(performer)
        ) switch
        {
            ({ } target, var staff) => (
                target,
                staff ?? ActorKeyOrNull(performer)
            ),
            (null, { } subject) => (subject, (string?)null),
            _ => ((string?)null, ActorKeyOrNull(performer)),
        };
        return SessionTransactionAsync(
            async context =>
            {
                AuthenticationAuditRecord audit = Audit(
                    InspectionAuthority,
                    account,
                    inspection.EventCode,
                    _clock.GetUtcNow(),
                    actor
                );
                // Retention names the event so it can wait for its seal.
                if (inspection.EventId is { } eventId)
                {
                    audit.Id = eventId;
                }
                AccessInspectionDetails? details = InspectionMapped(context)
                    ? new(
                        inspection.ChainId,
                        inspection.FromSequence,
                        inspection.ToSequence,
                        inspection.Format,
                        inspection.IncludesProtectedValues,
                        performer,
                        onBehalfOf
                    )
                    {
                        Database = inspection.Database,
                    }
                    : null;
                await AddAuditAsync(
                    context,
                    audit,
                    inspection: details,
                    partition: AuditChains.TryParse(
                        inspection.ChainId,
                        out _,
                        out string inspected
                    )
                        ? inspected
                        : null,
                    cancellationToken: cancellationToken
                );
                if (details is not null)
                {
                    context.Add(InspectionRow(audit.Id, details));
                }
                await context.SaveChangesAsync(cancellationToken);
                return true;
            },
            cancellationToken
        );
    }

    // The database of a legacy reach is kept in the inspection row's chain
    // column as "{chainId}@{index}" (no new column; '@' never occurs in a
    // chain id, and the column holds 160 characters, a legacy chain id at
    // most 136), so rows without one read and hash exactly as before.
    internal static AuthenticationAuditInspectionRecord InspectionRow(
        Guid auditId,
        AccessInspectionDetails details
    ) =>
        new()
        {
            AuditId = auditId,
            ChainId = details.Database is { } database
                ? details.ChainId
                    + "@"
                    + database.ToString(CultureInfo.InvariantCulture)
                : details.ChainId,
            FromSequence = details.FromSequence,
            ToSequence = details.ToSequence,
            Format = details.Format,
            IncludesProtectedValues = details.IncludesProtectedValues,
            PerformedByKey = details.PerformedByKey,
            OnBehalfOfKey = details.OnBehalfOfKey,
        };

    internal static AccessInspectionDetails InspectionDetails(
        AuthenticationAuditInspectionRecord row
    )
    {
        (string chainId, short? database) = InspectedChain(row.ChainId);
        return new(
            chainId,
            row.FromSequence,
            row.ToSequence,
            row.Format,
            row.IncludesProtectedValues,
            row.PerformedByKey,
            row.OnBehalfOfKey
        )
        {
            Database = database,
        };
    }

    // The inspection rows of one inspected chain: stored as the chain id, or
    // as "{chainId}@{index}" when a legacy reach named the database.
    internal static IQueryable<AuthenticationAuditInspectionRecord> InspectionsOf(
        IQueryable<AuthenticationAuditInspectionRecord> rows,
        string chainId
    )
    {
        ArgumentNullException.ThrowIfNull(rows);
        string withDatabase = chainId + "@";
        return rows.Where(row =>
            row.ChainId == chainId || row.ChainId.StartsWith(withDatabase)
        );
    }

    /// <summary>
    /// Chains authentication_audit rows that have no chain row and are older
    /// than now minus BackfillMargin, oldest first, in pages; a row another
    /// node chained meanwhile is skipped. Each row goes to the partition the
    /// resolver returns for its subject, with the commitment and session of
    /// its access context row when one is left. When anything was chained, an
    /// Audit.AccessChainBackfilled event records the run. Returns the count.
    /// </summary>
    internal async Task<AccessChainBackfillResult> BackfillAccessChainAsync(
        DateTimeOffset? before,
        CancellationToken cancellationToken
    )
    {
        long cutoff = Math.Min(
            (_clock.GetUtcNow() - _chainOptions.BackfillMargin).UtcTicks,
            before?.UtcTicks ?? long.MaxValue
        );
        bool refresh = _chainOptions.ChainRefreshEvents;
        int total = 0;
        long? first = null;
        long? last = null;
        void Chained(long ticks)
        {
            first = Math.Min(first ?? ticks, ticks);
            last = Math.Max(last ?? ticks, ticks);
        }
        long afterTicks = long.MinValue;
        Guid afterId = Guid.Empty;
        while (true)
        {
            await using TContext context = await factory.CreateDbContextAsync(
                cancellationToken
            );
            RequireAccessChainMapped(context);
            IQueryable<AuthenticationAuditChainRecord> chains =
                context.Set<AuthenticationAuditChainRecord>();
            long fromTicks = afterTicks;
            Guid fromId = afterId;
            List<AuthenticationAuditRecord> page = await context
                .Set<AuthenticationAuditRecord>()
                .AsNoTracking()
                .Where(row =>
                    row.OccurredUtcTicks < cutoff
                    && (
                        row.OccurredUtcTicks > fromTicks
                        || row.OccurredUtcTicks == fromTicks
                            && row.Id.CompareTo(fromId) > 0
                    )
                    && (
                        refresh
                        || row.EventCode != AccessChainOptions.RefreshEventCode
                    )
                    && !chains.Any(chain => chain.AuditId == row.Id)
                )
                .OrderBy(row => row.OccurredUtcTicks)
                .ThenBy(row => row.Id)
                .Take(_chainOptions.BackfillBatchSize)
                .ToListAsync(cancellationToken);
            if (page.Count == 0)
            {
                break;
            }
            afterTicks = page[^1].OccurredUtcTicks;
            afterId = page[^1].Id;
            Guid[] pageIds = [.. page.Select(row => row.Id)];
            Dictionary<Guid, AuthenticationAuditInspectionRecord> inspections =
                InspectionMapped(context)
                    ? await context
                        .Set<AuthenticationAuditInspectionRecord>()
                        .AsNoTracking()
                        .Where(row => pageIds.Contains(row.AuditId))
                        .ToDictionaryAsync(
                            row => row.AuditId,
                            cancellationToken
                        )
                    : [];
            Dictionary<Guid, AuthenticationAuditActionRecord> actions =
                ActionMapped(context)
                    ? await context
                        .Set<AuthenticationAuditActionRecord>()
                        .AsNoTracking()
                        .Where(row => pageIds.Contains(row.AuditId))
                        .ToDictionaryAsync(
                            row => row.AuditId,
                            cancellationToken
                        )
                    : [];
            Dictionary<Guid, AuthenticationAuditAccessRecord> accesses =
                AccessMapped(context)
                    ? await context
                        .Set<AuthenticationAuditAccessRecord>()
                        .AsNoTracking()
                        .Where(row => pageIds.Contains(row.AuditId))
                        .ToDictionaryAsync(
                            row => row.AuditId,
                            cancellationToken
                        )
                    : [];
            Dictionary<Guid, AuthenticationAccessContextRecord> contexts = [];
            if (AccessContextMapped(context))
            {
                Guid[] ids = [.. page.Select(row => row.Id)];
                contexts = await context
                    .Set<AuthenticationAccessContextRecord>()
                    .AsNoTracking()
                    .Where(row => ids.Contains(row.AuditId))
                    .ToDictionaryAsync(row => row.AuditId, cancellationToken);
            }
            var rows = new List<(
                AuthenticationAuditChainRecord Chain,
                AccessPendingRecord Pending
            )>(page.Count);
            foreach (AuthenticationAuditRecord audit in page)
            {
                AuthenticationAccessContextRecord? found =
                    contexts.GetValueOrDefault(audit.Id);
                rows.Add(
                    await ChainRowsAsync(
                        audit,
                        found?.SessionId,
                        found?.Commitment,
                        null,
                        inspections.GetValueOrDefault(audit.Id) is { } details
                            ? InspectionDetails(details)
                            : null,
                        null,
                        actions.GetValueOrDefault(audit.Id) is { } action
                            ? ActionDetails(action)
                            : null,
                        accesses.GetValueOrDefault(audit.Id) is { } access
                            ? AccessDetails(access)
                            : null,
                        cancellationToken
                    )
                );
            }
            foreach (
                (
                    AuthenticationAuditChainRecord chain,
                    AccessPendingRecord pending
                ) in rows
            )
            {
                context.AddRange(chain, pending);
            }
            try
            {
                await context.SaveChangesAsync(cancellationToken);
                total += rows.Count;
                foreach ((AuthenticationAuditChainRecord chain, _) in rows)
                {
                    Chained(chain.OccurredUtcTicks);
                }
            }
            catch (DbUpdateException)
            {
                // A node chained some of these rows meanwhile: insert one by
                // one and skip the duplicates.
                context.ChangeTracker.Clear();
                foreach (
                    (
                        AuthenticationAuditChainRecord chain,
                        AccessPendingRecord pending
                    ) in rows
                )
                {
                    context.AddRange(chain, pending);
                    try
                    {
                        await context.SaveChangesAsync(cancellationToken);
                        total++;
                        Chained(chain.OccurredUtcTicks);
                    }
                    catch (DbUpdateException)
                    {
                        // Already chained.
                    }
                    context.ChangeTracker.Clear();
                }
            }
            if (page.Count < _chainOptions.BackfillBatchSize)
            {
                break;
            }
        }
        if (total > 0)
        {
            await using TContext context = await factory.CreateDbContextAsync(
                cancellationToken
            );
            await AddAuditAsync(
                context,
                Audit(
                    InspectionAuthority,
                    null,
                    AccessChainBackfilled,
                    _clock.GetUtcNow()
                ),
                withClient: false,
                cancellationToken: cancellationToken
            );
            await context.SaveChangesAsync(cancellationToken);
            await NotifyAccessAsync(context, cancellationToken);
        }
        return new(
            total,
            first is { } from ? new DateTimeOffset(from, TimeSpan.Zero) : null,
            last is { } to ? new DateTimeOffset(to, TimeSpan.Zero) : null
        );
    }

    // Only a valid chain id followed by a canonical non-negative index is
    // split; any other stored text stays the chain id, as before.
    private static (string ChainId, short? Database) InspectedChain(
        string stored
    )
    {
        int at = stored.LastIndexOf('@');
        if (
            at > 0
            && AuditChains.TryParse(stored[..at], out _, out _)
            && stored[(at + 1)..] is { Length: > 0 } digits
            && !(digits.Length > 1 && digits[0] == '0')
            && short.TryParse(
                digits,
                NumberStyles.None,
                CultureInfo.InvariantCulture,
                out short database
            )
        )
        {
            return (stored[..at], database);
        }
        return (stored, null);
    }

    private static string? SubjectKeyOrNull(string? key) =>
        key is not null && AuditHashes.IsHash(key) ? key : null;

    private static string? Bounded(string? value) =>
        value is { Length: > 0 and <= 128 }
        && AuditCanonicalWriter.IsValid(value)
        && !value.Any(char.IsControl)
            ? value
            : null;

    private static string? ActorKeyOrNull(string? value) =>
        value is { Length: > 0 and <= 128 }
        && value.All(item =>
            char.IsAsciiLetterOrDigit(item) || item is '.' or '_' or ':' or '-'
        )
            ? value
            : null;

    private async Task AddChainAsync(
        TContext context,
        AuthenticationAuditRecord audit,
        Guid? sessionId,
        string? commitment,
        AccessInspectionDetails? inspection,
        string? partition,
        AccessActionDetails? action,
        AccessPolicyDetails? access,
        string? selectedContext,
        CancellationToken cancellationToken
    )
    {
        if (!_chainOptions.Chains(audit.EventCode))
        {
            return;
        }
        // The session's selected context, given by a caller that tracks no
        // session row or taken from the session row tracked in this save; the
        // resolver may map it to a tenant partition.
        string? selected = selectedContext
            ?? (
                sessionId is { } id
                && context.Model.FindEntityType(
                    typeof(InteractiveSessionRecord)
                )
                    is not null
                    ? context
                        .Set<InteractiveSessionRecord>()
                        .Local.FirstOrDefault(row => row.Id == id)
                        ?.ContextKey
                    : null
            );
        (AuthenticationAuditChainRecord chain, AccessPendingRecord pending) =
            await ChainRowsAsync(
                audit,
                sessionId,
                commitment,
                selected,
                inspection,
                partition,
                action,
                access,
                cancellationToken
            );
        context.AddRange(chain, pending);
    }

    private async Task<(
        AuthenticationAuditChainRecord Chain,
        AccessPendingRecord Pending
    )> ChainRowsAsync(
        AuthenticationAuditRecord audit,
        Guid? sessionId,
        string? commitment,
        string? selectedContext,
        AccessInspectionDetails? inspection,
        string? partition,
        AccessActionDetails? action,
        AccessPolicyDetails? access,
        CancellationToken cancellationToken
    )
    {
        // An inspection belongs to the partition it inspected, so a tenant's
        // access trail shows who read its trail and no other tenant's does.
        string chainPartition = partition
            ?? (
                inspection is not null
                && AuditChains.TryParse(
                    inspection.ChainId,
                    out _,
                    out string inspected
                )
                    ? inspected
                    : null
            )
            ?? (
                _partitions is null
                    ? AuditChains.DefaultPartition
                    : await _partitions.ResolveAsync(
                        new AuditPartitionRequest(
                            AuditStream.Access,
                            audit.AccountKey
                        )
                        {
                            ActorContextKey = selectedContext,
                        },
                        cancellationToken
                    )
            );
        string chainId = AuditChains.ChainId(
            AuditStream.Access,
            chainPartition
        );
        string hash = new AccessAuditContent(
            audit.Id,
            chainId,
            audit.OccurredUtcTicks,
            audit.AuthorityHash,
            audit.AccountKey,
            audit.EventCode,
            audit.ActorKey,
            sessionId,
            commitment
        )
        {
            Inspection = inspection,
            Action = action,
            Access = access,
        }.ComputeHash();
        return (
            new AuthenticationAuditChainRecord
            {
                AuditId = audit.Id,
                ChainId = chainId,
                OccurredUtcTicks = audit.OccurredUtcTicks,
                SessionId = sessionId,
                Commitment = commitment,
                ContentHash = hash,
            },
            new AccessPendingRecord
            {
                AuditId = audit.Id,
                ChainId = chainId,
                OccurredUtcTicks = audit.OccurredUtcTicks,
            }
        );
    }

    private bool AccessChainMapped(TContext context)
    {
        if (_accessChainMapped is { } known)
        {
            return known;
        }
        bool chain =
            context.Model.FindEntityType(typeof(AuthenticationAuditChainRecord))
            is not null;
        if (
            chain
            && context.Model.FindEntityType(typeof(AccessPendingRecord)) is null
        )
        {
            throw new InvalidOperationException(
                "Apply AccessPendingConfiguration with AuthenticationAuditChainConfiguration (ApplyTasselliAccessChainTables)."
            );
        }
        _accessChainMapped = chain;
        return chain;
    }

    private void RequireAccessChainMapped(TContext context)
    {
        if (!AccessChainMapped(context))
        {
            throw new InvalidOperationException(
                "Apply the access chain tables to the context (ApplyTasselliAccessChainTables)."
            );
        }
    }

    private bool ActionMapped(TContext context) =>
        _actionMapped ??=
            context.Model.FindEntityType(
                typeof(AuthenticationAuditActionRecord)
            )
                is not null;

    private bool AccessMapped(TContext context) =>
        _accessMapped ??=
            context.Model.FindEntityType(
                typeof(AuthenticationAuditAccessRecord)
            )
                is not null;

    private bool InspectionMapped(TContext context) =>
        _inspectionMapped ??=
            context.Model.FindEntityType(
                typeof(AuthenticationAuditInspectionRecord)
            )
                is not null;
}
