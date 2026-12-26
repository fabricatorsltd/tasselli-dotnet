using System.Collections.Immutable;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.ChangeTracking;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Tasselli.Application.Auditing;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Auditing;
using Tasselli.Authentication.ActionConfirmation;

namespace Tasselli.Authentication.EntityFrameworkCore;

/// <summary>
/// One action confirmation challenge and its ticket. Only digests are kept:
/// the phrase digest is bound to the challenge id and the ticket secret is
/// stored as its SHA-256. Empty strings stand for "none", so the indexes
/// need no filter.
/// </summary>
public sealed class ActionConfirmationRecord
{
    /// <summary>The challenge id; its base64url text is the ticket selector.</summary>
    public Guid Id { get; set; }
    public string AuthorityHash { get; set; } = "";
    public string AccountKey { get; set; } = "";
    public Guid SessionId { get; set; }
    public string ContextId { get; set; } = "";
    public string TenantId { get; set; } = "";
    public string Action { get; set; } = "";
    public string RequestDigest { get; set; } = "";
    public string StateDigest { get; set; } = "";
    public string PhraseDigest { get; set; } = "";
    public bool PhraseCaseSensitive { get; set; }

    /// <summary>The required AuthenticationAssurance; None when no fresh authentication is required.</summary>
    public int AssuranceLevel { get; set; }
    public long MaximumAgeTicks { get; set; }
    public bool AllowElevation { get; set; }

    /// <summary>The account security version at issuance, replaced at verification.</summary>
    public long SecurityVersion { get; set; }

    /// <summary>0 open, 1 verified, 2 locked.</summary>
    public int State { get; set; }
    public int Attempts { get; set; }
    public long? LockedUtcTicks { get; set; }
    public string SecretDigest { get; set; } = "";
    public long? AuthenticatedUtcTicks { get; set; }

    /// <summary>The AuthenticationAssurance met at verification.</summary>
    public int AuthenticatedAssurance { get; set; }

    /// <summary>The step-up method used at verification; empty for none.</summary>
    public string Method { get; set; } = "";
    public long? ConsumedUtcTicks { get; set; }
    public long CreatedUtcTicks { get; set; }
    public long ChallengeExpiresUtcTicks { get; set; }
    public long? TicketExpiresUtcTicks { get; set; }
    public long Version { get; set; }

    public override string ToString() => "[action confirmation record]";
}

/// <summary>Maps authentication_action_confirmations.</summary>
public sealed class ActionConfirmationConfiguration(string? schema = null)
    : IEntityTypeConfiguration<ActionConfirmationRecord>
{
    public void Configure(EntityTypeBuilder<ActionConfirmationRecord> builder)
    {
        ArgumentNullException.ThrowIfNull(builder);
        builder.ToTable("authentication_action_confirmations", schema);
        builder.HasKey(row => row.Id);
        builder.Property(row => row.Id).ValueGeneratedNever();
        builder
            .Property(row => row.AuthorityHash)
            .IsRequired()
            .HasMaxLength(64);
        builder.Property(row => row.AccountKey).IsRequired().HasMaxLength(64);
        builder.Property(row => row.ContextId).IsRequired().HasMaxLength(128);
        builder.Property(row => row.TenantId).IsRequired().HasMaxLength(128);
        builder.Property(row => row.Action).IsRequired().HasMaxLength(64);
        builder
            .Property(row => row.RequestDigest)
            .IsRequired()
            .HasMaxLength(64);
        builder.Property(row => row.StateDigest).IsRequired().HasMaxLength(64);
        builder.Property(row => row.PhraseDigest).IsRequired().HasMaxLength(64);
        builder.Property(row => row.SecretDigest).IsRequired().HasMaxLength(64);
        builder.Property(row => row.Method).IsRequired().HasMaxLength(32);
        builder.Property(row => row.Version).IsConcurrencyToken();
        // Limits and erasure read by subject and action; the sweep by expiry.
        builder.HasIndex(row => new
        {
            row.AccountKey,
            row.Action,
            row.CreatedUtcTicks,
        });
        builder.HasIndex(row => row.ChallengeExpiresUtcTicks);
    }
}

/// <summary>
/// IActionConfirmationStore on authentication_action_confirmations.
/// Issuance, verification, the ticket lookup and the purge use contexts
/// from the factory; the consume runs on the scoped TContext, joins its
/// current transaction (or opens one when none is open) and refuses pending
/// changes. Audit rows go to authentication_audit with an
/// authentication_audit_action detail row, chained when the access chain is
/// mapped. Inside the host's transaction the consume writes and chains its
/// rows but calls no access observer, since it cannot know when the host
/// commits.
/// </summary>
public sealed class EfActionConfirmationStore<TContext>
    : IActionConfirmationStore
    where TContext : DbContext
{
    internal const int Open = 0;
    internal const int Verified = 1;
    internal const int Locked = 2;

    private const int MismatchAttempts = 5;

    private readonly IDbContextFactory<TContext> _factory;
    private readonly TContext _context;
    private readonly ActionConfirmationStoreOptions _options;
    private readonly Func<bool, EfStrongAuthenticationStore<TContext>> _audit;

    internal int BatchSize { get; init; } = 500;

    /// <summary>
    /// The store over factory contexts and the scoped context. The audit
    /// arguments are those of EfStrongAuthenticationStore: access context
    /// capture, observers, the partition resolver and the chain options.
    /// </summary>
    public EfActionConfirmationStore(
        IDbContextFactory<TContext> factory,
        TContext context,
        IOptions<ActionConfirmationStoreOptions> options,
        IAuthenticationStateProtector protector,
        IAccessContextAccessor? accessContext = null,
        IOptions<AccessContextOptions>? accessContextOptions = null,
        IEnumerable<IAccessContextObserver>? accessObservers = null,
        IAuditPartitionResolver? partitionResolver = null,
        IOptions<AccessChainOptions>? accessChainOptions = null
    )
    {
        ArgumentNullException.ThrowIfNull(factory);
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(protector);
        ActionConfirmationStoreOptions value = options?.Value ?? new();
        _options = value.IsValid()
            ? value
            : throw new OptionsValidationException(
                nameof(ActionConfirmationStoreOptions),
                typeof(ActionConfirmationStoreOptions),
                ["Invalid action confirmation store configuration."]
            );
        _factory = factory;
        _context = context;
        IAccessContextObserver[] observers = [.. accessObservers ?? []];
        _audit = notify => new EfStrongAuthenticationStore<TContext>(
            factory,
            protector,
            accessContext,
            accessContextOptions,
            notify ? observers : [],
            null,
            partitionResolver,
            accessChainOptions
        );
    }

    public async Task<ActionIssueOutcome> IssueAsync(
        ActionChallengeRequest request,
        DateTimeOffset now,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(request);
        Validate(request);
        string key = AuthenticationRules.SubjectKey(request.Subject);
        long ticks = now.UtcTicks;
        await using TContext context = await _factory.CreateDbContextAsync(
            cancellationToken
        );
        if (
            await CooldownAsync(
                context,
                key,
                request.Action,
                ticks,
                cancellationToken
            ) is
            { } wait
        )
        {
            return new(ActionIssueStatus.Cooldown) { RetryAfter = wait };
        }
        long windowStart = ticks - _options.ChallengeWindow.Ticks;
        List<long> created = await context
            .Set<ActionConfirmationRecord>()
            .AsNoTracking()
            .Where(row =>
                row.AccountKey == key
                && row.Action == request.Action
                && row.CreatedUtcTicks > windowStart
            )
            .Select(row => row.CreatedUtcTicks)
            .OrderBy(value => value)
            .ToListAsync(cancellationToken);
        if (created.Count >= _options.ChallengesPerWindow)
        {
            // The window admits again once enough of the oldest leave it.
            long leaves =
                created[^_options.ChallengesPerWindow]
                + _options.ChallengeWindow.Ticks;
            return new(ActionIssueStatus.WindowExceeded)
            {
                RetryAfter = TimeSpan.FromTicks(Math.Max(1, leaves - ticks)),
            };
        }
        var id = Guid.NewGuid();
        string challengeId = ActionTickets.Selector(id);
        long expires = (now + _options.ChallengeLifetime).UtcTicks;
        context.Add(
            new ActionConfirmationRecord
            {
                Id = id,
                AuthorityHash = AuthenticationRules.Hash(
                    request.Subject.Authority
                ),
                AccountKey = key,
                SessionId = request.SessionId,
                ContextId = request.ContextId ?? "",
                TenantId = request.TenantId ?? "",
                Action = request.Action,
                RequestDigest = request.RequestDigest,
                StateDigest = request.StateDigest,
                PhraseDigest = request.Phrase is { } phrase
                    ? ActionDigests.PhraseDigest(
                        challengeId,
                        phrase,
                        request.PhraseCaseSensitive
                    )
                    : "",
                PhraseCaseSensitive = request.PhraseCaseSensitive,
                AssuranceLevel = (int)(
                    request.Assurance?.Level ?? AuthenticationAssurance.None
                ),
                MaximumAgeTicks = request.Assurance?.MaximumAge.Ticks ?? 0,
                AllowElevation = request.AllowElevation,
                SecurityVersion = request.SecurityVersion,
                State = Open,
                CreatedUtcTicks = ticks,
                ChallengeExpiresUtcTicks = expires,
            }
        );
        await context.SaveChangesAsync(cancellationToken);
        return new(ActionIssueStatus.Issued)
        {
            ChallengeId = challengeId,
            ExpiresAt = new DateTimeOffset(expires, TimeSpan.Zero),
            AttemptsLeft = _options.MaximumAttempts,
        };
    }

    public async Task<ActionChallenge?> FindChallengeAsync(
        string challengeId,
        AuthenticationSubject subject,
        Guid sessionId,
        DateTimeOffset now,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(subject);
        if (!ActionTickets.TryParseSelector(challengeId, out Guid id))
        {
            return null;
        }
        string key = AuthenticationRules.SubjectKey(subject);
        long ticks = now.UtcTicks;
        int maximum = _options.MaximumAttempts;
        await using TContext context = await _factory.CreateDbContextAsync(
            cancellationToken
        );
        ActionConfirmationRecord? row = await context
            .Set<ActionConfirmationRecord>()
            .AsNoTracking()
            .SingleOrDefaultAsync(
                value =>
                    value.Id == id
                    && value.AccountKey == key
                    && value.SessionId == sessionId
                    && value.State == Open
                    && value.ChallengeExpiresUtcTicks > ticks
                    && value.Attempts < maximum,
                cancellationToken
            );
        if (row is null)
        {
            return null;
        }
        return new ActionChallenge(
            row.Id,
            row.AccountKey,
            row.AuthorityHash,
            row.SessionId,
            row.PhraseDigest
        )
        {
            ContextId = Optional(row.ContextId),
            TenantId = Optional(row.TenantId),
            Action = row.Action,
            RequestDigest = row.RequestDigest,
            StateDigest = row.StateDigest,
            Assurance = Requirement(row),
            AllowElevation = row.AllowElevation,
            AttemptsLeft = maximum - row.Attempts,
            ExpiresAt = Utc(row.ChallengeExpiresUtcTicks),
            CooldownRemaining = await CooldownAsync(
                context,
                key,
                row.Action,
                ticks,
                cancellationToken
            ),
            PhraseCaseSensitive = row.PhraseCaseSensitive,
            Attempts = row.Attempts,
        };
    }

    public async Task<ActionMismatchOutcome> RecordMismatchAsync(
        ActionChallenge challenge,
        DateTimeOffset now,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(challenge);
        long ticks = now.UtcTicks;
        int maximum = _options.MaximumAttempts;
        int seen = challenge.Attempts;
        // Compare and set on the attempts read, so exactly one of concurrent
        // mismatches spends each attempt and only the one that spends the
        // last writes the lock and its audit.
        for (int round = 0; round < MismatchAttempts; round++)
        {
            int observed = seen;
            int next = observed + 1;
            bool locks = next >= maximum;
            EfStrongAuthenticationStore<TContext> audit = _audit(true);
            int? changed = await audit.ActionTransactionAsync<int?>(
                async context =>
                {
                    int updated = await context
                        .Set<ActionConfirmationRecord>()
                        .Where(row =>
                            row.Id == challenge.Id
                            && row.AccountKey == challenge.AccountKey
                            && row.SessionId == challenge.SessionId
                            && row.State == Open
                            && row.Attempts == observed
                            && row.ChallengeExpiresUtcTicks > ticks
                        )
                        .ExecuteUpdateAsync(
                            update =>
                                update
                                    .SetProperty(row => row.Attempts, next)
                                    .SetProperty(
                                        row => row.State,
                                        locks ? Locked : Open
                                    )
                                    .SetProperty(
                                        row => row.LockedUtcTicks,
                                        locks ? ticks : null
                                    )
                                    .SetProperty(
                                        row => row.Version,
                                        row => row.Version + 1
                                    ),
                            cancellationToken
                        );
                    if (updated == 1 && locks)
                    {
                        await audit.AddActionAuditAsync(
                            context,
                            challenge.AuthorityHash,
                            challenge.AccountKey,
                            EfStrongAuthenticationStore<TContext>.ActionConfirmationLocked,
                            now,
                            challenge.SessionId,
                            null,
                            challenge.ContextId,
                            new AccessActionDetails(
                                challenge.Action,
                                null,
                                null,
                                challenge.RequestDigest,
                                challenge.StateDigest,
                                null,
                                null
                            ),
                            cancellationToken
                        );
                        await context.SaveChangesAsync(cancellationToken);
                    }
                    if (updated == 1)
                    {
                        return null;
                    }
                    return await context
                        .Set<ActionConfirmationRecord>()
                        .AsNoTracking()
                        .Where(row =>
                            row.Id == challenge.Id
                            && row.State == Open
                            && row.ChallengeExpiresUtcTicks > ticks
                            && row.Attempts < maximum
                        )
                        .Select(row => (int?)row.Attempts)
                        .SingleOrDefaultAsync(cancellationToken)
                        ?? -1;
                },
                cancellationToken
            );
            if (changed is null)
            {
                return locks
                    ? new(ActionMismatchStatus.Locked)
                    {
                        RetryAfter = _options.Cooldown,
                    }
                    : new(ActionMismatchStatus.Mismatch)
                    {
                        AttemptsLeft = maximum - next,
                    };
            }
            if (changed < 0)
            {
                return new(ActionMismatchStatus.Expired);
            }
            seen = changed.Value;
        }
        return new(ActionMismatchStatus.Expired);
    }

    public async Task<ActionTicket?> VerifyAsync(
        ActionChallenge challenge,
        ActionVerification verification,
        DateTimeOffset now,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(challenge);
        ArgumentNullException.ThrowIfNull(verification);
        string method = verification.Method ?? "";
        if (
            method.Length > 32
            || !method.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-')
        )
        {
            throw new ArgumentException(
                "Invalid verification method.",
                nameof(verification)
            );
        }
        long ticks = now.UtcTicks;
        int maximum = _options.MaximumAttempts;
        string secret = AuthenticationRules.Token();
        string digest = ActionTickets.SecretDigest(secret);
        long authenticated = verification.AuthenticatedAt.UtcTicks;
        int level = (int)verification.Level;
        long security = verification.SecurityVersion;
        long expires = (now + _options.TicketLifetime).UtcTicks;
        EfStrongAuthenticationStore<TContext> audit = _audit(true);
        bool verified = await audit.ActionTransactionAsync(
            async context =>
            {
                int updated = await context
                    .Set<ActionConfirmationRecord>()
                    .Where(row =>
                        row.Id == challenge.Id
                        && row.AccountKey == challenge.AccountKey
                        && row.SessionId == challenge.SessionId
                        && row.State == Open
                        && row.ChallengeExpiresUtcTicks > ticks
                        && row.Attempts < maximum
                    )
                    .ExecuteUpdateAsync(
                        update =>
                            update
                                .SetProperty(row => row.State, Verified)
                                .SetProperty(row => row.SecretDigest, digest)
                                .SetProperty(
                                    row => row.AuthenticatedUtcTicks,
                                    authenticated
                                )
                                .SetProperty(
                                    row => row.AuthenticatedAssurance,
                                    level
                                )
                                .SetProperty(row => row.Method, method)
                                .SetProperty(
                                    row => row.SecurityVersion,
                                    security
                                )
                                .SetProperty(
                                    row => row.TicketExpiresUtcTicks,
                                    expires
                                )
                                .SetProperty(
                                    row => row.Version,
                                    row => row.Version + 1
                                ),
                        cancellationToken
                    );
                if (updated != 1)
                {
                    return false;
                }
                await audit.AddActionAuditAsync(
                    context,
                    challenge.AuthorityHash,
                    challenge.AccountKey,
                    EfStrongAuthenticationStore<TContext>.ActionConfirmed,
                    now,
                    challenge.SessionId,
                    null,
                    challenge.ContextId,
                    new AccessActionDetails(
                        challenge.Action,
                        null,
                        null,
                        challenge.RequestDigest,
                        challenge.StateDigest,
                        null,
                        verification.Method
                    ),
                    cancellationToken
                );
                await context.SaveChangesAsync(cancellationToken);
                return true;
            },
            cancellationToken
        );
        return verified
            ? new ActionTicket(
                challenge.ChallengeId + "." + secret,
                Utc(expires)
            )
            : null;
    }

    public async Task<ActionTicketLookup> FindTicketAsync(
        string ticket,
        AuthenticationSubject subject,
        Guid sessionId,
        DateTimeOffset now,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(subject);
        if (!ActionTickets.TryParse(ticket, out Guid id, out string secret))
        {
            return new(ActionTicketStatus.Unknown);
        }
        await using TContext context = await _factory.CreateDbContextAsync(
            cancellationToken
        );
        ActionConfirmationRecord? row = await context
            .Set<ActionConfirmationRecord>()
            .AsNoTracking()
            .SingleOrDefaultAsync(value => value.Id == id, cancellationToken);
        return Lookup(
            row,
            secret,
            AuthenticationRules.SubjectKey(subject),
            sessionId,
            now.UtcTicks
        );
    }

    public Task RecordRejectedTicketAsync(
        ActionTicketLookup lookup,
        AuthenticationSubject subject,
        Guid sessionId,
        DateTimeOffset now,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(lookup);
        ArgumentNullException.ThrowIfNull(subject);
        if (
            lookup.Status != ActionTicketStatus.Foreign
            || lookup.OwnerKey is null
            || lookup.OwnerAuthority is null
        )
        {
            throw new ArgumentException(
                "Only a foreign ticket is rejected.",
                nameof(lookup)
            );
        }
        return RejectAsync(
            lookup,
            AuthenticationRules.SubjectKey(subject),
            sessionId,
            now,
            cancellationToken
        );
    }

    public async Task<ActionConsumption> ConsumeAsync(
        ActionConsumeRequest request,
        DateTimeOffset now,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(request);
        if (
            !ActionRules.IsKind(request.Action)
            || request.Targets.IsDefault
            || request.Targets.Length is < 1 or > ActionRules.MaximumTargets
            || !request.Targets.All(ActionRules.IsValid)
            || !ActionTickets.IsDigest(request.RequestDigest)
            || !ActionTickets.IsDigest(request.StateDigest)
            || request.ContextId is { Length: > 128 }
        )
        {
            throw new ArgumentException(
                "Invalid action consume request.",
                nameof(request)
            );
        }
        if (_context.ChangeTracker.HasChanges())
        {
            // The audit rows below save through this context; they must not
            // flush the caller's pending changes.
            throw new InvalidOperationException(
                "Consume the action ticket before making other changes on the context."
            );
        }
        if (
            !ActionTickets.TryParse(
                request.Ticket,
                out Guid id,
                out string secret
            )
        )
        {
            throw new ActionConfirmationException(
                ActionConfirmationReason.Expired
            );
        }
        string key = AuthenticationRules.SubjectKey(request.Subject);
        if (_context.Database.CurrentTransaction is not null)
        {
            return await ConsumeInTransactionAsync(
                request,
                id,
                secret,
                key,
                now,
                null,
                cancellationToken
            );
        }
        // Without the host's transaction the update and the audit commit
        // together in one of the consume's own, before the effect.
        var own = new OwnConsume();
        return await _context
            .Database.CreateExecutionStrategy()
            .ExecuteAsync(async () =>
            {
                try
                {
                    await using IDbContextTransaction transaction =
                        await _context.Database.BeginTransactionAsync(
                            cancellationToken
                        );
                    return await ConsumeInTransactionAsync(
                        request,
                        id,
                        secret,
                        key,
                        now,
                        own,
                        cancellationToken
                    );
                }
                catch (ActionAlreadyCompletedException error)
                    when (own.Committing is not null && error.ConsumedAt == now)
                {
                    // A retry after a commit whose answer was lost finds the
                    // row this call spent, even when that commit lands while
                    // the retry waits on it; the effect has not run yet.
                    await own.Committing.NotifyActionAccessAsync(
                        _context,
                        cancellationToken
                    );
                    return new ActionConsumption(
                        ActionTickets.Selector(id),
                        now
                    );
                }
            });
    }

    public async Task<int> PurgeAsync(
        DateTimeOffset now,
        CancellationToken cancellationToken = default
    )
    {
        // A row goes Retention after the latest instant a limit or a ticket
        // still reads it: its challenge and ticket expiry, its lock plus
        // Cooldown and its creation plus ChallengeWindow.
        long cutoff = (now - _options.Retention).UtcTicks;
        long lockedBefore = cutoff - _options.Cooldown.Ticks;
        long createdBefore = cutoff - _options.ChallengeWindow.Ticks;
        int total = 0;
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            await using TContext context = await _factory.CreateDbContextAsync(
                cancellationToken
            );
            Guid[] keys = await context
                .Set<ActionConfirmationRecord>()
                .Where(row =>
                    row.ChallengeExpiresUtcTicks <= cutoff
                    && (
                        row.TicketExpiresUtcTicks == null
                        || row.TicketExpiresUtcTicks <= cutoff
                    )
                    && (
                        row.LockedUtcTicks == null
                        || row.LockedUtcTicks <= lockedBefore
                    )
                    && row.CreatedUtcTicks <= createdBefore
                )
                .OrderBy(row => row.ChallengeExpiresUtcTicks)
                .Select(row => row.Id)
                .Take(BatchSize)
                .ToArrayAsync(cancellationToken);
            if (keys.Length == 0)
            {
                return total;
            }
            total += await context
                .Set<ActionConfirmationRecord>()
                .Where(row => keys.Contains(row.Id))
                .ExecuteDeleteAsync(cancellationToken);
            if (keys.Length < BatchSize)
            {
                return total;
            }
        }
    }

    private async Task<ActionConsumption> ConsumeInTransactionAsync(
        ActionConsumeRequest request,
        Guid id,
        string secret,
        string key,
        DateTimeOffset now,
        OwnConsume? own,
        CancellationToken cancellationToken
    )
    {
        long ticks = now.UtcTicks;
        string digest = ActionTickets.SecretDigest(secret);
        IQueryable<ActionConfirmationRecord> rows = _context
            .Set<ActionConfirmationRecord>()
            .Where(row =>
                row.Id == id
                && row.SecretDigest == digest
                && row.AccountKey == key
                && row.SessionId == request.SessionId
                && row.Action == request.Action
                && row.RequestDigest == request.RequestDigest
                && row.StateDigest == request.StateDigest
                && row.State == Verified
                && row.TicketExpiresUtcTicks > ticks
                && row.ConsumedUtcTicks == null
                && (
                    row.AssuranceLevel == 0
                    || row.AuthenticatedUtcTicks >= ticks - row.MaximumAgeTicks
                )
            );
        // When the identity tables share this database, the session must
        // still be live and the account unchanged since verification.
        if (
            _context.Model.FindEntityType(typeof(InteractiveSessionRecord))
            is not null
        )
        {
            IQueryable<InteractiveSessionRecord> sessions =
                _context.Set<InteractiveSessionRecord>();
            rows = rows.Where(row =>
                sessions.Any(session =>
                    session.Id == row.SessionId
                    && session.AccountKey == row.AccountKey
                    && session.RevokedUtcTicks == null
                )
            );
        }
        if (
            _context.Model.FindEntityType(typeof(AuthenticationAccountRecord))
            is not null
        )
        {
            IQueryable<AuthenticationAccountRecord> accounts =
                _context.Set<AuthenticationAccountRecord>();
            rows = rows.Where(row =>
                accounts.Any(account =>
                    account.Key == row.AccountKey
                    && account.SecurityVersion == row.SecurityVersion
                )
            );
        }
        int changed = await rows.ExecuteUpdateAsync(
            update =>
                update
                    .SetProperty(row => row.ConsumedUtcTicks, ticks)
                    .SetProperty(row => row.Version, row => row.Version + 1),
            cancellationToken
        );
        if (changed != 1)
        {
            throw await LostAsync(
                request,
                id,
                secret,
                key,
                now,
                cancellationToken
            );
        }
        ActionConfirmationRecord stored = await _context
            .Set<ActionConfirmationRecord>()
            .AsNoTracking()
            .SingleAsync(row => row.Id == id, cancellationToken);
        ImmutableArray<ActionTarget> sorted = ActionDigests.Sorted(
            request.Targets
        );
        EfStrongAuthenticationStore<TContext> audit = _audit(own is not null);
        // Only the rows added here are detached afterwards, whatever
        // happens, so none of them can flush with the product's next save.
        HashSet<object> tracked = new(
            _context.ChangeTracker.Entries().Select(entry => entry.Entity),
            ReferenceEqualityComparer.Instance
        );
        try
        {
            await audit.AddActionAuditAsync(
                _context,
                stored.AuthorityHash,
                key,
                EfStrongAuthenticationStore<TContext>.ActionTicketConsumed,
                now,
                request.SessionId,
                null,
                request.ContextId,
                new AccessActionDetails(
                    request.Action,
                    sorted[0].Kind,
                    ActionTickets.TargetDigests(request.Targets),
                    request.RequestDigest,
                    request.StateDigest,
                    request.OperationKey is { } operation
                        ? ActionTickets.OperationDigest(operation)
                        : null,
                    Optional(stored.Method)
                ),
                cancellationToken
            );
            await _context.SaveChangesAsync(cancellationToken);
        }
        finally
        {
            foreach (
                EntityEntry entry in _context
                    .ChangeTracker.Entries()
                    .Where(entry => !tracked.Contains(entry.Entity))
                    .ToList()
            )
            {
                entry.State = EntityState.Detached;
            }
        }
        if (own is not null)
        {
            own.Committing = audit;
            await _context.Database.CommitTransactionAsync(cancellationToken);
            await audit.NotifyActionAccessAsync(_context, cancellationToken);
        }
        return new(ActionTickets.Selector(id), now);
    }

    // The conditional update matched nothing: tell a request that already
    // consumed this ticket from every other case. A foreign ticket answers
    // Expired here; the filter's lookup, which runs before the consume on
    // the same request, records the rejection on its own connection.
    private async Task<Exception> LostAsync(
        ActionConsumeRequest request,
        Guid id,
        string secret,
        string key,
        DateTimeOffset now,
        CancellationToken cancellationToken
    )
    {
        ActionConfirmationRecord? row = await _context
            .Set<ActionConfirmationRecord>()
            .AsNoTracking()
            .SingleOrDefaultAsync(value => value.Id == id, cancellationToken);
        ActionTicketLookup lookup = Lookup(
            row,
            secret,
            key,
            request.SessionId,
            now.UtcTicks
        );
        return lookup.Status switch
        {
            ActionTicketStatus.Consumed
                when lookup.RequestDigest == request.RequestDigest =>
                new ActionAlreadyCompletedException(
                    lookup.ConfirmationId!,
                    lookup.ConsumedAt!.Value
                ),
            ActionTicketStatus.Usable
                when lookup.RequestDigest != request.RequestDigest
                    || lookup.StateDigest != request.StateDigest
                    || lookup.Action != request.Action =>
                new ActionConfirmationException(
                    ActionConfirmationReason.Changed
                ),
            ActionTicketStatus.Usable
                when row!.AssuranceLevel != 0
                    && row.AuthenticatedUtcTicks
                        < now.UtcTicks - row.MaximumAgeTicks =>
                new ActionConfirmationException(ActionConfirmationReason.Stale),
            _ => new ActionConfirmationException(
                ActionConfirmationReason.Expired
            ),
        };
    }

    private async Task RejectAsync(
        ActionTicketLookup lookup,
        string presenterKey,
        Guid presenterSession,
        DateTimeOffset now,
        CancellationToken cancellationToken
    )
    {
        // The event belongs to the ticket's owner. Another session of the
        // owner is named as the event's session; a presenter of another
        // subject is named as the actor, so its client data is keyed to it.
        bool owner = presenterKey == lookup.OwnerKey;
        string? actor = owner ? null : presenterKey;
        Guid? session = owner ? presenterSession : null;
        EfStrongAuthenticationStore<TContext> audit = _audit(true);
        await audit.ActionTransactionAsync(
            async context =>
            {
                await audit.AddActionAuditAsync(
                    context,
                    lookup.OwnerAuthority!,
                    lookup.OwnerKey,
                    EfStrongAuthenticationStore<TContext>.ActionTicketRejected,
                    now,
                    session,
                    actor,
                    null,
                    new AccessActionDetails(
                        lookup.Action!,
                        null,
                        null,
                        lookup.RequestDigest!,
                        lookup.StateDigest!,
                        null,
                        null
                    ),
                    cancellationToken
                );
                await context.SaveChangesAsync(cancellationToken);
                return true;
            },
            cancellationToken
        );
    }

    private static ActionTicketLookup Lookup(
        ActionConfirmationRecord? row,
        string secret,
        string key,
        Guid sessionId,
        long ticks
    )
    {
        if (row is null)
        {
            return new(ActionTicketStatus.Unknown);
        }
        string confirmationId = ActionTickets.Selector(row.Id);
        if (!ActionTickets.SecretMatches(row.SecretDigest, secret))
        {
            return new(ActionTicketStatus.WrongSecret)
            {
                ConfirmationId = confirmationId,
            };
        }
        ActionTicketStatus status =
            row.AccountKey != key || row.SessionId != sessionId
                ? ActionTicketStatus.Foreign
            : row.ConsumedUtcTicks is not null ? ActionTicketStatus.Consumed
            : row.State == Verified && row.TicketExpiresUtcTicks > ticks
                ? ActionTicketStatus.Usable
            : ActionTicketStatus.Unusable;
        return new(status)
        {
            ConfirmationId = confirmationId,
            Action = row.Action,
            RequestDigest = row.RequestDigest,
            StateDigest = row.StateDigest,
            AuthenticatedAt = row.AuthenticatedUtcTicks is { } authenticated
                ? Utc(authenticated)
                : null,
            Assurance = Requirement(row),
            ExpiresAt = row.TicketExpiresUtcTicks is { } expires
                ? Utc(expires)
                : null,
            ConsumedAt = row.ConsumedUtcTicks is { } consumed
                ? Utc(consumed)
                : null,
            Id = row.Id,
            OwnerKey = row.AccountKey,
            OwnerAuthority = row.AuthorityHash,
        };
    }

    private async Task<TimeSpan?> CooldownAsync(
        TContext context,
        string key,
        string action,
        long ticks,
        CancellationToken cancellationToken
    )
    {
        long since = ticks - _options.Cooldown.Ticks;
        long? locked = await context
            .Set<ActionConfirmationRecord>()
            .AsNoTracking()
            .Where(row =>
                row.AccountKey == key
                && row.Action == action
                && row.State == Locked
                && row.LockedUtcTicks > since
            )
            .MaxAsync(row => row.LockedUtcTicks, cancellationToken);
        return locked is { } at
            ? TimeSpan.FromTicks(Math.Max(1, at - since))
            : null;
    }

    private static void Validate(ActionChallengeRequest request)
    {
        ArgumentNullException.ThrowIfNull(request.Subject);
        if (
            !ActionRules.IsKind(request.Action)
            || !ActionTickets.IsDigest(request.RequestDigest)
            || !ActionTickets.IsDigest(request.StateDigest)
            || request.SessionId == Guid.Empty
            || request.ContextId is not null
                && !ActionRules.IsText(request.ContextId, 128, plain: false)
            || request.TenantId is not null
                && !ActionRules.IsText(request.TenantId, 128, plain: false)
            || request.Phrase is not null
                && !ActionRules.IsText(request.Phrase, 200, plain: true)
            || request.SecurityVersion < 0
        )
        {
            throw new ArgumentException(
                "Invalid action challenge request.",
                nameof(request)
            );
        }
    }

    private static AssuranceRequirement? Requirement(
        ActionConfirmationRecord row
    ) =>
        row.AssuranceLevel == 0
            ? null
            : new(
                (AuthenticationAssurance)row.AssuranceLevel,
                TimeSpan.FromTicks(row.MaximumAgeTicks)
            );

    private static string? Optional(string value) =>
        value.Length == 0 ? null : value;

    private static DateTimeOffset Utc(long ticks) => new(ticks, TimeSpan.Zero);

    // The audit of the last attempt that reached its commit, which holds the
    // pending access event of that commit.
    private sealed class OwnConsume
    {
        public EfStrongAuthenticationStore<TContext>? Committing { get; set; }
    }
}

public static class ActionConfirmationStoreRegistration
{
    /// <summary>
    /// IActionConfirmationStore over TContext, scoped: the consume uses the
    /// scoped TContext (AddDbContext) and every other operation the
    /// singleton IDbContextFactory of TContext. Checked at start, without a
    /// connection: TContext maps ActionConfirmationConfiguration,
    /// AuthenticationAuditConfiguration and
    /// AuthenticationAuditActionConfiguration; when the access chain is on
    /// (TContext maps it or AddTasselliAccessChain is registered), TContext
    /// maps the chain tables and every access chain context of this host
    /// maps AuthenticationAuditActionConfiguration too. With
    /// AddTasselliActionConfirmation the store takes its lifetimes and limits
    /// from those options, and a configure here that sets other values fails
    /// at start; configure is for a host without it, such as a purge worker,
    /// which must use the Cooldown, ChallengeWindow and Retention of the hosts
    /// that issue.
    /// </summary>
    public static IServiceCollection AddTasselliActionConfirmationStore<TContext>(
        this IServiceCollection services,
        Action<ActionConfirmationStoreOptions>? configure = null
    )
        where TContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(services);
        OptionsBuilder<ActionConfirmationStoreOptions> options =
            services.AddOptions<ActionConfirmationStoreOptions>();
        // Registered only when given, so AddTasselliActionConfirmation can
        // tell a store configure that would be overridden from none.
        if (configure is not null)
        {
            options.Configure(configure);
        }
        options
            .Validate(
                options => options.IsValid(),
                "Invalid action confirmation store configuration."
            )
            .Validate<IServiceProviderIsService>(
                (_, registered) => registered.IsService(typeof(TContext)),
                "Register the context with AddDbContext for the action ticket consume."
            )
            .Validate<IDbContextFactory<TContext>>(
                (_, factory) => ActionTablesMapped(factory),
                "Apply ActionConfirmationConfiguration, AuthenticationAuditConfiguration and AuthenticationAuditActionConfiguration to the context."
            )
            .Validate<IServiceProvider>(
                (_, provider) => ChainTablesMapped<TContext>(provider),
                "With the access chain on, apply ApplyTasselliAccessChainTables to the action confirmation context and AuthenticationAuditActionConfiguration to the access chain context."
            )
            .ValidateOnStart();
        services.TryAddScoped(
            provider => new EfActionConfirmationStore<TContext>(
                provider.GetRequiredService<IDbContextFactory<TContext>>(),
                provider.GetRequiredService<TContext>(),
                provider.GetRequiredService<
                    IOptions<ActionConfirmationStoreOptions>
                >(),
                provider.GetRequiredService<IAuthenticationStateProtector>(),
                provider.GetService<IAccessContextAccessor>(),
                provider.GetService<IOptions<AccessContextOptions>>(),
                provider.GetServices<IAccessContextObserver>(),
                provider.GetService<IAuditPartitionResolver>(),
                provider.GetService<IOptions<AccessChainOptions>>()
            )
        );
        services.TryAddScoped<IActionConfirmationStore>(provider =>
            provider.GetRequiredService<EfActionConfirmationStore<TContext>>()
        );
        services.AddActionConfirmationRecovery<TContext>();
        return services;
    }

    // Reads the model only; no connection is opened.
    private static bool ActionTablesMapped<TContext>(
        IDbContextFactory<TContext> factory
    )
        where TContext : DbContext
    {
        using TContext context = factory.CreateDbContext();
        return new[]
        {
            typeof(ActionConfirmationRecord),
            typeof(AuthenticationAuditRecord),
            typeof(AuthenticationAuditActionRecord),
        }.All(type => context.Model.FindEntityType(type) is not null);
    }

    // The sealer, export and verify of this host recompute hashes on the
    // access chain contexts registered here; a sealer or retention host in
    // another process checks its own context when it registers this store.
    private static bool ChainTablesMapped<TContext>(IServiceProvider provider)
        where TContext : DbContext
    {
        IAccessChainProbe[] probes =
        [
            .. provider
                .GetServices<IAuditChainSource>()
                .OfType<IAccessChainProbe>(),
        ];
        using TContext context = provider
            .GetRequiredService<IDbContextFactory<TContext>>()
            .CreateDbContext();
        bool mapped =
            context.Model.FindEntityType(typeof(AuthenticationAuditChainRecord))
            is not null;
        if (!mapped && probes.Length == 0)
        {
            return true;
        }
        return new[]
            {
                typeof(AuthenticationAuditChainRecord),
                typeof(AccessPendingRecord),
                typeof(AccessSealRecord),
                typeof(AccessChainHeadRecord),
                typeof(AccessCheckpointRecord),
            }.All(type => context.Model.FindEntityType(type) is not null)
            && probes.All(probe => probe.MapsActionDetails());
    }
}
