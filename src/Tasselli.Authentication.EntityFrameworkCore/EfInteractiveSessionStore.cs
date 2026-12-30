using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.EntityFrameworkCore.Storage;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Auditing;

namespace Tasselli.Authentication.EntityFrameworkCore;

public sealed partial class EfStrongAuthenticationStore<TContext>
    : IRememberedFactorSessionStore,
        IRememberedFactorSessionReach
    where TContext : DbContext
{
    private const int AccessTokenKind = 0;
    private const int RefreshTokenKind = 1;
    private const int LoginReceiptKind = 2;

    // Every request with a session runs it.
    private static readonly CompiledQuery<
        TContext,
        Func<
            TContext,
            string,
            int,
            long,
            string,
            string,
            int,
            string,
            CancellationToken,
            Task<StoredSession?>
        >
    > ReadSessionQuery = new(() =>
        EF.CompileAsyncQuery(
            (
                TContext context,
                string hash,
                int kind,
                long now,
                string applicationId,
                string binding,
                int profile,
                string clientId,
                CancellationToken cancellationToken
            ) =>
                (
                    from token in context.Set<InteractiveSessionTokenRecord>()
                    join family in context.Set<InteractiveSessionRecord>()
                        on token.SessionId equals family.Id
                    join account in context.Set<AuthenticationAccountRecord>()
                        on family.AccountKey equals account.Key
                    where
                        token.Hash == hash
                        && token.Kind == kind
                        && token.CreatedUtcTicks <= now
                        && token.ExpiresUtcTicks > now
                        && family.CreatedUtcTicks <= now
                        && family.RevokedUtcTicks == null
                        && family.AbsoluteExpiresUtcTicks > now
                        && family.RefreshExpiresUtcTicks > now
                        && family.ApplicationId == applicationId
                        && family.BindingHash == binding
                        && family.Profile == profile
                        && family.ClientId == clientId
                        && family.SecurityVersion == account.SecurityVersion
                        && family.SessionVersion == account.SessionVersion
                    select new StoredSession(
                        family,
                        token.ExpiresUtcTicks,
                        account.CredentialVersion,
                        account.HasTotp,
                        account.PasskeyCount,
                        account.HasRecovery,
                        account.DeviceKeyCount,
                        account.PasswordChangeRequiredUtcTicks
                    )
                )
                    .AsNoTracking()
                    .SingleOrDefault()
        )
    );

    // The account row under the lock TryLockAccountAsync takes, tracked.
    private static readonly CompiledQuery<
        TContext,
        Func<
            TContext,
            string,
            CancellationToken,
            Task<AuthenticationAccountRecord>
        >
    > LockedAccountQuery = new(() =>
        EF.CompileAsyncQuery(
            (
                TContext context,
                string key,
                CancellationToken cancellationToken
            ) =>
                context
                    .Set<AuthenticationAccountRecord>()
                    .AsTracking()
                    .Single(value => value.Key == key)
        )
    );

    // The refresh token and its session, both tracked.
    private static readonly CompiledQuery<
        TContext,
        Func<TContext, string, CancellationToken, Task<TokenWithSession?>>
    > TokenSessionQuery = new(() =>
        EF.CompileAsyncQuery(
            (
                TContext context,
                string hash,
                CancellationToken cancellationToken
            ) =>
                (
                    from token in context.Set<InteractiveSessionTokenRecord>()
                    join family in context.Set<InteractiveSessionRecord>()
                        on token.SessionId equals family.Id
                    where token.Hash == hash
                    select new TokenWithSession(token, family)
                )
                    .AsTracking()
                    .SingleOrDefault()
        )
    );

    // Reads the models and the provider-reported connection names only; no
    // connection is opened.
    RememberedFactorSessionReach IRememberedFactorSessionReach.Reach(
        DbContext access
    )
    {
        using TContext context = factory.CreateDbContext();
        IEntityType? mine = context.Model.FindEntityType(
            typeof(RememberedFactorRecord)
        );
        if (mine is null)
        {
            return RememberedFactorSessionReach.NoTable;
        }
        if (
            access.Model.FindEntityType(typeof(RememberedFactorRecord))
                is { } theirs
            && (
                mine.GetTableName() != theirs.GetTableName()
                || mine.GetSchema() != theirs.GetSchema()
            )
        )
        {
            return RememberedFactorSessionReach.OtherTable;
        }
        if (!EfAccessChainSource<TContext>.MapsAccessDetails(context))
        {
            return RememberedFactorSessionReach.NoAuditDetail;
        }
        if (
            context.GetType() != access.GetType()
            && context.Database.IsRelational()
            && access.Database.IsRelational()
        )
        {
            System.Data.Common.DbConnection mineConnection =
                context.Database.GetDbConnection();
            System.Data.Common.DbConnection theirConnection =
                access.Database.GetDbConnection();
            if (
                !string.Equals(
                    mineConnection.DataSource,
                    theirConnection.DataSource,
                    StringComparison.OrdinalIgnoreCase
                )
                || !string.Equals(
                    mineConnection.Database,
                    theirConnection.Database,
                    StringComparison.OrdinalIgnoreCase
                )
            )
            {
                return RememberedFactorSessionReach.OtherDatabase;
            }
        }
        return RememberedFactorSessionReach.Same;
    }

    Task<
        IReadOnlyList<EndedImpersonation>
    > IRememberedFactorSessionStore.RevokeOtherSessionsKeepingAsync(
        SessionState initiator,
        string? keptSecretHash,
        DateTimeOffset now,
        CancellationToken cancellationToken
    ) =>
        RevokeSessionsAsync(
            initiator,
            Guid.Empty,
            now,
            false,
            true,
            cancellationToken,
            rememberedFactors: true,
            keptSecretHash: keptSecretHash
        );

    public Task InvalidateSubjectAsync(
        AuthenticationSubject subject,
        Guid eventId,
        DateTimeOffset now,
        CancellationToken cancellationToken
    ) => InvalidateAsync(subject, eventId, now, null, cancellationToken);

    public Task InvalidateSubjectAsync(
        AuthenticationSubject subject,
        Guid eventId,
        DateTimeOffset now,
        string actorKey,
        CancellationToken cancellationToken
    ) =>
        InvalidateAsync(
            subject,
            eventId,
            now,
            AuthenticationRules.ActorKey(actorKey),
            cancellationToken
        );

    public Task<
        IReadOnlyList<EndedImpersonation>
    > InvalidateSubjectReportingAsync(
        AuthenticationSubject subject,
        Guid eventId,
        DateTimeOffset now,
        string? actorKey,
        CancellationToken cancellationToken
    ) =>
        InvalidateAsync(
            subject,
            eventId,
            now,
            actorKey is null ? null : AuthenticationRules.ActorKey(actorKey),
            cancellationToken
        );

    public async Task<SessionGrant> StartSessionAsync(
        SessionStart request,
        CancellationToken cancellationToken
    )
    {
        await RequireProofAsync(request, cancellationToken);
        return await SessionTransactionAsync(
            async context =>
            {
                string key = AuthenticationRules.SubjectKey(request.Subject);
                AuthenticationAccountRecord row = await LockAccountAsync(
                    context,
                    key,
                    cancellationToken
                );
                AuthenticationAccount account = DecodeAccount(row);
                string receiptHash = AuthenticationRules.Hash(
                    "login:" + request.ProofHash
                );
                InteractiveSessionTokenRecord? receipt = await context
                    .Set<InteractiveSessionTokenRecord>()
                    .AsNoTracking()
                    .SingleOrDefaultAsync(
                        value => value.Hash == receiptHash,
                        cancellationToken
                    );
                if (receipt is not null)
                {
                    InteractiveSessionRecord session = await context
                        .Set<InteractiveSessionRecord>()
                        .AsNoTracking()
                        .SingleAsync(
                            value => value.Id == receipt.SessionId,
                            cancellationToken
                        );
                    RequireSession(
                        session,
                        account,
                        request.ApplicationId,
                        request.Client.Profile,
                        request.Client.ClientId,
                        request.Now
                    );
                    if (
                        receipt.LoginBindingHash
                        != AuthenticationRules.Hash(request.Client.Binding)
                    )
                    {
                        throw InvalidSession();
                    }
                    SessionRules.RequirePolicy(
                        DecodeSession(
                            session,
                            account.CredentialVersion
                        ).Authentication,
                        request.Policy,
                        request.Now
                    );
                    if (
                        await context
                            .Set<InteractiveSessionTokenRecord>()
                            .AnyAsync(
                                value =>
                                    value.Hash == receipt.SuccessorHash
                                    && value.UsedUtcTicks != null,
                                cancellationToken
                            )
                    )
                    {
                        throw new StrongAuthenticationException(
                            "Authentication.RefreshSuperseded"
                        );
                    }
                    // Rebuilt here, so a value inside the stored payload is
                    // never what marks the replay.
                    return ReplayResponse(
                        receipt,
                        request.RequestHash,
                        request.Now
                    ) with
                    {
                        Replayed = true,
                    };
                }
                AuthenticationCompletion completion =
                    account.Completions.SingleOrDefault(value =>
                        value.TokenHash == request.ProofHash
                        && value.Purpose == AuthenticationPurpose.Login
                        && value.ApplicationId == request.ApplicationId
                        && value.SessionBinding == request.Client.Binding
                        && value.ExpiresAt > request.Now
                        && value.AuthenticatedAt <= request.Now
                        && value.SecurityVersion == account.SecurityVersion
                        && value.SessionVersion == account.SessionVersion
                    ) ?? throw InvalidSession();
                var authentication = new SessionAuthentication(
                    account.Subject,
                    completion.Method,
                    completion.Assurance,
                    completion.AuthenticatedAt,
                    account.SecurityVersion,
                    account.SessionVersion
                )
                {
                    RememberedFactorId = completion.RememberedFactorId,
                    RememberedFactorZoneId = completion.RememberedFactorZoneId,
                    RememberedFactorZoneFingerprint =
                        completion.RememberedFactorZoneFingerprint,
                    // A remembered login carries a backdated time and a
                    // recovery login is no live factor: neither records a
                    // zone for the longer step-up.
                    StepUpZoneId =
                        completion.RememberedFactorId is null
                        && completion.Assurance
                            is not AuthenticationAssurance.Recovery
                            ? request.StepUpZoneId
                            : null,
                };
                SessionRules.RequireLoginPolicy(
                    authentication,
                    request.Policy,
                    request.Now
                );
                int active = await context
                    .Set<InteractiveSessionRecord>()
                    .CountAsync(
                        value =>
                            value.AccountKey == key
                            && value.ApplicationId == request.ApplicationId
                            && value.ActorAccountKey == null
                            && value.RevokedUtcTicks == null
                            && value.AbsoluteExpiresUtcTicks
                                > request.Now.UtcTicks
                            && value.RefreshExpiresUtcTicks
                                > request.Now.UtcTicks
                            && value.SecurityVersion == account.SecurityVersion
                            && value.SessionVersion == account.SessionVersion,
                        cancellationToken
                    );
                if (active >= request.MaximumSessions)
                {
                    throw new StrongAuthenticationException(
                        "Authentication.SessionLimit"
                    );
                }
                SessionRules.ValidateRestriction(request.Restriction);
                DateTimeOffset absolute = request.Restriction is { } limited
                    ? Earlier(
                        request.Now + request.AbsoluteLifetime,
                        request.Now + limited.MaximumLifetime
                    )
                    : request.Now + request.AbsoluteLifetime;
                // A session a remembered factor admitted ends with its grant,
                // whichever route redeemed the proof.
                if (completion.RememberedFactorExpiresAt is { } until)
                {
                    if (until <= request.Now)
                    {
                        throw InvalidSession();
                    }
                    absolute = Earlier(absolute, until);
                }
                DateTimeOffset refresh = Earlier(
                    request.Now + request.RefreshLifetime,
                    absolute
                );
                var state = new SessionState(
                    Guid.NewGuid(),
                    request.ApplicationId,
                    request.Client.Profile,
                    request.Client.ClientId,
                    AuthenticationRules.Hash(request.Credentials.Binding),
                    authentication,
                    request.Now,
                    absolute,
                    refresh,
                    null
                )
                {
                    LoginInformation = request.LoginInformation,
                    Restriction = request.Restriction is { } kind
                        ? new(kind.Kind, absolute)
                        : null,
                    Persistent = request.Persistent,
                };
                var created = new InteractiveSessionRecord
                {
                    Id = state.Id,
                    AccountKey = key,
                    ApplicationId = state.ApplicationId,
                    Profile = (int)state.Profile,
                    ClientId = state.ClientId,
                    BindingHash = state.BindingHash,
                    SecurityVersion = authentication.SecurityVersion,
                    SessionVersion = authentication.SessionVersion,
                    CreatedUtcTicks = request.Now.UtcTicks,
                    AbsoluteExpiresUtcTicks = absolute.UtcTicks,
                    RefreshExpiresUtcTicks = refresh.UtcTicks,
                    // Null reads as persistent, as on rows written by 0.25.
                    Persistent = request.Persistent ? null : false,
                    ProtectedAuthentication = Protect(
                        "session:" + state.Id.ToString("N"),
                        Stored(authentication, state.Restriction)
                    ),
                    ProtectedLoginInformation = request.LoginInformation is null
                        ? null
                        : Protect(
                            "session-login:" + state.Id.ToString("N"),
                            request.LoginInformation
                        ),
                };
                SessionGrant grant = Grant(
                    state,
                    request.Credentials,
                    request.Now,
                    request.AccessLifetime
                );
                context.Add(created);
                AddTokens(context, grant, request.Now);
                context.Add(
                    new InteractiveSessionTokenRecord
                    {
                        Hash = receiptHash,
                        SessionId = state.Id,
                        Kind = LoginReceiptKind,
                        CreatedUtcTicks = request.Now.UtcTicks,
                        ExpiresUtcTicks = (
                            request.Now + request.RetryWindow
                        ).UtcTicks,
                        RequestHash = request.RequestHash,
                        LoginBindingHash = AuthenticationRules.Hash(
                            request.Client.Binding
                        ),
                        SuccessorHash = AuthenticationRules.Hash(
                            grant.RefreshToken
                        ),
                        RetryUntilUtcTicks = (
                            request.Now + request.RetryWindow
                        ).UtcTicks,
                        ProtectedResponse = Protect(
                            "session-response:" + receiptHash,
                            grant
                        ),
                    }
                );
                WriteAccount(
                    row,
                    account with
                    {
                        Completions = account.Completions.Remove(completion),
                    }
                );
                await AddAuditAsync(
                    context,
                    Audit(
                        account.Subject.Authority,
                        key,
                        "Authentication.SessionCreated",
                        request.Now
                    ),
                    state.Id,
                    cancellationToken: cancellationToken
                );
                await context.SaveChangesAsync(cancellationToken);
                return grant;
            },
            cancellationToken
        );
    }

    public Task<SessionGrant?> RefreshSessionAsync(
        SessionRefresh request,
        CancellationToken cancellationToken
    ) =>
        ((ISessionShortcuts)this).RefreshSessionAsync(
            request,
            null,
            cancellationToken
        );

    Task<SessionGrant?> ISessionShortcuts.RefreshSessionAsync(
        SessionRefresh request,
        AuthenticationSubject? subject,
        CancellationToken cancellationToken
    ) =>
        SessionTransactionAsync<SessionGrant?>(
            async context =>
            {
                string key = subject is not null
                    ? AuthenticationRules.SubjectKey(subject)
                    : await AccountForTokenAsync(
                        context,
                        request.TokenHash,
                        cancellationToken
                    ) ?? throw InvalidSession();
                AuthenticationAccount account = DecodeAccount(
                    await LockAccountAsync(context, key, cancellationToken)
                );
                // Both tracked, and read only under the account lock: the
                // use of the token decides between a rotation and a replay.
                TokenWithSession found = await TokenSessionQuery.For(context)(
                    context,
                    request.TokenHash,
                    cancellationToken
                )
                    ?? throw InvalidSession();
                InteractiveSessionTokenRecord token = found.Token;
                InteractiveSessionRecord session = found.Family;
                RequireSession(
                    session,
                    account,
                    request.ApplicationId,
                    request.Client.Profile,
                    request.Client.ClientId,
                    request.Now
                );
                RequireBinding(session, request.Client);
                if (
                    !await ActorCurrentAsync(
                        context,
                        session,
                        cancellationToken
                    )
                )
                {
                    throw InvalidSession();
                }
                if (
                    token.Kind != RefreshTokenKind
                    || token.CreatedUtcTicks > request.Now.UtcTicks
                    || token.ExpiresUtcTicks <= request.Now.UtcTicks
                )
                {
                    throw InvalidSession();
                }
                SessionState state = DecodeSession(
                    session,
                    account.CredentialVersion
                );
                SessionRules.RequirePolicy(
                    state.Authentication,
                    request.Policy,
                    request.Now
                );
                if (token.UsedUtcTicks is { } used)
                {
                    // A prune on a node whose clock runs ahead clears the
                    // window with the response: its end then follows from the
                    // use, so a retry inside it is refused, never answered
                    // with a grant and never taken for a replay.
                    long retryUntil = token.RetryUntilUtcTicks
                        ?? used + request.RetryWindow.Ticks;
                    if (retryUntil > request.Now.UtcTicks)
                    {
                        if (token.RequestHash != request.RequestHash)
                        {
                            throw new StrongAuthenticationException(
                                "Authentication.RefreshConflict"
                            );
                        }
                        bool superseded = await context
                            .Set<InteractiveSessionTokenRecord>()
                            .AnyAsync(
                                value =>
                                    value.Hash == token.SuccessorHash
                                    && value.UsedUtcTicks != null,
                                cancellationToken
                            );
                        if (superseded)
                        {
                            throw new StrongAuthenticationException(
                                "Authentication.RefreshSuperseded"
                            );
                        }
                        SessionGrant replayed = ReplayResponse(
                            token,
                            request.RequestHash,
                            request.Now
                        );
                        return replayed with
                        {
                            Session = Current(
                                replayed.Session,
                                account.CredentialVersion
                            ),
                        };
                    }
                    session.RevokedUtcTicks = request.Now.UtcTicks;
                    token.ProtectedResponse = null;
                    token.RetryUntilUtcTicks = null;
                    await AddAuditAsync(
                        context,
                        Audit(
                            account.Subject.Authority,
                            key,
                            "Authentication.SessionReplayRevoked",
                            request.Now,
                            session.ActorAccountKey
                        ),
                        session.Id,
                        cancellationToken: cancellationToken
                    );
                    await context.SaveChangesAsync(cancellationToken);
                    // Commit the revocation before the service reports rejection.
                    return null;
                }
                if (
                    request.AbsoluteLimit is { } limit
                    && limit < state.AbsoluteExpiresAt
                )
                {
                    if (limit <= request.Now)
                    {
                        throw InvalidSession();
                    }
                    state = state with { AbsoluteExpiresAt = limit };
                    session.AbsoluteExpiresUtcTicks = limit.UtcTicks;
                }
                DateTimeOffset refresh = Earlier(
                    request.Now + request.RefreshLifetime,
                    state.AbsoluteExpiresAt
                );
                state = state with { RefreshExpiresAt = refresh };
                session.RefreshExpiresUtcTicks = refresh.UtcTicks;
                SessionGrant grant = Grant(
                    state,
                    request.Credentials with
                    {
                        Binding = request.Client.Binding,
                    },
                    request.Now,
                    request.AccessLifetime
                );
                token.UsedUtcTicks = request.Now.UtcTicks;
                // Kept as long as the session can last: a used token that
                // comes back later is still taken for a replay.
                token.ExpiresUtcTicks = session.AbsoluteExpiresUtcTicks;
                token.RequestHash = request.RequestHash;
                token.SuccessorHash = AuthenticationRules.Hash(
                    grant.RefreshToken
                );
                token.RetryUntilUtcTicks = (
                    request.Now + request.RetryWindow
                ).UtcTicks;
                token.ProtectedResponse = Protect(
                    "session-response:" + token.Hash,
                    grant
                );
                AddTokens(context, grant, request.Now);
                await AddAuditAsync(
                    context,
                    Audit(
                        account.Subject.Authority,
                        key,
                        "Authentication.SessionRefreshed",
                        request.Now,
                        session.ActorAccountKey
                    ),
                    session.Id,
                    cancellationToken: cancellationToken
                );
                await context.SaveChangesAsync(cancellationToken);
                return grant;
            },
            cancellationToken
        );

    public async Task<SessionState?> ReadSessionAsync(
        string tokenHash,
        bool refresh,
        string applicationId,
        SessionClient client,
        DateTimeOffset now,
        CancellationToken cancellationToken
    ) =>
        (
            await ((ISessionShortcuts)this).ReadSessionWithFactorsAsync(
                tokenHash,
                refresh,
                applicationId,
                client,
                now,
                cancellationToken
            )
        )?.State;

    async Task<SessionRead?> ISessionShortcuts.ReadSessionWithFactorsAsync(
        string tokenHash,
        bool refresh,
        string applicationId,
        SessionClient client,
        DateTimeOffset now,
        CancellationToken cancellationToken
    )
    {
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        StoredSession? session = await ReadSessionQuery.For(context)(
            context,
            tokenHash,
            refresh ? RefreshTokenKind : AccessTokenKind,
            now.UtcTicks,
            applicationId,
            AuthenticationRules.Hash(client.Binding),
            (int)client.Profile,
            client.ClientId,
            cancellationToken
        );
        // Only impersonation rows pay the extra read of the staff account.
        if (
            session is null
            || !await ActorCurrentAsync(
                context,
                session.Family,
                cancellationToken
            )
        )
        {
            return null;
        }
        SessionState state = DecodeSession(
            session.Family,
            session.CredentialVersion
        ) with
        {
            TokenExpiresAt = Instant(session.ExpiresUtcTicks),
        };
        return new(
            state,
            StoredSummary(
                state.Authentication.Subject.UserId,
                session.HasTotp,
                session.PasskeyCount,
                session.HasRecovery,
                session.CredentialVersion,
                session.DeviceKeyCount,
                session.PasswordChangeRequiredUtcTicks
            )
        );
    }

    public Task RevokeSessionAsync(
        SessionState initiator,
        Guid targetSessionId,
        DateTimeOffset now,
        bool all,
        CancellationToken cancellationToken
    ) =>
        RevokeSessionsAsync(
            initiator,
            targetSessionId,
            now,
            all,
            false,
            cancellationToken
        );

    public Task RevokeOtherSessionsAsync(
        SessionState initiator,
        DateTimeOffset now,
        CancellationToken cancellationToken
    ) =>
        RevokeSessionsAsync(
            initiator,
            Guid.Empty,
            now,
            false,
            true,
            cancellationToken
        );

    public Task<IReadOnlyList<EndedImpersonation>> RevokeSessionReportingAsync(
        SessionState initiator,
        Guid targetSessionId,
        DateTimeOffset now,
        bool all,
        CancellationToken cancellationToken
    ) =>
        RevokeSessionsAsync(
            initiator,
            targetSessionId,
            now,
            all,
            false,
            cancellationToken
        );

    public Task<
        IReadOnlyList<EndedImpersonation>
    > RevokeOtherSessionsReportingAsync(
        SessionState initiator,
        DateTimeOffset now,
        CancellationToken cancellationToken
    ) =>
        RevokeSessionsAsync(
            initiator,
            Guid.Empty,
            now,
            false,
            true,
            cancellationToken
        );

    public async Task<IReadOnlyList<SessionListEntry>> ListSessionsAsync(
        SessionState initiator,
        DateTimeOffset now,
        int limit,
        CancellationToken cancellationToken
    )
    {
        if (limit is < 1 or > 100)
        {
            throw new ArgumentOutOfRangeException(nameof(limit));
        }
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        string key = AuthenticationRules.SubjectKey(
            initiator.Authentication.Subject
        );
        long ticks = now.UtcTicks;
        // The liveness rule of ReadSessionAsync: an epoch bump ends a session
        // without touching its row, so the versions are compared here too.
        var rows = await (
            from family in context.Set<InteractiveSessionRecord>()
            join account in context.Set<AuthenticationAccountRecord>()
                on family.AccountKey equals account.Key
            where
                family.AccountKey == key
                && family.ApplicationId == initiator.ApplicationId
                && family.RevokedUtcTicks == null
                && family.CreatedUtcTicks <= ticks
                && family.AbsoluteExpiresUtcTicks > ticks
                && family.RefreshExpiresUtcTicks > ticks
                && family.SecurityVersion == account.SecurityVersion
                && family.SessionVersion == account.SessionVersion
                // ActorCurrentAsync in the query, so the limit counts only
                // listed rows: the staff account still on the versions the
                // impersonation recorded.
                && (
                    family.ActorAccountKey == null
                    || context
                        .Set<AuthenticationAccountRecord>()
                        .Any(staff =>
                            staff.Key == family.ActorAccountKey
                            && staff.SecurityVersion
                                == family.ActorSecurityVersion
                            && staff.SessionVersion
                                == family.ActorSessionVersion
                        )
                )
            orderby family.Id
                == initiator.Id descending, family.CreatedUtcTicks descending, family.Id
            select new
            {
                family,
                // The unconsumed refresh token expires exactly at the
                // session's idle expiry, so the ExpiresUtcTicks index finds
                // it without reading every rotated token of the session. A
                // used one shares that instant only once the idle expiry is
                // the absolute one, and it is older.
                Refreshed = context
                    .Set<InteractiveSessionTokenRecord>()
                    .Where(token =>
                        token.ExpiresUtcTicks == family.RefreshExpiresUtcTicks
                        && token.SessionId == family.Id
                        && token.Kind == RefreshTokenKind
                    )
                    .Max(token => (long?)token.CreatedUtcTicks),
            }
        )
            .AsNoTracking()
            .Take(limit)
            .ToListAsync(cancellationToken);
        List<SessionListEntry> entries = [];
        foreach (var row in rows)
        {
            InteractiveSessionRecord family = row.family;
            entries.Add(
                new(
                    family.Id,
                    (SessionProfile)family.Profile,
                    family.ClientId,
                    Instant(family.CreatedUtcTicks),
                    Instant(
                        Math.Max(
                            row.Refreshed ?? family.CreatedUtcTicks,
                            family.CreatedUtcTicks
                        )
                    ),
                    Instant(family.AbsoluteExpiresUtcTicks),
                    Instant(family.RefreshExpiresUtcTicks)
                )
                {
                    Current = family.Id == initiator.Id,
                    Persistent = family.Persistent ?? true,
                    Impersonation = family.ActorAccountKey is not null,
                    LoginInformation = ListedLoginInformation(family),
                }
            );
        }
        return entries;
    }

    public async Task<IReadOnlyList<Guid>> FindLiveSessionsAsync(
        AuthenticationSubject subject,
        IReadOnlyCollection<Guid> sessionIds,
        DateTimeOffset now,
        CancellationToken cancellationToken
    )
    {
        if (sessionIds.Count is < 1 or > 100)
        {
            throw new ArgumentOutOfRangeException(nameof(sessionIds));
        }
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        string key = AuthenticationRules.SubjectKey(subject);
        long ticks = now.UtcTicks;
        Guid[] ids = [.. sessionIds];
        // The liveness rule of ListSessionsAsync, less the impersonations.
        List<InteractiveSessionRecord> rows = await (
            from family in context.Set<InteractiveSessionRecord>()
            join account in context.Set<AuthenticationAccountRecord>()
                on family.AccountKey equals account.Key
            where
                ids.Contains(family.Id)
                && family.AccountKey == key
                && family.RevokedUtcTicks == null
                && family.CreatedUtcTicks <= ticks
                && family.AbsoluteExpiresUtcTicks > ticks
                && family.RefreshExpiresUtcTicks > ticks
                && family.SecurityVersion == account.SecurityVersion
                && family.SessionVersion == account.SessionVersion
                && family.ActorAccountKey == null
            select family
        )
            .AsNoTracking()
            .ToListAsync(cancellationToken);
        return
        [
            .. rows.Where(row => DecodeSession(row, null).Restriction is null)
                .Select(row => row.Id),
        ];
    }

    public async Task<int> PruneSessionsAsync(
        DateTimeOffset now,
        int batchSize,
        CancellationToken cancellationToken
    )
    {
        if (batchSize is < 1 or > 1000)
        {
            throw new ArgumentOutOfRangeException(nameof(batchSize));
        }
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        string[] receipts = await context
            .Set<InteractiveSessionTokenRecord>()
            .Where(value =>
                value.RetryUntilUtcTicks <= now.UtcTicks
                && value.ProtectedResponse != null
            )
            .OrderBy(value => value.RetryUntilUtcTicks)
            .Select(value => value.Hash)
            .Take(batchSize)
            .ToArrayAsync(cancellationToken);
        if (receipts.Length > 0)
        {
            await context
                .Set<InteractiveSessionTokenRecord>()
                .Where(value => receipts.Contains(value.Hash))
                .ExecuteUpdateAsync(
                    // The end of the window goes with the response, so the next
                    // pass does not walk the row again. A refresh derives it
                    // from the use: a replay after it still revokes the family.
                    update =>
                        update
                            .SetProperty(
                                value => value.ProtectedResponse,
                                (string?)null
                            )
                            .SetProperty(
                                value => value.RetryUntilUtcTicks,
                                (long?)null
                            ),
                    cancellationToken
                );
        }
        var expired = await context
            .Set<InteractiveSessionTokenRecord>()
            .Where(value => value.ExpiresUtcTicks <= now.UtcTicks)
            .OrderBy(value => value.ExpiresUtcTicks)
            .Select(value => new
            {
                value.Hash,
                value.SessionId,
                Used = value.UsedUtcTicks != null,
            })
            .Take(batchSize)
            .ToArrayAsync(cancellationToken);
        // The last refresh token of a session expires with its idle window, so
        // the expired tokens name the sessions that may have ended there. An
        // index on RefreshExpiresUtcTicks would find them too, but every
        // refresh would have to maintain it.
        Guid[] families =
        [
            .. expired.Select(value => value.SessionId).Distinct(),
        ];
        if (families.Length < batchSize)
        {
            Guid[] ended = await context
                .Set<InteractiveSessionRecord>()
                .Where(value => value.AbsoluteExpiresUtcTicks <= now.UtcTicks)
                .OrderBy(value => value.AbsoluteExpiresUtcTicks)
                .Select(value => value.Id)
                .Take(batchSize - families.Length)
                .ToArrayAsync(cancellationToken);
            families = [.. families.Union(ended)];
        }
        // The expiry again: a refresh may have extended a session since the
        // read.
        IQueryable<InteractiveSessionRecord> over = context
            .Set<InteractiveSessionRecord>()
            .Where(value =>
                families.Contains(value.Id)
                && (
                    value.AbsoluteExpiresUtcTicks <= now.UtcTicks
                    || value.RefreshExpiresUtcTicks <= now.UtcTicks
                )
            );
        int deleted = 0;
        Guid[] unfinished = [];
        if (families.Length > 0)
        {
            // A long session leaves thousands of used tokens. They go first, one
            // batch at a time, so the delete of the session cascades to few rows.
            string[] used = await context
                .Set<InteractiveSessionTokenRecord>()
                .Where(value =>
                    value.UsedUtcTicks != null
                    && over.Any(session => session.Id == value.SessionId)
                )
                .OrderBy(value => value.SessionId)
                .Select(value => value.Hash)
                .Take(batchSize)
                .ToArrayAsync(cancellationToken);
            if (used.Length > 0)
            {
                deleted += await context
                    .Set<InteractiveSessionTokenRecord>()
                    .Where(value => used.Contains(value.Hash))
                    .ExecuteDeleteAsync(cancellationToken);
            }
            if (used.Length == batchSize)
            {
                unfinished = await over.Where(session =>
                        context
                            .Set<InteractiveSessionTokenRecord>()
                            .Any(value =>
                                value.SessionId == session.Id
                                && value.UsedUtcTicks != null
                            )
                    )
                    .Select(session => session.Id)
                    .ToArrayAsync(cancellationToken);
            }
            deleted += await over.Where(session =>
                    !unfinished.Contains(session.Id)
                )
                .ExecuteDeleteAsync(cancellationToken);
        }
        // An unused token of a session that is not finished stays: it names the
        // session to the next batch.
        string[] hashes =
        [
            .. expired
                .Where(value =>
                    value.Used || !unfinished.Contains(value.SessionId)
                )
                .Select(value => value.Hash),
        ];
        if (hashes.Length > 0)
        {
            deleted += await context
                .Set<InteractiveSessionTokenRecord>()
                .Where(value => hashes.Contains(value.Hash))
                .ExecuteDeleteAsync(cancellationToken);
        }
        if (
            context.Model.FindEntityType(typeof(AuthenticationChallengeRecord))
            is null
        )
        {
            return deleted;
        }
        // A reservation and a commit need ExpiresUtcTicks after now, so an
        // expired challenge, consumed or not, answers as a missing one.
        string[] challenges = await context
            .Set<AuthenticationChallengeRecord>()
            .Where(value => value.ExpiresUtcTicks <= now.UtcTicks)
            .OrderBy(value => value.ExpiresUtcTicks)
            .Select(value => value.Key)
            .Take(batchSize)
            .ToArrayAsync(cancellationToken);
        // One row per statement, by primary key, as EfActionLimiter.PurgeAsync:
        // an approval renews the expired challenge of its browser by key and
        // then writes the expiry index, where a delete of the whole batch may
        // start. The expiry again: a challenge renewed since the read stays.
        // Attempts, never negative, is not in the expiry index, so that index
        // never serves the delete as cheaply as the key.
        foreach (string challenge in challenges)
        {
            deleted += await context
                .Set<AuthenticationChallengeRecord>()
                .Where(value =>
                    value.Key == challenge
                    && value.ExpiresUtcTicks <= now.UtcTicks
                    && value.Attempts >= 0
                )
                .ExecuteDeleteAsync(cancellationToken);
        }
        return deleted;
    }

    public Task<bool> LiftSessionRestrictionAsync(
        SessionState session,
        DateTimeOffset now,
        string? actorKey,
        CancellationToken cancellationToken
    ) =>
        SessionTransactionAsync(
            async context =>
            {
                string key = AuthenticationRules.SubjectKey(
                    session.Authentication.Subject
                );
                AuthenticationAccountRecord row = await LockAccountAsync(
                    context,
                    key,
                    cancellationToken
                );
                AuthenticationAccount account = DecodeAccount(row);
                InteractiveSessionRecord family = await context
                    .Set<InteractiveSessionRecord>()
                    .SingleOrDefaultAsync(
                        value => value.Id == session.Id,
                        cancellationToken
                    )
                    ?? throw InvalidSession();
                RequireSession(
                    family,
                    account,
                    session.ApplicationId,
                    session.Profile,
                    session.ClientId,
                    now
                );
                if (family.BindingHash != session.BindingHash)
                {
                    throw InvalidSession();
                }
                SessionState current = DecodeSession(
                    family,
                    account.CredentialVersion
                );
                if (current.Restriction is null)
                {
                    return false;
                }
                family.ProtectedAuthentication = Protect(
                    "session:" + family.Id.ToString("N"),
                    Stored(
                        current.Authentication,
                        null,
                        current.Elevation,
                        ReadStored(family).ElevationProofHash,
                        current.Actor
                    )
                );
                await AddAuditAsync(
                    context,
                    Audit(
                        account.Subject.Authority,
                        key,
                        "Authentication.SessionRestrictionLifted",
                        now,
                        actorKey is null
                            ? family.ActorAccountKey
                            : AuthenticationRules.ActorKey(actorKey)
                    ),
                    cancellationToken: cancellationToken
                );
                await context.SaveChangesAsync(cancellationToken);
                return true;
            },
            cancellationToken
        );

    public Task<SessionState> ElevateSessionAsync(
        SessionElevationRequest request,
        CancellationToken cancellationToken
    ) =>
        SessionTransactionAsync(
            async context =>
            {
                SessionState session = request.Session;
                string key = AuthenticationRules.SubjectKey(
                    session.Authentication.Subject
                );
                AuthenticationAccountRecord row = await LockAccountAsync(
                    context,
                    key,
                    cancellationToken
                );
                AuthenticationAccount account = DecodeAccount(row);
                InteractiveSessionRecord family = await context
                    .Set<InteractiveSessionRecord>()
                    .SingleOrDefaultAsync(
                        value => value.Id == session.Id,
                        cancellationToken
                    )
                    ?? throw InvalidSession();
                RequireSession(
                    family,
                    account,
                    session.ApplicationId,
                    request.Client.Profile,
                    request.Client.ClientId,
                    request.Now
                );
                RequireBinding(family, request.Client);
                SessionState current = DecodeSession(
                    family,
                    account.CredentialVersion
                );
                // An impersonation never steps up, as the service refuses.
                if (
                    family.ActorAccountKey is not null
                    || current.Actor is not null
                )
                {
                    throw StrongAuthenticationException.ImpersonationRefused(
                        ImpersonationActions.StepUp
                    );
                }
                if (current.Restriction is not null)
                {
                    throw new StrongAuthenticationException(
                        "Authentication.SessionRestricted"
                    );
                }
                SessionRules.RequirePolicy(
                    current.Authentication,
                    request.Policy,
                    request.Now
                );
                TimeSpan lifetime = request.Policy.ElevationLifetime
                    ?? throw new StrongAuthenticationException(
                        "Authentication.ElevationUnavailable"
                    );
                AuthenticationCompletion? completion =
                    account.Completions.FirstOrDefault(value =>
                        value.TokenHash == request.ProofHash
                        && value.Purpose == AuthenticationPurpose.StepUp
                        && value.ApplicationId == session.ApplicationId
                        && value.SessionBinding == request.Client.Binding
                        && value.ExpiresAt > request.Now
                        && value.AuthenticatedAt <= request.Now
                        && request.Now - value.AuthenticatedAt < lifetime
                        && value.SecurityVersion == account.SecurityVersion
                        && value.SessionVersion == account.SessionVersion
                        && value.Method
                            is StrongAuthenticationMethods.Passkey
                                or StrongAuthenticationMethods.Totp
                                or StrongAuthenticationMethods.Primary
                                or StrongAuthenticationMethods.DeviceKey
                                or StrongAuthenticationMethods.DeviceKeyApproval
                        // A device key proof signed for an action belongs to
                        // that action's verification, not to an elevation,
                        // and an account change proof to its change.
                        && value.ActionChallengeId == null
                        && !value.AccountChange
                        && (request.Policy.Methods & value.Method)
                            == value.Method
                        && value.Assurance
                            is not (
                                AuthenticationAssurance.None
                                or AuthenticationAssurance.Recovery
                            )
                    );
                // The window the current policy still allows, as the service
                // reports it.
                SessionElevation? open =
                    current.Elevation is { } stored
                    && (request.Policy.Methods & stored.Method) == stored.Method
                    && Earlier(
                        stored.ExpiresAt,
                        stored.AuthenticatedAt + lifetime
                    ) > request.Now
                        ? stored
                        : null;
                if (completion is null)
                {
                    // A retry after a lost response finds its proof consumed.
                    return
                        open is not null
                        && ReadStored(family).ElevationProofHash
                            == request.ProofHash
                        ? current
                        : throw new StrongAuthenticationException(
                            "Authentication.InvalidProof"
                        );
                }
                if (
                    open is not null
                    && !AuthenticationRules.Meets(
                        completion.Assurance,
                        open.Assurance
                    )
                )
                {
                    return current;
                }
                var elevation = new SessionElevation(
                    completion.Method,
                    completion.Assurance,
                    completion.AuthenticatedAt,
                    Earlier(
                        completion.AuthenticatedAt + lifetime,
                        current.AbsoluteExpiresAt
                    ),
                    account.SecurityVersion,
                    account.SessionVersion,
                    account.CredentialVersion
                )
                {
                    ZoneId = request.StepUpZoneId,
                };
                WriteAccount(
                    row,
                    account with
                    {
                        Completions = account.Completions.Remove(completion),
                    }
                );
                family.ProtectedAuthentication = Protect(
                    "session:" + family.Id.ToString("N"),
                    Stored(
                        current.Authentication,
                        null,
                        elevation,
                        request.ProofHash,
                        current.Actor
                    )
                );
                await AddAuditAsync(
                    context,
                    Audit(
                        account.Subject.Authority,
                        key,
                        "Authentication.SessionElevated",
                        request.Now
                    ),
                    cancellationToken: cancellationToken
                );
                await context.SaveChangesAsync(cancellationToken);
                return current with { Elevation = elevation };
            },
            cancellationToken
        );

    public Task<SessionGrant?> RaiseSessionAssuranceAsync(
        SessionAssuranceRaise request,
        CancellationToken cancellationToken
    ) =>
        SessionTransactionAsync<SessionGrant?>(
            async context =>
            {
                SessionState session = request.Session;
                string key = AuthenticationRules.SubjectKey(
                    session.Authentication.Subject
                );
                AuthenticationAccountRecord row = await LockAccountAsync(
                    context,
                    key,
                    cancellationToken
                );
                AuthenticationAccount account = DecodeAccount(row);
                InteractiveSessionRecord family = await context
                    .Set<InteractiveSessionRecord>()
                    .SingleOrDefaultAsync(
                        value => value.Id == session.Id,
                        cancellationToken
                    )
                    ?? throw InvalidSession();
                RequireSession(
                    family,
                    account,
                    session.ApplicationId,
                    request.Client.Profile,
                    request.Client.ClientId,
                    request.Now
                );
                RequireBinding(family, request.Client);
                long now = request.Now.UtcTicks;
                bool presented = await context
                    .Set<InteractiveSessionTokenRecord>()
                    .AnyAsync(
                        value =>
                            value.Hash == request.AccessTokenHash
                            && value.SessionId == family.Id
                            && value.Kind == AccessTokenKind
                            && value.CreatedUtcTicks <= now
                            && value.ExpiresUtcTicks > now,
                        cancellationToken
                    );
                SessionState current = DecodeSession(
                    family,
                    account.CredentialVersion
                );
                // Only the authentication the request read, still Primary,
                // with the enrolled factor still on the account.
                if (
                    !presented
                    || family.ActorAccountKey is not null
                    || current.Actor is not null
                    || current.Restriction is not null
                    || current.Authentication != session.Authentication
                    || current.Authentication.Assurance
                        != AuthenticationAssurance.Primary
                    || request.Method switch
                    {
                        StrongAuthenticationMethods.Totp => account.Totp
                            is null,
                        StrongAuthenticationMethods.Passkey => account
                            .Passkeys
                            .IsDefaultOrEmpty,
                        // The key must be of the native client the session
                        // is on.
                        StrongAuthenticationMethods.DeviceKey => request
                            .Client
                            .Profile != SessionProfile.Native
                            || !account.DeviceKeys.Any(key =>
                                key.ClientId == request.Client.ClientId
                            ),
                        _ => true,
                    }
                )
                {
                    return null;
                }
                // The first-factor method and the sign-in time stay: a recent
                // sign-in is still asked for.
                SessionAuthentication raised = current.Authentication with
                {
                    Assurance = AuthenticationAssurance.MultiFactor,
                };
                try
                {
                    SessionRules.RequirePolicy(
                        raised,
                        request.Policy,
                        request.Now
                    );
                }
                catch (StrongAuthenticationException)
                {
                    return null;
                }
                // Every credential issued before the raise ends here, the
                // retry responses of the login and of past refreshes too, with
                // their windows. The expiry is the epoch, not now, so a request
                // that read its clock before the raise or a node whose clock
                // lags cannot use one either. An ended refresh token is refused
                // without the replay revoke.
                await context
                    .Set<InteractiveSessionTokenRecord>()
                    .Where(value =>
                        value.SessionId == family.Id
                        && value.ExpiresUtcTicks > 0
                    )
                    .ExecuteUpdateAsync(
                        update =>
                            update.SetProperty(
                                value => value.ExpiresUtcTicks,
                                0L
                            ),
                        cancellationToken
                    );
                await context
                    .Set<InteractiveSessionTokenRecord>()
                    .Where(value =>
                        value.SessionId == family.Id
                        && value.ProtectedResponse != null
                    )
                    .ExecuteUpdateAsync(
                        update =>
                            update
                                .SetProperty(
                                    value => value.ProtectedResponse,
                                    (string?)null
                                )
                                .SetProperty(
                                    value => value.RetryUntilUtcTicks,
                                    (long?)null
                                ),
                        cancellationToken
                    );
                family.ProtectedAuthentication = Protect(
                    "session:" + family.Id.ToString("N"),
                    Stored(
                        raised,
                        null,
                        current.Elevation,
                        ReadStored(family).ElevationProofHash,
                        null
                    )
                );
                SessionGrant grant = Grant(
                    current with
                    {
                        Authentication = raised,
                    },
                    request.Credentials with
                    {
                        Binding = request.Client.Binding,
                    },
                    request.Now,
                    request.AccessLifetime
                );
                AddTokens(context, grant, request.Now);
                await AddAuditAsync(
                    context,
                    Audit(
                        account.Subject.Authority,
                        key,
                        "Authentication.SessionAssuranceRaised",
                        request.Now
                    ),
                    family.Id,
                    cancellationToken: cancellationToken
                );
                await context.SaveChangesAsync(cancellationToken);
                return grant;
            },
            cancellationToken
        );

    public async Task<SessionGrant> StartImpersonationAsync(
        ImpersonationStart request,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(request);
        // A target with no strong-authentication row yet gets an empty one,
        // as subject invalidation does.
        if (await ReadAsync(request.Target, cancellationToken) is null)
        {
            await TryCommitAsync(
                new(
                    AuthenticationRules.Empty(request.Target),
                    -1,
                    null,
                    request.Now,
                    1,
                    "Authentication.SubjectInitialized"
                ),
                cancellationToken
            );
        }
        return await SessionTransactionAsync(
            async context =>
            {
                SessionState staff = request.ActorSession;
                string key = AuthenticationRules.SubjectKey(request.Target);
                string staffKey = AuthenticationRules.SubjectKey(
                    staff.Authentication.Subject
                );
                // Both accounts, in the order of their keys: one session of the
                // staff member starts one impersonation, and two staff members
                // who start on each other wait instead of deadlocking.
                bool staffFirst = string.CompareOrdinal(staffKey, key) < 0;
                AuthenticationAccountRecord? staffAccount = staffFirst
                    ? await TryLockAccountAsync(
                        context,
                        staffKey,
                        cancellationToken
                    )
                    : null;
                AuthenticationAccount account = DecodeAccount(
                    await LockAccountAsync(context, key, cancellationToken)
                );
                if (!staffFirst)
                {
                    staffAccount = await TryLockAccountAsync(
                        context,
                        staffKey,
                        cancellationToken
                    );
                }
                string receiptHash = AuthenticationRules.Hash(
                    "impersonation:"
                        + staff.Id.ToString("N")
                        + request.RequestHash
                );
                InteractiveSessionTokenRecord? receipt = await context
                    .Set<InteractiveSessionTokenRecord>()
                    .AsNoTracking()
                    .SingleOrDefaultAsync(
                        value => value.Hash == receiptHash,
                        cancellationToken
                    );
                // Checked first: the staff session is already revoked when
                // a lost response is retried.
                if (receipt is not null)
                {
                    InteractiveSessionRecord started = await context
                        .Set<InteractiveSessionRecord>()
                        .AsNoTracking()
                        .SingleAsync(
                            value => value.Id == receipt.SessionId,
                            cancellationToken
                        );
                    RequireSession(
                        started,
                        account,
                        request.ApplicationId,
                        request.Client.Profile,
                        request.Client.ClientId,
                        request.Now
                    );
                    if (
                        receipt.LoginBindingHash
                            != AuthenticationRules.Hash(request.Client.Binding)
                        || started.ActorAccountKey != staffKey
                        || !await ActorCurrentAsync(
                            context,
                            started,
                            cancellationToken
                        )
                        || await context
                            .Set<InteractiveSessionTokenRecord>()
                            .AnyAsync(
                                value =>
                                    value.Hash == receipt.SuccessorHash
                                    && value.UsedUtcTicks != null,
                                cancellationToken
                            )
                    )
                    {
                        throw InvalidSession();
                    }
                    return ReplayResponse(
                        receipt,
                        request.RequestHash,
                        request.Now
                    ) with
                    {
                        Replayed = true,
                    };
                }
                if (staffKey == key)
                {
                    throw InvalidSession();
                }
                InteractiveSessionRecord replaced = await context
                    .Set<InteractiveSessionRecord>()
                    .SingleOrDefaultAsync(
                        value => value.Id == staff.Id,
                        cancellationToken
                    )
                    ?? throw InvalidSession();
                // The staff session only needs to be live and current: its
                // refresh expiry is meaningless once its cookies are replaced.
                if (
                    staffAccount is null
                    || replaced.AccountKey != staffKey
                    || replaced.ActorAccountKey is not null
                    || replaced.ApplicationId != request.ApplicationId
                    || replaced.BindingHash != staff.BindingHash
                    || replaced.RevokedUtcTicks is not null
                    || replaced.CreatedUtcTicks > request.Now.UtcTicks
                    || replaced.AbsoluteExpiresUtcTicks <= request.Now.UtcTicks
                    || replaced.SecurityVersion != staffAccount.SecurityVersion
                    || replaced.SessionVersion != staffAccount.SessionVersion
                )
                {
                    throw InvalidSession();
                }
                SessionAuthentication copied = staff.Authentication;
                var authentication = new SessionAuthentication(
                    account.Subject,
                    copied.Method,
                    copied.Assurance,
                    copied.AuthenticatedAt,
                    account.SecurityVersion,
                    account.SessionVersion
                );
                SessionRules.RequireLoginPolicy(
                    authentication,
                    request.TargetPolicy,
                    request.Now
                );
                if (
                    request.AbsoluteLifetime < TimeSpan.FromMinutes(1)
                    || request.AbsoluteLifetime > TimeSpan.FromHours(8)
                )
                {
                    throw InvalidSession();
                }
                DateTimeOffset absolute =
                    request.Now + request.AbsoluteLifetime;
                var actor = new SessionActor(
                    staff.Authentication.Subject,
                    replaced.Id
                )
                {
                    ReasonCode = request.ReasonCode,
                };
                var state = new SessionState(
                    Guid.NewGuid(),
                    request.ApplicationId,
                    request.Client.Profile,
                    request.Client.ClientId,
                    AuthenticationRules.Hash(request.Credentials.Binding),
                    authentication,
                    request.Now,
                    absolute,
                    absolute,
                    null
                )
                {
                    Persistent = false,
                    Actor = actor,
                };
                context.Add(
                    new InteractiveSessionRecord
                    {
                        Id = state.Id,
                        AccountKey = key,
                        ApplicationId = state.ApplicationId,
                        Profile = (int)state.Profile,
                        ClientId = state.ClientId,
                        BindingHash = state.BindingHash,
                        SecurityVersion = authentication.SecurityVersion,
                        SessionVersion = authentication.SessionVersion,
                        CreatedUtcTicks = request.Now.UtcTicks,
                        AbsoluteExpiresUtcTicks = absolute.UtcTicks,
                        RefreshExpiresUtcTicks = absolute.UtcTicks,
                        Persistent = false,
                        ActorAccountKey = staffKey,
                        ActorSessionId = replaced.Id,
                        ActorSecurityVersion = staffAccount.SecurityVersion,
                        ActorSessionVersion = staffAccount.SessionVersion,
                        ProtectedAuthentication = Protect(
                            "session:" + state.Id.ToString("N"),
                            Stored(authentication, null, actor: actor)
                        ),
                    }
                );
                SessionGrant grant = Grant(
                    state,
                    request.Credentials,
                    request.Now,
                    request.AccessLifetime
                );
                AddTokens(context, grant, request.Now);
                context.Add(
                    new InteractiveSessionTokenRecord
                    {
                        Hash = receiptHash,
                        SessionId = state.Id,
                        Kind = LoginReceiptKind,
                        CreatedUtcTicks = request.Now.UtcTicks,
                        ExpiresUtcTicks = (
                            request.Now + request.RetryWindow
                        ).UtcTicks,
                        RequestHash = request.RequestHash,
                        LoginBindingHash = AuthenticationRules.Hash(
                            request.Client.Binding
                        ),
                        SuccessorHash = AuthenticationRules.Hash(
                            grant.RefreshToken
                        ),
                        RetryUntilUtcTicks = (
                            request.Now + request.RetryWindow
                        ).UtcTicks,
                        ProtectedResponse = Protect(
                            "session-response:" + receiptHash,
                            grant
                        ),
                    }
                );
                // Its cookies are replaced in this response, so it must not
                // keep counting toward the staff member's session cap.
                replaced.RevokedUtcTicks = request.Now.UtcTicks;
                await AddAuditAsync(
                    context,
                    Audit(
                        account.Subject.Authority,
                        key,
                        "Authentication.ImpersonationStarted",
                        request.Now,
                        staffKey
                    ),
                    cancellationToken: cancellationToken
                );
                await AddAuditAsync(
                    context,
                    Audit(
                        staff.Authentication.Subject.Authority,
                        staffKey,
                        "Authentication.ImpersonationStarted",
                        request.Now,
                        staffKey
                    ),
                    cancellationToken: cancellationToken
                );
                await context.SaveChangesAsync(cancellationToken);
                return grant;
            },
            cancellationToken
        );
    }

    public Task<SessionState> SelectSessionContextAsync(
        SessionState session,
        SessionClient client,
        string? contextId,
        DateTimeOffset now,
        CancellationToken cancellationToken
    ) =>
        SessionTransactionAsync(
            async context =>
            {
                if (
                    contextId is not null
                    && (
                        string.IsNullOrWhiteSpace(contextId)
                        || contextId.Length > 128
                        || contextId.Any(char.IsControl)
                    )
                )
                {
                    throw new StrongAuthenticationException(
                        "Authentication.InvalidInput"
                    );
                }
                string key = AuthenticationRules.SubjectKey(
                    session.Authentication.Subject
                );
                AuthenticationAccount account = DecodeAccount(
                    await LockAccountAsync(context, key, cancellationToken)
                );
                InteractiveSessionRecord family = await context
                    .Set<InteractiveSessionRecord>()
                    .SingleOrDefaultAsync(
                        value => value.Id == session.Id,
                        cancellationToken
                    )
                    ?? throw InvalidSession();
                RequireSession(
                    family,
                    account,
                    session.ApplicationId,
                    client.Profile,
                    client.ClientId,
                    now
                );
                RequireBinding(family, client);
                if (
                    !await ActorCurrentAsync(context, family, cancellationToken)
                )
                {
                    throw InvalidSession();
                }
                if (family.ContextKey != contextId)
                {
                    family.ContextKey = contextId;
                    await AddAuditAsync(
                        context,
                        Audit(
                            account.Subject.Authority,
                            key,
                            "Authentication.SessionContextSelected",
                            now,
                            family.ActorAccountKey
                        ),
                        cancellationToken: cancellationToken
                    );
                    await context.SaveChangesAsync(cancellationToken);
                }
                return DecodeSession(family, account.CredentialVersion);
            },
            cancellationToken
        );

    // Read without a lock: only a login with its proof takes the account row.
    // The transaction checks everything again under the lock.
    private async Task RequireProofAsync(
        SessionStart request,
        CancellationToken cancellationToken
    )
    {
        string key = AuthenticationRules.SubjectKey(request.Subject);
        string receipt = AuthenticationRules.Hash("login:" + request.ProofHash);
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        var found = await context
            .Set<AuthenticationAccountRecord>()
            .AsNoTracking()
            .Where(row => row.Key == key)
            .Select(row => new
            {
                Account = row,
                Replay = context
                    .Set<InteractiveSessionTokenRecord>()
                    .Any(token => token.Hash == receipt),
            })
            .SingleOrDefaultAsync(cancellationToken);
        if (
            found is null
            || !found.Replay
                && !DecodeAccount(found.Account)
                    .Completions.Any(value =>
                        value.TokenHash == request.ProofHash
                    )
        )
        {
            throw InvalidSession();
        }
    }

    // Revokes every live impersonation the staff account started and writes
    // ImpersonationEnded on both accounts of each: a staff credential change
    // or revoke-others must not leave an impersonation running.
    private async Task EndImpersonationsByAsync(
        TContext context,
        AuthenticationSubject staff,
        DateTimeOffset now,
        List<EndedImpersonation> ended,
        CancellationToken cancellationToken
    )
    {
        string staffKey = AuthenticationRules.SubjectKey(staff);
        await EndImpersonationsAsync(
            context,
            context
                .Set<InteractiveSessionRecord>()
                .Where(value => value.ActorAccountKey == staffKey),
            staff.Authority,
            now,
            ended,
            cancellationToken
        );
    }

    // Revokes the live impersonation rows among rows one at a time and writes
    // ImpersonationEnded on both accounts of each. A row another transaction
    // revoked first is skipped, so each end is audited and reported once.
    private async Task EndImpersonationsAsync(
        TContext context,
        IQueryable<InteractiveSessionRecord> rows,
        string authority,
        DateTimeOffset now,
        List<EndedImpersonation> ended,
        CancellationToken cancellationToken
    )
    {
        InteractiveSessionRecord[] live = await rows.Where(value =>
                value.ActorAccountKey != null && value.RevokedUtcTicks == null
            )
            .AsNoTracking()
            .ToArrayAsync(cancellationToken);
        foreach (InteractiveSessionRecord row in live)
        {
            int changed = await context
                .Set<InteractiveSessionRecord>()
                .Where(value =>
                    value.Id == row.Id && value.RevokedUtcTicks == null
                )
                .ExecuteUpdateAsync(
                    update =>
                        update.SetProperty(
                            value => value.RevokedUtcTicks,
                            now.UtcTicks
                        ),
                    cancellationToken
                );
            if (changed == 0)
            {
                continue;
            }
            string staffKey = row.ActorAccountKey!;
            // Impersonation targets share the staff authority (10.3).
            await AddAuditAsync(
                context,
                Audit(
                    authority,
                    row.AccountKey,
                    "Authentication.ImpersonationEnded",
                    now,
                    staffKey
                ),
                cancellationToken: cancellationToken
            );
            await AddAuditAsync(
                context,
                Audit(
                    authority,
                    staffKey,
                    "Authentication.ImpersonationEnded",
                    now,
                    staffKey
                ),
                cancellationToken: cancellationToken
            );
            // An impersonation that had already expired ended silently, as
            // expiry does; only a live one is reported.
            if (
                row.AbsoluteExpiresUtcTicks <= now.UtcTicks
                || row.RefreshExpiresUtcTicks <= now.UtcTicks
            )
            {
                continue;
            }
            StoredAuthentication stored;
            try
            {
                stored = ReadStored(row);
            }
            catch (Exception exception)
                when (exception
                        is CryptographicException
                            or StrongAuthenticationException
                )
            {
                // A row sealed with a lost key, or before 0.29 for a user id
                // that no longer decodes, is still revoked and audited;
                // failing here would roll back the whole cascade.
                continue;
            }
            ended.Add(
                new(stored.Actor!, stored.Subject, row.Id)
                {
                    ReasonCode = stored.ActorReason,
                }
            );
        }
    }

    // An impersonation row is current only while the staff account keeps
    // the security and session versions recorded at start; a missing staff
    // account fails closed. Other rows need no read.
    private static async Task<bool> ActorCurrentAsync(
        TContext context,
        InteractiveSessionRecord session,
        CancellationToken cancellationToken
    )
    {
        if (session.ActorAccountKey is not { } staff)
        {
            return true;
        }
        var versions = await context
            .Set<AuthenticationAccountRecord>()
            .AsNoTracking()
            .Where(value => value.Key == staff)
            .Select(value => new
            {
                value.SecurityVersion,
                value.SessionVersion,
            })
            .SingleOrDefaultAsync(cancellationToken);
        return versions is not null
            && versions.SecurityVersion == session.ActorSecurityVersion
            && versions.SessionVersion == session.ActorSessionVersion;
    }

    private async Task<IReadOnlyList<EndedImpersonation>> InvalidateAsync(
        AuthenticationSubject subject,
        Guid eventId,
        DateTimeOffset now,
        string? actorKey,
        CancellationToken cancellationToken
    )
    {
        if (eventId == Guid.Empty)
        {
            throw new ArgumentException(
                "A stable security-event ID is required.",
                nameof(eventId)
            );
        }
        if (await ReadAsync(subject, cancellationToken) is null)
        {
            await TryCommitAsync(
                new(
                    AuthenticationRules.Empty(subject),
                    -1,
                    null,
                    now,
                    1,
                    "Authentication.SubjectInitialized"
                )
                {
                    ActorKey = actorKey,
                },
                cancellationToken
            );
        }
        return await SessionTransactionAsync<IReadOnlyList<EndedImpersonation>>(
            async context =>
            {
                string key = AuthenticationRules.SubjectKey(subject);
                AuthenticationAccountRecord row = await LockAccountAsync(
                    context,
                    key,
                    cancellationToken
                );
                AuthenticationAccount account = DecodeAccount(row);
                AuthenticationAuditRecord? existing = await context
                    .Set<AuthenticationAuditRecord>()
                    .AsNoTracking()
                    .SingleOrDefaultAsync(
                        value => value.Id == eventId,
                        cancellationToken
                    );
                if (existing is not null)
                {
                    if (
                        existing.AccountKey != key
                        || existing.EventCode
                            != "Authentication.IdentitySessionsInvalidated"
                    )
                    {
                        throw InvalidState();
                    }
                    return [];
                }
                // Impersonations of this subject that end here, audited as
                // in RevokeSessionsAsync.
                List<EndedImpersonation> ended = [];
                await EndImpersonationsAsync(
                    context,
                    context
                        .Set<InteractiveSessionRecord>()
                        .Where(value => value.AccountKey == key),
                    subject.Authority,
                    now,
                    ended,
                    cancellationToken
                );
                await context
                    .Set<InteractiveSessionRecord>()
                    .Where(value =>
                        value.AccountKey == key && value.RevokedUtcTicks == null
                    )
                    .ExecuteUpdateAsync(
                        update =>
                            update.SetProperty(
                                value => value.RevokedUtcTicks,
                                now.UtcTicks
                            ),
                        cancellationToken
                    );
                // And every impersonation this subject started as staff.
                await EndImpersonationsByAsync(
                    context,
                    subject,
                    now,
                    ended,
                    cancellationToken
                );
                await RevokeRememberedFactorsAsync(
                    context,
                    subject,
                    key,
                    now,
                    cancellationToken
                );
                WriteAccount(
                    row,
                    account with
                    {
                        SessionVersion = checked(account.SessionVersion + 1),
                        Completions = [],
                    }
                );
                AuthenticationAuditRecord audit = Audit(
                    subject.Authority,
                    key,
                    "Authentication.IdentitySessionsInvalidated",
                    now,
                    actorKey
                );
                audit.Id = eventId;
                await AddAuditAsync(
                    context,
                    audit,
                    cancellationToken: cancellationToken
                );
                await context.SaveChangesAsync(cancellationToken);
                return ended;
            },
            cancellationToken
        );
    }

    private Task<IReadOnlyList<EndedImpersonation>> RevokeSessionsAsync(
        SessionState initiator,
        Guid targetSessionId,
        DateTimeOffset now,
        bool all,
        bool others,
        CancellationToken cancellationToken,
        bool rememberedFactors = false,
        string? keptSecretHash = null
    ) =>
        SessionTransactionAsync<IReadOnlyList<EndedImpersonation>>(
            async context =>
            {
                string key = AuthenticationRules.SubjectKey(
                    initiator.Authentication.Subject
                );
                bool own = !all && !others && targetSessionId == initiator.Id;
                AuthenticationAccountRecord? row = await TryLockAccountAsync(
                    context,
                    key,
                    cancellationToken
                );
                if (row is null)
                {
                    // The account was erased with its sessions.
                    return own ? [] : throw InvalidSession();
                }
                AuthenticationAccount account = DecodeAccount(row);
                InteractiveSessionRecord? actor = await context
                    .Set<InteractiveSessionRecord>()
                    .SingleOrDefaultAsync(
                        value => value.Id == initiator.Id,
                        cancellationToken
                    );
                if (actor is null || own && Ended(actor, account, now))
                {
                    // Pruned or ended since the caller read it. A session
                    // ending itself has nothing left to end; it can no longer
                    // end another.
                    return own ? [] : throw InvalidSession();
                }
                RequireSession(
                    actor,
                    account,
                    initiator.ApplicationId,
                    initiator.Profile,
                    initiator.ClientId,
                    now
                );
                if (actor.BindingHash != initiator.BindingHash)
                {
                    throw InvalidSession();
                }
                IQueryable<InteractiveSessionRecord> targets = context
                    .Set<InteractiveSessionRecord>()
                    .Where(value =>
                        value.AccountKey == key && value.RevokedUtcTicks == null
                    );
                if (others)
                {
                    targets = targets.Where(value => value.Id != initiator.Id);
                }
                else if (!all)
                {
                    targets = targets.Where(value =>
                        value.Id == targetSessionId
                        && value.ApplicationId == initiator.ApplicationId
                    );
                }
                List<EndedImpersonation> ended = [];
                // Impersonation sessions of this account that end here, from
                // inside or from one of the target's own sessions; a session
                // ending itself that is none needs no look.
                if (!own || actor.ActorAccountKey is not null)
                {
                    await EndImpersonationsAsync(
                        context,
                        targets,
                        account.Subject.Authority,
                        now,
                        ended,
                        cancellationToken
                    );
                }
                int changed =
                    ended.Count
                    + await targets.ExecuteUpdateAsync(
                        update =>
                            update.SetProperty(
                                value => value.RevokedUtcTicks,
                                now.UtcTicks
                            ),
                        cancellationToken
                    );
                if (all || others)
                {
                    await EndImpersonationsByAsync(
                        context,
                        account.Subject,
                        now,
                        ended,
                        cancellationToken
                    );
                }
                if (all || others && rememberedFactors)
                {
                    await RevokeRememberedFactorsAsync(
                        context,
                        account.Subject,
                        key,
                        now,
                        cancellationToken,
                        keptSecretHash
                    );
                }
                if (all || others)
                {
                    WriteAccount(
                        row,
                        account with
                        {
                            SessionVersion = all
                                ? checked(account.SessionVersion + 1)
                                : account.SessionVersion,
                            Completions = [],
                        }
                    );
                }
                if (changed > 0 || all || others)
                {
                    await AddAuditAsync(
                        context,
                        Audit(
                            account.Subject.Authority,
                            key,
                            others ? "Authentication.OtherSessionsRevoked"
                                : all ? "Authentication.AllSessionsRevoked"
                                : "Authentication.SessionRevoked",
                            now,
                            actor.ActorAccountKey
                        ),
                        cancellationToken: cancellationToken
                    );
                    await context.SaveChangesAsync(cancellationToken);
                }
                return ended;
            },
            cancellationToken
        );

    private async Task<TResult> SessionTransactionAsync<TResult>(
        Func<TContext, Task<TResult>> action,
        CancellationToken cancellationToken,
        bool savepoints = false
    )
    {
        await using TContext strategyContext =
            await factory.CreateDbContextAsync(cancellationToken);
        return await strategyContext
            .Database.CreateExecutionStrategy()
            .ExecuteAsync(async () =>
            {
                await using TContext context =
                    await factory.CreateDbContextAsync(cancellationToken);
                // No action of Tasselli continues after a failed SaveChanges,
                // so EF's savepoint around each one is never rolled back to.
                // An action that hands the context to host code keeps them.
                if (!savepoints)
                {
                    context.Database.AutoSavepointsEnabled = false;
                }
                await using IDbContextTransaction transaction =
                    await context.Database.BeginTransactionAsync(
                        cancellationToken
                    );
                TResult result = await action(context);
                await transaction.CommitAsync(cancellationToken);
                await NotifyAccessAsync(context, cancellationToken);
                return result;
            });
    }

    // Revoking every session also revokes every remembered factor of the
    // subject, in the same transaction and under the same account lock that
    // issuing a grant takes, with one Authentication.RememberedFactorRevoked
    // row as IRememberedFactorStore.RevokeAllAsync writes; revoking the other
    // sessions keeps the grant of the device that asked (keptSecretHash). A
    // context that does not map the table (a host without RememberedFactor)
    // has none.
    private async Task RevokeRememberedFactorsAsync(
        TContext context,
        AuthenticationSubject subject,
        string key,
        DateTimeOffset now,
        CancellationToken cancellationToken,
        string? keptSecretHash = null
    )
    {
        if (
            context.Model.FindEntityType(typeof(RememberedFactorRecord)) is null
        )
        {
            return;
        }
        long ticks = now.UtcTicks;
        IQueryable<RememberedFactorRecord> live = context
            .Set<RememberedFactorRecord>()
            .Where(row =>
                row.AccountKey == key
                && row.RevokedUtcTicks == null
                && row.ExpiresUtcTicks > ticks
            );
        if (keptSecretHash is not null)
        {
            live = live.Where(row => row.SecretHash != keptSecretHash);
        }
        int revoked = await live.ExecuteUpdateAsync(
            update =>
                update.SetProperty(row => row.RevokedUtcTicks, (long?)ticks),
            cancellationToken
        );
        if (revoked == 0)
        {
            return;
        }
        await AddAccessAuditAsync(
            context,
            AuthenticationRules.Hash(subject.Authority),
            key,
            now,
            null,
            null,
            null,
            true,
            new AccessPolicyDetails(
                AccessAuditKinds.RememberedRevoked,
                null,
                null,
                null,
                null,
                null,
                null,
                null,
                null,
                null,
                null,
                null,
                null,
                null
            ),
            new Dictionary<string, object?>
            {
                ["count"] = revoked.ToString(CultureInfo.InvariantCulture),
            },
            cancellationToken
        );
    }

    private static async Task<AuthenticationAccountRecord> LockAccountAsync(
        TContext context,
        string key,
        CancellationToken cancellationToken
    ) =>
        await TryLockAccountAsync(context, key, cancellationToken)
        ?? throw InvalidSession();

    private static async Task<AuthenticationAccountRecord?> TryLockAccountAsync(
        TContext context,
        string key,
        CancellationToken cancellationToken
    )
    {
        int claimed = await context
            .Set<AuthenticationAccountRecord>()
            .Where(value => value.Key == key)
            .ExecuteUpdateAsync(
                update =>
                    update.SetProperty(
                        value => value.Version,
                        value => value.Version
                    ),
                cancellationToken
            );
        return claimed != 1
            ? null
            : await LockedAccountQuery.For(context)(
                context,
                key,
                cancellationToken
            );
    }

    private static Task<string?> AccountForTokenAsync(
        TContext context,
        string hash,
        CancellationToken cancellationToken
    ) =>
        (
            from token in context.Set<InteractiveSessionTokenRecord>()
            join session in context.Set<InteractiveSessionRecord>()
                on token.SessionId equals session.Id
            where token.Hash == hash
            select session.AccountKey
        ).SingleOrDefaultAsync(cancellationToken);

    // One unreadable snapshot must not hide the account's other sessions.
    private SessionLoginInformation? ListedLoginInformation(
        InteractiveSessionRecord row
    )
    {
        if (row.ProtectedLoginInformation is null)
        {
            return null;
        }
        try
        {
            return Unprotect<SessionLoginInformation>(
                "session-login:" + row.Id.ToString("N"),
                row.ProtectedLoginInformation
            );
        }
        catch (Exception error)
            when (error
                    is CryptographicException
                        or FormatException
                        or JsonException
                        or StrongAuthenticationException
            )
        {
            return null;
        }
    }

    private static void RequireSession(
        InteractiveSessionRecord session,
        AuthenticationAccount account,
        string applicationId,
        SessionProfile profile,
        string clientId,
        DateTimeOffset now
    )
    {
        if (
            session.AccountKey
                != AuthenticationRules.SubjectKey(account.Subject)
            || session.ApplicationId != applicationId
            || session.Profile != (int)profile
            || session.ClientId != clientId
            || session.CreatedUtcTicks > now.UtcTicks
            || Ended(session, account, now)
        )
        {
            throw InvalidSession();
        }
    }

    // Revoked, expired or left behind by a version bump of its account.
    private static bool Ended(
        InteractiveSessionRecord session,
        AuthenticationAccount account,
        DateTimeOffset now
    ) =>
        session.SecurityVersion != account.SecurityVersion
        || session.SessionVersion != account.SessionVersion
        || session.RevokedUtcTicks is not null
        || session.AbsoluteExpiresUtcTicks <= now.UtcTicks
        || session.RefreshExpiresUtcTicks <= now.UtcTicks;

    private static void RequireBinding(
        InteractiveSessionRecord session,
        SessionClient client
    )
    {
        if (session.BindingHash != AuthenticationRules.Hash(client.Binding))
        {
            throw InvalidSession();
        }
    }

    private static StoredAuthentication Stored(
        SessionAuthentication proof,
        SessionRestriction? restriction,
        SessionElevation? elevation = null,
        string? elevationProofHash = null,
        SessionActor? actor = null
    ) =>
        new(
            proof.Subject,
            proof.Method,
            proof.Assurance,
            proof.AuthenticatedAt,
            proof.SecurityVersion,
            proof.SessionVersion
        )
        {
            RememberedFactorId = proof.RememberedFactorId,
            RememberedFactorZoneId = proof.RememberedFactorZoneId,
            RememberedFactorZoneFingerprint =
                proof.RememberedFactorZoneFingerprint,
            StepUpZoneId = proof.StepUpZoneId,
            Restriction = restriction,
            Elevation = elevation,
            ElevationProofHash = elevation is null ? null : elevationProofHash,
            Actor = actor?.Subject,
            ActorReason = actor?.ReasonCode,
        };

    // A session sealed before 0.29 for a user id that is no Guid does not
    // decode: it is an invalid session (401), never a server error.
    private StoredAuthentication ReadStored(InteractiveSessionRecord row)
    {
        try
        {
            return Unprotect<StoredAuthentication>(
                "session:" + row.Id.ToString("N"),
                row.ProtectedAuthentication
            );
        }
        catch (JsonException)
        {
            throw InvalidSession();
        }
    }

    // A factor change bumps only the credential revision, so an elevation
    // captured before it is dropped rather than rejected.
    private static SessionState Current(
        SessionState state,
        long? credentialVersion
    ) =>
        state.Elevation is { } elevation
        && elevation.CredentialVersion != credentialVersion
            ? state with
            {
                Elevation = null,
            }
            : state;

    private SessionState DecodeSession(
        InteractiveSessionRecord row,
        long? credentialVersion
    )
    {
        StoredAuthentication stored = ReadStored(row);
        var proof = new SessionAuthentication(
            stored.Subject,
            stored.Method,
            stored.Assurance,
            stored.AuthenticatedAt,
            stored.SecurityVersion,
            stored.SessionVersion
        )
        {
            RememberedFactorId = stored.RememberedFactorId,
            RememberedFactorZoneId = stored.RememberedFactorZoneId,
            RememberedFactorZoneFingerprint =
                stored.RememberedFactorZoneFingerprint,
            StepUpZoneId = stored.StepUpZoneId,
        };
        if (
            stored.Restriction is { } restriction
            && (
                !Enum.IsDefined(restriction.Kind)
                || restriction.ExpiresAt.UtcTicks > row.AbsoluteExpiresUtcTicks
            )
        )
        {
            throw InvalidState();
        }
        if (
            stored.Elevation is { } elevation
            && (
                elevation.Method
                    is not (
                        StrongAuthenticationMethods.Passkey
                        or StrongAuthenticationMethods.Totp
                        or StrongAuthenticationMethods.Primary
                        or StrongAuthenticationMethods.DeviceKey
                        or StrongAuthenticationMethods.DeviceKeyApproval
                    )
                || !Enum.IsDefined(elevation.Assurance)
                || elevation.ExpiresAt.UtcTicks > row.AbsoluteExpiresUtcTicks
                || elevation.ExpiresAt <= elevation.AuthenticatedAt
                || elevation.SecurityVersion != row.SecurityVersion
                || elevation.SessionVersion != row.SessionVersion
            )
        )
        {
            throw InvalidState();
        }
        // A session sealed before 0.29 for another spelling of the user id
        // (uppercase, braced) decodes to a subject whose account key is not
        // the row's: an invalid session, as for a revoked one.
        if (
            AuthenticationRules.SubjectKey(proof.Subject) != row.AccountKey
            || stored.Actor is { } legacyStaff
                && row.ActorAccountKey is not null
                && AuthenticationRules.SubjectKey(legacyStaff)
                    != row.ActorAccountKey
        )
        {
            throw InvalidSession();
        }
        if (
            proof.SecurityVersion != row.SecurityVersion
            || proof.SessionVersion != row.SessionVersion
            || stored.Actor is null != row.ActorAccountKey is null
            || stored.Actor is { } staff
                && (
                    AuthenticationRules.SubjectKey(staff) != row.ActorAccountKey
                    || row.ActorSessionId is null
                    || row.ActorSecurityVersion is null
                    || row.ActorSessionVersion is null
                )
        )
        {
            throw InvalidState();
        }
        SessionState state = new(
            row.Id,
            row.ApplicationId,
            (SessionProfile)row.Profile,
            row.ClientId,
            row.BindingHash,
            proof,
            Instant(row.CreatedUtcTicks),
            Instant(row.AbsoluteExpiresUtcTicks),
            Instant(row.RefreshExpiresUtcTicks),
            row.RevokedUtcTicks is { } revoked ? Instant(revoked) : null
        )
        {
            LoginInformation = row.ProtectedLoginInformation is null
                ? null
                : Unprotect<SessionLoginInformation>(
                    "session-login:" + row.Id.ToString("N"),
                    row.ProtectedLoginInformation
                ),
            Restriction = stored.Restriction,
            Elevation = stored.Elevation,
            Persistent = row.Persistent ?? true,
            ContextId = row.ContextKey,
            Actor = stored.Actor is { } actor
                ? new(actor, row.ActorSessionId!.Value)
                {
                    ReasonCode = stored.ActorReason,
                }
                : null,
        };
        return Current(state, credentialVersion);
    }

    private void WriteAccount(
        AuthenticationAccountRecord row,
        AuthenticationAccount account
    )
    {
        AuthenticationAccount changed = account with
        {
            Version = checked(row.Version + 1),
        };
        row.Version = changed.Version;
        row.SecurityVersion = changed.SecurityVersion;
        row.SessionVersion = changed.SessionVersion;
        row.ProtectedPayload = Protect("account:" + row.Key, changed);
        Summarize(row, changed);
    }

    private SessionGrant ReplayResponse(
        InteractiveSessionTokenRecord token,
        string requestHash,
        DateTimeOffset now
    )
    {
        if (
            token.RequestHash != requestHash
            || token.RetryUntilUtcTicks <= now.UtcTicks
            || token.ProtectedResponse is null
        )
        {
            throw InvalidSession();
        }
        SessionGrant grant = Unprotect<SessionGrant>(
            "session-response:" + token.Hash,
            token.ProtectedResponse
        );
        if (grant.AccessExpiresAt <= now)
        {
            throw InvalidSession();
        }
        return grant;
    }

    private static SessionGrant Grant(
        SessionState state,
        SessionCredentials credentials,
        DateTimeOffset now,
        TimeSpan lifetime
    ) =>
        new(
            credentials.AccessToken,
            credentials.RefreshToken,
            credentials.Binding,
            Earlier(now + lifetime, state.RefreshExpiresAt),
            state.RefreshExpiresAt,
            state
        );

    private static void AddTokens(
        TContext context,
        SessionGrant grant,
        DateTimeOffset now
    )
    {
        context.Add(
            new InteractiveSessionTokenRecord
            {
                Hash = AuthenticationRules.Hash(grant.AccessToken),
                SessionId = grant.Session.Id,
                Kind = AccessTokenKind,
                CreatedUtcTicks = now.UtcTicks,
                ExpiresUtcTicks = grant.AccessExpiresAt.UtcTicks,
            }
        );
        context.Add(
            new InteractiveSessionTokenRecord
            {
                Hash = AuthenticationRules.Hash(grant.RefreshToken),
                SessionId = grant.Session.Id,
                Kind = RefreshTokenKind,
                CreatedUtcTicks = now.UtcTicks,
                ExpiresUtcTicks = grant.RefreshExpiresAt.UtcTicks,
            }
        );
    }

    private static DateTimeOffset Earlier(
        DateTimeOffset left,
        DateTimeOffset right
    ) => left < right ? left : right;

    private static DateTimeOffset Instant(long ticks) =>
        new(ticks, TimeSpan.Zero);

    private static StrongAuthenticationException InvalidSession() =>
        new("Authentication.InvalidSession");

    // The session read: its row, and what the token and the account add.
    private sealed record StoredSession(
        InteractiveSessionRecord Family,
        long ExpiresUtcTicks,
        long? CredentialVersion,
        bool? HasTotp,
        int? PasskeyCount,
        bool? HasRecovery,
        int? DeviceKeyCount,
        long? PasswordChangeRequiredUtcTicks
    );

    private sealed record TokenWithSession(
        InteractiveSessionTokenRecord Token,
        InteractiveSessionRecord Family
    );

    // Same JSON shape as SessionAuthentication, so rows from 0.21.x decode
    // with no restriction and rows from 0.23.x with no elevation.
    private sealed record StoredAuthentication(
        AuthenticationSubject Subject,
        StrongAuthenticationMethods Method,
        AuthenticationAssurance Assurance,
        DateTimeOffset AuthenticatedAt,
        long SecurityVersion,
        long SessionVersion
    )
    {
        public SessionRestriction? Restriction { get; init; }

        public SessionElevation? Elevation { get; init; }

        public string? ElevationProofHash { get; init; }

        // A session admitted by a remembered factor only; omitted otherwise,
        // so other payloads keep their bytes.
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public Guid? RememberedFactorId { get; init; }

        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? RememberedFactorZoneId { get; init; }

        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? RememberedFactorZoneFingerprint { get; init; }

        // The ZoneStepUp zone of the login; omitted when none, so other
        // payloads keep their bytes.
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? StepUpZoneId { get; init; }

        // Impersonation rows only; omitted otherwise, so other payloads keep
        // their 0.25 bytes.
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public AuthenticationSubject? Actor { get; init; }

        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? ActorReason { get; init; }
    }
}
