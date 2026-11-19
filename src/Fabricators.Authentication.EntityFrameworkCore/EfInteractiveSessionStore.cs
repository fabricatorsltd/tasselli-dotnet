using Fabricators.Application.Security.StrongAuthentication;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;

namespace Fabricators.Authentication.EntityFrameworkCore;

public sealed partial class EfStrongAuthenticationStore<TContext>
    where TContext : DbContext
{
    private const int AccessTokenKind = 0;
    private const int RefreshTokenKind = 1;
    private const int LoginReceiptKind = 2;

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

    public Task<SessionGrant> StartSessionAsync(
        SessionStart request,
        CancellationToken cancellationToken
    ) =>
        SessionTransactionAsync(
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
                    return ReplayResponse(
                        receipt,
                        request.RequestHash,
                        request.Now
                    );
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
                );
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
                context.Add(
                    Audit(
                        account.Subject.Authority,
                        key,
                        "Authentication.SessionCreated",
                        request.Now
                    )
                );
                await context.SaveChangesAsync(cancellationToken);
                return grant;
            },
            cancellationToken
        );

    public Task<SessionGrant?> RefreshSessionAsync(
        SessionRefresh request,
        CancellationToken cancellationToken
    ) =>
        SessionTransactionAsync<SessionGrant?>(
            async context =>
            {
                string? key = await AccountForTokenAsync(
                    context,
                    request.TokenHash,
                    cancellationToken
                ) ?? throw InvalidSession();
                AuthenticationAccount account = DecodeAccount(
                    await LockAccountAsync(context, key, cancellationToken)
                );
                InteractiveSessionTokenRecord token = await context
                    .Set<InteractiveSessionTokenRecord>()
                    .SingleAsync(
                        value => value.Hash == request.TokenHash,
                        cancellationToken
                    );
                InteractiveSessionRecord session = await context
                    .Set<InteractiveSessionRecord>()
                    .SingleAsync(
                        value => value.Id == token.SessionId,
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
                RequireBinding(session, request.Client);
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
                if (token.UsedUtcTicks is not null)
                {
                    if (token.RetryUntilUtcTicks > request.Now.UtcTicks)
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
                    context.Add(
                        Audit(
                            account.Subject.Authority,
                            key,
                            "Authentication.SessionReplayRevoked",
                            request.Now
                        )
                    );
                    await context.SaveChangesAsync(cancellationToken);
                    // Commit the revocation before the service reports rejection.
                    return null;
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
                context.Add(
                    Audit(
                        account.Subject.Authority,
                        key,
                        "Authentication.SessionRefreshed",
                        request.Now
                    )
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
    )
    {
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        string binding = AuthenticationRules.Hash(client.Binding);
        int kind = refresh ? RefreshTokenKind : AccessTokenKind;
        var session = await (
            from token in context.Set<InteractiveSessionTokenRecord>()
            join family in context.Set<InteractiveSessionRecord>()
                on token.SessionId equals family.Id
            join account in context.Set<AuthenticationAccountRecord>()
                on family.AccountKey equals account.Key
            where
                token.Hash == tokenHash
                && token.Kind == kind
                && token.CreatedUtcTicks <= now.UtcTicks
                && token.ExpiresUtcTicks > now.UtcTicks
                && family.CreatedUtcTicks <= now.UtcTicks
                && family.RevokedUtcTicks == null
                && family.AbsoluteExpiresUtcTicks > now.UtcTicks
                && family.RefreshExpiresUtcTicks > now.UtcTicks
                && family.ApplicationId == applicationId
                && family.BindingHash == binding
                && family.Profile == (int)client.Profile
                && family.ClientId == client.ClientId
                && family.SecurityVersion == account.SecurityVersion
                && family.SessionVersion == account.SessionVersion
            select new
            {
                family,
                token.ExpiresUtcTicks,
                account.CredentialVersion,
            }
        )
            .AsNoTracking()
            .SingleOrDefaultAsync(cancellationToken);
        return session is null
            ? null
            : DecodeSession(session.family, session.CredentialVersion) with
            {
                TokenExpiresAt = Instant(session.ExpiresUtcTicks),
            };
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
        await context
            .Set<InteractiveSessionTokenRecord>()
            .Where(value => receipts.Contains(value.Hash))
            .ExecuteUpdateAsync(
                update =>
                    update.SetProperty(
                        value => value.ProtectedResponse,
                        (string?)null
                    ),
                cancellationToken
            );
        string[] expired = await context
            .Set<InteractiveSessionTokenRecord>()
            .Where(value => value.ExpiresUtcTicks <= now.UtcTicks)
            .OrderBy(value => value.ExpiresUtcTicks)
            .Select(value => value.Hash)
            .Take(batchSize)
            .ToArrayAsync(cancellationToken);
        int deleted = await context
            .Set<InteractiveSessionTokenRecord>()
            .Where(value => expired.Contains(value.Hash))
            .ExecuteDeleteAsync(cancellationToken);
        Guid[] families = await context
            .Set<InteractiveSessionRecord>()
            .Where(value =>
                value.AbsoluteExpiresUtcTicks <= now.UtcTicks
                || value.RefreshExpiresUtcTicks <= now.UtcTicks
            )
            .OrderBy(value => value.AbsoluteExpiresUtcTicks)
            .Select(value => value.Id)
            .Take(batchSize)
            .ToArrayAsync(cancellationToken);
        return deleted
            + await context
                .Set<InteractiveSessionRecord>()
                .Where(value => families.Contains(value.Id))
                .ExecuteDeleteAsync(cancellationToken);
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
                        ReadStored(family).ElevationProofHash
                    )
                );
                context.Add(
                    Audit(
                        account.Subject.Authority,
                        key,
                        "Authentication.SessionRestrictionLifted",
                        now,
                        actorKey is null
                            ? null
                            : AuthenticationRules.ActorKey(actorKey)
                    )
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
                );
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
                        request.ProofHash
                    )
                );
                context.Add(
                    Audit(
                        account.Subject.Authority,
                        key,
                        "Authentication.SessionElevated",
                        request.Now
                    )
                );
                await context.SaveChangesAsync(cancellationToken);
                return current with { Elevation = elevation };
            },
            cancellationToken
        );

    private async Task InvalidateAsync(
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
        await SessionTransactionAsync(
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
                    return true;
                }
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
                context.Add(audit);
                await context.SaveChangesAsync(cancellationToken);
                return true;
            },
            cancellationToken
        );
    }

    private Task<bool> RevokeSessionsAsync(
        SessionState initiator,
        Guid targetSessionId,
        DateTimeOffset now,
        bool all,
        bool others,
        CancellationToken cancellationToken
    ) =>
        SessionTransactionAsync(
            async context =>
            {
                string key = AuthenticationRules.SubjectKey(
                    initiator.Authentication.Subject
                );
                AuthenticationAccountRecord row = await LockAccountAsync(
                    context,
                    key,
                    cancellationToken
                );
                AuthenticationAccount account = DecodeAccount(row);
                InteractiveSessionRecord actor = await context
                    .Set<InteractiveSessionRecord>()
                    .SingleAsync(
                        value => value.Id == initiator.Id,
                        cancellationToken
                    );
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
                int changed = await targets.ExecuteUpdateAsync(
                    update =>
                        update.SetProperty(
                            value => value.RevokedUtcTicks,
                            now.UtcTicks
                        ),
                    cancellationToken
                );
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
                    context.Add(
                        Audit(
                            account.Subject.Authority,
                            key,
                            others ? "Authentication.OtherSessionsRevoked"
                                : all ? "Authentication.AllSessionsRevoked"
                                : "Authentication.SessionRevoked",
                            now
                        )
                    );
                    await context.SaveChangesAsync(cancellationToken);
                }
                return true;
            },
            cancellationToken
        );

    private async Task<TResult> SessionTransactionAsync<TResult>(
        Func<TContext, Task<TResult>> action,
        CancellationToken cancellationToken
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
                await using IDbContextTransaction transaction =
                    await context.Database.BeginTransactionAsync(
                        cancellationToken
                    );
                TResult result = await action(context);
                await transaction.CommitAsync(cancellationToken);
                return result;
            });
    }

    private static async Task<AuthenticationAccountRecord> LockAccountAsync(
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
        if (claimed != 1)
        {
            throw InvalidSession();
        }
        return await context
            .Set<AuthenticationAccountRecord>()
            .SingleAsync(value => value.Key == key, cancellationToken);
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
            || session.SecurityVersion != account.SecurityVersion
            || session.SessionVersion != account.SessionVersion
            || session.ApplicationId != applicationId
            || session.Profile != (int)profile
            || session.ClientId != clientId
            || session.RevokedUtcTicks is not null
            || session.CreatedUtcTicks > now.UtcTicks
            || session.AbsoluteExpiresUtcTicks <= now.UtcTicks
            || session.RefreshExpiresUtcTicks <= now.UtcTicks
        )
        {
            throw InvalidSession();
        }
    }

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
        string? elevationProofHash = null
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
            Restriction = restriction,
            Elevation = elevation,
            ElevationProofHash = elevation is null ? null : elevationProofHash,
        };

    private StoredAuthentication ReadStored(InteractiveSessionRecord row) =>
        Unprotect<StoredAuthentication>(
            "session:" + row.Id.ToString("N"),
            row.ProtectedAuthentication
        );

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
        );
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
        if (
            AuthenticationRules.SubjectKey(proof.Subject) != row.AccountKey
            || proof.SecurityVersion != row.SecurityVersion
            || proof.SessionVersion != row.SessionVersion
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
    }
}
