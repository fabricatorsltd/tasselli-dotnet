using System.Collections.Immutable;
using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.ActionLimits;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication.Access;

namespace Tasselli.Authentication;

public sealed partial class StrongAuthenticationService(
    IStrongAuthenticationStore store,
    IStrongAuthenticationAuthority authority,
    IOptions<StrongAuthenticationOptions> options,
    TimeProvider clock,
    IPasskeyVerifier? passkeys = null
)
{
    private readonly StrongAuthenticationOptions _options =
        options.Value.IsValid()
            ? options.Value
            : throw new OptionsValidationException(
                nameof(StrongAuthenticationOptions),
                typeof(StrongAuthenticationOptions),
                ["Invalid strong authentication configuration."]
            );

    // Commits of one proof or enrollment, the first included. A retry runs
    // only after a loss to a concurrent non-security write, which means that
    // write committed, so every retry follows progress by someone; the cap
    // and the time budget only bound a pathological stream of such writes.
    private const int CommitAttempts = 32;

    private static readonly TimeSpan CommitBudget = TimeSpan.FromSeconds(5);

    private readonly AuthenticationActorScope? _actorScope;

    private readonly ISecurityEventObserver[] _observers = [];

    private readonly IAccountDisplayNameSource? _displayNames;

    private readonly ISessionEndChannel[] _sessionEnds = [];

    // The device key registration of the request scope; null without
    // AddTasselliDeviceKeys, where every device key operation is refused.
    internal DeviceKeySupport? DeviceKeys { get; set; }

    // The attempt limit of the step-up codes, set by Tasselli; a service the
    // host resolved from the container has the one of its actor scope.
    internal Lazy<StepUpLimit?>? StepUpLimit { get; set; }

    /// <summary>Uses the actor of a running AuthenticationActorScope.RunAsAsync before the host authority's.</summary>
    public StrongAuthenticationService(
        IStrongAuthenticationStore store,
        IStrongAuthenticationAuthority authority,
        IOptions<StrongAuthenticationOptions> options,
        TimeProvider clock,
        AuthenticationActorScope actorScope,
        IPasskeyVerifier? passkeys = null
    )
        : this(store, authority, options, clock, passkeys)
    {
        ArgumentNullException.ThrowIfNull(actorScope);
        _actorScope = actorScope;
    }

    /// <summary>Also reports each committed factor write to the ISecurityEventObserver instances, after the write.</summary>
    public StrongAuthenticationService(
        IStrongAuthenticationStore store,
        IStrongAuthenticationAuthority authority,
        IOptions<StrongAuthenticationOptions> options,
        TimeProvider clock,
        AuthenticationActorScope actorScope,
        IEnumerable<ISecurityEventObserver> observers,
        IPasskeyVerifier? passkeys = null
    )
        : this(store, authority, options, clock, actorScope, passkeys)
    {
        ArgumentNullException.ThrowIfNull(observers);
        _observers = [.. observers];
    }

    /// <summary>Also labels the TOTP enrollment account with the Name an IAccountDisplayNameSource supplies; null keeps the subject's UserId.</summary>
    public StrongAuthenticationService(
        IStrongAuthenticationStore store,
        IStrongAuthenticationAuthority authority,
        IOptions<StrongAuthenticationOptions> options,
        TimeProvider clock,
        AuthenticationActorScope actorScope,
        IEnumerable<ISecurityEventObserver> observers,
        IAccountDisplayNameSource? displayNames,
        IPasskeyVerifier? passkeys = null
    )
        : this(
            store,
            authority,
            options,
            clock,
            actorScope,
            observers,
            passkeys
        )
    {
        _displayNames = displayNames;
    }

    /// <summary>Also publishes a SessionEnd to every ISessionEndChannel after each committed factor write that ends sessions.</summary>
    [OverloadResolutionPriority(-1)]
    public StrongAuthenticationService(
        IStrongAuthenticationStore store,
        IStrongAuthenticationAuthority authority,
        IOptions<StrongAuthenticationOptions> options,
        TimeProvider clock,
        AuthenticationActorScope actorScope,
        IEnumerable<ISecurityEventObserver> observers,
        IEnumerable<ISessionEndChannel> sessionEnds,
        IPasskeyVerifier? passkeys = null
    )
        : this(
            store,
            authority,
            options,
            clock,
            actorScope,
            observers,
            passkeys
        )
    {
        ArgumentNullException.ThrowIfNull(sessionEnds);
        _sessionEnds = [.. sessionEnds];
    }

    /// <summary>The display name constructor that also publishes a SessionEnd to every ISessionEndChannel.</summary>
    [OverloadResolutionPriority(-1)]
    public StrongAuthenticationService(
        IStrongAuthenticationStore store,
        IStrongAuthenticationAuthority authority,
        IOptions<StrongAuthenticationOptions> options,
        TimeProvider clock,
        AuthenticationActorScope actorScope,
        IEnumerable<ISecurityEventObserver> observers,
        IAccountDisplayNameSource? displayNames,
        IEnumerable<ISessionEndChannel> sessionEnds,
        IPasskeyVerifier? passkeys = null
    )
        : this(
            store,
            authority,
            options,
            clock,
            actorScope,
            observers,
            displayNames,
            passkeys
        )
    {
        ArgumentNullException.ThrowIfNull(sessionEnds);
        _sessionEnds = [.. sessionEnds];
    }

    /// <summary>Creates a login proof from a primary identity verified by the trusted host.</summary>
    public Task<AuthenticationTicket> CompletePrimaryLoginAsync(
        CancellationToken cancellationToken = default
    ) => CompletePrimaryLoginAsync(null, cancellationToken);

    public async Task<ImmutableArray<AuthenticationFactor>> ListFactorsAsync(
        CancellationToken cancellationToken = default
    )
    {
        AuthenticationActor actor = await ActorAsync(cancellationToken);
        AuthenticationSubject subject = RequireSubject(actor);
        await PolicyAsync(
            actor,
            subject,
            AuthenticationOperation.EnrollFactor,
            cancellationToken
        );
        AuthenticationAccount account = await AccountAsync(
            subject,
            cancellationToken
        );
        return
        [
            .. account.Passkeys.Select(key => new AuthenticationFactor(
                key.Id,
                key.Name,
                StrongAuthenticationMethods.Passkey,
                key.CreatedAt
            )
            {
                LastUsedAt = key.LastUsedAt,
            }),
            .. account.Totp is { } totp
                ? new[]
                {
                    new AuthenticationFactor(
                        totp.Id,
                        totp.Name,
                        StrongAuthenticationMethods.Totp,
                        totp.CreatedAt
                    )
                    {
                        LastUsedAt = totp.LastUsedAt,
                    },
                }
                : [],
            .. account.DeviceKeys.Select(key => new AuthenticationFactor(
                key.Id,
                key.Name,
                StrongAuthenticationMethods.DeviceKey,
                key.CreatedAt
            )
            {
                LastUsedAt = key.LastUsedAt,
                ClientId = key.ClientId,
                Attestation = key.Attestation?.Verdict,
            }),
        ];
    }

    public async Task<TotpEnrollment> BeginTotpEnrollmentAsync(
        string name,
        CancellationToken cancellationToken = default
    )
    {
        ManagementContext context = await ManagementAsync(
            AuthenticationOperation.EnrollFactor,
            cancellationToken
        );
        RequireMethod(context.Policy, StrongAuthenticationMethods.Totp);
        // A Recovery-level replacement may swap the one TOTP: the old one
        // goes only when the new one is proven, in the same commit.
        if (context.Account.Totp is not null && !Replacing(context))
        {
            throw Error("Authentication.FactorAlreadyExists");
        }
        // Resolved before the challenge exists, so a failing source leaves
        // nothing behind.
        string account = TotpAccount(
            await AccountDisplayText.DescribeAsync(
                _displayNames,
                context.Account,
                cancellationToken
            ),
            context.Account.Subject
        );
        string secret = Totp.CreateSecret();
        string state = JsonSerializer.Serialize(
            new TotpSetup(AuthenticationRules.Text(name, 80), secret)
            {
                Replaces = context.Account.Totp?.Id,
            }
        );
        AuthenticationChallenge challenge = Challenge(
            context.Actor,
            context.Policy,
            context.Account.Subject,
            AuthenticationPurpose.TotpEnrollment,
            StrongAuthenticationMethods.Totp,
            context.Account.SecurityVersion,
            state,
            _options.EnrollmentLifetime,
            context.Account.CredentialVersion
        ) with
        {
            StepUp = Record(context),
        };
        await store.CreateChallengeAsync(challenge, cancellationToken);
        string label = Uri.EscapeDataString(_options.Issuer + ":" + account);
        string uri =
            $"otpauth://totp/{label}?secret={secret}&issuer="
            + Uri.EscapeDataString(_options.Issuer)
            + "&algorithm=SHA1&digits=6&period=30";
        return new(challenge.Id, secret, new Uri(uri), challenge.ExpiresAt);
    }

    public async Task CompleteTotpEnrollmentAsync(
        string challengeId,
        string code,
        CancellationToken cancellationToken = default
    )
    {
        ManagementContext context = await ManagementAsync(
            AuthenticationOperation.EnrollFactor,
            cancellationToken,
            (
                challengeId,
                AuthenticationPurpose.TotpEnrollment,
                StrongAuthenticationMethods.Totp
            )
        );
        AuthenticationChallenge challenge = await BoundChallengeAsync(
            challengeId,
            context.Actor,
            context.Policy,
            AuthenticationPurpose.TotpEnrollment,
            StrongAuthenticationMethods.Totp,
            cancellationToken
        );
        CheckEpoch(challenge, context.Account);
        CheckCarried(challenge, context);
        TotpSetup setup = JsonSerializer.Deserialize<TotpSetup>(
            challenge.VerifierState
        )!;
        // The challenge binds the credential version (CheckEpoch), so the
        // TOTP it would replace is still the current one.
        string? replaces = setup.Replaces;
        bool replacing = Replacing(context);
        if (
            context.Account.Totp?.Id != replaces
            || replaces is not null && !replacing
        )
        {
            throw Error("Authentication.FactorAlreadyExists");
        }
        (Guid? keep, bool bump) = replaces is null
            ? (null, false)
            : EndOthers(context);
        long? step = Totp.Verify(setup.Secret, code, clock.GetUtcNow(), -1);
        if (step is null)
        {
            await FailedAsync(challenge, cancellationToken);
        }
        (AuthenticationAssurance? level, DateTimeOffset? start) = Enrolled(
            context
        );
        TotpCredential enrolled = new(
            AuthenticationRules.Token(),
            setup.Name,
            setup.Secret,
            step!.Value,
            clock.GetUtcNow()
        )
        {
            EnrollmentAssurance = level,
            CooldownStartsAt = start,
        };
        await CommitRetryingAsync(
            context.Account,
            challenge,
            replaces is not null ? "Authentication.RecoveryTotpReplaced"
                : replacing ? "Authentication.RecoveryTotpEnrolled"
                : "Authentication.TotpEnrolled",
            fresh =>
                fresh.Totp?.Id != replaces
                    ? throw Error("Authentication.FactorAlreadyExists")
                    : Bumped(
                        ChangedCredentials(fresh, context.Policy),
                        bump
                    ) with
                    {
                        Totp = enrolled,
                    },
            cancellationToken,
            keep
        );
        await EmitAsync(
            SecurityEventKind.FactorEnrolled,
            context.Account.Subject,
            StrongAuthenticationMethods.Totp,
            null,
            cancellationToken,
            replacing
        );
        if (replaces is not null)
        {
            await EmitAsync(
                SecurityEventKind.FactorRemoved,
                context.Account.Subject,
                StrongAuthenticationMethods.Totp,
                null,
                cancellationToken,
                true
            );
        }
    }

    public async Task<AuthenticationOptions> BeginPasskeyEnrollmentAsync(
        CancellationToken cancellationToken = default
    )
    {
        ManagementContext context = await ManagementAsync(
            AuthenticationOperation.EnrollFactor,
            cancellationToken
        );
        RequireMethod(context.Policy, StrongAuthenticationMethods.Passkey);
        if (context.Account.Passkeys.Length >= _options.MaximumPasskeys)
        {
            throw Error("Authentication.FactorLimit");
        }
        PasskeyOptions generated = await Verifier()
            .CreateRegistrationAsync(context.Account, cancellationToken);
        AuthenticationChallenge challenge = Challenge(
            context.Actor,
            context.Policy,
            context.Account.Subject,
            AuthenticationPurpose.PasskeyEnrollment,
            StrongAuthenticationMethods.Passkey,
            context.Account.SecurityVersion,
            generated.State,
            _options.EnrollmentLifetime,
            context.Account.CredentialVersion
        ) with
        {
            StepUp = Record(context),
        };
        await store.CreateChallengeAsync(challenge, cancellationToken);
        return new(challenge.Id, generated.PublicKeyJson, challenge.ExpiresAt);
    }

    public async Task CompletePasskeyEnrollmentAsync(
        string challengeId,
        string credentialJson,
        string name,
        CancellationToken cancellationToken = default
    )
    {
        ManagementContext context = await ManagementAsync(
            AuthenticationOperation.EnrollFactor,
            cancellationToken,
            (
                challengeId,
                AuthenticationPurpose.PasskeyEnrollment,
                StrongAuthenticationMethods.Passkey
            )
        );
        AuthenticationChallenge challenge = await BoundChallengeAsync(
            challengeId,
            context.Actor,
            context.Policy,
            AuthenticationPurpose.PasskeyEnrollment,
            StrongAuthenticationMethods.Passkey,
            cancellationToken
        );
        CheckEpoch(challenge, context.Account);
        CheckCarried(challenge, context);
        AuthenticationRules.Text(name, 80);
        CheckJson(credentialJson);
        if (context.Account.Passkeys.Length >= _options.MaximumPasskeys)
        {
            throw Error("Authentication.FactorLimit");
        }
        PasskeyCredential credential;
        try
        {
            credential = await Verifier()
                .VerifyRegistrationAsync(
                    context.Account,
                    challenge.VerifierState,
                    credentialJson,
                    cancellationToken
                );
        }
        catch (StrongAuthenticationException)
        {
            await FailedAsync(challenge, cancellationToken);
            throw;
        }
        // Stamped with the service clock, as TOTP is, so a Recovery-level
        // removal can compare it with the actor's authentication time.
        (AuthenticationAssurance? level, DateTimeOffset? start) = Enrolled(
            context
        );
        PasskeyCredential named = credential with
        {
            Name = name,
            CreatedAt = clock.GetUtcNow(),
            EnrollmentAssurance = level,
            CooldownStartsAt = start,
        };
        await CommitRetryingAsync(
            context.Account,
            challenge,
            Replacing(context)
                ? "Authentication.RecoveryPasskeyEnrolled"
                : "Authentication.PasskeyEnrolled",
            fresh =>
                fresh.Passkeys.Length >= _options.MaximumPasskeys
                    ? throw Error("Authentication.FactorLimit")
                : fresh.Passkeys.Any(key => key.Id == named.Id)
                    ? throw Error("Authentication.FactorAlreadyExists")
                : ChangedCredentials(fresh, context.Policy) with
                {
                    Passkeys = fresh.Passkeys.Add(named),
                },
            cancellationToken
        );
        await EmitAsync(
            SecurityEventKind.FactorEnrolled,
            context.Account.Subject,
            StrongAuthenticationMethods.Passkey,
            null,
            cancellationToken,
            Replacing(context)
        );
    }

    public async Task<AuthenticationOptions> BeginPasskeyLoginAsync(
        AuthenticationSubject? subject = null,
        CancellationToken cancellationToken = default
    )
    {
        AuthenticationActor actor = await ActorAsync(cancellationToken);
        CheckSubject(subject);
        AuthenticationPolicy policy = await PolicyAsync(
            actor,
            subject,
            AuthenticationOperation.Login,
            cancellationToken
        );
        RequireMethod(policy, StrongAuthenticationMethods.Passkey);
        AuthenticationAccount? account = subject is null
            ? null
            : await AccountAsync(subject, cancellationToken);
        PasskeyOptions generated = await Verifier()
            .CreateAssertionAsync(
                _options.Authority,
                account,
                cancellationToken
            );
        AuthenticationChallenge challenge = Challenge(
            actor,
            policy,
            subject,
            AuthenticationPurpose.Login,
            StrongAuthenticationMethods.Passkey,
            account?.SecurityVersion,
            generated.State,
            _options.VerificationLifetime,
            account?.CredentialVersion
        );
        await store.CreateChallengeAsync(challenge, cancellationToken);
        return new(challenge.Id, generated.PublicKeyJson, challenge.ExpiresAt);
    }

    public async Task<AuthenticationTicket> CompletePasskeyLoginAsync(
        string challengeId,
        string credentialJson,
        CancellationToken cancellationToken = default
    ) =>
        (
            await CompletePasskeyAsync(
                challengeId,
                credentialJson,
                AuthenticationPurpose.Login,
                cancellationToken
            )
        )!;

    public Task<AuthenticationOptions> BeginVerificationAsync(
        StrongAuthenticationMethods method,
        AuthenticationPurpose purpose = AuthenticationPurpose.StepUp,
        CancellationToken cancellationToken = default
    ) => BeginVerificationAsync(method, purpose, null, null, cancellationToken);

    public async Task<AuthenticationTicket> CompleteVerificationAsync(
        string challengeId,
        string code,
        AuthenticationPurpose purpose = AuthenticationPurpose.StepUp,
        CancellationToken cancellationToken = default
    ) =>
        (
            await CompleteVerificationAsync(
                challengeId,
                code,
                purpose,
                null,
                null,
                true,
                cancellationToken
            )
        )!;

    public async Task<AuthenticationTicket> CompletePasskeyStepUpAsync(
        string challengeId,
        string credentialJson,
        CancellationToken cancellationToken = default
    )
    {
        using Activity? activity = StartStepUp("passkey");
        try
        {
            return (
                await CompletePasskeyAsync(
                    challengeId,
                    credentialJson,
                    AuthenticationPurpose.StepUp,
                    cancellationToken
                )
            )!;
        }
        catch (Exception error)
            when (AuthenticationActivities.Fail(activity, error))
        {
            throw;
        }
    }

    public async Task<ImmutableArray<string>> RegenerateRecoveryCodesAsync(
        CancellationToken cancellationToken = default
    )
    {
        ManagementContext context = await ManagementAsync(
            AuthenticationOperation.RegenerateRecovery,
            cancellationToken
        );
        RequireMethod(context.Policy, StrongAuthenticationMethods.Recovery);
        if (!HoldsFactor(context.Account))
        {
            throw Error("Authentication.FactorRequired");
        }
        ImmutableArray<string> codes = NewRecoveryCodes();
        // In FreshFactor mode the codes carry the provenance of the proof
        // that issued them; otherwise none, and they count as old.
        (AuthenticationAssurance? level, DateTimeOffset? start) = Enrolled(
            context
        );
        AuthenticationAccount changed = ChangedCredentials(
            context.Account,
            context.Policy
        ) with
        {
            RecoveryHashes = [.. codes.Select(AuthenticationRules.Hash)],
            RecoveryIssuedAt = level is null ? null : clock.GetUtcNow(),
            RecoveryIssueAssurance = level,
            RecoveryCooldownStartsAt = start,
        };
        await CommitAsync(
            changed,
            context.Account.Version,
            context.Account.SecurityVersion,
            null,
            "Authentication.RecoveryRegenerated",
            cancellationToken
        );
        await EmitAsync(
            SecurityEventKind.RecoveryCodesRegenerated,
            context.Account.Subject,
            StrongAuthenticationMethods.Recovery,
            null,
            cancellationToken
        );
        return codes;
    }

    /// <summary>
    /// Gives a factor of the current subject another display name, 1 to 80
    /// characters. A valid session is enough, without a step-up: the name
    /// grants nothing. It moves no version and ends no session; an
    /// impersonation is refused. Only the HTTP route applies
    /// FactorRenameLimit: a host that calls it from its own endpoint limits
    /// it itself.
    /// </summary>
    public async Task RenameFactorAsync(
        string factorId,
        string name,
        CancellationToken cancellationToken = default
    )
    {
        AuthenticationActor actor = await ActorAsync(cancellationToken);
        if (actor.Impersonator is not null)
        {
            throw StrongAuthenticationException.ImpersonationRefused(
                ImpersonationActions.FactorManagement
            );
        }
        AuthenticationSubject subject = RequireSubject(actor);
        await PolicyAsync(
            actor,
            subject,
            AuthenticationOperation.EnrollFactor,
            cancellationToken
        );
        AuthenticationRules.Text(factorId, 2048);
        AuthenticationRules.Text(name, 80);
        AuthenticationAccount account = await AccountAsync(
            subject,
            cancellationToken
        );
        if (Named(account) is null)
        {
            return;
        }
        await CommitRetryingAsync(
            account,
            null,
            "Authentication.FactorRenamed",
            fresh => Named(fresh) ?? fresh,
            cancellationToken
        );

        // The account with the new name, null when it has it already.
        AuthenticationAccount? Named(AuthenticationAccount current)
        {
            if (current.Totp is { } totp && totp.Id == factorId)
            {
                return totp.Name == name
                    ? null
                    : current with
                    {
                        Totp = totp with { Name = name },
                    };
            }
            if (
                current.DeviceKeys.FirstOrDefault(key => key.Id == factorId) is
                { } deviceKey
            )
            {
                return deviceKey.Name == name
                    ? null
                    : current with
                    {
                        DeviceKeys = current.DeviceKeys.Replace(
                            deviceKey,
                            deviceKey with
                            {
                                Name = name,
                            }
                        ),
                    };
            }
            PasskeyCredential key = current.Passkeys.FirstOrDefault(key =>
                key.Id == factorId
            ) ?? throw Error("Authentication.FactorUnavailable");
            return key.Name == name
                ? null
                : current with
                {
                    Passkeys = current.Passkeys.Replace(
                        key,
                        key with
                        {
                            Name = name,
                        }
                    ),
                };
        }
    }

    public Task RemoveFactorAsync(
        string factorId,
        CancellationToken cancellationToken = default
    ) =>
        RemoveFactorAsync(
            factorId,
            static _ => Task.FromResult(true),
            cancellationToken
        );

    /// <summary>
    /// Removes a factor and refuses to take the last way to sign in.
    /// anotherLoginMethod runs only when the removal takes the last passkey,
    /// after every other check and before the commit; false throws
    /// Authentication.LastLoginMethod and removes nothing, as does an
    /// exception of its own. The answer holds for the account as it was read:
    /// a concurrent change of the account is Authentication.Conflict.
    /// </summary>
    public async Task RemoveFactorAsync(
        string factorId,
        Func<CancellationToken, Task<bool>> anotherLoginMethod,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(anotherLoginMethod);
        ManagementContext context = await ManagementAsync(
            AuthenticationOperation.RemoveFactor,
            cancellationToken
        );
        AuthenticationRules.Text(factorId, 2048);
        bool totp = context.Account.Totp?.Id == factorId;
        ImmutableArray<PasskeyCredential> keys =
        [
            .. context.Account.Passkeys.Where(key => key.Id != factorId),
        ];
        ImmutableArray<DeviceKeyCredential> deviceKeys =
        [
            .. context.Account.DeviceKeys.Where(key => key.Id != factorId),
        ];
        bool passkey = keys.Length != context.Account.Passkeys.Length;
        if (
            !totp
            && !passkey
            && deviceKeys.Length == context.Account.DeviceKeys.Length
        )
        {
            throw Error("Authentication.FactorUnavailable");
        }
        // FreshFactor (RFC 0010): the removed factor's level, then the
        // recent factor cooldown of the proving factor or recovery codes.
        if (context.Rule is { FreshFactor: true } rule)
        {
            AuthenticationAssurance level = RemovalLevel(
                context.Account,
                factorId,
                rule
            );
            if (context.Proof is not null)
            {
                await RequireChangeProofAsync(
                    context.Proof,
                    level,
                    context.Actor,
                    context.Account,
                    rule,
                    "remove",
                    false,
                    cancellationToken
                );
            }
            RequireOutsideCooldown(context, factorId, level);
            AccountChangeTelemetry.Checked("remove", "allowed");
        }
        AuthenticationAccount changed = ChangedCredentials(
            context.Account,
            context.Policy
        ) with
        {
            Passkeys = keys,
            DeviceKeys = deviceKeys,
            Totp = totp ? null : context.Account.Totp,
        };
        bool replacing = Replacing(context);
        // A Recovery session removes a factor only once it holds a new one:
        // a factor enrolled since its own authentication must remain.
        if (
            replacing
            && !(
                context.Actor.AuthenticatedAt is { } since
                && (
                    changed.Totp?.CreatedAt >= since
                    || changed.Passkeys.Any(key => key.CreatedAt >= since)
                    || changed.DeviceKeys.Any(key => key.CreatedAt >= since)
                )
            )
        )
        {
            throw Error("Authentication.FactorRequired");
        }
        if (
            context.Policy.RequireEnrolledFactor
            && !await HoldsCountingFactorAsync(changed, cancellationToken)
        )
        {
            throw Error("Authentication.FactorRequired");
        }
        // Here and not in the caller: the commit expects the version of the
        // account that this count was read from.
        if (
            passkey
            && keys.IsEmpty
            && !await anotherLoginMethod(cancellationToken)
        )
        {
            throw Error("Authentication.LastLoginMethod");
        }
        if (!HoldsFactor(changed))
        {
            // The codes go, and their provenance (RFC 0010) with them.
            changed = changed with
            {
                RecoveryHashes = [],
                RecoveryIssuedAt = null,
                RecoveryIssueAssurance = null,
                RecoveryCooldownStartsAt = null,
            };
        }
        (Guid? keep, bool bump) = replacing
            ? EndOthers(context)
            : (null, false);
        await CommitAsync(
            Bumped(changed, bump),
            context.Account.Version,
            context.Account.SecurityVersion,
            null,
            replacing
                ? "Authentication.RecoveryFactorRemoved"
                : "Authentication.FactorRemoved",
            cancellationToken,
            keep
        );
        await EmitAsync(
            SecurityEventKind.FactorRemoved,
            context.Account.Subject,
            totp ? StrongAuthenticationMethods.Totp
                : passkey ? StrongAuthenticationMethods.Passkey
                : StrongAuthenticationMethods.DeviceKey,
            null,
            cancellationToken,
            replacing
        );
    }

    /// <summary>Trusted host operation: resets another subject's factors without an actor session or authority call. Never expose it to anonymous or self-service input.</summary>
    public Task<bool> ResetFactorsAsync(
        AuthenticationSubject subject,
        Guid eventId,
        FactorResetScope scope,
        string actorKey,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(subject);
        CheckSubject(subject);
        if (eventId == Guid.Empty)
        {
            throw new ArgumentException(
                "A stable security-event ID is required.",
                nameof(eventId)
            );
        }
        if (
            scope == FactorResetScope.None
            || (scope & ~FactorResetScope.All) != 0
        )
        {
            throw new ArgumentOutOfRangeException(nameof(scope));
        }
        AuthenticationRules.ActorKey(actorKey);
        return ResetFactorsCoreAsync(
            new(subject, eventId, scope, actorKey, clock.GetUtcNow()),
            cancellationToken
        );
    }

    public Task<VerifiedAuthentication> RedeemAsync(
        string token,
        AuthenticationSubject subject,
        AuthenticationPurpose purpose,
        CancellationToken cancellationToken = default
    ) =>
        Redeemed(
            RedeemCoreAsync(
                token,
                subject,
                purpose,
                null,
                AuthenticationAssurance.None,
                false,
                cancellationToken
            )
        );

    /// <summary>Same as RedeemAsync, with the proof also held to minimum: a proof below its level or older than its age is InvalidProof and stays unconsumed.</summary>
    public Task<VerifiedAuthentication> RedeemAsync(
        string token,
        AuthenticationSubject subject,
        AuthenticationPurpose purpose,
        AssuranceRequirement minimum,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(minimum);
        return Redeemed(
            RedeemCoreAsync(
                token,
                subject,
                purpose,
                minimum,
                AuthenticationAssurance.None,
                false,
                cancellationToken
            )
        );
    }

    /// <summary>Same as RequireCurrentAssuranceAsync(true): accepts the actor's elevation window when the host copied it into the actor.</summary>
    public Task RequireCurrentAssuranceAsync(
        CancellationToken cancellationToken = default
    ) => RequireCurrentAssuranceAsync(true, cancellationToken);

    /// <summary>Checks the actor's session authentication against the step-up policy; when that fails and acceptElevation is true, a current elevation window that meets the same policy passes instead. Otherwise the session check's error is thrown.</summary>
    public Task RequireCurrentAssuranceAsync(
        bool acceptElevation,
        CancellationToken cancellationToken = default
    ) =>
        RequireCurrentAssuranceCoreAsync(
            null,
            acceptElevation,
            null,
            cancellationToken
        );

    /// <summary>Same as RequireCurrentAssuranceAsync(acceptElevation), held to the stricter of the step-up policy and requirement: both levels must be met and the shorter age applies.</summary>
    public Task RequireCurrentAssuranceAsync(
        AssuranceRequirement requirement,
        bool acceptElevation,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(requirement);
        return RequireCurrentAssuranceCoreAsync(
            requirement,
            acceptElevation,
            null,
            cancellationToken
        );
    }

    /// <summary>
    /// The assurance wrapper's check, with the longer step-up age of the
    /// request when the host's access check built one. True when the check
    /// passed only because of it: the same check with the normal age fails.
    /// Never relaxes a floor a StepUp rule raised, an impersonation, factor
    /// management or a proof, and an age the requirement itself declares
    /// stays a ceiling.
    /// </summary>
    internal async Task<bool> RequireCurrentAssuranceAsync(
        AssuranceRequirement requirement,
        bool acceptElevation,
        ZoneStepUpAge? longer,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(requirement);
        return await RequireCurrentAssuranceCoreAsync(
            requirement,
            acceptElevation,
            longer,
            cancellationToken
        );
    }

    /// <summary>The login flow's overload: the account read that mints the proof must still be at epoch, else Authentication.InvalidProof.</summary>
    internal async Task<AuthenticationTicket> CompletePrimaryLoginAsync(
        LoginEpoch? epoch,
        CancellationToken cancellationToken,
        AuthenticationAccount? read = null
    )
    {
        AuthenticationActor actor = await ActorAsync(cancellationToken);
        AuthenticationSubject subject = RequireSubject(actor);
        AuthenticationPolicy policy = await PolicyAsync(
            actor,
            subject,
            AuthenticationOperation.Login,
            cancellationToken
        );
        RequirePrimary(actor, policy);
        RequireMethod(policy, StrongAuthenticationMethods.Primary);
        // read: the account the password check read, in place of a new
        // read. Its epoch check then holds by construction, so a lost commit
        // checks the epoch on the fresh read (InvalidProof, as a fresh read
        // here would answer), and a retry refuses a fresh read whose factors
        // differ: a host commit that adds one without moving a version must
        // not leave a Primary proof for a login that offered no factor.
        CheckSubject(subject);
        bool reused = read is not null && read.Subject == subject;
        AuthenticationAccount account = reused
            ? read!
            : await AccountAsync(subject, cancellationToken);
        CheckLoginEpoch(epoch, account);
        if (
            !AuthenticationRules.Meets(
                actor.Assurance,
                policy.RequiredAssurance
            )
            || actor.Assurance != AuthenticationAssurance.Primary
                && actor.SecurityVersion != account.SecurityVersion
        )
        {
            throw Error("Authentication.StepUpRequired");
        }
        AuthenticationChallenge challenge = Challenge(
            actor,
            policy,
            subject,
            AuthenticationPurpose.Login,
            StrongAuthenticationMethods.Primary,
            account.SecurityVersion,
            "",
            _options.CompletionLifetime,
            account.CredentialVersion
        );
        return await TicketAsync(
            account,
            account.Version,
            actor,
            policy,
            challenge,
            actor.Assurance,
            reused
                ? fresh =>
                    SameFactors(account, fresh)
                        ? fresh
                        : throw Error("Authentication.InvalidProof")
                : static fresh => fresh,
            cancellationToken,
            consumeChallenge: false,
            authenticatedAt: actor.AuthenticatedAt,
            stored: account,
            epoch: reused ? epoch : null
        );
    }

    /// <summary>
    /// The login flow's remembered factor (RFC 0002): a Login proof of
    /// MultiFactor assurance for a subject whose grant the login flow
    /// accepted, with the method of the remembered factor (Totp or Passkey,
    /// still admitted by the policy) and an authentication time
    /// the caller backdated to the older of the primary and the factor. The
    /// account must still be at epoch and at the versions the grant was
    /// issued at. No factor is verified, so nothing on the account changes:
    /// a factor's last use stays as it was.
    /// </summary>
    internal async Task<AuthenticationTicket> CompleteRememberedLoginAsync(
        LoginEpoch epoch,
        RememberedFactorGrant grant,
        DateTimeOffset authenticatedAt,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(grant);
        AuthenticationActor actor = await ActorAsync(cancellationToken);
        AuthenticationSubject subject = RequireSubject(actor);
        if (
            subject != grant.Subject
            || grant.Method
                is not (
                    StrongAuthenticationMethods.Totp
                    or StrongAuthenticationMethods.Passkey
                )
        )
        {
            throw Error("Authentication.InvalidProof");
        }
        AuthenticationPolicy policy = await PolicyAsync(
            actor,
            subject,
            AuthenticationOperation.Login,
            cancellationToken
        );
        RequirePrimary(actor, policy);
        // The host's policy must still admit the factor kind the grant
        // stands for.
        RequireMethod(policy, grant.Method);
        AuthenticationAccount account = await AccountAsync(
            subject,
            cancellationToken
        );
        CheckLoginEpoch(epoch, account);
        if (
            account.SecurityVersion != grant.SecurityVersion
            || account.CredentialVersion != grant.CredentialVersion
        )
        {
            throw Error("Authentication.InvalidProof");
        }
        AuthenticationChallenge challenge = Challenge(
            actor,
            policy,
            subject,
            AuthenticationPurpose.Login,
            grant.Method,
            account.SecurityVersion,
            "",
            _options.CompletionLifetime,
            account.CredentialVersion
        );
        return await TicketAsync(
            account,
            account.Version,
            actor,
            policy,
            challenge,
            AuthenticationAssurance.MultiFactor,
            static fresh => fresh,
            cancellationToken,
            consumeChallenge: false,
            authenticatedAt: authenticatedAt,
            remembered: grant,
            stored: account
        );
    }

    /// <summary>The login flow's second-factor passkey: the asserted account must still be at epoch; without mint no proof is minted (null).</summary>
    internal Task<AuthenticationTicket?> CompletePasskeyLoginAsync(
        string challengeId,
        string credentialJson,
        LoginEpoch epoch,
        AuthenticationPolicy? policyOverride,
        bool mint,
        CancellationToken cancellationToken
    ) =>
        CompletePasskeyAsync(
            challengeId,
            credentialJson,
            AuthenticationPurpose.Login,
            cancellationToken,
            epoch,
            policyOverride,
            mint
        );

    /// <summary>
    /// Discoverable passkey login where blocked may name a policy for the
    /// asserted subject: that policy replaces the authority's, the assertion
    /// is spent and no proof is minted (null).
    /// </summary>
    internal Task<AuthenticationTicket?> CompletePasskeyLoginAsync(
        string challengeId,
        string credentialJson,
        Func<
            AuthenticationSubject,
            CancellationToken,
            Task<AuthenticationPolicy?>
        > blocked,
        CancellationToken cancellationToken
    ) =>
        CompletePasskeyAsync(
            challengeId,
            credentialJson,
            AuthenticationPurpose.Login,
            cancellationToken,
            blocked: blocked
        );

    /// <summary>
    /// The login flow's overload. The account read that stamps the challenge
    /// must still be at epoch, else Authentication.InvalidProof. A policy, when
    /// given, replaces the authority's (a blocked subject's continuation).
    /// </summary>
    internal Task<AuthenticationOptions> BeginVerificationAsync(
        StrongAuthenticationMethods method,
        AuthenticationPurpose purpose,
        LoginEpoch? epoch,
        AuthenticationPolicy? policyOverride,
        CancellationToken cancellationToken
    ) =>
        BeginVerificationAsync(
            method,
            purpose,
            epoch,
            policyOverride,
            false,
            cancellationToken
        );

    // A step-up begun with the accountChange purpose (RFC 0010): its proof
    // is an account change proof.
    internal Task<AuthenticationOptions> BeginAccountChangeAsync(
        StrongAuthenticationMethods method,
        CancellationToken cancellationToken
    ) =>
        BeginVerificationAsync(
            method,
            AuthenticationPurpose.StepUp,
            null,
            null,
            true,
            cancellationToken
        );

    internal async Task<AuthenticationOptions> BeginVerificationAsync(
        StrongAuthenticationMethods method,
        AuthenticationPurpose purpose,
        LoginEpoch? epoch,
        AuthenticationPolicy? policyOverride,
        bool accountChange,
        CancellationToken cancellationToken
    )
    {
        AuthenticationActor actor = await ActorAsync(cancellationToken);
        AuthenticationSubject subject = RequireSubject(actor);
        CheckVerificationPurpose(purpose);
        RefuseImpersonation(actor, purpose);
        if (accountChange)
        {
            await RequireAccountChangePurposeAsync(subject, cancellationToken);
        }
        AuthenticationPolicy policy = await PolicyAsync(
            actor,
            subject,
            Operation(purpose),
            policyOverride,
            cancellationToken
        );
        RequireMethod(policy, method);
        AuthenticationAccount account = await AccountAsync(
            subject,
            cancellationToken
        );
        CheckLoginEpoch(epoch, account);
        RequireVerificationActor(actor, policy, purpose, account);
        string state = "",
            json = "{}";
        switch (method)
        {
            case StrongAuthenticationMethods.Passkey:
                if (account.Passkeys.IsEmpty)
                {
                    throw Error("Authentication.MethodUnavailable");
                }

                PasskeyOptions generated = await Verifier()
                    .CreateAssertionAsync(
                        _options.Authority,
                        account,
                        cancellationToken
                    );
                state = generated.State;
                json = generated.PublicKeyJson;
                break;
            case StrongAuthenticationMethods.Totp:
                if (account.Totp is null)
                {
                    throw Error("Authentication.MethodUnavailable");
                }

                break;
            case StrongAuthenticationMethods.Recovery:
                if (account.RecoveryHashes.IsEmpty)
                {
                    throw Error("Authentication.MethodUnavailable");
                }

                break;
            default:
                throw Error("Authentication.MethodUnavailable");
        }
        AuthenticationChallenge challenge = Challenge(
            actor,
            policy,
            subject,
            purpose,
            method,
            account.SecurityVersion,
            state,
            _options.VerificationLifetime,
            account.CredentialVersion
        ) with
        {
            AccountChange = accountChange,
        };
        await store.CreateChallengeAsync(challenge, cancellationToken);
        return new(challenge.Id, json, challenge.ExpiresAt);
    }

    /// <summary>
    /// The login flow's overload: the account read that verifies the code must
    /// still be at epoch. Without mint the code is spent and the challenge
    /// consumed, but no proof is minted (null).
    /// </summary>
    internal async Task<AuthenticationTicket?> CompleteVerificationAsync(
        string challengeId,
        string code,
        AuthenticationPurpose purpose,
        LoginEpoch? epoch,
        AuthenticationPolicy? policyOverride,
        bool mint,
        CancellationToken cancellationToken
    )
    {
        // The login flow's second factor is traced as part of the login.
        using Activity? activity =
            purpose == AuthenticationPurpose.StepUp
                ? StartStepUp("verify")
                : null;
        try
        {
            return await CompleteVerificationCoreAsync(
                challengeId,
                code,
                purpose,
                epoch,
                policyOverride,
                mint,
                cancellationToken
            );
        }
        catch (Exception error)
            when (AuthenticationActivities.Fail(activity, error))
        {
            throw;
        }
    }

    // The proof an enrollment challenge recorded at its begin, read before
    // the completion consumes it: only for this actor's subject and session
    // binding, the enrollment's purpose and method, while it is current.
    internal async Task<ChallengeStepUp?> RecordedStepUpAsync(
        string challengeId,
        AuthenticationPurpose purpose,
        StrongAuthenticationMethods method,
        CancellationToken token
    )
    {
        if (
            string.IsNullOrWhiteSpace(challengeId)
            || challengeId.Length > 128
            || challengeId.Any(char.IsControl)
        )
        {
            return null;
        }
        AuthenticationActor actor = await ActorAsync(token);
        AuthenticationChallenge? challenge = await store.ReadChallengeAsync(
            challengeId,
            token
        );
        DateTimeOffset now = clock.GetUtcNow();
        return
            challenge?.StepUp is { } recorded
            && challenge.Authority == _options.Authority
            && challenge.SessionBinding == actor.SessionBinding
            && challenge.Subject is not null
            && challenge.Subject == actor.Subject
            && challenge.Purpose == purpose
            && challenge.Method == method
            && challenge.CreatedAt <= now
            && now < challenge.ExpiresAt
            ? recorded
            : null;
    }

    // For the step-up header: the session must be at the account's security
    // version. A proof below the level or the session's own assurance is
    // spent and gives null, so the request goes on as one without a proof:
    // the step-up overlay never applies a proof that would lower the actor.
    internal Task<VerifiedAuthentication?> RedeemStepUpAsync(
        string token,
        AuthenticationSubject subject,
        AssuranceRequirement? minimum,
        AuthenticationAssurance sessionAssurance,
        CancellationToken cancellationToken,
        string? actionChallengeId = null
    ) =>
        RedeemCoreAsync(
            token,
            subject,
            AuthenticationPurpose.StepUp,
            minimum,
            sessionAssurance,
            true,
            cancellationToken,
            actionChallengeId
        );

    private static Activity? StartStepUp(string phase)
    {
        Activity? activity = AuthenticationActivities.Source.StartActivity(
            AuthenticationActivities.StepUp
        );
        activity?.SetTag("tasselli.step_up.phase", phase);
        return activity;
    }

    private async Task<AuthenticationTicket?> CompleteVerificationCoreAsync(
        string challengeId,
        string code,
        AuthenticationPurpose purpose,
        LoginEpoch? epoch,
        AuthenticationPolicy? policyOverride,
        bool mint,
        CancellationToken cancellationToken
    )
    {
        AuthenticationActor actor = await ActorAsync(cancellationToken);
        AuthenticationSubject subject = RequireSubject(actor);
        CheckVerificationPurpose(purpose);
        RefuseImpersonation(actor, purpose);
        AuthenticationPolicy policy = await PolicyAsync(
            actor,
            subject,
            Operation(purpose),
            policyOverride,
            cancellationToken
        );
        AuthenticationAccount current = await AccountAsync(
            subject,
            cancellationToken
        );
        RequireVerificationActor(actor, policy, purpose, current);
        AuthenticationChallenge challenge = await BoundChallengeAsync(
            challengeId,
            actor,
            policy,
            purpose,
            null,
            cancellationToken
        );
        AuthenticationAccount account = await AccountAsync(
            subject,
            cancellationToken
        );
        CheckEpoch(challenge, account);
        CheckLoginEpoch(epoch, account);
        AuthenticationAssurance achieved;
        Func<AuthenticationAccount, AuthenticationAccount> apply;
        // The sign-in takes its own attempts before it gets here.
        StepUpLimit? limit =
            purpose == AuthenticationPurpose.StepUp
                ? (StepUpLimit ?? _actorScope?.StepUpLimit)?.Value
                : null;
        DateTimeOffset acquiredAt = clock.GetUtcNow();
        ActionLimitKey[]? acquired = null;
        switch (challenge.Method)
        {
            case StrongAuthenticationMethods.Totp when account.Totp is { } totp:
                if (limit is not null)
                {
                    acquired = await limit.AcquireAsync(
                        actor,
                        subject,
                        acquiredAt,
                        cancellationToken
                    );
                }
                long? step = Totp.Verify(
                    totp.Secret,
                    code,
                    clock.GetUtcNow(),
                    totp.LastAcceptedStep
                );
                if (step is null)
                {
                    await FailedAsync(challenge, cancellationToken);
                }

                // On a retry the step must still be unused, so one code
                // accepted concurrently leaves exactly one winner.
                long accepted = step!.Value;
                DateTimeOffset usedAt = clock.GetUtcNow();
                apply = fresh =>
                    fresh.Totp is { } current
                    && current.LastAcceptedStep < accepted
                        ? fresh with
                        {
                            Totp = current with
                            {
                                LastAcceptedStep = accepted,
                                LastUsedAt = mint ? usedAt : current.LastUsedAt,
                            },
                        }
                        : throw Error("Authentication.InvalidProof");
                achieved = AuthenticationAssurance.MultiFactor;
                break;
            case StrongAuthenticationMethods.Recovery:
                // A malformed code is a failed attempt, as with TOTP.
                string? hash = NormalizeRecoveryCode(code) is { } normalized
                    ? AuthenticationRules.Hash(normalized)
                    : null;
                string? found = hash is null
                    ? null
                    : account.RecoveryHashes.FirstOrDefault(candidate =>
                        CryptographicOperations.FixedTimeEquals(
                            Convert.FromHexString(candidate),
                            Convert.FromHexString(hash)
                        )
                    );
                if (found is null)
                {
                    await FailedAsync(challenge, cancellationToken);
                }

                apply = fresh =>
                    fresh.RecoveryHashes.Contains(found!)
                        ? fresh with
                        {
                            RecoveryHashes = fresh.RecoveryHashes.Remove(
                                found!
                            ),
                        }
                        : throw Error("Authentication.InvalidProof");
                achieved = AuthenticationAssurance.Recovery;
                break;
            default:
                throw Error("Authentication.MethodUnavailable");
        }
        RequireAssurance(achieved, policy, challenge);
        if (!mint)
        {
            await CommitRetryingAsync(
                account,
                challenge,
                "Authentication.Verified",
                apply,
                cancellationToken,
                stored: account
            );
            return null;
        }
        AuthenticationTicket ticket = await TicketAsync(
            apply(account),
            account.Version,
            actor,
            policy,
            challenge,
            achieved,
            apply,
            cancellationToken,
            factorId: challenge.Method == StrongAuthenticationMethods.Totp
                ? account.Totp?.Id
                : null,
            stored: account
        );
        if (acquired is not null)
        {
            await limit!.ReleaseAsync(acquired, acquiredAt);
        }
        return ticket;
    }

    // A host's own redemption never sees the spent path: its floor is None and
    // a proof below its level is refused before anything is spent.
    private static async Task<VerifiedAuthentication> Redeemed(
        Task<VerifiedAuthentication?> redemption
    ) => await redemption ?? throw Error("Authentication.InvalidProof");

    private async Task<VerifiedAuthentication?> RedeemCoreAsync(
        string token,
        AuthenticationSubject subject,
        AuthenticationPurpose purpose,
        AssuranceRequirement? minimum,
        AuthenticationAssurance floor,
        bool currentActor,
        CancellationToken cancellationToken,
        string? actionChallengeId = null
    )
    {
        CheckVerificationPurpose(purpose);
        AuthenticationRules.Text(token, 128);
        AuthenticationActor actor = await ActorAsync(cancellationToken);
        RefuseImpersonation(actor, purpose);
        AuthenticationPolicy policy = await PolicyAsync(
            actor,
            subject,
            Operation(purpose),
            cancellationToken
        );
        AuthenticationAccount account = await AccountAsync(
            subject,
            cancellationToken
        );
        // A StepUp rule's floor holds the proof too; a subject with no
        // factor to give is held to its age alone, as the only proof it can
        // bring is Primary.
        minimum =
            _actorScope?.Floor is { } raised
            && !await HoldsFactorForAsync(
                account,
                actor.ClientId,
                cancellationToken
            )
                ? AssuranceFold
                    .Fold([
                        (minimum, true),
                        (
                            new AssuranceRequirement(
                                AuthenticationAssurance.Primary,
                                raised.MaximumAge
                            ),
                            true
                        ),
                    ])
                    .Requirement
                : Floored(minimum);
        DateTimeOffset now = clock.GetUtcNow();
        string hash = AuthenticationRules.Hash(token);
        TimeSpan age = MaximumAge(policy, minimum);
        AuthenticationCompletion? completion =
            account.Completions.FirstOrDefault(item =>
                item.TokenHash == hash
                && item.ApplicationId == policy.ApplicationId
                && item.SessionBinding == actor.SessionBinding
                && item.Purpose == purpose
                && item.AuthenticatedAt <= now
                && now - item.AuthenticatedAt <= age
                && item.ExpiresAt > now
                && item.SecurityVersion == account.SecurityVersion
                && item.SessionVersion == account.SessionVersion
            );
        if (
            completion is null
            // An account change proof belongs to an account change route
            // alone (RFC 0010): refused here, still unspent.
            || completion.AccountChange
            || !currentActor && !Meets(completion.Assurance, policy, minimum)
            // The session was authenticated before a security change the
            // proof already carries; redeeming would ride the old session.
            || currentActor && actor.SecurityVersion != account.SecurityVersion
        )
        {
            throw Error("Authentication.InvalidProof");
        }

        // A proof signed for an action belongs to that action's verification
        // alone, and the verification takes a device key proof or an
        // approval only when it is bound to its challenge: refused here,
        // still unspent.
        if (
            completion.ActionChallengeId is { } bound
                ? bound != actionChallengeId
                : actionChallengeId is not null
                    && completion.Method
                        is StrongAuthenticationMethods.DeviceKey
                            or StrongAuthenticationMethods.DeviceKeyApproval
        )
        {
            throw Error("Authentication.InvalidProof");
        }
        RequireMethod(policy, completion.Method);
        // A step-up header proof that passed every other check but is below
        // the level or the session's own assurance is spent and answered as
        // no proof would be: the client learns only what the request needs,
        // never why a proof was refused, and it never reaches the actor.
        bool weak =
            !Meets(completion.Assurance, policy, minimum)
            || !AuthenticationRules.Meets(completion.Assurance, floor);
        await CommitAsync(
            account with
            {
                Completions = account.Completions.Remove(completion),
            },
            account.Version,
            account.SecurityVersion,
            null,
            "Authentication.ProofRedeemed",
            cancellationToken,
            stored: account
        );
        if (weak)
        {
            return null;
        }
        return new(
            subject,
            completion.Assurance,
            completion.AuthenticatedAt,
            completion.SecurityVersion
        )
        {
            Method = completion.Method,
            SessionId = completion.SessionId,
            RecentProviderSession = completion.RecentProviderSession,
        };
    }

    private async Task<bool> RequireCurrentAssuranceCoreAsync(
        AssuranceRequirement? requirement,
        bool acceptElevation,
        ZoneStepUpAge? longer,
        CancellationToken cancellationToken
    )
    {
        // The floor a StepUp rule raised means the decision was not Allow:
        // a requirement the session must then meet in full.
        bool floored = _actorScope?.Floor is not null;
        // The session, the proof and an elevation window alike.
        requirement = Floored(requirement);
        AuthenticationActor actor = await ActorAsync(cancellationToken);
        // Before any comparison: the staff's fresh authentication must not
        // satisfy a gate as the target unless the endpoint opted in.
        if (actor.Impersonator is not null && !actor.ImpersonationAllowed)
        {
            throw StrongAuthenticationException.ImpersonationRefused(
                ImpersonationActions.StepUp
            );
        }
        AuthenticationSubject subject = RequireSubject(actor);
        AuthenticationPolicy policy = await PolicyAsync(
            actor,
            subject,
            AuthenticationOperation.StepUp,
            cancellationToken
        );
        AuthenticationAccount account = await AccountAsync(
            subject,
            cancellationToken
        );
        DateTimeOffset now = clock.GetUtcNow();
        if (floored || actor.Impersonator is not null)
        {
            longer = null;
        }
        string? Failure(ZoneStepUpAge? zone)
        {
            TimeSpan age = MaximumAge(
                policy,
                requirement,
                Ceiling(
                    policy,
                    zone,
                    zone is not null
                        && actor.AuthenticatedAt == zone.SessionAuthenticatedAt
                )
            );
            return
                actor.AuthenticatedAt is not { } at
                || at > now
                || now - at > age
                // A step-up is refused inside an impersonation, and the
                // account is the target's.
                ? actor.Impersonator is null
                    ? TooOld(account, policy, requirement, actor.ClientId)
                    : "Authentication.ReauthenticationRequired"
                : actor.SecurityVersion != account.SecurityVersion
                || !Meets(actor.Assurance, policy, requirement)
                    ? "Authentication.StepUpRequired"
                    : null;
        }
        bool Passes(ZoneStepUpAge? zone) =>
            Failure(zone) is null
            || acceptElevation
                && Elevated(
                    actor,
                    policy,
                    requirement,
                    account,
                    now,
                    Ceiling(
                        policy,
                        zone,
                        zone is not null
                            && actor.Elevation?.AuthenticatedAt
                                == zone.ElevationAuthenticatedAt
                    )
                );
        if (!Passes(longer))
        {
            throw Error(Failure(longer)!);
        }
        return longer is not null && !Passes(null);
    }

    private async Task<AuthenticationTicket?> CompletePasskeyAsync(
        string challengeId,
        string json,
        AuthenticationPurpose purpose,
        CancellationToken token,
        LoginEpoch? epoch = null,
        AuthenticationPolicy? policyOverride = null,
        bool mint = true,
        Func<
            AuthenticationSubject,
            CancellationToken,
            Task<AuthenticationPolicy?>
        >? blocked = null
    )
    {
        AuthenticationActor actor = await ActorAsync(token);
        RefuseImpersonation(actor, purpose);
        AuthenticationChallenge? read = await store.ReadChallengeAsync(
            AuthenticationRules.Text(challengeId, 128),
            token
        );
        AuthenticationPolicy policy = await PolicyAsync(
            actor,
            read?.Subject,
            Operation(purpose),
            policyOverride,
            token
        );
        if (purpose == AuthenticationPurpose.StepUp)
        {
            AuthenticationAccount current = await AccountAsync(
                RequireSubject(actor),
                token
            );
            RequireVerificationActor(actor, policy, purpose, current);
        }
        AuthenticationChallenge challenge = await BoundChallengeAsync(
            challengeId,
            actor,
            policy,
            purpose,
            StrongAuthenticationMethods.Passkey,
            token
        );
        CheckJson(json);
        AuthenticationAccount? expected = challenge.Subject is null
            ? null
            : await AccountAsync(challenge.Subject, token);
        VerifiedPasskey verified;
        try
        {
            verified = await Verifier()
                .VerifyAssertionAsync(
                    _options.Authority,
                    expected,
                    challenge.VerifierState,
                    json,
                    token
                );
        }
        catch (StrongAuthenticationException)
        {
            await FailedAsync(challenge, token);
            throw;
        }
        CheckSubject(verified.Account.Subject);
        if (
            blocked is not null
            && await blocked(verified.Account.Subject, token) is { } held
        )
        {
            // A blocked subject: checked as an active one is, without the
            // authority, and no proof is minted.
            policyOverride = held;
            mint = false;
        }
        policy = await PolicyAsync(
            actor,
            verified.Account.Subject,
            Operation(purpose),
            policyOverride,
            token
        );
        RequireMethod(policy, StrongAuthenticationMethods.Passkey);
        CheckEpoch(challenge, verified.Account);
        CheckLoginEpoch(epoch, verified.Account);
        if (
            challenge.Subject is not null
            && challenge.Subject != verified.Account.Subject
        )
        {
            throw Error("Authentication.InvalidProof");
        }

        AuthenticationAssurance achieved = verified.Credential.IsUserVerified
            ? AuthenticationAssurance.PhishingResistant
            : AuthenticationAssurance.Primary;
        RequireAssurance(achieved, policy, challenge);
        PasskeyCredential asserted = verified.Credential;
        DateTimeOffset usedAt = clock.GetUtcNow();
        // The stored name stays, so a use never undoes a concurrent rename; a
        // blocked subject's check is not a use.
        AuthenticationAccount Used(AuthenticationAccount current) =>
            current with
            {
                Passkeys =
                [
                    .. current.Passkeys.Select(key =>
                        key.Id == asserted.Id
                            ? asserted with
                            {
                                Name = key.Name,
                                LastUsedAt = mint ? usedAt : key.LastUsedAt,
                                EnrollmentAssurance = key.EnrollmentAssurance,
                                CooldownStartsAt = key.CooldownStartsAt,
                            }
                            : key
                    ),
                ],
            };
        // On a retry the stored counter must still be below the asserted one
        // (or both 0), so a cloned authenticator cannot ride a concurrent use.
        AuthenticationAccount Apply(AuthenticationAccount fresh) =>
            fresh.Passkeys.FirstOrDefault(key => key.Id == asserted.Id)
                is { } stored
            && (
                stored.SignCount < asserted.SignCount
                || stored.SignCount == 0 && asserted.SignCount == 0
            )
                ? Used(fresh)
                : throw Error("Authentication.InvalidProof");
        // Never verified.Account: a host's verifier may return another copy.
        // A discoverable login has no read of its own, so its index is
        // synchronized.
        if (!mint)
        {
            await CommitRetryingAsync(
                verified.Account,
                challenge,
                "Authentication.Verified",
                Apply,
                token,
                stored: expected
            );
            return null;
        }
        return await TicketAsync(
            Used(verified.Account),
            verified.Account.Version,
            actor,
            policy,
            challenge,
            achieved,
            Apply,
            token,
            factorId: asserted.Id,
            stored: expected
        );
    }

    // account is the change built on the read at expectedVersion; rebuild
    // makes the same change on a fresh read when the commit loses only to
    // another completion or factor-usage write (RetryReadAsync). stored,
    // when given, is that read itself. epoch, when given, is checked on
    // every fresh read before its versions are compared.
    private async Task<AuthenticationTicket> TicketAsync(
        AuthenticationAccount account,
        long expectedVersion,
        AuthenticationActor actor,
        AuthenticationPolicy policy,
        AuthenticationChallenge challenge,
        AuthenticationAssurance assurance,
        Func<AuthenticationAccount, AuthenticationAccount> rebuild,
        CancellationToken cancellationToken,
        bool consumeChallenge = true,
        DateTimeOffset? authenticatedAt = null,
        bool recentProviderSession = false,
        RememberedFactorGrant? remembered = null,
        string? actionChallengeId = null,
        string? eventCode = null,
        string? factorId = null,
        AuthenticationAccount? stored = null,
        LoginEpoch? epoch = null
    )
    {
        AuthenticationAccount read = account;
        string token = AuthenticationRules.Token();
        AuthenticationChallenge? consumed = consumeChallenge ? challenge : null;
        long started = clock.GetTimestamp();
        for (int attempt = 1; ; attempt++)
        {
            DateTimeOffset now = clock.GetUtcNow();
            DateTimeOffset expiry = now + _options.CompletionLifetime;
            AuthenticationCompletion completion = new(
                AuthenticationRules.Hash(token),
                challenge.Method,
                policy.ApplicationId,
                actor.SessionBinding,
                challenge.Purpose,
                assurance,
                (authenticatedAt ?? now).ToUniversalTime(),
                expiry,
                account.SecurityVersion,
                account.SessionVersion
            )
            {
                SessionId = actor.SessionId,
                RecentProviderSession = recentProviderSession,
                RememberedFactorId = remembered?.Id,
                RememberedFactorZoneId = remembered?.ZoneId,
                RememberedFactorZoneFingerprint = remembered?.ZoneFingerprint,
                RememberedFactorExpiresAt = remembered?.ExpiresAt,
                ActionChallengeId = actionChallengeId,
                AccountChange = challenge.AccountChange,
                FactorId = challenge.AccountChange ? factorId : null,
            };
            ImmutableArray<AuthenticationCompletion> current =
            [
                .. account.Completions.Where(item =>
                    item.ExpiresAt > now
                    && item.SecurityVersion == account.SecurityVersion
                    && item.SessionVersion == account.SessionVersion
                ),
            ];
            if (current.Length >= 20)
            {
                throw Error("Authentication.CompletionLimit");
            }

            if (
                await TryCommitAsync(
                    account with
                    {
                        Completions = current.Add(completion),
                    },
                    expectedVersion,
                    account.SecurityVersion,
                    consumed,
                    eventCode
                        ?? (
                            recentProviderSession
                                ? "Authentication.VerifiedRecentSession"
                                : "Authentication.Verified"
                        ),
                    cancellationToken,
                    stored: stored
                )
            )
            {
                return new(token, account.Subject, assurance, expiry);
            }
            AuthenticationAccount fresh = await RetryReadAsync(
                read,
                expectedVersion,
                consumed,
                attempt,
                started,
                cancellationToken,
                epoch
            );
            account = rebuild(fresh);
            expectedVersion = fresh.Version;
            stored = fresh;
        }
    }

    // A factor enrollment: the same retry rule as a completion, with the
    // change rebuilt (and its checks repeated) on each fresh read. stored,
    // when given, is the store's own read at the version of read.
    private async Task CommitRetryingAsync(
        AuthenticationAccount read,
        AuthenticationChallenge? challenge,
        string eventCode,
        Func<AuthenticationAccount, AuthenticationAccount> rebuild,
        CancellationToken token,
        Guid? keepSession = null,
        Func<ImmutableArray<string>>? followedBy = null,
        AuthenticationAccount? stored = null
    )
    {
        AuthenticationAccount changed = rebuild(read);
        long expectedVersion = read.Version;
        long priorSecurityVersion = read.SecurityVersion;
        long started = clock.GetTimestamp();
        for (int attempt = 1; ; attempt++)
        {
            if (
                await TryCommitAsync(
                    changed,
                    expectedVersion,
                    priorSecurityVersion,
                    challenge,
                    eventCode,
                    token,
                    keepSession,
                    followedBy?.Invoke() ?? [],
                    stored
                )
            )
            {
                return;
            }
            AuthenticationAccount fresh = await RetryReadAsync(
                read,
                expectedVersion,
                challenge,
                attempt,
                started,
                token
            );
            changed = rebuild(fresh);
            expectedVersion = fresh.Version;
            priorSecurityVersion = fresh.SecurityVersion;
            stored = fresh;
        }
    }

    // After a lost commit: the fresh account when only Version, completions
    // or factor usage moved since read. A moved security, session or
    // credential version means the race was with a security write, and an
    // unmoved account means the challenge itself was spent or reclaimed;
    // neither is retried.
    private async Task<AuthenticationAccount> RetryReadAsync(
        AuthenticationAccount read,
        long expectedVersion,
        AuthenticationChallenge? challenge,
        int attempt,
        long started,
        CancellationToken token,
        LoginEpoch? epoch = null
    )
    {
        await BackoffAsync(attempt, started, token);
        AuthenticationAccount? fresh = await store.ReadAsync(
            read.Subject,
            token
        );
        if (fresh is null || fresh.Version == expectedVersion)
        {
            throw Error(
                challenge is null
                    ? "Authentication.Conflict"
                    : "Authentication.InvalidProof"
            );
        }
        CheckLoginEpoch(epoch, fresh);
        if (
            fresh.SecurityVersion != read.SecurityVersion
            || fresh.SessionVersion != read.SessionVersion
            || fresh.CredentialVersion != read.CredentialVersion
        )
        {
            throw Error("Authentication.Conflict");
        }
        return fresh;
    }

    // Before the next try of a write that lost to another: refused past the
    // cap or the time budget.
    private async Task BackoffAsync(
        int attempt,
        long started,
        CancellationToken token
    )
    {
        if (
            attempt >= CommitAttempts
            || clock.GetElapsedTime(started) >= CommitBudget
        )
        {
            throw Error("Authentication.Conflict");
        }
        // Spreads callers that lost together, so they do not collide again.
        // Real time on purpose: the backoff is about other database writers,
        // not about the injected clock.
        await Task.Delay(
            TimeSpan.FromMilliseconds(
                RandomNumberGenerator.GetInt32(1, 25 * Math.Min(attempt, 4))
            ),
            token
        );
    }

    // completing names the enrollment challenge a completion is for: when the
    // actor, with any proof redeemed for this request, falls short, the proof
    // that challenge was begun under stands in for one.
    private async Task<ManagementContext> ManagementAsync(
        AuthenticationOperation operation,
        CancellationToken token,
        (
            string Id,
            AuthenticationPurpose Purpose,
            StrongAuthenticationMethods Method
        )? completing = null
    )
    {
        AuthenticationActor actor = await ActorAsync(token);
        if (actor.Impersonator is not null)
        {
            throw StrongAuthenticationException.ImpersonationRefused(
                ImpersonationActions.FactorManagement
            );
        }
        AuthenticationSubject subject = RequireSubject(actor);
        AuthenticationPolicy policy = await PolicyAsync(
            actor,
            subject,
            operation,
            token
        );
        AuthenticationAccount account = await AccountAsync(subject, token);
        bool bootstrap =
            !HoldsFactor(account) && policy.AllowBootstrapEnrollment;
        AccountChangeRule? rule = await AccountChangeRuleAsync(subject, token);
        // FreshFactor (RFC 0010): the session never counts, only an account
        // change proof does. The bootstrap rule and a Recovery replacement
        // keep the session rule.
        if (
            rule is { FreshFactor: true }
            && !bootstrap
            && !(
                policy.RequiredAssurance == AuthenticationAssurance.Recovery
                && actor.Assurance == AuthenticationAssurance.Recovery
            )
        )
        {
            return await AccountChangeAsync(
                operation,
                actor,
                policy,
                account,
                rule,
                completing,
                token
            );
        }
        // A bootstrap in FreshFactor mode: the account change proof of this
        // request, at Primary or above, stands in for the session's freshness.
        ChallengeStepUp? change =
            rule is { FreshFactor: true } && bootstrap
                ? CurrentProof(actor, account)
                : null;
        if (
            change is not null
            && Fresh(
                actor with
                {
                    AuthenticatedAt = change.AuthenticatedAt,
                },
                rule!.MaximumAge
            )
            && AuthenticationRules.Meets(
                change.Assurance,
                AuthenticationAssurance.Primary
            )
        )
        {
            actor = actor with
            {
                Assurance = AuthenticationRules.Meets(
                    change.Assurance,
                    actor.Assurance
                )
                    ? change.Assurance
                    : actor.Assurance,
                AuthenticatedAt = change.AuthenticatedAt,
            };
        }
        else
        {
            change = null;
        }
        AuthenticationAssurance required =
            bootstrap ? AuthenticationAssurance.Primary
            : policy.RequiredAssurance
                is AuthenticationAssurance.Recovery
                    or AuthenticationAssurance.PhishingResistant
                ? policy.RequiredAssurance
            : AuthenticationAssurance.MultiFactor;
        // A StepUp rule's floor needs a factor to give, so a first enrollment
        // is held to the host policy alone.
        AssuranceRequirement? floor = bootstrap ? null : _actorScope?.Floor;
        ChallengeStepUp? carried =
            completing is { } begun
            && !Manages(actor, policy, account, required, bootstrap, floor)
                ? await CarriedAsync(
                    begun.Id,
                    begun.Purpose,
                    begun.Method,
                    actor,
                    policy,
                    account,
                    token
                )
                : null;
        if (carried is not null)
        {
            actor = actor with
            {
                Assurance = carried.Assurance,
                AuthenticatedAt = carried.AuthenticatedAt,
            };
        }
        if (!Fresh(actor, MaximumAge(policy, floor)))
        {
            // Judged as the endpoint check judges it, over the policy the
            // step-up that would resolve it is held to.
            throw Error(
                TooOld(
                    account,
                    await PolicyAsync(
                        actor,
                        subject,
                        AuthenticationOperation.StepUp,
                        token
                    ),
                    floor,
                    actor.ClientId
                )
            );
        }
        if (!Manages(actor, policy, account, required, bootstrap, floor))
        {
            throw Error("Authentication.StepUpRequired");
        }

        // A begin records the proof the step-up overlay applied, so its
        // completion can accept it.
        ChallengeStepUp? stepUp =
            completing is not null ? carried
            : change is not null ? change
            : _actorScope?.StepUp is { } proof
            && proof.Subject == subject
            && proof.Assurance == actor.Assurance
            && proof.AuthenticatedAt == actor.AuthenticatedAt
            && proof.SecurityVersion == account.SecurityVersion
            && actor.SecurityVersion == account.SecurityVersion
                ? new(
                    proof.Assurance,
                    proof.AuthenticatedAt,
                    account.SecurityVersion,
                    account.SessionVersion
                )
                {
                    Method = proof.Method,
                    SessionId = proof.SessionId,
                }
            : null;
        return new(actor, policy, account, stepUp) { Rule = rule };
    }

    // Factor management in FreshFactor mode for a subject with a factor: the
    // account change proof redeemed for this request or, on an enrollment
    // completion, the one its begin recorded, at MultiFactor or the host's
    // stricter level. A removal checks the removed factor's level after.
    private async Task<ManagementContext> AccountChangeAsync(
        AuthenticationOperation operation,
        AuthenticationActor actor,
        AuthenticationPolicy policy,
        AuthenticationAccount account,
        AccountChangeRule rule,
        (
            string Id,
            AuthenticationPurpose Purpose,
            StrongAuthenticationMethods Method
        )? completing,
        CancellationToken token
    )
    {
        ChallengeStepUp? proof = CurrentProof(actor, account);
        ChallengeStepUp? carried = null;
        if (proof is null && completing is { } begun)
        {
            carried = await CarriedAsync(
                begun.Id,
                begun.Purpose,
                begun.Method,
                actor,
                policy,
                account,
                token
            );
            if (
                carried is { AccountChange: true }
                && actor.SessionId is not null
                && carried.SessionId == actor.SessionId
            )
            {
                proof = carried;
            }
            else
            {
                carried = null;
            }
        }
        await RequireChangeProofAsync(
            proof,
            policy.RequiredAssurance
            == AuthenticationAssurance.PhishingResistant
                ? AuthenticationAssurance.PhishingResistant
                : AuthenticationAssurance.MultiFactor,
            actor,
            account,
            rule,
            operation switch
            {
                AuthenticationOperation.RemoveFactor => "remove",
                AuthenticationOperation.RegenerateRecovery => "recovery_codes",
                _ => "enroll",
            },
            // A removal checks the removed factor's level after; an
            // enrollment counts its pass once, at the completion.
            operation switch
            {
                AuthenticationOperation.RemoveFactor => false,
                AuthenticationOperation.RegenerateRecovery => true,
                _ => completing is not null,
            },
            token
        );
        return new(
            actor,
            policy,
            account,
            completing is not null ? carried : proof
        )
        {
            Rule = rule,
            Proof = proof,
        };
    }

    // Whether actor passes the freshness, assurance and security version
    // checks of factor management, without throwing.
    private bool Manages(
        AuthenticationActor actor,
        AuthenticationPolicy policy,
        AuthenticationAccount account,
        AuthenticationAssurance required,
        bool bootstrap,
        AssuranceRequirement? floor
    )
    {
        DateTimeOffset now = clock.GetUtcNow();
        return actor.AuthenticatedAt is { } at
            && at <= now
            && now - at <= MaximumAge(policy, floor)
            && AuthenticationRules.Meets(actor.Assurance, required)
            && (
                floor is null
                || AuthenticationRules.Meets(actor.Assurance, floor.Level)
            )
            && (bootstrap || actor.SecurityVersion == account.SecurityVersion);
    }

    // At most one enrollment challenge per request records the redeemed
    // proof, so one proof never carries to two completions.
    private ChallengeStepUp? Record(ManagementContext context)
    {
        if (
            context.StepUp is null
            || _actorScope is not { StepUpRecorded: false } scope
        )
        {
            return null;
        }
        scope.StepUpRecorded = true;
        return context.StepUp;
    }

    // The proof an enrollment challenge was begun under, while that challenge
    // is current and the session, subject and versions it was recorded for
    // still hold; otherwise null and the usual checks decide.
    private async Task<ChallengeStepUp?> CarriedAsync(
        string challengeId,
        AuthenticationPurpose purpose,
        StrongAuthenticationMethods method,
        AuthenticationActor actor,
        AuthenticationPolicy policy,
        AuthenticationAccount account,
        CancellationToken token
    )
    {
        if (
            string.IsNullOrWhiteSpace(challengeId)
            || challengeId.Length > 128
            || challengeId.Any(char.IsControl)
        )
        {
            return null;
        }
        AuthenticationChallenge? challenge = await store.ReadChallengeAsync(
            challengeId,
            token
        );
        DateTimeOffset now = clock.GetUtcNow();
        return
            challenge?.StepUp is { } carried
            && challenge.Authority == _options.Authority
            && challenge.ApplicationId == policy.ApplicationId
            && challenge.SessionBinding == actor.SessionBinding
            && challenge.Subject is not null
            && challenge.Subject == actor.Subject
            && challenge.Purpose == purpose
            && challenge.Method == method
            && challenge.CreatedAt <= now
            && now < challenge.ExpiresAt
            && challenge.SecurityVersion == account.SecurityVersion
            && carried.SecurityVersion == account.SecurityVersion
            && actor.SecurityVersion == account.SecurityVersion
            && carried.SessionVersion == account.SessionVersion
            ? carried
            : null;
    }

    // The challenge reserved for the completion must be the one whose proof
    // ManagementAsync accepted.
    private static void CheckCarried(
        AuthenticationChallenge challenge,
        ManagementContext context
    )
    {
        if (context.StepUp is { } carried && challenge.StepUp != carried)
        {
            throw Error("Authentication.InvalidProof");
        }
    }

    // Step-up is forbidden inside impersonation: the session's fixed staff
    // authentication is all it has.
    private static void RefuseImpersonation(
        AuthenticationActor actor,
        AuthenticationPurpose purpose
    )
    {
        if (
            actor.Impersonator is not null
            && purpose == AuthenticationPurpose.StepUp
        )
        {
            throw StrongAuthenticationException.ImpersonationRefused(
                ImpersonationActions.StepUp
            );
        }
    }

    private async Task<AuthenticationActor> ActorAsync(CancellationToken token)
    {
        AuthenticationActor actor = _actorScope?.Actor
            ?? await authority.GetActorAsync(token);
        actor = _actorScope?.Apply(actor) ?? actor;
        AuthenticationRules.Text(actor.SessionBinding, 256);
        CheckSubject(actor.Subject);
        return actor;
    }

    private Task<AuthenticationPolicy> PolicyAsync(
        AuthenticationActor actor,
        AuthenticationSubject? subject,
        AuthenticationOperation operation,
        CancellationToken token
    ) => PolicyAsync(actor, subject, operation, null, token);

    private async Task<AuthenticationPolicy> PolicyAsync(
        AuthenticationActor actor,
        AuthenticationSubject? subject,
        AuthenticationOperation operation,
        AuthenticationPolicy? policyOverride,
        CancellationToken token
    )
    {
        CheckSubject(subject);
        if (
            actor.Subject is not null
            && subject is not null
            && actor.Subject != subject
        )
        {
            throw Error("Authentication.AccessDenied");
        }

        AuthenticationPolicy policy = policyOverride
            ?? await authority.AuthorizeAsync(actor, subject, operation, token);
        AuthenticationRules.Text(policy.ApplicationId, 128);
        if (
            policy.MaximumAuthenticationAge <= TimeSpan.Zero
            || policy.MaximumAuthenticationAge > TimeSpan.FromDays(1)
            || !Enum.IsDefined(policy.RequiredAssurance)
            || !Enum.IsDefined(policy.SessionEffect)
            // Only a password change names the session to keep.
            || policy.SessionEffect == FactorChangeSessionEffect.RevokeOthers
        )
        {
            throw Error("Authentication.InvalidPolicy");
        }

        return policy;
    }

    private async Task<AuthenticationAccount> AccountAsync(
        AuthenticationSubject subject,
        CancellationToken token
    )
    {
        CheckSubject(subject);
        return await store.ReadAsync(subject, token)
            ?? AuthenticationRules.Empty(subject);
    }

    private AuthenticationChallenge Challenge(
        AuthenticationActor actor,
        AuthenticationPolicy policy,
        AuthenticationSubject? subject,
        AuthenticationPurpose purpose,
        StrongAuthenticationMethods method,
        long? securityVersion,
        string state,
        TimeSpan lifetime,
        long? credentialVersion
    )
    {
        DateTimeOffset now = clock.GetUtcNow();
        return new(
            AuthenticationRules.Token(),
            _options.Authority,
            subject,
            policy.ApplicationId,
            actor.SessionBinding,
            purpose,
            method,
            policy.RequiredAssurance,
            securityVersion,
            state,
            now,
            now + lifetime,
            0,
            0
        )
        {
            CredentialVersion = credentialVersion,
        };
    }

    private async Task<AuthenticationChallenge> BoundChallengeAsync(
        string id,
        AuthenticationActor actor,
        AuthenticationPolicy policy,
        AuthenticationPurpose purpose,
        StrongAuthenticationMethods? method,
        CancellationToken token
    )
    {
        AuthenticationChallenge? challenge = await store.ReadChallengeAsync(
            AuthenticationRules.Text(id, 128),
            token
        );
        DateTimeOffset now = clock.GetUtcNow();
        if (
            challenge is null
            || challenge.Authority != _options.Authority
            || challenge.ApplicationId != policy.ApplicationId
            || challenge.SessionBinding != actor.SessionBinding
            || challenge.Purpose != purpose
            || method is not null && challenge.Method != method
            || challenge.CreatedAt > now
            || challenge.ExpiresAt <= now
            || challenge.Attempts >= _options.MaximumAttempts
            || actor.Subject is not null && challenge.Subject != actor.Subject
        )
        {
            throw Error("Authentication.InvalidProof");
        }

        RequireMethod(policy, challenge.Method);
        return await store.TryReserveAttemptAsync(
            challenge,
            now,
            _options.MaximumAttempts,
            token
        ) ?? throw Error("Authentication.InvalidProof");
    }

    private async Task CommitAsync(
        AuthenticationAccount account,
        long expectedVersion,
        long priorSecurityVersion,
        AuthenticationChallenge? challenge,
        string eventCode,
        CancellationToken token,
        Guid? keepSession = null,
        AuthenticationAccount? stored = null
    )
    {
        if (
            !await TryCommitAsync(
                account,
                expectedVersion,
                priorSecurityVersion,
                challenge,
                eventCode,
                token,
                keepSession,
                stored: stored
            )
        )
        {
            throw Error("Authentication.Conflict");
        }
    }

    // Every factor commit runs here, so every caller is covered. A commit
    // at expectedVersion replaced the account read at that version, so
    // priorSecurityVersion is the stored value it moved from. stored, when
    // given, is that read, so the EF store can tell its credential index
    // rows still match.
    private async Task<bool> TryCommitAsync(
        AuthenticationAccount account,
        long expectedVersion,
        long priorSecurityVersion,
        AuthenticationChallenge? challenge,
        string eventCode,
        CancellationToken token,
        Guid? keepSession = null,
        ImmutableArray<string> followedBy = default,
        AuthenticationAccount? stored = null
    )
    {
        AuthenticationCommit commit = new(
            account,
            expectedVersion,
            challenge,
            clock.GetUtcNow(),
            _options.MaximumAttempts,
            eventCode
        )
        {
            KeepSessionId = keepSession,
            FollowedBy = followedBy.IsDefault ? [] : followedBy,
        };
        bool committed =
            stored is not null
            && stored.Version == expectedVersion
            && store is IAccountCommitStore commits
                ? await commits.TryCommitAsync(
                    commit,
                    SameCredentials(stored, account),
                    token
                )
                : await store.TryCommitAsync(commit, token);
        if (
            committed
            && (
                account.SecurityVersion != priorSecurityVersion
                || keepSession is not null
            )
        )
        {
            // A moved security version ends every session; otherwise the
            // store revoked the others and kept the actor's session.
            await SessionEndPublisher.PublishAsync(
                _sessionEnds,
                new SessionEnd(
                    account.Subject,
                    null,
                    account.SecurityVersion != priorSecurityVersion
                        ? null
                        : keepSession,
                    clock.GetUtcNow(),
                    SessionEndReasons.Factors
                )
            );
        }
        return committed;
    }

    private async Task FailedAsync(
        AuthenticationChallenge challenge,
        CancellationToken token
    )
    {
        await store.RegisterFailureAsync(
            challenge,
            clock.GetUtcNow(),
            _options.MaximumAttempts,
            token
        );
        throw Error("Authentication.InvalidProof");
    }

    private void RequireMethod(
        AuthenticationPolicy policy,
        StrongAuthenticationMethods method
    )
    {
        if (
            method
                is not (
                    StrongAuthenticationMethods.Passkey
                    or StrongAuthenticationMethods.Totp
                    or StrongAuthenticationMethods.Recovery
                    or StrongAuthenticationMethods.Primary
                    or StrongAuthenticationMethods.DeviceKey
                    or StrongAuthenticationMethods.DeviceKeyApproval
                )
            || (_options.Methods & policy.Methods & method) != method
        )
        {
            throw Error("Authentication.MethodUnavailable");
        }
    }

    // The requirement with the floor a StepUp access rule raised for this
    // request folded in: the stricter level and the shorter age.
    private AssuranceRequirement? Floored(AssuranceRequirement? requirement) =>
        _actorScope?.Floor is { } floor
            ? AssuranceFold
                .Fold([(requirement, true), (floor, true)])
                .Requirement
            : requirement;

    // The ceiling of a zone for an authentication it was built for, only over
    // a policy that allows the configured StepUpMaximumAge or more: a host
    // authority that asks for a shorter age keeps it.
    private static TimeSpan? Ceiling(
        AuthenticationPolicy policy,
        ZoneStepUpAge? zone,
        bool named
    ) =>
        zone is not null
        && named
        && policy.MaximumAuthenticationAge >= zone.StepUpMaximumAge
            ? zone.MaximumAge
            : null;

    // The age the policy allows, or the longer ceiling of a zone when there is
    // one; a requirement's own age is never exceeded.
    private static TimeSpan MaximumAge(
        AuthenticationPolicy policy,
        AssuranceRequirement? requirement,
        TimeSpan? ceiling = null
    )
    {
        TimeSpan limit =
            ceiling is { } longer && longer > policy.MaximumAuthenticationAge
                ? longer
                : policy.MaximumAuthenticationAge;
        return requirement is null || requirement.MaximumAge >= limit
            ? limit
            : requirement.MaximumAge;
    }

    private static bool Meets(
        AuthenticationAssurance actual,
        AuthenticationPolicy policy,
        AssuranceRequirement? requirement
    ) =>
        AuthenticationRules.Meets(actual, policy.RequiredAssurance)
        && (
            requirement is null
            || AuthenticationRules.Meets(actual, requirement.Level)
        );

    private bool Elevated(
        AuthenticationActor actor,
        AuthenticationPolicy policy,
        AssuranceRequirement? requirement,
        AuthenticationAccount account,
        DateTimeOffset now,
        TimeSpan? ceiling = null
    ) =>
        actor.Elevation is { } elevation
        && elevation.Method
            is StrongAuthenticationMethods.Passkey
                or StrongAuthenticationMethods.Totp
                or StrongAuthenticationMethods.Primary
                or StrongAuthenticationMethods.DeviceKey
                or StrongAuthenticationMethods.DeviceKeyApproval
        && (_options.Methods & policy.Methods & elevation.Method)
            == elevation.Method
        && elevation.Assurance
            is not (
                AuthenticationAssurance.None
                or AuthenticationAssurance.Recovery
            )
        && Meets(elevation.Assurance, policy, requirement)
        && elevation.AuthenticatedAt <= now
        && now < elevation.ExpiresAt
        && now - elevation.AuthenticatedAt
            <= MaximumAge(policy, requirement, ceiling)
        && elevation.SecurityVersion == account.SecurityVersion
        && actor.SecurityVersion == account.SecurityVersion
        && elevation.SessionVersion == account.SessionVersion
        && elevation.CredentialVersion == account.CredentialVersion;

    private void RequireFresh(
        AuthenticationActor actor,
        AuthenticationPolicy policy
    ) => RequireFresh(actor, policy.MaximumAuthenticationAge);

    private void RequireFresh(AuthenticationActor actor, TimeSpan maximumAge)
    {
        if (!Fresh(actor, maximumAge))
        {
            throw Error("Authentication.ReauthenticationRequired");
        }
    }

    private bool Fresh(AuthenticationActor actor, TimeSpan maximumAge)
    {
        DateTimeOffset now = clock.GetUtcNow();
        return actor.AuthenticatedAt is { } at
            && at <= now
            && now - at <= maximumAge;
    }

    // The code for an authentication too old for a check. A step-up from
    // this session resolves it only with a TOTP or passkey the account holds
    // and both the service and the step-up policy accept: StepUpRequired. So
    // does an approval on a browser, but only where MultiFactor is asked.
    // Otherwise only a Primary proof (a password or provider
    // reauthentication) or a new login does: ReauthenticationRequired.
    private string TooOld(
        AuthenticationAccount account,
        AuthenticationPolicy stepUp,
        AssuranceRequirement? requirement,
        string? clientId
    )
    {
        StrongAuthenticationMethods held =
            (account.Totp is null ? default : StrongAuthenticationMethods.Totp)
            | (
                account.Passkeys.IsEmpty
                    ? default
                    : StrongAuthenticationMethods.Passkey
            )
            | (
                ListedKeyOn(account, clientId)
                    ? StrongAuthenticationMethods.DeviceKey
                    : default
            )
            | (
                clientId is null
                && HoldsListedKey(account)
                && Meets(
                    AuthenticationAssurance.MultiFactor,
                    stepUp,
                    requirement
                )
                && !Meets(AuthenticationAssurance.Primary, stepUp, requirement)
                    ? StrongAuthenticationMethods.DeviceKeyApproval
                    : default
            );
        return
            stepUp.AllowStepUpFromExistingSession
            && (_options.Methods & stepUp.Methods & held) != 0
            ? "Authentication.StepUpRequired"
            : "Authentication.ReauthenticationRequired";
    }

    private void RequirePrimary(
        AuthenticationActor actor,
        AuthenticationPolicy policy
    )
    {
        RequireFresh(actor, policy);
        if (
            !AuthenticationRules.Meets(
                actor.Assurance,
                AuthenticationAssurance.Primary
            )
        )
        {
            throw Error("Authentication.PrimaryRequired");
        }
    }

    private void CheckSubject(AuthenticationSubject? subject)
    {
        if (
            subject is not null
            && (
                subject.Authority != _options.Authority
                || subject.UserId == Guid.Empty
            )
        )
        {
            throw Error("Authentication.AccessDenied");
        }
    }

    private static AuthenticationSubject RequireSubject(
        AuthenticationActor actor
    ) => actor.Subject ?? throw Error("Authentication.AccessDenied");

    // The Key URI label is "issuer:account", so a ':' in the account would
    // move the split; such a name falls back like any other invalid one.
    private static string TotpAccount(
        AccountDisplayNames? names,
        AuthenticationSubject subject
    ) =>
        AccountDisplayText.Clean(names?.Name) is { } name
        && !name.Contains(':', StringComparison.Ordinal)
            ? name
            : AuthenticationRules.UserId(subject.UserId);

    private IPasskeyVerifier Verifier() =>
        passkeys
        ?? throw new InvalidOperationException(
            "A passkey verifier is required."
        );

    private static AuthenticationAccount ChangedCredentials(
        AuthenticationAccount account,
        AuthenticationPolicy policy
    ) =>
        account with
        {
            CredentialVersion = checked(account.CredentialVersion + 1),
            SecurityVersion =
                policy.SessionEffect == FactorChangeSessionEffect.RevokeAll
                    ? checked(account.SecurityVersion + 1)
                    : account.SecurityVersion,
            Completions = [],
        };

    private static void CheckEpoch(
        AuthenticationChallenge challenge,
        AuthenticationAccount account
    )
    {
        if (
            challenge.SecurityVersion is { } expected
                && expected != account.SecurityVersion
            || challenge.Subject is not null
                && (challenge.CredentialVersion ?? 0)
                    != account.CredentialVersion
        )
        {
            throw Error("Authentication.InvalidProof");
        }
    }

    // The challenge stores no session version, so the login flow compares
    // all three account versions on every read that stamps, verifies or
    // mints; the account Version CAS at commit covers the rest.
    private static void CheckLoginEpoch(
        LoginEpoch? epoch,
        AuthenticationAccount account
    )
    {
        if (
            epoch is not null
            && (
                epoch.SecurityVersion != account.SecurityVersion
                || epoch.SessionVersion != account.SessionVersion
                || epoch.CredentialVersion != account.CredentialVersion
            )
        )
        {
            throw Error("Authentication.InvalidProof");
        }
    }

    private static void RequireAssurance(
        AuthenticationAssurance actual,
        AuthenticationPolicy policy,
        AuthenticationChallenge challenge
    )
    {
        if (
            !AuthenticationRules.Meets(actual, policy.RequiredAssurance)
            || !AuthenticationRules.Meets(actual, challenge.RequiredAssurance)
        )
        {
            throw Error("Authentication.AssuranceInsufficient");
        }
    }

    private static AuthenticationOperation Operation(
        AuthenticationPurpose purpose
    ) =>
        purpose == AuthenticationPurpose.Login
            ? AuthenticationOperation.Login
            : AuthenticationOperation.StepUp;

    private static void CheckVerificationPurpose(AuthenticationPurpose purpose)
    {
        if (
            purpose
            is not (AuthenticationPurpose.Login or AuthenticationPurpose.StepUp)
        )
        {
            throw Error("Authentication.InvalidInput");
        }
    }

    private static void CheckJson(string json)
    {
        if (string.IsNullOrWhiteSpace(json) || json.Length > 65536)
        {
            throw Error("Authentication.InvalidInput");
        }
    }

    private static string? NormalizeRecoveryCode(string value)
    {
        if (value is null || value.Length > 128)
        {
            return null;
        }
        string normalized = value
            .Replace("-", "", StringComparison.Ordinal)
            .Replace(" ", "", StringComparison.Ordinal)
            .ToUpperInvariant();
        return normalized.Length == 32 && normalized.All(Uri.IsHexDigit)
            ? normalized
            : null;
    }

    private async Task<bool> ResetFactorsCoreAsync(
        AuthenticationFactorReset reset,
        CancellationToken cancellationToken
    )
    {
        bool applied = await store.ResetFactorsAsync(reset, cancellationToken);
        if (applied)
        {
            // The store moved the security version: every session ends.
            await SessionEndPublisher.PublishAsync(
                _sessionEnds,
                new SessionEnd(
                    reset.Subject,
                    null,
                    null,
                    clock.GetUtcNow(),
                    SessionEndReasons.Factors
                )
            );
            await EmitAsync(
                SecurityEventKind.FactorsReset,
                reset.Subject,
                StrongAuthenticationMethods.None,
                reset.ActorKey,
                cancellationToken
            );
        }
        return applied;
    }

    private Task EmitAsync(
        SecurityEventKind kind,
        AuthenticationSubject subject,
        StrongAuthenticationMethods method,
        string? actorKey,
        CancellationToken cancellationToken,
        bool recoveryReplacement = false
    ) =>
        SecurityEventEmitter.EmitAsync(
            _observers,
            new(kind, subject, clock.GetUtcNow())
            {
                ActorKey = actorKey,
                Method = method,
                RecoveryReplacement = recoveryReplacement,
            },
            cancellationToken
        );

    // A Recovery actor under a Recovery requirement replaces a lost factor:
    // its audit rows and events say so, and a removal needs a new factor.
    private static bool Replacing(ManagementContext context) =>
        context.Policy.RequiredAssurance == AuthenticationAssurance.Recovery
        && context.Actor.Assurance == AuthenticationAssurance.Recovery;

    // A completed Recovery-level replacement ends every other session, in
    // the commit: the store revokes them and keeps the actor's session, or
    // the security version moves and every session ends. RevokeAll already
    // moves it.
    private (Guid? Keep, bool Bump) EndOthers(ManagementContext context) =>
        context.Policy.SessionEffect == FactorChangeSessionEffect.RevokeAll
            ? (null, false)
        : store.SupportsRevokeOthers && context.Actor.SessionId is { } id
            ? (id, false)
        : (null, true);

    // The second factors a login offer was judged by.
    private static bool SameFactors(
        AuthenticationAccount read,
        AuthenticationAccount fresh
    ) => read.Totp?.Id == fresh.Totp?.Id && SameCredentials(read, fresh);

    // The ids the credential index rows stand for.
    private static bool SameCredentials(
        AuthenticationAccount stored,
        AuthenticationAccount changed
    ) =>
        Ids(stored.Passkeys, passkey => passkey.Id)
            .SetEquals(Ids(changed.Passkeys, passkey => passkey.Id))
        && Ids(stored.DeviceKeys, key => key.Id)
            .SetEquals(Ids(changed.DeviceKeys, key => key.Id));

    private static HashSet<string> Ids<T>(
        ImmutableArray<T> items,
        Func<T, string> id
    ) =>
        items.IsDefaultOrEmpty
            ? []
            : new(items.Select(id), StringComparer.Ordinal);

    private static AuthenticationAccount Bumped(
        AuthenticationAccount account,
        bool bump
    ) =>
        bump
            ? account with
            {
                SecurityVersion = checked(account.SecurityVersion + 1),
            }
            : account;

    private static StrongAuthenticationException Error(string code) =>
        new(code);

    // StepUp: on a begin, the redeemed proof to record on the challenge; on
    // a completion, the recorded proof used in place of a new one.
    private sealed record ManagementContext(
        AuthenticationActor Actor,
        AuthenticationPolicy Policy,
        AuthenticationAccount Account,
        ChallengeStepUp? StepUp
    )
    {
        // The subject's account change rule; null keeps the session rule.
        public AccountChangeRule? Rule { get; init; }

        // The account change proof that authorized a FreshFactor change of a
        // subject with a factor; null otherwise.
        public ChallengeStepUp? Proof { get; init; }
    }

    // Replaces: the TOTP a Recovery-level swap replaces at completion.
    private sealed record TotpSetup(string Name, string Secret)
    {
        public string? Replaces { get; init; }
    }
}
