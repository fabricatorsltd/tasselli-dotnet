using System.Collections.Immutable;
using System.Diagnostics.Metrics;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security;
using Tasselli.Application.Security.ActionLimits;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication.Access;
using Tasselli.Kernel.Common;

namespace Tasselli.Authentication;

/// <summary>
/// Password verification, reauthentication, set and import. Every admitted
/// attempt runs exactly one hash verification, against the stored hash or a
/// dummy, and unknown logins, missing passwords and wrong passwords answer the
/// same. They take the same time only while the stored hash has the dummy's
/// parameters; see PasswordCredentialOptions.DummyHash.
/// </summary>
public sealed class PasswordCredentialService : IPasswordCredentialImporter
{
    internal const string AccountLimitKey = "password.login.account";

    private const string NetworkLimitKey = "password.network";

    private const string AnonymousNetwork = "anonymous";
    private const string InvalidLoginPartition = "invalid-login";

    // The Authentication package has no logging dependency; operators read
    // these through the "Tasselli.Authentication" meter.
    private static readonly Meter Telemetry = new("Tasselli.Authentication");

    private static readonly Counter<long> ReleaseFailures =
        Telemetry.CreateCounter<long>(
            "tasselli.password_login.release_failures",
            description: "Logins, verified or refused by a full gate, whose attempts could not be given back."
        );

    private static readonly Counter<long> AccountLimited =
        Telemetry.CreateCounter<long>(
            "tasselli.password_login.account_limited",
            description: "Password logins answered as a wrong password because the account they resolve to reached its limit."
        );

    private static readonly Counter<long> RecheckFailures =
        Telemetry.CreateCounter<long>(
            "tasselli.password_login.recheck_failures",
            description: "Verified logins whose password policy re-check failed; the login completed and the marker was left unchanged."
        );

    private static readonly Counter<long> ComplianceUnsupported =
        Telemetry.CreateCounter<long>(
            "tasselli.password_login.compliance_unsupported",
            description: "Verified logins under RequireChangeAtLogin whose password store cannot record the compliance marker."
        );

    // Read for unknown logins, so both paths do the same store reads.
    private static readonly Guid AbsentUserId = TasselliUserIds.New();

    private readonly PasswordVerifier _verifier;
    private readonly IPasswordCredentialStore _passwords;
    private readonly IAuthenticationAttemptLimiter _limiter;
    private readonly IAuthenticationAccountResolver? _resolver;
    private readonly IStrongAuthenticationStore _accounts;
    private readonly IStrongAuthenticationAuthority _authority;
    private readonly StrongAuthenticationOptions _strong;
    private readonly PasswordCredentialOptions _options;
    private readonly AuthenticationActorScope _actorScope;
    private readonly TimeProvider _clock;
    private readonly StrongAuthenticationService _proofs;
    private readonly PasswordPolicyChecker _policy;
    private readonly AuthenticationPolicyEvaluator? _identity;
    private readonly ISecurityEventObserver[] _observers;
    private readonly ISessionEndChannel[] _sessionEnds = [];

    // The decoy hooks this instance received.
    internal DecoyGate Decoys { get; }

    // The Login point (RFC 0002): null in a host without access policy.
    internal LoginAccess? Access { get; init; }

    // The native clients a device key counts on (DeviceKeySupport).
    internal ImmutableArray<string> DeviceKeyClients { get; init; } = [];

    // The account change rule of the password change (RFC 0010) and the
    // device keys it counts as factors; null keeps the session rule.
    internal AccountChangeSupport? AccountChanges
    {
        get => _proofs.AccountChanges;
        init => _proofs.AccountChanges = value;
    }

    internal DeviceKeySupport? ProofDeviceKeys
    {
        get => _proofs.DeviceKeys;
        init => _proofs.DeviceKeys = value;
    }

    internal PasswordCredentialService(
        PasswordVerifier verifier,
        IPasswordCredentialStore passwords,
        IAuthenticationAttemptLimiter limiter,
        IAuthenticationAccountResolver? resolver,
        IStrongAuthenticationStore accounts,
        IStrongAuthenticationAuthority authority,
        IOptions<StrongAuthenticationOptions> strong,
        IOptions<PasswordCredentialOptions> options,
        AuthenticationActorScope actorScope,
        TimeProvider clock,
        PasswordPolicyChecker policy,
        AuthenticationPolicyEvaluator? identity = null,
        IEnumerable<ISecurityEventObserver>? observers = null
    )
        : this(
            verifier,
            passwords,
            limiter,
            resolver,
            accounts,
            authority,
            strong,
            options,
            actorScope,
            clock,
            policy,
            identity,
            observers,
            null,
            null
        ) { }

    internal PasswordCredentialService(
        PasswordVerifier verifier,
        IPasswordCredentialStore passwords,
        IAuthenticationAttemptLimiter limiter,
        IAuthenticationAccountResolver? resolver,
        IStrongAuthenticationStore accounts,
        IStrongAuthenticationAuthority authority,
        IOptions<StrongAuthenticationOptions> strong,
        IOptions<PasswordCredentialOptions> options,
        AuthenticationActorScope actorScope,
        TimeProvider clock,
        PasswordPolicyChecker policy,
        AuthenticationPolicyEvaluator? identity,
        IEnumerable<ISecurityEventObserver>? observers,
        IDecoyCatalog? decoys,
        IEnumerable<IAuthenticationAttemptObserver>? attempts,
        IEnumerable<ISessionEndChannel> sessionEnds
    )
        : this(
            verifier,
            passwords,
            limiter,
            resolver,
            accounts,
            authority,
            strong,
            options,
            actorScope,
            clock,
            policy,
            identity,
            observers,
            decoys,
            attempts
        )
    {
        _sessionEnds = [.. sessionEnds];
    }

    internal PasswordCredentialService(
        PasswordVerifier verifier,
        IPasswordCredentialStore passwords,
        IAuthenticationAttemptLimiter limiter,
        IAuthenticationAccountResolver? resolver,
        IStrongAuthenticationStore accounts,
        IStrongAuthenticationAuthority authority,
        IOptions<StrongAuthenticationOptions> strong,
        IOptions<PasswordCredentialOptions> options,
        AuthenticationActorScope actorScope,
        TimeProvider clock,
        PasswordPolicyChecker policy,
        AuthenticationPolicyEvaluator? identity,
        IEnumerable<ISecurityEventObserver>? observers,
        IDecoyCatalog? decoys,
        IEnumerable<IAuthenticationAttemptObserver>? attempts
    )
    {
        Decoys = DecoyGate.Create(decoys, attempts);
        _verifier = verifier;
        _passwords = passwords;
        _limiter = limiter;
        _resolver = resolver is null
            ? null
            : AccountResolverCheck.Require(resolver);
        _accounts = accounts;
        _authority = authority;
        _options = options.Value.IsValid()
            ? options.Value
            : throw new OptionsValidationException(
                nameof(PasswordCredentialOptions),
                typeof(PasswordCredentialOptions),
                ["Invalid password configuration."]
            );
        _actorScope = actorScope;
        _clock = clock;
        // Proofs come from the public flows, run as the verified actor.
        _proofs = new(accounts, authority, strong, clock, actorScope);
        _strong = strong.Value;
        _policy = policy;
        _identity = identity;
        _observers = [.. observers ?? []];
    }

    /// <summary>
    /// Checks a login and password. Succeeded carries a Login proof for
    /// InteractiveSessionService; SecondFactorRequired carries no proof. Until
    /// the password is correct an anonymous caller sees only Failed or
    /// Throttled, and the limit keys never depend on whether the login exists.
    /// A correct password gives back its login-name attempt; the pair and
    /// network attempts stay counted. A correct password for an account that
    /// IAuthenticationAccountResolver.ResolveLoginAsync reports as blocked
    /// answers Blocked, with no proof; when the subject has a second factor
    /// the caller reveals it only after that factor succeeded.
    /// </summary>
    public Task<PasswordLoginResult> VerifyLoginAsync(
        PasswordLoginRequest request,
        CancellationToken cancellationToken = default
    ) => VerifyLoginAsync(request, true, cancellationToken);

    /// <summary>
    /// Self-service change for the current session subject: verifies
    /// currentPassword under the reauthentication limits, checks the policy
    /// (failing closed), then writes a Set conditioned on the credential
    /// version read before the verification. With revokeOtherSessions and a
    /// store that declares SupportsRevokeOthers, the subject's other sessions
    /// are revoked in the same transaction; currentSessionId stays. Returns
    /// whether other sessions were revoked. Authentication.InvalidCredentials
    /// for a wrong or missing current password, Authentication.PasswordPolicy,
    /// Authentication.AttemptsExceeded, Authentication.Conflict when the
    /// password changed meanwhile.
    /// </summary>
    public async Task<bool> ChangePasswordAsync(
        string currentPassword,
        string newPassword,
        string? networkPartition,
        Guid currentSessionId,
        bool revokeOtherSessions = true,
        CancellationToken cancellationToken = default
    )
    {
        if (
            string.IsNullOrEmpty(currentPassword)
            || currentPassword.Length
                > PasswordCredentialOptions.VerifyMaximumLength
            || newPassword is null
            || currentSessionId == Guid.Empty
        )
        {
            throw Error("Authentication.InvalidInput");
        }
        DateTimeOffset now = _clock.GetUtcNow();
        AuthenticationActor actor = _actorScope.Actor
            ?? await _authority.GetActorAsync(cancellationToken);
        if (actor.Impersonator is not null)
        {
            throw StrongAuthenticationException.ImpersonationRefused(
                ImpersonationActions.Password
            );
        }
        AuthenticationSubject subject = actor.Subject
            ?? throw Error("Authentication.AccessDenied");
        CheckSubject(subject);
        if (actor.Assurance == AuthenticationAssurance.None)
        {
            throw Error("Authentication.AccessDenied");
        }
        // FreshFactor (RFC 0010): before an attempt is spent or the current
        // password is read.
        await _proofs.RequirePasswordChangeAsync(actor, cancellationToken);
        string? network = Network(networkPartition);
        List<ActionLimitKey> keys =
        [
            .. _options.ReauthSubjectLimits.Select(limit =>
                Key(
                    "password.reauth",
                    AuthenticationRules.SubjectKey(subject),
                    limit
                )
            ),
        ];
        if (network is not null)
        {
            keys.Add(
                Key(
                    NetworkLimitKey,
                    AuthenticationRules.Hash(network),
                    _options.NetworkLimit
                )
            );
        }
        Result admitted = await _limiter.TryAcquireAsync(
            keys,
            now,
            cancellationToken
        );
        if (admitted.IsFailure)
        {
            throw new StrongAuthenticationException(
                "Authentication.AttemptsExceeded"
            )
            {
                RetryAfterSeconds = RetryAfter(admitted.Error),
            };
        }

        // Read before the hash, so a change during the flow loses the write.
        AuthenticationAccount account = await _accounts.ReadAsync(
            subject,
            cancellationToken
        ) ?? AuthenticationRules.Empty(subject);
        PasswordCredential? credential = await _passwords.ReadAsync(
            subject,
            cancellationToken
        );
        PasswordVerification verified = await _verifier.VerifyAsync(
            currentPassword,
            credential?.Hash,
            cancellationToken
        ) ?? throw await BusyAsync(keys, now);
        if (verified == PasswordVerification.Failed || credential is null)
        {
            await _passwords.RecordRejectionAsync(
                _strong.Authority,
                subject,
                now,
                cancellationToken
            );
            throw Error("Authentication.InvalidCredentials");
        }
        await _policy.RequireAsync(subject, newPassword, cancellationToken);
        string hash = await _verifier.HashAsync(newPassword, cancellationToken)
            ?? throw await BusyAsync(keys, now);
        // RevokeOthers only reaches a store that declared it, so a store
        // that switches on SessionEffect never misreads it.
        bool revokeOthers =
            revokeOtherSessions && _passwords.SupportsRevokeOthers;
        PasswordWriteReport report = await _passwords.WriteReportingAsync(
            new(subject, PasswordWriteKind.Set, hash, _clock.GetUtcNow())
            {
                ExpectedCredentialVersion = account.CredentialVersion,
                SessionEffect = revokeOthers
                    ? FactorChangeSessionEffect.RevokeOthers
                    : FactorChangeSessionEffect.Preserve,
                KeepSessionId = revokeOthers ? currentSessionId : null,
                SelfService = true,
            },
            cancellationToken
        );
        if (report.Status != PasswordWriteStatus.Written)
        {
            throw Error("Authentication.Conflict");
        }
        await SessionEndPublisher.PublishPasswordAsync(
            _sessionEnds,
            subject,
            revokeOthers
                ? FactorChangeSessionEffect.RevokeOthers
                : FactorChangeSessionEffect.Preserve,
            currentSessionId,
            report.EndedImpersonations,
            _clock.GetUtcNow()
        );
        await EmitAsync(
            SecurityEventKind.PasswordChanged,
            subject,
            null,
            cancellationToken
        );
        await EmitEndedAsync(report, cancellationToken);
        return revokeOthers;
    }

    /// <summary>
    /// Reauthenticates the current session subject with its password and
    /// returns a Primary StepUp proof. No password, a wrong password and an
    /// unreadable hash all answer Authentication.InvalidCredentials.
    /// </summary>
    public Task<AuthenticationTicket> ReauthenticateAsync(
        string password,
        string? networkPartition,
        CancellationToken cancellationToken = default
    ) =>
        ReauthenticateAsync(
            password,
            networkPartition,
            false,
            cancellationToken
        );

    /// <summary>
    /// Trusted set by the host: checks the subject's password policy
    /// (PasswordPolicyChecker), bumps the credential version, clears
    /// outstanding proofs and, with RevokeAll, ends every session.
    /// </summary>
    public async Task SetPasswordAsync(
        AuthenticationSubject subject,
        string newPassword,
        string actorKey,
        FactorChangeSessionEffect sessionEffect =
            FactorChangeSessionEffect.RevokeAll,
        CancellationToken cancellationToken = default
    )
    {
        CheckSubject(subject);
        AuthenticationRules.ActorKey(actorKey);
        if (
            !Enum.IsDefined(sessionEffect)
            || sessionEffect == FactorChangeSessionEffect.RevokeOthers
        )
        {
            throw new ArgumentOutOfRangeException(nameof(sessionEffect));
        }
        await _policy.RequireAsync(subject, newPassword, cancellationToken);
        string hash = await _verifier.HashAsync(newPassword, cancellationToken)
            ?? throw new StrongAuthenticationException(
                "Authentication.AttemptsExceeded"
            )
            {
                RetryAfterSeconds = 1,
            };
        PasswordWriteReport report = await _passwords.WriteReportingAsync(
            new(subject, PasswordWriteKind.Set, hash, _clock.GetUtcNow())
            {
                SessionEffect = sessionEffect,
                ActorKey = actorKey,
            },
            cancellationToken
        );
        if (report.Status != PasswordWriteStatus.Written)
        {
            throw Error("Authentication.Conflict");
        }
        await SessionEndPublisher.PublishPasswordAsync(
            _sessionEnds,
            subject,
            sessionEffect,
            null,
            report.EndedImpersonations,
            _clock.GetUtcNow()
        );
        await EmitAsync(
            SecurityEventKind.PasswordSet,
            subject,
            actorKey,
            cancellationToken
        );
        await EmitEndedAsync(report, cancellationToken);
    }

    public async Task<bool> HasPasswordAsync(
        AuthenticationSubject subject,
        CancellationToken cancellationToken = default
    )
    {
        CheckSubject(subject);
        return _passwords is IPasswordPresence presence
            ? await presence.HasPasswordAsync(subject, cancellationToken)
            : await _passwords.ReadAsync(subject, cancellationToken)
                is not null;
    }

    /// <summary>
    /// Imports a hash this hasher can verify, as stored. IfAbsent into an empty
    /// slot changes no version; a Replace that changes the hash acts as a set
    /// with replaceEffect. Reruns are idempotent.
    /// </summary>
    public async Task<PasswordImportStatus> ImportAsync(
        AuthenticationSubject subject,
        string storedHash,
        string actorKey,
        PasswordImportMode mode = PasswordImportMode.IfAbsent,
        FactorChangeSessionEffect replaceEffect =
            FactorChangeSessionEffect.RevokeAll,
        CancellationToken cancellationToken = default
    )
    {
        AuthenticationRules.ActorKey(actorKey);
        CheckSubject(subject);
        if (!Enum.IsDefined(mode))
        {
            throw new ArgumentOutOfRangeException(nameof(mode));
        }
        if (
            !Enum.IsDefined(replaceEffect)
            || replaceEffect == FactorChangeSessionEffect.RevokeOthers
        )
        {
            throw new ArgumentOutOfRangeException(nameof(replaceEffect));
        }
        if (
            string.IsNullOrEmpty(storedHash)
            || !_verifier.Hasher.IsSupportedHash(storedHash)
        )
        {
            return PasswordImportStatus.UnsupportedHash;
        }
        PasswordWriteReport report = await _passwords.WriteReportingAsync(
            new(
                subject,
                PasswordWriteKind.Import,
                storedHash,
                _clock.GetUtcNow()
            )
            {
                OnlyIfAbsent = mode == PasswordImportMode.IfAbsent,
                SessionEffect = replaceEffect,
                ActorKey = actorKey,
            },
            cancellationToken
        );
        // Only a Replace that wrote acts as a set; an import into an empty
        // slot changes no version.
        await SessionEndPublisher.PublishPasswordAsync(
            _sessionEnds,
            subject,
            report.Status == PasswordWriteStatus.Written
            && mode == PasswordImportMode.Replace
                ? replaceEffect
                : FactorChangeSessionEffect.Preserve,
            null,
            report.EndedImpersonations,
            _clock.GetUtcNow()
        );
        if (
            report.Status == PasswordWriteStatus.Written
            && mode == PasswordImportMode.Replace
        )
        {
            await EmitAsync(
                SecurityEventKind.PasswordImportedReplace,
                subject,
                actorKey,
                cancellationToken
            );
        }
        await EmitEndedAsync(report, cancellationToken);
        return report.Status switch
        {
            PasswordWriteStatus.Written => PasswordImportStatus.Imported,
            PasswordWriteStatus.Unchanged => PasswordImportStatus.Unchanged,
            PasswordWriteStatus.Present => PasswordImportStatus.Skipped,
            _ => throw Error("Authentication.Conflict"),
        };
    }

    // accountChange mints a Primary account change proof (RFC 0010).
    internal async Task<AuthenticationTicket> ReauthenticateAsync(
        string password,
        string? networkPartition,
        bool accountChange,
        CancellationToken cancellationToken
    )
    {
        if (
            string.IsNullOrEmpty(password)
            || password.Length > PasswordCredentialOptions.VerifyMaximumLength
        )
        {
            throw Error("Authentication.InvalidInput");
        }
        DateTimeOffset now = _clock.GetUtcNow();
        AuthenticationActor actor = _actorScope.Actor
            ?? await _authority.GetActorAsync(cancellationToken);
        if (actor.Impersonator is not null)
        {
            throw StrongAuthenticationException.ImpersonationRefused(
                ImpersonationActions.Password
            );
        }
        AuthenticationSubject subject = actor.Subject
            ?? throw Error("Authentication.AccessDenied");
        if (actor.Assurance == AuthenticationAssurance.Recovery)
        {
            throw Error("Authentication.MethodUnavailable");
        }
        if (
            !AuthenticationRules.Meets(
                actor.Assurance,
                AuthenticationAssurance.Primary
            )
        )
        {
            throw Error("Authentication.PrimaryRequired");
        }
        await RequireReauthenticationAsync(actor, subject, cancellationToken);
        string? network = Network(networkPartition);
        List<ActionLimitKey> keys =
        [
            .. _options.ReauthSubjectLimits.Select(limit =>
                Key(
                    "password.reauth",
                    AuthenticationRules.SubjectKey(subject),
                    limit
                )
            ),
        ];
        if (network is not null)
        {
            keys.Add(
                Key(
                    NetworkLimitKey,
                    AuthenticationRules.Hash(network),
                    _options.NetworkLimit
                )
            );
        }
        Result admitted = await _limiter.TryAcquireAsync(
            keys,
            now,
            cancellationToken
        );
        if (admitted.IsFailure)
        {
            throw new StrongAuthenticationException(
                "Authentication.AttemptsExceeded"
            )
            {
                RetryAfterSeconds = RetryAfter(admitted.Error),
            };
        }

        // Captured before the hash is read, so a change during the flow
        // fails the proof instead of riding on it.
        AuthenticationAccount account = await _accounts.ReadAsync(
            subject,
            cancellationToken
        ) ?? AuthenticationRules.Empty(subject);
        PasswordCredential? credential = await _passwords.ReadAsync(
            subject,
            cancellationToken
        );
        PasswordVerification verified = await _verifier.VerifyAsync(
            password,
            credential?.Hash,
            cancellationToken
        ) ?? throw await BusyAsync(keys, now);
        if (verified == PasswordVerification.Failed || credential is null)
        {
            await _passwords.RecordRejectionAsync(
                _strong.Authority,
                subject,
                now,
                cancellationToken
            );
            throw Error("Authentication.InvalidCredentials");
        }
        await RehashAsync(
            credential,
            password,
            verified,
            now,
            cancellationToken
        );
        return await _actorScope.RunAsAsync(
            actor with
            {
                Assurance = AuthenticationAssurance.Primary,
                AuthenticatedAt = now,
            },
            () =>
                _proofs.CompletePrimaryStepUpAsync(
                    account.CredentialVersion,
                    account.SessionVersion,
                    false,
                    accountChange,
                    cancellationToken
                )
        );
    }

    /// <summary>
    /// VerifyLoginAsync for the Tasselli login flow. Without mint a
    /// Succeeded result carries no proof (the flow mints one when it finishes
    /// the continuation). Every result past the password check carries the
    /// LoginEpoch read before the hash.
    /// </summary>
    internal Task<PasswordLoginResult> VerifyLoginAsync(
        PasswordLoginRequest request,
        bool mint,
        CancellationToken cancellationToken
    ) => VerifyLoginAsync(request, mint, null, cancellationToken);

    /// <summary>VerifyLoginAsync without mint for the login endpoint: read receives the account read before the hash when the result carries a subject, for LoginFlowService.StartAsync, and the release of the name windows still running. Dispose it before the response.</summary>
    internal Task<PasswordLoginResult> VerifyLoginAsync(
        PasswordLoginRequest request,
        LoginRead read,
        CancellationToken cancellationToken
    ) => VerifyLoginAsync(request, false, read, cancellationToken);

    internal async Task<PasswordLoginResult> VerifyLoginAsync(
        PasswordLoginRequest request,
        bool mint,
        LoginRead? read,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(request.Client);
        IAuthenticationAccountResolver resolver = _resolver
            ?? throw new InvalidOperationException(
                "Password login requires an IAuthenticationAccountResolver."
            );
        // A host setting, checked before any account-dependent work.
        if (
            _identity is { } identity
            && (identity.Options.LoginMethods & LoginMethods.Password) == 0
        )
        {
            throw Error("Authentication.MethodUnavailable");
        }
        DateTimeOffset now = _clock.GetUtcNow();
        string? login = Login(request.Login);
        string? network = Network(request.NetworkPartition);
        string loginPartition = login is null
            ? InvalidLoginPartition
            : AuthenticationRules.Hash(login.ToUpperInvariant());
        // Acquired with the others so concurrent attempts admit exactly the
        // limit, and given back when the password verifies, so only failed
        // verifications spend the name budget.
        ActionLimitKey[] nameKeys =
        [
            .. _options.LoginNameLimits.Select(limit =>
                Key("password.login.name", loginPartition, limit)
            ),
        ];
        List<ActionLimitKey> keys = [.. nameKeys];
        if (network is not null)
        {
            keys.Add(
                Key(
                    "password.login.pair",
                    AuthenticationRules.Hash(loginPartition + "\0" + network),
                    _options.LoginPairLimit
                )
            );
            keys.Add(
                Key(
                    NetworkLimitKey,
                    AuthenticationRules.Hash(network),
                    _options.NetworkLimit
                )
            );
        }
        Result admitted = await _limiter.TryAcquireAsync(
            keys,
            now,
            cancellationToken
        );
        if (admitted.IsFailure)
        {
            return Throttled(RetryAfter(admitted.Error));
        }

        // Blocked accounts take the same reads and the same Verify against
        // their real hash; the resolution is judged only after a correct one.
        AccountResolution? resolution = login is null
            ? null
            : await resolver.ResolveLoginAsync(login, cancellationToken);
        AuthenticationSubject? subject = resolution?.Subject;
        AuthenticationSubject target = subject ?? Absent();
        // The account's attempts, whichever of its logins was typed, at the
        // instant of the name attempts. A login nobody has takes its own, so
        // both cost the same calls. Past the limit the attempt goes on as a
        // wrong password: a retry time only an account can answer would say
        // that the login has one.
        string accountPartition = subject is null
            ? AbsentAccount(loginPartition)
            : AuthenticationRules.SubjectKey(subject);
        ActionLimitKey[] accountKeys =
        [
            .. _options.LoginNameLimits.Select(limit =>
                Key(AccountLimitKey, accountPartition, limit)
            ),
        ];
        bool accountAdmitted = (
            await _limiter.TryAcquireAsync(accountKeys, now, cancellationToken)
        ).IsSuccess;
        if (!accountAdmitted)
        {
            AccountLimited.Add(1);
        }
        AuthenticationAccount? account = await _accounts.ReadAsync(
            target,
            cancellationToken
        );
        // The policy judges the login by this account. A login nobody has
        // hands over an empty one, so both cost the same reads.
        _identity?.Opened(account ?? AuthenticationRules.Empty(target));
        PasswordCredential? credential = await _passwords.ReadAsync(
            target,
            cancellationToken
        );
        string password = request.Password ?? "";
        PasswordVerification? verified = await _verifier.VerifyAsync(
            password,
            subject is null ? null : credential?.Hash,
            cancellationToken
        );
        if (verified is null)
        {
            // No hash ran, so nothing was learned about the password. The
            // network attempt stays spent: it limits who fills the gate.
            await ReleaseNamesAsync(
                [.. keys.Where(key => key.Name != NetworkLimitKey)],
                now
            );
            if (accountAdmitted)
            {
                await ReleaseNamesAsync(accountKeys, now);
            }
            return Throttled(1);
        }
        // The password was hashed either way; only a decoy's report still
        // tells a right one.
        PasswordVerification outcome = accountAdmitted
            ? verified.Value
            : PasswordVerification.Failed;
        // An in-memory lookup taken for every account. Under option A a
        // correct decoy password takes the wrong-password branch below
        // exactly: same rejection row, same answer, no release, rehash or
        // recheck.
        bool decoy = subject is null
            ? Decoys.TryMatchLogin(login, out Guid decoyEntry)
            : Decoys.TryMatchSubject(subject, out decoyEntry);
        // Judged for every attempt, whatever the verification result, with
        // the factors the Deny response rule reads, and for the absent
        // subject when the login resolves to none: a wrong password and an
        // unknown login do the reads a Deny does. Only a correct
        // verification acts on it, so nothing a wrong password answers
        // depends on the policy; a decoy is acted on as any subject, so its
        // answer (503 included) is the ordinary one.
        LoginAccessResult? judgement = Access is not null
            ? await Access.JudgeAsync(
                target,
                LoginMethods.Password,
                cancellationToken
            )
            : null;
        bool judged = judgement is not null && subject is not null;
        // An unreadable policy is 503 for a correct password before the
        // factors matter.
        bool hasFactor =
            judgement is { Decision.Unavailable: false }
            && await Access!.HasFactorAsync(
                account ?? AuthenticationRules.Empty(target),
                request.Client.Profile == SessionProfile.Native
                    ? request.Client.ClientId
                    : null,
                cancellationToken
            );
        LoginAccessResult? access =
            judged
            && outcome != PasswordVerification.Failed
            && credential is not null
            && account is not null
                ? await Access!.EvaluateAsync(
                    subject!,
                    LoginMethods.Password,
                    cancellationToken
                )
                : null;
        if (
            outcome == PasswordVerification.Failed
            || subject is null
            || credential is null
            || account is null
            || decoy
        )
        {
            if (decoy)
            {
                bool rejected =
                    verified == PasswordVerification.Failed
                    || credential is null
                    || account is null
                    || subject is null;
                Decoys.Report(
                    new(
                        AuthenticationAttemptMethod.Password,
                        rejected
                            ? AuthenticationAttemptOutcome.Rejected
                            : AuthenticationAttemptOutcome.ProofVerified,
                        now
                    )
                    {
                        Subject = subject,
                        Decoy = true,
                        DecoyEntryId = decoyEntry,
                        NetworkPartition = network,
                    }
                );
            }
            await _passwords.RecordRejectionAsync(
                _strong.Authority,
                subject,
                now,
                cancellationToken
            );
            return new(PasswordLoginStatus.Failed);
        }

        if (access is { Decision.Outcome: AccessOutcome.Deny } && !hasFactor)
        {
            // The synthetic failure of the Deny response rule: a Deny for a
            // subject without a factor is a wrong password. The name windows
            // are not given back, nothing is rehashed, rechecked or asked of
            // the authority, and no rejection row is written: the
            // AccessEvaluated row the evaluation wrote records the reason.
            return new(PasswordLoginStatus.Failed);
        }

        // Every result from here on carries the subject and this epoch.
        read?.Account = account;
        Task release = ReleaseNamesAsync([.. nameKeys, .. accountKeys], now);
        if (
            read is not null
            && _limiter is IParallelRelease { ReleasesInParallel: true }
        )
        {
            // Runs beside the rest of the login, which writes none of these
            // rows; the caller waits for it before the response.
            read.Release = release;
        }
        else
        {
            await release;
        }
        var epoch = new LoginEpoch(
            account.SecurityVersion,
            account.SessionVersion,
            account.CredentialVersion
        );
        if (Blocked(resolution!))
        {
            await _passwords.RecordLoginBlockedAsync(
                _strong.Authority,
                subject,
                now,
                cancellationToken
            );
            // The authority is not asked: product facts may deny a blocked
            // subject. A factor is judged as LoginRequiredAssurance does.
            return new(PasswordLoginStatus.Blocked)
            {
                Subject = subject,
                VerifiedAt = now,
                SecurityVersion = account.SecurityVersion,
                Epoch = epoch,
                BlockedReason = resolution!.Reason,
                HasSecondFactor =
                    account.Totp is not null
                    || account.Passkeys.Length > 0
                    || DeviceKeySupport.HasKeyOn(
                        account,
                        request.Client.Profile == SessionProfile.Native
                            ? request.Client.ClientId
                            : null,
                        DeviceKeyClients
                    )
                    || request.Client.Profile == SessionProfile.Browser
                        && _identity is { } policies
                        && await policies.HoldsApprovalAsync(
                            subject,
                            null,
                            cancellationToken
                        ),
            };
        }
        await RehashAsync(
            credential,
            password,
            outcome,
            now,
            cancellationToken
        );
        // The only point where the plaintext of an existing credential is
        // at hand. Conditioned on the account credential version read before
        // the hash, which the rehash above does not move.
        await RecheckAsync(
            subject,
            password,
            account.CredentialVersion,
            now,
            cancellationToken
        );
        var actor = new AuthenticationActor(
            subject,
            request.Client.Binding,
            now,
            AuthenticationAssurance.Primary,
            account.SecurityVersion
        )
        {
            ClientId =
                request.Client.Profile == SessionProfile.Native
                    ? request.Client.ClientId
                    : null,
        };
        AuthenticationPolicy policy = await _authority.AuthorizeAsync(
            actor,
            subject,
            AuthenticationOperation.Login,
            cancellationToken
        );
        if (
            !AuthenticationRules.Meets(
                AuthenticationAssurance.Primary,
                policy.RequiredAssurance
            )
        )
        {
            return new(PasswordLoginStatus.SecondFactorRequired)
            {
                Subject = subject,
                VerifiedAt = now,
                SecurityVersion = account.SecurityVersion,
                Epoch = epoch,
            };
        }
        AuthenticationTicket? proof = mint
            ? await _actorScope.RunAsAsync(actor, () =>
                _proofs.CompletePrimaryLoginAsync(cancellationToken)
            )
            : null;
        return new(PasswordLoginStatus.Succeeded)
        {
            Proof = proof,
            Subject = subject,
            VerifiedAt = now,
            SecurityVersion = account.SecurityVersion,
            Epoch = epoch,
        };
    }

    // Trimmed input for the resolver; null when empty, over 256 characters or
    // carrying control characters, which then share one placeholder key.
    internal static string? Login(string? value)
    {
        string? login = value?.Trim();
        return
            string.IsNullOrEmpty(login)
            || login.Length > 256
            || login.Any(char.IsControl)
            ? null
            : login;
    }

    internal static string? Network(string? value) =>
        string.IsNullOrEmpty(value) || value == AnonymousNetwork ? null : value;

    internal static ActionLimitKey Key(
        string name,
        string partition,
        AttemptLimit limit
    ) => new(name, partition, limit.Window, limit.Max);

    // The account partition of a login that resolves to no account.
    internal static string AbsentAccount(string loginPartition) =>
        AuthenticationRules.Hash("absent:" + loginPartition);

    internal static int RetryAfter(Error error) =>
        error is RetryAfterError retry ? retry.RetryAfterSeconds : 1;

    // A malformed resolution is a host bug, reported only after a correct
    // primary so it never shows on the anonymous paths.
    // subject, when given, is the one the resolver was asked about; an
    // answer naming another is a resolver fault, never an active account.
    internal static bool Blocked(
        AccountResolution resolution,
        AuthenticationSubject? subject = null
    )
    {
        if (
            subject is not null && resolution.Subject != subject
            || !Enum.IsDefined(resolution.Status)
            || resolution.Status == AccountResolutionStatus.Blocked
                && resolution.Reason is { } reason
                && (
                    reason.Length is < 1 or > 64
                    || !reason.All(c =>
                        char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '-'
                    )
                )
        )
        {
            throw new InvalidOperationException(
                "The account resolver returned an invalid resolution."
            );
        }
        return resolution.Status == AccountResolutionStatus.Blocked;
    }

    // Password reauthentication raises a session only to Primary, so it is
    // offered only while step-up needs no more. The gate never reads the
    // password row: no password and a wrong one answer alike.
    private async Task RequireReauthenticationAsync(
        AuthenticationActor actor,
        AuthenticationSubject subject,
        CancellationToken cancellationToken
    )
    {
        if (_identity is not { } identity)
        {
            AuthenticationPolicy policy = await _authority.AuthorizeAsync(
                actor,
                subject,
                AuthenticationOperation.StepUp,
                cancellationToken
            );
            if (
                policy.RequiredAssurance != AuthenticationAssurance.Primary
                || (
                    _strong.Methods
                    & policy.Methods
                    & StrongAuthenticationMethods.Primary
                ) == 0
            )
            {
                throw Error("Authentication.MethodUnavailable");
            }
            return;
        }
        if (
            (
                identity.Options.ReauthenticationMethods
                & ReauthenticationMethods.Password
            ) == 0
        )
        {
            throw Error("Authentication.MethodUnavailable");
        }
        AuthenticationRequirements requirements =
            await identity.RequirementsAsync(
                subject,
                false,
                actor.Assurance,
                actor.ClientId,
                cancellationToken
            ) ?? throw AuthenticationPolicyEvaluator.Denied();
        if (
            requirements.StepUpAssurance != AuthenticationAssurance.Primary
            || (
                requirements.StepUpMethods & StrongAuthenticationMethods.Primary
            ) == 0
        )
        {
            throw Error("Authentication.MethodUnavailable");
        }
    }

    // Fails open: a provider, candidate check or store failure leaves the
    // marker as it was and the login completes; only cancellation of the
    // request itself propagates.
    private async Task RecheckAsync(
        AuthenticationSubject subject,
        string password,
        long credentialVersion,
        DateTimeOffset now,
        CancellationToken cancellationToken
    )
    {
        bool compliant;
        try
        {
            PasswordPolicy policy = await _policy.PolicyAsync(
                subject,
                cancellationToken
            );
            if (
                policy.Enforcement
                != PasswordPolicyEnforcement.RequireChangeAtLogin
            )
            {
                return;
            }
            compliant =
                await _policy.CheckAsync(subject, password, cancellationToken)
                == PasswordPolicyResult.Accepted;
        }
        catch (Exception error)
            when (error is not OperationCanceledException
                || !cancellationToken.IsCancellationRequested
            )
        {
            RecheckFailures.Add(1);
            return;
        }
        try
        {
            await _passwords.MarkComplianceAsync(
                subject,
                credentialVersion,
                compliant,
                now,
                cancellationToken
            );
        }
        catch (NotSupportedException)
        {
            ComplianceUnsupported.Add(1);
        }
        catch (Exception error)
            when (error is not OperationCanceledException
                || !cancellationToken.IsCancellationRequested
            )
        {
            RecheckFailures.Add(1);
        }
    }

    // Every verification is busy: the person tries again with the same attempts.
    // That of the network stays spent, since it limits who fills the gate.
    private async Task<StrongAuthenticationException> BusyAsync(
        List<ActionLimitKey> keys,
        DateTimeOffset acquiredAt
    )
    {
        await ReleaseNamesAsync(
            [.. keys.Where(key => key.Name != NetworkLimitKey)],
            acquiredAt
        );
        return new("Authentication.AttemptsExceeded") { RetryAfterSeconds = 1 };
    }

    private async Task ReleaseNamesAsync(
        ActionLimitKey[] keys,
        DateTimeOffset acquiredAt
    )
    {
        try
        {
            // Best effort and not cancellable: the login keeps its outcome,
            // and a failed release only leaves the attempt counted.
            await _limiter.ReleaseAsync(
                keys,
                acquiredAt,
                CancellationToken.None
            );
        }
        catch (Exception)
        {
            ReleaseFailures.Add(1);
        }
    }

    private async Task RehashAsync(
        PasswordCredential credential,
        string password,
        PasswordVerification verified,
        DateTimeOffset now,
        CancellationToken cancellationToken
    )
    {
        if (verified != PasswordVerification.SuccessRehashNeeded)
        {
            return;
        }
        string? hash = await _verifier.HashAsync(password, cancellationToken);
        if (hash is null)
        {
            return;
        }
        // A conflict means the password changed meanwhile; the newer write wins.
        await _passwords.WriteAsync(
            new(credential.Subject, PasswordWriteKind.Rehash, hash, now)
            {
                ExpectedPasswordVersion = credential.Version,
                ExpectedHash = credential.Hash,
            },
            cancellationToken
        );
    }

    private AuthenticationSubject Absent() =>
        new(_strong.Authority, AbsentUserId);

    private void CheckSubject(AuthenticationSubject subject)
    {
        ArgumentNullException.ThrowIfNull(subject);
        if (subject.Authority != _strong.Authority)
        {
            throw Error("Authentication.AccessDenied");
        }
        AuthenticationRules.SubjectKey(subject);
    }

    private static PasswordLoginResult Throttled(int seconds) =>
        new(PasswordLoginStatus.Throttled) { RetryAfterSeconds = seconds };

    private Task EmitAsync(
        SecurityEventKind kind,
        AuthenticationSubject subject,
        string? actorKey,
        CancellationToken cancellationToken
    ) =>
        SecurityEventEmitter.EmitAsync(
            _observers,
            new(kind, subject, _clock.GetUtcNow()) { ActorKey = actorKey },
            cancellationToken
        );

    private Task EmitEndedAsync(
        PasswordWriteReport report,
        CancellationToken cancellationToken
    ) =>
        SecurityEventEmitter.EmitEndedAsync(
            _observers,
            report.EndedImpersonations,
            _clock.GetUtcNow(),
            cancellationToken
        );

    private static StrongAuthenticationException Error(string code) =>
        new(code);
}
