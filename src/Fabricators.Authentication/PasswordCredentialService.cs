using System.Diagnostics.Metrics;
using Fabricators.Application.Security;
using Fabricators.Application.Security.ActionLimits;
using Fabricators.Application.Security.Passwords;
using Fabricators.Application.Security.StrongAuthentication;
using Fabricators.Kernel.Common;
using Microsoft.Extensions.Options;

namespace Fabricators.Authentication;

/// <summary>
/// Password verification, reauthentication, set and import. Every admitted
/// attempt runs exactly one hash verification, against the stored hash or a
/// dummy, and unknown logins, missing passwords and wrong passwords answer the
/// same. They take the same time only while the stored hash has the dummy's
/// parameters; see PasswordCredentialOptions.DummyHash.
/// </summary>
public sealed class PasswordCredentialService : IPasswordCredentialImporter
{
    private const string AnonymousNetwork = "anonymous";
    private const string InvalidLoginPartition = "invalid-login";

    // The Authentication package has no logging dependency; operators read
    // these through the "Fabricators.Authentication" meter.
    private static readonly Meter Telemetry = new("Fabricators.Authentication");

    private static readonly Counter<long> ReleaseFailures =
        Telemetry.CreateCounter<long>(
            "fabricators.password_login.release_failures",
            description: "Verified logins whose login-name attempt could not be given back."
        );

    // Read for unknown logins, so both paths do the same store reads.
    private static readonly string AbsentUserId =
        "foundation.absent." + AuthenticationRules.Token();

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
    private readonly AuthenticationPolicyEvaluator? _identity;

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
        AuthenticationPolicyEvaluator? identity = null
    )
    {
        _verifier = verifier;
        _passwords = passwords;
        _limiter = limiter;
        _resolver = resolver;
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
        _identity = identity;
    }

    /// <summary>
    /// Checks a login and password. Succeeded carries a Login proof for
    /// InteractiveSessionService; SecondFactorRequired carries no proof. Until
    /// the password is correct an anonymous caller sees only Failed or
    /// Throttled, and the limit keys never depend on whether the login exists.
    /// A correct password gives back its login-name attempt; the pair and
    /// network attempts stay counted.
    /// </summary>
    public async Task<PasswordLoginResult> VerifyLoginAsync(
        PasswordLoginRequest request,
        CancellationToken cancellationToken = default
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
                    "password.network",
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

        AuthenticationSubject? subject = login is null
            ? null
            : await resolver.FindByLoginAsync(login, cancellationToken);
        AuthenticationSubject read = subject ?? Absent();
        AuthenticationAccount? account = await _accounts.ReadAsync(
            read,
            cancellationToken
        );
        PasswordCredential? credential = await _passwords.ReadAsync(
            read,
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
            return Throttled(1);
        }
        if (
            verified == PasswordVerification.Failed
            || subject is null
            || credential is null
            || account is null
        )
        {
            await _passwords.RecordRejectionAsync(
                _strong.Authority,
                subject,
                now,
                cancellationToken
            );
            return new(PasswordLoginStatus.Failed);
        }

        try
        {
            // Best effort and not cancellable: a verified password keeps its
            // outcome, and a failed release only leaves the attempt counted.
            await _limiter.ReleaseAsync(nameKeys, now, CancellationToken.None);
        }
        catch (Exception)
        {
            ReleaseFailures.Add(1);
        }
        await RehashAsync(
            credential,
            password,
            verified.Value,
            now,
            cancellationToken
        );
        var actor = new AuthenticationActor(
            subject,
            request.Client.Binding,
            now,
            AuthenticationAssurance.Primary,
            account.SecurityVersion
        );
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
            };
        }
        AuthenticationTicket proof = await _actorScope.RunAsAsync(actor, () =>
            _proofs.CompletePrimaryLoginAsync(cancellationToken)
        );
        return new(PasswordLoginStatus.Succeeded)
        {
            Proof = proof,
            Subject = subject,
        };
    }

    /// <summary>
    /// Reauthenticates the current session subject with its password and
    /// returns a Primary StepUp proof. No password, a wrong password and an
    /// unreadable hash all answer Authentication.InvalidCredentials.
    /// </summary>
    public async Task<AuthenticationTicket> ReauthenticateAsync(
        string password,
        string? networkPartition,
        CancellationToken cancellationToken = default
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
                    "password.network",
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
        )
            ?? throw new StrongAuthenticationException(
                "Authentication.AttemptsExceeded"
            )
            {
                RetryAfterSeconds = 1,
            };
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
                    cancellationToken
                )
        );
    }

    /// <summary>
    /// Trusted set by the host: bumps the credential version, clears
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
        if (!Enum.IsDefined(sessionEffect))
        {
            throw new ArgumentOutOfRangeException(nameof(sessionEffect));
        }
        if (
            newPassword is null
            || newPassword.Length < _options.MinimumLength
            || newPassword.Length > _options.MaximumLength
        )
        {
            throw Error("Authentication.PasswordPolicy");
        }
        string hash = await _verifier.HashAsync(newPassword, cancellationToken)
            ?? throw new StrongAuthenticationException(
                "Authentication.AttemptsExceeded"
            )
            {
                RetryAfterSeconds = 1,
            };
        PasswordWriteStatus status = await _passwords.WriteAsync(
            new(subject, PasswordWriteKind.Set, hash, _clock.GetUtcNow())
            {
                SessionEffect = sessionEffect,
                ActorKey = actorKey,
            },
            cancellationToken
        );
        if (status != PasswordWriteStatus.Written)
        {
            throw Error("Authentication.Conflict");
        }
    }

    public async Task<bool> HasPasswordAsync(
        AuthenticationSubject subject,
        CancellationToken cancellationToken = default
    )
    {
        CheckSubject(subject);
        return await _passwords.ReadAsync(subject, cancellationToken)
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
        if (!Enum.IsDefined(replaceEffect))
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
        PasswordWriteStatus status = await _passwords.WriteAsync(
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
        return status switch
        {
            PasswordWriteStatus.Written => PasswordImportStatus.Imported,
            PasswordWriteStatus.Unchanged => PasswordImportStatus.Unchanged,
            PasswordWriteStatus.Present => PasswordImportStatus.Skipped,
            _ => throw Error("Authentication.Conflict"),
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

    internal static int RetryAfter(Error error) =>
        error is RetryAfterError retry ? retry.RetryAfterSeconds : 1;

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

    private static StrongAuthenticationException Error(string code) =>
        new(code);
}
