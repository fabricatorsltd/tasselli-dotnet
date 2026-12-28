using System.Buffers;
using System.Collections.Immutable;
using System.Collections.ObjectModel;
using System.Diagnostics.Metrics;
using System.Runtime.CompilerServices;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.ActionLimits;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.OneTimeIntents;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Kernel.Common;

namespace Tasselli.Authentication;

public enum PasswordResetStatus
{
    Completed,
    Invalid,
    Expired,
    AlreadyUsed,
    CredentialChanged,
    PolicyRejected,

    /// <summary>IAuthenticationAccountResolver.ResolveSubjectAsync reports the link's account as blocked. The link is spent, so a later unblock does not revive it.</summary>
    Blocked,
}

/// <summary>
/// Emailed password reset over one-time intents. A request answers the same,
/// and takes at least ResetMinimumDuration, whether or not the login exists;
/// only the network limit is reported. A link is single use, bound to the
/// credential version at issue, and stored as a digest.
/// </summary>
public sealed class PasswordResetService
{
    // Frozen pre-rename value: stored and in-flight data use it.
    /// <summary>
    /// The one-time intent purpose of reset links. Staff-issued links use
    /// purposes that start with it and a dot, so
    /// OneTimeIntentService.RevokeForSubjectAsync with it revokes both.
    /// </summary>
    public const string Purpose = "foundation.password-reset";

    // Frozen pre-rename value: stored and in-flight data use it.
    /// <summary>
    /// Staff-issued links: this prefix and the first 32 hex characters of
    /// the issuing actor key's SHA-256, 64 characters in all.
    /// </summary>
    internal const string StaffPurposePrefix =
        "foundation.password-reset.staff.";

    // Frozen pre-rename value: stored and in-flight data use it.
    private const string ActorKey = "foundation.password-reset";

    // Completion of a staff link whose PasswordResetIssued row is gone.
    // Frozen pre-rename value: stored and in-flight data use it.
    private const string StaffActorKey = "foundation.password-reset.staff";

    private const string IssuedEvent = "Authentication.PasswordResetIssued";

    private static readonly SearchValues<char> LowerHex = SearchValues.Create(
        "0123456789abcdef"
    );

    // The Authentication package has no logging dependency; operators read
    // these through the "Tasselli.Authentication" meter.
    private static readonly Meter Telemetry = new("Tasselli.Authentication");

    private static readonly Counter<long> DeliveryFailures =
        Telemetry.CreateCounter<long>(
            "tasselli.password_reset.delivery_failures",
            description: "Reset requests whose link could not be issued or handed to the mailer."
        );

    private static readonly Counter<long> AccountLimited =
        Telemetry.CreateCounter<long>(
            "tasselli.password_reset.account_limited",
            description: "Reset requests that ended silently on a full ResetAccountLimits key."
        );

    private static readonly Histogram<double> Overruns =
        Telemetry.CreateHistogram<double>(
            "tasselli.password_reset.overruns",
            "ms",
            "Reset requests that took longer than ResetMinimumDuration, by duration."
        );

    private readonly PasswordVerifier _verifier;
    private readonly IPasswordCredentialStore _passwords;
    private readonly IAuthenticationAttemptLimiter _limiter;
    private readonly IAuthenticationAccountResolver _resolver;
    private readonly IStrongAuthenticationStore _accounts;
    private readonly OneTimeIntentService _intents;
    private readonly IPasswordResetMailer _mailer;
    private readonly ISessionPrincipalSource _principals;
    private readonly string _applicationId;
    private readonly string _authority;
    private readonly PasswordCredentialOptions _options;
    private readonly TimeProvider _clock;
    private readonly PasswordPolicyChecker _policy;
    private readonly IInteractiveSessionStore? _sessions;
    private readonly ISecurityEventObserver[] _observers;
    private readonly ISessionEndChannel[] _sessionEnds = [];

    // The decoy hooks this instance received.
    internal DecoyGate Decoys { get; }

    internal PasswordResetService(
        PasswordVerifier verifier,
        IPasswordCredentialStore passwords,
        IAuthenticationAttemptLimiter limiter,
        IAuthenticationAccountResolver resolver,
        IStrongAuthenticationStore accounts,
        OneTimeIntentService intents,
        IPasswordResetMailer mailer,
        ISessionPrincipalSource principals,
        IOptions<InteractiveSessionOptions> sessions,
        IOptions<StrongAuthenticationOptions> strong,
        PasswordCredentialOptions options,
        TimeProvider clock,
        PasswordPolicyChecker policy,
        IInteractiveSessionStore? sessionStore,
        IEnumerable<ISecurityEventObserver>? observers = null
    )
        : this(
            verifier,
            passwords,
            limiter,
            resolver,
            accounts,
            intents,
            mailer,
            principals,
            sessions,
            strong,
            options,
            clock,
            policy,
            sessionStore,
            observers,
            null,
            null
        ) { }

    internal PasswordResetService(
        PasswordVerifier verifier,
        IPasswordCredentialStore passwords,
        IAuthenticationAttemptLimiter limiter,
        IAuthenticationAccountResolver resolver,
        IStrongAuthenticationStore accounts,
        OneTimeIntentService intents,
        IPasswordResetMailer mailer,
        ISessionPrincipalSource principals,
        IOptions<InteractiveSessionOptions> sessions,
        IOptions<StrongAuthenticationOptions> strong,
        PasswordCredentialOptions options,
        TimeProvider clock,
        PasswordPolicyChecker policy,
        IInteractiveSessionStore? sessionStore,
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
            intents,
            mailer,
            principals,
            sessions,
            strong,
            options,
            clock,
            policy,
            sessionStore,
            observers,
            decoys,
            attempts
        )
    {
        _sessionEnds = [.. sessionEnds];
    }

    internal PasswordResetService(
        PasswordVerifier verifier,
        IPasswordCredentialStore passwords,
        IAuthenticationAttemptLimiter limiter,
        IAuthenticationAccountResolver resolver,
        IStrongAuthenticationStore accounts,
        OneTimeIntentService intents,
        IPasswordResetMailer mailer,
        ISessionPrincipalSource principals,
        IOptions<InteractiveSessionOptions> sessions,
        IOptions<StrongAuthenticationOptions> strong,
        PasswordCredentialOptions options,
        TimeProvider clock,
        PasswordPolicyChecker policy,
        IInteractiveSessionStore? sessionStore,
        IEnumerable<ISecurityEventObserver>? observers,
        IDecoyCatalog? decoys,
        IEnumerable<IAuthenticationAttemptObserver>? attempts
    )
    {
        Decoys = DecoyGate.Create(decoys, attempts);
        _verifier = verifier;
        _passwords = passwords;
        _limiter = limiter;
        _resolver = AccountResolverCheck.Require(resolver);
        _accounts = accounts;
        _intents = intents;
        _mailer = mailer;
        _principals = principals;
        _applicationId = sessions.Value.ApplicationId;
        _authority = strong.Value.Authority;
        _options = options.IsValid()
            ? options
            : throw new OptionsValidationException(
                nameof(PasswordCredentialOptions),
                typeof(PasswordCredentialOptions),
                ["Invalid password configuration."]
            );
        _clock = clock;
        _policy = policy;
        _sessions = sessionStore;
        _observers = [.. observers ?? []];
    }

    /// <summary>Kept for binary compatibility; see the overload with context.</summary>
    [OverloadResolutionPriority(-1)]
    public Task RequestAsync(
        string login,
        string? networkPartition,
        CancellationToken cancellationToken = default
    ) => RequestAsync(login, networkPartition, null, cancellationToken);

    /// <summary>
    /// Sends a reset link when the login resolves, through IPasswordResetMailer.
    /// Unknown, ineligible and throttled logins and delivery failures end
    /// silently and take as long. A full network limit throws
    /// Authentication.AttemptsExceeded with RetryAfterSeconds. context reaches
    /// the mailer as PasswordResetLink.Context and nothing else; it is checked
    /// first, whether or not the login exists, and throws ArgumentException
    /// beyond the PasswordResetLink limits.
    /// </summary>
    public async Task RequestAsync(
        string login,
        string? networkPartition,
        IReadOnlyDictionary<string, string>? context = null,
        CancellationToken cancellationToken = default
    )
    {
        IReadOnlyDictionary<string, string>? mailContext = Context(context);
        long started = _clock.GetTimestamp();
        string? normalized = PasswordCredentialService.Login(login);
        // Before the login is judged: a login that cannot exist waits as long.
        DateTimeOffset now = _clock.GetUtcNow();
        string? network = PasswordCredentialService.Network(networkPartition);
        if (network is not null)
        {
            Result networkAdmitted = await _limiter.TryAcquireAsync(
                [
                    PasswordCredentialService.Key(
                        "password.reset.network",
                        AuthenticationRules.Hash(network),
                        _options.ResetNetworkLimit
                    ),
                ],
                now,
                cancellationToken
            );
            if (networkAdmitted.IsFailure)
            {
                throw new StrongAuthenticationException(
                    "Authentication.AttemptsExceeded"
                )
                {
                    RetryAfterSeconds = PasswordCredentialService.RetryAfter(
                        networkAdmitted.Error
                    ),
                };
            }
        }
        if (normalized is not null)
        {
            string partition = AuthenticationRules.Hash(
                normalized.ToUpperInvariant()
            );
            List<ActionLimitKey> keys =
            [
                .. _options.ResetLoginLimits.Select(limit =>
                    PasswordCredentialService.Key(
                        "password.reset.login",
                        partition,
                        limit
                    )
                ),
            ];
            if (network is not null)
            {
                keys.Add(
                    PasswordCredentialService.Key(
                        "password.reset.pair",
                        AuthenticationRules.Hash(partition + "\0" + network),
                        _options.ResetPairLimit
                    )
                );
            }
            Result admitted = await _limiter.TryAcquireAsync(
                keys,
                now,
                cancellationToken
            );
            if (admitted.IsSuccess)
            {
                await DeliverAsync(
                    normalized,
                    mailContext,
                    network,
                    cancellationToken
                );
            }
        }
        TimeSpan elapsed = _clock.GetElapsedTime(started);
        if (elapsed <= _options.ResetMinimumDuration)
        {
            await ResponsePadding.UntilAsync(
                _clock,
                started,
                _options.ResetMinimumDuration,
                cancellationToken
            );
        }
        else if (_options.ResetMinimumDuration > TimeSpan.Zero)
        {
            Overruns.Record(elapsed.TotalMilliseconds);
        }
    }

    /// <summary>Kept for binary compatibility; see the overload with context.</summary>
    [OverloadResolutionPriority(-1)]
    public Task IssueForSubjectAsync(
        AuthenticationSubject subject,
        string actorKey,
        bool revokeSessions = true,
        CancellationToken cancellationToken = default
    ) =>
        IssueForSubjectAsync(
            subject,
            actorKey,
            revokeSessions,
            null,
            cancellationToken
        );

    /// <summary>
    /// Trusted: the caller has authorized actorKey to reset this subject's
    /// password; Tasselli checks nothing about either. The product decides
    /// whether an impersonating actor, a staff target or a target more
    /// privileged than the actor is allowed, and rate-limits its staff tool;
    /// no request limit applies here. With revokeSessions (the default) every
    /// session of the subject ends first, through the actor-keyed
    /// IInteractiveSessionStore.InvalidateSubjectAsync. Then a link bound to
    /// the current credential version is issued, an
    /// Authentication.PasswordResetIssued audit row with actorKey is written,
    /// and the link goes to IPasswordResetMailer. The link never returns to
    /// the caller; a mailer exception does, with the link unused. Earlier
    /// outstanding links stay valid until a password write. The current
    /// password keeps signing in until the reset completes; a host that needs
    /// immediate lockout combines this with
    /// PasswordPolicyEnforcement.RequireChangeAtLogin or revokes
    /// the credential itself. context reaches the mailer as
    /// PasswordResetLink.Context, beside an Issuer of kind Staff with
    /// actorKey, and nothing else; it is checked before any session ends and
    /// throws ArgumentException beyond the PasswordResetLink limits.
    /// </summary>
    public async Task IssueForSubjectAsync(
        AuthenticationSubject subject,
        string actorKey,
        bool revokeSessions = true,
        IReadOnlyDictionary<string, string>? context = null,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(subject);
        IReadOnlyDictionary<string, string>? mailContext = Context(context);
        AuthenticationRules.ActorKey(actorKey);
        // Reserved for Tasselli's own reset rows, so staff stay distinct.
        if (actorKey is ActorKey or StaffActorKey)
        {
            throw new StrongAuthenticationException(
                "Authentication.InvalidInput"
            );
        }
        AuthenticationRules.SubjectKey(subject);
        if (subject.Authority != _authority)
        {
            throw new ArgumentException(
                "The subject belongs to another authority.",
                nameof(subject)
            );
        }
        DateTimeOffset now = _clock.GetUtcNow();
        if (revokeSessions)
        {
            IInteractiveSessionStore sessions = _sessions
                ?? throw new InvalidOperationException(
                    "Revoking sessions needs a registered IInteractiveSessionStore."
                );
            IReadOnlyList<EndedImpersonation> ended =
                await sessions.InvalidateSubjectReportingAsync(
                    subject,
                    Guid.NewGuid(),
                    now,
                    actorKey,
                    cancellationToken
                );
            // Committed: reported before the link work, which may fail.
            await SessionEndPublisher.PublishAsync(
                _sessionEnds,
                new SessionEnd(
                    subject,
                    null,
                    null,
                    now,
                    SessionEndReasons.Invalidated
                )
            );
            await SessionEndPublisher.PublishEndedAsync(
                _sessionEnds,
                ended,
                now
            );
            await SecurityEventEmitter.EmitEndedAsync(
                _observers,
                ended,
                now,
                cancellationToken
            );
        }
        long version = await CredentialVersionAsync(subject, cancellationToken);
        // A decoy gets no link: the trail below records that staff issued a
        // reset, and nothing exists that could be redeemed.
        bool decoy = Decoys.TryMatchSubject(subject, out Guid entryId);
        IssuedOneTimeIntent? issued = decoy
            ? null
            : await _intents.IssueAsync(
                StaffPurpose(actorKey),
                subject,
                version,
                _options.ResetLifetime,
                cancellationToken
            );
        // Before the token leaves the service, so every delivered link has
        // its issuer on record.
        await _passwords.RecordEventAsync(
            subject,
            IssuedEvent,
            actorKey,
            now,
            cancellationToken
        );
        if (issued is not null)
        {
            await _mailer.SendAsync(
                new(subject, issued.Token, issued.ExpiresAt)
                {
                    Issuer = PasswordResetIssuer.Staff(actorKey),
                    Context = mailContext,
                },
                cancellationToken
            );
        }
        else
        {
            Decoys.Report(
                new(
                    AuthenticationAttemptMethod.StaffReset,
                    AuthenticationAttemptOutcome.Requested,
                    now
                )
                {
                    Subject = subject,
                    Decoy = true,
                    DecoyEntryId = entryId,
                    ActorKey = actorKey,
                }
            );
        }
        await SecurityEventEmitter.EmitAsync(
            _observers,
            new(SecurityEventKind.PasswordResetIssued, subject, now)
            {
                ActorKey = actorKey,
            },
            cancellationToken
        );
    }

    /// <summary>
    /// Sets the new password from a reset link under the account lock, as a
    /// Reset write bound to the link's credential version, with
    /// ResetSessionEffect. The password policy of the link's subject is
    /// checked after the token matched and before the link is spent;
    /// eligibility is checked again after. An account that
    /// IAuthenticationAccountResolver.ResolveSubjectAsync reports as blocked
    /// answers Blocked with the link spent and an
    /// Authentication.LoginBlocked audit row. A requested link whose login
    /// IAuthenticationAccountResolver.FindByLoginAsync no longer resolves to
    /// the account answers Invalid, also spent. A staff-issued link is audited
    /// with the actor key of the staff member who issued it. An exception
    /// after the link is spent propagates and leaves the link spent and the
    /// password unchanged: the user requests a new link.
    /// </summary>
    public async Task<PasswordResetStatus> CompleteAsync(
        string token,
        string newPassword,
        CancellationToken cancellationToken = default
    )
    {
        try
        {
            return await CompleteOrThrowAsync(
                token,
                newPassword,
                cancellationToken
            );
        }
        catch (PasswordPolicyException)
        {
            return PasswordResetStatus.PolicyRejected;
        }
    }

    // CompleteAsync, with a refused password thrown so the routes can give the reason.
    internal async Task<PasswordResetStatus> CompleteOrThrowAsync(
        string token,
        string newPassword,
        CancellationToken cancellationToken
    )
    {
        if (newPassword is null)
        {
            throw new PasswordPolicyException(PasswordPolicyResult.TooShort, 0);
        }
        // Resolved only for a matching token, so a guessed token learns
        // nothing about any subject's policy.
        OneTimeIntentRedemption pending = await _intents.FindRedeemableAsync(
            token,
            IsResetPurpose,
            cancellationToken
        );
        if (pending.Intent is not { } found)
        {
            return Status(pending.Status);
        }
        if (found.Subject.Authority == _authority)
        {
            await _policy.RequireAsync(
                found.Subject,
                newPassword,
                cancellationToken
            );
        }
        // Looked up before the link is spent, so a store failure keeps it.
        string actor =
            found.Purpose == Purpose
                ? ActorKey
                : await IssuerAsync(found, cancellationToken);
        OneTimeIntentRedemption redemption = await _intents.ConsumeAsync(
            found,
            CredentialVersionAsync,
            cancellationToken
        );
        if (
            redemption.Status != OneTimeIntentStatus.Redeemed
            || redemption.Intent is not { } intent
        )
        {
            return Status(redemption.Status);
        }
        if (intent.Subject.Authority != _authority)
        {
            return PasswordResetStatus.Invalid;
        }
        // A link for a decoy exists only when a node without detection mailed
        // it. Answered as for an unresolvable principal, with no write.
        if (Decoys.TryMatchSubject(intent.Subject, out Guid decoyEntry))
        {
            Decoys.Report(
                new(
                    AuthenticationAttemptMethod.ResetComplete,
                    AuthenticationAttemptOutcome.ProofVerified,
                    _clock.GetUtcNow()
                )
                {
                    Subject = intent.Subject,
                    Decoy = true,
                    DecoyEntryId = decoyEntry,
                }
            );
            return PasswordResetStatus.Invalid;
        }
        // After the link is spent, so an unblock never revives a link issued
        // before the block. A link of staff keeps no login, and a blocked
        // account must answer as one: the subject is asked first.
        AccountResolution? resolution = await _resolver.ResolveSubjectAsync(
            intent.Subject,
            cancellationToken
        );
        if (
            resolution is not null
            && PasswordCredentialService.Blocked(resolution, intent.Subject)
        )
        {
            await _accounts.RecordLoginBlockedAsync(
                _authority,
                intent.Subject,
                _clock.GetUtcNow(),
                cancellationToken
            );
            return PasswordResetStatus.Blocked;
        }
        // The login the link was requested for names no account or another one
        // now, for example after a change of address. Read before the
        // consumption cleared it; null for a link of staff.
        if (
            found.Login is { } login
            && await _resolver.FindByLoginAsync(login, cancellationToken)
                != intent.Subject
        )
        {
            return PasswordResetStatus.Invalid;
        }
        if (
            await _principals.ResolveAsync(
                intent.Subject,
                _applicationId,
                cancellationToken
            )
            is null
        )
        {
            return PasswordResetStatus.Invalid;
        }
        // Hashed only after a valid link was spent, so an anonymous caller
        // cannot reach the hash cost with made-up tokens.
        string hash = await _verifier.HashAsync(newPassword, cancellationToken)
            ?? throw new StrongAuthenticationException(
                "Authentication.AttemptsExceeded"
            )
            {
                RetryAfterSeconds = 1,
            };
        PasswordWriteReport report = await _passwords.WriteReportingAsync(
            new(
                intent.Subject,
                PasswordWriteKind.Reset,
                hash,
                _clock.GetUtcNow()
            )
            {
                ExpectedCredentialVersion = intent.CredentialVersion,
                SessionEffect = _options.ResetSessionEffect,
                ActorKey = actor,
            },
            cancellationToken
        );
        if (report.Status != PasswordWriteStatus.Written)
        {
            return PasswordResetStatus.CredentialChanged;
        }
        // A reset has no current session to keep.
        await SessionEndPublisher.PublishPasswordAsync(
            _sessionEnds,
            intent.Subject,
            _options.ResetSessionEffect,
            null,
            report.EndedImpersonations,
            _clock.GetUtcNow()
        );
        await SecurityEventEmitter.EmitAsync(
            _observers,
            new(
                SecurityEventKind.PasswordReset,
                intent.Subject,
                _clock.GetUtcNow()
            )
            {
                ActorKey = actor,
            },
            cancellationToken
        );
        await SecurityEventEmitter.EmitEndedAsync(
            _observers,
            report.EndedImpersonations,
            _clock.GetUtcNow(),
            cancellationToken
        );
        await _intents.FinishAsync(intent.Id, cancellationToken);
        return PasswordResetStatus.Completed;
    }

    internal static string StaffPurpose(string actorKey) =>
        StaffPurposePrefix + AuthenticationRules.Hash(actorKey)[..32];

    // The per-account mail limits; true without limits, with no limiter call.
    internal static async Task<bool> AccountAdmittedAsync(
        IAuthenticationAttemptLimiter limiter,
        string name,
        ImmutableArray<AttemptLimit> limits,
        AuthenticationSubject subject,
        DateTimeOffset now,
        CancellationToken cancellationToken
    )
    {
        if (limits.IsDefaultOrEmpty)
        {
            return true;
        }
        string key = AuthenticationRules.SubjectKey(subject);
        Result admitted = await limiter.TryAcquireAsync(
            [
                .. limits.Select(limit =>
                    PasswordCredentialService.Key(name, key, limit)
                ),
            ],
            now,
            cancellationToken
        );
        return admitted.IsSuccess;
    }

    // A store without the lookup still completes, under the staff path.
    private async Task<string> IssuerAsync(
        OneTimeIntent intent,
        CancellationToken cancellationToken
    )
    {
        try
        {
            return await _passwords.FindResetIssuerAsync(
                intent.Subject,
                intent.Purpose[StaffPurposePrefix.Length..],
                cancellationToken
            ) ?? StaffActorKey;
        }
        catch (NotSupportedException)
        {
            return StaffActorKey;
        }
    }

    // Every failure after the limits is swallowed: an exception only on the
    // known-login path would tell the caller the login exists.
    private async Task DeliverAsync(
        string login,
        IReadOnlyDictionary<string, string>? context,
        string? network,
        CancellationToken cancellationToken
    )
    {
        try
        {
            AuthenticationSubject? subject = await _resolver.FindByLoginAsync(
                login,
                cancellationToken
            );
            if (subject is null || subject.Authority != _authority)
            {
                // A decoy login the resolver does not know answers as any
                // unknown login: nothing is issued or mailed.
                if (Decoys.TryMatchLogin(login, out Guid unresolved))
                {
                    ReportRequest(null, unresolved, network);
                }
                return;
            }
            // Before the decoy check, so a decoy subject spends its budget
            // as a real one does.
            if (
                !await AccountAdmittedAsync(
                    _limiter,
                    "password.reset.account",
                    _options.ResetAccountLimits,
                    subject,
                    _clock.GetUtcNow(),
                    cancellationToken
                )
            )
            {
                AccountLimited.Add(1);
                return;
            }
            long version = await CredentialVersionAsync(
                subject,
                cancellationToken
            );
            if (Decoys.TryMatchSubject(subject, out Guid entryId))
            {
                // The reads above ran as for any subject; the padding
                // covers the skipped intent and mail.
                ReportRequest(subject, entryId, network);
                return;
            }
            if (
                _options.ResetRequiresPassword
                && !await HasPasswordAsync(subject, cancellationToken)
            )
            {
                return;
            }
            IssuedOneTimeIntent issued = await _intents.IssueAsync(
                Purpose,
                subject,
                version,
                _options.ResetLifetime,
                login,
                cancellationToken
            );
            // No address was read so far: the mailer reads it now, with the
            // link stored, so a revocation after a change of address finds it.
            await _mailer.SendAsync(
                new(subject, issued.Token, issued.ExpiresAt)
                {
                    Context = context,
                },
                cancellationToken
            );
        }
        catch (Exception) when (!cancellationToken.IsCancellationRequested)
        {
            DeliveryFailures.Add(1);
        }
    }

    private async Task<bool> HasPasswordAsync(
        AuthenticationSubject subject,
        CancellationToken cancellationToken
    ) =>
        _passwords is IPasswordPresence presence
            ? await presence.HasPasswordAsync(subject, cancellationToken)
            : await _passwords.ReadAsync(subject, cancellationToken)
                is not null;

    // Queued by the observer, never awaited: no I/O on the match path.
    private void ReportRequest(
        AuthenticationSubject? subject,
        Guid entryId,
        string? network
    ) =>
        Decoys.Report(
            new(
                AuthenticationAttemptMethod.ResetRequest,
                AuthenticationAttemptOutcome.Requested,
                _clock.GetUtcNow()
            )
            {
                Subject = subject,
                Decoy = true,
                DecoyEntryId = entryId,
                NetworkPartition = network,
            }
        );

    // A read-only copy within the PasswordResetLink limits, so a caller
    // cannot change it after the check. Values are never echoed.
    private static ReadOnlyDictionary<string, string>? Context(
        IReadOnlyDictionary<string, string>? context
    )
    {
        if (context is null)
        {
            return null;
        }
        if (context.Count > PasswordResetLink.MaximumContextEntries)
        {
            throw new ArgumentException(
                "The reset mail context has more than "
                    + PasswordResetLink.MaximumContextEntries
                    + " entries.",
                nameof(context)
            );
        }
        var copy = new Dictionary<string, string>(
            context.Count,
            StringComparer.Ordinal
        );
        foreach ((string key, string value) in context)
        {
            if (
                string.IsNullOrEmpty(key)
                || key.Length > PasswordResetLink.MaximumContextKeyLength
            )
            {
                throw new ArgumentException(
                    "A reset mail context key is empty or longer than "
                        + PasswordResetLink.MaximumContextKeyLength
                        + " characters.",
                    nameof(context)
                );
            }
            if (
                value is null
                || value.Length > PasswordResetLink.MaximumContextValueLength
            )
            {
                throw new ArgumentException(
                    "A reset mail context value is null or longer than "
                        + PasswordResetLink.MaximumContextValueLength
                        + " characters.",
                    nameof(context)
                );
            }
            // A custom dictionary may enumerate more than its Count.
            if (
                !copy.TryAdd(key, value)
                || copy.Count > PasswordResetLink.MaximumContextEntries
            )
            {
                throw new ArgumentException(
                    "The reset mail context has duplicate keys or too many entries.",
                    nameof(context)
                );
            }
        }
        return copy.AsReadOnly();
    }

    private static bool IsResetPurpose(string purpose) =>
        purpose == Purpose
        || purpose.Length == StaffPurposePrefix.Length + 32
            && purpose.StartsWith(StaffPurposePrefix, StringComparison.Ordinal)
            && !purpose
                .AsSpan(StaffPurposePrefix.Length)
                .ContainsAnyExcept(LowerHex);

    private static PasswordResetStatus Status(OneTimeIntentStatus status) =>
        status switch
        {
            OneTimeIntentStatus.Expired => PasswordResetStatus.Expired,
            OneTimeIntentStatus.AlreadyUsed => PasswordResetStatus.AlreadyUsed,
            OneTimeIntentStatus.CredentialChanged =>
                PasswordResetStatus.CredentialChanged,
            _ => PasswordResetStatus.Invalid,
        };

    private async ValueTask<long> CredentialVersionAsync(
        AuthenticationSubject subject,
        CancellationToken cancellationToken
    ) =>
        (
            await _accounts.ReadAsync(subject, cancellationToken)
            ?? AuthenticationRules.Empty(subject)
        ).CredentialVersion;
}
