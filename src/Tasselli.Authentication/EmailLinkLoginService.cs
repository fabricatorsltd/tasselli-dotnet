using System.Diagnostics.Metrics;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.ActionLimits;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Kernel.Common;

namespace Tasselli.Authentication;

/// <summary>
/// Scoped. Email login links over one-time intents, a Primary login method:
/// MFA applies after the link as after a password. A request answers the
/// same, and takes at least EmailLink.MinimumDuration, whether the login is
/// active, blocked or unknown; only the network limit is reported. A blocked
/// account is told so only after the link and any second factor succeeded.
/// A link is single use,
/// bound to the credential version at issue and, with EmailLink.SameClient,
/// to the requesting client context. Requires LoginMethods.EmailLink.
/// </summary>
public sealed class EmailLinkLoginService
{
    // Frozen pre-rename value: stored and in-flight data use it.
    /// <summary>
    /// The one-time intent purpose of login links. With EmailLink.SameClient
    /// a link's purpose starts with it and a dot, so
    /// OneTimeIntentService.RevokeForSubjectAsync with it revokes both.
    /// </summary>
    public const string Purpose = "foundation.email-link";

    // The Authentication package has no logging dependency; operators read
    // these through the "Tasselli.Authentication" meter.
    private static readonly Meter Telemetry = new("Tasselli.Authentication");

    private static readonly Counter<long> DeliveryFailures =
        Telemetry.CreateCounter<long>(
            "tasselli.email_link.delivery_failures",
            description: "Email link requests whose link could not be issued or handed to the mailer."
        );

    private static readonly Counter<long> AccountLimited =
        Telemetry.CreateCounter<long>(
            "tasselli.email_link.account_limited",
            description: "Email link requests that ended silently on a full EmailLink.AccountLimits key."
        );

    private static readonly Histogram<double> Overruns =
        Telemetry.CreateHistogram<double>(
            "tasselli.email_link.overruns",
            "ms",
            "Email link requests that took longer than EmailLink.MinimumDuration, by duration."
        );

    private readonly IAuthenticationAttemptLimiter _limiter;
    private readonly IAuthenticationAccountResolver _resolver;
    private readonly IStrongAuthenticationStore _accounts;
    private readonly OneTimeIntentService _intents;
    private readonly IEmailLinkLoginMailer _mailer;
    private readonly ISessionPrincipalSource _principals;
    private readonly LoginFlowService _flow;
    private readonly TasselliIdentityOptions _identity;
    private readonly StrongAuthenticationOptions _strong;
    private readonly string _applicationId;
    private readonly TimeProvider _clock;

    // The decoy hooks this instance received.
    internal DecoyGate Decoys { get; }

    internal EmailLinkLoginService(
        IAuthenticationAttemptLimiter limiter,
        IAuthenticationAccountResolver resolver,
        IStrongAuthenticationStore accounts,
        OneTimeIntentService intents,
        IEmailLinkLoginMailer mailer,
        ISessionPrincipalSource principals,
        LoginFlowService flow,
        IOptions<TasselliIdentityOptions> identity,
        IOptions<StrongAuthenticationOptions> strong,
        IOptions<InteractiveSessionOptions> sessions,
        TimeProvider clock
    )
        : this(
            limiter,
            resolver,
            accounts,
            intents,
            mailer,
            principals,
            flow,
            identity,
            strong,
            sessions,
            clock,
            null,
            null
        ) { }

    internal EmailLinkLoginService(
        IAuthenticationAttemptLimiter limiter,
        IAuthenticationAccountResolver resolver,
        IStrongAuthenticationStore accounts,
        OneTimeIntentService intents,
        IEmailLinkLoginMailer mailer,
        ISessionPrincipalSource principals,
        LoginFlowService flow,
        IOptions<TasselliIdentityOptions> identity,
        IOptions<StrongAuthenticationOptions> strong,
        IOptions<InteractiveSessionOptions> sessions,
        TimeProvider clock,
        IDecoyCatalog? decoys,
        IEnumerable<IAuthenticationAttemptObserver>? attempts
    )
    {
        Decoys = DecoyGate.Create(decoys, attempts);
        _limiter = limiter;
        _resolver = AccountResolverCheck.Require(resolver);
        _accounts = accounts;
        _intents = intents;
        _mailer = mailer;
        _principals = principals;
        _flow = flow;
        _identity = identity.Value.IsValid()
            ? identity.Value
            : throw new OptionsValidationException(
                nameof(TasselliIdentityOptions),
                typeof(TasselliIdentityOptions),
                ["Invalid Tasselli identity configuration."]
            );
        _strong = strong.Value;
        _applicationId = sessions.Value.ApplicationId;
        _clock = clock;
    }

    /// <summary>
    /// Sends a login link when the login resolves to a subject, active or
    /// blocked, through IEmailLinkLoginMailer. The login is resolved again
    /// once the link is stored: another subject or address revokes the link
    /// and sends nothing. Unknown and throttled logins
    /// and delivery failures end silently and take as long. A full network
    /// limit throws Authentication.AttemptsExceeded with RetryAfterSeconds.
    /// </summary>
    public async Task RequestAsync(
        string login,
        SessionClient client,
        string? networkPartition,
        CancellationToken ct = default
    )
    {
        ArgumentNullException.ThrowIfNull(client);
        AuthenticationRules.Text(client.Binding, 256);
        RequireEnabled();
        TasselliEmailLinkOptions options = _identity.EmailLink;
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
                        "email-link.network",
                        AuthenticationRules.Hash(network),
                        options.NetworkLimit
                    ),
                ],
                now,
                ct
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
                .. options.LoginLimits.Select(limit =>
                    PasswordCredentialService.Key(
                        "email-link.login",
                        partition,
                        limit
                    )
                ),
            ];
            if (network is not null)
            {
                keys.Add(
                    PasswordCredentialService.Key(
                        "email-link.pair",
                        AuthenticationRules.Hash(partition + "\0" + network),
                        options.PairLimit
                    )
                );
            }
            Result admitted = await _limiter.TryAcquireAsync(keys, now, ct);
            if (admitted.IsSuccess)
            {
                await DeliverAsync(normalized, client, network, ct);
            }
        }
        TimeSpan elapsed = _clock.GetElapsedTime(started);
        if (elapsed <= options.MinimumDuration)
        {
            await ResponsePadding.UntilAsync(
                _clock,
                started,
                options.MinimumDuration,
                ct
            );
        }
        else if (options.MinimumDuration > TimeSpan.Zero)
        {
            Overruns.Record(elapsed.TotalMilliseconds);
        }
    }

    /// <summary>
    /// Redeems a login link from the client context in start, then continues
    /// as LoginFlowService.StartAsync: signed in, or SecondFactorRequired with
    /// the link token itself as the continuation. A retry with the same link
    /// and requestId after a lost response gets the same session. Every link
    /// failure, another client context and a login that no longer resolves to
    /// the account included, throws Authentication.InvalidProof. A blocked account answers
    /// Authentication.AccountBlocked after the link without a second factor,
    /// and only after the factor with one.
    /// </summary>
    public async Task<LoginStep> CompleteAsync(
        string token,
        LoginStart start,
        CancellationToken ct = default
    )
    {
        LoginFlowService.CheckStart(start);
        RequireEnabled();
        string purpose = PurposeFor(start.Client);
        // The subject is read only for a matching token, so a guessed token
        // learns nothing about any account.
        OneTimeIntentRedemption pending = await _intents.FindRedeemableAsync(
            token,
            purpose,
            ct
        );
        if (pending.Status == OneTimeIntentStatus.AlreadyUsed)
        {
            // The continuation of this link: a retry after a lost response,
            // or the second-factor prompt again. Its own token and binding
            // checks apply.
            return await _flow.FinishAsync(token, start, ct);
        }
        if (
            pending.Intent is not { } found
            || found.Subject.Authority != _strong.Authority
        )
        {
            throw InvalidProof();
        }
        AuthenticationAccount account = await _accounts.ReadAsync(
            found.Subject,
            ct
        ) ?? AuthenticationRules.Empty(found.Subject);
        var epoch = new LoginEpoch(
            account.SecurityVersion,
            account.SessionVersion,
            account.CredentialVersion
        );
        // A password or factor change since the link was issued moved the
        // credential version, so the link no longer redeems.
        OneTimeIntentRedemption redemption = await _intents.ConsumeAsync(
            found,
            (_, _) => ValueTask.FromResult(epoch.CredentialVersion),
            ct
        );
        if (redemption.Status == OneTimeIntentStatus.AlreadyUsed)
        {
            // A concurrent call with this link consumed it after our read.
            // Until it stored its continuation, the same link is in flight:
            // the client submits again with the same requestId.
            try
            {
                return await _flow.FinishAsync(token, start, ct);
            }
            catch (StrongAuthenticationException error)
                when (error.Code == "Authentication.InvalidProof")
            {
                throw new StrongAuthenticationException(
                    "Authentication.Conflict"
                );
            }
        }
        if (
            redemption.Status != OneTimeIntentStatus.Redeemed
            || redemption.Intent is not { } intent
            || intent.Subject != found.Subject
            || !OneTimeIntentService.TryParse(
                token,
                out Guid id,
                out string secret
            )
        )
        {
            throw await RejectedAsync(found.Subject, ct);
        }
        if (Decoys.TryMatchSubject(intent.Subject, out Guid decoyEntry))
        {
            // No link is issued for a decoy; one that exists came from a
            // node without detection. Refused as any matched, failed link.
            Decoys.Report(
                new(
                    AuthenticationAttemptMethod.EmailLinkComplete,
                    AuthenticationAttemptOutcome.ProofVerified,
                    _clock.GetUtcNow()
                )
                {
                    Subject = intent.Subject,
                    Decoy = true,
                    DecoyEntryId = decoyEntry,
                }
            );
            throw await RejectedAsync(intent.Subject, ct);
        }
        // Resolved as the request was, now that the mailbox is proven. The
        // block is told after any second factor (LoginFlowService).
        AccountResolution? resolution;
        if (found.Login is { } mailed)
        {
            resolution = await _resolver.ResolveLoginAsync(mailed, ct);
            // The mailed login names no account or another one now: the link
            // no longer proves this one. A blocked account still resolves.
            if (resolution?.Subject != intent.Subject)
            {
                throw await RejectedAsync(intent.Subject, ct);
            }
        }
        else
        {
            resolution = await _resolver.ResolveSubjectAsync(
                intent.Subject,
                ct
            );
        }
        DateTimeOffset now = _clock.GetUtcNow();
        if (
            resolution is not null
            && PasswordCredentialService.Blocked(resolution, intent.Subject)
        )
        {
            await _accounts.RecordLoginBlockedAsync(
                _strong.Authority,
                intent.Subject,
                now,
                ct
            );
        }
        else
        {
            resolution = null;
            if (
                await _principals.ResolveAsync(
                    intent.Subject,
                    _applicationId,
                    ct
                )
                is null
            )
            {
                throw await RejectedAsync(intent.Subject, ct);
            }
        }
        return await _flow.StartAsync(
            intent.Subject,
            LoginMethods.EmailLink,
            now,
            epoch,
            start,
            resolution,
            null,
            // Read before the consumption cleared it.
            found.Login,
            null,
            ct,
            (id, secret)
        );
    }

    // Every failure after the limits is swallowed: an exception only on the
    // known-login path would tell the caller the login exists.
    private async Task DeliverAsync(
        string login,
        SessionClient client,
        string? network,
        CancellationToken ct
    )
    {
        try
        {
            // A blocked account gets its link as an active one does, so
            // neither the answer nor the mail tells them apart.
            AccountResolution? account = await _resolver.ResolveLoginAsync(
                login,
                ct
            );
            if (
                account?.Subject is not { } subject
                || subject.Authority != _strong.Authority
            )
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
                !await PasswordResetService.AccountAdmittedAsync(
                    _limiter,
                    "email-link.account",
                    _identity.EmailLink.AccountLimits,
                    subject,
                    _clock.GetUtcNow(),
                    ct
                )
            )
            {
                AccountLimited.Add(1);
                return;
            }
            long version = (
                await _accounts.ReadAsync(subject, ct)
                ?? AuthenticationRules.Empty(subject)
            ).CredentialVersion;
            if (Decoys.TryMatchSubject(subject, out Guid entryId))
            {
                // The reads above ran as for any subject; the padding
                // covers the skipped intent and mail.
                ReportRequest(subject, entryId, network);
                return;
            }
            // Before the intent: an address outside its rule is a fault of
            // the host, and no link is stored that no mail would carry.
            if (account.Address is { } address)
            {
                AuthenticationRules.Text(address, 256);
            }
            IssuedOneTimeIntent issued = await _intents.IssueAsync(
                PurposeFor(client),
                subject,
                version,
                _identity.EmailLink.Lifetime,
                login,
                ct
            );
            // A change of address saved and revoked since the first look did
            // not see this link. From here on a revocation finds it stored.
            AccountResolution? current = await _resolver.ResolveLoginAsync(
                login,
                ct
            );
            if (
                current?.Subject != subject
                || !string.Equals(
                    current.Address,
                    account.Address,
                    StringComparison.Ordinal
                )
            )
            {
                await _intents.RevokeAsync(issued.Id, ct);
                return;
            }
            await _mailer.SendAsync(
                new(subject, login, issued.Token, issued.ExpiresAt)
                {
                    Address = account.Address,
                },
                ct
            );
        }
        catch (Exception) when (!ct.IsCancellationRequested)
        {
            DeliveryFailures.Add(1);
        }
    }

    // Queued by the observer, never awaited: no I/O on the match path.
    private void ReportRequest(
        AuthenticationSubject? subject,
        Guid entryId,
        string? network
    ) =>
        Decoys.Report(
            new(
                AuthenticationAttemptMethod.EmailLinkRequest,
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

    // With SameClient only the requesting client context redeems the link:
    // 62 characters, within the 64-character purpose rule.
    private string PurposeFor(SessionClient client) =>
        _identity.EmailLink.SameClient
            ? Purpose + "." + AuthenticationRules.Hash(client.Binding)[..40]
            : Purpose;

    private void RequireEnabled()
    {
        if (
            (_identity.LoginMethods & LoginMethods.EmailLink) == 0
            || (_strong.Methods & StrongAuthenticationMethods.Primary) == 0
        )
        {
            throw new StrongAuthenticationException(
                "Authentication.MethodUnavailable"
            );
        }
    }

    // Only a link that matched an issued intent is recorded: a guessed
    // token writes nothing, so failures cannot be used to fill the table.
    private async Task<StrongAuthenticationException> RejectedAsync(
        AuthenticationSubject subject,
        CancellationToken ct
    )
    {
        await _accounts.RecordLoginFailureAsync(
            _strong.Authority,
            subject,
            "Authentication.EmailLinkRejected",
            _clock.GetUtcNow(),
            ct
        );
        return InvalidProof();
    }

    private static StrongAuthenticationException InvalidProof() =>
        new("Authentication.InvalidProof");
}
