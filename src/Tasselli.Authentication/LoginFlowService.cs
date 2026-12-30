using System.Buffers.Text;
using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.ActionLimits;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication.Access;
using Tasselli.Kernel.Common;

namespace Tasselli.Authentication;

/// <summary>The request half of a login step: the client, the retry key and the per-login options.</summary>
public sealed record LoginStart(SessionClient Client, string RequestId)
{
    /// <summary>The client network, for example from GetClientIpPartition; null or "anonymous" skips network-scoped limits.</summary>
    public string? NetworkPartition { get; init; }

    /// <summary>Fixed at the first step; later steps take it from the continuation.</summary>
    public bool Persistent { get; init; } = true;

    /// <summary>Opaque client input for IPostLoginHook, a JSON object of 4 KB or less; fixed at the first step.</summary>
    public JsonElement? ProductContext { get; init; }

    public SessionLoginInformation? LoginInformation { get; init; }

    /// <summary>The remembered factor secret the client presented on a primary step, from the browser cookie or the X-Tasselli-Remembered-Factor header; null for none. It counts only when the access policy of AddTasselliAccess has RememberedFactor on and every condition of RFC 0002 holds, and any other value is the same as none.</summary>
    public string? RememberedFactor { get; init; }

    /// <summary>False when the client does not want a presented remembered factor used on this login, for example the one that follows an Authentication.MfaLoginRequired a remembered session got. Default true.</summary>
    public bool UseRememberedFactor { get; init; } = true;

    /// <summary>On a TOTP or passkey second factor, the client asks to remember this device. It issues a grant only when the step before it offered one (LoginStep.RememberFactorOffered), the folded access outcome is Allow and the subject has no excluded role, and never after a recovery code; a refused issue answers as an accepted one without the secret.</summary>
    public bool RememberFactor { get; init; }

    /// <summary>On a native password login, the key id the device holds. Only after the password verified, and only when DeviceKeyOptions.AllowLoginSecondFactor is on and the subject has that key on this client, the login asks for it as a second factor; otherwise it is ignored.</summary>
    public string? DeviceKey { get; init; }

    public override string ToString() => "[login start]";
}

/// <summary>The device secret of a remembered factor, shown once with the login that issued it. ToString is redacted.</summary>
public sealed record RememberedFactorIssued(
    string Secret,
    DateTimeOffset ExpiresAt
)
{
    public override string ToString() => "[remembered factor]";
}

public enum LoginStepStatus
{
    SignedIn,
    SecondFactorRequired,
}

public sealed record LoginStep(
    LoginStepStatus Status,
    AuthenticationSubject Subject
)
{
    /// <summary>SignedIn.</summary>
    public SessionGrant? Grant { get; init; }

    /// <summary>SecondFactorRequired: the continuation token.</summary>
    public string? Continuation { get; init; }

    /// <summary>SecondFactorRequired.</summary>
    public DateTimeOffset? ExpiresAt { get; init; }

    /// <summary>SecondFactorRequired: Totp, Passkey, DeviceKey (a native client only), DeviceKeyApproval (a browser only) and Recovery as offered.</summary>
    public StrongAuthenticationMethods Methods { get; init; }

    /// <summary>SecondFactorRequired: the client may ask to remember this device on a TOTP or passkey (RememberFactor on the completion). Set only after a valid primary, whenever the address is inside a listed zone or RememberedFactor.AnyNetwork is on, whatever the access outcome and the subject's roles: the grant itself is issued only when they allow it.</summary>
    public bool RememberFactorOffered => RememberFactorScope is not null;

    /// <summary>SecondFactorRequired: what a grant of this login would cover when RememberFactorOffered: "zone" (honored only inside the listed zone it is issued in) or "anyNetwork" (honored from any address; RememberedFactor.AnyNetwork); null when none is offered.</summary>
    public string? RememberFactorScope { get; init; }

    /// <summary>SignedIn: the grant this login issued, whose secret is shown here once; null when none was asked for, allowed or stored.</summary>
    public RememberedFactorIssued? RememberedFactor { get; init; }

    public override string ToString() => "[login step]";
}

/// <summary>
/// Scoped. The server-side login continuation between a verified primary
/// authentication and the session: the account versions read before the
/// primary are re-checked at every step, each continuation allows 5 attempts
/// and one consumption, and a retry with the same requestId after a lost
/// response gets the same session. A blocked subject with a second factor
/// learns it is blocked only after the factor succeeded.
/// </summary>
public sealed class LoginFlowService
{
    // Owns every OIDC registration row; never a product subject.
    internal static readonly AuthenticationSubject RegistrationSubject = new(
        // Frozen pre-rename value: stored and in-flight data use it.
        "foundation.oidc-registration",
        new Guid("00000000-0000-4000-8000-000000000001")
    );

    private const int MaximumAttempts = 5;
    private const int RegistrationAttempts = 1;

    // The Authentication package has no logging dependency; operators read
    // these through the "Tasselli.Authentication" meter.
    private static readonly Meter Telemetry = new("Tasselli.Authentication");

    private static readonly Counter<long> ReleaseFailures =
        Telemetry.CreateCounter<long>(
            "tasselli.login_flow.release_failures",
            description: "Correct second factors whose subject and pair attempts could not be given back."
        );
    private const int MaximumProductContextBytes = 4096;
    private const string PrimaryChallenge = "primary";
    private const string RegistrationChallenge = "registration";
    private const string RememberedChallenge = "remembered";

    private const StrongAuthenticationMethods SecondFactors =
        StrongAuthenticationMethods.Totp
        | StrongAuthenticationMethods.Passkey
        | StrongAuthenticationMethods.DeviceKey
        | StrongAuthenticationMethods.DeviceKeyApproval
        | StrongAuthenticationMethods.Recovery;

    // The factors a device key signs: neither is ever remembered.
    private const StrongAuthenticationMethods KeyFactors =
        StrongAuthenticationMethods.DeviceKey
        | StrongAuthenticationMethods.DeviceKeyApproval;

    private readonly ILoginContinuationStore? _continuations;
    private readonly IAuthenticationAttemptLimiter? _limiter;
    private readonly IStrongAuthenticationStore _accounts;
    private readonly IStrongAuthenticationAuthority _authority;
    private readonly InteractiveSessionService _sessions;
    private readonly LoginFlowScope _flow;
    private readonly AuthenticationActorScope _actorScope;
    private readonly StrongAuthenticationService _proofs;
    private readonly TasselliIdentityOptions _identity;
    private readonly StrongAuthenticationOptions _strong;
    private readonly InteractiveSessionOptions _session;
    private readonly AttemptLimit _networkLimit;
    private readonly TimeProvider _clock;
    private readonly bool _passkeys;
    private readonly AuthenticationPolicyEvaluator? _evaluator;
    private readonly IAuthenticationAccountResolver? _resolver;

    // The decoy hooks this instance received.
    internal DecoyGate Decoys { get; }

    // Rechecks a runtime provider before a session is issued.
    internal IExternalAccountAdmission? ExternalAccounts { get; init; }

    // The Login point (RFC 0002): null in a host without access policy.
    internal LoginAccess? Access { get; init; }

    // The remembered factor of that point: null in a host without it.
    internal RememberedFactorAccess? Remembered { get; init; }

    // The device key registration: null in a host without AddTasselliDeviceKeys.
    internal DeviceKeySupport? DeviceKeys
    {
        get => _proofs.DeviceKeys;
        init => _proofs.DeviceKeys = value;
    }

    internal LoginFlowService(
        ILoginContinuationStore? continuations,
        IAuthenticationAttemptLimiter? limiter,
        IStrongAuthenticationStore accounts,
        IStrongAuthenticationAuthority authority,
        InteractiveSessionService sessions,
        LoginFlowScope flow,
        AuthenticationActorScope actorScope,
        IOptions<TasselliIdentityOptions> identity,
        IOptions<StrongAuthenticationOptions> strong,
        IOptions<InteractiveSessionOptions> session,
        AttemptLimit networkLimit,
        TimeProvider clock,
        IPasskeyVerifier? passkeys = null,
        AuthenticationPolicyEvaluator? evaluator = null,
        IAuthenticationAccountResolver? resolver = null
    )
        : this(
            continuations,
            limiter,
            accounts,
            authority,
            sessions,
            flow,
            actorScope,
            identity,
            strong,
            session,
            networkLimit,
            clock,
            passkeys,
            evaluator,
            resolver,
            null,
            null
        ) { }

    internal LoginFlowService(
        ILoginContinuationStore? continuations,
        IAuthenticationAttemptLimiter? limiter,
        IStrongAuthenticationStore accounts,
        IStrongAuthenticationAuthority authority,
        InteractiveSessionService sessions,
        LoginFlowScope flow,
        AuthenticationActorScope actorScope,
        IOptions<TasselliIdentityOptions> identity,
        IOptions<StrongAuthenticationOptions> strong,
        IOptions<InteractiveSessionOptions> session,
        AttemptLimit networkLimit,
        TimeProvider clock,
        IPasskeyVerifier? passkeys,
        AuthenticationPolicyEvaluator? evaluator,
        IAuthenticationAccountResolver? resolver,
        IDecoyCatalog? decoys,
        IEnumerable<IAuthenticationAttemptObserver>? attempts
    )
    {
        Decoys = DecoyGate.Create(decoys, attempts);
        _continuations = continuations;
        _limiter = limiter;
        _accounts = accounts;
        _authority = authority;
        _sessions = sessions;
        _flow = flow;
        _actorScope = actorScope;
        _identity = identity.Value.IsValid()
            ? identity.Value
            : throw new OptionsValidationException(
                nameof(TasselliIdentityOptions),
                typeof(TasselliIdentityOptions),
                ["Invalid Tasselli identity configuration."]
            );
        _strong = strong.Value;
        _session = session.Value;
        _networkLimit = networkLimit;
        _clock = clock;
        _passkeys = passkeys is not null;
        _evaluator = evaluator;
        _resolver = resolver is null
            ? null
            : AccountResolverCheck.Require(resolver);
        _proofs = new(accounts, authority, strong, clock, actorScope, passkeys);
    }

    /// <summary>
    /// After a primary verified by Tasselli or trusted host code. Always
    /// stores a continuation, then either finishes it in the same call (no
    /// second factor needed) or answers SecondFactorRequired. epoch is the
    /// LoginEpoch read before the primary was verified.
    /// </summary>
    public Task<LoginStep> StartAsync(
        AuthenticationSubject subject,
        LoginMethods method,
        DateTimeOffset verifiedAt,
        LoginEpoch epoch,
        LoginStart start,
        CancellationToken ct = default
    ) =>
        StartAsync(
            subject,
            method,
            verifiedAt,
            epoch,
            start,
            null,
            null,
            null,
            null,
            ct
        );

    /// <summary>
    /// A password login result from PasswordCredentialService: Succeeded and
    /// SecondFactorRequired start the continuation; Blocked answers
    /// Authentication.AccountBlocked at once without a factor and only after
    /// the factor with one; Failed answers Authentication.InvalidCredentials
    /// and Throttled Authentication.AttemptsExceeded.
    /// </summary>
    public Task<LoginStep> StartAsync(
        PasswordLoginResult result,
        LoginStart start,
        CancellationToken ct = default
    ) => StartAsync(result, null, start, ct);

    /// <summary>OIDC callback: stores a continuation and returns its token without finishing; FinishAsync replaces it with the finish request's options.</summary>
    public async Task<string> StartDeferredAsync(
        AuthenticationSubject subject,
        LoginMethods method,
        DateTimeOffset verifiedAt,
        LoginEpoch epoch,
        string bindingHash,
        OidcExternalIdentity? external,
        AccountResolution resolution,
        CancellationToken ct = default
    )
    {
        ArgumentNullException.ThrowIfNull(resolution);
        CheckPrimary(subject, method, epoch);
        if (
            bindingHash is not { Length: 64 }
            || resolution.Subject != subject
            || !Enum.IsDefined(resolution.Status)
        )
        {
            throw Error("Authentication.InvalidInput");
        }
        // The callback request is the primary step: the browser's address,
        // never the provider's. A Deny for a subject without a factor is a
        // rejected provider login.
        LoginAccessState? access = await StepAccessAsync(
            null,
            false,
            subject,
            method,
            ct
        );
        if (
            LoginAccess.Denies(access)
            && !await HasFactorAsync(subject, null, ct)
        )
        {
            throw Error("Authentication.ExternalRejected");
        }
        DateTimeOffset now = _clock.GetUtcNow();
        (LoginContinuation continuation, string token) = New(
            subject,
            method,
            verifiedAt,
            epoch,
            bindingHash,
            StrongAuthenticationMethods.None,
            now
        );
        await Continuations()
            .CreateAsync(
                continuation with
                {
                    ExternalIdentity = external,
                    Resolution = resolution,
                    Deferred = true,
                    Access = access,
                },
                ct
            );
        return token;
    }

    /// <summary>Finishes a continuation that needs no second factor, or answers SecondFactorRequired.</summary>
    public async Task<LoginStep> FinishAsync(
        string continuation,
        LoginStart start,
        CancellationToken ct = default
    )
    {
        using Activity? activity = StartLogin("finish", null, null);
        try
        {
            return Outcome(
                activity,
                await FinishCoreAsync(continuation, start, ct)
            );
        }
        catch (Exception error)
            when (AuthenticationActivities.Fail(activity, error))
        {
            throw;
        }
    }

    /// <summary>Totp or Recovery as the second factor; reserves an attempt right before the code is verified.</summary>
    public async Task<LoginStep> CompleteSecondFactorAsync(
        string continuation,
        StrongAuthenticationMethods method,
        string code,
        LoginStart start,
        CancellationToken ct = default
    )
    {
        using Activity? activity = StartLogin("second_factor", null, method);
        try
        {
            return Outcome(
                activity,
                await CompleteSecondFactorCoreAsync(
                    continuation,
                    method,
                    code,
                    start,
                    ct
                )
            );
        }
        catch (Exception error)
            when (AuthenticationActivities.Fail(activity, error))
        {
            throw;
        }
    }

    /// <summary>Begins the passkey second factor; the attempt is reserved here and the completion must name this challenge.</summary>
    public Task<AuthenticationOptions> BeginPasskeySecondFactorAsync(
        string continuation,
        SessionClient client,
        CancellationToken ct = default
    ) => BeginPasskeySecondFactorAsync(continuation, client, null, ct);

    /// <summary>As above, with the client network for the pair and network limits; the completion should pass the same network in LoginStart.</summary>
    public async Task<AuthenticationOptions> BeginPasskeySecondFactorAsync(
        string continuation,
        SessionClient client,
        string? networkPartition,
        CancellationToken ct = default
    )
    {
        ArgumentNullException.ThrowIfNull(client);
        (LoginContinuation current, _) = await OpenAsync(
            continuation,
            client,
            null,
            ct
        );
        RequireOffered(current, StrongAuthenticationMethods.Passkey);
        DateTimeOffset now = _clock.GetUtcNow();
        AuthenticationPolicy? blockedPolicy = await OverrideAsync(current, ct);
        Acquired acquired = await AcquireAsync(
            current.Subject,
            networkPartition,
            now,
            ct
        );
        AuthenticationOptions options = await _actorScope.RunAsAsync(
            Actor(current, client),
            () =>
                _proofs.BeginVerificationAsync(
                    StrongAuthenticationMethods.Passkey,
                    AuthenticationPurpose.Login,
                    current.Epoch,
                    blockedPolicy,
                    ct
                )
        );
        await ReserveAsync(
            current,
            options.ChallengeId,
            null,
            now,
            acquired,
            ct
        );
        return options;
    }

    public async Task<LoginStep> CompletePasskeySecondFactorAsync(
        string continuation,
        string challengeId,
        string credentialJson,
        LoginStart start,
        CancellationToken ct = default
    )
    {
        using Activity? activity = StartLogin(
            "second_factor",
            null,
            StrongAuthenticationMethods.Passkey
        );
        try
        {
            return Outcome(
                activity,
                await CompletePasskeySecondFactorCoreAsync(
                    continuation,
                    challengeId,
                    credentialJson,
                    start,
                    ct
                )
            );
        }
        catch (Exception error)
            when (AuthenticationActivities.Fail(activity, error))
        {
            throw;
        }
    }

    /// <summary>Begins the device key second factor of a native client's continuation (the factor must be among the methods offered). The attempt is reserved here and the completion must name this challenge. A key id the subject has not enrolled on this client is Authentication.MethodUnavailable.</summary>
    public async Task<DeviceKeyChallenge> BeginDeviceKeySecondFactorAsync(
        string continuation,
        SessionClient client,
        string keyId,
        string? networkPartition,
        CancellationToken ct = default
    )
    {
        ArgumentNullException.ThrowIfNull(client);
        (LoginContinuation current, _) = await OpenAsync(
            continuation,
            client,
            null,
            ct
        );
        RequireOffered(current, StrongAuthenticationMethods.DeviceKey);
        DateTimeOffset now = _clock.GetUtcNow();
        AuthenticationPolicy? blockedPolicy = await OverrideAsync(current, ct);
        Acquired acquired = await AcquireAsync(
            current.Subject,
            networkPartition,
            now,
            ct
        );
        DeviceKeyChallenge challenge = await _actorScope.RunAsAsync(
            Actor(current, client),
            () =>
                _proofs.BeginDeviceKeyLoginAsync(
                    keyId,
                    current.Epoch,
                    blockedPolicy,
                    ct
                )
        );
        await ReserveAsync(
            current,
            challenge.ChallengeId,
            null,
            now,
            acquired,
            ct
        );
        return challenge;
    }

    /// <summary>Completes the device key second factor with the base64url ASN.1 DER signature of the message. A device key never offers a remembered factor: LoginStart.RememberFactor is Authentication.InvalidInput.</summary>
    public async Task<LoginStep> CompleteDeviceKeySecondFactorAsync(
        string continuation,
        string challengeId,
        string signature,
        LoginStart start,
        CancellationToken ct = default
    )
    {
        using Activity? activity = StartLogin(
            "second_factor",
            null,
            StrongAuthenticationMethods.DeviceKey
        );
        try
        {
            return Outcome(
                activity,
                await CompleteDeviceKeySecondFactorCoreAsync(
                    continuation,
                    challengeId,
                    signature,
                    start,
                    ct
                )
            );
        }
        catch (Exception error)
            when (AuthenticationActivities.Fail(activity, error))
        {
            throw;
        }
    }

    // RFC 0011: a new approval of a browser's continuation (the factor must be
    // among the methods offered). It spends one of the continuation's attempts,
    // which stays spent when the code is refused or expires, and it replaces
    // the continuation's previous approval.
    internal async Task<DeviceKeyApprovalStarted> BeginDeviceKeyApprovalSecondFactorAsync(
        string continuation,
        SessionClient client,
        string? networkPartition,
        IPAddress? requester,
        bool wake,
        CancellationToken ct = default
    )
    {
        ArgumentNullException.ThrowIfNull(client);
        (LoginContinuation current, _) = await OpenAsync(
            continuation,
            client,
            null,
            ct
        );
        RequireOffered(current, StrongAuthenticationMethods.DeviceKeyApproval);
        DateTimeOffset now = _clock.GetUtcNow();
        AuthenticationPolicy? blockedPolicy = await OverrideAsync(current, ct);
        Acquired acquired = await AcquireAsync(
            current.Subject,
            networkPartition,
            now,
            ct
        );
        AuthenticationActor actor = Actor(current, client);
        DeviceKeyApprovalStarted started = await _actorScope.RunAsAsync(
            actor,
            () =>
                _proofs.BeginDeviceKeyApprovalLoginAsync(
                    current.Id,
                    current.ExpiresAt,
                    current.Epoch,
                    blockedPolicy,
                    requester,
                    ct
                )
        );
        await ReserveAsync(
            current,
            started.ApprovalId,
            null,
            now,
            acquired,
            ct
        );
        await _proofs.RefuseReplacedApprovalAsync(current.ChallengeId, ct);
        DeviceKeyApprovalTelemetry.Requested(DeviceKeyApprovalPurpose.SignIn);
        return await _proofs.AnnounceApprovalAsync(
            started,
            current.ChallengeId,
            wake,
            ct
        );
    }

    // The browser's poll of an approval. While the app has not approved, it
    // spends nothing and leaves the reservation as it is, so polls never
    // conflict; the poll that redeems the approval completes the continuation.
    // A retry with the requestId of that poll gets the same session without
    // reading the approval.
    internal async Task<DeviceKeyApprovalLogin> CompleteDeviceKeyApprovalSecondFactorAsync(
        string continuation,
        string approvalId,
        LoginStart start,
        CancellationToken ct = default
    )
    {
        using Activity? activity = StartLogin(
            "second_factor",
            null,
            StrongAuthenticationMethods.DeviceKeyApproval
        );
        try
        {
            DeviceKeyApprovalLogin answer =
                await CompleteDeviceKeyApprovalSecondFactorCoreAsync(
                    continuation,
                    approvalId,
                    start,
                    ct
                );
            Outcome(activity, answer.Step?.Status);
            return answer;
        }
        catch (Exception error)
            when (AuthenticationActivities.Fail(activity, error))
        {
            throw;
        }
    }

    // No admission registered for a runtime identity: refused.
    internal static async Task<bool> IsActiveAsync(
        IExternalAccountAdmission? admission,
        ExternalAccountNamespace account,
        CancellationToken ct
    ) => admission is not null && await admission.IsActiveAsync(account, ct);

    // OIDC callback, no linked account: the validated identity behind a
    // single-use registration handle bound to the client context. The rows
    // share the continuation table under one placeholder subject outside
    // every product authority (one account row for all of them), and the
    // secret is hashed under its own prefix, so a handle never opens as a
    // login continuation and a continuation token never redeems as a handle.
    internal async Task<(
        string Handle,
        DateTimeOffset ExpiresAt
    )> StartRegistrationAsync(
        OidcExternalIdentity identity,
        string bindingHash,
        CancellationToken ct
    )
    {
        ArgumentNullException.ThrowIfNull(identity);
        if (
            bindingHash is not { Length: 64 }
            || RegistrationSubject.Authority == _strong.Authority
        )
        {
            throw Error("Authentication.InvalidInput");
        }
        DateTimeOffset now = _clock.GetUtcNow();
        var id = Guid.NewGuid();
        string secret = AuthenticationRules.Token();
        // The finish checks the login age against StepUpMaximumAge from the
        // provider login, so a later handle would only redeem into a 401.
        DateTimeOffset expires = now + _identity.OidcRegistrationLifetime;
        if (identity.VerifiedAt + _identity.StepUpMaximumAge < expires)
        {
            expires = identity.VerifiedAt + _identity.StepUpMaximumAge;
        }
        if (expires <= now)
        {
            throw Error("Authentication.InvalidInput");
        }
        await Continuations()
            .CreateAsync(
                new LoginContinuation(
                    id,
                    RegistrationHash(secret),
                    RegistrationSubject,
                    _session.ApplicationId,
                    bindingHash,
                    LoginMethods.ExternalProvider,
                    identity.VerifiedAt,
                    new(0, 0, 0),
                    StrongAuthenticationMethods.None,
                    now,
                    expires
                )
                {
                    ExternalIdentity = identity,
                },
                ct
            );
        return (
            Base64Url.EncodeToString(id.ToByteArray()) + "." + secret,
            expires
        );
    }

    // One reserve with a limit of one attempt is the single winner; every
    // failure is InvalidProof.
    internal async Task<OidcExternalIdentity> RedeemRegistrationAsync(
        string handle,
        SessionClient client,
        CancellationToken ct
    )
    {
        (
            LoginContinuation current,
            OidcExternalIdentity identity,
            DateTimeOffset now
        ) = await OpenRegistrationAsync(handle, client, ct);
        if (
            await Continuations()
                .TryReserveAttemptAsync(
                    current.Id,
                    current.Version,
                    RegistrationChallenge,
                    null,
                    now,
                    RegistrationAttempts,
                    ct
                )
            is null
        )
        {
            throw Error("Authentication.InvalidProof");
        }
        await Continuations()
            .DiscardAsync(current.Id, now, CancellationToken.None);
        return identity;
    }

    // The checks of the redeem without its writes. A reserved attempt whose
    // redeem never finished leaves a handle nobody can redeem, so the look
    // refuses what the reserve would.
    internal async Task<(
        OidcExternalIdentity Identity,
        DateTimeOffset ExpiresAt
    )> PeekRegistrationAsync(
        string handle,
        SessionClient client,
        CancellationToken ct
    )
    {
        (LoginContinuation current, OidcExternalIdentity identity, _) =
            await OpenRegistrationAsync(handle, client, ct);
        return current.Attempts < RegistrationAttempts
            ? (identity, current.ExpiresAt)
            : throw Error("Authentication.InvalidProof");
    }

    // read: the account PasswordCredentialService read before the hash, used
    // in place of the reads that follow while it is the result's subject at
    // the result's epoch. The epoch check, the account version CAS of the
    // completion and RetryReadAsync refuse it once anything moved.
    internal Task<LoginStep> StartAsync(
        PasswordLoginResult result,
        AuthenticationAccount? read,
        LoginStart start,
        CancellationToken ct
    )
    {
        ArgumentNullException.ThrowIfNull(result);
        switch (result.Status)
        {
            case PasswordLoginStatus.Failed:
                throw Refused(
                    new StrongAuthenticationException(
                        "Authentication.InvalidCredentials"
                    )
                );
            case PasswordLoginStatus.Throttled:
                throw Refused(
                    new StrongAuthenticationException(
                        "Authentication.AttemptsExceeded"
                    )
                    {
                        RetryAfterSeconds = result.RetryAfterSeconds ?? 1,
                    }
                );
            case PasswordLoginStatus.Blocked when !result.HasSecondFactor:
                throw Refused(Blocked(result.BlockedReason));
        }
        if (
            result
            is not {
                Subject: { } subject,
                VerifiedAt: { } verifiedAt,
                Epoch: { } epoch,
            }
        )
        {
            throw new ArgumentException(
                "The password login result carries no verified subject.",
                nameof(result)
            );
        }
        return StartAsync(
            subject,
            LoginMethods.Password,
            verifiedAt,
            epoch,
            start,
            result.Status == PasswordLoginStatus.Blocked
                ? new AccountResolution(
                    subject,
                    AccountResolutionStatus.Blocked
                )
                {
                    Reason = result.BlockedReason,
                }
                : null,
            null,
            null,
            result.Proof,
            ct,
            read: read is not null
            && read.Subject == subject
            && read.SecurityVersion == epoch.SecurityVersion
            && read.SessionVersion == epoch.SessionVersion
            && read.CredentialVersion == epoch.CredentialVersion
                ? read
                : null
        );
    }

    internal async Task<LoginStep> StartAsync(
        AuthenticationSubject subject,
        LoginMethods method,
        DateTimeOffset verifiedAt,
        LoginEpoch epoch,
        LoginStart start,
        AccountResolution? resolution,
        OidcExternalIdentity? external,
        string? emailLinkLogin,
        AuthenticationTicket? minted,
        CancellationToken ct,
        (Guid Id, string Secret)? token = null,
        LoginAccessState? carried = null,
        bool laterStep = false,
        AuthenticationAccount? read = null
    )
    {
        // The finish of a deferred login is traced by FinishAsync.
        using Activity? activity = laterStep
            ? null
            : StartLogin("primary", method, null);
        try
        {
            return Outcome(
                activity,
                await StartCoreAsync(
                    subject,
                    method,
                    verifiedAt,
                    epoch,
                    start,
                    resolution,
                    external,
                    emailLinkLogin,
                    minted,
                    token,
                    carried,
                    laterStep,
                    read,
                    ct
                )
            );
        }
        catch (Exception error)
            when (AuthenticationActivities.Fail(activity, error))
        {
            throw;
        }
    }

    /// <summary>
    /// Discoverable passkey login through proofs, run as the anonymous
    /// actor. A subject IAuthenticationAccountResolver.ResolveSubjectAsync
    /// reports as blocked is checked as an active one is (the same factor
    /// offer and assurance), so an assertion that would not sign in answers
    /// as for an active subject; one that would answers
    /// Authentication.AccountBlocked, with no proof and no session.
    /// </summary>
    internal async Task<AuthenticationTicket> CompletePasskeyLoginAsync(
        StrongAuthenticationService proofs,
        string challengeId,
        string credentialJson,
        CancellationToken ct
    ) =>
        (
            await CompletePasskeySignInAsync(
                proofs,
                challengeId,
                credentialJson,
                ct
            )
        ).Proof;

    /// <summary>CompletePasskeyLoginAsync with the ZoneStepUp zone of its one step, for the session it starts: the login is that single request.</summary>
    internal async Task<(
        AuthenticationTicket Proof,
        string? StepUpZoneId
    )> CompletePasskeySignInAsync(
        StrongAuthenticationService proofs,
        string challengeId,
        string credentialJson,
        CancellationToken ct
    )
    {
        AccountResolution? resolution = null;
        string? zone = null;
        AuthenticationSubject? resolvedDecoy = null;
        Guid decoyEntry = Guid.Empty;
        AuthenticationTicket? proof;
        try
        {
            proof = await proofs.CompletePasskeyLoginAsync(
                challengeId,
                credentialJson,
                async (subject, token) =>
                {
                    AccountResolution? resolved = _resolver is null
                        ? null
                        : await _resolver.ResolveSubjectAsync(subject, token);
                    if (Decoys.TryMatchSubject(subject, out Guid matched))
                    {
                        resolvedDecoy = subject;
                        decoyEntry = matched;
                    }
                    if (
                        resolved is null
                        || !PasswordCredentialService.Blocked(resolved, subject)
                    )
                    {
                        return null;
                    }
                    resolution = resolved;
                    return await BlockedPolicyAsync(subject, token);
                },
                ct
            );
        }
        catch (Exception) when (resolvedDecoy is not null)
        {
            ReportDecoy(
                AuthenticationAttemptMethod.Passkey,
                AuthenticationAttemptOutcome.Rejected,
                resolvedDecoy,
                decoyEntry,
                null
            );
            throw;
        }
        if (resolvedDecoy is not null)
        {
            ReportDecoy(
                AuthenticationAttemptMethod.Passkey,
                AuthenticationAttemptOutcome.ProofVerified,
                resolvedDecoy,
                decoyEntry,
                null
            );
        }
        // The passkey is the factor: judged once the assertion resolved the
        // subject, before any session, and before a block is told.
        AuthenticationSubject asserted = proof?.Subject ?? resolution!.Subject;
        if (
            Access is not null
            && await Access.EvaluateAsync(asserted, LoginMethods.Passkey, ct)
                is { } access
        )
        {
            if (access.Decision.Outcome == AccessOutcome.Deny)
            {
                Access.SignalDeny(asserted);
                throw AuthenticationPolicyEvaluator.Denied();
            }
            zone = access.StepUpZoneId;
            // A passkey without user verification is a Primary login: below
            // what RequireMultiFactor asks, as an authority that asked it
            // would refuse it.
            if (
                proof is not null
                && LoginAccess.RequiresMultiFactor(access.Decision.Outcome)
                && !LoginAccess.TookSecondFactor(proof.Assurance)
            )
            {
                throw Error("Authentication.AssuranceInsufficient");
            }
        }
        if (proof is not null)
        {
            return (proof, zone);
        }
        await _accounts.RecordLoginBlockedAsync(
            _strong.Authority,
            resolution!.Subject,
            _clock.GetUtcNow(),
            ct
        );
        throw Blocked(resolution!.Reason);
    }

    internal static void CheckStart(LoginStart start)
    {
        ArgumentNullException.ThrowIfNull(start);
        ArgumentNullException.ThrowIfNull(start.Client);
        AuthenticationRules.Text(start.Client.Binding, 256);
        // The session's own rule for request ids, checked before anything
        // is hashed or stored.
        if (
            start.RequestId is not { Length: 43 } id
            || id.Any(value =>
                !char.IsAsciiLetterOrDigit(value) && value is not ('-' or '_')
            )
        )
        {
            throw Error("Authentication.InvalidInput");
        }
        if (
            start.ProductContext is { } context
            && (
                context.ValueKind != JsonValueKind.Object
                // The form the store protects: the default encoder escapes
                // non-ASCII and HTML characters, which can grow raw text 6x.
                || Encoding.UTF8.GetByteCount(JsonSerializer.Serialize(context))
                    > MaximumProductContextBytes
            )
        )
        {
            throw Error("Authentication.InvalidInput");
        }
    }

    // The row as the reserve left it. Every other change moves Version,
    // except a release of the request digest that the reserve overwrites,
    // so the version it matched pins the rest of current.
    internal static LoginContinuation Reserved(
        LoginContinuation current,
        string challengeId,
        string? requestHash,
        DateTimeOffset now
    ) =>
        current with
        {
            Version = checked(current.Version + 1),
            Attempts = current.Attempts + 1,
            ChallengeId = challengeId,
            ReserveRequestHash = requestHash,
            ReservedAt = new DateTimeOffset(now.UtcTicks, TimeSpan.Zero),
        };

    private async Task<LoginStep> FinishCoreAsync(
        string continuation,
        LoginStart start,
        CancellationToken ct
    )
    {
        CheckStart(start);
        (LoginContinuation current, LoginStep? replayed) = await OpenAsync(
            continuation,
            start.Client,
            start,
            ct
        );
        if (replayed is not null)
        {
            return replayed;
        }
        LoginAccessState? access = current.Access;
        if (current.Deferred)
        {
            // The finish request is a step of its own: judged again, and the
            // stricter of it and the callback applies.
            access = await StepAccessAsync(
                current.Access,
                true,
                current.Subject,
                current.PrimaryMethod,
                ct
            );
            current = current with { Access = access };
            if (
                LoginAccess.Denies(access)
                && !await HasFactorAsync(current.Subject, start.Client, ct)
            )
            {
                await Continuations()
                    .DiscardAsync(
                        current.Id,
                        _clock.GetUtcNow(),
                        CancellationToken.None
                    );
                throw NoFactorDenied(current.PrimaryMethod);
            }
        }
        StrongAuthenticationMethods deferredMethods = current.Deferred
            ? await MethodsAsync(
                current.Subject,
                current.VerifiedAt,
                current.Epoch,
                start.Client,
                start.DeviceKey,
                current.Resolution,
                access,
                null,
                ct
            )
            : StrongAuthenticationMethods.None;
        if (
            current.Deferred
            && deferredMethods != StrongAuthenticationMethods.None
        )
        {
            // A second factor is needed: a new continuation carries the
            // finish request's options (the payload is written once). Only
            // the caller that wins the reserve replaces it.
            DateTimeOffset now = _clock.GetUtcNow();
            string requestHash = RequestHash(start.RequestId);
            RequireNotInFlight(current, requestHash, now);
            if (current.ChallengeId is not null)
            {
                // Another finish already took the handoff.
                throw Error("Authentication.InvalidProof");
            }
            await ReserveAsync(current, "deferred", requestHash, now, null, ct);
            await Continuations().DiscardAsync(current.Id, now, ct);
            return await StartAsync(
                current.Subject,
                current.PrimaryMethod,
                current.VerifiedAt,
                current.Epoch,
                start,
                current.Resolution,
                current.ExternalIdentity,
                current.EmailLinkLogin,
                null,
                ct,
                null,
                access,
                true
            );
        }
        if (
            !current.Deferred
            && current.Methods != StrongAuthenticationMethods.None
        )
        {
            return new(LoginStepStatus.SecondFactorRequired, current.Subject)
            {
                Continuation = continuation,
                ExpiresAt = current.ExpiresAt,
                Methods = current.Methods,
                RememberFactorScope = OfferedScope(
                    current.Access,
                    current.Methods
                ),
            };
        }
        if (current.Deferred && LoginAccess.RequiresMultiFactor(access))
        {
            // No factor to ask for: a restricted session, or a refusal.
            await SetupRestrictionAsync(current.Subject, start.Client, ct);
        }
        // A deferred continuation finishes on its own row, so a retry of a
        // lost response finds the receipt under the token it holds.
        return await FinishPrimaryAsync(current, start, null, ct) with
        {
            Continuation = continuation,
        };
    }

    private async Task<LoginStep> CompleteSecondFactorCoreAsync(
        string continuation,
        StrongAuthenticationMethods method,
        string code,
        LoginStart start,
        CancellationToken ct
    )
    {
        CheckStart(start);
        if (
            method
            is not (
                StrongAuthenticationMethods.Totp
                or StrongAuthenticationMethods.Recovery
            )
        )
        {
            throw Error("Authentication.MethodUnavailable");
        }
        AuthenticationRules.Text(code, 64);
        (LoginContinuation current, LoginStep? replayed) = await OpenAsync(
            continuation,
            start.Client,
            start,
            ct
        );
        if (replayed is not null)
        {
            return replayed;
        }
        RequireOffered(current, method);
        // The factor step is judged again, before any attempt is spent, and
        // the stricter of it and the primary applies after the code verified.
        LoginAccessState? access = await StepAccessAsync(
            current.Access,
            true,
            current.Subject,
            current.PrimaryMethod,
            ct
        );
        bool decoy = Decoys.TryMatchSubject(current.Subject, out Guid entryId);
        string requestHash = RequestHash(start.RequestId);
        DateTimeOffset now = _clock.GetUtcNow();
        RequireNotInFlight(current, requestHash, now);
        Acquired acquired = await AcquireAsync(
            current.Subject,
            start.NetworkPartition,
            now,
            ct
        );
        AuthenticationActor actor = Actor(current, start.Client);
        bool blocked =
            current.Resolution?.Status == AccountResolutionStatus.Blocked;
        AuthenticationPolicy? policy = await OverrideAsync(current, ct)
            ?? await RecoveryStandInAsync(
                actor,
                current.Subject,
                method,
                access,
                ct
            );
        AuthenticationOptions challenge = await _actorScope.RunAsAsync(
            actor,
            () =>
                _proofs.BeginVerificationAsync(
                    method,
                    AuthenticationPurpose.Login,
                    current.Epoch,
                    policy,
                    ct
                )
        );
        LoginContinuation reserved = await ReserveAsync(
            current,
            challenge.ChallengeId,
            requestHash,
            now,
            acquired,
            ct
        );
        AuthenticationTicket? proof;
        try
        {
            proof = await _actorScope.RunAsAsync(actor, () =>
                _proofs.CompleteVerificationAsync(
                    challenge.ChallengeId,
                    code,
                    AuthenticationPurpose.Login,
                    current.Epoch,
                    policy,
                    !blocked && !decoy,
                    ct
                )
            );
        }
        catch (StrongAuthenticationException error)
            when (error.Code == "Authentication.InvalidProof")
        {
            // The attempt is spent; the requestId is free again, so the
            // client can resubmit it with the correct code.
            if (decoy)
            {
                ReportDecoy(
                    AuthenticationAttemptMethod.SecondFactor,
                    AuthenticationAttemptOutcome.Rejected,
                    current.Subject,
                    entryId,
                    start.NetworkPartition
                );
            }
            await Continuations()
                .TryReleaseRequestAsync(
                    current.Id,
                    reserved.Version,
                    CancellationToken.None
                );
            throw;
        }
        if (decoy)
        {
            // Reached only when the code verified. Nothing was minted, and a
            // decoy never signs in: the code is answered, and its request
            // released, as a wrong one.
            ReportDecoy(
                AuthenticationAttemptMethod.SecondFactor,
                AuthenticationAttemptOutcome.ProofVerified,
                current.Subject,
                entryId,
                start.NetworkPartition
            );
            await Continuations()
                .TryReleaseRequestAsync(
                    current.Id,
                    reserved.Version,
                    CancellationToken.None
                );
            throw Error("Authentication.InvalidProof");
        }
        await ReleaseAsync(acquired.Released, now);
        // The local challenge, not the re-read row, which a concurrent
        // caller may have reserved since.
        return await RememberAsync(
            await CompleteAsync(
                reserved,
                challenge.ChallengeId,
                proof,
                start,
                access,
                ct
            ),
            current,
            method,
            start,
            access,
            ct
        );
    }

    private async Task<LoginStep> CompletePasskeySecondFactorCoreAsync(
        string continuation,
        string challengeId,
        string credentialJson,
        LoginStart start,
        CancellationToken ct
    )
    {
        CheckStart(start);
        AuthenticationRules.Text(challengeId, 128);
        (LoginContinuation current, LoginStep? replayed) = await OpenAsync(
            continuation,
            start.Client,
            start,
            ct
        );
        if (replayed is not null)
        {
            return replayed;
        }
        RequireOffered(current, StrongAuthenticationMethods.Passkey);
        if (
            current.ChallengeId != challengeId
            || current.ReservedAt is not { } reservedAt
        )
        {
            throw Error("Authentication.InvalidProof");
        }
        LoginAccessState? access = await StepAccessAsync(
            current.Access,
            true,
            current.Subject,
            current.PrimaryMethod,
            ct
        );
        AuthenticationPolicy? policy = await OverrideAsync(current, ct);
        bool decoy = Decoys.TryMatchSubject(current.Subject, out Guid entryId);
        AuthenticationTicket? proof;
        try
        {
            proof = await _actorScope.RunAsAsync(
                Actor(current, start.Client),
                () =>
                    _proofs.CompletePasskeyLoginAsync(
                        challengeId,
                        credentialJson,
                        current.Epoch,
                        policy,
                        policy is null && !decoy,
                        ct
                    )
            );
        }
        catch (StrongAuthenticationException) when (decoy)
        {
            ReportDecoy(
                AuthenticationAttemptMethod.SecondFactor,
                AuthenticationAttemptOutcome.Rejected,
                current.Subject,
                entryId,
                start.NetworkPartition
            );
            throw;
        }
        if (decoy)
        {
            // Reached only when the assertion verified; nothing was minted.
            // The refusal path of a failed assertion releases nothing.
            ReportDecoy(
                AuthenticationAttemptMethod.SecondFactor,
                AuthenticationAttemptOutcome.ProofVerified,
                current.Subject,
                entryId,
                start.NetworkPartition
            );
            return await CompleteAsync(
                current,
                challengeId,
                null,
                start,
                access,
                ct
            );
        }
        // The begin acquired the attempt at the time it reserved. Only the
        // subject keys are given back: the begin's network is not stored, so
        // the pair key it took stays counted.
        await ReleaseAsync(Keys(current.Subject, null, false), reservedAt);
        return await RememberAsync(
            await CompleteAsync(current, challengeId, proof, start, access, ct),
            current,
            StrongAuthenticationMethods.Passkey,
            start,
            access,
            ct
        );
    }

    private async Task<LoginStep> CompleteDeviceKeySecondFactorCoreAsync(
        string continuation,
        string challengeId,
        string signature,
        LoginStart start,
        CancellationToken ct
    )
    {
        CheckStart(start);
        AuthenticationRules.Text(challengeId, 128);
        AuthenticationRules.Text(signature, 128);
        // No grant is remembered after a key, and nothing is spent to say so.
        if (start.RememberFactor)
        {
            throw Error("Authentication.InvalidInput");
        }
        (LoginContinuation current, LoginStep? replayed) = await OpenAsync(
            continuation,
            start.Client,
            start,
            ct
        );
        if (replayed is not null)
        {
            return replayed;
        }
        RequireOffered(current, StrongAuthenticationMethods.DeviceKey);
        if (
            current.ChallengeId != challengeId
            || current.ReservedAt is not { } reservedAt
        )
        {
            throw Error("Authentication.InvalidProof");
        }
        LoginAccessState? access = await StepAccessAsync(
            current.Access,
            true,
            current.Subject,
            current.PrimaryMethod,
            ct
        );
        AuthenticationPolicy? policy = await OverrideAsync(current, ct);
        bool decoy = Decoys.TryMatchSubject(current.Subject, out Guid entryId);
        AuthenticationTicket? proof;
        try
        {
            proof = await _actorScope.RunAsAsync(
                Actor(current, start.Client),
                () =>
                    _proofs.CompleteDeviceKeyLoginAsync(
                        challengeId,
                        signature,
                        current.Epoch,
                        policy,
                        policy is null && !decoy,
                        ct
                    )
            );
        }
        catch (StrongAuthenticationException) when (decoy)
        {
            ReportDecoy(
                AuthenticationAttemptMethod.SecondFactor,
                AuthenticationAttemptOutcome.Rejected,
                current.Subject,
                entryId,
                start.NetworkPartition
            );
            throw;
        }
        if (decoy)
        {
            // Reached only when the signature verified; nothing was minted.
            ReportDecoy(
                AuthenticationAttemptMethod.SecondFactor,
                AuthenticationAttemptOutcome.ProofVerified,
                current.Subject,
                entryId,
                start.NetworkPartition
            );
            return await CompleteAsync(
                current,
                challengeId,
                null,
                start,
                access,
                ct
            );
        }
        // As the passkey: the begin took the attempt, and only the subject
        // keys go back.
        await ReleaseAsync(Keys(current.Subject, null, false), reservedAt);
        return await CompleteAsync(
            current,
            challengeId,
            proof,
            start,
            access,
            ct
        );
    }

    private async Task<DeviceKeyApprovalLogin> CompleteDeviceKeyApprovalSecondFactorCoreAsync(
        string continuation,
        string approvalId,
        LoginStart start,
        CancellationToken ct
    )
    {
        CheckStart(start);
        AuthenticationRules.Text(approvalId, 128);
        // As a device key: no grant is remembered after an approval.
        if (start.RememberFactor)
        {
            throw Error("Authentication.InvalidInput");
        }
        (LoginContinuation current, LoginStep? replayed) = await OpenAsync(
            continuation,
            start.Client,
            start,
            ct
        );
        if (replayed is not null)
        {
            return Redeemed(replayed);
        }
        RequireOffered(current, StrongAuthenticationMethods.DeviceKeyApproval);
        AuthenticationPolicy? policy = await OverrideAsync(current, ct);
        bool decoy = Decoys.TryMatchSubject(current.Subject, out Guid entryId);
        LoginAccessState? access = current.Access;
        DeviceKeyApprovalPoll poll;
        try
        {
            // An approval the continuation no longer names is refused there,
            // not here: the browser is told that a newer code replaced it.
            poll = await _actorScope.RunAsAsync(
                Actor(current, start.Client),
                () =>
                    _proofs.PollDeviceKeyApprovalLoginAsync(
                        approvalId,
                        current.Id,
                        current.Epoch,
                        policy,
                        policy is null && !decoy,
                        ct,
                        // Judged once, by the poll that redeems: a poll that
                        // only waits is no step of the login.
                        async () =>
                            access = await StepAccessAsync(
                                current.Access,
                                true,
                                current.Subject,
                                current.PrimaryMethod,
                                ct
                            )
                    )
            );
        }
        catch (StrongAuthenticationException) when (decoy)
        {
            // An id the continuation does not name spent no attempt.
            if (current.ChallengeId == approvalId)
            {
                ReportDecoy(
                    AuthenticationAttemptMethod.SecondFactor,
                    AuthenticationAttemptOutcome.Rejected,
                    current.Subject,
                    entryId,
                    start.NetworkPartition
                );
            }
            throw;
        }
        catch (StrongAuthenticationException error)
            when (error.Code
                    is "Authentication.ApprovalRefused"
                        or "Authentication.InvalidProof"
            )
        {
            // A poll that lost to the one that redeemed: the same requestId
            // gets its session, any other is InvalidProof and never told of a
            // refusal. An open continuation keeps the answer of the approval.
            (_, LoginStep? won) = await OpenAsync(
                continuation,
                start.Client,
                start,
                ct
            );
            if (won is not null)
            {
                return Redeemed(won);
            }
            throw;
        }
        if (poll.Status != DeviceKeyApprovalStatus.Consumed)
        {
            return new(poll.Status, poll.RetryAfterSeconds, null);
        }
        if (decoy)
        {
            // Reached only when the approval was signed; nothing was minted.
            ReportDecoy(
                AuthenticationAttemptMethod.SecondFactor,
                AuthenticationAttemptOutcome.ProofVerified,
                current.Subject,
                entryId,
                start.NetworkPartition
            );
        }
        else if (current.ReservedAt is { } reservedAt)
        {
            // As the passkey: the begin took the attempt, and only the
            // subject keys go back.
            await ReleaseAsync(Keys(current.Subject, null, false), reservedAt);
        }
        // From here a failure leaves a spent approval and an open
        // continuation: the browser needs a new code, and never gets two
        // sessions.
        return Redeemed(
            await CompleteAsync(
                current,
                approvalId,
                poll.Ticket,
                start,
                access,
                ct
            )
        );

        static DeviceKeyApprovalLogin Redeemed(LoginStep step) =>
            new(DeviceKeyApprovalStatus.Consumed, 0, step);
    }

    private async Task<LoginStep> StartCoreAsync(
        AuthenticationSubject subject,
        LoginMethods method,
        DateTimeOffset verifiedAt,
        LoginEpoch epoch,
        LoginStart start,
        AccountResolution? resolution,
        OidcExternalIdentity? external,
        string? emailLinkLogin,
        AuthenticationTicket? minted,
        (Guid Id, string Secret)? token,
        LoginAccessState? carried,
        bool laterStep,
        AuthenticationAccount? read,
        CancellationToken ct
    )
    {
        CheckStart(start);
        CheckPrimary(subject, method, epoch);
        // Judged before anything about the account is read, so a policy that
        // cannot be read is 503 for every primary alike.
        LoginAccessState? access = await StepAccessAsync(
            carried,
            laterStep,
            subject,
            method,
            ct
        );
        if (
            LoginAccess.Denies(access)
            && !await HasFactorAsync(subject, start.Client, ct)
        )
        {
            // A Deny for a subject without a factor answers as the primary's
            // rejection, whether or not the account is blocked.
            throw NoFactorDenied(method);
        }
        StrongAuthenticationMethods methods = await MethodsAsync(
            subject,
            verifiedAt,
            epoch,
            start.Client,
            start.DeviceKey,
            resolution,
            access,
            read,
            ct
        );
        if (
            methods == StrongAuthenticationMethods.None
            && LoginAccess.RequiresMultiFactor(access)
        )
        {
            // No factor to ask for: a restricted session, or a refusal now.
            await SetupRestrictionAsync(subject, start.Client, ct);
        }
        DateTimeOffset now = _clock.GetUtcNow();
        (LoginContinuation created, string issued) = New(
            subject,
            method,
            verifiedAt,
            epoch,
            AuthenticationRules.Hash(start.Client.Binding),
            methods,
            now,
            token
        );
        created = created with
        {
            Persistent = start.Persistent,
            ProductContext = start.ProductContext,
            ExternalIdentity = external,
            EmailLinkLogin = emailLinkLogin,
            Resolution = resolution,
            Access = access,
        };
        if (read is not null && methods == StrongAuthenticationMethods.None)
        {
            // The password endpoint signs in here and never sends the token
            // out, so nobody could present this continuation again.
            return await FinishPrimaryAsync(
                created,
                start,
                minted,
                ct,
                read,
                false
            );
        }
        if (
            read is not null
            && Continuations() is ILoginContinuationShortcuts store
        )
        {
            await store.CreateAsync(created, true, ct);
        }
        else
        {
            await Continuations().CreateAsync(created, ct);
        }
        if (methods != StrongAuthenticationMethods.None)
        {
            // A remembered factor the client presented may stand for the
            // second factor; anything that does not hold asks for it.
            if (
                await RememberedLoginAsync(
                    created,
                    start,
                    resolution,
                    access,
                    ct
                ) is
                { } remembered
            )
            {
                return remembered with { Continuation = issued };
            }
            return new(LoginStepStatus.SecondFactorRequired, subject)
            {
                Continuation = issued,
                ExpiresAt = created.ExpiresAt,
                Methods = methods,
                RememberFactorScope = OfferedScope(access, methods),
            };
        }
        // The token lets a caller resend after a lost response.
        return await FinishPrimaryAsync(created, start, minted, ct, read) with
        {
            Continuation = issued,
        };
    }

    // Queued by the observer, never awaited: no I/O on the match path.
    private void ReportDecoy(
        AuthenticationAttemptMethod method,
        AuthenticationAttemptOutcome outcome,
        AuthenticationSubject subject,
        Guid entryId,
        string? networkPartition
    ) =>
        Decoys.Report(
            new(method, outcome, _clock.GetUtcNow())
            {
                Subject = subject,
                Decoy = true,
                DecoyEntryId = entryId,
                NetworkPartition = networkPartition,
            }
        );

    // The second factors to ask for; None when the primary is enough. A
    // blocked subject gets the offer an active one with these factors gets,
    // or the block at once when it has no usable factor.
    private async Task<StrongAuthenticationMethods> MethodsAsync(
        AuthenticationSubject subject,
        DateTimeOffset verifiedAt,
        LoginEpoch epoch,
        SessionClient client,
        string? namedKey,
        AccountResolution? resolution,
        LoginAccessState? access,
        AuthenticationAccount? read,
        CancellationToken ct
    )
    {
        bool force = Forced(access);
        bool blocked = resolution?.Status == AccountResolutionStatus.Blocked;
        AuthenticationAccount account = await AccountAsync(subject, read, ct);
        StrongAuthenticationMethods enrolled =
            (account.Totp is null ? default : StrongAuthenticationMethods.Totp)
            | (
                account.Passkeys.IsDefaultOrEmpty || !_passkeys
                    ? default
                    : StrongAuthenticationMethods.Passkey
            )
            | (
                account.RecoveryHashes.IsDefaultOrEmpty
                    ? default
                    : StrongAuthenticationMethods.Recovery
            );
        (StrongAuthenticationMethods key, bool keyRequired) =
            await DeviceKeyOfferAsync(account, client, namedKey, access, ct);
        StrongAuthenticationMethods methods;
        if (blocked && LoginAccess.Denies(access))
        {
            // Under a Deny the offer is the factor set the password service
            // judged the subject by, whatever the blocked offer: the Deny
            // refuses after the factor, and the block is never told.
            methods =
                await FactorsAsync(account, client, ct)
                | (
                    enrolled
                    & _strong.Methods
                    & StrongAuthenticationMethods.Recovery
                );
        }
        else if (blocked)
        {
            // The same offer an active subject with these factors gets, so
            // nothing before the factor tells the two apart.
            AuthenticationPolicy blockedPolicy = await BlockedPolicyAsync(
                subject,
                ct
            );
            StrongAuthenticationMethods forced = Forced(access)
                ? await FactorsAsync(account, client, ct)
                : StrongAuthenticationMethods.None;
            // The key the access policy asks of an active subject.
            key |= forced & KeyFactors;
            methods =
                (enrolled | key) & blockedPolicy.Methods & _strong.Methods;
            if (keyRequired)
            {
                methods &= await KeyRequiredFactorsAsync(subject, ct);
            }
            else if (
                account.Totp is null
                && account.Passkeys.IsDefaultOrEmpty
                && forced == StrongAuthenticationMethods.None
            )
            {
                // With no TOTP or passkey the authority asks an active
                // subject for Primary: a key the device only named is
                // offered alone, without the recovery codes.
                methods &= ~StrongAuthenticationMethods.Recovery;
            }
            if (
                account.Totp is null
                    && account.Passkeys.IsDefaultOrEmpty
                    && key == StrongAuthenticationMethods.None
                || (methods & SecondFactors) == 0
            )
            {
                throw Blocked(resolution!.Reason);
            }
        }
        else
        {
            AuthenticationPolicy policy = await _authority.AuthorizeAsync(
                new(
                    subject,
                    client.Binding,
                    verifiedAt,
                    AuthenticationAssurance.Primary,
                    epoch.SecurityVersion
                )
                {
                    ClientId = NativeClientId(client),
                },
                subject,
                AuthenticationOperation.Login,
                ct
            );
            methods = AuthenticationRules.Meets(
                AuthenticationAssurance.Primary,
                policy.RequiredAssurance
            )
                ? force
                    ? await ForcedAsync(
                        account,
                        client,
                        enrolled,
                        policy,
                        access,
                        ct
                    )
                    : StrongAuthenticationMethods.None
                : enrolled & policy.Methods & _strong.Methods & SecondFactors;
            // The key the device named, or the one the policy requires of
            // this client, or the approval of a browser; recovery is offered
            // beside a required one.
            methods |= key & policy.Methods & _strong.Methods;
            if (keyRequired && (methods & KeyFactors) != 0)
            {
                methods |=
                    enrolled
                    & policy.Methods
                    & _strong.Methods
                    & StrongAuthenticationMethods.Recovery;
                // The key is then the only factor the policy allows: an
                // enrolled factor it no longer allows never stands in for it.
                methods &= await KeyRequiredFactorsAsync(subject, ct);
            }
            if (
                methods == StrongAuthenticationMethods.None
                && !AuthenticationRules.Meets(
                    AuthenticationAssurance.Primary,
                    policy.RequiredAssurance
                )
            )
            {
                throw Error("Authentication.MethodUnavailable");
            }
        }
        return methods;
    }

    // The factors the access policy asks for when the authority asked none:
    // the shared factor set (AllowedFactors still applies) with the enrolled
    // recovery codes. RequireMultiFactor keeps them inside the methods the
    // host's authority offers, and is None when no factor of the set
    // remains: the no-factor path. A Deny offers the whole set, so its
    // factor or no-factor path is the one the password service judged by.
    private async Task<StrongAuthenticationMethods> ForcedAsync(
        AuthenticationAccount account,
        SessionClient client,
        StrongAuthenticationMethods enrolled,
        AuthenticationPolicy policy,
        LoginAccessState? access,
        CancellationToken ct
    )
    {
        StrongAuthenticationMethods factors = await FactorsAsync(
            account,
            client,
            ct
        );
        // Recovery codes stand in for any factor, a device key that is the
        // only one included: the authority asks Primary of such a subject,
        // so the recovery step holds its Login policy to Recovery
        // (RecoveryStandInAsync).
        StrongAuthenticationMethods recovery =
            factors != StrongAuthenticationMethods.None
                ? enrolled & StrongAuthenticationMethods.Recovery
                : default;
        StrongAuthenticationMethods methods =
            (factors | recovery)
            & (LoginAccess.Denies(access) ? SecondFactors : policy.Methods)
            & _strong.Methods
            & SecondFactors;
        return (methods & factors) == StrongAuthenticationMethods.None
            ? StrongAuthenticationMethods.None
            : methods;
    }

    // minted: a Login proof the caller already holds for this subject
    // (the public VerifyLoginAsync mints one); it is spent instead of a new one.
    // stored: false for a continuation only this call knows, which is neither
    // reserved nor consumed.
    private async Task<LoginStep> FinishPrimaryAsync(
        LoginContinuation current,
        LoginStart start,
        AuthenticationTicket? minted,
        CancellationToken ct,
        AuthenticationAccount? read = null,
        bool stored = true
    )
    {
        string requestHash = RequestHash(start.RequestId);
        DateTimeOffset now = _clock.GetUtcNow();
        RequireNotInFlight(current, requestHash, now);
        if (current.ChallengeId is not null)
        {
            // Another finish already reserved the primary attempt.
            throw Error("Authentication.InvalidProof");
        }
        // Reserved before minting, so concurrent finishes mint one proof.
        LoginContinuation reserved = stored
            ? await ReserveAsync(
                current,
                PrimaryChallenge,
                requestHash,
                now,
                null,
                ct
            )
            : current;
        AuthenticationTicket proof =
            minted is { } held && held.Subject == current.Subject
                ? held
                : await _actorScope.RunAsAsync(
                    Actor(current, start.Client),
                    () =>
                        _proofs.CompletePrimaryLoginAsync(
                            current.Epoch,
                            ct,
                            read
                        )
                );
        return await CompleteAsync(
            reserved,
            PrimaryChallenge,
            proof,
            start,
            current.Access,
            ct,
            stored: stored
        );
    }

    // After the factor (or the primary) verified: a blocked subject is told
    // now; otherwise the continuation is consumed with its receipt and the
    // session starts.
    private async Task<LoginStep> CompleteAsync(
        LoginContinuation current,
        string challengeId,
        AuthenticationTicket? proof,
        LoginStart start,
        LoginAccessState? access,
        CancellationToken ct,
        DateTimeOffset? absoluteLimit = null,
        bool stored = true
    )
    {
        if (LoginAccess.Denies(access))
        {
            // The factor verified (or none was asked for): the Deny of the
            // strictest step refuses now, before a block is told, the
            // continuation is spent and no proof is redeemed.
            await Continuations()
                .DiscardAsync(
                    current.Id,
                    _clock.GetUtcNow(),
                    CancellationToken.None
                );
            if (challengeId == PrimaryChallenge)
            {
                throw NoFactorDenied(current.PrimaryMethod);
            }
            Access?.SignalDeny(current.Subject);
            throw AuthenticationPolicyEvaluator.Denied();
        }
        if (current.Resolution?.Status == AccountResolutionStatus.Blocked)
        {
            await Continuations()
                .DiscardAsync(
                    current.Id,
                    _clock.GetUtcNow(),
                    CancellationToken.None
                );
            throw Blocked(current.Resolution.Reason);
        }
        if (proof is null)
        {
            throw Error("Authentication.InvalidProof");
        }
        // A runtime provider disabled or changed since its callback ends
        // the login, after a second factor as well.
        if (
            current.ExternalIdentity?.ExternalAccount is { } account
            && !await IsActiveAsync(ExternalAccounts, account, ct)
        )
        {
            await Continuations()
                .DiscardAsync(
                    current.Id,
                    _clock.GetUtcNow(),
                    CancellationToken.None
                );
            throw Error("Authentication.MethodUnavailable");
        }
        DateTimeOffset now = _clock.GetUtcNow();
        if (
            stored
            && !await Continuations()
                .TryConsumeAsync(
                    current.Id,
                    challengeId,
                    RequestHash(start.RequestId),
                    proof.Token,
                    now + _session.RetryWindow,
                    now,
                    ct
                )
        )
        {
            // A concurrent call on the same continuation won.
            throw Error("Authentication.InvalidProof");
        }
        return await SignInAsync(
            current,
            challengeId != PrimaryChallenge,
            proof.Token,
            start,
            access,
            ct,
            absoluteLimit
        );
    }

    private async Task<LoginStep> SignInAsync(
        LoginContinuation current,
        bool secondFactor,
        string proof,
        LoginStart start,
        LoginAccessState? access,
        CancellationToken ct,
        DateTimeOffset? absoluteLimit = null
    )
    {
        // A login that must have a factor and has none gets the setup
        // restriction, from the strictest decision of its steps.
        SessionRestrictionPolicy? forced =
            !secondFactor && LoginAccess.RequiresMultiFactor(access)
                ? await SetupRestrictionAsync(current.Subject, start.Client, ct)
                : null;
        // A deferred continuation stored no options; the finish request
        // (or its retry) carries them.
        _flow.Set(
            current.PrimaryMethod,
            secondFactor,
            current.ExternalIdentity,
            current.EmailLinkLogin,
            current.Deferred ? start.ProductContext : current.ProductContext
        );
        SessionGrant grant = await _sessions.LoginWithInformationAsync(
            current.Subject,
            proof,
            start.RequestId,
            start.Client,
            start.LoginInformation,
            new SessionLoginOptions
            {
                Persistent = current.Deferred
                    ? start.Persistent
                    : current.Persistent,
                ForcedRestriction = forced,
                AbsoluteLimit = absoluteLimit,
                StepUpZoneId = access?.StepUpZoneId,
            },
            ct
        );
        return new(LoginStepStatus.SignedIn, current.Subject) { Grant = grant };
    }

    // The 5.2 check order: token, binding, application, consumed (receipt),
    // expiry, epoch. A caller without the token or the client binding spends
    // nothing.
    private async Task<(LoginContinuation, LoginStep?)> OpenAsync(
        string token,
        SessionClient client,
        LoginStart? retry,
        CancellationToken ct
    )
    {
        if (
            !OneTimeIntentService.TryParse(
                token,
                out Guid id,
                out string secret
            )
        )
        {
            throw Error("Authentication.InvalidProof");
        }
        LoginContinuation? current = await Continuations().FindAsync(id, ct);
        if (
            current is null
            || !Same(current.TokenHash, TokenHash(secret))
            || !Same(
                current.BindingHash,
                AuthenticationRules.Hash(client.Binding)
            )
            || current.ApplicationId != _session.ApplicationId
        )
        {
            throw Error("Authentication.InvalidProof");
        }
        DateTimeOffset now = _clock.GetUtcNow();
        if (current.ConsumedAt is not null)
        {
            if (
                retry is not null
                && current.ReceiptRequestHash is { } receipt
                && current.ReceiptProof is { } proof
                && current.ReceiptUntil > now
                && Same(receipt, RequestHash(retry.RequestId))
            )
            {
                // A lost response: the session store replays the grant of
                // this proof and requestId, or starts the session if the
                // first call died before it. The replaying request is a step
                // of its own, judged and folded as any other.
                bool secondFactor = current.ChallengeId != PrimaryChallenge;
                LoginAccessState? access = await StepAccessAsync(
                    current.Access,
                    true,
                    current.Subject,
                    current.PrimaryMethod,
                    ct
                );
                if (LoginAccess.Denies(access))
                {
                    if (!secondFactor)
                    {
                        throw NoFactorDenied(current.PrimaryMethod);
                    }
                    Access?.SignalDeny(current.Subject);
                    throw AuthenticationPolicyEvaluator.Denied();
                }
                if (
                    !secondFactor
                    && LoginAccess.RequiresMultiFactor(access)
                    && !LoginAccess.RequiresMultiFactor(current.Access)
                )
                {
                    // A store replay returns the session as it started, so
                    // a factor first required now cannot restrict it.
                    throw Error("Authentication.MfaLoginRequired");
                }
                return (
                    current,
                    await SignInAsync(
                        current,
                        secondFactor,
                        proof,
                        retry,
                        access,
                        ct
                    )
                );
            }
            throw Error("Authentication.InvalidProof");
        }
        if (current.ExpiresAt <= now)
        {
            throw Error("Authentication.InvalidProof");
        }
        AuthenticationAccount account = await AccountAsync(
            current.Subject,
            null,
            ct
        );
        if (
            account.SecurityVersion != current.Epoch.SecurityVersion
            || account.SessionVersion != current.Epoch.SessionVersion
            || account.CredentialVersion != current.Epoch.CredentialVersion
        )
        {
            await Continuations()
                .DiscardAsync(current.Id, now, CancellationToken.None);
            throw Error("Authentication.InvalidProof");
        }
        return (current, null);
    }

    // Check order as for continuations (token, binding, application,
    // unconsumed, unexpired): a caller without the handle or the client
    // binding learns and spends nothing. Reads only.
    private async Task<(
        LoginContinuation Row,
        OidcExternalIdentity Identity,
        DateTimeOffset Now
    )> OpenRegistrationAsync(
        string handle,
        SessionClient client,
        CancellationToken ct
    )
    {
        ArgumentNullException.ThrowIfNull(client);
        if (
            !OneTimeIntentService.TryParse(
                handle,
                out Guid id,
                out string secret
            )
        )
        {
            throw Error("Authentication.InvalidProof");
        }
        LoginContinuation? current = await Continuations().FindAsync(id, ct);
        if (
            current is null
            || !Same(current.TokenHash, RegistrationHash(secret))
            || !Same(
                current.BindingHash,
                AuthenticationRules.Hash(client.Binding)
            )
            || current.ApplicationId != _session.ApplicationId
            || current.Subject != RegistrationSubject
            || current.ExternalIdentity is not { } identity
        )
        {
            throw Error("Authentication.InvalidProof");
        }
        DateTimeOffset now = _clock.GetUtcNow();
        return current.ConsumedAt is null && current.ExpiresAt > now
            ? (current, identity, now)
            : throw Error("Authentication.InvalidProof");
    }

    // A loser re-reads: the same requestId still in flight is a double
    // submit (409, retry later with the same requestId); anything else is a
    // spent, raced or exhausted continuation.
    private async Task<LoginContinuation> ReserveAsync(
        LoginContinuation current,
        string challengeId,
        string? requestHash,
        DateTimeOffset now,
        Acquired? acquired,
        CancellationToken ct
    )
    {
        LoginContinuation? reserved = Continuations()
            is ILoginContinuationShortcuts store
            ? await store.TryReserveAsync(
                current.Id,
                current.Version,
                challengeId,
                requestHash,
                now,
                MaximumAttempts,
                ct
            )
                ? Reserved(current, challengeId, requestHash, now)
                : null
            : await Continuations()
                .TryReserveAttemptAsync(
                    current.Id,
                    current.Version,
                    challengeId,
                    requestHash,
                    now,
                    MaximumAttempts,
                    ct
                );
        if (reserved is not null)
        {
            return reserved;
        }
        // No code was checked, so every attempt taken for it goes back.
        if (acquired is not null)
        {
            await ReleaseAsync(acquired.All, now);
        }
        LoginContinuation? fresh = await Continuations()
            .FindAsync(current.Id, ct);
        if (
            requestHash is not null
            && fresh is { ConsumedAt: null, ReserveRequestHash: { } winner }
            && Same(winner, requestHash)
        )
        {
            throw Error("Authentication.Conflict");
        }
        throw Error("Authentication.InvalidProof");
    }

    private void RequireNotInFlight(
        LoginContinuation current,
        string requestHash,
        DateTimeOffset now
    )
    {
        if (
            current.ReserveRequestHash is { } inFlight
            && current.ReservedAt is { } at
            && now - at < _strong.VerificationLifetime
            && Same(inFlight, requestHash)
        )
        {
            throw Error("Authentication.Conflict");
        }
    }

    private static void RequireOffered(
        LoginContinuation current,
        StrongAuthenticationMethods method
    )
    {
        if ((current.Methods & method) == 0)
        {
            throw Error("Authentication.MethodUnavailable");
        }
    }

    private async Task<Acquired> AcquireAsync(
        AuthenticationSubject subject,
        string? networkPartition,
        DateTimeOffset now,
        CancellationToken ct
    )
    {
        string? network = PasswordCredentialService.Network(networkPartition);
        ActionLimitKey[] all = Keys(subject, network, true);
        Result admitted = await Limiter().TryAcquireAsync(all, now, ct);
        if (admitted.IsFailure)
        {
            throw new StrongAuthenticationException(
                "Authentication.AttemptsExceeded"
            )
            {
                RetryAfterSeconds = PasswordCredentialService.RetryAfter(
                    admitted.Error
                ),
            };
        }
        return new(all, Keys(subject, network, false));
    }

    // Subject and pair keys are given back on success; the network key
    // stays counted.
    private ActionLimitKey[] Keys(
        AuthenticationSubject subject,
        string? network,
        bool withNetwork
    )
    {
        string key = AuthenticationRules.SubjectKey(subject);
        List<ActionLimitKey> keys =
        [
            .. _identity.SecondFactorSubjectLimits.Select(limit =>
                PasswordCredentialService.Key("mfa.login.subject", key, limit)
            ),
        ];
        if (network is not null)
        {
            keys.Add(
                PasswordCredentialService.Key(
                    "mfa.login.pair",
                    AuthenticationRules.Hash(key + "\0" + network),
                    _identity.SecondFactorPairLimit
                )
            );
            if (withNetwork)
            {
                keys.Add(
                    PasswordCredentialService.Key(
                        "password.network",
                        AuthenticationRules.Hash(network),
                        _networkLimit
                    )
                );
            }
        }
        return [.. keys];
    }

    // Best effort and not cancellable, as the password name release.
    private async Task ReleaseAsync(
        ActionLimitKey[] keys,
        DateTimeOffset acquiredAt
    )
    {
        try
        {
            await Limiter()
                .ReleaseAsync(keys, acquiredAt, CancellationToken.None);
        }
        catch (Exception error) when (error is not OperationCanceledException)
        {
            ReleaseFailures.Add(1);
        }
    }

    private (LoginContinuation Continuation, string Token) New(
        AuthenticationSubject subject,
        LoginMethods method,
        DateTimeOffset verifiedAt,
        LoginEpoch epoch,
        string bindingHash,
        StrongAuthenticationMethods methods,
        DateTimeOffset now,
        (Guid Id, string Secret)? token = null
    )
    {
        // An email link continuation reuses the link's id and secret, so a
        // retry with the same link finds it (6.5).
        Guid id = token?.Id ?? Guid.NewGuid();
        string secret = token?.Secret ?? AuthenticationRules.Token();
        return (
            new(
                id,
                TokenHash(secret),
                subject,
                _session.ApplicationId,
                bindingHash,
                method,
                verifiedAt,
                epoch,
                methods,
                now,
                now + _identity.EffectiveContinuationLifetime
            ),
            Base64Url.EncodeToString(id.ToByteArray()) + "." + secret
        );
    }

    // A blocked subject's factor is verified without asking the authority,
    // which may deny a blocked subject before the code is even checked.
    private async Task<AuthenticationPolicy?> OverrideAsync(
        LoginContinuation current,
        CancellationToken ct
    ) =>
        current.Resolution?.Status == AccountResolutionStatus.Blocked
            ? await BlockedPolicyAsync(current.Subject, ct)
            : null;

    // RFC 0006: an access policy that needs a factor asks a device key of a
    // subject whose only factor it is, and a recovery code stands in for the
    // key as it does under required MFA. The authority asks Primary of that
    // subject, which a recovery code does not meet, so for this step alone
    // its Login policy is held to Recovery; null leaves the authority to it.
    private async Task<AuthenticationPolicy?> RecoveryStandInAsync(
        AuthenticationActor actor,
        AuthenticationSubject subject,
        StrongAuthenticationMethods method,
        LoginAccessState? access,
        CancellationToken ct
    )
    {
        if (method != StrongAuthenticationMethods.Recovery || !Forced(access))
        {
            return null;
        }
        AuthenticationPolicy policy = await _authority.AuthorizeAsync(
            actor,
            subject,
            AuthenticationOperation.Login,
            ct
        );
        return policy.RequiredAssurance == AuthenticationAssurance.Primary
            ? policy with
            {
                RequiredAssurance = AuthenticationAssurance.Recovery,
            }
            : null;
    }

    // The Login row of TasselliAuthenticationPolicy, from the same
    // per-subject MfaPolicy the active path resolves, so blocked and active
    // subjects are offered the same factors. A host authority whose Login
    // policy differs (Primary for a subject with factors, say) is not asked
    // here, so there the two offers can differ before the second factor.
    private async Task<AuthenticationPolicy> BlockedPolicyAsync(
        AuthenticationSubject subject,
        CancellationToken ct
    )
    {
        bool recovery = _evaluator is { } evaluator
            ? (
                await evaluator.MfaPolicyAsync(subject, ct)
            ).AllowRecoverySessions
            : _identity.AllowRecoverySessions;
        return new(
            (
                _identity.StepUpMethods
                | (_strong.Methods & KeyFactors)
                | (recovery ? StrongAuthenticationMethods.Recovery : default)
            ) & SecondFactors,
            AuthenticationAssurance.Recovery,
            false,
            false,
            _identity.StepUpMaximumAge,
            _session.ApplicationId
        );
    }

    private static AuthenticationActor Actor(
        LoginContinuation current,
        SessionClient client
    ) =>
        new(
            current.Subject,
            client.Binding,
            current.VerifiedAt,
            AuthenticationAssurance.Primary,
            current.Epoch.SecurityVersion
        )
        {
            ClientId = NativeClientId(client),
        };

    private void CheckPrimary(
        AuthenticationSubject subject,
        LoginMethods method,
        LoginEpoch epoch
    )
    {
        ArgumentNullException.ThrowIfNull(subject);
        ArgumentNullException.ThrowIfNull(epoch);
        if (
            method
                is not (
                    LoginMethods.Password
                    or LoginMethods.ExternalProvider
                    or LoginMethods.EmailLink
                )
            || subject.Authority != _strong.Authority
        )
        {
            throw Error("Authentication.InvalidInput");
        }
        AuthenticationRules.SubjectKey(subject);
    }

    // This step's Login decision folded into the state the continuation
    // kept; the state alone when access is not active for the request. A
    // later step without a stored state is a continuation from before the
    // upgrade: judged alone, and it can share no zone.
    private async Task<LoginAccessState?> StepAccessAsync(
        LoginAccessState? stored,
        bool laterStep,
        AuthenticationSubject subject,
        LoginMethods method,
        CancellationToken ct
    ) =>
        Access is not null
        && await Access.EvaluateAsync(subject, method, ct) is { } result
            ? LoginAccess.Fold(stored, !laterStep, result)
            : stored;

    // The remembered factor of RFC 0002 at a primary step that would ask
    // for a second factor: when the client presented one and every
    // condition holds, the login finishes now as a MultiFactor session whose
    // method is the remembered factor kind and whose authentication time is
    // the older of the primary and the factor. Null when it does not count,
    // and then nothing differs from a login that presented none.
    private async Task<LoginStep?> RememberedLoginAsync(
        LoginContinuation created,
        LoginStart start,
        AccountResolution? resolution,
        LoginAccessState? access,
        CancellationToken ct
    )
    {
        if (
            Remembered is not { Active: true } remembered
            || !start.UseRememberedFactor
            || start.RememberedFactor is null
        )
        {
            return null;
        }
        // A login that asks for a device key or an approval counts a grant only
        // for a kind the subject's AllowedFactors lists, so a TOTP grant never
        // replaces a key that is the only allowed factor.
        StrongAuthenticationMethods offered = created.Methods;
        if ((offered & KeyFactors) != 0)
        {
            offered &=
                await AllowedFactorsAsync(created.Subject, ct)
                | StrongAuthenticationMethods.Recovery;
        }
        RememberedFactorGrant? grant = await remembered.TryUseAsync(
            created.Subject,
            start.RememberedFactor,
            access,
            offered,
            created.Epoch,
            resolution?.Status == AccountResolutionStatus.Blocked,
            _identity.SessionMaximumAuthenticationAge,
            ct
        );
        if (grant is null)
        {
            return null;
        }
        DateTimeOffset now = _clock.GetUtcNow();
        LoginContinuation reserved = await ReserveAsync(
            created,
            RememberedChallenge,
            RequestHash(start.RequestId),
            now,
            null,
            ct
        );
        DateTimeOffset authenticatedAt =
            grant.FactorVerifiedAt < created.VerifiedAt
                ? grant.FactorVerifiedAt
                : created.VerifiedAt;
        AuthenticationTicket proof = await _actorScope.RunAsAsync(
            Actor(created, start.Client),
            () =>
                _proofs.CompleteRememberedLoginAsync(
                    created.Epoch,
                    grant,
                    authenticatedAt,
                    ct
                )
        );
        // The session ends with the grant that admitted it.
        return await CompleteAsync(
            reserved,
            RememberedChallenge,
            proof,
            start,
            access,
            ct,
            grant.ExpiresAt
        );
    }

    // The scope a TOTP or passkey of this login may ask to remember, the
    // same whatever the access outcome and the subject's roles.
    private string? OfferedScope(
        LoginAccessState? access,
        StrongAuthenticationMethods methods
    ) => Remembered?.OfferedScope(access, methods);

    // After a TOTP or passkey login that started a session, a grant when the
    // client asked and the policy allows it; a replayed response never
    // carries one, as the secret is shown once.
    private async Task<LoginStep> RememberAsync(
        LoginStep step,
        LoginContinuation current,
        StrongAuthenticationMethods method,
        LoginStart start,
        LoginAccessState? access,
        CancellationToken ct
    )
    {
        if (
            !start.RememberFactor
            || Remembered is null
            || step
                is not {
                    Status: LoginStepStatus.SignedIn,
                    Grant: { Replayed: false } grant,
                }
            || await Remembered.IssueAsync(
                current.Subject,
                current.Epoch,
                access,
                method,
                grant.Session.Authentication.AuthenticatedAt,
                ct
            )
                is not { } issued
        )
        {
            return step;
        }
        return step with
        {
            RememberedFactor = new(issued.Secret, issued.ExpiresAt),
        };
    }

    // The access policy needs a factor: RequireMultiFactor, or a Deny that
    // is answered only after the factor, so a subject with a factor never
    // learns the zone from its password.
    private static bool Forced(LoginAccessState? access) =>
        LoginAccess.RequiresMultiFactor(access) || LoginAccess.Denies(access);

    // The factors the access policy can ask of the subject, the set the
    // password service judged the Deny with; None without access.
    private async Task<StrongAuthenticationMethods> FactorsAsync(
        AuthenticationAccount account,
        SessionClient? client,
        CancellationToken ct
    ) =>
        Access is null
            ? StrongAuthenticationMethods.None
            : await Access.FactorsAsync(account, NativeClientId(client), ct);

    private async Task<bool> HasFactorAsync(
        AuthenticationSubject subject,
        SessionClient? client,
        CancellationToken ct
    ) =>
        await FactorsAsync(await AccountAsync(subject, null, ct), client, ct)
        != StrongAuthenticationMethods.None;

    // The account of a step, handed to the policy too: a sign-in is judged
    // by the factors of the account, not by the summary of its row.
    private async Task<AuthenticationAccount> AccountAsync(
        AuthenticationSubject subject,
        AuthenticationAccount? read,
        CancellationToken ct
    )
    {
        AuthenticationAccount account = read
            ?? await _accounts.ReadAsync(subject, ct)
            ?? AuthenticationRules.Empty(subject);
        _evaluator?.Opened(account);
        return account;
    }

    // The native client a device key counts on; null for a browser.
    private static string? NativeClientId(SessionClient? client) =>
        client is { Profile: SessionProfile.Native } ? client.ClientId : null;

    // RFC 0006: the device key a login on this client asks for. Never on a
    // client the option does not list or on a browser, which is asked for an
    // approval instead, and only for a subject that has a key on this client.
    // It is asked when the device names it and AllowLoginSecondFactor is on
    // (an upgrade, never stricter), and always when MFA is required, the
    // policy counts device keys and the key is the subject's only allowed
    // factor: then the key counts for compliance on this client alone, so a
    // Primary session would be a bypass.
    private async Task<(
        StrongAuthenticationMethods Methods,
        bool Required
    )> DeviceKeyOfferAsync(
        AuthenticationAccount account,
        SessionClient client,
        string? named,
        LoginAccessState? access,
        CancellationToken ct
    )
    {
        if (client.Profile == SessionProfile.Browser)
        {
            return await ApprovalOfferAsync(account, client, access, ct);
        }
        if (
            DeviceKeys is not { } support
            || NativeClientId(client) is not { } clientId
            || !support.Options.Clients.Contains(
                clientId,
                StringComparer.Ordinal
            )
            || !account.DeviceKeys.Any(key => key.ClientId == clientId)
        )
        {
            return (StrongAuthenticationMethods.None, false);
        }
        if (
            _evaluator is { } evaluator
            && await evaluator.DeviceKeyRequiredAsync(
                account.Subject,
                clientId,
                ct
            )
        )
        {
            return (StrongAuthenticationMethods.DeviceKey, true);
        }
        return
            support.Options.AllowLoginSecondFactor
            && named is not null
            && account.DeviceKeys.Any(key =>
                key.ClientId == clientId && key.Id == named
            )
            ? (StrongAuthenticationMethods.DeviceKey, false)
            : (StrongAuthenticationMethods.None, false);
    }

    // RFC 0011: the approval a browser login asks for, of a subject whose
    // policy allows it and whose key a listed client holds. It is asked only
    // when required MFA or the access policy asks for a factor, beside any
    // other the subject has, never because the subject has a key. Required as
    // for the key: MFA is required and no other enrolled factor is allowed.
    private async Task<(
        StrongAuthenticationMethods Methods,
        bool Required
    )> ApprovalOfferAsync(
        AuthenticationAccount account,
        SessionClient client,
        LoginAccessState? access,
        CancellationToken ct
    )
    {
        if (
            DeviceKeys is not { Approvals: not null } support
            || !DeviceKeySupport.HasListedKey(account, support.Options.Clients)
            || _evaluator is not { } evaluator
        )
        {
            return (StrongAuthenticationMethods.None, false);
        }
        (bool asked, bool only) = await evaluator.ApprovalLoginAsync(
            account.Subject,
            ct
        );
        return asked ? (StrongAuthenticationMethods.DeviceKeyApproval, only)
            : Forced(access)
                ? (
                    await FactorsAsync(account, client, ct)
                        & StrongAuthenticationMethods.DeviceKeyApproval,
                    false
                )
            : (StrongAuthenticationMethods.None, false);
    }

    // The factor kinds the subject's MFA policy counts.
    private async Task<StrongAuthenticationMethods> AllowedFactorsAsync(
        AuthenticationSubject subject,
        CancellationToken ct
    ) =>
        _evaluator is { } evaluator
            ? (await evaluator.MfaPolicyAsync(subject, ct)).AllowedFactors
            : _identity.Mfa.AllowedFactors;

    // What a login that requires the device key, or the approval it signs, may
    // offer: that factor, the recovery codes beside it and the kinds the
    // policy allows, which by then hold no TOTP or passkey of the subject.
    private async Task<StrongAuthenticationMethods> KeyRequiredFactorsAsync(
        AuthenticationSubject subject,
        CancellationToken ct
    ) =>
        await AllowedFactorsAsync(subject, ct)
        | KeyFactors
        | StrongAuthenticationMethods.Recovery;

    // The restriction of a login the access policy asks a factor of when the
    // subject has none: a SetupRequired session while the host issues them,
    // otherwise Authentication.MfaSetupRequired.
    private async Task<SessionRestrictionPolicy> SetupRestrictionAsync(
        AuthenticationSubject subject,
        SessionClient client,
        CancellationToken ct
    )
    {
        bool restrict = _identity.Mfa.RestrictSetupRequiredSessions;
        TimeSpan lifetime = _identity.Mfa.SetupSessionLifetime;
        if (_evaluator is { } evaluator)
        {
            MfaPolicy mfa = await evaluator.MfaPolicyAsync(subject, ct);
            restrict = mfa.RestrictSetupRequiredSessions;
            lifetime = mfa.SetupSessionLifetime;
        }
        return restrict
            ? new(SessionRestrictionKind.SetupRequired, lifetime)
            : throw StrongAuthenticationException.MfaSetupRequired(
                Access is not null
                    && await Access.FactorElsewhereAsync(
                        subject,
                        NativeClientId(client),
                        ct
                    )
            );
    }

    // A Deny for a subject without a factor answers as a wrong credential
    // of the primary that was used; nothing says a zone refused it.
    private static StrongAuthenticationException NoFactorDenied(
        LoginMethods method
    ) =>
        Error(
            method == LoginMethods.Password
                ? "Authentication.InvalidCredentials"
                : "Authentication.InvalidProof"
        );

    private ILoginContinuationStore Continuations() =>
        _continuations
        ?? throw new InvalidOperationException(
            "The Tasselli login flow needs an ILoginContinuationStore, for example AddTasselliLoginContinuationStore or AddTasselliPasswordStore."
        );

    private IAuthenticationAttemptLimiter Limiter() =>
        _limiter
        ?? throw new InvalidOperationException(
            "The Tasselli login flow needs an IAuthenticationAttemptLimiter, for example AddTasselliPasswordStore."
        );

    private static string TokenHash(string secret) =>
        AuthenticationRules.Hash("login-continuation:" + secret);

    private static string RegistrationHash(string secret) =>
        AuthenticationRules.Hash("oidc-registration:" + secret);

    private static string RequestHash(string requestId) =>
        AuthenticationRules.Hash("login-request:" + requestId);

    private static bool Same(string left, string right) =>
        CryptographicOperations.FixedTimeEquals(
            Encoding.ASCII.GetBytes(left),
            Encoding.ASCII.GetBytes(right)
        );

    private static Activity? StartLogin(
        string step,
        LoginMethods? method,
        StrongAuthenticationMethods? factor
    )
    {
        Activity? activity = AuthenticationActivities.Source.StartActivity(
            AuthenticationActivities.Login
        );
        activity?.SetTag("tasselli.login.step", step);
        if (method is { } primary)
        {
            activity?.SetTag("tasselli.login.method", primary.ToString());
        }
        if (factor is { } second)
        {
            activity?.SetTag("tasselli.login.factor", second.ToString());
        }
        return activity;
    }

    private static LoginStep Outcome(Activity? activity, LoginStep step)
    {
        Outcome(activity, step.Status);
        return step;
    }

    // Null is a step that still waits for the second factor.
    private static void Outcome(Activity? activity, LoginStepStatus? status) =>
        activity?.SetTag(
            "tasselli.login.outcome",
            status == LoginStepStatus.SignedIn
                ? "signed_in"
                : "second_factor_required"
        );

    // The password result overload throws before any step runs: the span of
    // that refusal is recorded here.
    private static StrongAuthenticationException Refused(
        StrongAuthenticationException error
    )
    {
        using Activity? activity = StartLogin(
            "primary",
            LoginMethods.Password,
            null
        );
        AuthenticationActivities.Fail(activity, error);
        return error;
    }

    private static StrongAuthenticationException Blocked(string? reason) =>
        new(AccountBlockedError.DefaultCode)
        {
            MappedError = new AccountBlockedError(reason),
        };

    private static StrongAuthenticationException Error(string code) =>
        new(code);

    // The keys taken for one attempt (All) and those a success gives back.
    private sealed record Acquired(
        ActionLimitKey[] All,
        ActionLimitKey[] Released
    );
}
