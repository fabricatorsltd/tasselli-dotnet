using System.Collections.Immutable;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Authentication.Access;

// What AddTasselliAccess tells the login flow about RememberedFactor, which
// lives in the AspNetCore package: the lifetime of a grant, the roles that
// never get one and the cap per subject. Absent when the option is off.
internal sealed record RememberedFactorSettings(
    TimeSpan Lifetime,
    ImmutableArray<string> ExcludedRoles,
    int MaximumPerSubject,
    bool AnyNetwork = false
);

// What the registration of AddTasselliAccess leaves for the login flow: the
// settings of the option, or none when it is off. A holder, so that a host
// without the option resolves it as an answer and not as a missing service.
// OnError reports a grant or a refusal row that could not be written, which
// never fails the login; AddTasselliAccess logs it.
internal sealed record RememberedFactorSource(
    RememberedFactorSettings? Settings,
    Action<string, Exception>? OnError = null
);

// The device secret a login issued, shown once. ToString is redacted.
internal sealed record RememberedFactorToken(
    string Secret,
    DateTimeOffset ExpiresAt
)
{
    public override string ToString() => "[remembered factor token]";
}

// The remembered factor of the login flow (RFC 0002, The remembered factor
// inside a zone): whether a login may ask to remember its device, the grant
// it issues after a real TOTP or passkey, and the check of a presented grant
// that lets a primary login skip the second factor. Active only on a Login
// point of a host that registered the option, the store and the policy
// evaluator of AddTasselliAccess; everything else behaves as before.
internal sealed class RememberedFactorAccess
{
    internal const string SecretPurpose = "remembered-factor:";

    internal const string ZoneScope = "zone";

    internal const string AnyNetworkScope = "anyNetwork";

    private const StrongAuthenticationMethods Factors =
        StrongAuthenticationMethods.Totp | StrongAuthenticationMethods.Passkey;

    private readonly LoginAccess _login;
    private readonly RememberedFactorSettings? _settings;
    private readonly IRememberedFactorStore? _store;
    private readonly AuthenticationPolicyEvaluator? _principals;
    private readonly TimeProvider _clock;
    private readonly ISecuritySignalWriter? _signals;
    private readonly Action<string, Exception>? _onError;

    // True on a Login point of a host with the option, a store and its own
    // policy evaluator.
    internal bool Active =>
        _settings is not null
        && _store is not null
        && _login.RelaxationSnapshot is not null;

    internal RememberedFactorAccess(
        LoginAccess login,
        RememberedFactorSettings? settings,
        IRememberedFactorStore? store,
        AuthenticationPolicyEvaluator? principals,
        TimeProvider clock,
        ISecuritySignalWriter? signals,
        Action<string, Exception>? onError = null
    )
    {
        _login = login;
        _settings = settings;
        _store = store;
        _principals = principals;
        _clock = clock;
        _signals = signals;
        _onError = onError;
    }

    internal static void Register(IServiceCollection services) =>
        services.TryAddScoped(provider =>
        {
            RememberedFactorSource? source =
                provider.GetService<RememberedFactorSource>();
            return new RememberedFactorAccess(
                provider.GetRequiredService<LoginAccess>(),
                source?.Settings,
                provider.GetService<IRememberedFactorStore>(),
                provider.GetService<AuthenticationPolicyEvaluator>(),
                provider.GetService<TimeProvider>() ?? TimeProvider.System,
                provider.GetService<ISecuritySignalWriter>(),
                source?.OnError
            );
        });

    /// <summary>The secret the client presented, when it has the shape of one (43 URL-safe characters); anything else is no grant at all, never an error.</summary>
    internal static string? Shaped(string? presented) =>
        presented is { Length: 43 }
        && presented.All(value =>
            char.IsAsciiLetterOrDigit(value) || value is '-' or '_'
        )
            ? presented
            : null;

    internal static string Hash(string secret) =>
        AuthenticationRules.Hash(SecretPurpose + secret);

    /// <summary>The scope a successful factor of this login may ask to remember, or null for none: "zone" when every step so far was inside the same listed zone, "anyNetwork" when it was not and RememberedFactor.AnyNetwork is on. It needs a real TOTP or passkey among the factors offered and nothing else: the folded access outcome and the subject's roles are judged only at issue, so the second-factor answer, which carries it as rememberFactorOffered and rememberFactorScope before a session exists, tells nothing about either. The scope itself tells whether the address is inside a listed zone.</summary>
    internal string? OfferedScope(
        LoginAccessState? access,
        StrongAuthenticationMethods methods
    )
    {
        if (
            !Active
            || access is null
            || (methods & Factors) == StrongAuthenticationMethods.None
        )
        {
            return null;
        }
        if (
            access.RelaxationZoneId is { } zone
            && _login.RelaxationSnapshot!.RelaxationZoneFingerprint(zone)
                is not null
        )
        {
            return ZoneScope;
        }
        return _settings!.AnyNetwork ? AnyNetworkScope : null;
    }

    /// <summary>Issues a grant after a TOTP or passkey login: never after a recovery code, only in a scope the login could be offered, and only when the folded access outcome is Allow and the subject has no excluded role. Returns null for no grant, silently whichever condition failed, and a store that fails never fails the login the session already started.</summary>
    internal async Task<RememberedFactorToken?> IssueAsync(
        AuthenticationSubject subject,
        LoginEpoch epoch,
        LoginAccessState? access,
        StrongAuthenticationMethods method,
        DateTimeOffset factorVerifiedAt,
        CancellationToken cancellationToken
    )
    {
        if (
            method
                is not (
                    StrongAuthenticationMethods.Totp
                    or StrongAuthenticationMethods.Passkey
                )
            || OfferedScope(access, method) is not { } scope
            || access is not { Outcome: (int)AccessOutcome.Allow }
            || await ExcludedAsync(subject, cancellationToken)
        )
        {
            return null;
        }
        string? zone = scope == ZoneScope ? access!.RelaxationZoneId : null;
        string secret = AuthenticationRules.Token();
        try
        {
            RememberedFactorGrant grant = await _store!.IssueAsync(
                new RememberedFactorIssue(
                    subject,
                    Hash(secret),
                    zone,
                    zone is null
                        ? null
                        : _login.RelaxationSnapshot!.RelaxationZoneFingerprint(
                            zone
                        ),
                    method,
                    factorVerifiedAt,
                    factorVerifiedAt + _settings!.Lifetime,
                    epoch.SecurityVersion,
                    epoch.CredentialVersion,
                    _settings.MaximumPerSubject
                ),
                _clock.GetUtcNow(),
                CancellationToken.None
            );
            AccessTelemetry.Relaxation(
                AccessRelaxation.RememberedFactor,
                RelaxationResult.Issued
            );
            return new(secret, grant.ExpiresAt);
        }
#pragma warning disable CA1031 // The session already started: a grant that could not be stored is no grant, never a failed login.
        catch (Exception error)
#pragma warning restore CA1031
        {
            Failed("remembered_issue", error);
            return null;
        }
    }

    /// <summary>
    /// The use of a presented grant at the primary step, after the factors
    /// to ask are known. Returns the grant when every condition holds and
    /// its Used row was written in a transaction that held the grant row;
    /// null otherwise, and then the login asks for its second factor as if
    /// nothing was presented. A grant found but refused is audited under
    /// its owner with the reason. An unknown secret is no row and no audit.
    /// </summary>
    internal async Task<RememberedFactorGrant?> TryUseAsync(
        AuthenticationSubject subject,
        string? presented,
        LoginAccessState? access,
        StrongAuthenticationMethods offered,
        LoginEpoch epoch,
        bool blocked,
        TimeSpan maximumAuthenticationAge,
        CancellationToken cancellationToken
    )
    {
        if (!Active || Shaped(presented) is not { } secret || blocked)
        {
            return null;
        }
        RememberedFactorGrant? grant = await FindAsync(
            secret,
            cancellationToken
        );
        if (grant is null)
        {
            return null;
        }
        DateTimeOffset now = _clock.GetUtcNow();
        RememberedFactorRejection reason = await JudgeAsync(
            grant,
            subject,
            access,
            offered,
            epoch,
            maximumAuthenticationAge,
            now,
            cancellationToken
        );
        if (reason != RememberedFactorRejection.None)
        {
            await RejectAsync(grant, reason, now);
            return null;
        }
        try
        {
            if (!await _store!.RecordUsedAsync(grant, now, cancellationToken))
            {
                // Revoked, expired or erased since it was read: the second
                // factor, with nothing written.
                return null;
            }
        }
        catch (Exception error) when (error is not OperationCanceledException)
        {
            return null;
        }
        AccessTelemetry.Relaxation(
            AccessRelaxation.RememberedFactor,
            RelaxationResult.Used
        );
        return grant;
    }

    // Whether any role of the subject is excluded. A product that cannot
    // give the roles excludes the subject: a role that cannot be read is
    // never assumed absent.
    internal async Task<bool> ExcludedAsync(
        AuthenticationSubject subject,
        CancellationToken cancellationToken
    )
    {
        if (_settings!.ExcludedRoles.IsDefaultOrEmpty)
        {
            return false;
        }
        if (_principals is null)
        {
            return true;
        }
        AuthenticationPrincipalFacts? facts = await _principals.PrincipalAsync(
            subject,
            cancellationToken
        );
        return facts is null
            || facts.Roles.Any(role =>
                _settings.ExcludedRoles.Contains(role, StringComparer.Ordinal)
            );
    }

    /// <summary>tasselli.access.remembered.outside: a grant presented, or a session it admitted refreshed, outside its zone. The subject key only, never a zone network or an address. Best effort.</summary>
    internal static void SignalOutside(
        ISecuritySignalWriter? signals,
        TimeProvider clock,
        AuthenticationSubject subject
    )
    {
        if (signals is null)
        {
            return;
        }
        try
        {
            signals.TryWrite(
                new SecuritySignal(
                    Guid.NewGuid(),
                    SecurityRules.AccessRememberedOutside,
                    SecuritySeverity.Medium,
                    clock.GetUtcNow()
                )
                {
                    SubjectKey = AuthenticationRules.SubjectKey(subject),
                    Detail = "A remembered factor was used outside its zone.",
                }
            );
        }
#pragma warning disable CA1031 // A broken writer never changes the answer; the writer counts what it refuses.
        catch (Exception)
#pragma warning restore CA1031
        { }
    }

    // The first condition that fails, in the order the audit reasons name:
    // expired, version, outside the zone, then every other refusal.
    private async Task<RememberedFactorRejection> JudgeAsync(
        RememberedFactorGrant grant,
        AuthenticationSubject subject,
        LoginAccessState? access,
        StrongAuthenticationMethods offered,
        LoginEpoch epoch,
        TimeSpan maximumAuthenticationAge,
        DateTimeOffset now,
        CancellationToken cancellationToken
    )
    {
        if (grant.Subject != subject || grant.RevokedAt is not null)
        {
            return RememberedFactorRejection.Policy;
        }
        // The age of the factor also bounds the session it would start: the
        // session policy would refuse a login that old on arrival.
        if (
            grant.ExpiresAt <= now
            || grant.FactorVerifiedAt > now
            || now - grant.FactorVerifiedAt > maximumAuthenticationAge
        )
        {
            return RememberedFactorRejection.Expired;
        }
        if (
            grant.SecurityVersion != epoch.SecurityVersion
            || grant.CredentialVersion != epoch.CredentialVersion
        )
        {
            return RememberedFactorRejection.Version;
        }
        if (grant.ZoneId is null)
        {
            // A network-free grant is honored on any address, and only while
            // the option that issued it is on.
            if (!_settings!.AnyNetwork)
            {
                return RememberedFactorRejection.Policy;
            }
        }
        else
        {
            // A zone that is no longer listed, or whose networks changed,
            // voids its grants whatever the address.
            if (
                _login.RelaxationSnapshot!.RelaxationZoneFingerprint(
                    grant.ZoneId
                ) != grant.ZoneFingerprint
            )
            {
                return RememberedFactorRejection.Policy;
            }
            if (!_login.InsideRelaxationZone(grant.ZoneId))
            {
                return RememberedFactorRejection.OutsideZone;
            }
        }
        return
            access?.Outcome == (int)AccessOutcome.Allow
            && (offered & grant.Method) == grant.Method
            && grant.Method
                is StrongAuthenticationMethods.Totp
                    or StrongAuthenticationMethods.Passkey
            && !await ExcludedAsync(subject, cancellationToken)
            ? RememberedFactorRejection.None
            : RememberedFactorRejection.Policy;
    }

    private async Task<RememberedFactorGrant?> FindAsync(
        string secret,
        CancellationToken cancellationToken
    )
    {
        try
        {
            return await _store!.FindAsync(Hash(secret), cancellationToken);
        }
        catch (Exception error) when (error is not OperationCanceledException)
        {
            // A store that cannot answer leaves the second factor.
            return null;
        }
    }

    private async Task RejectAsync(
        RememberedFactorGrant grant,
        RememberedFactorRejection reason,
        DateTimeOffset now
    )
    {
        AccessTelemetry.Relaxation(
            AccessRelaxation.RememberedFactor,
            RelaxationResult.Rejected
        );
        if (reason == RememberedFactorRejection.OutsideZone)
        {
            SignalOutside(_signals, _clock, grant.Subject);
        }
        try
        {
            await _store!.RecordRejectedAsync(
                grant,
                reason,
                now,
                CancellationToken.None
            );
        }
#pragma warning disable CA1031 // A row that cannot be written never changes the answer: the login asks for its second factor.
        catch (Exception error)
#pragma warning restore CA1031
        {
            Failed("remembered_rejected", error);
        }
    }

    // Counted on tasselli.access.audit.errors and reported to the host's
    // log; a reporter that throws changes nothing.
    private void Failed(string operation, Exception error)
    {
        AccessTelemetry.AuditError(operation);
        try
        {
            _onError?.Invoke(operation, error);
        }
#pragma warning disable CA1031 // The reporter never changes the answer of the login.
        catch (Exception)
#pragma warning restore CA1031
        { }
    }
}
