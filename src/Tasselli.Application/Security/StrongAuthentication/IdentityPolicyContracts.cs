using System.Collections.Immutable;

namespace Tasselli.Application.Security.StrongAuthentication;

/// <summary>Who a policy is resolved for. Subject null: anonymous forms (reset, policy route) and logins that did not resolve.</summary>
public sealed record IdentityPolicyContext(string ApplicationId)
{
    public AuthenticationSubject? Subject { get; init; }

    /// <summary>Product roles from IAuthenticationFactsSource.GetPrincipalAsync; empty without a facts source or a subject.</summary>
    public ImmutableArray<string> Roles { get; init; } = [];

    /// <summary>Enrolled second factors (Totp, Passkey); None when unknown or anonymous.</summary>
    public StrongAuthenticationMethods EnrolledFactors { get; init; }

    /// <summary>Set inside an impersonation session: the staff subject.</summary>
    public AuthenticationSubject? Actor { get; init; }

    /// <summary>Set only for the tenant MFA check and tenant entries of the authentication state; null elsewhere.</summary>
    public string? TenantId { get; init; }

    public override string ToString() => "[identity policy context]";
}

public enum PasswordPolicyEnforcement
{
    /// <summary>The policy applies to new passwords only.</summary>
    OnChange = 0,

    /// <summary>Also re-checks the password at each successful password login.</summary>
    RequireChangeAtLogin = 1,
}

/// <summary>MinimumLength 8 to 64; MaximumLength MinimumLength to 256; MinimumCharacterClasses 0 to 4. Lengths count Unicode scalar values.</summary>
public sealed record PasswordPolicy(int MinimumLength, int MaximumLength)
{
    /// <summary>Distinct classes among lower-case letter, upper-case letter, decimal digit, other. 0 (default) imposes none (NIST SP 800-63B-4).</summary>
    public int MinimumCharacterClasses { get; init; }

    public PasswordPolicyEnforcement Enforcement { get; init; }

    /// <summary>Lifetime cap of a PasswordChangeRequired session, 1 minute to 1 day.</summary>
    public TimeSpan ChangeSessionLifetime { get; init; } =
        TimeSpan.FromHours(1);
}

/// <summary>The MFA rule for one subject. "For whom" is decided by the provider from the context.</summary>
public sealed record MfaPolicy
{
    public bool Required { get; init; }

    /// <summary>The rule is in force when null or once now reaches it.</summary>
    public DateTimeOffset? EnforceFrom { get; init; }

    /// <summary>Factor kinds that count for compliance and may be newly enrolled: any of Totp, Passkey and DeviceKey. A device key counts only on the native client that owns it, and a subject with no factor enrolls one only when DeviceKey is allowed.</summary>
    public StrongAuthenticationMethods AllowedFactors { get; init; } =
        StrongAuthenticationMethods.Totp | StrongAuthenticationMethods.Passkey;

    /// <summary>Whether recovery codes may sign in (degraded Recovery sessions).</summary>
    public bool AllowRecoverySessions { get; init; } = true;

    /// <summary>A session at Recovery assurance may enroll a factor and then remove a lost one, while AllowRecoverySessions is also true. Recovery codes still regenerate only at MultiFactor. Off by default.</summary>
    public bool AllowRecoveryFactorReplacement { get; init; }

    /// <summary>Tenant roles covered by TenantMfaMode.RequiredForRoles; at most 50.</summary>
    public ImmutableArray<string> TenantRoles { get; init; } = [];

    public bool RestrictSetupRequiredSessions { get; init; } = true;

    /// <summary>1 minute to 1 day.</summary>
    public TimeSpan SetupSessionLifetime { get; init; } = TimeSpan.FromHours(1);

    /// <summary>What authorizes a password change or a factor change for this subject; null uses TasselliIdentityOptions.AccountChange.</summary>
    public AccountChangePolicy? AccountChange { get; init; }
}

/// <summary>What authorizes an account change: a password change, a factor enrollment or removal, or new recovery codes.</summary>
public enum AccountChangeMode
{
    /// <summary>A fresh session of the required level is enough, and the password change needs only the current password.</summary>
    Session = 0,

    /// <summary>Only a step-up proof begun with the accountChange purpose, redeemed once, authorizes the change; the session's own authentication never does.</summary>
    FreshFactor = 1,
}

/// <summary>The level a factor removal asks in FreshFactor mode.</summary>
public enum AccountChangeRemovalLevel
{
    /// <summary>The removed factor's level: PhishingResistant for a user-verified passkey that counts, MultiFactor otherwise.</summary>
    MatchRemoved = 0,

    /// <summary>MultiFactor for every removal.</summary>
    MultiFactor = 1,
}

/// <summary>A subject's or tenant's account change rule. RecentFactorCooldown is Zero or 1 hour to 7 days; null keeps the host's.</summary>
public sealed record AccountChangePolicy(
    AccountChangeMode Mode,
    AccountChangeRemovalLevel RemovalLevel
)
{
    /// <summary>How long a newly enrolled factor cannot remove an older factor stronger than the proof that enrolled it; null keeps the host's.</summary>
    public TimeSpan? RecentFactorCooldown { get; init; }
}

/// <summary>
/// Product policy, resolved on each check and cached only for the request
/// scope. Keep it cheap (an in-memory or cached read). An invalid result is a
/// host bug and throws InvalidOperationException; nothing falls back silently.
/// A registered provider replaces the Tasselli options entirely.
/// </summary>
public interface IIdentityPolicyProvider
{
    ValueTask<PasswordPolicy> GetPasswordPolicyAsync(
        IdentityPolicyContext context,
        CancellationToken cancellationToken
    );

    ValueTask<MfaPolicy> GetMfaPolicyAsync(
        IdentityPolicyContext context,
        CancellationToken cancellationToken
    );
}
