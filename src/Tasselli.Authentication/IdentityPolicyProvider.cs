using System.Collections.Immutable;
using System.Text;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication.Access;

namespace Tasselli.Authentication;

/// <summary>
/// Default provider over IOptionsMonitor; the options are only its defaults,
/// so configuration-bound options apply on reload. With AddTasselliIdentity
/// and passwords the password settings come from TasselliIdentityOptions.Password.
/// </summary>
public sealed class OptionsIdentityPolicyProvider : IIdentityPolicyProvider
{
    private readonly IOptionsMonitor<PasswordCredentialOptions> _passwords;
    private readonly IOptionsMonitor<TasselliIdentityOptions> _identity;
    private readonly bool _identityPasswords;

    public OptionsIdentityPolicyProvider(
        IOptionsMonitor<PasswordCredentialOptions> passwords,
        IOptionsMonitor<TasselliIdentityOptions> identity
    )
        : this(passwords, identity, false) { }

    internal OptionsIdentityPolicyProvider(
        IOptionsMonitor<PasswordCredentialOptions> passwords,
        IOptionsMonitor<TasselliIdentityOptions> identity,
        bool identityPasswords
    )
    {
        ArgumentNullException.ThrowIfNull(passwords);
        ArgumentNullException.ThrowIfNull(identity);
        _passwords = passwords;
        _identity = identity;
        _identityPasswords = identityPasswords;
    }

    public ValueTask<PasswordPolicy> GetPasswordPolicyAsync(
        IdentityPolicyContext context,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(context);
        PasswordCredentialOptions options = _identityPasswords
            ? _identity.CurrentValue.Password
            : _passwords.CurrentValue;
        StrongAuthenticationMethods allowed = _identity
            .CurrentValue
            .Mfa
            .AllowedFactors;
        // Clamped, never validated against MinimumLength, so every 0.25
        // configuration still starts.
        int minimum =
            (context.EnrolledFactors & allowed & IdentityPolicyRules.Factors)
            != 0
                ? Math.Min(
                    options.MinimumLengthWithSecondFactor,
                    options.MinimumLength
                )
                : options.MinimumLength;
        return ValueTask.FromResult(
            new PasswordPolicy(minimum, options.MaximumLength)
            {
                MinimumCharacterClasses = options.MinimumCharacterClasses,
                Enforcement = options.Enforcement,
                ChangeSessionLifetime = options.ChangeSessionLifetime,
            }
        );
    }

    public ValueTask<MfaPolicy> GetMfaPolicyAsync(
        IdentityPolicyContext context,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(context);
        return ValueTask.FromResult(Mfa(_identity.CurrentValue, context.Roles));
    }

    /// <summary>The MFA policy the options give for these product roles.</summary>
    internal static MfaPolicy Mfa(
        TasselliIdentityOptions options,
        ImmutableArray<string> roles
    )
    {
        TasselliMfaOptions mfa = options.Mfa;
        return new()
        {
            Required =
                mfa.Required
                || !roles.IsDefault
                    && roles.Any(role =>
                        mfa.RequiredRoles.Contains(role, StringComparer.Ordinal)
                    ),
            EnforceFrom = mfa.EnforceFrom,
            AllowedFactors = mfa.AllowedFactors,
            AllowRecoverySessions = options.AllowRecoverySessions,
            AllowRecoveryFactorReplacement =
                options.AllowRecoveryFactorReplacement,
            TenantRoles = mfa.TenantRoles,
            RestrictSetupRequiredSessions = mfa.RestrictSetupRequiredSessions,
            SetupSessionLifetime = mfa.SetupSessionLifetime,
        };
    }
}

public enum PasswordPolicyResult
{
    Accepted,
    TooShort,
    TooLong,
    TooFewCharacterClasses,
    Rejected,
}

/// <summary>
/// Scoped. One place for every password policy decision: resolves the policy
/// for a subject once per request scope, counts Unicode scalar values, then
/// runs every IPasswordCandidateCheck in registration order. An invalid or
/// throwing provider or check fails the call.
/// </summary>
public sealed class PasswordPolicyChecker
{
    private readonly IIdentityPolicyProvider _provider;
    private readonly IStrongAuthenticationStore _accounts;
    private readonly IPasswordCandidateCheck[] _checks;
    private readonly string _applicationId;
    private readonly AuthenticationPolicyEvaluator? _evaluator;

    private readonly Dictionary<
        AuthenticationSubject,
        (PasswordPolicy Policy, IdentityPolicyContext Context)
    > _policies = [];

    private (PasswordPolicy Policy, IdentityPolicyContext Context)? _anonymous;

    private PasswordPolicy? _anonymousWithFactors;

    internal PasswordPolicyChecker(
        IIdentityPolicyProvider provider,
        IStrongAuthenticationStore accounts,
        IEnumerable<IPasswordCandidateCheck> checks,
        string applicationId,
        AuthenticationPolicyEvaluator? evaluator = null
    )
    {
        ArgumentNullException.ThrowIfNull(provider);
        ArgumentNullException.ThrowIfNull(accounts);
        ArgumentNullException.ThrowIfNull(checks);
        _provider = provider;
        _accounts = accounts;
        _checks = [.. checks];
        _applicationId = evaluator?.ApplicationId ?? applicationId ?? "";
        _evaluator = evaluator;
    }

    public async Task<PasswordPolicy> PolicyAsync(
        AuthenticationSubject? subject,
        CancellationToken ct = default
    ) => (await ResolveAsync(subject, ct)).Policy;

    public async Task<PasswordPolicyResult> CheckAsync(
        AuthenticationSubject? subject,
        string candidate,
        CancellationToken ct = default
    )
    {
        (PasswordPolicy policy, IdentityPolicyContext context) =
            await ResolveAsync(subject, ct);
        PasswordPolicyResult result = Measure(candidate, policy);
        if (result == PasswordPolicyResult.Accepted)
        {
            foreach (IPasswordCandidateCheck check in _checks)
            {
                if (!await check.IsAcceptableAsync(candidate, context, ct))
                {
                    result = PasswordPolicyResult.Rejected;
                    break;
                }
            }
        }
        return result;
    }

    // The anonymous policy as a subject with every second factor Enrolled
    // reports would get it: the minimum length the password-policy route
    // reports beside the plain one. A device key is not among them.
    internal async Task<PasswordPolicy> SecondFactorPolicyAsync(
        CancellationToken ct
    ) =>
        _anonymousWithFactors ??= IdentityPolicyRules.Check(
            await _provider.GetPasswordPolicyAsync(
                new(_applicationId)
                {
                    EnrolledFactors =
                        StrongAuthenticationMethods.Totp
                        | StrongAuthenticationMethods.Passkey,
                },
                ct
            )
        );

    /// <summary>CheckAsync that throws PasswordPolicyException for a refused candidate.</summary>
    internal async Task RequireAsync(
        AuthenticationSubject? subject,
        string? candidate,
        CancellationToken ct = default
    )
    {
        PasswordPolicyResult result = await CheckAsync(subject, candidate!, ct);
        if (result != PasswordPolicyResult.Accepted)
        {
            throw new PasswordPolicyException(
                result,
                (await PolicyAsync(subject, ct)).MaximumLength
            );
        }
    }

    /// <summary>The declarative part of the policy; pure.</summary>
    internal static PasswordPolicyResult Measure(
        string? candidate,
        PasswordPolicy policy
    )
    {
        // A UTF-16 length bounds the scalar count from above, and half of it
        // from below, so oversized input is never enumerated.
        if (candidate is null || candidate.Length < policy.MinimumLength)
        {
            return PasswordPolicyResult.TooShort;
        }
        if (candidate.Length > 2 * policy.MaximumLength)
        {
            return PasswordPolicyResult.TooLong;
        }
        int length = 0;
        int classes = 0;
        foreach (Rune rune in candidate.EnumerateRunes())
        {
            length++;
            classes |=
                Rune.IsLower(rune) ? 1
                : Rune.IsUpper(rune) ? 2
                : Rune.IsDigit(rune) ? 4
                : 8;
        }
        return length < policy.MinimumLength ? PasswordPolicyResult.TooShort
            : length > policy.MaximumLength ? PasswordPolicyResult.TooLong
            : int.PopCount(classes) < policy.MinimumCharacterClasses
                ? PasswordPolicyResult.TooFewCharacterClasses
            : PasswordPolicyResult.Accepted;
    }

    private async Task<(
        PasswordPolicy Policy,
        IdentityPolicyContext Context
    )> ResolveAsync(AuthenticationSubject? subject, CancellationToken ct)
    {
        if (subject is null && _anonymous is { } anonymous)
        {
            return anonymous;
        }
        if (
            subject is not null
            && _policies.TryGetValue(
                subject,
                out (PasswordPolicy, IdentityPolicyContext) cached
            )
        )
        {
            return cached;
        }
        IdentityPolicyContext context = new(_applicationId)
        {
            Subject = subject,
        };
        if (subject is not null)
        {
            AuthenticationFactorState factors = _evaluator is { } evaluator
                ? await evaluator.FactorsAsync(subject, ct)
                : await AuthenticationPolicyEvaluator.ReadFactorsAsync(
                    _accounts,
                    subject,
                    ct
                );
            AuthenticationPrincipalFacts? facts = _evaluator is null
                ? null
                : await _evaluator.PrincipalAsync(subject, ct);
            context = context with
            {
                Roles = facts?.Roles ?? [],
                EnrolledFactors = IdentityPolicyRules.Enrolled(factors),
            };
        }
        PasswordPolicy policy = IdentityPolicyRules.Check(
            await _provider.GetPasswordPolicyAsync(context, ct)
        );
        if (subject is null)
        {
            _anonymous = (policy, context);
        }
        else
        {
            _policies[subject] = (policy, context);
        }
        return (policy, context);
    }
}

/// <summary>Ranges every policy result is held to; the same as the options.</summary>
internal static class IdentityPolicyRules
{
    public const StrongAuthenticationMethods Factors =
        StrongAuthenticationMethods.Totp
        | StrongAuthenticationMethods.Passkey
        | StrongAuthenticationMethods.DeviceKey
        | StrongAuthenticationMethods.DeviceKeyApproval;

    public static bool ValidFactors(StrongAuthenticationMethods factors) =>
        factors != StrongAuthenticationMethods.None
        && (factors & ~Factors) == 0;

    // An approval is signed with a device key, so it counts only where the key
    // does.
    public static bool AllowsApproval(StrongAuthenticationMethods factors) =>
        factors.HasFlag(
            StrongAuthenticationMethods.DeviceKey
                | StrongAuthenticationMethods.DeviceKeyApproval
        );

    public static StrongAuthenticationMethods Enrolled(
        AuthenticationFactorState factors
    ) =>
        (factors.HasTotp ? StrongAuthenticationMethods.Totp : default)
        | (
            factors.PasskeyCount > 0
                ? StrongAuthenticationMethods.Passkey
                : default
        );

    public static PasswordPolicy Check(PasswordPolicy? policy) =>
        policy
            is {
                MinimumLength: >= 8 and <= 64,
                MaximumLength: <= 256,
                MinimumCharacterClasses: >= 0 and <= 4,
            }
        && policy.MaximumLength >= policy.MinimumLength
        && Enum.IsDefined(policy.Enforcement)
        && policy.ChangeSessionLifetime >= TimeSpan.FromMinutes(1)
        && policy.ChangeSessionLifetime <= TimeSpan.FromDays(1)
            ? policy
            : throw Invalid();

    public static MfaPolicy Check(MfaPolicy? policy) =>
        policy is not null
        && ValidFactors(policy.AllowedFactors)
        && TasselliMfaOptions.ValidRoles(policy.TenantRoles)
        && policy.SetupSessionLifetime >= TimeSpan.FromMinutes(1)
        && policy.SetupSessionLifetime <= TimeSpan.FromDays(1)
        && (
            policy.AccountChange is not { } change
            || Enum.IsDefined(change.Mode)
                && Enum.IsDefined(change.RemovalLevel)
                && (
                    change.RecentFactorCooldown is not { } cooldown
                    || TasselliAccountChangeOptions.ValidCooldown(cooldown)
                )
        )
            ? policy
            : throw Invalid();

    private static InvalidOperationException Invalid() =>
        new("The identity policy provider returned an invalid policy.");
}

/// <summary>Registered by AddTasselliIdentity with passwords: the default provider then reads TasselliIdentityOptions.Password.</summary>
internal sealed class IdentityPasswordSettings;

internal static class IdentityPolicyRegistration
{
    public static void Add(IServiceCollection services)
    {
        // The Login point of the services that run a login; inactive unless
        // AddTasselliAccess registered the request context.
        LoginAccess.Register(services);
        RememberedFactorAccess.Register(services);
        RelaxedAssurance.Register(services);
        services.TryAddScoped<IIdentityPolicyProvider>(
            provider => new OptionsIdentityPolicyProvider(
                provider.GetRequiredService<
                    IOptionsMonitor<PasswordCredentialOptions>
                >(),
                provider.GetRequiredService<
                    IOptionsMonitor<TasselliIdentityOptions>
                >(),
                provider.GetService<IdentityPasswordSettings>() is not null
            )
        );
    }
}
