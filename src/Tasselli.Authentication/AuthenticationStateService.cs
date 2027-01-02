using System.Collections.Immutable;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Authentication;

/// <summary>
/// Authentication state, version 2: user ids are lowercase "D" GUID text.
/// Members are only ever added; a breaking change becomes version 3. Enum
/// values are camelCase strings.
/// </summary>
public sealed record AuthenticationStateV2(
    Guid UserId,
    string Authority,
    AuthenticationSessionStateV2 Session,
    bool DegradedRecovery,
    AuthenticationFactorsStateV2 Factors,
    AuthenticationMfaStateV2 Mfa,
    ImmutableArray<string> LoginMethods,
    AuthenticationStepUpStateV2 StepUp,
    AuthenticationReauthenticationStateV2 Reauthentication,
    ImmutableArray<AuthenticationTenantStateV2> Tenants,
    bool TenantsTruncated,
    JsonElement? Product
)
{
    [JsonPropertyOrder(-1)]
    public int Version => 2;

    /// <summary>The time of the server when it read this state. A client compares Session.EndsAt with it, not with its own clock.</summary>
    public DateTimeOffset ServerTime { get; init; }

    /// <summary>Omitted without the password services.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public AuthenticationPasswordStateV2? Password { get; init; }

    /// <summary>The staff actor; present only in an impersonation session.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public AuthenticationActorStateV2? Actor { get; init; }

    /// <summary>Capabilities the host advertises; omitted when it advertises none. Set by the identity routes, never by ReadAsync.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public AuthenticationFeaturesStateV2? Features { get; init; }

    /// <summary>What the access policy says about this request; omitted unless AddTasselliAccess is registered. Set by the identity routes, never by ReadAsync.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public AuthenticationAccessStateV2? Access { get; init; }

    /// <summary>The account change rule of this subject, written only in FreshFactor mode, so a client asks for the proof before the first refusal.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public AuthenticationAccountChangeStateV2? AccountChange { get; init; }
}

/// <summary>Mode is freshFactor; RemovalLevel is matchRemoved or multiFactor; MaximumAgeSeconds is the oldest account change proof accepted.</summary>
public sealed record AuthenticationAccountChangeStateV2(
    string Mode,
    string RemovalLevel,
    int MaximumAgeSeconds
);

public sealed record AuthenticationActorStateV2(Guid UserId);

/// <summary>Host capabilities a client checks before it relies on them. ActionConfirmation is true when AddTasselliActionConfirmation is registered and UseTasselliActionConfirmation is in the pipeline, so a confirmable write may be sent before the person confirms.</summary>
public sealed record AuthenticationFeaturesStateV2(bool ActionConfirmation)
{
    /// <summary>Written only when true: AddTasselliIdempotency and a store are registered, so the endpoints marked with AcceptTasselliIdempotencyKey honour the Idempotency-Key header. An endpoint without the mark ignores it.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public bool IdempotencyKey { get; init; }
}

/// <summary>The access policy as the signed-in person may see it. Zone is the host zone the request address is inside, or null outside every zone, for an unknown address and when the gate cannot be trusted. Reason is null unless the state is read with a tenant and the policy refuses this session's entry to it: outsideZone, unknownAddress, rule or country. No network, rule detail or other tenant's zone is ever present.</summary>
public sealed record AuthenticationAccessStateV2(
    AuthenticationAccessZoneStateV2? Zone,
    string? Reason
)
{
    /// <summary>Present only when RememberedFactor is configured. Active is true when this session was admitted by a remembered factor or the request presents a valid grant of this subject; ExpiresAt is that grant's expiry. The secret and the zone of the grant are never present.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public AuthenticationRememberedFactorStateV2? RememberedFactor { get; init; }

    /// <summary>Present only when a relaxation is configured. The relaxations that would apply to this session at this address now, after a host outcome of Allow and, when the state is read with a tenant, that tenant's opt-in: rememberedFactor, zoneStepUp. Empty when none applies.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public ImmutableArray<string>? Relaxations { get; init; }
}

/// <summary>The remembered factor as the signed-in person may see it: whether it is in effect and until when. Never a secret, a zone or a network.</summary>
public sealed record AuthenticationRememberedFactorStateV2(
    bool Active,
    DateTimeOffset? ExpiresAt
)
{
    /// <summary>What the grant covers, "zone" or "anyNetwork"; omitted while no grant is in effect.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Scope { get; init; }
}

/// <summary>A host zone by id and display name; its networks are never exposed.</summary>
public sealed record AuthenticationAccessZoneStateV2(
    string Id,
    string DisplayName
);

public sealed record AuthenticationSessionStateV2(
    Guid Id,
    string Assurance,
    DateTimeOffset AuthenticatedAt,
    DateTimeOffset AbsoluteExpiresAt,
    AuthenticationRestrictionStateV2? Restriction,
    AuthenticationElevationStateV2? Elevation
)
{
    /// <summary>The first instant at which the host refuses this session whatever the client does: the earliest of AbsoluteExpiresAt, the expiry of the restriction and the maximum age of the sign-in under the session policy in force. An idle session can end earlier, and so can one that is revoked or that a rule of the host refuses.</summary>
    public DateTimeOffset EndsAt { get; init; }
}

public sealed record AuthenticationRestrictionStateV2(
    string Kind,
    DateTimeOffset ExpiresAt
);

public sealed record AuthenticationElevationStateV2(
    string Assurance,
    string Method,
    DateTimeOffset ExpiresAt
);

public sealed record AuthenticationFactorsStateV2(
    bool Password,
    bool Totp,
    int Passkeys,
    bool RecoveryCodes,
    int DeviceKeys
);

public sealed record AuthenticationMfaStateV2(
    bool Required,
    bool SetupRequired,
    DateTimeOffset? EnforceFrom
)
{
    /// <summary>The factor kinds that count for compliance and may be newly enrolled.</summary>
    public ImmutableArray<string> AllowedFactors { get; init; } = [];

    /// <summary>Written only when true, for a SetupRequired session: the subject's factor is a device key of another native client, so enrolling one here cannot succeed. Names no client, device or key.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public bool FactorElsewhere { get; init; }

    /// <summary>Written only when true: this is a Recovery session, and the policy of the subject lets it enroll a factor in place of a lost one (MfaPolicy.AllowRecoveryFactorReplacement). It is the policy alone: the sign-in must also be younger than StepUpMaximumAge.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public bool RecoveryReplacement { get; init; }
}

public sealed record AuthenticationPasswordStateV2(
    bool ChangeRequired,
    AuthenticationPasswordPolicyStateV2 Policy
);

public sealed record AuthenticationPasswordPolicyStateV2(
    int MinimumLength,
    int MaximumLength,
    int MinimumCharacterClasses
);

public sealed record AuthenticationStepUpStateV2(
    string Assurance,
    ImmutableArray<string> Methods
);

public sealed record AuthenticationReauthenticationStateV2(
    bool Password,
    ImmutableArray<string> Providers
);

public sealed record AuthenticationTenantStateV2(
    string TenantId,
    bool MfaRequired,
    bool SetupRequired,
    bool Compliant,
    DateTimeOffset? EnforceFrom
);

/// <summary>
/// Reads the authentication state of a session: factors, the MFA rules and
/// the methods the client can offer. Assurance is the session's own, never a
/// step-up overlay or an elevation. Denied facts or an unknown tenant give
/// Authentication.AccessDenied (403).
/// </summary>
public sealed class AuthenticationStateService(
    IAuthenticationFactsSource facts,
    AuthenticationPolicyEvaluator evaluator,
    PasswordCredentialService? passwords = null,
    IReauthenticationProviderCatalog? providers = null,
    ILoginProviderLinks? loginProviderLinks = null,
    PasswordPolicyChecker? passwordPolicy = null
)
{
    private const int MaximumTenants = 100;
    private const int MaximumProductBytes = 16 * 1024;

    /// <summary>Reads the state of session, which should come from InteractiveSessionService.AuthenticateAsync: it carries the end of the session under the policy that admitted it. For an identity the host builds itself, EndsAt uses the shorter of TasselliIdentityOptions.SessionMaximumAuthenticationAge and the age of the policy a product restriction carries, and knows no policy of the host's own ISessionPrincipalSource.</summary>
    public async Task<AuthenticationStateV2> ReadAsync(
        SessionIdentity session,
        string? tenantId,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(session);
        SessionState state = session.Session;
        SessionAuthentication login = state.Authentication;
        AuthenticationSubject subject = login.Subject;
        if (subject.Authority != evaluator.Authority)
        {
            throw AuthenticationPolicyEvaluator.Denied();
        }
        AuthenticationFacts read = await facts.GetAsync(
            subject,
            evaluator.ApplicationId,
            cancellationToken
        ) ?? throw AuthenticationPolicyEvaluator.Denied();
        if (
            read.Principal is not { } principal
            || principal.Subject != subject
            || !AuthenticationPolicyEvaluator.ValidRoles(principal.Roles)
            || read.Tenants.IsDefault
            || read.Product is { } product
                && Encoding.UTF8.GetByteCount(product.GetRawText())
                    > MaximumProductBytes
        )
        {
            throw AuthenticationPolicyEvaluator.Denied();
        }
        // A device key counts on the native client that owns it.
        string? clientId = AuthenticationPolicyEvaluator.NativeClientId(state);
        AuthenticationFactorState factors = await evaluator.FactorsAsync(
            subject,
            cancellationToken,
            clientId: clientId
        );
        // Without the password services there is no password to
        // reauthenticate with.
        bool hasPassword =
            passwords is not null
            && await passwords.HasPasswordAsync(subject, cancellationToken);
        DateTimeOffset now = evaluator.Now;
        MfaPolicy mfa = await evaluator.MfaPolicyAsync(
            subject,
            null,
            state.Actor?.Subject,
            cancellationToken
        );
        factors = await evaluator.WithApprovalAsync(
            subject,
            factors,
            mfa,
            clientId,
            cancellationToken
        );
        AuthenticationRequirements requirements = evaluator.Evaluate(
            principal,
            factors,
            hasPassword,
            login.Assurance,
            now,
            mfa,
            clientId
        );
        // Inside impersonation the target's MFA setup is never asked for,
        // and tenant rules judge the staff's factors.
        AuthenticationFactorState tenantFactors = factors;
        if (state.Actor is { } actor)
        {
            requirements = requirements with { SetupRequired = false };
            tenantFactors = await evaluator.FactorsAsync(
                actor.Subject,
                cancellationToken,
                clientId: clientId
            );
        }

        bool factorElsewhere =
            requirements.SetupRequired
            && await evaluator.FactorElsewhereAsync(
                subject,
                mfa,
                clientId,
                cancellationToken
            );

        ImmutableArray<AuthenticationTenantFacts> tenants;
        bool truncated;
        if (tenantId is not null)
        {
            AuthenticationTenantFacts tenant = await evaluator.TenantAsync(
                subject,
                tenantId,
                cancellationToken
            ) ?? throw AuthenticationPolicyEvaluator.Denied();
            tenants = [tenant];
            truncated = false;
        }
        else
        {
            if (!read.Tenants.All(AuthenticationPolicyEvaluator.ValidTenant))
            {
                throw AuthenticationPolicyEvaluator.Denied();
            }
            tenants = [.. read.Tenants.Take(MaximumTenants)];
            truncated =
                read.TenantsTruncated || read.Tenants.Length > MaximumTenants;
        }

        return new(
            subject.UserId,
            subject.Authority,
            new(
                state.Id,
                Name(login.Assurance),
                login.AuthenticatedAt,
                state.AbsoluteExpiresAt,
                state.Restriction is { } restriction
                    ? new(Name(restriction.Kind), restriction.ExpiresAt)
                    : null,
                state.Elevation is { } elevation
                    ? new(
                        Name(elevation.Assurance),
                        Name(elevation.Method),
                        elevation.ExpiresAt
                    )
                    : null
            )
            {
                EndsAt = session.EndsAt
                    ?? SessionRules.EndsAt(state, MaximumAge(principal)),
            },
            login.Assurance == AuthenticationAssurance.Recovery,
            new(
                hasPassword,
                factors.HasTotp,
                factors.PasskeyCount,
                factors.HasRecovery,
                factors.DeviceKeyCount
            ),
            new(
                requirements.MfaRequired,
                requirements.SetupRequired,
                requirements.MfaEnforceFrom
            )
            {
                // A native client is never told of approvals, nor is a browser
                // of a host without them.
                AllowedFactors = Names(
                    clientId is null && evaluator.ApprovalsEnabled
                        ? mfa.AllowedFactors
                        : mfa.AllowedFactors
                            & ~StrongAuthenticationMethods.DeviceKeyApproval,
                    [
                        StrongAuthenticationMethods.Totp,
                        StrongAuthenticationMethods.Passkey,
                        StrongAuthenticationMethods.DeviceKey,
                        StrongAuthenticationMethods.DeviceKeyApproval,
                    ]
                ),
                FactorElsewhere = factorElsewhere,
                RecoveryReplacement =
                    state.Actor is null
                    && login.Assurance == AuthenticationAssurance.Recovery
                    && mfa.AllowRecoverySessions
                    && mfa.AllowRecoveryFactorReplacement,
            },
            Names(
                requirements.LoginMethods,
                [
                    LoginMethods.Password,
                    LoginMethods.Passkey,
                    LoginMethods.ExternalProvider,
                    LoginMethods.EmailLink,
                ]
            ),
            new(
                Name(requirements.StepUpAssurance),
                Names(
                    requirements.StepUpMethods,
                    [
                        StrongAuthenticationMethods.Passkey,
                        StrongAuthenticationMethods.DeviceKey,
                        StrongAuthenticationMethods.DeviceKeyApproval,
                        StrongAuthenticationMethods.Totp,
                        StrongAuthenticationMethods.Recovery,
                        StrongAuthenticationMethods.Primary,
                    ]
                )
            ),
            new(
                requirements.PasswordReauthentication,
                await ProvidersAsync(
                    subject,
                    requirements,
                    login.Assurance,
                    cancellationToken
                )
            ),
            await TenantStatesAsync(
                subject,
                state.Actor?.Subject,
                tenants,
                tenantFactors,
                login.Assurance,
                now,
                clientId,
                cancellationToken
            ),
            truncated,
            read.Product
        )
        {
            ServerTime = now,
            Actor = state.Actor is { } staff ? new(staff.Subject.UserId) : null,
            Password = await PasswordStateAsync(
                subject,
                factors,
                cancellationToken
            ),
            AccountChange = await evaluator.AccountChangeAsync(
                subject,
                cancellationToken
            )
                is { FreshFactor: true } change
                ? new(
                    Name(change.Mode),
                    Name(change.RemovalLevel),
                    (int)change.MaximumAge.TotalSeconds
                )
                : null,
        };
    }

    // For an identity the session service did not build, which carries no
    // policy: the age of the options, or the shorter one of the policy a
    // product restriction carries.
    private TimeSpan MaximumAge(AuthenticationPrincipalFacts principal)
    {
        TimeSpan age = evaluator.Options.SessionMaximumAuthenticationAge;
        return
            principal.Restriction?.Policy is { } carried
            && carried.MaximumAuthenticationAge < age
            ? carried.MaximumAuthenticationAge
            : age;
    }

    // Present only with the password services; the marker counts while the
    // policy still asks for a change at login, as the session restriction.
    private async Task<AuthenticationPasswordStateV2?> PasswordStateAsync(
        AuthenticationSubject subject,
        AuthenticationFactorState factors,
        CancellationToken cancellationToken
    )
    {
        if (passwords is null || passwordPolicy is null)
        {
            return null;
        }
        PasswordPolicy policy = await passwordPolicy.PolicyAsync(
            subject,
            cancellationToken
        );
        return new(
            factors.PasswordChangeRequired
                && policy.Enforcement
                    == PasswordPolicyEnforcement.RequireChangeAtLogin,
            new(
                policy.MinimumLength,
                policy.MaximumLength,
                policy.MinimumCharacterClasses
            )
        );
    }

    // Each tenant entry evaluates the policy resolved for that tenant.
    private async Task<
        ImmutableArray<AuthenticationTenantStateV2>
    > TenantStatesAsync(
        AuthenticationSubject subject,
        AuthenticationSubject? actor,
        ImmutableArray<AuthenticationTenantFacts> tenants,
        AuthenticationFactorState factors,
        AuthenticationAssurance assurance,
        DateTimeOffset now,
        string? clientId,
        CancellationToken cancellationToken
    )
    {
        ImmutableArray<AuthenticationTenantStateV2>.Builder states =
            ImmutableArray.CreateBuilder<AuthenticationTenantStateV2>(
                tenants.Length
            );
        foreach (AuthenticationTenantFacts tenant in tenants)
        {
            MfaPolicy mfa = await evaluator.MfaPolicyAsync(
                subject,
                tenant.TenantId,
                actor,
                cancellationToken
            );
            AuthenticationTenantRequirements result = evaluator.EvaluateTenant(
                tenant,
                await evaluator.WithApprovalAsync(
                    actor ?? subject,
                    factors,
                    mfa,
                    clientId,
                    cancellationToken
                ),
                assurance,
                now,
                mfa,
                clientId
            );
            states.Add(
                new(
                    result.TenantId,
                    result.MfaRequired,
                    result.SetupRequired,
                    result.Compliant,
                    result.MfaEnforceFrom
                )
            );
        }
        return states.MoveToImmutable();
    }

    // Provider reauthentication applies as password reauthentication does:
    // enabled, Primary step-up and not a recovery session. Only providers
    // the subject has linked are listed.
    private async Task<ImmutableArray<string>> ProvidersAsync(
        AuthenticationSubject subject,
        AuthenticationRequirements requirements,
        AuthenticationAssurance sessionAssurance,
        CancellationToken cancellationToken
    )
    {
        if (
            providers is null
            || loginProviderLinks is null
            || providers.ProviderIds.IsDefaultOrEmpty
            || (
                evaluator.Options.ReauthenticationMethods
                & ReauthenticationMethods.ExternalProvider
            ) == 0
            || requirements.StepUpAssurance != AuthenticationAssurance.Primary
            || (
                requirements.StepUpMethods & StrongAuthenticationMethods.Primary
            ) == 0
            || sessionAssurance == AuthenticationAssurance.Recovery
        )
        {
            return [];
        }
        ImmutableArray<string> linked =
            await loginProviderLinks.ListLinkedProvidersAsync(
                subject,
                cancellationToken
            );
        return linked.IsDefaultOrEmpty
            ? []
            :
            [
                .. providers.ProviderIds.Where(id =>
                    linked.Contains(id, StringComparer.Ordinal)
                ),
            ];
    }

    private static string Name<TEnum>(TEnum value)
        where TEnum : struct, Enum =>
        JsonNamingPolicy.CamelCase.ConvertName(value.ToString());

    private static ImmutableArray<string> Names<TEnum>(
        TEnum value,
        TEnum[] order
    )
        where TEnum : struct, Enum =>
        [.. order.Where(item => value.HasFlag(item)).Select(Name)];
}
