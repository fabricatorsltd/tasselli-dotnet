using System.Collections.Immutable;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Fabricators.Application.Security.OpenIdConnect;
using Fabricators.Application.Security.StrongAuthentication;

namespace Fabricators.Authentication;

/// <summary>
/// Authentication state, version 1. Members are only ever added; a breaking
/// change becomes version 2. Enum values are camelCase strings.
/// </summary>
public sealed record AuthenticationStateV1(
    string UserId,
    string Authority,
    AuthenticationSessionStateV1 Session,
    bool DegradedRecovery,
    AuthenticationFactorsStateV1 Factors,
    AuthenticationMfaStateV1 Mfa,
    ImmutableArray<string> LoginMethods,
    AuthenticationStepUpStateV1 StepUp,
    AuthenticationReauthenticationStateV1 Reauthentication,
    ImmutableArray<AuthenticationTenantStateV1> Tenants,
    bool TenantsTruncated,
    JsonElement? Product
)
{
    [JsonPropertyOrder(-1)]
    public int Version => 1;
}

public sealed record AuthenticationSessionStateV1(
    Guid Id,
    string Assurance,
    DateTimeOffset AuthenticatedAt,
    DateTimeOffset AbsoluteExpiresAt,
    AuthenticationRestrictionStateV1? Restriction,
    AuthenticationElevationStateV1? Elevation
);

public sealed record AuthenticationRestrictionStateV1(
    string Kind,
    DateTimeOffset ExpiresAt
);

public sealed record AuthenticationElevationStateV1(
    string Assurance,
    string Method,
    DateTimeOffset ExpiresAt
);

public sealed record AuthenticationFactorsStateV1(
    bool Password,
    bool Totp,
    int Passkeys,
    bool RecoveryCodes
);

public sealed record AuthenticationMfaStateV1(
    bool Required,
    bool SetupRequired,
    DateTimeOffset? EnforceFrom
);

public sealed record AuthenticationStepUpStateV1(
    string Assurance,
    ImmutableArray<string> Methods
);

public sealed record AuthenticationReauthenticationStateV1(
    bool Password,
    ImmutableArray<string> Providers
);

public sealed record AuthenticationTenantStateV1(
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
    IExternalAccountLinks? links = null
)
{
    private const int MaximumTenants = 100;
    private const int MaximumProductBytes = 16 * 1024;

    public async Task<AuthenticationStateV1> ReadAsync(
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
        AuthenticationFactorState factors = await evaluator.FactorsAsync(
            subject,
            cancellationToken
        );
        // Without the password services there is no password to
        // reauthenticate with.
        bool hasPassword =
            passwords is not null
            && await passwords.HasPasswordAsync(subject, cancellationToken);
        DateTimeOffset now = evaluator.Now;
        AuthenticationRequirements requirements = evaluator.Evaluate(
            principal,
            factors,
            hasPassword,
            login.Assurance,
            now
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
            ),
            login.Assurance == AuthenticationAssurance.Recovery,
            new(
                hasPassword,
                factors.HasTotp,
                factors.PasskeyCount,
                factors.HasRecovery
            ),
            new(
                requirements.MfaRequired,
                requirements.SetupRequired,
                requirements.MfaEnforceFrom
            ),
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
            [
                .. tenants.Select(tenant =>
                {
                    AuthenticationTenantRequirements result =
                        evaluator.EvaluateTenant(
                            tenant,
                            factors,
                            login.Assurance,
                            now
                        );
                    return new AuthenticationTenantStateV1(
                        result.TenantId,
                        result.MfaRequired,
                        result.SetupRequired,
                        result.Compliant,
                        result.MfaEnforceFrom
                    );
                }),
            ],
            truncated,
            read.Product
        );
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
            || links is null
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
        ImmutableArray<string> linked = await links.ListLinkedProvidersAsync(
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
