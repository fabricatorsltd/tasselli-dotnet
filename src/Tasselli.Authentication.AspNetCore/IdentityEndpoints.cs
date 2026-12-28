using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.ActionLimits;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Kernel.AspNetCore;
using Tasselli.Kernel.Common;

namespace Tasselli.Authentication.AspNetCore;

/// <summary>
/// IStrongAuthenticationAuthority for hosts without their own: the actor is
/// the request's TasselliSession, the policy is TasselliAuthenticationPolicy.
/// A request without a session is denied; Tasselli's anonymous flows set
/// their actor through AuthenticationActorScope.RunAsAsync.
/// </summary>
public sealed class TasselliHttpAuthenticationAuthority(
    IHttpContextAccessor http,
    TasselliAuthenticationPolicy policy
) : IStrongAuthenticationAuthority, IAccountChangeAuthority
{
    AccountChangeSupport? IAccountChangeAuthority.AccountChanges =>
        http.HttpContext?.RequestServices is { } services
            ? AccountChangeSupport.From(services)
            : null;

    public Task<AuthenticationActor> GetActorAsync(
        CancellationToken cancellationToken
    )
    {
        SessionHttpIdentityFeature feature =
            http.HttpContext?.Features.Get<SessionHttpIdentityFeature>()
            ?? throw AuthenticationPolicyEvaluator.Denied();
        return Task.FromResult(
            TasselliAssurance.SessionActor(feature, http.HttpContext)
        );
    }

    public Task<AuthenticationPolicy> AuthorizeAsync(
        AuthenticationActor actor,
        AuthenticationSubject? subject,
        AuthenticationOperation operation,
        CancellationToken cancellationToken
    ) => policy.AuthorizeAsync(actor, subject, operation, cancellationToken);
}

public static partial class IdentityEndpoints
{
    private const int PasskeyBodyBytes = 72 * 1024;

    private const string AttestationUnavailable =
        "Authentication.AttestationUnavailable";

    // The native OIDC bridge refuses larger requests.
    private const int NativeReauthenticationBodyBytes = 32 * 1024;

    private static readonly JsonSerializerOptions Json =
        new JsonSerializerOptions(
            JsonSerializerDefaults.Web
        ).AddErrorPolymorphism();

    private static readonly AuthorizeAttribute SessionScheme = new()
    {
        AuthenticationSchemes = InteractiveSessionDefaults.Scheme,
    };

    /// <summary>
    /// Registers the Tasselli identity: AddTasselliAssurance,
    /// AddTasselliIdentityPolicy, AddTasselliAuthorizationResults,
    /// AuthenticationStateService, the InteractiveSessionDefaults.IdentityCors
    /// policy, TasselliHttpAuthenticationAuthority unless the host
    /// registered its own authority and, with passwords, AddTasselliPasswords
    /// configured from TasselliIdentityOptions.Password. Requires an
    /// IAuthenticationFactsSource, AddStrongAuthentication,
    /// AddInteractiveSessions and AddTasselliSessionHttp; passwords also
    /// need the AddTasselliPasswords services, and start fails without an
    /// IPasswordCredentialStore or IAuthenticationAttemptLimiter. Passkey
    /// login needs an IAuthenticationAttemptLimiter; without one the factor
    /// rename route is not mapped and its PATCH answers 405. Also registers
    /// LoginNetworkKeys.
    /// </summary>
    public static IServiceCollection AddTasselliIdentity(
        this IServiceCollection services,
        Action<TasselliIdentityOptions> configure,
        bool passwords = true
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);
        ErrorPolymorphism.Register(
            typeof(AccountBlockedError),
            typeof(AccountNotLinkedError)
        );
        services.AddTasselliAssurance();
        services.AddTasselliIdentityPolicy(configure);
        if (passwords)
        {
            services.AddTasselliPasswords();
            services
                .AddOptions<PasswordCredentialOptions>()
                .Configure<IOptions<TasselliIdentityOptions>>(
                    (target, identity) =>
                    {
                        PasswordCredentialOptions password = identity
                            .Value
                            .Password;
                        IReadOnlyList<string> lost = target.LostTo(password);
                        if (lost.Count > 0)
                        {
                            throw new InvalidOperationException(
                                "TasselliIdentityOptions.Password replaces the PasswordCredentialOptions configured before AddTasselliIdentity, which would undo "
                                    + string.Join(", ", lost)
                                    + ". Set them in TasselliIdentityOptions.Password."
                            );
                        }
                        password.CopyTo(target);
                    }
                )
                .Validate<IServiceProviderIsService>(
                    (_, registered) =>
                        registered.IsService(typeof(IPasswordCredentialStore))
                        && registered.IsService(
                            typeof(IAuthenticationAttemptLimiter)
                        ),
                    "Tasselli identity passwords need an IPasswordCredentialStore and an IAuthenticationAttemptLimiter, for example AddTasselliPasswordStore, or AddTasselliIdentity with passwords: false."
                );
        }
        services.TryAddSingleton(new IdentityRegistration(passwords));
        services.TryAddSingleton<LoginNetworkKeys>();
        TenantStartupFilter.Add(services);
        if (passwords)
        {
            services.TryAddSingleton<IdentityPasswordSettings>();
        }
        services.AddHttpContextAccessor();
        // Does nothing unless AddTasselliProviderGrantStore registered the
        // store.
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<
                IHostedService,
                ProviderGrantHostedService
            >()
        );
        services.TryAddSingleton<ProviderGrantPrunerRegistration>();
        services.TryAddScoped<
            IStrongAuthenticationAuthority,
            TasselliHttpAuthenticationAuthority
        >();
        services.TryAddScoped<AuthenticationStateService>();
        IdentityCors.Add(services);
        services.AddTasselliAuthorizationResults();
        return services;
    }

    /// <summary>
    /// Maps the Tasselli identity routes under prefix: the authentication
    /// state, password reauthentication (only with AddTasselliIdentity
    /// passwords), action confirmation (only with
    /// AddTasselliActionConfirmation), the user's remembered devices (only
    /// with TasselliAccessOptions.RememberedFactor), factor management,
    /// step-up and discoverable passkey login.
    /// Responses are a ResultEnvelope with Cache-Control: no-store and
    /// Vary: Origin; the group uses the InteractiveSessionDefaults.IdentityCors
    /// policy and WithTasselliDenials. Requires AddTasselliIdentity.
    /// </summary>
    public static RouteGroupBuilder MapTasselliIdentity(
        this IEndpointRouteBuilder endpoints,
        string prefix = "/auth/identity"
    ) => endpoints.MapTasselliIdentity(_ => { }, prefix);

    /// <summary>
    /// MapTasselliIdentity with the restriction kinds each route admits set
    /// by configure; validated when mapped, and the defaults match the
    /// overload without configure.
    /// </summary>
    public static RouteGroupBuilder MapTasselliIdentity(
        this IEndpointRouteBuilder endpoints,
        Action<TasselliIdentityRouteOptions> configure,
        string prefix = "/auth/identity"
    )
    {
        ArgumentNullException.ThrowIfNull(endpoints);
        var routes = TasselliIdentityRouteOptions.Read(configure);
        IdentityRegistration registration =
            endpoints.ServiceProvider.GetService<IdentityRegistration>()
            ?? throw new InvalidOperationException(
                "Call AddTasselliIdentity before MapTasselliIdentity."
            );
        if (
            PasskeyLoginEnabled(endpoints.ServiceProvider)
            && !endpoints
                .ServiceProvider.GetRequiredService<IServiceProviderIsService>()
                .IsService(typeof(IAuthenticationAttemptLimiter))
        )
        {
            throw new InvalidOperationException(
                "Tasselli passkey login needs an IAuthenticationAttemptLimiter, for example AddTasselliPasswordStore."
            );
        }
        // Every passkey route would answer 500 without a verifier.
        if (
            (
                endpoints
                    .ServiceProvider.GetRequiredService<
                        IOptions<StrongAuthenticationOptions>
                    >()
                    .Value.Methods & StrongAuthenticationMethods.Passkey
            ) != 0
            && !endpoints
                .ServiceProvider.GetRequiredService<IServiceProviderIsService>()
                .IsService(typeof(IPasskeyVerifier))
        )
        {
            throw new InvalidOperationException(
                "StrongAuthenticationOptions.Methods lists Passkey, but no IPasskeyVerifier is registered: call AddNativePasskeys, register a verifier, or remove Passkey from Methods."
            );
        }
        RouteServices.Require(
            endpoints,
            nameof(MapTasselliIdentity),
            typeof(AuthenticationStateService),
            typeof(InteractiveSessionService),
            typeof(SessionHttpTransport)
        );
        if (registration.Passwords)
        {
            RouteServices.Require(
                endpoints,
                nameof(MapTasselliIdentity),
                typeof(PasswordCredentialService)
            );
        }
        RouteGroupBuilder group = endpoints
            .MapGroup(prefix)
            .RequireCors(InteractiveSessionDefaults.IdentityCors)
            .WithTasselliDenials();

        group
            .MapGet(
                "/state",
                (
                    HttpContext http,
                    string? tenantId,
                    AuthenticationStateService state
                ) =>
                    HandleAsync(http, async () =>
                        Ok(
                            await StateAccess.WithAccessAsync(
                                http,
                                Feature(http),
                                tenantId,
                                WithFeatures(
                                    http,
                                    WithoutUnsupportedProviders(
                                        http,
                                        await state.ReadAsync(
                                            Feature(http).Identity,
                                            string.IsNullOrEmpty(tenantId)
                                                ? null
                                                : tenantId,
                                            http.RequestAborted
                                        )
                                    )
                                )
                            )
                        )
                    )
            )
            .RequireAuthorization(SessionScheme)
            .AllowRestrictedSession();
        if (registration.Passwords)
        {
            group
                .MapPost(
                    "/reauthentication/password",
                    (HttpContext http, PasswordCredentialService passwords) =>
                        HandleAsync(http, async () =>
                        {
                            RefuseImpersonation(http, Feature(http));
                            // The StepUp point, before the password is read
                            // or an attempt is spent.
                            await StepUpAccess.RequireMintAsync(
                                http,
                                Feature(http)
                            );
                            PasswordInput input =
                                await SessionEndpoints.ReadAsync<PasswordInput>(
                                    http
                                );
                            bool accountChange =
                                await AccountChangeAccess.RequestedAsync(
                                    http,
                                    Feature(http),
                                    input.Purpose
                                );
                            AuthenticationTicket proof = await Scope(http)
                                .RunAsAsync(
                                    TasselliAssurance.SessionActor(
                                        Feature(http),
                                        http
                                    ),
                                    () =>
                                        passwords.ReauthenticateAsync(
                                            input.Password,
                                            http.GetClientIpPartition(),
                                            accountChange,
                                            http.RequestAborted
                                        )
                                );
                            return Ok(Proof(proof));
                        })
                )
                .RequireAuthorization(SessionScheme)
                .RefuseImpersonation(ImpersonationActions.Password)
                .AllowRestrictedSessionKinds(routes.RepairKinds);
        }
        if (
            endpoints.ServiceProvider.GetService<OidcReauthenticationRegistration>()
            is not null
        )
        {
            MapProviderReauthentication(group, routes);
        }
        if (
            endpoints.ServiceProvider.GetService<ActionConfirmationRegistration>()
            is not null
        )
        {
            MapActionConfirmation(group);
        }
        // The user's own remembered devices, only when the host lets a
        // device be remembered. Mapped with the user's other security routes,
        // so a host that does not administer access through Tasselli still
        // lets its users forget their devices.
        if (
            endpoints.ServiceProvider.GetService<AccessGateState>() is not null
            && endpoints
                .ServiceProvider.GetRequiredService<
                    IOptions<TasselliAccessOptions>
                >()
                .Value.RememberedFactor
                is not null
        )
        {
            MapRememberedFactors(group);
        }
        MapFactors(group, routes);
        MapStepUp(group, routes);
        if (
            endpoints.ServiceProvider.GetService<DeviceKeyRegistered>()
            is not null
        )
        {
            MapDeviceKeys(group, routes);
        }
        if (
            endpoints.ServiceProvider.GetService<DeviceKeyApprovalsRegistered>()
            is not null
        )
        {
            MapDeviceKeyApprovals(group, routes);
        }
        MapPasskeyLogin(group, "browser", SessionProfile.Browser);
        MapPasskeyLogin(group, "native", SessionProfile.Native);
        return group;
    }

    /// <summary>
    /// The change-password handler (POST /password, 4.3), mounted by
    /// MapTasselliPasswordRoutes on a session route that admits RepairKinds;
    /// MapTasselliIdentity does not map it.
    /// </summary>
    internal static Task<IResult> ChangePasswordAsync(
        HttpContext http,
        PasswordCredentialService passwords
    ) => HandleAsync(http, async () =>
        {
            SessionHttpIdentityFeature feature = Feature(http);
            RefuseImpersonation(http, feature);
            PasswordChangeInput input =
                await SessionEndpoints.ReadAsync<PasswordChangeInput>(http);
            // FreshFactor (RFC 0010): the account change proof in the
            // step-up header; Session mode leaves the header alone.
            await AccountChangeAccess.RedeemAsync(http, feature);
            bool revoked = await Scope(http)
                .RunAsAsync(TasselliAssurance.SessionActor(feature, http), () =>
                    passwords.ChangePasswordAsync(
                        input.CurrentPassword,
                        input.NewPassword,
                        http.GetClientIpPartition(),
                        feature.Identity.Session.Id,
                        true,
                        http.RequestAborted
                    )
                );
            bool? lifted = await LiftRepairedAsync(http, feature);
            return Ok(
                new
                {
                    restrictionLifted = lifted == true,
                    otherSessionsRevoked = revoked,
                }
            );
        });

    /// <summary>
    /// The password-policy handler (GET /password-policy, 3.4), mounted by
    /// MapTasselliPasswordRoutes. It takes no login, so it reveals nothing
    /// per account.
    /// </summary>
    internal static Task<IResult> PasswordPolicyAsync(
        HttpContext http,
        PasswordPolicyChecker policies
    ) => HandleAsync(http, async () =>
        {
            PasswordPolicy policy = await policies.PolicyAsync(
                null,
                http.RequestAborted
            );
            PasswordPolicy withFactor = await policies.SecondFactorPolicyAsync(
                http.RequestAborted
            );
            return Ok(
                new
                {
                    policy.MinimumLength,
                    policy.MaximumLength,
                    policy.MinimumCharacterClasses,
                    MinimumLengthWithSecondFactor = withFactor.MinimumLength,
                }
            );
        });

    // With the built-in provider reauthentication, no provider is offered
    // that its routes would refuse: a links port that cannot look a link up
    // (start refuses one; this covers a port resolved differently per
    // request), or a native session without the native delegates.
    private static AuthenticationStateV2 WithoutUnsupportedProviders(
        HttpContext http,
        AuthenticationStateV2 state
    ) =>
        state.Reauthentication.Providers.IsDefaultOrEmpty
        || http.RequestServices.GetService<OidcReauthenticationRegistration>()
            is not { } registration
        || http.RequestServices.GetService<ILoginProviderLinks>() is { } links
            && TasselliOidcReauthentication.SupportsFindLink(links)
            && (
                Feature(http).Client.Profile != SessionProfile.Native
                || registration.BeginNative is not null
            )
            ? state
            : state with
            {
                Reauthentication = state.Reauthentication with
                {
                    Providers = [],
                },
            };

    // AddTasselliIdentityOidcReauthentication: begin answers the provider's
    // authorization URL (browser) or the SDK challenge (native); complete
    // answers the Primary step-up proof.
    private static void MapProviderReauthentication(
        RouteGroupBuilder group,
        TasselliIdentityRouteOptions routes
    )
    {
        group
            .MapPost(
                "/reauthentication/external/{providerId}/begin",
                (HttpContext http, string providerId) =>
                    HandleAsync(http, async () =>
                    {
                        SessionHttpIdentityFeature feature = Feature(http);
                        RefuseImpersonation(http, feature);
                        ReauthenticationInput input =
                            await SessionEndpoints.ReadAsync<ReauthenticationInput>(
                                http
                            );
                        if (feature.Client.Profile == SessionProfile.Native)
                        {
                            if (string.IsNullOrEmpty(input.ClientId))
                            {
                                throw new StrongAuthenticationException(
                                    "Authentication.InvalidInput"
                                );
                            }
                            OidcNativeChallenge challenge =
                                await TasselliOidcReauthentication.BeginNativeAsync(
                                    http,
                                    feature,
                                    providerId,
                                    input.ClientId
                                );
                            return Ok(
                                new
                                {
                                    challengeId = challenge.Id,
                                    challenge.Nonce,
                                    challenge.ExpiresAt,
                                }
                            );
                        }
                        if (
                            !TasselliOidcReauthentication.LocalPath(
                                input.ReturnPath
                            )
                        )
                        {
                            throw new StrongAuthenticationException(
                                "Authentication.InvalidInput"
                            );
                        }
                        string location =
                            await TasselliOidcReauthentication.BeginAsync(
                                http,
                                feature,
                                providerId,
                                input.ReturnPath!
                            );
                        return Ok(new { authorizationUrl = location });
                    })
            )
            .RequireAuthorization(SessionScheme)
            .RefuseImpersonation(ImpersonationActions.StepUp)
            .AllowRestrictedSessionKinds(routes.RepairKinds);
        group
            .MapPost(
                "/reauthentication/external/{providerId}/native/complete",
                (HttpContext http, string providerId) =>
                    HandleAsync(http, async () =>
                    {
                        SessionHttpIdentityFeature feature = Feature(http);
                        RefuseImpersonation(http, feature);
                        await StepUpAccess.RequireMintAsync(http, feature);
                        NativeReauthenticationInput input =
                            await SessionEndpoints.ReadAsync<NativeReauthenticationInput>(
                                http,
                                NativeReauthenticationBodyBytes
                            );
                        if (
                            feature.Client.Profile != SessionProfile.Native
                            || string.IsNullOrEmpty(input.ClientId)
                            || string.IsNullOrEmpty(input.ChallengeId)
                            || string.IsNullOrEmpty(input.Nonce)
                            || string.IsNullOrEmpty(input.IdToken)
                        )
                        {
                            throw new StrongAuthenticationException(
                                "Authentication.InvalidInput"
                            );
                        }
                        AuthenticationTicket proof =
                            await TasselliOidcReauthentication.CompleteNativeAsync(
                                http,
                                feature,
                                providerId,
                                input.ClientId,
                                new(
                                    input.ChallengeId,
                                    input.Nonce,
                                    input.IdToken
                                ),
                                Passkeys(http),
                                await AccountChangeAccess.RequestedAsync(
                                    http,
                                    feature,
                                    input.Purpose
                                )
                            );
                        return Ok(Proof(proof));
                    })
            )
            .RequireAuthorization(SessionScheme)
            .RefuseImpersonation(ImpersonationActions.StepUp)
            .AllowRestrictedSessionKinds(routes.RepairKinds);
        group
            .MapPost(
                "/reauthentication/external/complete",
                (Delegate)((HttpContext http) => HandleAsync(http, async () =>
                        {
                            SessionHttpIdentityFeature feature = Feature(http);
                            RefuseImpersonation(http, feature);
                            await StepUpAccess.RequireMintAsync(http, feature);
                            StepUpInput input =
                                await SessionEndpoints.ReadAsync<StepUpInput>(
                                    http
                                );
                            AuthenticationTicket proof =
                                await TasselliOidcReauthentication.RedeemAsync(
                                    http,
                                    feature,
                                    Passkeys(http),
                                    await AccountChangeAccess.RequestedAsync(
                                        http,
                                        feature,
                                        input.Purpose
                                    )
                                );
                            return Ok(Proof(proof));
                        }))
            )
            .RequireAuthorization(SessionScheme)
            .RefuseImpersonation(ImpersonationActions.StepUp)
            .AllowRestrictedSessionKinds(routes.RepairKinds);
    }

    private static void MapFactors(
        RouteGroupBuilder group,
        TasselliIdentityRouteOptions routes
    )
    {
        group
            .MapGet(
                "/factors",
                (Delegate)(
                    (HttpContext http) =>
                        SessionAsync(http, async (service, _) => Ok(
                                (
                                    await service.ListFactorsAsync(
                                        http.RequestAborted
                                    )
                                ).Select(factor =>
                                    factor.Method
                                    == StrongAuthenticationMethods.DeviceKey
                                        // The owning client and the attestation
                                        // verdict belong to device keys only.
                                        ? (object)
                                            new
                                            {
                                                factor.Id,
                                                factor.Name,
                                                method = Name(factor.Method),
                                                factor.CreatedAt,
                                                factor.LastUsedAt,
                                                factor.ClientId,
                                                factor.Attestation,
                                            }
                                        : new
                                        {
                                            factor.Id,
                                            factor.Name,
                                            method = Name(factor.Method),
                                            factor.CreatedAt,
                                            factor.LastUsedAt,
                                        }
                                )
                            ))
                )
            )
            .RequireAuthorization(SessionScheme)
            .AllowRestrictedSessionKinds(routes.RepairKinds);
        group
            .MapPost(
                "/factors/totp/enrollment",
                (Delegate)(
                    (HttpContext http) =>
                        SessionAsync(http, async (service, feature) =>
                        {
                            NameInput input =
                                await SessionEndpoints.ReadAsync<NameInput>(
                                    http
                                );
                            await RequireAllowedFactorAsync(
                                http,
                                feature,
                                StrongAuthenticationMethods.Totp
                            );
                            TotpEnrollment enrollment =
                                await service.BeginTotpEnrollmentAsync(
                                    input.Name,
                                    http.RequestAborted
                                );
                            return Ok(
                                new
                                {
                                    enrollment.ChallengeId,
                                    enrollment.SharedSecret,
                                    provisioningUri = enrollment
                                        .ProvisioningUri
                                        .AbsoluteUri,
                                    enrollment.ExpiresAt,
                                }
                            );
                        })
                )
            )
            .RequireAuthorization(SessionScheme)
            .RefuseImpersonation(ImpersonationActions.FactorManagement)
            .AllowRestrictedSessionKinds(routes.RepairKinds)
            .AcceptTasselliStepUp()
            .WithMetadata(AccountChangeRouteMetadata.Instance);
        group
            .MapPost(
                "/factors/totp/enrollment/complete",
                (Delegate)(
                    (HttpContext http) =>
                        SessionAsync(http, async (service, feature) =>
                        {
                            CodeInput input =
                                await SessionEndpoints.ReadAsync<CodeInput>(
                                    http
                                );
                            ChallengeStepUp? begun =
                                await service.RecordedStepUpAsync(
                                    input.ChallengeId,
                                    AuthenticationPurpose.TotpEnrollment,
                                    StrongAuthenticationMethods.Totp,
                                    http.RequestAborted
                                );
                            await service.CompleteTotpEnrollmentAsync(
                                input.ChallengeId,
                                input.Code,
                                http.RequestAborted
                            );
                            return Ok(
                                await EnrolledAsync(
                                    http,
                                    feature,
                                    StrongAuthenticationMethods.Totp,
                                    begun
                                )
                            );
                        })
                )
            )
            .RequireAuthorization(SessionScheme)
            .RefuseImpersonation(ImpersonationActions.FactorManagement)
            .AllowRestrictedSessionKinds(routes.RepairKinds)
            .AcceptTasselliStepUp()
            .WithMetadata(AccountChangeRouteMetadata.Instance);
        group
            .MapPost(
                "/factors/passkeys/enrollment",
                (Delegate)(
                    (HttpContext http) =>
                        SessionAsync(
                            http,
                            async (service, feature) =>
                            {
                                await SessionEndpoints.ReadAsync<EmptyInput>(
                                    http
                                );
                                await RequireAllowedFactorAsync(
                                    http,
                                    feature,
                                    StrongAuthenticationMethods.Passkey
                                );
                                return Ok(
                                    Options(
                                        await service.BeginPasskeyEnrollmentAsync(
                                            http.RequestAborted
                                        )
                                    )
                                );
                            },
                            passkeys: true
                        )
                )
            )
            .RequireAuthorization(SessionScheme)
            .RefuseImpersonation(ImpersonationActions.FactorManagement)
            .AllowRestrictedSessionKinds(routes.RepairKinds)
            .AcceptTasselliStepUp()
            .WithMetadata(AccountChangeRouteMetadata.Instance);
        group
            .MapPost(
                "/factors/passkeys/enrollment/complete",
                (Delegate)(
                    (HttpContext http) =>
                        SessionAsync(
                            http,
                            async (service, feature) =>
                            {
                                PasskeyEnrollmentInput input =
                                    await SessionEndpoints.ReadAsync<PasskeyEnrollmentInput>(
                                        http,
                                        PasskeyBodyBytes
                                    );
                                ChallengeStepUp? begun =
                                    await service.RecordedStepUpAsync(
                                        input.ChallengeId,
                                        AuthenticationPurpose.PasskeyEnrollment,
                                        StrongAuthenticationMethods.Passkey,
                                        http.RequestAborted
                                    );
                                await service.CompletePasskeyEnrollmentAsync(
                                    input.ChallengeId,
                                    Credential(input.Credential),
                                    input.Name,
                                    http.RequestAborted
                                );
                                return Ok(
                                    await EnrolledAsync(
                                        http,
                                        feature,
                                        StrongAuthenticationMethods.Passkey,
                                        begun
                                    )
                                );
                            },
                            passkeys: true
                        )
                )
            )
            .RequireAuthorization(SessionScheme)
            .RefuseImpersonation(ImpersonationActions.FactorManagement)
            .AllowRestrictedSessionKinds(routes.RepairKinds)
            .AcceptTasselliStepUp()
            .WithMetadata(AccountChangeRouteMetadata.Instance);
        // A rename needs no step-up, so a limit per subject keeps a stolen
        // session from writing the account and its audit trail in a loop.
        if (
            ((IEndpointRouteBuilder)group)
                .ServiceProvider.GetRequiredService<IServiceProviderIsService>()
                .IsService(typeof(IAuthenticationAttemptLimiter))
        )
        {
            group
                .MapPatch(
                    "/factors/{factorId}",
                    (HttpContext http, string factorId) =>
                        SessionAsync(http, async (service, feature) =>
                        {
                            NameInput input =
                                await SessionEndpoints.ReadAsync<NameInput>(
                                    http
                                );
                            await RenameAdmittedAsync(http, feature);
                            await service.RenameFactorAsync(
                                factorId,
                                input.Name,
                                http.RequestAborted
                            );
                            return Results.NoContent();
                        })
                )
                .RequireAuthorization(SessionScheme)
                .RefuseImpersonation(ImpersonationActions.FactorManagement);
        }
        group
            .MapDelete(
                "/factors/{factorId}",
                (HttpContext http, string factorId) =>
                    SessionAsync(http, async (service, feature) =>
                    {
                        await service.RemoveFactorAsync(
                            factorId,
                            token =>
                                LastLoginMethod.RemainsWithoutPasskeysAsync(
                                    http,
                                    feature
                                        .Identity
                                        .Session
                                        .Authentication
                                        .Subject,
                                    token
                                ),
                            http.RequestAborted
                        );
                        return Results.NoContent();
                    })
            )
            .RequireAuthorization(SessionScheme)
            .RefuseImpersonation(ImpersonationActions.FactorManagement)
            .AcceptTasselliStepUp()
            .WithMetadata(AccountChangeRouteMetadata.Instance);
        group
            .MapPost(
                "/factors/recovery-codes",
                (Delegate)(
                    (HttpContext http) =>
                        SessionAsync(http, async (service, _) =>
                        {
                            await SessionEndpoints.ReadAsync<EmptyInput>(http);
                            return Ok(
                                new
                                {
                                    codes = await service.RegenerateRecoveryCodesAsync(
                                        http.RequestAborted
                                    ),
                                }
                            );
                        })
                )
            )
            .RequireAuthorization(SessionScheme)
            .RefuseImpersonation(ImpersonationActions.FactorManagement)
            .AllowRestrictedSessionKinds(routes.RepairKinds)
            .AcceptTasselliStepUp()
            .WithMetadata(AccountChangeRouteMetadata.Instance);
    }

    // A new factor of a kind outside the subject's AllowedFactors is refused
    // (4.5). AllowedFactors belongs to the identity policy layer, which these
    // routes sit on; the service only knows the authority's policy methods,
    // which must still accept a grandfathered factor as the enrollment proof.
    /// <remarks>Hosts that call StrongAuthenticationService directly are not gated by AllowedFactors.</remarks>
    private static async Task RequireAllowedFactorAsync(
        HttpContext http,
        SessionHttpIdentityFeature feature,
        StrongAuthenticationMethods kind
    )
    {
        MfaPolicy policy = await http
            .RequestServices.GetRequiredService<AuthenticationPolicyEvaluator>()
            .MfaPolicyAsync(
                feature.Identity.Session.Authentication.Subject,
                http.RequestAborted
            );
        if ((policy.AllowedFactors & kind) == 0)
        {
            throw new StrongAuthenticationException(
                "Authentication.MethodUnavailable"
            );
        }
    }

    private static void MapStepUp(
        RouteGroupBuilder group,
        TasselliIdentityRouteOptions routes
    )
    {
        // RFC 0010: a PasswordChangeRequired session steps up here only for
        // an account change proof of a FreshFactor subject.
        group
            .MapPost(
                "/step-up/totp",
                (Delegate)(
                    (HttpContext http) =>
                        SessionAsync(http, async (service, feature) =>
                        {
                            StepUpInput input =
                                await SessionEndpoints.ReadAsync<StepUpInput>(
                                    http
                                );
                            bool accountChange =
                                await AccountChangeAccess.RequestedAsync(
                                    http,
                                    feature,
                                    input.Purpose
                                );
                            AuthenticationOptions challenge = accountChange
                                ? await service.BeginAccountChangeAsync(
                                    StrongAuthenticationMethods.Totp,
                                    http.RequestAborted
                                )
                                : await service.BeginVerificationAsync(
                                    StrongAuthenticationMethods.Totp,
                                    AuthenticationPurpose.StepUp,
                                    http.RequestAborted
                                );
                            return Ok(
                                new
                                {
                                    challenge.ChallengeId,
                                    challenge.ExpiresAt,
                                }
                            );
                        })
                )
            )
            .RequireAuthorization(SessionScheme)
            .RefuseImpersonation(ImpersonationActions.StepUp)
            .AllowRestrictedSessionKinds(routes.SetupKinds)
            .AdmitAccountChangeStepUp(routes, false);
        group
            .MapPost(
                "/step-up/totp/complete",
                (Delegate)(
                    (HttpContext http) =>
                        SessionAsync(http, async (service, feature) =>
                        {
                            await StepUpAccess.RequireMintAsync(http, feature);
                            CodeInput input =
                                await SessionEndpoints.ReadAsync<CodeInput>(
                                    http
                                );
                            return Ok(
                                Proof(
                                    await service.CompleteVerificationAsync(
                                        input.ChallengeId,
                                        input.Code,
                                        AuthenticationPurpose.StepUp,
                                        http.RequestAborted
                                    )
                                )
                            );
                        })
                )
            )
            .RequireAuthorization(SessionScheme)
            .RefuseImpersonation(ImpersonationActions.StepUp)
            .AllowRestrictedSessionKinds(routes.SetupKinds)
            .AdmitAccountChangeStepUp(routes, true);
        group
            .MapPost(
                "/step-up/passkey",
                (Delegate)(
                    (HttpContext http) =>
                        SessionAsync(
                            http,
                            async (service, feature) =>
                            {
                                StepUpInput input =
                                    await SessionEndpoints.ReadAsync<StepUpInput>(
                                        http
                                    );
                                bool accountChange =
                                    await AccountChangeAccess.RequestedAsync(
                                        http,
                                        feature,
                                        input.Purpose
                                    );
                                return Ok(
                                    Options(
                                        accountChange
                                            ? await service.BeginAccountChangeAsync(
                                                StrongAuthenticationMethods.Passkey,
                                                http.RequestAborted
                                            )
                                            : await service.BeginVerificationAsync(
                                                StrongAuthenticationMethods.Passkey,
                                                AuthenticationPurpose.StepUp,
                                                http.RequestAborted
                                            )
                                    )
                                );
                            },
                            passkeys: true
                        )
                )
            )
            .RequireAuthorization(SessionScheme)
            .RefuseImpersonation(ImpersonationActions.StepUp)
            .AllowRestrictedSessionKinds(routes.SetupKinds)
            .AdmitAccountChangeStepUp(routes, false);
        group
            .MapPost(
                "/step-up/passkey/complete",
                (Delegate)(
                    (HttpContext http) =>
                        SessionAsync(
                            http,
                            async (service, feature) =>
                            {
                                await StepUpAccess.RequireMintAsync(
                                    http,
                                    feature
                                );
                                PasskeyInput input =
                                    await SessionEndpoints.ReadAsync<PasskeyInput>(
                                        http,
                                        PasskeyBodyBytes
                                    );
                                return Ok(
                                    Proof(
                                        await service.CompletePasskeyStepUpAsync(
                                            input.ChallengeId,
                                            Credential(input.Credential),
                                            http.RequestAborted
                                        )
                                    )
                                );
                            },
                            passkeys: true
                        )
                )
            )
            .RequireAuthorization(SessionScheme)
            .RefuseImpersonation(ImpersonationActions.StepUp)
            .AllowRestrictedSessionKinds(routes.SetupKinds)
            .AdmitAccountChangeStepUp(routes, true, PasskeyBodyBytes);
    }

    private static void MapPasskeyLogin(
        RouteGroupBuilder group,
        string path,
        SessionProfile profile
    )
    {
        RouteGroupBuilder login = group
            .MapGroup("/passkey-login/" + path)
            .RequireCors(
                profile == SessionProfile.Browser
                    ? InteractiveSessionDefaults.BrowserCors
                    : InteractiveSessionDefaults.NativeCors
            );
        login
            .MapPost(
                "/begin",
                (HttpContext http, SessionHttpTransport transport) =>
                    HandleAsync(http, async () =>
                    {
                        // No credential here: a refusal is the plain 403.
                        SessionClient client = await PasskeyLoginClientAsync(
                            http,
                            transport,
                            profile,
                            null
                        );
                        await SessionEndpoints.ReadAsync<EmptyInput>(http);
                        AuthenticationOptions options = await Scope(http)
                            .RunAsAsync(Anonymous(client), () =>
                                Passkeys(http)
                                    .BeginPasskeyLoginAsync(
                                        null,
                                        http.RequestAborted
                                    )
                            );
                        return Ok(Options(options));
                    })
            )
            .AllowAnonymous();
        login
            .MapPost(
                "/complete",
                (
                    HttpContext http,
                    SessionHttpTransport transport,
                    InteractiveSessionService sessions
                ) => HandleAsync(http, async () =>
                    {
                        SessionClient client = await PasskeyLoginClientAsync(
                            http,
                            transport,
                            profile,
                            "Authentication.InvalidProof"
                        );
                        PasskeyLoginInput input =
                            await SessionEndpoints.ReadAsync<PasskeyLoginInput>(
                                http,
                                PasskeyBodyBytes
                            );
                        string credential = Credential(input.Credential);
                        // A blocked subject answers AccountBlocked here,
                        // before the session and the post-login hook.
                        (AuthenticationTicket proof, string? zone) =
                            await Scope(http)
                                .RunAsAsync(Anonymous(client), () =>
                                    http
                                        .RequestServices.GetRequiredService<LoginFlowService>()
                                        .CompletePasskeySignInAsync(
                                            Passkeys(http),
                                            input.ChallengeId,
                                            credential,
                                            http.RequestAborted
                                        )
                                );
                        http.RequestServices.GetService<LoginFlowScope>()
                            ?.Set(LoginMethods.Passkey);
                        SessionGrant grant =
                            await sessions.LoginWithInformationAsync(
                                proof.Subject,
                                proof.Token,
                                input.RequestId,
                                client,
                                transport.ReadLoginInformation(
                                    http,
                                    input.LoginInformation
                                ),
                                // The assertion is the whole login: its zone
                                // is the one a later step-up may measure.
                                new SessionLoginOptions
                                {
                                    StepUpZoneId = zone,
                                },
                                http.RequestAborted
                            );
                        return Ok(
                            await SessionEndpoints.GrantAsync(
                                http,
                                transport,
                                grant
                            )
                        );
                    })
            )
            .AllowAnonymous();
    }

    // Client, then the method, then the access check, then the attempt
    // limit, so a rejected client, a disabled method or a blocked source
    // spends no attempt.
    private static async Task<SessionClient> PasskeyLoginClientAsync(
        HttpContext http,
        SessionHttpTransport transport,
        SessionProfile profile,
        string? deniedCode
    )
    {
        SessionClient client = SessionEndpoints.ClientForWrite(
            http,
            transport,
            profile
        );
        IServiceProvider services = http.RequestServices;
        if (!PasskeyLoginEnabled(services))
        {
            throw new StrongAuthenticationException(
                "Authentication.MethodUnavailable"
            );
        }
        await AnonymousAccess.RequireLoginAsync(http, deniedCode);
        TasselliIdentityOptions options = services
            .GetRequiredService<IOptions<TasselliIdentityOptions>>()
            .Value;
        string network = http.GetClientIpPartition();
        ActionLimitKey key =
            network == "anonymous"
                ? new(
                    "passkey.login.global",
                    "global",
                    options.PasskeyLoginGlobalLimit.Window,
                    options.PasskeyLoginGlobalLimit.Max
                )
                : new(
                    "passkey.login.network",
                    AuthenticationRules.Hash(network),
                    options.PasskeyLoginNetworkLimit.Window,
                    options.PasskeyLoginNetworkLimit.Max
                );
        Result admitted = await services
            .GetRequiredService<IAuthenticationAttemptLimiter>()
            .TryAcquireAsync(
                [key],
                services.GetRequiredService<TimeProvider>().GetUtcNow(),
                http.RequestAborted
            );
        if (admitted.IsFailure)
        {
            throw new StrongAuthenticationException(
                "Authentication.AttemptsExceeded"
            )
            {
                RetryAfterSeconds = admitted.Error is RetryAfterError retry
                    ? retry.RetryAfterSeconds
                    : 1,
            };
        }
        return client;
    }

    private static async Task RenameAdmittedAsync(
        HttpContext http,
        SessionHttpIdentityFeature feature
    )
    {
        IServiceProvider services = http.RequestServices;
        AttemptLimit limit = services
            .GetRequiredService<IOptions<TasselliIdentityOptions>>()
            .Value.FactorRenameLimit;
        Result admitted = await services
            .GetRequiredService<IAuthenticationAttemptLimiter>()
            .TryAcquireAsync(
                [
                    new(
                        "factor.rename.subject",
                        AuthenticationRules.SubjectKey(
                            feature.Identity.Session.Authentication.Subject
                        ),
                        limit.Window,
                        limit.Max
                    ),
                ],
                services.GetRequiredService<TimeProvider>().GetUtcNow(),
                http.RequestAborted
            );
        if (admitted.IsFailure)
        {
            throw new StrongAuthenticationException(
                "Authentication.AttemptsExceeded"
            )
            {
                RetryAfterSeconds = admitted.Error is RetryAfterError retry
                    ? retry.RetryAfterSeconds
                    : 1,
            };
        }
    }

    private static bool PasskeyLoginEnabled(IServiceProvider services) =>
        (
            services
                .GetRequiredService<IOptions<TasselliIdentityOptions>>()
                .Value.LoginMethods & LoginMethods.Passkey
        ) != 0
        && (
            services
                .GetRequiredService<IOptions<StrongAuthenticationOptions>>()
                .Value.Methods & StrongAuthenticationMethods.Passkey
        ) != 0;

    // After a factor enrollment: lifts a stored SetupRequired or
    // PasswordChangeRequired restriction once the rules are met and the
    // product has no restriction of its own, then, when the first factor was
    // proven again for this enrollment, raises the session to MultiFactor
    // with new credentials (the grant shape of a login, written to the
    // transport). Best effort: the enrollment is already committed.
    // The factor state is read fresh, past the evaluator's cache for this
    // request. signInAgainForMfa says whether the client should offer a new
    // login to reach MultiFactor.
    private static async Task<object> EnrolledAsync(
        HttpContext http,
        SessionHttpIdentityFeature feature,
        StrongAuthenticationMethods method,
        ChallengeStepUp? begun
    )
    {
        IServiceProvider services = http.RequestServices;
        AuthenticationPolicyEvaluator evaluator =
            services.GetRequiredService<AuthenticationPolicyEvaluator>();
        SessionState session = feature.Identity.Session;
        SessionAuthentication login = session.Authentication;
        AuthenticationPrincipalFacts? facts = await evaluator.PrincipalAsync(
            login.Subject,
            http.RequestAborted
        );
        if (facts is null)
        {
            return new { signInAgainForMfa = false };
        }
        // A device key counts on the client that owns it.
        string? clientId = TasselliAssurance.NativeClientId(feature.Client);
        AuthenticationFactorState factors = await evaluator.FactorsAsync(
            login.Subject,
            http.RequestAborted,
            fresh: true,
            clientId: clientId
        );
        MfaPolicy mfa = await evaluator.MfaPolicyAsync(
            login.Subject,
            http.RequestAborted
        );
        AuthenticationRequirements requirements = evaluator.Evaluate(
            facts,
            await evaluator.WithApprovalAsync(
                login.Subject,
                factors,
                mfa,
                clientId,
                http.RequestAborted
            ),
            false,
            login.Assurance,
            evaluator.Now,
            mfa,
            clientId
        );
        if (facts.Restriction is null && !requirements.SetupRequired)
        {
            await LiftRepairedAsync(http, feature);
        }
        SessionGrant? raised =
            facts.Restriction is null
            && PrimaryProven(http, session, begun, evaluator)
                ? await RaiseAsync(http, feature, method)
                : null;
        if (raised is not null)
        {
            var value = (JsonObject)
                JsonSerializer.SerializeToNode(
                    await SessionEndpoints.GrantAsync(
                        http,
                        services.GetRequiredService<SessionHttpTransport>(),
                        raised
                    ),
                    Json
                )!;
            value.Insert(0, "signInAgainForMfa", false);
            return value;
        }
        return new
        {
            signInAgainForMfa = requirements.MfaRequired
                && !AuthenticationRules.Meets(
                    login.Assurance,
                    AuthenticationAssurance.MultiFactor
                ),
        };
    }

    // The raise needs the first factor proven again for this enrollment, so
    // a stolen session alone never gains MultiFactor: a Primary-method
    // step-up proof (password reauthentication or CompletePrimaryStepUpAsync)
    // redeemed on this request, or recorded on the enrollment challenge at
    // its begin, minted for this session (not only this client binding), of
    // its versions and within StepUpMaximumAge.
    // Either is single use: the request redeemed it, or the completion
    // consumed the challenge that carried it.
    private static bool PrimaryProven(
        HttpContext http,
        SessionState session,
        ChallengeStepUp? begun,
        AuthenticationPolicyEvaluator evaluator
    )
    {
        SessionAuthentication login = session.Authentication;
        DateTimeOffset now = evaluator.Now;
        TimeSpan age = evaluator.Options.StepUpMaximumAge;
        bool Fresh(DateTimeOffset at) => at <= now && now - at <= age;
        return Scope(http).StepUp
                is { Method: StrongAuthenticationMethods.Primary } redeemed
                && redeemed.SessionId == session.Id
                && redeemed.Subject == login.Subject
                && redeemed.SecurityVersion == login.SecurityVersion
                && Fresh(redeemed.AuthenticatedAt)
            || Scope(http).AccountChange
                is {
                    Proof:
                    { Method: StrongAuthenticationMethods.Primary } change,
                } owned
                && owned.Subject == login.Subject
                && change.SessionId == session.Id
                && change.SecurityVersion == login.SecurityVersion
                && change.SessionVersion == login.SessionVersion
                && Fresh(change.AuthenticatedAt)
            || begun is { Method: StrongAuthenticationMethods.Primary } recorded
                && recorded.SessionId == session.Id
                && recorded.SecurityVersion == login.SecurityVersion
                && recorded.SessionVersion == login.SessionVersion
                && Fresh(recorded.AuthenticatedAt);
    }

    // Best effort after a committed enrollment; null leaves the session and
    // its credentials as they were.
    private static async Task<SessionGrant?> RaiseAsync(
        HttpContext http,
        SessionHttpIdentityFeature feature,
        StrongAuthenticationMethods method
    )
    {
        SessionState session = feature.Identity.Session;
        IServiceProvider services = http.RequestServices;
        ILogger logger = services
            .GetRequiredService<ILoggerFactory>()
            .CreateLogger(typeof(IdentityEndpoints));
        try
        {
            SessionGrant? raised = await services
                .GetRequiredService<InteractiveSessionService>()
                .RaiseAfterEnrollmentAsync(
                    services
                        .GetRequiredService<SessionHttpTransport>()
                        .AccessToken(http, feature.Client),
                    feature.Client,
                    session,
                    method,
                    http.RequestAborted
                );
            if (raised is null)
            {
                LogRaiseRefused(logger, session.Id);
            }
            return raised;
        }
        catch (StrongAuthenticationException error)
            when (error.Code == "Authentication.InvalidSession")
        {
            // The enrollment ended the session (FactorChangeEffect RevokeAll)
            // or another request changed it.
            LogRaiseRefused(logger, session.Id);
            return null;
        }
        catch (Exception error) when (error is not OperationCanceledException)
        {
            LogRaiseFailed(logger, session.Id, error);
            return null;
        }
    }

    // Best effort after a committed repair; null while a restriction still
    // applies (for example a password change pending after an enrollment).
    private static async Task<bool?> LiftRepairedAsync(
        HttpContext http,
        SessionHttpIdentityFeature feature
    )
    {
        SessionState session = feature.Identity.Session;
        if (
            session.Restriction?.Kind
            is not (
                SessionRestrictionKind.SetupRequired
                or SessionRestrictionKind.PasswordChangeRequired
            )
        )
        {
            return null;
        }
        IServiceProvider services = http.RequestServices;
        ILogger logger = services
            .GetRequiredService<ILoggerFactory>()
            .CreateLogger(typeof(IdentityEndpoints));
        try
        {
            bool? lifted = await services
                .GetRequiredService<InteractiveSessionService>()
                .LiftRepairedRestrictionAsync(
                    services
                        .GetRequiredService<SessionHttpTransport>()
                        .AccessToken(http, feature.Client),
                    feature.Client,
                    http.RequestAborted
                );
            if (lifted == false)
            {
                LogLiftRefused(logger, session.Id);
            }
            return lifted;
        }
        catch (Exception error) when (error is not OperationCanceledException)
        {
            LogLiftFailed(logger, session.Id, error);
            return null;
        }
    }

    private static Task<IResult> SessionAsync(
        HttpContext http,
        Func<
            StrongAuthenticationService,
            SessionHttpIdentityFeature,
            Task<IResult>
        > action,
        bool passkeys = false
    ) => HandleAsync(http, () =>
        {
            SessionHttpIdentityFeature feature = Feature(http);
            RefuseImpersonation(http, feature);
            StrongAuthenticationService service = TasselliAssurance.Service(
                http.RequestServices,
                passkeys
                    ? http.RequestServices.GetService<IPasskeyVerifier>()
                    : null
            );
            return Scope(http)
                .RunAsAsync(TasselliAssurance.SessionActor(feature, http), () =>
                    action(service, feature)
                );
        });

    // Tasselli routes refuse these operations themselves, so a host
    // authority that does not copy the actor cannot open them here.
    private static RouteHandlerBuilder RefuseImpersonation(
        this RouteHandlerBuilder builder,
        string action
    ) => builder.WithMetadata(new ImpersonationRefusal(action));

    private static void RefuseImpersonation(
        HttpContext http,
        SessionHttpIdentityFeature feature
    )
    {
        if (
            feature.Identity.Session.Actor is not null
            && http.GetEndpoint()?.Metadata.GetMetadata<ImpersonationRefusal>()
                is { } refusal
        )
        {
            throw StrongAuthenticationException.ImpersonationRefused(
                refusal.Action
            );
        }
    }

    private static async Task<IResult> HandleAsync(
        HttpContext http,
        Func<Task<IResult>> action
    )
    {
        http.Response.Headers.CacheControl = "no-store";
        IdentityCors.VaryByOrigin(http.Response);
        try
        {
            return await action();
        }
        // Only these routes give the field and the reason (3.4); the
        // exception's own ClientError stays Error.Validation for hosts.
        catch (PasswordPolicyException error)
        {
            return Failure(http, PasswordPolicyError(error));
        }
        // Unmapped codes (a host configuration error such as InvalidPolicy)
        // propagate to the host exception handler.
        catch (StrongAuthenticationException error)
            when (Describe(error) is { } mapped)
        {
            return Failure(
                http,
                mapped,
                error.Code == AttestationUnavailable
                    ? StatusCodes.Status503ServiceUnavailable
                    : null
            );
        }
        catch (Exception error)
            when (error is JsonException or BadHttpRequestException)
        {
            return Failure(
                http,
                Error.Failure(
                    "Authentication.InvalidInput",
                    "The request is malformed."
                )
            );
        }
    }

    // The reason the refused password carries.
    private static FieldValidationError PasswordPolicyError(
        PasswordPolicyException refusal
    )
    {
        const string code = "Authentication.PasswordPolicy";
        (string description, int? max) = refusal.Result switch
        {
            PasswordPolicyResult.TooShort => (
                "The password is too short.",
                (int?)null
            ),
            PasswordPolicyResult.TooLong => (
                "The password is too long.",
                refusal.MaximumLength
            ),
            PasswordPolicyResult.TooFewCharacterClasses => (
                "The password has too few character classes.",
                (int?)null
            ),
            PasswordPolicyResult.Rejected => (
                "The password is not allowed.",
                (int?)null
            ),
            _ => (
                "The password does not meet the password policy.",
                (int?)null
            ),
        };
        return new FieldValidationError(code, description, "newPassword", max);
    }

    private static Error? Describe(StrongAuthenticationException error) =>
        error.Code switch
        {
            "Authentication.InvalidInput"
            or "Authentication.InvalidLoginInformation" => Error.Failure(
                error.Code,
                "The request is malformed."
            ),
            "Authentication.InvalidProof" => Error.Failure(
                error.Code,
                "The proof is invalid or expired."
            ),
            "Authentication.AssuranceInsufficient" => Error.Failure(
                error.Code,
                "The proof is not strong enough."
            ),
            "Authentication.StepUpRequired"
            or "Authentication.ReauthenticationRequired"
            or "Authentication.PrimaryRequired" => Error.Unauthorized(
                error.Code,
                "A stronger or more recent authentication is required."
            ),
            "Authentication.InvalidSession" => Error.Unauthorized(
                error.Code,
                "The session is missing, expired or revoked."
            ),
            "Authentication.AccessDenied"
            or "Authentication.MethodUnavailable"
            or "Authentication.ClientRejected"
            or "Authentication.CsrfRejected"
            or "Authentication.ElevationUnavailable"
            or "Authentication.RevocationDenied" => Error.Forbidden(
                error.Code,
                "The request is not allowed."
            ),
            // From the session store when passkey login starts the session.
            "Authentication.SessionLimit"
            or "Authentication.RefreshConflict"
            or "Authentication.RefreshSuperseded" => Error.Conflict(
                error.Code,
                "The session could not be started; sign in again."
            ),
            "Authentication.FactorAlreadyExists"
            or "Authentication.FactorLimit"
            or "Authentication.FactorRequired"
            or "Authentication.FactorUnavailable"
            or "Authentication.Conflict"
            or "Authentication.CompletionLimit" => Error.Conflict(
                error.Code,
                "The request conflicts with the current factors."
            ),
            "Authentication.ActionChallengeExpired" => Error.Conflict(
                error.Code,
                "The confirmation is no longer open; ask again."
            ),
            "Authentication.ApprovalMismatch" => Error.Failure(
                error.Code,
                "The number does not match."
            ),
            "Authentication.ApprovalRefused" => Error.Conflict(
                error.Code,
                "The approval was refused; ask for a new code."
            ),
            "Authentication.ApprovalExpired" => Error.Conflict(
                error.Code,
                "The approval expired; ask for a new code."
            ),
            "Authentication.RecoveryUnavailable" => Error.Conflict(
                error.Code,
                "Recovery codes cannot be issued; enable recovery sessions and factor replacement."
            ),
            "Authentication.AttestationRejected" => Error.Failure(
                error.Code,
                "The attestation was refused."
            ),
            AttestationUnavailable => Error.Failure(
                error.Code,
                "The attestation could not be checked; try again later."
            ),
            AccessPolicyUnavailableError.DefaultCode =>
                new AccessPolicyUnavailableError(),
            // Admin input errors of the access routes answer 400, never 500.
            "Authentication.InvalidNetworkZone" => Error.Failure(
                error.Code,
                "The network zone is not valid."
            ),
            "Authentication.InvalidAccessRule" => Error.Failure(
                error.Code,
                "The access rule is not valid."
            ),
            // SessionRestricted, InvalidCredentials, PasswordPolicy,
            // AttemptsExceeded, MfaLoginRequired, MfaSetupRequired,
            // AccountBlocked, AccountNotLinked and LastLoginMethod.
            _ => error.ClientError,
        };

    private static IResult Ok(object value) =>
        Results.Json(new ResultEnvelope<object>(true, value, null), Json);

    private static IResult Failure(
        HttpContext http,
        Error error,
        int? status = null
    )
    {
        status ??= ErrorHttpStatus.Resolve(error);
        if (
            error is RetryAfterError retry
            && status == StatusCodes.Status429TooManyRequests
        )
        {
            http.Response.Headers.RetryAfter = retry.RetryAfterSeconds.ToString(
                CultureInfo.InvariantCulture
            );
        }
        return Results.Json(
            new ResultEnvelope<object>(false, null, error)
            {
                TraceId = TasselliTraceId.Get(http),
            },
            Json,
            statusCode: status
        );
    }

    private static object Proof(AuthenticationTicket ticket) =>
        new
        {
            proof = ticket.Token,
            assurance = Name(ticket.Assurance),
            ticket.ExpiresAt,
        };

    private static object Options(AuthenticationOptions options)
    {
        using var publicKey = JsonDocument.Parse(options.PublicKeyJson);
        return new
        {
            options.ChallengeId,
            publicKey = publicKey.RootElement.Clone(),
            options.ExpiresAt,
        };
    }

    // The WebAuthn credential is sent as a JSON object.
    private static string Credential(JsonElement credential) =>
        credential.ValueKind == JsonValueKind.Object
            ? credential.GetRawText()
            : throw new StrongAuthenticationException(
                "Authentication.InvalidInput"
            );

    private static string Name<TEnum>(TEnum value)
        where TEnum : struct, Enum =>
        JsonNamingPolicy.CamelCase.ConvertName(value.ToString());

    private static SessionHttpIdentityFeature Feature(HttpContext http) =>
        http.Features.Get<SessionHttpIdentityFeature>()
        ?? throw new InvalidOperationException(
            "The identity route requires the TasselliSession scheme."
        );

    private static AuthenticationActorScope Scope(HttpContext http) =>
        http.RequestServices.GetRequiredService<AuthenticationActorScope>();

    private static StrongAuthenticationService Passkeys(HttpContext http) =>
        TasselliAssurance.Service(
            http.RequestServices,
            http.RequestServices.GetService<IPasskeyVerifier>()
        );

    // Passkey login has no subject until the assertion names one.
    private static AuthenticationActor Anonymous(SessionClient client) =>
        new(null, client.Binding, null, AuthenticationAssurance.None, null);

    [LoggerMessage(
        Level = LogLevel.Warning,
        Message = "The repair restriction of session {SessionId} was not lifted after a repair."
    )]
    private static partial void LogLiftRefused(ILogger logger, Guid sessionId);

    [LoggerMessage(
        Level = LogLevel.Warning,
        Message = "Lifting the repair restriction of session {SessionId} failed after a repair."
    )]
    private static partial void LogLiftFailed(
        ILogger logger,
        Guid sessionId,
        Exception error
    );

    [LoggerMessage(
        Level = LogLevel.Information,
        Message = "Session {SessionId} kept its assurance after a factor enrollment."
    )]
    private static partial void LogRaiseRefused(ILogger logger, Guid sessionId);

    [LoggerMessage(
        Level = LogLevel.Warning,
        Message = "Raising the assurance of session {SessionId} failed after a factor enrollment."
    )]
    private static partial void LogRaiseFailed(
        ILogger logger,
        Guid sessionId,
        Exception error
    );

    internal sealed record IdentityRegistration(bool Passwords);

    private sealed record ImpersonationRefusal(string Action);

    private sealed record EmptyInput;

    // The optional purpose of a step-up begin or a reauthentication
    // completion: accountChange (RFC 0010).
    private sealed record StepUpInput(string? Purpose = null);

    // Browser sessions send ReturnPath, native sessions ClientId.
    private sealed record ReauthenticationInput(
        string? ReturnPath = null,
        string? ClientId = null
    );

    private sealed record NativeReauthenticationInput(
        string? ClientId,
        string? ChallengeId,
        string? Nonce,
        string? IdToken,
        string? Purpose = null
    );

    private sealed record PasswordInput(string Password, string? Purpose = null)
    {
        public override string ToString() => "[password input]";
    }

    private sealed record PasswordChangeInput(
        string CurrentPassword,
        string NewPassword
    )
    {
        public override string ToString() => "[password change input]";
    }

    private sealed record NameInput(string Name);

    private sealed record CodeInput(string ChallengeId, string Code)
    {
        public override string ToString() => "[verification code input]";
    }

    private sealed record PasskeyInput(
        string ChallengeId,
        JsonElement Credential
    );

    private sealed record PasskeyEnrollmentInput(
        string ChallengeId,
        JsonElement Credential,
        string Name
    );

    private sealed record PasskeyLoginInput(
        string ChallengeId,
        JsonElement Credential,
        string RequestId,
        SessionClientInformation? LoginInformation = null
    );
}
