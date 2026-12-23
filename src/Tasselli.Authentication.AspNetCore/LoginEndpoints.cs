using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.OneTimeIntents;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Kernel.AspNetCore;
using Tasselli.Kernel.Common;

namespace Tasselli.Authentication.AspNetCore;

public static partial class IdentityEndpoints
{
    /// <summary>
    /// Maps the Tasselli login routes under prefix: password login
    /// (with AddTasselliIdentity passwords) and the second factor, per
    /// profile (browser and native), through LoginFlowService; the email link
    /// request and completion per profile when an IEmailLinkLoginMailer is
    /// registered; POST /login/browser/oidc/complete after
    /// AddTasselliIdentityOidcLogin. MapTasselliIdentity does not map
    /// them. Same group conventions as MapTasselliIdentity. Requires
    /// AddTasselliIdentity, an ILoginContinuationStore and an
    /// IAuthenticationAttemptLimiter (for example AddTasselliPasswordStore);
    /// password login also needs an IAuthenticationAccountResolver, email
    /// links (also required by LoginMethods.EmailLink) the resolver,
    /// AddTasselliOneTimeIntents with an IOneTimeIntentStore and an
    /// ISessionPrincipalSource, and OIDC login an ILoginProviderLinks. A
    /// missing dependency throws InvalidOperationException here.
    /// </summary>
    public static RouteGroupBuilder MapTasselliLogin(
        this IEndpointRouteBuilder endpoints,
        string prefix = "/auth/identity"
    )
    {
        ArgumentNullException.ThrowIfNull(endpoints);
        IdentityRegistration registration = Registered(
            endpoints,
            nameof(MapTasselliLogin)
        );
        IServiceProviderIsService services =
            endpoints.ServiceProvider.GetRequiredService<IServiceProviderIsService>();
        if (!services.IsService(typeof(ILoginContinuationStore)))
        {
            throw new InvalidOperationException(
                "Tasselli login needs an ILoginContinuationStore, for example AddTasselliLoginContinuationStore or AddTasselliPasswordStore."
            );
        }
        if (!services.IsService(typeof(IAuthenticationAttemptLimiter)))
        {
            throw new InvalidOperationException(
                "Tasselli login needs an IAuthenticationAttemptLimiter, for example AddTasselliPasswordStore."
            );
        }
        if (
            registration.Passwords
            && !services.IsService(typeof(IAuthenticationAccountResolver))
        )
        {
            throw new InvalidOperationException(
                "Tasselli password login needs an IAuthenticationAccountResolver."
            );
        }
        // Before the identity options are read: their start check names the
        // same port, but here as InvalidOperationException.
        bool oidc = services.IsService(typeof(OidcLoginRegistration));
        if (oidc && !services.IsService(typeof(ILoginProviderLinks)))
        {
            throw new InvalidOperationException(
                "Tasselli OIDC login needs an ILoginProviderLinks."
            );
        }
        bool emailLink = services.IsService(typeof(IEmailLinkLoginMailer));
        if (
            !emailLink
            && (
                endpoints
                    .ServiceProvider.GetRequiredService<
                        IOptions<TasselliIdentityOptions>
                    >()
                    .Value.LoginMethods & LoginMethods.EmailLink
            ) != 0
        )
        {
            throw new InvalidOperationException(
                "LoginMethods.EmailLink needs an IEmailLinkLoginMailer."
            );
        }
        if (
            emailLink
            && !(
                services.IsService(typeof(IAuthenticationAccountResolver))
                && services.IsService(typeof(OneTimeIntentService))
                && services.IsService(typeof(IOneTimeIntentStore))
                && services.IsService(typeof(ISessionPrincipalSource))
            )
        )
        {
            throw new InvalidOperationException(
                "Tasselli email link login needs an IAuthenticationAccountResolver, AddTasselliOneTimeIntents with an IOneTimeIntentStore and an ISessionPrincipalSource."
            );
        }
        RouteServices.Require(
            endpoints,
            nameof(MapTasselliLogin),
            typeof(SessionHttpTransport),
            typeof(LoginFlowService)
        );
        if (registration.Passwords)
        {
            RouteServices.Require(
                endpoints,
                nameof(MapTasselliLogin),
                typeof(PasswordCredentialService)
            );
        }
        if (emailLink)
        {
            RouteServices.Require(
                endpoints,
                nameof(MapTasselliLogin),
                typeof(EmailLinkLoginService)
            );
        }
        RouteGroupBuilder group = Group(endpoints, prefix);
        MapLogin(group, "browser", SessionProfile.Browser, registration);
        MapLogin(group, "native", SessionProfile.Native, registration);
        if (emailLink)
        {
            MapEmailLink(group, "browser", SessionProfile.Browser);
            MapEmailLink(group, "native", SessionProfile.Native);
        }
        if (oidc)
        {
            MapOidcFinish(group);
        }
        return group;
    }

    /// <summary>
    /// Maps DELETE /login-providers/{providerId} under prefix: unlinks an
    /// external login provider from the session subject after a current
    /// step-up (browsers send X-Session-CSRF; AcceptTasselliStepUp). When
    /// the subject has no password and no passkey the port refuses to remove
    /// the last link: 409 Authentication.LastLoginMethod. Same group
    /// conventions as MapTasselliIdentity. Requires AddTasselliIdentity
    /// and an ILoginProviderLinks with UnlinkAsync; a missing dependency
    /// throws InvalidOperationException here.
    /// </summary>
    public static RouteGroupBuilder MapTasselliLoginProviders(
        this IEndpointRouteBuilder endpoints,
        string prefix = "/auth/identity"
    )
    {
        ArgumentNullException.ThrowIfNull(endpoints);
        Registered(endpoints, nameof(MapTasselliLoginProviders));
        if (
            !endpoints
                .ServiceProvider.GetRequiredService<IServiceProviderIsService>()
                .IsService(typeof(ILoginProviderLinks))
        )
        {
            throw new InvalidOperationException(
                "MapTasselliLoginProviders needs an ILoginProviderLinks."
            );
        }
        RouteGroupBuilder group = Group(endpoints, prefix);
        group
            .MapDelete(
                "/login-providers/{providerId}",
                (HttpContext http, string providerId) =>
                    SessionAsync(http, async (service, feature) =>
                    {
                        AuthenticationRules.Text(providerId, 128);
                        await service.RequireCurrentAssuranceAsync(
                            true,
                            http.RequestAborted
                        );
                        AuthenticationSubject subject = feature
                            .Identity
                            .Session
                            .Authentication
                            .Subject;
                        // Read under the request; a concurrent passkey or
                        // password removal can still race the unlink (6.7).
                        bool keepAtLeastOne =
                            !await HasPasswordAsync(http, subject)
                            && (
                                await http
                                    .RequestServices.GetRequiredService<IStrongAuthenticationStore>()
                                    .ReadAsync(subject, http.RequestAborted)
                            )
                                ?.Passkeys
                                .IsDefaultOrEmpty != false;
                        if (
                            !await http
                                .RequestServices.GetRequiredService<ILoginProviderLinks>()
                                .UnlinkAsync(
                                    subject,
                                    providerId,
                                    keepAtLeastOne,
                                    AuthenticationRules.SubjectKey(subject),
                                    http.RequestAborted
                                )
                        )
                        {
                            throw new StrongAuthenticationException(
                                "Authentication.LastLoginMethod"
                            );
                        }
                        await SecurityEventEmitter.EmitAsync(
                            [
                                .. http.RequestServices.GetServices<ISecurityEventObserver>(),
                            ],
                            new(
                                SecurityEventKind.LoginProviderUnlinked,
                                subject,
                                http.RequestServices.GetRequiredService<TimeProvider>()
                                    .GetUtcNow()
                            )
                            {
                                ActorKey = AuthenticationRules.SubjectKey(
                                    subject
                                ),
                                ProviderId = providerId,
                            },
                            http.RequestAborted
                        );
                        await QueueProviderRevocationAsync(
                            http,
                            subject,
                            providerId
                        );
                        return Results.NoContent();
                    })
            )
            .RequireAuthorization(SessionScheme)
            .RefuseImpersonation(ImpersonationActions.LoginProviderUnlink)
            .AcceptTasselliStepUp();
        return group;
    }

    /// <summary>
    /// Maps the password routes under prefix: GET /password-policy, POST
    /// /password (change, session routes that admit the repair restrictions)
    /// and, with PasswordCredentialOptions.ResetEnabled, the reset request and
    /// completion per profile. Same group conventions as MapTasselliIdentity.
    /// Requires AddTasselliIdentity with passwords.
    /// </summary>
    public static RouteGroupBuilder MapTasselliPasswordRoutes(
        this IEndpointRouteBuilder endpoints,
        string prefix = "/auth/identity"
    ) => endpoints.MapTasselliPasswordRoutes(_ => { }, prefix);

    /// <summary>
    /// MapTasselliPasswordRoutes with the restriction kinds POST /password
    /// admits set by configure (TasselliIdentityRouteOptions.RepairKinds).
    /// </summary>
    public static RouteGroupBuilder MapTasselliPasswordRoutes(
        this IEndpointRouteBuilder endpoints,
        Action<TasselliIdentityRouteOptions> configure,
        string prefix = "/auth/identity"
    )
    {
        ArgumentNullException.ThrowIfNull(endpoints);
        var routes = TasselliIdentityRouteOptions.Read(configure);
        if (!Registered(endpoints, nameof(MapTasselliPasswordRoutes)).Passwords)
        {
            throw new InvalidOperationException(
                "Call AddTasselliIdentity with passwords before MapTasselliPasswordRoutes."
            );
        }
        RouteServices.Require(
            endpoints,
            nameof(MapTasselliPasswordRoutes),
            typeof(PasswordCredentialService),
            typeof(PasswordPolicyChecker)
        );
        RouteGroupBuilder group = Group(endpoints, prefix);
        group.MapGet("/password-policy", PasswordPolicyAsync).AllowAnonymous();
        group
            .MapPost("/password", ChangePasswordAsync)
            .RequireAuthorization(SessionScheme)
            .RefuseImpersonation(ImpersonationActions.Password)
            .AllowRestrictedSessionKinds(routes.RepairKinds)
            .WithMetadata(AccountChangeRouteMetadata.Instance);
        if (
            endpoints
                .ServiceProvider.GetRequiredService<
                    IOptions<PasswordCredentialOptions>
                >()
                .Value.ResetEnabled
        )
        {
            RouteServices.Require(
                endpoints,
                nameof(MapTasselliPasswordRoutes),
                typeof(SessionHttpTransport),
                typeof(PasswordResetService)
            );
            MapReset(group, "browser", SessionProfile.Browser);
            MapReset(group, "native", SessionProfile.Native);
        }
        return group;
    }

    private static IdentityRegistration Registered(
        IEndpointRouteBuilder endpoints,
        string method
    ) =>
        endpoints.ServiceProvider.GetService<IdentityRegistration>()
        ?? throw new InvalidOperationException(
            $"Call AddTasselliIdentity before {method}."
        );

    private static RouteGroupBuilder Group(
        IEndpointRouteBuilder endpoints,
        string prefix
    ) =>
        endpoints
            .MapGroup(prefix)
            .RequireCors(InteractiveSessionDefaults.IdentityCors)
            .WithTasselliDenials();

    private static RouteGroupBuilder ProfileGroup(
        RouteGroupBuilder group,
        string path,
        SessionProfile profile
    ) =>
        group
            .MapGroup(path)
            .RequireCors(
                profile == SessionProfile.Browser
                    ? InteractiveSessionDefaults.BrowserCors
                    : InteractiveSessionDefaults.NativeCors
            );

    private static void MapLogin(
        RouteGroupBuilder group,
        string path,
        SessionProfile profile,
        IdentityRegistration registration
    )
    {
        RouteGroupBuilder login = ProfileGroup(
            group,
            "/login/" + path,
            profile
        );
        if (registration.Passwords)
        {
            login
                .MapPost(
                    "/password",
                    (
                        HttpContext http,
                        SessionHttpTransport transport,
                        PasswordCredentialService passwords,
                        LoginFlowService flow
                    ) => HandleAsync(http, async () =>
                        {
                            // Client, then the method, then the body, so a
                            // rejected client or a disabled method spends no
                            // attempt.
                            SessionClient client =
                                SessionEndpoints.ClientForWrite(
                                    http,
                                    transport,
                                    profile
                                );
                            RequirePasswordLogin(http.RequestServices);
                            await AnonymousAccess.RequireLoginAsync(
                                http,
                                "Authentication.InvalidCredentials"
                            );
                            PasswordLoginInput input =
                                await SessionEndpoints.ReadAsync<PasswordLoginInput>(
                                    http
                                );
                            LoginStart start = new(client, input.RequestId)
                            {
                                NetworkPartition = http.GetClientIpPartition(),
                                Persistent = input.Persistent,
                                ProductContext = input.Context,
                                LoginInformation =
                                    transport.ReadLoginInformation(
                                        http,
                                        input.LoginInformation
                                    ),
                                RememberedFactor =
                                    transport.ReadRememberedFactor(http),
                                UseRememberedFactor = input.UseRememberedFactor,
                                DeviceKey = input.DeviceKey,
                            };
                            // The size of the product context, before any
                            // password is verified.
                            LoginFlowService.CheckStart(start);
                            await using var read = new LoginRead();
                            PasswordLoginResult result =
                                await passwords.VerifyLoginAsync(
                                    new(input.Login, input.Password, client)
                                    {
                                        NetworkPartition =
                                            start.NetworkPartition,
                                    },
                                    read,
                                    http.RequestAborted
                                );
                            return Ok(
                                await LoginValueAsync(
                                    http,
                                    transport,
                                    await flow.StartAsync(
                                        result,
                                        read.Account,
                                        start,
                                        http.RequestAborted
                                    )
                                )
                            );
                        })
                )
                .AllowAnonymous();
        }
        RouteGroupBuilder factor = login.MapGroup("/second-factor");
        MapSecondFactorCode(
            factor,
            "/totp",
            profile,
            StrongAuthenticationMethods.Totp
        );
        MapSecondFactorCode(
            factor,
            "/recovery",
            profile,
            StrongAuthenticationMethods.Recovery
        );
        factor
            .MapPost(
                "/passkey",
                (
                    HttpContext http,
                    SessionHttpTransport transport,
                    LoginFlowService flow
                ) => HandleAsync(http, async () =>
                    {
                        SessionClient client = SessionEndpoints.ClientForWrite(
                            http,
                            transport,
                            profile
                        );
                        await AnonymousAccess.RequireAsync(
                            http,
                            "Authentication.InvalidProof"
                        );
                        PasskeyBeginInput input =
                            await SessionEndpoints.ReadAsync<PasskeyBeginInput>(
                                http
                            );
                        return Ok(
                            Options(
                                await flow.BeginPasskeySecondFactorAsync(
                                    input.Continuation,
                                    client,
                                    http.GetClientIpPartition(),
                                    http.RequestAborted
                                )
                            )
                        );
                    })
            )
            .AllowAnonymous();
        factor
            .MapPost(
                "/passkey/complete",
                (
                    HttpContext http,
                    SessionHttpTransport transport,
                    LoginFlowService flow
                ) => HandleAsync(http, async () =>
                    {
                        SessionClient client = SessionEndpoints.ClientForWrite(
                            http,
                            transport,
                            profile
                        );
                        await AnonymousAccess.RequireLoginAsync(
                            http,
                            "Authentication.InvalidProof"
                        );
                        PasskeyCompleteInput input =
                            await SessionEndpoints.ReadAsync<PasskeyCompleteInput>(
                                http,
                                PasskeyBodyBytes
                            );
                        string credential = Credential(input.Credential);
                        return Ok(
                            await LoginValueAsync(
                                http,
                                transport,
                                await flow.CompletePasskeySecondFactorAsync(
                                    input.Continuation,
                                    input.ChallengeId,
                                    credential,
                                    SecondFactorStart(
                                        http,
                                        transport,
                                        client,
                                        input.RequestId,
                                        input.LoginInformation,
                                        input.RememberFactor
                                    ),
                                    http.RequestAborted
                                )
                            )
                        );
                    })
            )
            .AllowAnonymous();
        // The device key is a native factor: the routes exist for a native
        // client of a host that registered it, whatever AllowLoginSecondFactor
        // says, since a required key is asked without being named.
        if (
            profile == SessionProfile.Native
            && (
                (IEndpointRouteBuilder)group
            ).ServiceProvider.GetService<DeviceKeyRegistered>()
                is not null
        )
        {
            MapDeviceKeySecondFactor(factor, profile);
        }
        if (
            profile == SessionProfile.Browser
            && (
                (IEndpointRouteBuilder)group
            ).ServiceProvider.GetService<DeviceKeyApprovalsRegistered>()
                is not null
        )
        {
            MapDeviceKeyApprovalSecondFactor(factor, profile);
        }
    }

    private static void MapDeviceKeySecondFactor(
        RouteGroupBuilder factor,
        SessionProfile profile
    )
    {
        factor
            .MapPost(
                "/device-key",
                (
                    HttpContext http,
                    SessionHttpTransport transport,
                    LoginFlowService flow
                ) => HandleAsync(http, async () =>
                    {
                        SessionClient client = SessionEndpoints.ClientForWrite(
                            http,
                            transport,
                            profile
                        );
                        await AnonymousAccess.RequireAsync(
                            http,
                            "Authentication.InvalidProof"
                        );
                        DeviceKeyBeginInput input =
                            await SessionEndpoints.ReadAsync<DeviceKeyBeginInput>(
                                http,
                                DeviceKeyBodyBytes
                            );
                        DeviceKeyChallenge challenge =
                            await flow.BeginDeviceKeySecondFactorAsync(
                                input.Continuation,
                                client,
                                input.KeyId,
                                http.GetClientIpPartition(),
                                http.RequestAborted
                            );
                        return Ok(
                            new
                            {
                                challenge.ChallengeId,
                                challenge.Message,
                                challenge.ExpiresAt,
                            }
                        );
                    })
            )
            .AllowAnonymous();
        factor
            .MapPost(
                "/device-key/complete",
                (
                    HttpContext http,
                    SessionHttpTransport transport,
                    LoginFlowService flow
                ) => HandleAsync(http, async () =>
                    {
                        SessionClient client = SessionEndpoints.ClientForWrite(
                            http,
                            transport,
                            profile
                        );
                        await AnonymousAccess.RequireLoginAsync(
                            http,
                            "Authentication.InvalidProof"
                        );
                        DeviceKeyCompleteInput input =
                            await SessionEndpoints.ReadAsync<DeviceKeyCompleteInput>(
                                http,
                                DeviceKeyBodyBytes
                            );
                        return Ok(
                            await LoginValueAsync(
                                http,
                                transport,
                                await flow.CompleteDeviceKeySecondFactorAsync(
                                    input.Continuation,
                                    input.ChallengeId,
                                    input.Signature,
                                    SecondFactorStart(
                                        http,
                                        transport,
                                        client,
                                        input.RequestId,
                                        input.LoginInformation,
                                        input.RememberFactor
                                    ),
                                    http.RequestAborted
                                )
                            )
                        );
                    })
            )
            .AllowAnonymous();
    }

    private static void MapEmailLink(
        RouteGroupBuilder group,
        string path,
        SessionProfile profile
    )
    {
        RouteGroupBuilder link = ProfileGroup(
            group,
            "/login/" + path + "/email-link",
            profile
        );
        link.MapPost(
                "",
                (
                    HttpContext http,
                    SessionHttpTransport transport,
                    EmailLinkLoginService links
                ) => HandleAsync(http, async () =>
                    {
                        SessionClient client = SessionEndpoints.ClientForWrite(
                            http,
                            transport,
                            profile
                        );
                        RequireEmailLink(http.RequestServices);
                        long started = http
                            .RequestServices.GetRequiredService<TimeProvider>()
                            .GetTimestamp();
                        // A blocked source gets the padded 202 of a login
                        // that does not exist, with nothing read or sent.
                        if (!await AnonymousAccess.AllowsAsync(http))
                        {
                            await AnonymousAccess.PadAsync(
                                http,
                                started,
                                http.RequestServices.GetRequiredService<
                                    IOptions<TasselliIdentityOptions>
                                >().Value.EmailLink.MinimumDuration
                            );
                            return Accepted();
                        }
                        EmailLinkInput input =
                            await SessionEndpoints.ReadAsync<EmailLinkInput>(
                                http
                            );
                        await links.RequestAsync(
                            input.Login,
                            client,
                            http.GetClientIpPartition(),
                            http.RequestAborted
                        );
                        return Accepted();
                    })
            )
            .AllowAnonymous();
        link.MapPost(
                "/complete",
                (
                    HttpContext http,
                    SessionHttpTransport transport,
                    EmailLinkLoginService links
                ) => HandleAsync(http, async () =>
                    {
                        SessionClient client = SessionEndpoints.ClientForWrite(
                            http,
                            transport,
                            profile
                        );
                        RequireEmailLink(http.RequestServices);
                        await AnonymousAccess.RequireLoginAsync(
                            http,
                            "Authentication.InvalidProof"
                        );
                        EmailLinkCompleteInput input =
                            await SessionEndpoints.ReadAsync<EmailLinkCompleteInput>(
                                http
                            );
                        return Ok(
                            await LoginValueAsync(
                                http,
                                transport,
                                await links.CompleteAsync(
                                    input.Token,
                                    new LoginStart(client, input.RequestId)
                                    {
                                        NetworkPartition =
                                            http.GetClientIpPartition(),
                                        Persistent = input.Persistent,
                                        ProductContext = input.Context,
                                        LoginInformation =
                                            transport.ReadLoginInformation(
                                                http,
                                                input.LoginInformation
                                            ),
                                        RememberedFactor =
                                            transport.ReadRememberedFactor(
                                                http
                                            ),
                                        UseRememberedFactor =
                                            input.UseRememberedFactor,
                                    },
                                    http.RequestAborted
                                )
                            )
                        );
                    })
            )
            .AllowAnonymous();
    }

    // Browser only: the callback set the continuation cookie for the client
    // context bound at begin.
    private static void MapOidcFinish(RouteGroupBuilder group) =>
        ProfileGroup(group, "/login/browser/oidc", SessionProfile.Browser)
            .MapPost(
                "/complete",
                (
                    HttpContext http,
                    SessionHttpTransport transport,
                    LoginFlowService flow
                ) => HandleAsync(http, async () =>
                    {
                        SessionClient client = SessionEndpoints.ClientForWrite(
                            http,
                            transport,
                            SessionProfile.Browser
                        );
                        TasselliOidcLogin.RequireEnabled(http.RequestServices);
                        await AnonymousAccess.RequireLoginAsync(
                            http,
                            "Authentication.InvalidProof"
                        );
                        OidcFinishInput input =
                            await SessionEndpoints.ReadAsync<OidcFinishInput>(
                                http
                            );
                        LoginStart start = new(client, input.RequestId)
                        {
                            NetworkPartition = http.GetClientIpPartition(),
                            Persistent = input.Persistent,
                            ProductContext = input.Context,
                            LoginInformation = transport.ReadLoginInformation(
                                http,
                                input.LoginInformation
                            ),
                            // Read here, on the same-site finish request,
                            // not on the cross-site callback: a Strict
                            // cookie never rides the callback.
                            RememberedFactor = transport.ReadRememberedFactor(
                                http
                            ),
                            UseRememberedFactor = input.UseRememberedFactor,
                        };
                        LoginFlowService.CheckStart(start);
                        SessionHttpTransport.OidcOutcome outcome =
                            transport.ReadOidcOutcome(http) is { } read
                            && read.BindingHash
                                == AuthenticationRules.Hash(client.Binding)
                                ? read
                                : throw new StrongAuthenticationException(
                                    "Authentication.InvalidProof"
                                );
                        LoginStep step;
                        try
                        {
                            step = outcome switch
                            {
                                {
                                    Status: TasselliOidcLogin.Continuation,
                                    Continuation: { } token,
                                } => await flow.FinishAsync(
                                    token,
                                    start,
                                    http.RequestAborted
                                ),
                                { Status: TasselliOidcLogin.NotLinked } =>
                                    throw new StrongAuthenticationException(
                                        AccountNotLinkedError.DefaultCode
                                    )
                                    {
                                        MappedError = outcome.Continuation
                                            is { } handle
                                            ? new AccountNotLinkedError(
                                                handle,
                                                outcome.RegistrationExpiresAt
                                            )
                                            : null,
                                    },
                                _ => throw new StrongAuthenticationException(
                                    "Authentication.InvalidProof"
                                ),
                            };
                        }
                        // A request still in progress keeps the cookie, so
                        // the client can submit again with the same requestId.
                        catch (StrongAuthenticationException error)
                            when (error.Code != "Authentication.Conflict")
                        {
                            transport.ClearOidcOutcome(http);
                            throw;
                        }
                        transport.ClearOidcOutcome(http);
                        return Ok(await LoginValueAsync(http, transport, step));
                    })
            )
            .AllowAnonymous();

    private static void RequireEmailLink(IServiceProvider services)
    {
        if (
            (
                services
                    .GetRequiredService<IOptions<TasselliIdentityOptions>>()
                    .Value.LoginMethods & LoginMethods.EmailLink
            ) == 0
            || (
                services
                    .GetRequiredService<IOptions<StrongAuthenticationOptions>>()
                    .Value.Methods & StrongAuthenticationMethods.Primary
            ) == 0
        )
        {
            throw new StrongAuthenticationException(
                "Authentication.MethodUnavailable"
            );
        }
    }

    // The unlink already committed and its event was emitted: queueing the
    // provider's grant for revocation makes no outbound call, and a failure
    // here is logged and never changes the answer.
    private static async Task QueueProviderRevocationAsync(
        HttpContext http,
        AuthenticationSubject subject,
        string providerId
    )
    {
        if (
            http.RequestServices.GetService<IProviderGrantStore>()
            is not { } grants
        )
        {
            return;
        }
        try
        {
            await grants.QueueRevocationAsync(
                subject,
                providerId,
                CancellationToken.None
            );
        }
        catch (Exception error)
        {
            http.RequestServices.GetService<ILoggerFactory>()
                ?.CreateLogger("Tasselli.Authentication.ProviderGrants")
                .LogError(
                    "Queueing the provider grant revocation of an unlinked provider failed ({ErrorType}).",
                    error.GetType().Name
                );
        }
    }

    // A third-party host may run without the password services.
    private static async Task<bool> HasPasswordAsync(
        HttpContext http,
        AuthenticationSubject subject
    ) =>
        http.RequestServices.GetService<IPasswordCredentialStore>()
            is { } passwords
        && await passwords.ReadAsync(subject, http.RequestAborted) is not null;

    private static void MapSecondFactorCode(
        RouteGroupBuilder factor,
        string path,
        SessionProfile profile,
        StrongAuthenticationMethods method
    ) =>
        factor
            .MapPost(
                path,
                (
                    HttpContext http,
                    SessionHttpTransport transport,
                    LoginFlowService flow
                ) => HandleAsync(http, async () =>
                    {
                        SessionClient client = SessionEndpoints.ClientForWrite(
                            http,
                            transport,
                            profile
                        );
                        await AnonymousAccess.RequireLoginAsync(
                            http,
                            "Authentication.InvalidProof"
                        );
                        SecondFactorInput input =
                            await SessionEndpoints.ReadAsync<SecondFactorInput>(
                                http
                            );
                        return Ok(
                            await LoginValueAsync(
                                http,
                                transport,
                                await flow.CompleteSecondFactorAsync(
                                    input.Continuation,
                                    method,
                                    input.Code,
                                    SecondFactorStart(
                                        http,
                                        transport,
                                        client,
                                        input.RequestId,
                                        input.LoginInformation,
                                        // A recovery code never issues.
                                        method
                                            != StrongAuthenticationMethods.Recovery
                                            && input.RememberFactor
                                    ),
                                    http.RequestAborted
                                )
                            )
                        );
                    })
            )
            .AllowAnonymous();

    private static void MapReset(
        RouteGroupBuilder group,
        string path,
        SessionProfile profile
    )
    {
        RouteGroupBuilder reset = ProfileGroup(
            group,
            "/password-reset/" + path,
            profile
        );
        reset
            .MapPost(
                "/request",
                (
                    HttpContext http,
                    SessionHttpTransport transport,
                    PasswordResetService passwords
                ) => HandleAsync(http, async () =>
                    {
                        SessionEndpoints.ClientForWrite(
                            http,
                            transport,
                            profile
                        );
                        long started = http
                            .RequestServices.GetRequiredService<TimeProvider>()
                            .GetTimestamp();
                        // A blocked source gets the padded 202 of an unknown
                        // login, with nothing read or sent.
                        if (!await AnonymousAccess.AllowsAsync(http))
                        {
                            await AnonymousAccess.PadAsync(
                                http,
                                started,
                                http.RequestServices.GetRequiredService<
                                    IOptions<PasswordCredentialOptions>
                                >().Value.ResetMinimumDuration
                            );
                            return Accepted();
                        }
                        ResetRequestInput input =
                            await SessionEndpoints.ReadAsync<ResetRequestInput>(
                                http
                            );
                        await passwords.RequestAsync(
                            input.Login,
                            http.GetClientIpPartition(),
                            http.RequestAborted
                        );
                        return Accepted();
                    })
            )
            .AllowAnonymous();
        reset
            .MapPost(
                "/complete",
                (
                    HttpContext http,
                    SessionHttpTransport transport,
                    PasswordResetService passwords
                ) => HandleAsync(http, async () =>
                    {
                        SessionEndpoints.ClientForWrite(
                            http,
                            transport,
                            profile
                        );
                        await AnonymousAccess.RequireAsync(
                            http,
                            "Authentication.InvalidProof"
                        );
                        ResetCompleteInput input =
                            await SessionEndpoints.ReadAsync<ResetCompleteInput>(
                                http
                            );
                        PasswordResetStatus status =
                            await passwords.CompleteOrThrowAsync(
                                input.Token,
                                input.NewPassword,
                                http.RequestAborted
                            );
                        // One code for every link failure: the client asks for
                        // a new link.
                        return status switch
                        {
                            PasswordResetStatus.Completed => Ok(new { }),
                            _ => throw new StrongAuthenticationException(
                                "Authentication.InvalidProof"
                            ),
                        };
                    })
            )
            .AllowAnonymous();
    }

    private static IResult Accepted() =>
        Results.Json(
            new ResultEnvelope<object>(true, new { }, null),
            Json,
            statusCode: StatusCodes.Status202Accepted
        );

    private static void RequirePasswordLogin(IServiceProvider services)
    {
        if (
            (
                services
                    .GetRequiredService<IOptions<TasselliIdentityOptions>>()
                    .Value.LoginMethods & LoginMethods.Password
            ) == 0
            || (
                services
                    .GetRequiredService<IOptions<StrongAuthenticationOptions>>()
                    .Value.Methods & StrongAuthenticationMethods.Primary
            ) == 0
        )
        {
            throw new StrongAuthenticationException(
                "Authentication.MethodUnavailable"
            );
        }
    }

    // persistent and context were fixed at the first step and come from the
    // continuation.
    private static LoginStart SecondFactorStart(
        HttpContext http,
        SessionHttpTransport transport,
        SessionClient client,
        string requestId,
        SessionClientInformation? information,
        bool rememberFactor
    ) =>
        new(client, requestId)
        {
            NetworkPartition = http.GetClientIpPartition(),
            LoginInformation = transport.ReadLoginInformation(
                http,
                information
            ),
            RememberFactor = rememberFactor,
        };

    // The session grant with a leading status, or the second-factor prompt.
    private static async Task<JsonObject> LoginValueAsync(
        HttpContext http,
        SessionHttpTransport transport,
        LoginStep step
    )
    {
        if (step.Status == LoginStepStatus.SecondFactorRequired)
        {
            var prompt = (JsonObject)
                JsonSerializer.SerializeToNode(
                    new
                    {
                        status = "secondFactorRequired",
                        continuation = step.Continuation,
                        methods = new[]
                        {
                            StrongAuthenticationMethods.DeviceKey,
                            StrongAuthenticationMethods.DeviceKeyApproval,
                            StrongAuthenticationMethods.Totp,
                            StrongAuthenticationMethods.Passkey,
                            StrongAuthenticationMethods.Recovery,
                        }
                            .Where(method => step.Methods.HasFlag(method))
                            .Select(method => Name(method)),
                        expiresAt = step.ExpiresAt,
                    },
                    Json
                )!;
            // Present only when the policy would let a successful TOTP or
            // passkey remember the device: a host without the option answers
            // as before.
            if (step.RememberFactorOffered)
            {
                prompt["rememberFactorOffered"] = true;
                prompt["rememberFactorScope"] = step.RememberFactorScope;
            }
            return prompt;
        }
        var value = (JsonObject)
            JsonSerializer.SerializeToNode(
                await SessionEndpoints.GrantAsync(http, transport, step.Grant!),
                Json
            )!;
        value.Insert(0, "status", "signedIn");
        if (step.RememberedFactor is { } remembered)
        {
            if (step.Grant!.Session.Profile == SessionProfile.Browser)
            {
                // The browser keeps the secret in a cookie no script reads.
                transport.WriteRememberedFactor(
                    http,
                    remembered.Secret,
                    remembered.ExpiresAt
                );
            }
            else
            {
                value["rememberedFactor"] = JsonSerializer.SerializeToNode(
                    new { token = remembered.Secret, remembered.ExpiresAt },
                    Json
                );
            }
        }
        return value;
    }

    private sealed record PasswordLoginInput(
        string Login,
        string Password,
        string RequestId,
        bool Persistent = true,
        JsonElement? Context = null,
        SessionClientInformation? LoginInformation = null,
        bool UseRememberedFactor = true,
        string? DeviceKey = null
    )
    {
        public override string ToString() => "[password login input]";
    }

    private sealed record SecondFactorInput(
        string Continuation,
        string Code,
        string RequestId,
        SessionClientInformation? LoginInformation = null,
        bool RememberFactor = false
    )
    {
        public override string ToString() => "[second factor input]";
    }

    private sealed record PasskeyBeginInput(string Continuation);

    private sealed record DeviceKeyBeginInput(
        string Continuation,
        string KeyId
    );

    private sealed record DeviceKeyCompleteInput(
        string Continuation,
        string ChallengeId,
        string Signature,
        string RequestId,
        SessionClientInformation? LoginInformation = null,
        bool RememberFactor = false
    );

    private sealed record PasskeyCompleteInput(
        string Continuation,
        string ChallengeId,
        JsonElement Credential,
        string RequestId,
        SessionClientInformation? LoginInformation = null,
        bool RememberFactor = false
    );

    private sealed record EmailLinkInput(string Login)
    {
        public override string ToString() => "[email link request]";
    }

    private sealed record EmailLinkCompleteInput(
        string Token,
        string RequestId,
        bool Persistent = true,
        JsonElement? Context = null,
        SessionClientInformation? LoginInformation = null,
        bool UseRememberedFactor = true
    )
    {
        public override string ToString() => "[email link input]";
    }

    private sealed record OidcFinishInput(
        string RequestId,
        bool Persistent = true,
        JsonElement? Context = null,
        SessionClientInformation? LoginInformation = null,
        bool UseRememberedFactor = true
    );

    private sealed record ResetRequestInput(string Login)
    {
        public override string ToString() => "[password reset request]";
    }

    private sealed record ResetCompleteInput(string Token, string NewPassword)
    {
        public override string ToString() => "[password reset input]";
    }
}
