using System.Collections.Immutable;
using System.Globalization;
using System.Net;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Primitives;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication.Access;
using Tasselli.Kernel.AspNetCore;
using Tasselli.Kernel.Common;

namespace Tasselli.Authentication.AspNetCore;

// The access administration routes (RFC 0002, "HTTP and wire changes").
public static partial class IdentityEndpoints
{
    // Zones and blocks hold at most 64 networks; countries 2 x 250 codes.
    private const int AccessBodyBytes = 8 * 1024;

    // 32 rules of 2 x 50 roles of 128 characters, with their escapes.
    private const int AccessRuleBodyBytes = 24 * 1024;

    // One address, at most 45 characters.
    private const int AccessTestBodyBytes = 512;

    private static readonly TimeSpan AccessAdminFreshness =
        TimeSpan.FromMinutes(5);

    private static readonly TimeSpan ZoneSourceBudget = TimeSpan.FromSeconds(1);

    // The tenant id the wrapper's tenant admin check admitted on this request.
    private static readonly object TenantAdminKey = new();

    // What the wrapper's host admin check answered on a host route.
    private static readonly object HostAdminKey = new();

    /// <summary>Maps the access administration routes under prefix: tenant zones, rules and country lists, host source blocks and the zone test, behind a MultiFactor authentication no older than 5 minutes.</summary>
    /// <remarks>
    /// Impersonated sessions are refused with 409 Impersonation.ActorRefused
    /// (ImpersonationActions.AccessAdministration). With
    /// TasselliAccessOptions.AllowTenantZones the tenant routes
    /// (GET /access/zones, PUT and DELETE /access/zones/{id}, GET and PUT
    /// /access/countries, GET /access/rules, GET, PUT and DELETE
    /// /access/rules/{id}, each with ?tenantId=; with AllowTenantRelaxation
    /// also GET and PUT /access/tenant-settings, the tenant's
    /// { acceptRelaxations } opt-in, which is mapped even with an
    /// IAccessZoneSource because it is not a zone) call AuthorizeTenantAdmin
    /// before they read or write anything; a refusal and an unknown tenant
    /// are the same 403 Authentication.AccessDenied, and a missing, empty,
    /// repeated or malformed tenantId is 400 Authentication.InvalidInput,
    /// before any policy is read. Once AuthorizeTenantAdmin admits the
    /// caller, they also call AuthorizeHostAdmin: a host administrator is
    /// held to the host's access rules alone there, so a tenant rule cannot
    /// lock the host out of the routes that remove it, and any other caller
    /// to the tenant's TenantEntry and StepUp rules as well. The zone routes
    /// are not mapped when an IAccessZoneSource supplies the tenant zones.
    /// The block routes (GET /access/blocks, PUT and DELETE
    /// /access/blocks/{id}) and the host form of POST /access/zones/test
    /// (no tenantId) call AuthorizeHostAdmin, and a caller it admits is held
    /// to the host's access rules alone there too, whichever context the
    /// session has selected. POST /access/zones/test
    /// reports which zones and rules match an address, never the address
    /// itself, from the policy as stored at the time of the request, and
    /// allows TasselliAccessOptions.ZoneTestLimit per signed-in subject,
    /// one budget whatever the tenantId (429 Authentication.AttemptsExceeded
    /// above it); it needs an IAuthenticationAttemptLimiter and is not
    /// mapped without one. Writes go through the IAccessPolicyStore with the
    /// signed-in subject as author and answer 400
    /// Authentication.InvalidNetworkZone or
    /// Authentication.InvalidAccessRule for a refused input and 503
    /// Authentication.AccessPolicyUnavailable when the store cannot be read.
    /// Responses are a ResultEnvelope with Cache-Control: no-store; the group
    /// uses the InteractiveSessionDefaults.IdentityCors policy and
    /// WithTasselliDenials. Requires AddTasselliIdentity, AddTasselliAccess
    /// and an IAccessPolicyStore, AuthorizeHostAdmin and, with
    /// AllowTenantZones, AuthorizeTenantAdmin; otherwise throws
    /// InvalidOperationException here.
    /// </remarks>
    public static RouteGroupBuilder MapTasselliAccess(
        this IEndpointRouteBuilder endpoints,
        string prefix = "/auth/identity"
    )
    {
        ArgumentNullException.ThrowIfNull(endpoints);
        IServiceProvider services = endpoints.ServiceProvider;
        if (services.GetService<IdentityRegistration>() is null)
        {
            throw new InvalidOperationException(
                "Call AddTasselliIdentity before MapTasselliAccess."
            );
        }
        if (services.GetService<AccessGateState>() is null)
        {
            throw new InvalidOperationException(
                "Call AddTasselliAccess before MapTasselliAccess."
            );
        }
        TasselliAccessOptions options = services
            .GetRequiredService<IOptions<TasselliAccessOptions>>()
            .Value;
        if (options.AuthorizeHostAdmin is null)
        {
            throw new InvalidOperationException(
                "MapTasselliAccess needs TasselliAccessOptions.AuthorizeHostAdmin: Tasselli does not decide who administers the host."
            );
        }
        if (options.AllowTenantZones && options.AuthorizeTenantAdmin is null)
        {
            throw new InvalidOperationException(
                "MapTasselliAccess needs TasselliAccessOptions.AuthorizeTenantAdmin with AllowTenantZones: Tasselli does not decide who administers a tenant."
            );
        }
        IServiceProviderIsService known =
            services.GetRequiredService<IServiceProviderIsService>();
        if (!known.IsService(typeof(IAccessPolicyStore)))
        {
            throw new InvalidOperationException(
                "MapTasselliAccess needs an IAccessPolicyStore, for example AddTasselliAccessStore."
            );
        }
        RouteGroupBuilder group = endpoints
            .MapGroup(prefix)
            .RequireCors(InteractiveSessionDefaults.IdentityCors)
            .WithTasselliDenials();
        if (options.AllowTenantZones)
        {
            // A source supplies the tenant zones, and the store refuses
            // to write them.
            if (!known.IsService(typeof(IAccessZoneSource)))
            {
                MapAccessZones(group);
            }
            MapAccessRules(group);
            MapAccessCountries(group);
            // A tenant can only opt in when the host allows it; the route
            // does not exist otherwise.
            if (options.AllowTenantRelaxation)
            {
                MapAccessTenantSettings(group);
            }
        }
        MapAccessBlocks(group);
        if (known.IsService(typeof(IAuthenticationAttemptLimiter)))
        {
            AccessTenantAdmin(
                group.MapPost(
                    "/access/zones/test",
                    (Func<HttpContext, Task<IResult>>)(
                        http =>
                            HandleAccessAsync(http, () => TestZonesAsync(http))
                    )
                )
            );
        }
        return group;
    }

    // The conventions every access route shares. AllowImpersonation lets
    // the wrapper reach the handler, which refuses with the access action;
    // without it the wrapper would answer with the step-up action. A host
    // route names no tenant: a host administrator is held to the host rules
    // alone there, and any other caller, whom the handler refuses, to the
    // selected context as well.
    private static RouteHandlerBuilder AccessAdmin(
        RouteHandlerBuilder builder
    ) =>
        builder
            .RequireAuthorization(SessionScheme)
            .RequireTasselliAssurance(
                AuthenticationAssurance.MultiFactor,
                AccessAdminFreshness,
                false,
                new TasselliAssuranceTenant(_ => null, null, HostAdminAsync)
            )
            .AllowImpersonation()
            .RefuseImpersonation(ImpersonationActions.AccessAdministration);

    // The same, for the routes that name a tenant (?tenantId=): the wrapper
    // evaluates that tenant's entry and StepUp rules, whichever context the
    // session has selected, after the host's own tenant admin check and
    // before any tenant policy is read. A repeated or empty tenantId is
    // refused first, as in the handlers, and a route without one (the host
    // form of the zone test) is a host route. A caller who is also a host
    // administrator is held to the host rules alone, so a tenant rule can
    // never lock the host out of the routes that remove it.
    private static RouteHandlerBuilder AccessTenantAdmin(
        RouteHandlerBuilder builder
    ) =>
        builder
            .RequireAuthorization(SessionScheme)
            .RequireTasselliAssurance(
                AuthenticationAssurance.MultiFactor,
                AccessAdminFreshness,
                false,
                new TasselliAssuranceTenant(
                    TenantQuery,
                    TenantAdminAsync,
                    HostAdminAsync
                )
            )
            .AllowImpersonation()
            .RefuseImpersonation(ImpersonationActions.AccessAdministration);

    // The tenant admin check of the wrapper, then the shape of the id, both
    // before any policy or store is read. The handler reuses the answer for
    // the same id instead of asking the predicate again.
    private static async ValueTask<TenantAdmission> TenantAdminAsync(
        HttpContext http,
        string tenantId,
        CancellationToken cancellationToken
    )
    {
        TasselliAccessOptions options = AccessOptions(http);
        if (
            options
                is not {
                    AllowTenantZones: true,
                    AuthorizeTenantAdmin: { } authorize
                }
            || !await authorize(http, tenantId, cancellationToken)
        )
        {
            return TenantAdmission.Refused;
        }
        ValidTenantId(tenantId);
        http.Items[TenantAdminKey] = tenantId;
        return
            options.AuthorizeHostAdmin is { } host
            && await host(http, cancellationToken)
            ? TenantAdmission.HostOnly
            : TenantAdmission.Member;
    }

    // Whether AuthorizeHostAdmin admits the caller of a host route. The
    // handler reuses the answer instead of asking the predicate again.
    private static async ValueTask<bool> HostAdminAsync(
        HttpContext http,
        CancellationToken cancellationToken
    )
    {
        bool admitted =
            AccessOptions(http).AuthorizeHostAdmin is { } host
            && await host(http, cancellationToken);
        http.Items[HostAdminKey] = admitted;
        return admitted;
    }

    private static void MapAccessZones(RouteGroupBuilder group)
    {
        AccessTenantAdmin(
            group.MapGet(
                "/access/zones",
                (Func<HttpContext, Task<IResult>>)(
                    http => HandleAccessAsync(http, async () =>
                        {
                            string tenant = await AuthorizeTenantAsync(http);
                            AccessTenantPolicy policy = await StoreAsync(() =>
                                Store(http)
                                    .GetTenantPolicyAsync(
                                        tenant,
                                        http.RequestAborted
                                    )
                            );
                            return Ok(
                                new { zones = policy.Zones.Select(ZoneView) }
                            );
                        })
                )
            )
        );
        AccessTenantAdmin(
            group.MapPut("/access/zones/{id}", (HttpContext http, string id) =>
                HandleAccessAsync(http, async () =>
                {
                    string tenant = await AuthorizeTenantAsync(http);
                    AccessZoneInput input =
                        await SessionEndpoints.ReadAsync<AccessZoneInput>(
                            http,
                            AccessBodyBytes
                        );
                    TenantNetworkZone zone = ReadZone(id, input);
                    await StoreAsync(async () =>
                    {
                        await Store(http)
                            .PutZoneAsync(
                                tenant,
                                zone,
                                Change(http),
                                http.RequestAborted
                            );
                        return true;
                    });
                    return Ok(ZoneView(zone));
                })
            )
        );
        AccessTenantAdmin(
            group.MapDelete(
                "/access/zones/{id}",
                (HttpContext http, string id) =>
                    HandleAccessAsync(http, async () =>
                    {
                        string tenant = await AuthorizeTenantAsync(http);
                        return await StoreAsync(() =>
                            Store(http)
                                .DeleteZoneAsync(
                                    tenant,
                                    id,
                                    Change(http),
                                    http.RequestAborted
                                )
                        )
                            ? Results.NoContent()
                            : AccessNotFound(http);
                    })
            )
        );
    }

    private static void MapAccessRules(RouteGroupBuilder group)
    {
        AccessTenantAdmin(
            group.MapGet(
                "/access/rules",
                (Func<HttpContext, Task<IResult>>)(
                    http => HandleAccessAsync(http, async () =>
                        {
                            string tenant = await AuthorizeTenantAsync(http);
                            AccessTenantPolicy policy = await StoreAsync(() =>
                                Store(http)
                                    .GetTenantPolicyAsync(
                                        tenant,
                                        http.RequestAborted
                                    )
                            );
                            return Ok(
                                new { rules = policy.Rules.Select(RuleView) }
                            );
                        })
                )
            )
        );
        AccessTenantAdmin(
            group.MapGet("/access/rules/{id}", (HttpContext http, string id) =>
                HandleAccessAsync(http, async () =>
                {
                    string tenant = await AuthorizeTenantAsync(http);
                    AccessTenantPolicy policy = await StoreAsync(() =>
                        Store(http)
                            .GetTenantPolicyAsync(tenant, http.RequestAborted)
                    );
                    return
                        policy.Rules.FirstOrDefault(rule => rule.Id == id)
                            is { } found
                        ? Ok(RuleView(found))
                        : AccessNotFound(http);
                })
            )
        );
        AccessTenantAdmin(
            group.MapPut("/access/rules/{id}", (HttpContext http, string id) =>
                HandleAccessAsync(http, async () =>
                {
                    string tenant = await AuthorizeTenantAsync(http);
                    AccessRuleInput input =
                        await SessionEndpoints.ReadAsync<AccessRuleInput>(
                            http,
                            AccessRuleBodyBytes
                        );
                    AccessRule rule = ReadRule(id, input);
                    await StoreAsync(async () =>
                    {
                        await Store(http)
                            .PutRuleAsync(
                                tenant,
                                rule,
                                Change(http),
                                http.RequestAborted
                            );
                        return true;
                    });
                    return Ok(RuleView(rule));
                })
            )
        );
        AccessTenantAdmin(
            group.MapDelete(
                "/access/rules/{id}",
                (HttpContext http, string id) =>
                    HandleAccessAsync(http, async () =>
                    {
                        string tenant = await AuthorizeTenantAsync(http);
                        return await StoreAsync(() =>
                            Store(http)
                                .DeleteRuleAsync(
                                    tenant,
                                    id,
                                    Change(http),
                                    http.RequestAborted
                                )
                        )
                            ? Results.NoContent()
                            : AccessNotFound(http);
                    })
            )
        );
    }

    private static void MapAccessCountries(RouteGroupBuilder group)
    {
        AccessTenantAdmin(
            group.MapGet(
                "/access/countries",
                (Func<HttpContext, Task<IResult>>)(
                    http => HandleAccessAsync(http, async () =>
                        {
                            string tenant = await AuthorizeTenantAsync(http);
                            AccessTenantPolicy policy = await StoreAsync(() =>
                                Store(http)
                                    .GetTenantPolicyAsync(
                                        tenant,
                                        http.RequestAborted
                                    )
                            );
                            return Ok(
                                CountriesView(policy.Countries ?? new([], []))
                            );
                        })
                )
            )
        );
        AccessTenantAdmin(
            group.MapPut(
                "/access/countries",
                (Func<HttpContext, Task<IResult>>)(
                    http => HandleAccessAsync(http, async () =>
                        {
                            string tenant = await AuthorizeTenantAsync(http);
                            AccessCountriesInput input =
                                await SessionEndpoints.ReadAsync<AccessCountriesInput>(
                                    http,
                                    AccessBodyBytes
                                );
                            CountryConditions countries = new(
                                Codes(input.DenyCountries),
                                Codes(input.AllowOnlyCountries)
                            );
                            await StoreAsync(async () =>
                            {
                                await Store(http)
                                    .PutCountriesAsync(
                                        tenant,
                                        countries,
                                        Change(http),
                                        http.RequestAborted
                                    );
                                return true;
                            });
                            return Ok(CountriesView(countries));
                        })
                )
            )
        );
    }

    private static void MapAccessTenantSettings(RouteGroupBuilder group)
    {
        AccessTenantAdmin(
            group.MapGet(
                "/access/tenant-settings",
                (Func<HttpContext, Task<IResult>>)(
                    http => HandleAccessAsync(http, async () =>
                        {
                            string tenant = await AuthorizeTenantAsync(http);
                            AccessTenantSettings settings = await StoreAsync(
                                () =>
                                    Store(http)
                                        .GetTenantSettingsAsync(
                                            tenant,
                                            http.RequestAborted
                                        )
                            );
                            return Ok(SettingsView(settings));
                        })
                )
            )
        );
        AccessTenantAdmin(
            group.MapPut(
                "/access/tenant-settings",
                (Func<HttpContext, Task<IResult>>)(
                    http => HandleAccessAsync(http, async () =>
                        {
                            string tenant = await AuthorizeTenantAsync(http);
                            AccessTenantSettingsInput input =
                                await SessionEndpoints.ReadAsync<AccessTenantSettingsInput>(
                                    http,
                                    AccessBodyBytes
                                );
                            // A missing member is not "false": it would
                            // switch the opt-in off.
                            AccessTenantSettings settings = new(
                                input.AcceptRelaxations
                                    ?? throw new StrongAuthenticationException(
                                        "Authentication.InvalidInput"
                                    )
                            );
                            await StoreAsync(async () =>
                            {
                                await Store(http)
                                    .PutTenantSettingsAsync(
                                        tenant,
                                        settings,
                                        Change(http),
                                        http.RequestAborted
                                    );
                                return true;
                            });
                            return Ok(SettingsView(settings));
                        })
                )
            )
        );
    }

    private static void MapAccessBlocks(RouteGroupBuilder group)
    {
        AccessAdmin(
            group.MapGet(
                "/access/blocks",
                (Func<HttpContext, Task<IResult>>)(
                    http => HandleAccessAsync(http, async () =>
                        {
                            await AuthorizeHostAsync(http);
                            ImmutableArray<SourceBlock> blocks =
                                await StoreAsync(() =>
                                    Store(http)
                                        .ListBlocksAsync(http.RequestAborted)
                                );
                            DateTimeOffset now = Now(http);
                            return Ok(
                                new
                                {
                                    blocks = blocks.Select(block =>
                                        BlockView(block, now)
                                    ),
                                }
                            );
                        })
                )
            )
        );
        AccessAdmin(
            group.MapPut("/access/blocks/{id}", (HttpContext http, string id) =>
                HandleAccessAsync(http, async () =>
                {
                    await AuthorizeHostAsync(http);
                    AccessBlockInput input =
                        await SessionEndpoints.ReadAsync<AccessBlockInput>(
                            http,
                            AccessBodyBytes
                        );
                    if (input.Networks.Any(network => network is null))
                    {
                        throw AccessPolicyValidator.ZoneError();
                    }
                    // The author is the signed-in subject, set by the
                    // store; the body has no member for it.
                    var block = new SourceBlock(
                        id,
                        [.. input.Networks],
                        input.Reason,
                        input.ExpiresAt
                    )
                    {
                        Permanent = input.Permanent == true,
                    };
                    AccessChangeContext change = Change(http);
                    await StoreAsync(async () =>
                    {
                        await Store(http)
                            .PutBlockAsync(block, change, http.RequestAborted);
                        return true;
                    });
                    await RefreshBlocksAsync(http);
                    // The author the store wrote, as GET lists it.
                    return Ok(
                        BlockView(
                            block with
                            {
                                Author = AuthenticationRules.SubjectKey(
                                    change.Actor!
                                ),
                            },
                            Now(http)
                        )
                    );
                })
            )
        );
        AccessAdmin(
            group.MapDelete(
                "/access/blocks/{id}",
                (HttpContext http, string id) =>
                    HandleAccessAsync(http, async () =>
                    {
                        await AuthorizeHostAsync(http);
                        bool deleted = await StoreAsync(() =>
                            Store(http)
                                .DeleteBlockAsync(
                                    id,
                                    Change(http),
                                    http.RequestAborted
                                )
                        );
                        await RefreshBlocksAsync(http);
                        return deleted
                            ? Results.NoContent()
                            : AccessNotFound(http);
                    })
            )
        );
    }

    // Impersonation is refused before anything is asked of the host
    // predicates, which then run before the body or the store.
    private static Task<IResult> HandleAccessAsync(
        HttpContext http,
        Func<Task<IResult>> action
    ) => HandleAsync(http, () =>
        {
            RefuseImpersonation(http, Feature(http));
            return action();
        });

    private static IAccessPolicyStore Store(HttpContext http) =>
        http.RequestServices.GetRequiredService<IAccessPolicyStore>();

    private static TasselliAccessOptions AccessOptions(HttpContext http) =>
        http
            .RequestServices.GetRequiredService<
                IOptions<TasselliAccessOptions>
            >()
            .Value;

    private static DateTimeOffset Now(HttpContext http) =>
        (
            http.RequestServices.GetService<TimeProvider>()
            ?? TimeProvider.System
        ).GetUtcNow();

    // The author of a change is the signed-in subject, never the body.
    private static AccessChangeContext Change(HttpContext http) =>
        new(Feature(http).Identity.Session.Authentication.Subject);

    // The tenantId of the query, null when absent. A repeated or empty one
    // is refused before any predicate is asked: bound as a string,
    // ?tenantId=a&tenantId=b would reach the predicate as "a,b".
    private static string? TenantQuery(HttpContext http)
    {
        StringValues values = http.Request.Query["tenantId"];
        if (values.Count == 0)
        {
            return null;
        }
        if (values.Count > 1 || string.IsNullOrEmpty(values[0]))
        {
            throw new StrongAuthenticationException(
                "Authentication.InvalidInput"
            );
        }
        return values[0];
    }

    // A refused caller and an unknown tenant answer alike; the predicate
    // sees the id as sent and the shape check follows it. The wrapper of
    // these routes asked the predicate already: its yes for the same id
    // stands, and only its absence asks again.
    private static async Task<string> AuthorizeTenantAsync(HttpContext http)
    {
        string tenantId = TenantQuery(http)
            ?? throw new StrongAuthenticationException(
                "Authentication.InvalidInput"
            );
        TasselliAccessOptions options = AccessOptions(http);
        if (
            !options.AllowTenantZones
            || options.AuthorizeTenantAdmin is not { } authorize
            || !(
                http.Items[TenantAdminKey] is string admitted
                    && admitted == tenantId
                || await authorize(http, tenantId, http.RequestAborted)
            )
        )
        {
            throw new StrongAuthenticationException(
                "Authentication.AccessDenied"
            );
        }
        ValidTenantId(tenantId);
        return tenantId;
    }

    private static void ValidTenantId(string tenantId)
    {
        try
        {
            AccessPolicyValidator.ValidateTenantId(tenantId);
        }
        catch (StrongAuthenticationException)
        {
            throw new StrongAuthenticationException(
                "Authentication.InvalidInput"
            );
        }
    }

    private static async Task AuthorizeHostAsync(HttpContext http)
    {
        bool admitted = http.Items[HostAdminKey] is bool answered
            ? answered
            : AccessOptions(http).AuthorizeHostAdmin is { } authorize
                && await authorize(http, http.RequestAborted);
        if (!admitted)
        {
            throw new StrongAuthenticationException(
                "Authentication.AccessDenied"
            );
        }
    }

    // A store that cannot be reached fails closed as 503; any other
    // exception is a bug and stays one.
    private static async Task<T> StoreAsync<T>(Func<Task<T>> call)
    {
        try
        {
            return await call();
        }
        catch (Exception error)
            when (ActionConfirmationFilter.IsDatabaseFailure(error))
        {
            AccessTelemetry.ZoneStoreError();
            throw new StrongAuthenticationException(
                AccessPolicyUnavailableError.DefaultCode
            );
        }
    }

    // The snapshot of this node follows the write at once; other nodes
    // follow within the 30 second refresh. Best effort: the write is
    // committed.
    private static async Task RefreshBlocksAsync(HttpContext http)
    {
        IServiceProvider services = http.RequestServices;
        DateTimeOffset startedAt = Now(http);
        try
        {
            services
                .GetRequiredService<AccessPolicySnapshot>()
                .ReplaceRuntimeBlocks(
                    await Store(http).ListBlocksAsync(http.RequestAborted),
                    startedAt
                );
        }
        catch (Exception error)
            when (error is not OperationCanceledException
                && (
                    ActionConfirmationFilter.IsDatabaseFailure(error)
                    || error is StrongAuthenticationException
                )
            )
        {
            // The periodic refresh reads again.
        }
    }

    private static IResult AccessNotFound(HttpContext http) =>
        Failure(
            http,
            Error.NotFound(
                "Authentication.NotFound",
                "The resource does not exist."
            )
        );

    private static TenantNetworkZone ReadZone(string id, AccessZoneInput input)
    {
        bool deny = input.Kind switch
        {
            null or "zone" => false,
            "deny" => true,
            _ => throw AccessPolicyValidator.ZoneError(),
        };
        if (input.Networks.Any(network => network is null))
        {
            throw AccessPolicyValidator.ZoneError();
        }
        return new(
            new NetworkZone(id, input.DisplayName, [.. input.Networks]),
            deny
        );
    }

    private static object ZoneView(TenantNetworkZone zone) =>
        new
        {
            id = zone.Zone.Id,
            displayName = zone.Zone.DisplayName,
            networks = zone.Zone.Networks,
            kind = zone.Deny ? "deny" : "zone",
        };

    private static AccessRule ReadRule(string id, AccessRuleInput input)
    {
        if (input.Id is not null && input.Id != id)
        {
            throw AccessPolicyValidator.RuleError();
        }
        AccessPoint points = AccessPoint.None;
        foreach (string name in input.Points)
        {
            points |= AccessName<AccessPoint>(name);
        }
        LoginMethods methods = LoginMethods.None;
        foreach (string name in input.Methods ?? [])
        {
            methods |= AccessName<LoginMethods>(name);
        }
        return new AccessRule(
            id,
            points,
            AccessName<AccessOutcome>(input.Outcome, zeroIsValue: true)
        )
        {
            Zone = input.Zone is null
                ? ZoneCondition.Any
                : AccessName<ZoneCondition>(input.Zone, zeroIsValue: true),
            ZoneId = input.ZoneId,
            SubjectRoles = Roles(input.SubjectRoles),
            TenantRoles = Roles(input.TenantRoles),
            Methods = methods,
            StepUpMaximumAge = input.StepUpMaximumAgeSeconds is { } seconds
                ? TimeSpan.FromSeconds(seconds)
                : null,
        };
    }

    // A defined name of the enum, camel case or not, in ASCII letters only.
    // Enum.TryParse would read a number, trim spaces and OR a comma list
    // into one value even for an enum without [Flags] ("allow,deny" is
    // Deny), so anything but letters is refused before it parses; so are
    // an unknown name and None, unless the enum's first value is a real
    // choice (Allow, Any).
    private static TEnum AccessName<TEnum>(
        string? name,
        bool zeroIsValue = false
    )
        where TEnum : struct, Enum
    {
        if (
            name is not { Length: > 0 }
            || !name.All(char.IsAsciiLetter)
            || !Enum.TryParse(name, ignoreCase: true, out TEnum value)
            || !Enum.IsDefined(value)
            || !zeroIsValue
                && Convert.ToInt64(value, CultureInfo.InvariantCulture) == 0
        )
        {
            throw AccessPolicyValidator.RuleError();
        }
        return value;
    }

    private static ImmutableArray<string> Roles(string[]? roles)
    {
        if (roles is null)
        {
            return [];
        }
        if (roles.Any(role => role is null))
        {
            throw AccessPolicyValidator.RuleError();
        }
        return [.. roles];
    }

    private static ImmutableArray<string> Codes(string[] codes)
    {
        if (codes.Any(code => code is null))
        {
            throw AccessPolicyValidator.RuleError();
        }
        return [.. codes];
    }

    private static object RuleView(AccessRule rule) =>
        new
        {
            id = rule.Id,
            points = PointNames(rule.Points),
            outcome = Name(rule.Outcome),
            zone = Name(rule.Zone),
            zoneId = rule.ZoneId,
            subjectRoles = rule.SubjectRoles.IsDefault ? [] : rule.SubjectRoles,
            tenantRoles = rule.TenantRoles.IsDefault ? [] : rule.TenantRoles,
            methods = Enum.GetValues<LoginMethods>()
                .Where(method =>
                    method != LoginMethods.None
                    && (rule.Methods & method) == method
                )
                .Select(Name),
            stepUpMaximumAgeSeconds = rule.StepUpMaximumAge is { } age
                ? (int?)age.TotalSeconds
                : null,
        };

    private static IEnumerable<string> PointNames(AccessPoint points) =>
        Enum.GetValues<AccessPoint>()
            .Where(point =>
                point != AccessPoint.None && (points & point) == point
            )
            .Select(Name);

    private static object CountriesView(CountryConditions countries) =>
        new
        {
            denyCountries = countries.DenyCountries.IsDefault
                ? []
                : countries.DenyCountries,
            allowOnlyCountries = countries.AllowOnlyCountries.IsDefault
                ? []
                : countries.AllowOnlyCountries,
        };

    private static object SettingsView(AccessTenantSettings settings) =>
        new { acceptRelaxations = settings.AcceptRelaxations };

    private static object BlockView(SourceBlock block, DateTimeOffset now) =>
        new
        {
            id = block.Id,
            networks = block.Networks,
            reason = block.Reason,
            expiresAt = block.ExpiresAt,
            permanent = block.Permanent,
            expired = block.ExpiresAt is { } at && at <= now,
            author = block.Author,
        };

    // POST /access/zones/test: authorization, then the limit, then the
    // body, so a caller who is refused spends no attempt and an invalid
    // address does. The response never carries the address.
    private static async Task<IResult> TestZonesAsync(HttpContext http)
    {
        // Absent is the host form; an empty or repeated tenantId is refused.
        string? tenantId = TenantQuery(http);
        if (tenantId is not null)
        {
            tenantId = await AuthorizeTenantAsync(http);
        }
        else
        {
            await AuthorizeHostAsync(http);
        }
        await ZoneTestAdmittedAsync(http);
        AccessTestInput input =
            await SessionEndpoints.ReadAsync<AccessTestInput>(
                http,
                AccessTestBodyBytes
            );
        IPAddress? address = TestAddress(http, input.Address);
        AccessPolicySnapshot host =
            http.RequestServices.GetRequiredService<AccessPolicySnapshot>();
        if (tenantId is null)
        {
            AccessBlockMatch block = host.Blocks.Match(address, Now(http));
            if (block.Status == AccessBlockStatus.Unavailable)
            {
                throw new StrongAuthenticationException(
                    AccessPolicyUnavailableError.DefaultCode
                );
            }
            return Ok(
                new
                {
                    zones = host
                        .HostIndex.All.Where(zone =>
                            zone.Networks.Contains(address)
                        )
                        .Select(zone => new
                        {
                            id = zone.Zone.Id,
                            displayName = zone.Zone.DisplayName,
                            scope = "host",
                            deny = false,
                        }),
                    rules = host
                        .HostRules.Where(rule =>
                            ConditionHolds(rule, host.HostIndex, address)
                        )
                        .Select(rule => TestRuleView(rule, "host")),
                    block = block.Status == AccessBlockStatus.Blocked
                        ? block.BlockId
                        : null,
                }
            );
        }
        AccessTenantSnapshot snapshot = await TenantSnapshotAsync(
            http,
            tenantId,
            host
        );
        // The tenant's own zones, and the host zones marked TenantReferable
        // by id only: nothing of an unmarked host zone is read.
        return Ok(
            new
            {
                zones = snapshot
                    .Index.All.Where(zone => zone.Networks.Contains(address))
                    .Select(zone =>
                        zone.Reference == zone.Zone.Id
                            ? (object)new { id = zone.Zone.Id, scope = "host" }
                            : new
                            {
                                id = zone.Zone.Id,
                                displayName = zone.Zone.DisplayName,
                                scope = "tenant",
                                deny = zone.Deny,
                            }
                    ),
                rules = snapshot
                    .Rules.Where(rule =>
                        ConditionHolds(rule, snapshot.Index, address)
                    )
                    .Select(rule => TestRuleView(rule, "tenant")),
            }
        );
    }

    // The tenant's policy as stored now, not the evaluator's 30 second
    // cache, so a zone written a moment ago is reported at once. The rows
    // are read one query after another, so a writer between them can show
    // a rule before its zone: one more read settles it. A policy that
    // cannot be read or does not validate answers 503. Unlike the
    // evaluator's cache, a failed source answers 503 at once rather than
    // keep the last good zones.
    private static async Task<AccessTenantSnapshot> TenantSnapshotAsync(
        HttpContext http,
        string tenantId,
        AccessPolicySnapshot host
    )
    {
        IAccessZoneSource? source =
            http.RequestServices.GetService<IAccessZoneSource>();
        for (int attempt = 0; attempt < 2; attempt++)
        {
            AccessTenantPolicy policy = await StoreAsync(() =>
                Store(http).GetTenantPolicyAsync(tenantId, http.RequestAborted)
            );
            if (source is not null)
            {
                policy = policy with
                {
                    Zones = await SourceZonesAsync(http, source, tenantId),
                };
            }
            try
            {
                return AccessTenantSnapshot.Create(tenantId, policy, host);
            }
            catch (Exception error)
                when (error
                        is StrongAuthenticationException
                            or ArgumentException
                )
            {
                // Read again, then fail closed.
            }
        }
        throw new StrongAuthenticationException(
            AccessPolicyUnavailableError.DefaultCode
        );
    }

    // With a source the tenant zones are the source's, within the one
    // second budget the store gives it; a null or default answer, an
    // exception and a timeout answer 503, and cancel the source's token.
    private static async Task<
        ImmutableArray<TenantNetworkZone>
    > SourceZonesAsync(
        HttpContext http,
        IAccessZoneSource source,
        string tenantId
    )
    {
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(
            http.RequestAborted
        );
        budget.CancelAfter(ZoneSourceBudget);
        try
        {
            if (
                await source
                    .GetZonesAsync(tenantId, budget.Token)
                    .AsTask()
                    .WaitAsync(ZoneSourceBudget, http.RequestAborted) is
                { IsDefault: false } zones
            )
            {
                return zones;
            }
        }
        catch (Exception error)
            when (error is not OperationCanceledException
                || !http.RequestAborted.IsCancellationRequested
            )
        {
            // Falls through to the unavailable answer.
        }
        // A source still running when the wait gave up is told to stop.
        await budget.CancelAsync();
        AccessTelemetry.ZoneStoreError();
        throw new StrongAuthenticationException(
            AccessPolicyUnavailableError.DefaultCode
        );
    }

    // A rule matches an address when its zone condition holds for it; the
    // points, roles and methods belong to the request, not to the address.
    private static bool ConditionHolds(
        AccessRule rule,
        ZoneIndex zones,
        IPAddress? address
    )
    {
        return rule.Zone switch
        {
            ZoneCondition.Any => true,
            ZoneCondition.InsideAny => zones.Inside(address) is not null,
            ZoneCondition.OutsideAll => zones.Inside(address) is null,
            ZoneCondition.InsideZone or ZoneCondition.OutsideZone => rule.ZoneId
                is not null
                && zones.Find(rule.ZoneId) is { } named
                && named.Networks.Contains(address)
                    == (rule.Zone == ZoneCondition.InsideZone),
            _ => false,
        };
    }

    private static object TestRuleView(AccessRule rule, string scope) =>
        new
        {
            id = rule.Id,
            scope,
            points = PointNames(rule.Points),
            outcome = Name(rule.Outcome),
        };

    // The address as the gate reads one: no scope id, IPv4-mapped IPv6 as
    // IPv4, and an address inside the infrastructure networks is no address.
    private static IPAddress? TestAddress(HttpContext http, string? text)
    {
        if (
            text is not { Length: > 0 and <= 45 }
            || text.Contains('%', StringComparison.Ordinal)
            || !IPAddress.TryParse(text, out IPAddress? address)
        )
        {
            throw new StrongAuthenticationException(
                "Authentication.InvalidInput"
            );
        }
        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }
        return http
            .RequestServices.GetRequiredService<AccessGateState>()
            .Infrastructure.Contains(address)
            ? null
            : address;
    }

    // Each admitted request counts, an invalid address included, so the
    // route cannot sweep the address space.
    private static async Task ZoneTestAdmittedAsync(HttpContext http)
    {
        IServiceProvider services = http.RequestServices;
        AttemptLimit limit = AccessOptions(http).ZoneTestLimit;
        Result admitted = await services
            .GetRequiredService<IAuthenticationAttemptLimiter>()
            .TryAcquireAsync(
                [
                    new(
                        AccessLimitOptions.ZoneTestKey,
                        AuthenticationRules.SubjectKey(
                            Feature(
                                http
                            ).Identity.Session.Authentication.Subject
                        ),
                        limit.Window,
                        limit.Max
                    ),
                ],
                Now(http),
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

    private sealed record AccessZoneInput(
        string DisplayName,
        string[] Networks,
        string? Kind = null
    );

    private sealed record AccessRuleInput(
        string[] Points,
        string Outcome,
        string? Id = null,
        string? Zone = null,
        string? ZoneId = null,
        string[]? SubjectRoles = null,
        string[]? TenantRoles = null,
        string[]? Methods = null,
        int? StepUpMaximumAgeSeconds = null
    );

    private sealed record AccessCountriesInput(
        string[] DenyCountries,
        string[] AllowOnlyCountries
    );

    private sealed record AccessTenantSettingsInput(bool? AcceptRelaxations);

    private sealed record AccessBlockInput(
        string[] Networks,
        string Reason,
        DateTimeOffset? ExpiresAt = null,
        bool? Permanent = null
    );

    private sealed record AccessTestInput(string Address);
}
