using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Scoping;

namespace Tasselli.Authentication.AspNetCore;

/// <summary>Keeps the work of a request inside its tenant (RFC 0017).</summary>
public static class TasselliTenant
{
    /// <summary>
    /// Registers ITenantScope, the tenant of the running operation. On its own
    /// it opens and checks no database: an unknown or suspended tenant is
    /// whatever ISessionClaimsSource refuses. RequireTasselliTenant and
    /// RunInTasselliTenantAsync also need AddTasselliIdentity and an
    /// ISessionClaimsSource. A host that marks no endpoint and enters no
    /// tenant sees no change.
    /// </summary>
    public static IServiceCollection AddTasselliTenantScope(
        this IServiceCollection services
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        services.TryAddSingleton<ITenantScope, TenantScope>();
        TenantStartupFilter.Add(services);
        return services;
    }

    /// <summary>
    /// Runs each endpoint marked with RequireTasselliTenant inside the tenant
    /// selected on the session, and writes the refusals as a ResultEnvelope.
    /// Place it after UseRouting, UseAuthentication and UseAuthorization. The
    /// other endpoints pass through unchanged. Start fails when a marked
    /// endpoint has no ISessionClaimsSource or AddTasselliIdentity behind it,
    /// is a SignalR hub, or names a tenant of its own in
    /// RequireTasselliAssurance. Requires AddTasselliTenantScope or another
    /// registration of ITenantScope.
    /// </summary>
    public static IApplicationBuilder UseTasselliTenant(
        this IApplicationBuilder app
    )
    {
        ArgumentNullException.ThrowIfNull(app);
        IServiceProvider services = app.ApplicationServices;
        if (
            !services
                .GetRequiredService<IServiceProviderIsService>()
                .IsService(typeof(ITenantScope))
        )
        {
            throw new InvalidOperationException(
                "Call AddTasselliTenantScope before UseTasselliTenant."
            );
        }
        if (services.GetService<TenantPipeline>() is { } pipeline)
        {
            pipeline.Installed = true;
        }
        return app.Use(next =>
        {
            // The pipeline is built once every endpoint is mapped and before
            // the server listens.
            _ = TenantEndpoints.All(services);
            return new TenantMiddleware(
                next,
                services
                    .GetRequiredService<ILoggerFactory>()
                    .CreateLogger<TenantMiddleware>()
            ).InvokeAsync;
        });
    }

    /// <summary>
    /// Runs the endpoint inside the tenant selected on the session, the
    /// context of POST /session-context; a header, a route value or the body
    /// never selects it. On every request the person is admitted first:
    /// ISessionClaimsSource.CanSelectContextAsync, then the tenant's MFA and
    /// access rules of RequireTasselliTenantMfaAsync. An endpoint that redeems
    /// the step-up header itself (RequireTasselliAssurance,
    /// AcceptTasselliStepUp or RequireTasselliActionConfirmation) is held to
    /// the tenant's StepUp rules by its own check, so a proof is redeemed
    /// once. An action whose Resolve names another tenant answers 404. A Deny
    /// of the tenant refuses a verified action ticket too, and a rule that
    /// asks for a factor counts as met by the verification of the ticket, at
    /// most 10 minutes old. The answers are 401 Authentication.Unauthorized
    /// without a session, 409 Tenancy.TenantRequired without a selected
    /// context, 403 Authentication.AccessDenied for a tenant that is unknown or
    /// that the person may not use, 403 Authentication.MfaSetupRequired, 401
    /// Authentication.MfaLoginRequired, 401 Authentication.StepUpRequired, 400
    /// Authentication.InvalidProof, 503 Authentication.AccessPolicyUnavailable,
    /// 403 Tenancy.Suspended, and 503 Tenancy.Unavailable with Retry-After when
    /// a source of the host fails or does not answer in 5 seconds. Needs
    /// UseTasselliTenant, and RequireAuthorization for everything that is not
    /// about the tenant. An API key has no session: authorize the key and call
    /// ITenantScope.RunAsync.
    /// </summary>
    public static TBuilder RequireTasselliTenant<TBuilder>(
        this TBuilder builder
    )
        where TBuilder : IEndpointConventionBuilder
    {
        ArgumentNullException.ThrowIfNull(builder);
        builder.Add(endpoint => endpoint.Metadata.Add(TenantMark.Instance));
        builder.Finally(TenantEndpoints.Protect);
        return builder;
    }

    /// <summary>
    /// Runs work inside a tenant the handler names, for example one it read
    /// from data that all tenants share. The id is not trusted: the signed-in
    /// person is admitted to the tenant as on an endpoint marked with
    /// RequireTasselliTenant, and work does not run otherwise. A refusal throws
    /// the StrongAuthenticationException or TenantAccessException that
    /// UseTasselliExceptionHandler answers. The context selected on the session
    /// does not change. A request enters its tenants in turn:
    /// InvalidOperationException for a call beside a running one, for another
    /// tenant from inside one, and without an ITenantScope, an
    /// ISessionClaimsSource or AddTasselliIdentity. A nested call for the same
    /// tenant runs without a second admission. An endpoint marked with
    /// RequireTasselliTenant never runs inside work, not even for the same
    /// tenant: it throws InvalidOperationException, a 500. The tenant ends with
    /// work, and at the latest with the request. A step-up proof is redeemed
    /// once in a request, so the rules of a second tenant can refuse after the
    /// work of the first was saved: make that work safe to repeat.
    /// </summary>
    public static Task RunInTasselliTenantAsync(
        this HttpContext http,
        string tenantId,
        Func<CancellationToken, Task> work
    )
    {
        ArgumentNullException.ThrowIfNull(http);
        ArgumentNullException.ThrowIfNull(tenantId);
        ArgumentNullException.ThrowIfNull(work);
        return TenantAccess.RunChosenAsync(http, tenantId, work);
    }
}
