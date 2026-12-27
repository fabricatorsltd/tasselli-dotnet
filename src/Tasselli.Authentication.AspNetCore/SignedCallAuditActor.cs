using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Auditing;
using Tasselli.Application.Security.SignedCalls;

namespace Tasselli.Authentication.AspNetCore;

/// <summary>Registers the audit actor of signed calls.</summary>
public static class SignedCallAuditActorRegistration
{
    /// <summary>
    /// Makes the person of a signed call the audit actor, with the same subject key as at the caller and the
    /// account id as ContextKey. The entries of a call have its request id as correlation id, in place of the
    /// trace id. Without a signed call the IAuditActorSource registered before answers, so call it after that
    /// registration. IAuditScope.RunAs still wins.
    /// </summary>
    /// <param name="services">The service collection.</param>
    /// <returns>The service collection.</returns>
    public static IServiceCollection AddTasselliAuditSignedCallActor(
        this IServiceCollection services
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        if (
            services.Any(item =>
                item.ServiceType == typeof(SignedCallAuditActorSource)
            )
        )
        {
            return services;
        }
        services.AddHttpContextAccessor();
        if (
            services.LastOrDefault(item =>
                item.ServiceType == typeof(IAuditActorSource)
                && !item.IsKeyedService
            ) is
            { } before
        )
        {
            services.Remove(before);
            services.Add(Keyed(before));
        }
        services.AddSingleton<SignedCallAuditActorSource>();
        services.AddSingleton<IAuditActorSource>(provider =>
            provider.GetRequiredService<SignedCallAuditActorSource>()
        );
        return services;
    }

    // The same registration under a key, so that the container still creates
    // and disposes it.
    private static ServiceDescriptor Keyed(ServiceDescriptor item) =>
        item.ImplementationInstance is { } instance
            ? new(item.ServiceType, SignedCallAuditActorSource.Before, instance)
        : item.ImplementationFactory is { } factory
            ? new(
                item.ServiceType,
                SignedCallAuditActorSource.Before,
                (provider, _) => factory(provider),
                item.Lifetime
            )
        : new(
            item.ServiceType,
            SignedCallAuditActorSource.Before,
            item.ImplementationType!,
            item.Lifetime
        );
}

// The person of the signed call is the actor. Without a call the source that
// was registered before answers.
internal sealed class SignedCallAuditActorSource(
    IHttpContextAccessor http,
    [FromKeyedServices(SignedCallAuditActorSource.Before)]
        IAuditActorSource? before = null
) : IAuditActorSource
{
    internal const string Before = "tasselli.signed-call.before";

    public ValueTask<AuditActor?> GetCurrentAsync(
        CancellationToken cancellationToken
    ) =>
        http.HttpContext?.Features.Get<SignedCallFeature>()?.Call is { } call
            ? ValueTask.FromResult<AuditActor?>(ActorOf(call))
            : before?.GetCurrentAsync(cancellationToken)
                ?? ValueTask.FromResult<AuditActor?>(null);

    // The account is the context of the actor, as the selected context is for
    // a session: an entry for another partition is then refused.
    private static AuditActor ActorOf(SignedCall call) =>
        new(AuthenticationRules.SubjectKey(call.Subject), AuditActorKind.User)
        {
            ContextKey = call.AccountId,
        };
}
