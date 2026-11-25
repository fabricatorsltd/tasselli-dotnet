using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Tasselli.Application.Security.Erasure;

namespace Tasselli.Authentication.EntityFrameworkCore;

/// <summary>Registers the identity stage of the subject erasure.</summary>
public static class IdentityErasureRegistration
{
    /// <summary>
    /// The identity stage over TContext, which writes the erasure event:
    /// required by AddTasselliSubjectErasure. Uses the host's
    /// AddStrongAuthenticationStore over the same context, so the event gets
    /// its access chain rows and partition like any event. Deletes the
    /// subject's rows in every identity table TContext maps.
    /// </summary>
    public static IServiceCollection AddTasselliIdentityErasure<TContext>(
        this IServiceCollection services
    )
        where TContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(services);
        services.TryAddScoped<
            ISubjectErasureIdentity,
            EfIdentityErasure<TContext>
        >();
        return services;
    }

    /// <summary>
    /// Registers ILegacySubjectEraser over TContext for product migration
    /// code: it erases rows a re-enrolled subject left under its pre-0.29
    /// user id text. Separate from the subject erasure; startup fails
    /// without an ILegacySubjectErasureAuthorizer. No route.
    /// </summary>
    public static IServiceCollection AddTasselliLegacySubjectErasure<TContext>(
        this IServiceCollection services
    )
        where TContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(services);
        services.AddTasselliIdentityErasure<TContext>();
        services
            .AddOptions<SubjectErasureOptions>()
            .Validate(
                options => options.IsValid(),
                "Invalid subject erasure options."
            )
            .Validate<IServiceProviderIsService>(
                (_, registered) =>
                    registered.IsService(
                        typeof(ILegacySubjectErasureAuthorizer)
                    ),
                "AddTasselliLegacySubjectErasure needs an ILegacySubjectErasureAuthorizer."
            )
            .ValidateOnStart();
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddScoped<ILegacySubjectEraser, LegacySubjectEraser>();
        return services;
    }
}
