using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Tasselli.Application.Security.Erasure;

namespace Tasselli.Authentication;

/// <summary>Registers the subject erasure.</summary>
public static class SubjectErasureRegistration
{
    /// <summary>
    /// Registers ISubjectEraser. Requires AddTasselliIdentityErasure, which
    /// writes the erasure event; startup fails without it, and fails when a
    /// product participant declares the reserved Identity stage. Add the
    /// mail, detection and legacy session participants of the packages the
    /// host uses, and its own participants.
    /// </summary>
    public static IServiceCollection AddTasselliSubjectErasure(
        this IServiceCollection services,
        Action<SubjectErasureOptions>? configure = null
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        services
            .AddOptions<SubjectErasureOptions>()
            .Configure(options => configure?.Invoke(options))
            .Validate(
                options => options.IsValid(),
                "Invalid subject erasure options."
            )
            .Validate<IServiceProviderIsService>(
                (_, registered) =>
                    registered.IsService(typeof(ISubjectErasureIdentity)),
                "Call AddTasselliIdentityErasure with AddTasselliSubjectErasure."
            )
            .Validate<IServiceProvider>(
                (_, provider) => ProductStagesValid(provider),
                "A subject erasure participant declares the reserved Identity stage or no store."
            )
            .ValidateOnStart();
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddScoped<ISubjectEraser, SubjectEraser>();
        return services;
    }

    /// <summary>Registers a product participant (scoped); it runs at its declared stage, in registration order.</summary>
    public static IServiceCollection AddTasselliSubjectErasureParticipant<TParticipant>(
        this IServiceCollection services
    )
        where TParticipant : class, ISubjectErasureParticipant
    {
        ArgumentNullException.ThrowIfNull(services);
        services.AddScoped<ISubjectErasureParticipant, TParticipant>();
        return services;
    }

    /// <summary>
    /// Registers the gate of a product that queues erasure: every run then
    /// needs the gate to confirm a committed claim for the exact subject and
    /// ErasureId, or it is refused with Erasure.NotConfirmed before any write.
    /// </summary>
    public static IServiceCollection AddTasselliSubjectErasureGate<TGate>(
        this IServiceCollection services
    )
        where TGate : class, ISubjectErasureGate
    {
        ArgumentNullException.ThrowIfNull(services);
        services.Replace(
            ServiceDescriptor.Scoped<ISubjectErasureGate, TGate>()
        );
        return services;
    }

    private static bool ProductStagesValid(IServiceProvider provider)
    {
        using IServiceScope scope = provider.CreateScope();
        return scope
            .ServiceProvider.GetServices<ISubjectErasureParticipant>()
            .All(participant =>
                participant.Stage != SubjectErasureStage.Identity
                && Enum.IsDefined(participant.Stage)
                && !participant.Stores.IsDefaultOrEmpty
            );
    }
}
