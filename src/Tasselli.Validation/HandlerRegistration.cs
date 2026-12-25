using System.Reflection;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Tasselli.Application.Messaging;

namespace Tasselli.Validation;

/// <summary>Optional wrappers applied around every scanned handler.</summary>
[Flags]
public enum HandlerDecorators
{
    None = 0,

    /// <summary>
    /// Runs <see cref="RequestValidation{T}"/> before the handler. A failure
    /// short-circuits with a <c>ValidationError</c> whose entries are
    /// <c>ErrorType.Validation</c>. Validators come from
    /// <see cref="ValidationRegistration.AddTasselliValidation(IServiceCollection, Assembly[])"/>.
    /// </summary>
    Validation = 1,

    /// <summary>Logs start, completion and failures by error type.</summary>
    Logging = 2,
}

public static class HandlerRegistration
{
    private static readonly Type[] HandlerDefinitions =
    [
        typeof(ICommandHandler<>),
        typeof(ICommandHandler<,>),
        typeof(IQueryHandler<,>),
    ];

    private static readonly object InnerKey = new();

    /// <summary>
    /// Registers every concrete command and query handler, public or
    /// internal, from the approved assemblies only, scoped. A closed handler
    /// interface that is already registered is left as it is, so repeated
    /// calls and host overrides never wrap a handler twice. The first
    /// registration also fixes the decorators: a later call that names the
    /// same assembly with other decorators does not change them. Decorators
    /// apply to the handlers this call registers: validation runs inside
    /// logging.
    /// </summary>
    public static IServiceCollection AddTasselliHandlers(
        this IServiceCollection services,
        HandlerDecorators decorators,
        params Assembly[] approvedAssemblies
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(approvedAssemblies);
        if (
            approvedAssemblies.Length == 0
            || approvedAssemblies.Any(x => x is null)
        )
        {
            throw new ArgumentException("Select approved handler assemblies.");
        }
        if (
            (
                decorators
                & ~(HandlerDecorators.Validation | HandlerDecorators.Logging)
            ) != 0
        )
        {
            throw new ArgumentOutOfRangeException(nameof(decorators));
        }
        (Type Service, Type Implementation)[] registrations =
        [
            .. approvedAssemblies
                .Distinct()
                .SelectMany(assembly => HandlerCatalog.For(assembly))
                .Distinct()
                .Where(item =>
                    !services.Any(descriptor =>
                        !descriptor.IsKeyedService
                        && descriptor.ServiceType == item.Service
                    )
                ),
        ];
        if (
            registrations
                .GroupBy(item => item.Service)
                .Any(group => group.Count() > 1)
        )
        {
            throw new InvalidOperationException(
                "Multiple handlers implement the same contract; register an explicit host override."
            );
        }
        if (decorators.HasFlag(HandlerDecorators.Validation))
        {
            services.TryAddScoped(typeof(RequestValidation<>));
        }
        if (decorators.HasFlag(HandlerDecorators.Logging))
        {
            services.TryAddSingleton<HandlerLog>();
        }
        foreach ((Type service, Type implementation) in registrations)
        {
            services.AddKeyedScoped(service, InnerKey, implementation);
            Func<IServiceProvider, object> create = Chain(service, decorators);
            services.AddScoped(service, create);
        }
        return services;
    }

    /// <summary>Registers the handlers without decorators.</summary>
    public static IServiceCollection AddTasselliHandlers(
        this IServiceCollection services,
        params Assembly[] approvedAssemblies
    ) =>
        services.AddTasselliHandlers(
            HandlerDecorators.None,
            approvedAssemblies
        );

    internal static IEnumerable<Type> HandlerInterfaces(Type implementation) =>
        implementation
            .GetInterfaces()
            .Where(x =>
                x.IsGenericType
                && HandlerDefinitions.Contains(x.GetGenericTypeDefinition())
            );

    private static Func<IServiceProvider, object> Chain(
        Type service,
        HandlerDecorators decorators
    )
    {
        Type definition = service.GetGenericTypeDefinition();
        Type[] arguments = service.GetGenericArguments();
        var layers = new List<ObjectFactory>();
        if (decorators.HasFlag(HandlerDecorators.Validation))
        {
            layers.Add(Layer(ValidatingFor(definition), arguments, service));
        }
        if (decorators.HasFlag(HandlerDecorators.Logging))
        {
            layers.Add(Layer(LoggingFor(definition), arguments, service));
        }
        return provider =>
        {
            object handler = provider.GetRequiredKeyedService(
                service,
                InnerKey
            );
            foreach (ObjectFactory layer in layers)
            {
                handler = layer(provider, [handler]);
            }
            return handler;
        };
    }

    private static ObjectFactory Layer(
        Type decorator,
        Type[] arguments,
        Type service
    ) =>
        ActivatorUtilities.CreateFactory(
            decorator.MakeGenericType(arguments),
            [service]
        );

    private static Type ValidatingFor(Type definition) =>
        definition == typeof(ICommandHandler<>)
            ? typeof(ValidatingCommandHandler<>)
        : definition == typeof(ICommandHandler<,>)
            ? typeof(ValidatingCommandHandler<,>)
        : typeof(ValidatingQueryHandler<,>);

    private static Type LoggingFor(Type definition) =>
        definition == typeof(ICommandHandler<>)
            ? typeof(LoggingCommandHandler<>)
        : definition == typeof(ICommandHandler<,>)
            ? typeof(LoggingCommandHandler<,>)
        : typeof(LoggingQueryHandler<,>);
}
