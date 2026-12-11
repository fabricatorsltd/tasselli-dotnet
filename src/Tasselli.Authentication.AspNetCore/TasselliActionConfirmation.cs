using System.Reflection;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc.Abstractions;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication.ActionConfirmation;

namespace Tasselli.Authentication.AspNetCore;

/// <summary>Registers, declares and guards the confirmation of an action (RFC 0001).</summary>
public static class TasselliActionConfirmation
{
    // What a confirmable first call sends so that an endpoint without an
    // action can refuse it (the guard middleware, slice 5).
    internal const string ExpectedHeader = "X-Tasselli-Action-Expected";

    private const string GlobalRouteBuilder = "__GlobalEndpointRouteBuilder";

    /// <summary>
    /// Registers the options of the action confirmation. Requires
    /// AddStrongAuthentication, AddTasselliSessionHttp, AddTasselliAssurance
    /// and AddTasselliIdentity; start fails without them, and when
    /// TicketLifetime exceeds StepUpMaximumAge.
    /// </summary>
    public static IServiceCollection AddTasselliActionConfirmation(
        this IServiceCollection services,
        Action<TasselliActionConfirmationOptions>? configure = null
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        services
            .AddOptions<TasselliActionConfirmationOptions>()
            .Configure(configure ?? (_ => { }))
            .Validate(
                options => options.IsValid(),
                "Invalid Tasselli action confirmation configuration."
            )
            .Validate<IServiceProviderIsService>(
                (_, registered) =>
                    registered.IsService(typeof(StrongAuthenticationService)),
                "Call AddStrongAuthentication with AddTasselliActionConfirmation."
            )
            .Validate<IServiceProviderIsService>(
                (_, registered) =>
                    registered.IsService(typeof(SessionHttpTransport)),
                "Call AddTasselliSessionHttp with AddTasselliActionConfirmation."
            )
            .Validate<IServiceProviderIsService>(
                (_, registered) =>
                    registered.IsService(
                        typeof(TasselliAssurance.AssuranceRegistration)
                    ),
                "Call AddTasselliAssurance with AddTasselliActionConfirmation."
            )
            .Validate<IServiceProviderIsService>(
                (_, registered) =>
                    registered.IsService(
                        typeof(IdentityEndpoints.IdentityRegistration)
                    ),
                "Call AddTasselliIdentity with AddTasselliActionConfirmation."
            )
            .Validate<IOptions<TasselliIdentityOptions>>(
                (options, identity) =>
                    options.TicketLifetime <= identity.Value.StepUpMaximumAge,
                "TicketLifetime must not exceed StepUpMaximumAge."
            )
            .ValidateOnStart();
        services.TryAddSingleton<ActionConfirmationRegistration>();
        services.TryAddSingleton<ActionConfirmationState>();
        return services;
    }

    /// <summary>
    /// Declares that the endpoint's action needs the person's confirmation.
    /// The action is 1 to 64 of [a-z0-9.-] and unique per host; configure
    /// must set Describe and Resolve. The endpoint must be a minimal API,
    /// carry one action, and neither it nor its groups may use
    /// AcceptTasselliStepUp; the policy's assurance age is at most
    /// StepUpMaximumAge. The convention adds an endpoint filter that runs
    /// before every other filter of the endpoint and its groups, and it
    /// makes the assurance wrapper stand aside: enforcement, the step-up
    /// header and the impersonation refusal belong to that filter.
    /// </summary>
    public static TBuilder RequireTasselliActionConfirmation<TBuilder>(
        this TBuilder builder,
        string action,
        Action<ActionConfirmationPolicy> configure
    )
        where TBuilder : IEndpointConventionBuilder
    {
        ArgumentNullException.ThrowIfNull(builder);
        ArgumentNullException.ThrowIfNull(configure);
        if (!ActionRules.IsKind(action))
        {
            throw new ArgumentException(
                "An action is 1 to 64 characters of [a-z0-9.-].",
                nameof(action)
            );
        }
        var policy = new ActionConfirmationPolicy();
        configure(policy);
        if (policy.Describe is null || policy.Resolve is null)
        {
            throw new ArgumentException(
                "An action needs Describe and Resolve.",
                nameof(configure)
            );
        }
        if (!Enum.IsDefined(policy.Phrase))
        {
            throw new ArgumentException(
                "The phrase is not defined.",
                nameof(configure)
            );
        }
        var metadata = new TasselliActionConfirmationMetadata(
            action,
            policy.Clone()
        );
        var filter = new ActionConfirmationFilter(metadata);
        // An endpoint convention runs after every group convention, so index
        // 0 is the outermost position and group filters run inside it. A
        // Finally convention would be too late: the minimal API has built its
        // filter chain by then.
        builder.Add(endpoint =>
        {
            if (
                !endpoint
                    .Metadata.OfType<TasselliActionConfirmationMetadata>()
                    .Any()
            )
            {
                endpoint.FilterFactories.Insert(0, (_, next) =>
                    invocation => filter.InvokeAsync(invocation, next)
                );
            }
            endpoint.Metadata.Add(metadata);
        });
        // The checks need the complete metadata, including every group's.
        builder.Finally(endpoint => Validate(endpoint, metadata));
        return builder;
    }

    /// <summary>
    /// Refuses two endpoints with one action name, and raises the capability
    /// flag the verification route and the authentication state read. Place it
    /// after UseRouting and before the endpoints run. Endpoints mapped after
    /// this call are checked once every endpoint exists; a conflict, or an
    /// endpoint whose action is invalid, is logged as critical and fails
    /// every request.
    /// </summary>
    public static IApplicationBuilder UseTasselliActionConfirmation(
        this IApplicationBuilder app
    )
    {
        ArgumentNullException.ThrowIfNull(app);
        IServiceProvider services = app.ApplicationServices;
        if (services.GetService<ActionConfirmationRegistration>() is null)
        {
            throw new InvalidOperationException(
                "Call AddTasselliActionConfirmation to use UseTasselliActionConfirmation."
            );
        }
        ActionConfirmationState state =
            services.GetRequiredService<ActionConfirmationState>();
        if (!state.TryMarkPipeline())
        {
            throw new InvalidOperationException(
                "Call UseTasselliActionConfirmation once."
            );
        }
        var guard = new ActionNameGuard(
            () => DataSources(app),
            services
                .GetRequiredService<ILoggerFactory>()
                .CreateLogger("Tasselli.Authentication.ActionConfirmation")
        );
        services
            .GetService<IHostApplicationLifetime>()
            ?.ApplicationStarted.Register(guard.Verify);
        return app.UseMiddleware<ActionConfirmationMiddleware>(guard);
    }

    private static void Validate(
        EndpointBuilder endpoint,
        TasselliActionConfirmationMetadata metadata
    )
    {
        IServiceProvider services = endpoint.ApplicationServices
            ?? throw new InvalidOperationException(
                "The endpoint has no application services."
            );
        if (services.GetService<ActionConfirmationRegistration>() is null)
        {
            throw new InvalidOperationException(
                "Call AddTasselliActionConfirmation to use RequireTasselliActionConfirmation."
            );
        }
        // Once per endpoint: the first of several conventions names it.
        if (
            !ReferenceEquals(
                endpoint
                    .Metadata.OfType<TasselliActionConfirmationMetadata>()
                    .First(),
                metadata
            )
        )
        {
            return;
        }
        if (
            endpoint
                .Metadata.OfType<TasselliActionConfirmationMetadata>()
                .Count() > 1
        )
        {
            throw new InvalidOperationException(
                $"Endpoint {endpoint.DisplayName} declares more than one action to confirm; an endpoint has one."
            );
        }
        if (
            !endpoint.Metadata.OfType<MethodInfo>().Any()
            || endpoint.Metadata.OfType<ActionDescriptor>().Any()
        )
        {
            throw new InvalidOperationException(
                $"Action {metadata.Action} is on an MVC endpoint; RequireTasselliActionConfirmation supports minimal API endpoints only."
            );
        }
        if (
            endpoint
                .Metadata.OfType<TasselliAssuranceMetadata>()
                .Any(item => item.Requirement is null)
        )
        {
            throw new InvalidOperationException(
                $"Action {metadata.Action} cannot be combined with AcceptTasselliStepUp on its endpoint or a group: the action never redeems a step-up header."
            );
        }
        if (
            metadata.Policy.Assurance is { } requirement
            && requirement.MaximumAge
                > services
                    .GetRequiredService<IOptions<TasselliIdentityOptions>>()
                    .Value.StepUpMaximumAge
        )
        {
            throw new InvalidOperationException(
                $"The assurance age of action {metadata.Action} must not exceed StepUpMaximumAge."
            );
        }
    }

    private static IEnumerable<EndpointDataSource> DataSources(
        IApplicationBuilder app
    )
    {
        if (
            app.Properties.TryGetValue(GlobalRouteBuilder, out object? value)
            && value is IEndpointRouteBuilder global
        )
        {
            return global.DataSources;
        }
        return app is IEndpointRouteBuilder routes ? routes.DataSources : [];
    }
}

// The private marker of AddTasselliActionConfirmation.
internal sealed class ActionConfirmationRegistration;

// What slice 5 reads: whether UseTasselliActionConfirmation is in the
// pipeline. The verification route answers 503 and the authentication state
// omits the capability while it is not.
internal sealed class ActionConfirmationState
{
    private int _pipeline;

    internal bool PipelineReady => Volatile.Read(ref _pipeline) == 1;

    internal bool TryMarkPipeline() =>
        Interlocked.CompareExchange(ref _pipeline, 1, 0) == 0;
}

// Runs the endpoint checks once, after every endpoint is mapped
// (ApplicationStarted), and keeps the failure. Thread-safe; a request that
// arrives before the check runs it.
internal sealed class ActionNameGuard
{
    private readonly Lazy<InvalidOperationException?> _failure;

    internal InvalidOperationException? Failure => _failure.Value;

    internal ActionNameGuard(
        Func<IEnumerable<EndpointDataSource>> sources,
        ILogger logger
    )
    {
        _failure = new Lazy<InvalidOperationException?>(
            () => Check(sources, logger),
            LazyThreadSafetyMode.ExecutionAndPublication
        );
    }

    internal void Verify() => _ = _failure.Value;

    private static InvalidOperationException? Check(
        Func<IEnumerable<EndpointDataSource>> sources,
        ILogger logger
    )
    {
        string[] actions;
        try
        {
            // Building the endpoints runs the conventions, which refuse an
            // invalid action.
            actions =
            [
                .. sources()
                    .SelectMany(source => source.Endpoints)
                    .Select(endpoint =>
                        endpoint.Metadata.GetMetadata<TasselliActionConfirmationMetadata>()
                    )
                    .OfType<TasselliActionConfirmationMetadata>()
                    .Select(metadata => metadata.Action),
            ];
        }
        catch (InvalidOperationException exception)
        {
            logger.LogCritical(
                exception,
                "An endpoint's action confirmation is invalid; every request fails."
            );
            return exception;
        }
        string[] duplicates =
        [
            .. actions
                .GroupBy(action => action, StringComparer.Ordinal)
                .Where(group => group.Count() > 1)
                .Select(group => group.Key)
                .Order(StringComparer.Ordinal),
        ];
        if (duplicates.Length == 0)
        {
            return null;
        }
        var failure = new InvalidOperationException(
            "Action names must be unique per host; used more than once: "
                + string.Join(", ", duplicates)
                + "."
        );
        logger.LogCritical(
            failure,
            "Two endpoints share an action name; every request fails."
        );
        return failure;
    }
}

// Slice 5 adds the header guard here: the expected header on an endpoint
// without an action answers 400 Authentication.ActionConfirmationNotConfigured.
internal sealed class ActionConfirmationMiddleware(
    RequestDelegate next,
    ActionNameGuard guard
)
{
    public Task InvokeAsync(HttpContext context)
    {
        if (guard.Failure is { } failure)
        {
            throw new InvalidOperationException(failure.Message, failure);
        }
        return next(context);
    }
}

// The outermost filter of an action endpoint. Slice 5 writes InvokeAsync:
// authenticate, describe, resolve, challenge or ticket, then the handler. Until
// then it refuses every request, so an endpoint whose assurance wrapper now
// stands aside is never served without confirmation.
internal sealed class ActionConfirmationFilter(
    TasselliActionConfirmationMetadata metadata
)
{
    internal TasselliActionConfirmationMetadata Metadata { get; } = metadata;

    internal ValueTask<object?> InvokeAsync(
        EndpointFilterInvocationContext context,
        EndpointFilterDelegate next
    )
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(next);
        throw new InvalidOperationException(
            "Action confirmation filter not implemented"
        );
    }
}
