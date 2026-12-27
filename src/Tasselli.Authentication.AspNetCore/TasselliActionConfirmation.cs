using System.Collections.Concurrent;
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
using Tasselli.Application.Security.Detection;
using Tasselli.Authentication.ActionConfirmation;
using Tasselli.Kernel.AspNetCore;
using Tasselli.Kernel.Common;

namespace Tasselli.Authentication.AspNetCore;

/// <summary>Registers, declares and guards the confirmation of an action (RFC 0001).</summary>
public static class TasselliActionConfirmation
{
    // What a confirmable first call sends so that an endpoint without an
    // action can refuse it (the guard middleware).
    internal const string ExpectedHeader = "X-Tasselli-Action-Expected";

    private const string GlobalRouteBuilder = "__GlobalEndpointRouteBuilder";

    /// <summary>
    /// Registers the options of the action confirmation, binds
    /// ActionConfirmationStoreOptions to them and adds a hosted sweep that
    /// purges expired confirmations through IActionConfirmationStore. Requires
    /// AddStrongAuthentication, AddTasselliSessionHttp, AddTasselliAssurance,
    /// AddTasselliIdentity and an IActionConfirmationStore; start fails
    /// without them, when TicketLifetime exceeds StepUpMaximumAge, and when
    /// a configure of the store options sets other lifetimes or limits.
    /// MapTasselliIdentity then maps POST /action-confirmations/verify.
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
            .Validate<IServiceProviderIsService>(
                (_, registered) =>
                    registered.IsService(typeof(IActionConfirmationStore)),
                "Register an IActionConfirmationStore, for example AddTasselliActionConfirmationStore, with AddTasselliActionConfirmation."
            )
            .Validate<
                IEnumerable<IConfigureOptions<ActionConfirmationStoreOptions>>
            >(
                (options, configures) => SameStoreValues(options, configures),
                "Set the action confirmation lifetimes and limits in AddTasselliActionConfirmation; the store's own configure sets different values."
            )
            .ValidateOnStart();
        // The store reads its lifetimes and limits from these options, so
        // the two can never drift; a store configure that disagrees fails at
        // start above. They are built as the options factory builds them but
        // without its validation, so an invalid value fails once, on these
        // options.
        services
            .AddOptions<ActionConfirmationStoreOptions>()
            .PostConfigure<
                IEnumerable<
                    IConfigureOptions<TasselliActionConfirmationOptions>
                >,
                IEnumerable<
                    IPostConfigureOptions<TasselliActionConfirmationOptions>
                >
            >(
                (store, configures, posts) =>
                {
                    var value = new TasselliActionConfirmationOptions();
                    foreach (
                        IConfigureOptions<TasselliActionConfirmationOptions> item in configures
                    )
                    {
                        if (
                            item
                            is IConfigureNamedOptions<TasselliActionConfirmationOptions> named
                        )
                        {
                            named.Configure(Options.DefaultName, value);
                        }
                        else
                        {
                            item.Configure(value);
                        }
                    }
                    foreach (
                        IPostConfigureOptions<TasselliActionConfirmationOptions> item in posts
                    )
                    {
                        item.PostConfigure(Options.DefaultName, value);
                    }
                    store.ChallengeLifetime = value.ChallengeLifetime;
                    store.TicketLifetime = value.TicketLifetime;
                    store.MaximumAttempts = value.MaximumAttempts;
                    store.ChallengesPerWindow = value.ChallengesPerWindow;
                    store.ChallengeWindow = value.ChallengeWindow;
                    store.Cooldown = value.Cooldown;
                    store.Retention = value.Retention;
                }
            );
        if (
            !services.Any(item =>
                item.ServiceType == typeof(ActionConfirmationRegistration)
            )
        )
        {
            services.AddHostedService(provider => new ActionConfirmationSweep(
                provider.GetRequiredService<IServiceScopeFactory>(),
                provider.GetService<TimeProvider>() ?? TimeProvider.System,
                provider
                    .GetRequiredService<ILoggerFactory>()
                    .CreateLogger(ActionConfirmationFilter.LoggerName)
            ));
        }
        services.TryAddSingleton<ActionConfirmationRegistration>();
        services.TryAddSingleton<ActionConfirmationState>();
        return services;
    }

    /// <summary>
    /// Declares that the endpoint's action needs the person's confirmation.
    /// The action is 1 to 64 of [a-z0-9.-] and unique per host; configure
    /// must set Describe and Resolve. The endpoint must be a minimal API
    /// whose data source builds its endpoint filters, carry one action, map
    /// only methods other than GET, HEAD, OPTIONS and TRACE and not accept
    /// every method, and neither it nor its groups may use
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
                // Set when the endpoint's factory builds the filter chain;
                // Validate refuses a data source that never does. It proves
                // the factory ran, not that no outer filter short-circuits.
                var built = new FilterBuilt();
                endpoint.Metadata.Add(built);
                endpoint.FilterFactories.Insert(0, (_, next) =>
                {
                    built.Value = true;
                    return invocation => filter.InvokeAsync(invocation, next);
                });
            }
            endpoint.Metadata.Add(metadata);
        });
        // The checks need the complete metadata, including every group's.
        builder.Finally(endpoint => Validate(endpoint, metadata));
        return builder;
    }

    /// <summary>
    /// Spends the request's action ticket next to the handler's business
    /// change: Resolve runs again with InTransaction true and the arguments
    /// the filter kept, and the store consumes the ticket with one
    /// conditional update in the transaction open on its scoped context, or
    /// in one of its own when none is open. Call it once, before the effect
    /// and before other changes on that context. A refusal throws
    /// ActionAlreadyCompletedException or ActionConfirmationException; let it
    /// leave the handler, so its transaction is disposed, and the filter
    /// answers 409 Authentication.ActionAlreadyCompleted, a fresh challenge
    /// or, when the resource is gone, 404. Throws InvalidOperationException
    /// outside a confirmed action or on a second call.
    /// </summary>
    public static Task ConsumeTasselliActionTicketAsync(
        this HttpContext http,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(http);
        return
            http.Features.Get<IActionConfirmationFeature>()
                is ActionConfirmationFeature feature
            ? ActionConfirmationFilter.ConsumeAsync(
                http,
                feature,
                cancellationToken
            )
            : throw new InvalidOperationException(
                "No confirmed action in this request: call ConsumeTasselliActionTicketAsync from the handler of an endpoint with RequireTasselliActionConfirmation."
            );
    }

    /// <summary>
    /// Refuses two endpoints with one action name, and raises the capability
    /// flag the verification route and the authentication state read. Place it
    /// after UseRouting and before the endpoints run. It also answers 400
    /// Authentication.ActionConfirmationNotConfigured, before the handler, to
    /// a request with X-Tasselli-Action-Expected on an endpoint without an
    /// action to confirm or with no endpoint, which before UseRouting is
    /// every request. Endpoints mapped after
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
        // A safe method skips the session's CSRF check, so a foreign page
        // could issue challenges in the person's name.
        if (
            endpoint.Metadata.OfType<IHttpMethodMetadata>().LastOrDefault()
                is not { HttpMethods.Count: > 0 } methods
            || methods.HttpMethods.Any(method =>
                HttpMethods.IsGet(method)
                || HttpMethods.IsHead(method)
                || HttpMethods.IsOptions(method)
                || HttpMethods.IsTrace(method)
            )
        )
        {
            throw new InvalidOperationException(
                $"Action {metadata.Action} is on an endpoint that answers GET, HEAD, OPTIONS, TRACE or any method; map it to POST, PUT, PATCH or DELETE, which the session's CSRF check covers."
            );
        }
        if (
            endpoint.Metadata.OfType<FilterBuilt>().Single() is { Value: false }
        )
        {
            throw new InvalidOperationException(
                $"Action {metadata.Action} is on an endpoint whose data source does not build endpoint filters; RequireTasselliActionConfirmation needs them."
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
            metadata.Enforced.Assurance is { } requirement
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

    // What the store's own configures set, replayed on fresh options: a
    // value they leave at its default is not compared, and with no configure
    // there is nothing to override.
    private static bool SameStoreValues(
        TasselliActionConfirmationOptions options,
        IEnumerable<
            IConfigureOptions<ActionConfirmationStoreOptions>
        > configures
    )
    {
        var store = new ActionConfirmationStoreOptions();
        foreach (
            IConfigureOptions<ActionConfirmationStoreOptions> item in configures
        )
        {
            if (
                item
                is IConfigureNamedOptions<ActionConfirmationStoreOptions> named
            )
            {
                named.Configure(Options.DefaultName, store);
            }
            else
            {
                item.Configure(store);
            }
        }
        var unset = new ActionConfirmationStoreOptions();
        return Same(
                store.ChallengeLifetime,
                unset.ChallengeLifetime,
                options.ChallengeLifetime
            )
            && Same(
                store.TicketLifetime,
                unset.TicketLifetime,
                options.TicketLifetime
            )
            && Same(
                store.MaximumAttempts,
                unset.MaximumAttempts,
                options.MaximumAttempts
            )
            && Same(
                store.ChallengesPerWindow,
                unset.ChallengesPerWindow,
                options.ChallengesPerWindow
            )
            && Same(
                store.ChallengeWindow,
                unset.ChallengeWindow,
                options.ChallengeWindow
            )
            && Same(store.Cooldown, unset.Cooldown, options.Cooldown)
            && Same(store.Retention, unset.Retention, options.Retention);
    }

    private static bool Same<T>(T store, T unset, T bound)
        where T : IEquatable<T> => store.Equals(unset) || store.Equals(bound);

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

    private sealed class FilterBuilt
    {
        public bool Value { get; set; }
    }
}

// The private marker of AddTasselliActionConfirmation.
internal sealed class ActionConfirmationRegistration;

// Whether UseTasselliActionConfirmation is in the pipeline: the verification
// route answers 503 and the authentication state omits the capability while
// it is not. Also the hour each subject and action last signalled its
// challenge limit.
internal sealed class ActionConfirmationState
{
    private const int MaximumLimitEntries = 10_000;

    private readonly ConcurrentDictionary<
        (string, string, string),
        long
    > _claims = new();

    private int _pipeline;

    // The networks that sent the expected header to an endpoint without an
    // action. _claims holds the subjects.
    internal SourceSignalState ExpectedHeaders { get; } = new();

    internal bool PipelineReady => Volatile.Read(ref _pipeline) == 1;

    internal bool TryMarkPipeline() =>
        Interlocked.CompareExchange(ref _pipeline, 1, 0) == 0;

    // True at most once per rule, subject, action and clock hour.
    internal bool TryClaimSignal(
        string rule,
        string subjectKey,
        string action,
        DateTimeOffset now
    )
    {
        long hour = now.ToUnixTimeSeconds() / 3600;
        // At the cap the whole set goes: a subject may signal twice in that
        // hour, and the memory stays bounded without a scan per call.
        if (_claims.Count >= MaximumLimitEntries)
        {
            _claims.Clear();
        }
        while (true)
        {
            if (_claims.TryAdd((rule, subjectKey, action), hour))
            {
                return true;
            }
            if (!_claims.TryGetValue((rule, subjectKey, action), out long seen))
            {
                continue;
            }
            if (seen >= hour)
            {
                return false;
            }
            if (_claims.TryUpdate((rule, subjectKey, action), hour, seen))
            {
                return true;
            }
        }
    }

    internal void ReleaseSignal(
        string rule,
        string subjectKey,
        string action
    ) => _claims.TryRemove((rule, subjectKey, action), out _);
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

// The action name check and the confirmable-mode guard: the expected header
// on an endpoint without an action, or with no endpoint, answers 400
// Authentication.ActionConfirmationNotConfigured before the handler runs.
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
        Endpoint? endpoint = context.GetEndpoint();
        if (
            context.Request.Headers.ContainsKey(
                TasselliActionConfirmation.ExpectedHeader
            )
            && endpoint?.Metadata.GetMetadata<TasselliActionConfirmationMetadata>()
                is null
        )
        {
            // No endpoint: no route matched, or this middleware runs before
            // UseRouting, where an action endpoint cannot be told apart.
            // Either way nothing confirms the write, so it is refused too.
            if (endpoint is not null)
            {
                SignalOnce(context, endpoint);
            }
            return ActionConfirmationFilter
                .Deny(
                    context
                        .RequestServices.GetRequiredService<
                            IOptions<TasselliActionConfirmationOptions>
                        >()
                        .Value,
                    Error.Failure(
                        "Authentication.ActionConfirmationNotConfigured",
                        "This endpoint does not confirm actions."
                    ),
                    StatusCodes.Status400BadRequest
                )
                .ExecuteAsync(context);
        }
        return next(context);
    }

    // One signal per client network and hour. A signal the queue refuses gives
    // its claim back, so the next request raises it.
    private static void SignalOnce(HttpContext context, Endpoint endpoint)
    {
        IServiceProvider services = context.RequestServices;
        if (services.GetService<ISecuritySignalWriter>() is null)
        {
            return;
        }
        SourceSignalState claims = services
            .GetRequiredService<ActionConfirmationState>()
            .ExpectedHeaders;
        var claim = new SourceSignal(
            context.GetClientIpPartition(),
            SecurityRules.ActionNotConfigured,
            SecuritySeverity.Medium
        );
        if (
            !claims.TryClaim(
                claim,
                (
                    services.GetService<TimeProvider>() ?? TimeProvider.System
                ).GetUtcNow()
            )
        )
        {
            return;
        }
        bool queued = ActionConfirmationFilter.Signal(
            context,
            claim.Rule,
            claim.Severity,
            context
                .Features.Get<SessionHttpIdentityFeature>()
                ?.Identity.Session.Authentication.Subject,
            (endpoint as RouteEndpoint)?.RoutePattern.RawText
        );
        if (!queued)
        {
            claims.Release(claim);
        }
    }
}

// Purges finished confirmations on a timer, in a new scope per tick since the
// store is scoped. No tick at start; a host without a store skips.
internal sealed partial class ActionConfirmationSweep(
    IServiceScopeFactory scopes,
    TimeProvider clock,
    ILogger logger
) : BackgroundService
{
    internal static readonly TimeSpan Interval = TimeSpan.FromMinutes(15);

    internal async Task<int> PurgeOnceAsync(CancellationToken cancellationToken)
    {
        await using AsyncServiceScope scope = scopes.CreateAsyncScope();
        return
            scope.ServiceProvider.GetService<IActionConfirmationStore>()
                is { } store
            ? await store.PurgeAsync(clock.GetUtcNow(), cancellationToken)
            : 0;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using PeriodicTimer timer = new(Interval, clock);
        try
        {
            while (await timer.WaitForNextTickAsync(stoppingToken))
            {
                try
                {
                    await PurgeOnceAsync(stoppingToken);
                }
                catch (Exception error)
                    when (error is not OperationCanceledException
                        || !stoppingToken.IsCancellationRequested
                    )
                {
                    LogPurgeFailed(logger, error.GetType().Name);
                }
            }
        }
        catch (OperationCanceledException)
            when (stoppingToken.IsCancellationRequested)
        {
            // Normal host shutdown.
        }
    }

    [LoggerMessage(
        Level = LogLevel.Error,
        Message = "The action confirmation purge failed with {ErrorType}."
    )]
    private static partial void LogPurgeFailed(
        ILogger logger,
        string errorType
    );
}
