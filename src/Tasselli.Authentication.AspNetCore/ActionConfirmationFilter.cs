using System.Collections.Immutable;
using System.Data.Common;
using System.Diagnostics.Metrics;
using System.Globalization;
using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Primitives;
using Tasselli.Application.Scoping;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication.ActionConfirmation;
using Tasselli.Kernel.AspNetCore;
using Tasselli.Kernel.Common;

namespace Tasselli.Authentication.AspNetCore;

/// <summary>
/// The confirmed action of the current request, set by the action
/// confirmation filter before the handler runs and cleared after it. The
/// ticket itself is never exposed.
/// </summary>
public interface IActionConfirmationFeature
{
    /// <summary>The action name.</summary>
    string Action { get; }

    /// <summary>The challenge id of the confirmation, for correlation with the records audit trail.</summary>
    string ConfirmationId { get; }

    /// <summary>The targets Describe returned, in its order.</summary>
    ImmutableArray<ActionTarget> Targets { get; }

    /// <summary>The operation key of the request; null when it carried none.</summary>
    string? OperationKey { get; }

    /// <summary>When ConsumeTasselliActionTicketAsync spent the ticket; null until then.</summary>
    DateTimeOffset? ConsumedAt { get; }
}

// What the filter keeps for the consume: the handler arguments, the request
// and both digests, the ticket and the session it arrived in.
internal sealed class ActionConfirmationFeature : IActionConfirmationFeature
{
    public required string Action { get; init; }
    public required string ConfirmationId { get; init; }
    public ImmutableArray<ActionTarget> Targets => Request.Targets;
    public string? OperationKey { get; init; }
    public DateTimeOffset? ConsumedAt { get; set; }

    internal required ActionConfirmationPolicy Policy { get; init; }
    internal required IReadOnlyList<object?> Arguments { get; init; }
    internal required ClaimsPrincipal User { get; init; }
    internal required ActionRequest Request { get; init; }
    internal required string Ticket { get; init; }
    internal required SessionState Session { get; init; }
    internal required string RequestDigest { get; init; }
    internal required string StateDigest { get; init; }

    // Set once the consume started, and to its refusal when it threw, so the
    // filter answers the refusal even when the handler swallowed it.
    internal bool Consuming { get; set; }
    internal Exception? Failure { get; set; }

    public override string ToString() => "[action confirmation]";
}

// The consume for a route of another Tasselli package, which cannot see
// ConsumeTasselliActionTicketAsync.
internal sealed class ActionTicketFeature(
    HttpContext http,
    ActionConfirmationFeature feature
) : ITasselliActionTicketFeature
{
    public Task ConsumeAsync(CancellationToken cancellationToken = default) =>
        ActionConfirmationFilter.ConsumeAsync(http, feature, cancellationToken);
}

// The outermost filter of an action endpoint (RFC 0001, "Filter order").
internal sealed partial class ActionConfirmationFilter(
    TasselliActionConfirmationMetadata metadata
)
{
    internal const string LoggerName =
        "Tasselli.Authentication.ActionConfirmation";

    private const string RejectedRow = "rejected-row";

    internal TasselliActionConfirmationMetadata Metadata { get; } = metadata;

    internal async ValueTask<object?> InvokeAsync(
        EndpointFilterInvocationContext context,
        EndpointFilterDelegate next
    )
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(next);
        HttpContext http = context.HttpContext;
        IServiceProvider services = http.RequestServices;
        if (services.GetService<ActionConfirmationRegistration>() is null)
        {
            throw new InvalidOperationException(
                "Call AddTasselliActionConfirmation to use RequireTasselliActionConfirmation."
            );
        }
        TasselliActionConfirmationOptions options = services
            .GetRequiredService<IOptions<TasselliActionConfirmationOptions>>()
            .Value;
        CancellationToken cancellationToken = http.RequestAborted;
        string action = Metadata.Action;
        ActionConfirmationPolicy policy = Metadata.Enforced;
        // Start refuses these methods on the endpoint; a CORS preflight the
        // routing admits still reaches here.
        if (
            HttpMethods.IsGet(http.Request.Method)
            || HttpMethods.IsHead(http.Request.Method)
            || HttpMethods.IsOptions(http.Request.Method)
            || HttpMethods.IsTrace(http.Request.Method)
        )
        {
            return Deny(
                options,
                InvalidInput("An action is not confirmed on this method."),
                StatusCodes.Status405MethodNotAllowed
            );
        }

        // 1. The session, authenticated here: the convention adds no policy.
        AuthenticateResult authentication = await http.AuthenticateAsync(
            InteractiveSessionDefaults.Scheme
        );
        if (
            !authentication.Succeeded
            || http.Features.Get<SessionHttpIdentityFeature>()
                is not { } feature
        )
        {
            return Unauthenticated(http, authentication, options);
        }
        SessionState session = feature.Identity.Session;
        if (session.Restriction is not null)
        {
            return Deny(
                options,
                Error.Forbidden(
                    "Authentication.SessionRestricted",
                    "The session is restricted."
                ),
                StatusCodes.Status403Forbidden
            );
        }
        if (session.Actor is not null)
        {
            return Deny(
                options,
                new ImpersonationRefusedError(
                    ImpersonationActions.ActionConfirmation,
                    null
                ),
                StatusCodes.Status409Conflict
            );
        }
        if (
            session.Authentication.Assurance == AuthenticationAssurance.Recovery
        )
        {
            return Deny(options, Unavailable(), StatusCodes.Status403Forbidden);
        }
        // As the verification route: no row that could never be verified.
        if (
            !services
                .GetRequiredService<ActionConfirmationState>()
                .PipelineReady
        )
        {
            LogPipelineMissing(Logger(services), action);
            return Deny(
                options,
                Error.Failure(
                    "Authentication.ActionConfirmationUnavailable",
                    "Action confirmation is not set up on this host."
                ),
                StatusCodes.Status503ServiceUnavailable
            );
        }
        IActionConfirmationStore store =
            services.GetService<IActionConfirmationStore>()
            ?? throw new InvalidOperationException(
                "Register an IActionConfirmationStore, for example AddTasselliActionConfirmationStore."
            );

        // 2. At most one ticket and one operation key.
        StringValues tickets = http.Request.Headers[options.TicketHeader];
        StringValues keys = http.Request.Headers[options.OperationKeyHeader];
        string? key = keys.Count == 1 ? keys[0] : null;
        if (
            tickets.Count > 1
            || keys.Count > 1
            || key is not null && !ValidOperationKey(key)
            || key is null && policy.RequireOperationKey
        )
        {
            return Deny(
                options,
                InvalidInput(
                    "Send at most one action ticket and one operation key of 16 to 128 characters from A-Z, a-z, 0-9, '_' and '-'."
                ),
                StatusCodes.Status400BadRequest
            );
        }
        string? ticket = tickets.Count == 1 ? tickets[0] : null;

        // 3. The request part.
        IReadOnlyList<object?> arguments = [.. context.Arguments];
        var resolution = new ActionResolutionContext(
            http,
            authentication.Principal!,
            arguments,
            false
        );
        ActionRequest request = policy.Describe!(resolution);
        if (
            request is { Targets.IsDefault: false }
            && request.Targets.Length > options.MaximumBatchSize
        )
        {
            return Deny(
                options,
                InvalidInput("The request names too many targets."),
                StatusCodes.Status400BadRequest
            );
        }
        if (!ActionRules.IsValid(request))
        {
            LogInvalidRequest(Logger(services), action);
            return new NoStoreStatus(StatusCodes.Status500InternalServerError);
        }
        if (request.Payload.CanonicalByteCount() > options.MaximumPayloadBytes)
        {
            return Deny(
                options,
                InvalidInput("The request payload is too large."),
                StatusCodes.Status400BadRequest
            );
        }
        string requestDigest = RequestDigest(session, action, request, key);
        TimeProvider clock = services.GetService<TimeProvider>()
            ?? TimeProvider.System;
        AuthenticationSubject subject = session.Authentication.Subject;

        // 4. The ticket, read before Resolve so a lost answer is recognised
        // after the resource is gone.
        string reason = "required";
        ActionTicketLookup? usable = null;
        try
        {
            if (ticket is not null)
            {
                ActionTicketLookup lookup = await store.FindTicketAsync(
                    ticket,
                    subject,
                    session.Id,
                    clock.GetUtcNow(),
                    cancellationToken
                );
                switch (lookup.Status)
                {
                    case ActionTicketStatus.Consumed
                        when lookup.RequestDigest == requestDigest:
                        return Deny(
                            options,
                            new ActionAlreadyCompletedError(
                                lookup.ConfirmationId!,
                                lookup.ConsumedAt!.Value
                            ),
                            StatusCodes.Status409Conflict
                        );
                    case ActionTicketStatus.Consumed:
                        SignalOnce(
                            http,
                            SecurityRules.ActionTicketReplay,
                            SecuritySeverity.High,
                            subject,
                            action,
                            clock.GetUtcNow()
                        );
                        reason = "expired";
                        break;
                    case ActionTicketStatus.Foreign:
                        await RecordRejectedOnceAsync(
                            services,
                            store,
                            lookup,
                            session,
                            clock.GetUtcNow(),
                            cancellationToken
                        );
                        SignalOnce(
                            http,
                            SecurityRules.ActionTicketForeign,
                            SecuritySeverity.High,
                            subject,
                            action,
                            clock.GetUtcNow()
                        );
                        reason = "expired";
                        break;
                    case ActionTicketStatus.WrongSecret:
                        SignalOnce(
                            http,
                            SecurityRules.ActionTicketSecret,
                            SecuritySeverity.Medium,
                            subject,
                            action,
                            clock.GetUtcNow()
                        );
                        reason = "expired";
                        break;
                    case ActionTicketStatus.Usable:
                        usable = lookup;
                        break;
                    default:
                        reason = "expired";
                        break;
                }
            }
        }
        catch (Exception error) when (IsDatabaseFailure(error))
        {
            return StoreUnavailable(options);
        }

        // 5. The state part.
        ActionResolved resolved = await ResolveAsync(
            resolution,
            request,
            cancellationToken
        );
        if (resolved.Answer is { } answer)
        {
            return answer;
        }

        // 6. A challenge, or the handler with the confirmed ticket.
        AssuranceRequirement? requirement;
        bool allowElevation;
        AuthenticationPolicy? host;
        try
        {
            (requirement, allowElevation, host) =
                await TasselliAssurance.EffectiveRequirementAsync(
                    http,
                    feature
                );
        }
        catch (StrongAuthenticationException error)
            when (error.Code == "Authentication.AccessDenied")
        {
            // A host authority that denies the actor or subject, answered as
            // the assurance wrapper answers it.
            return Deny(
                options,
                Error.Forbidden(
                    "Authentication.AccessDenied",
                    "The request is not allowed."
                ),
                StatusCodes.Status403Forbidden
            );
        }
        var run = new ActionRun(
            http,
            options,
            store,
            feature,
            request,
            requestDigest,
            key,
            requirement,
            allowElevation,
            host
        );
        if (usable is not null)
        {
            if (
                usable.Action != action
                || usable.RequestDigest != requestDigest
                || usable.StateDigest != resolved.Digest
            )
            {
                reason = "changed";
            }
            else if (Stale(usable, requirement, clock.GetUtcNow()))
            {
                reason = "stale";
            }
            // A ticket is no way around a Deny of the tenant the endpoint
            // runs in.
            else if (
                TenantAccess.Marked(http) is not null
                && (
                    await ApplyAccessAsync(run, resolved.State!, ticket: true)
                ).Refusal
                    is { } refusal
            )
            {
                return refusal;
            }
            else
            {
                return await RunAsync(
                    context,
                    next,
                    run,
                    resolution,
                    ticket!,
                    usable.ConfirmationId!,
                    resolved.Digest!
                );
            }
        }
        return await ChallengeAsync(run, resolved, reason);
    }

    // The consume: Resolve again inside the handler's transaction, then the
    // store's conditional update. A refusal is recorded on the feature and
    // thrown; the filter answers it once the handler's transaction is gone.
    internal static async Task ConsumeAsync(
        HttpContext http,
        ActionConfirmationFeature feature,
        CancellationToken cancellationToken
    )
    {
        if (feature.Consuming)
        {
            throw new InvalidOperationException(
                "The action ticket is consumed once per request."
            );
        }
        feature.Consuming = true;
        IServiceProvider services = http.RequestServices;
        IActionConfirmationStore store =
            services.GetRequiredService<IActionConfirmationStore>();
        TimeProvider clock = services.GetService<TimeProvider>()
            ?? TimeProvider.System;
        try
        {
            // Null is gone or no longer allowed: the filter resolves again
            // and answers 404.
            ActionState state = await feature.Policy.Resolve!(
                new ActionResolutionContext(
                    http,
                    feature.User,
                    feature.Arguments,
                    true
                ),
                feature.Request,
                cancellationToken
            )
                ?? throw new ActionConfirmationException(
                    ActionConfirmationReason.Changed
                );
            if (!ValidState(feature.Policy, feature.Request, state))
            {
                LogInvalidState(Logger(services), feature.Action);
                throw new InvalidOperationException(
                    $"Resolve returned an invalid state for action {feature.Action}."
                );
            }
            ActionConsumption consumed = await store.ConsumeAsync(
                new ActionConsumeRequest(
                    feature.Ticket,
                    feature.Session.Authentication.Subject,
                    feature.Session.Id,
                    feature.Session.ContextId,
                    feature.Action,
                    feature.Request.Targets,
                    feature.RequestDigest,
                    StateDigest(feature.Policy, feature.Request, state)
                )
                {
                    OperationKey = feature.OperationKey,
                },
                clock.GetUtcNow(),
                cancellationToken
            );
            feature.ConsumedAt = consumed.ConsumedAt;
            ActionTelemetry.Consumed(feature.Action, "consumed");
        }
        catch (ActionAlreadyCompletedException error)
        {
            feature.Failure = error;
            ActionTelemetry.Consumed(feature.Action, "completed");
            throw;
        }
        catch (ActionConfirmationException error)
        {
            feature.Failure = error;
            ActionTelemetry.Consumed(feature.Action, Reason(error.Reason));
            throw;
        }
        catch (Exception error) when (IsDatabaseFailure(error))
        {
            // Fail closed: the filter answers 503 once the handler's
            // transaction is gone.
            feature.Failure = error;
            throw;
        }
    }

    // False when nothing was queued.
    internal static bool Signal(
        HttpContext http,
        string rule,
        SecuritySeverity severity,
        AuthenticationSubject? subject,
        string? detail
    )
    {
        IServiceProvider services = http.RequestServices;
        if (services.GetService<ISecuritySignalWriter>() is not { } writer)
        {
            return false;
        }
        try
        {
            return writer.TryWrite(
                new SecuritySignal(
                    Guid.NewGuid(),
                    rule,
                    severity,
                    (
                        services.GetService<TimeProvider>()
                        ?? TimeProvider.System
                    ).GetUtcNow()
                )
                {
                    SubjectKey = subject is null
                        ? null
                        : AuthenticationRules.SubjectKey(subject),
                    SourcePartition = http.GetClientIpPartition(),
                    Detail = detail,
                }
            );
        }
        catch (Exception)
        {
            // A broken writer never changes the answer; the writer counts
            // what it refuses.
            return false;
        }
    }

    // A provider error, possibly wrapped by EF or by its execution strategy;
    // never a programming error.
    internal static bool IsDatabaseFailure(Exception? error)
    {
        for (; error is not null; error = error.InnerException)
        {
            if (error is DbException)
            {
                return true;
            }
        }
        return false;
    }

    // The store could not be reached: no challenge, ticket or effect.
    internal static Error StoreFailure() =>
        Error.Failure(
            "Authentication.ActionConfirmationUnavailable",
            "Action confirmation is unavailable; try again later."
        );

    internal static Error Unavailable() =>
        Error.Forbidden(
            "Authentication.ActionConfirmationUnavailable",
            "This action can be confirmed only in an interactive session."
        );

    internal static RetryAfterError Limit(TimeSpan? wait) =>
        new(
            "Authentication.ActionConfirmationLimit",
            "Too many confirmations of this action; try again later.",
            (int)
                Math.Max(
                    1,
                    Math.Ceiling((wait ?? TimeSpan.FromSeconds(1)).TotalSeconds)
                )
        );

    internal static IResult Deny(
        TasselliActionConfirmationOptions options,
        Error error,
        int status
    ) => new ActionDenial(error, status, options.WriteDenial);

    // Once per person, action and hour on each node: a client that sends the
    // same bad ticket again says nothing new.
    private static void SignalOnce(
        HttpContext http,
        string rule,
        SecuritySeverity severity,
        AuthenticationSubject subject,
        string action,
        DateTimeOffset now
    )
    {
        ActionConfirmationState state =
            http.RequestServices.GetRequiredService<ActionConfirmationState>();
        string key = AuthenticationRules.SubjectKey(subject);
        if (
            state.TryClaimSignal(rule, key, action, now)
            && !Signal(http, rule, severity, subject, action)
        )
        {
            // A full queue takes it at the next request.
            state.ReleaseSignal(rule, key, action);
        }
    }

    // The audit row of a foreign ticket, once per session that presents it,
    // ticket and hour on each node. A row that could not be written is tried
    // again.
    private static async Task RecordRejectedOnceAsync(
        IServiceProvider services,
        IActionConfirmationStore store,
        ActionTicketLookup lookup,
        SessionState session,
        DateTimeOffset now,
        CancellationToken cancellationToken
    )
    {
        ActionConfirmationState state =
            services.GetRequiredService<ActionConfirmationState>();
        string presenter = session.Id.ToString("N");
        string ticket = lookup.ConfirmationId!;
        if (!state.TryClaimSignal(RejectedRow, presenter, ticket, now))
        {
            return;
        }
        try
        {
            await store.RecordRejectedTicketAsync(
                lookup,
                session.Authentication.Subject,
                session.Id,
                now,
                cancellationToken
            );
        }
        catch
        {
            state.ReleaseSignal(RejectedRow, presenter, ticket);
            throw;
        }
    }

    private static IResult StoreUnavailable(
        TasselliActionConfirmationOptions options
    ) => Deny(options, StoreFailure(), StatusCodes.Status503ServiceUnavailable);

    private static IResult Unauthenticated(
        HttpContext http,
        AuthenticateResult authentication,
        TasselliActionConfirmationOptions options
    )
    {
        // A session the scheme refused (restricted, expired, a browser write
        // without its CSRF header) answers as the session routes do.
        if (
            authentication.Failure is not null
            && http.Features.Get<ITasselliAuthenticationFailureFeature>()
                is { } failure
            && failure.Scheme == InteractiveSessionDefaults.Scheme
        )
        {
            return Deny(
                options,
                failure.Code switch
                {
                    AccessPolicyUnavailableError.DefaultCode =>
                        new AccessPolicyUnavailableError(),
                    "Authentication.AccessDenied" => Error.Forbidden(
                        failure.Code,
                        "The request is not allowed."
                    ),
                    _ when failure.Status == StatusCodes.Status403Forbidden =>
                        Error.Forbidden(
                            failure.Code,
                            "The session is restricted."
                        ),
                    _ => Error.Unauthorized(
                        failure.Code,
                        "The session is missing, expired or revoked."
                    ),
                },
                failure.Status
            );
        }
        if (http.User.Identities.Any(identity => identity.IsAuthenticated))
        {
            return Deny(options, Unavailable(), StatusCodes.Status403Forbidden);
        }
        return Deny(
            options,
            Error.Unauthorized(
                "Authentication.Unauthorized",
                "A Tasselli session is required."
            ),
            StatusCodes.Status401Unauthorized
        );
    }

    private async Task<ActionResolved> ResolveAsync(
        ActionResolutionContext resolution,
        ActionRequest request,
        CancellationToken cancellationToken
    )
    {
        ActionState? state = await Metadata.Enforced.Resolve!(
            resolution,
            request,
            cancellationToken
        );
        if (state is null)
        {
            // The product's answer to an unknown id, before any challenge and
            // without a row.
            return new(new NoStoreStatus(StatusCodes.Status404NotFound));
        }
        if (!ValidState(Metadata.Enforced, request, state))
        {
            LogInvalidState(
                Logger(resolution.Http.RequestServices),
                Metadata.Action
            );
            return new(
                new NoStoreStatus(StatusCodes.Status500InternalServerError)
            );
        }
        if (
            TenantAccess.Marked(resolution.Http) is { } marked
            && state.TenantId is { } tenant
            && tenant != marked.TenantId
        )
        {
            // The endpoint runs in one tenant: a resource of another one is
            // an id it does not know.
            return new(new NoStoreStatus(StatusCodes.Status404NotFound));
        }
        return new(null)
        {
            State = state,
            Phrase = Phrase(Metadata.Enforced, state),
            Digest = StateDigest(Metadata.Enforced, request, state),
        };
    }

    private async Task<object?> RunAsync(
        EndpointFilterInvocationContext context,
        EndpointFilterDelegate next,
        ActionRun run,
        ActionResolutionContext resolution,
        string ticket,
        string confirmationId,
        string stateDigest
    )
    {
        HttpContext http = run.Http;
        var confirmed = new ActionConfirmationFeature
        {
            Action = Metadata.Action,
            ConfirmationId = confirmationId,
            OperationKey = run.OperationKey,
            Policy = Metadata.Enforced,
            Arguments = resolution.Arguments,
            User = resolution.User,
            Request = run.Request,
            Ticket = ticket,
            Session = run.Feature.Identity.Session,
            RequestDigest = run.RequestDigest,
            StateDigest = stateDigest,
        };
        http.Features.Set<IActionConfirmationFeature>(confirmed);
        http.Features.Set<ITasselliActionTicketFeature>(
            new ActionTicketFeature(http, confirmed)
        );
        if (run.Requirement is { } requirement)
        {
            http.Features.Set<IAssuranceVerifiedFeature>(
                new VerifiedAssurance(requirement)
            );
        }
        TenantAccess.Checked(http);
        object? result;
        try
        {
            result = await next(context);
        }
        catch (Exception error)
            when ((
                    error
                        is ActionAlreadyCompletedException
                            or ActionConfirmationException
                    || confirmed.Failure is not null && IsDatabaseFailure(error)
                ) && !http.Response.HasStarted
            )
        {
            // The handler's transaction is disposed by now.
            return await RefusedAsync(run, resolution, error);
        }
        finally
        {
            // Only for this endpoint: an error handler re-executes the
            // pipeline on the same features.
            http.Features.Set<IActionConfirmationFeature>(null);
            http.Features.Set<ITasselliActionTicketFeature>(null);
            http.Features.Set<IAssuranceVerifiedFeature>(null);
        }
        if (confirmed.Failure is { } failure && !http.Response.HasStarted)
        {
            // The handler caught the refusal; the answer is still the
            // refusal, never an effect claimed without a consume.
            return await RefusedAsync(run, resolution, failure);
        }
        if (confirmed.ConsumedAt is null && !Failed(result))
        {
            IServiceProvider services = http.RequestServices;
            LogUnconsumed(Logger(services), Metadata.Action);
            Signal(
                http,
                SecurityRules.ActionUnconsumed,
                SecuritySeverity.High,
                run.Feature.Identity.Session.Authentication.Subject,
                Metadata.Action
            );
            ActionTelemetry.Consumed(Metadata.Action, "unconsumed");
            if (
                services.GetService<IHostEnvironment>()?.IsDevelopment() == true
            )
            {
                throw new InvalidOperationException(
                    $"The handler of action {Metadata.Action} returned without calling ConsumeTasselliActionTicketAsync."
                );
            }
        }
        return result;
    }

    private async Task<object?> RefusedAsync(
        ActionRun run,
        ActionResolutionContext resolution,
        Exception error
    )
    {
        if (IsDatabaseFailure(error))
        {
            return StoreUnavailable(run.Options);
        }
        if (error is ActionAlreadyCompletedException completed)
        {
            return Deny(
                run.Options,
                new ActionAlreadyCompletedError(
                    completed.ConfirmationId,
                    completed.ConsumedAt
                ),
                StatusCodes.Status409Conflict
            );
        }
        ActionResolved resolved = await ResolveAsync(
            resolution,
            run.Request,
            run.Http.RequestAborted
        );
        return resolved.Answer
            ?? await ChallengeAsync(
                run,
                resolved,
                Reason(((ActionConfirmationException)error).Reason)
            );
    }

    private async Task<IResult> ChallengeAsync(
        ActionRun run,
        ActionResolved resolved,
        string reason
    )
    {
        try
        {
            return await IssueAsync(run, resolved, reason);
        }
        // Not the database of a source that made the tenant unavailable.
        catch (Exception error)
            when (error is not TenantAccessException && IsDatabaseFailure(error)
            )
        {
            return StoreUnavailable(run.Options);
        }
    }

    private async Task<IResult> IssueAsync(
        ActionRun run,
        ActionResolved resolved,
        string reason
    )
    {
        HttpContext http = run.Http;
        IServiceProvider services = http.RequestServices;
        CancellationToken cancellationToken = http.RequestAborted;
        SessionState session = run.Feature.Identity.Session;
        SessionAuthentication login = session.Authentication;
        ActionState state = resolved.State!;
        // The StepUp point, before any factor is looked up or row written: a
        // Deny or an unreadable policy creates nothing and spends no window,
        // and a factor or an age the rule asks joins the challenge's
        // assurance. A ticket that can be used never comes here: on an endpoint
        // of RequireTasselliTenant the filter evaluated it already.
        (ActionRun raised, IResult? refused) = await ApplyAccessAsync(
            run,
            state
        );
        if (refused is not null)
        {
            return refused;
        }
        run = raised;
        ImmutableArray<string> methods = [];
        if (run.Requirement is { } requirement)
        {
            AuthenticationPolicyEvaluator evaluator =
                services.GetRequiredService<AuthenticationPolicyEvaluator>();
            // A device key counts on the client that owns it, an approval on
            // a browser.
            string? clientId = TasselliAssurance.NativeClientId(
                run.Feature.Client
            );
            AuthenticationFactorState factors = await evaluator.FactorsAsync(
                login.Subject,
                cancellationToken,
                clientId: clientId
            );
            methods = Methods(
                requirement.Level,
                run.Host!.Methods,
                factors,
                clientId,
                await evaluator.HoldsApprovalAsync(
                    login.Subject,
                    clientId,
                    cancellationToken
                )
            );
            // A level above Primary needs an enrolled factor; none is
            // answered before any row is written.
            if (
                requirement.Level != AuthenticationAssurance.Primary
                && !methods.Any(method =>
                    method
                        is "passkey"
                            or "totp"
                            or "deviceKey"
                            or "deviceKeyApproval"
                )
            )
            {
                return Deny(
                    run.Options,
                    await evaluator.FactorElsewhereAsync(
                        login.Subject,
                        clientId,
                        cancellationToken
                    )
                        ? new MfaSetupRequiredError(true)
                        : Error.Forbidden(
                            "Authentication.MfaSetupRequired",
                            "A second factor must be set up."
                        ),
                    StatusCodes.Status403Forbidden
                );
            }
        }
        TimeProvider clock = services.GetService<TimeProvider>()
            ?? TimeProvider.System;
        ActionIssueOutcome issued = await run.Store.IssueAsync(
            new ActionChallengeRequest(
                login.Subject,
                session.Id,
                session.ContextId,
                Metadata.Action,
                run.RequestDigest,
                resolved.Digest!
            )
            {
                TenantId = TenantOf(http, state),
                Phrase = resolved.Phrase,
                PhraseCaseSensitive = Metadata.Enforced.PhraseCaseSensitive,
                Assurance = run.Requirement,
                AllowElevation = run.AllowElevation,
                SecurityVersion = login.SecurityVersion,
            },
            clock.GetUtcNow(),
            cancellationToken
        );
        if (issued.Status != ActionIssueStatus.Issued)
        {
            if (
                issued.Status == ActionIssueStatus.WindowExceeded
                && services
                    .GetRequiredService<ActionConfirmationState>()
                    .TryClaimSignal(
                        SecurityRules.ActionChallengeLimit,
                        AuthenticationRules.SubjectKey(login.Subject),
                        Metadata.Action,
                        clock.GetUtcNow()
                    )
            )
            {
                Signal(
                    http,
                    SecurityRules.ActionChallengeLimit,
                    SecuritySeverity.Low,
                    login.Subject,
                    Metadata.Action
                );
            }
            ActionTelemetry.Challenged(Metadata.Action, "limited");
            return Deny(
                run.Options,
                Limit(issued.RetryAfter),
                StatusCodes.Status429TooManyRequests
            );
        }
        ActionTelemetry.Challenged(Metadata.Action, reason);
        return Deny(
            run.Options,
            new ActionConfirmationRequiredError(
                issued.ChallengeId!,
                Metadata.Action,
                reason,
                new ActionConfirmationResource(
                    run.Request.Targets[0].Kind,
                    state.Targets[0].DisplayName
                ),
                run.Request.Targets.Length,
                resolved.Phrase is { } phrase
                    ? new ActionConfirmationPhrase(
                        phrase,
                        Metadata.Enforced.PhraseCaseSensitive
                    )
                    : null,
                run.Requirement is { } shown
                    ? new ActionConfirmationAssurance(
                        Name(shown.Level),
                        (int)Math.Ceiling(shown.MaximumAge.TotalSeconds)
                    )
                    : null,
                methods,
                issued.AttemptsLeft,
                issued.ExpiresAt!.Value
            ),
            StatusCodes.Status403Forbidden
        );
    }

    // The access decision of the challenge's StepUp point folded into the
    // run's requirement; the refusal when it is a Deny, the policy cannot be
    // read or the row of a factor outcome cannot be written. Written through the host's denial writer with explicit
    // statuses, as the assurance wrapper writes them. For a verified ticket a
    // factor outcome counts as met and changes nothing.
    private static async Task<(
        ActionRun Run,
        IResult? Refusal
    )> ApplyAccessAsync(ActionRun run, ActionState state, bool ticket = false)
    {
        HttpContext http = run.Http;
        StepUpAccess.Evaluated? evaluated;
        try
        {
            evaluated = await ActionConfirmationAccess.EvaluateAsync(
                http,
                run.Feature,
                TenantOf(http, state),
                false,
                ticket
            );
        }
        catch (StrongAuthenticationException error)
            when (error.Code == "Authentication.AccessDenied")
        {
            return (
                run,
                Deny(
                    run.Options,
                    Error.Forbidden(
                        "Authentication.AccessDenied",
                        "The request is not allowed."
                    ),
                    StatusCodes.Status403Forbidden
                )
            );
        }
        catch (StrongAuthenticationException error)
            when (error.Code == AccessPolicyUnavailableError.DefaultCode)
        {
            return (
                run,
                Deny(
                    run.Options,
                    new AccessPolicyUnavailableError(),
                    StatusCodes.Status503ServiceUnavailable
                )
            );
        }
        if (evaluated is null || ticket)
        {
            return (run, null);
        }
        (AssuranceRequirement? requirement, bool allowElevation) =
            ActionConfirmationAccess.Fold(
                run.Requirement,
                run.AllowElevation,
                evaluated.Decision
            );
        if (requirement is null || requirement == run.Requirement)
        {
            return (run, null);
        }
        AuthenticationPolicy? host = run.Host;
        if (host is null)
        {
            // The action asked for nothing, so the host policy was not read;
            // the raised requirement is held to it as any other is.
            try
            {
                host = await http
                    .RequestServices.GetRequiredService<IStrongAuthenticationAuthority>()
                    .AuthorizeAsync(
                        TasselliAssurance.SessionActor(run.Feature, http),
                        run.Feature.Identity.Session.Authentication.Subject,
                        AuthenticationOperation.StepUp,
                        http.RequestAborted
                    );
            }
            catch (StrongAuthenticationException error)
                when (error.Code == "Authentication.AccessDenied")
            {
                return (
                    run,
                    Deny(
                        run.Options,
                        Error.Forbidden(
                            "Authentication.AccessDenied",
                            "The request is not allowed."
                        ),
                        StatusCodes.Status403Forbidden
                    )
                );
            }
            (requirement, allowElevation) = AssuranceFold.Effective(
                [(requirement, allowElevation)],
                host
            );
        }
        return (
            run with
            {
                Requirement = requirement,
                AllowElevation = allowElevation,
                Host = host,
            },
            null
        );
    }

    // The tenant whose StepUp rules hold the action, here and when the
    // challenge is verified: the one RequireTasselliTenant runs the endpoint
    // in, else the one Resolve admitted.
    private static string? TenantOf(HttpContext http, ActionState state) =>
        TenantAccess.Marked(http)?.TenantId ?? state.TenantId;

    // The request digest from the validated session: the filter and the
    // consume both read it here.
    private static string RequestDigest(
        SessionState session,
        string action,
        ActionRequest request,
        string? operationKey
    ) =>
        ActionDigests.Request(
            session.Authentication.Subject.Authority,
            AuthenticationRules.UserId(session.Authentication.Subject.UserId),
            session.Id.ToString("D"),
            session.ContextId,
            action,
            request.Targets,
            request.Payload,
            operationKey
        );

    private static string StateDigest(
        ActionConfirmationPolicy policy,
        ActionRequest request,
        ActionState state
    ) => ActionDigests.State(request.Targets, state, Phrase(policy, state));

    // The effective phrase: the display name of the (first) target, the
    // product's own text, or none.
    private static string? Phrase(
        ActionConfirmationPolicy policy,
        ActionState state
    ) =>
        policy.Phrase switch
        {
            ActionPhrase.DisplayName => state.Targets[0].DisplayName,
            ActionPhrase.Custom => state.Phrase,
            _ => null,
        };

    private static bool ValidState(
        ActionConfirmationPolicy policy,
        ActionRequest request,
        ActionState state
    ) =>
        ActionRules.IsValid(state, request.Targets.Length)
        && (policy.Phrase != ActionPhrase.Custom || state.Phrase is not null);

    // The authentication recorded at verification, against the requirement
    // the endpoint folds now: a stricter level or a shorter age than at
    // verification makes the ticket stale too.
    private static bool Stale(
        ActionTicketLookup lookup,
        AssuranceRequirement? requirement,
        DateTimeOffset now
    )
    {
        if (requirement is null)
        {
            return lookup.Assurance is { } recorded
                && (
                    lookup.AuthenticatedAt is not { } instant
                    || now - instant > recorded.MaximumAge
                );
        }
        if (
            lookup.Assurance is not { } verified
            || !AuthenticationRules.Meets(verified.Level, requirement.Level)
            || lookup.AuthenticatedAt is not { } at
        )
        {
            return true;
        }
        TimeSpan age =
            verified.MaximumAge < requirement.MaximumAge
                ? verified.MaximumAge
                : requirement.MaximumAge;
        return now - at > age;
    }

    // The step-up methods of the host policy that meet level with what the
    // account has enrolled, in the order of the state's stepUp.methods.
    private static ImmutableArray<string> Methods(
        AuthenticationAssurance level,
        StrongAuthenticationMethods allowed,
        AuthenticationFactorState factors,
        string? clientId,
        bool approval
    )
    {
        ImmutableArray<string>.Builder methods =
            ImmutableArray.CreateBuilder<string>();
        if (
            allowed.HasFlag(StrongAuthenticationMethods.Passkey)
            && factors.PasskeyCount > 0
        )
        {
            methods.Add("passkey");
        }
        // Never at PhishingResistant, and only on the client that owns a key.
        if (
            allowed.HasFlag(StrongAuthenticationMethods.DeviceKey)
            && factors.HasDeviceKeyFor(clientId)
            && level != AuthenticationAssurance.PhishingResistant
        )
        {
            methods.Add("deviceKey");
        }
        // Only where MultiFactor is asked: an approval is never offered in
        // place of a Primary reauthentication.
        if (
            allowed.HasFlag(StrongAuthenticationMethods.DeviceKeyApproval)
            && approval
            && level == AuthenticationAssurance.MultiFactor
        )
        {
            methods.Add("deviceKeyApproval");
        }
        if (
            allowed.HasFlag(StrongAuthenticationMethods.Totp)
            && factors.HasTotp
            && level != AuthenticationAssurance.PhishingResistant
        )
        {
            methods.Add("totp");
        }
        if (
            allowed.HasFlag(StrongAuthenticationMethods.Primary)
            && level == AuthenticationAssurance.Primary
        )
        {
            methods.Add("primary");
        }
        return methods.ToImmutable();
    }

    // The Kit pattern: 16 to 128 of [A-Za-z0-9_-].
    private static bool ValidOperationKey(string value) =>
        value.Length is >= 16 and <= 128
        && value.All(item =>
            char.IsAsciiLetterOrDigit(item) || item is '_' or '-'
        );

    // A result that reports a failure through its status, unwrapped as
    // Results<T1, T2> needs.
    private static bool Failed(object? result)
    {
        while (result is INestedHttpResult nested)
        {
            result = nested.Result;
        }
        return result is IStatusCodeHttpResult { StatusCode: >= 400 };
    }

    private static string Reason(ActionConfirmationReason reason) =>
        reason switch
        {
            ActionConfirmationReason.Changed => "changed",
            ActionConfirmationReason.Stale => "stale",
            _ => "expired",
        };

    private static Error InvalidInput(string description) =>
        Error.Failure("Authentication.InvalidInput", description);

    private static string Name<TEnum>(TEnum value)
        where TEnum : struct, Enum =>
        JsonNamingPolicy.CamelCase.ConvertName(value.ToString());

    private static ILogger Logger(IServiceProvider services) =>
        services.GetRequiredService<ILoggerFactory>().CreateLogger(LoggerName);

    [LoggerMessage(
        Level = LogLevel.Error,
        Message = "Action {Action} was requested without UseTasselliActionConfirmation in the pipeline; call it after UseRouting."
    )]
    private static partial void LogPipelineMissing(
        ILogger logger,
        string action
    );

    [LoggerMessage(
        Level = LogLevel.Error,
        Message = "Describe of action {Action} returned an invalid request."
    )]
    private static partial void LogInvalidRequest(
        ILogger logger,
        string action
    );

    [LoggerMessage(
        Level = LogLevel.Error,
        Message = "Resolve of action {Action} returned an invalid state: one entry per target, valid values and, for a custom phrase, the phrase."
    )]
    private static partial void LogInvalidState(ILogger logger, string action);

    [LoggerMessage(
        Level = LogLevel.Error,
        Message = "The handler of action {Action} returned without consuming its ticket."
    )]
    private static partial void LogUnconsumed(ILogger logger, string action);

    private sealed record ActionResolved(IResult? Answer)
    {
        public ActionState? State { get; init; }
        public string? Phrase { get; init; }
        public string? Digest { get; init; }
    }

    private sealed record ActionRun(
        HttpContext Http,
        TasselliActionConfirmationOptions Options,
        IActionConfirmationStore Store,
        SessionHttpIdentityFeature Feature,
        ActionRequest Request,
        string RequestDigest,
        string? OperationKey,
        AssuranceRequirement? Requirement,
        bool AllowElevation,
        AuthenticationPolicy? Host
    );

    private sealed class VerifiedAssurance(AssuranceRequirement requirement)
        : IAssuranceVerifiedFeature
    {
        public AssuranceRequirement Requirement { get; } = requirement;
    }
}

// A denial written with no-store, and Retry-After for a limit, through the
// host's writer or the ResultEnvelope.
internal sealed class ActionDenial(
    Error error,
    int status,
    Func<HttpContext, Error, int, Task>? write
) : IResult, IStatusCodeHttpResult
{
    public int? StatusCode => status;

    public Task ExecuteAsync(HttpContext httpContext)
    {
        ArgumentNullException.ThrowIfNull(httpContext);
        httpContext.Response.Headers.CacheControl = "no-store";
        if (
            error is RetryAfterError retry
            && status == StatusCodes.Status429TooManyRequests
        )
        {
            httpContext.Response.Headers.RetryAfter =
                retry.RetryAfterSeconds.ToString(CultureInfo.InvariantCulture);
        }
        return write is not null
            ? write(httpContext, error, status)
            : TasselliDenials.WriteAsync(httpContext, error, status);
    }
}

// An empty answer with a status and no-store: the 404 of Resolve null and
// the 500 of an invalid product record.
internal sealed class NoStoreStatus(int status) : IResult, IStatusCodeHttpResult
{
    public int? StatusCode => status;

    public Task ExecuteAsync(HttpContext httpContext)
    {
        ArgumentNullException.ThrowIfNull(httpContext);
        httpContext.Response.StatusCode = status;
        httpContext.Response.Headers.CacheControl = "no-store";
        return Task.CompletedTask;
    }
}

// The Authentication packages have no logging dependency for these; operators
// read the confirmations through the Tasselli.Authentication meter.
internal static class ActionTelemetry
{
    private static readonly Meter Telemetry = new("Tasselli.Authentication");

    private static readonly Counter<long> Challenges =
        Telemetry.CreateCounter<long>(
            "tasselli.action.challenges",
            description: "Action confirmation challenges answered, by action and reason (required, expired, changed, stale, limited)."
        );

    private static readonly Counter<long> Verifications =
        Telemetry.CreateCounter<long>(
            "tasselli.action.verifications",
            description: "Action confirmation verifications, by action and outcome."
        );

    private static readonly Counter<long> Consumptions =
        Telemetry.CreateCounter<long>(
            "tasselli.action.consumptions",
            description: "Action ticket consumes, by action and status (consumed, completed, changed, expired, stale, unconsumed)."
        );

    internal static void Challenged(string action, string reason) =>
        Challenges.Add(
            1,
            new KeyValuePair<string, object?>("action", action),
            new KeyValuePair<string, object?>("reason", reason)
        );

    internal static void Verified(string action, string outcome) =>
        Verifications.Add(
            1,
            new KeyValuePair<string, object?>("action", action),
            new KeyValuePair<string, object?>("outcome", outcome)
        );

    internal static void Consumed(string action, string status) =>
        Consumptions.Add(
            1,
            new KeyValuePair<string, object?>("action", action),
            new KeyValuePair<string, object?>("status", status)
        );
}
