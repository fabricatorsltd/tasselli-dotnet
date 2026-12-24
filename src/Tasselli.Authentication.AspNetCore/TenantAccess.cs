using System.Globalization;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Scoping;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Kernel.AspNetCore;
using Tasselli.Kernel.Common;

namespace Tasselli.Authentication.AspNetCore;

// Admits the person of a request to a tenant and runs work inside it (RFC
// 0017, Requests): the one path of UseTasselliTenant and of
// RunInTasselliTenantAsync.
internal static class TenantAccess
{
    /// <summary>How long a source of the host may take to answer.</summary>
    internal static readonly TimeSpan HostLimit = TimeSpan.FromSeconds(5);

    private static readonly object MarkedKey = new();

    /// <summary>The admission of the marked endpoint that is running; null on any other endpoint.</summary>
    internal static TenantAdmitted? Marked(HttpContext http) =>
        http.Items.TryGetValue(MarkedKey, out object? value)
            ? value as TenantAdmitted
            : null;

    /// <summary>Whether the marked endpoint of the request runs in its tenant, as the session that was admitted to it.</summary>
    internal static bool IsAdmitted(HttpContext http) =>
        Marked(http) is { } admitted && IsUser(http, admitted.SessionId);

    /// <summary>Runs a marked endpoint in the tenant selected on the session. entered is called inside the tenant, before next.</summary>
    internal static Task RunMarkedAsync(
        HttpContext http,
        SessionHttpIdentityFeature feature,
        string tenantId,
        RequestDelegate next,
        Action entered
    )
    {
        var admission = new TenantAdmitter(http, feature, tenantId, null);
        bool redeemsItself = RedeemsItself(http);
        return RunAsync(http, admission, redeemsItself, async (admitted, _) =>
        {
            entered();
            http.Items[MarkedKey] = admitted;
            // The endpoint's own check is the last part of the admission.
            admission.LimitReads(redeemsItself);
            try
            {
                await next(http);
            }
            finally
            {
                // Only for this endpoint: an error handler re-executes
                // the pipeline on the same items.
                http.Items.Remove(MarkedKey);
                admission.LimitReads(false);
            }
        });
    }

    /// <summary>The own check of the endpoint is over: what its handler reads is no part of the admission.</summary>
    internal static void Checked(HttpContext http)
    {
        if (Marked(http) is not null)
        {
            http
                .RequestServices.GetRequiredService<AuthenticationPolicyEvaluator>()
                .PrincipalRead = null;
        }
    }

    /// <summary>Runs work in a tenant the handler named.</summary>
    internal static async Task RunChosenAsync(
        HttpContext http,
        string tenantId,
        Func<CancellationToken, Task> work
    )
    {
        if (TenantEndpoints.Missing(http.RequestServices) is { } missing)
        {
            throw new InvalidOperationException(
                "RunInTasselliTenantAsync needs " + missing + "."
            );
        }
        // Closes the tenant with the request, also for a call the handler did
        // not await.
        var end = TenantRequestEnd.Of(http);
        await RunAsync(
            http,
            new TenantAdmitter(http, Session(http), tenantId, end),
            false,
            (_, cancellationToken) =>
                end.HoldAsync(() => work(cancellationToken))
        );
    }

    // The session the request was authenticated with. One the policy of the
    // endpoint did not evaluate is not it: a cookie that travels beside an API
    // key never lends the key its tenant.
    internal static SessionHttpIdentityFeature Session(HttpContext http)
    {
        if (http.Features.Get<SessionHttpIdentityFeature>() is { } feature)
        {
            return IsUser(http, feature.Identity.Session.Id)
                ? feature
                : throw TasselliAssurance.SessionRequired();
        }
        // A session the scheme refused for this request, such as one from an
        // address the access policy denies, is refused and not signed out.
        string? refused =
            !IsAuthenticated(http)
            && http.Features.Get<ITasselliAuthenticationFailureFeature>()
                is { Scheme: InteractiveSessionDefaults.Scheme } failure
                ? failure.Code
                : null;
        throw refused switch
        {
            "Authentication.AccessDenied" =>
                AuthenticationPolicyEvaluator.Denied(),
            AccessPolicyUnavailableError.DefaultCode =>
                AccessGateExtensions.Unavailable(),
            "Authentication.SessionRestricted" =>
                new StrongAuthenticationException(refused)
                {
                    MappedError = Error.Forbidden(
                        refused,
                        "The session is restricted."
                    ),
                },
            _ => TasselliAssurance.SessionRequired(),
        };
    }

    private static bool IsAuthenticated(HttpContext http) =>
        http.User.Identities.Any(identity => identity.IsAuthenticated);

    // Whether the user of the request is the session, or nobody else is.
    private static bool IsUser(HttpContext http, Guid sessionId) =>
        !IsAuthenticated(http)
        || http.User.HasClaim(
            InteractiveSessionDefaults.SessionIdClaim,
            sessionId.ToString("N")
        );

    // The slot covers the admission and the work. Inside the admitted tenant
    // a nested call for the same one goes straight in; the tenant of the flow
    // is asked too, or a call beside the running one would pass as nested.
    private static async Task RunAsync(
        HttpContext http,
        TenantAdmitter admission,
        bool redeemsItself,
        Func<TenantAdmitted?, CancellationToken, Task> work
    )
    {
        string tenantId = admission.TenantId;
        IServiceProvider services = http.RequestServices;
        ITenantScope tenants = services.GetRequiredService<ITenantScope>();
        AuthenticationActorScope scope =
            services.GetRequiredService<AuthenticationActorScope>();
        CancellationToken aborted = http.RequestAborted;
        if (!scope.TryTakeTenant())
        {
            if (scope.Tenant != tenantId || tenants.Current != tenantId)
            {
                throw new InvalidOperationException(
                    "The request is already entering a tenant or inside one. Enter its tenants one after the other."
                );
            }
            await tenants.RunAsync(
                tenantId,
                cancellationToken => work(null, cancellationToken),
                aborted
            );
            return;
        }
        try
        {
            // Before anyone is asked and a proof is spent: a tenant the host
            // opened around this call, which nobody admitted the person to.
            TenantFrame.RequireEnterable(tenantId);
            TenantAdmitted admitted = await admission.AdmitAsync(redeemsItself);
            await tenants.RunAsync(
                tenantId,
                async cancellationToken =>
                {
                    scope.Tenant = tenantId;
                    try
                    {
                        await work(admitted, cancellationToken);
                    }
                    finally
                    {
                        scope.Tenant = null;
                    }
                },
                aborted
            );
        }
        finally
        {
            // A source of the host that was left behind may still use the
            // services of the request: nobody else is admitted until it ends.
            if (admission.LeftBehind is { IsCompleted: false } late)
            {
                _ = ReleaseAfterAsync(scope, late);
            }
            else
            {
                scope.ReleaseTenant();
            }
        }
    }

    private static async Task ReleaseAfterAsync(
        AuthenticationActorScope scope,
        Task late
    )
    {
        await late;
        scope.ReleaseTenant();
    }

    // The endpoints whose own check redeems the step-up header or leaves it
    // to the verification of an action.
    private static bool RedeemsItself(HttpContext http) =>
        http.GetEndpoint()?.Metadata is { } metadata
        && (
            metadata.GetMetadata<TasselliAssuranceMetadata>() is not null
            || metadata.GetMetadata<TasselliActionConfirmationMetadata>()
                is not null
        );
}

// The person was admitted to the tenant on this request. Facts and Entry are
// what the admission read and decided, so the check of an endpoint that
// redeems the step-up header itself repeats neither. Entry is null without
// AddTasselliAccess, and where the admission evaluated the StepUp rules too.
internal sealed record TenantAdmitted(
    string TenantId,
    Guid SessionId,
    AuthenticationTenantFacts Facts,
    StepUpAccess.Evaluated? Entry
);

// One admission: membership, then the rules of the tenant. end is set for a
// call the handler may not await, which must not go on with a context that
// serves another request.
internal sealed class TenantAdmitter(
    HttpContext http,
    SessionHttpIdentityFeature feature,
    string tenantId,
    TenantRequestEnd? end
)
{
    private readonly TimeProvider _time =
        http.RequestServices.GetService<TimeProvider>() ?? TimeProvider.System;
    private readonly AuthenticationPolicyEvaluator _evaluator =
        http.RequestServices.GetRequiredService<AuthenticationPolicyEvaluator>();

    internal string TenantId { get; } = tenantId;

    /// <summary>Ends with a call into the host that did not answer in time and still ran, and never fails.</summary>
    internal Task? LeftBehind { get; private set; }

    /// <summary>Whether the principal facts the evaluator reads again, as AdmissionReads.Always does for a StepUp rule that matched and for the staff of an impersonated session, are asked as the first ones were.</summary>
    internal void LimitReads(bool limited) =>
        _evaluator.PrincipalRead = limited
            ? (source, subject) =>
                AskAsync(
                    cancellationToken =>
                        source.GetPrincipalAsync(
                            subject,
                            _evaluator.ApplicationId,
                            cancellationToken
                        ),
                    refuses: false
                )
            : null;

    internal async Task<TenantAdmitted> AdmitAsync(bool redeemsItself)
    {
        IServiceProvider services = http.RequestServices;
        SessionState session = feature.Identity.Session;
        // Nobody is a member of a tenant that cannot exist.
        if (!TenantIds.IsValid(TenantId))
        {
            throw AuthenticationPolicyEvaluator.Denied();
        }
        ISessionClaimsSource claims =
            services.GetRequiredService<ISessionClaimsSource>();
        if (
            !await AskAsync(
                cancellationToken =>
                    claims.CanSelectContextAsync(
                        session.Authentication.Subject,
                        session.ApplicationId,
                        TenantId,
                        session.Actor?.Subject,
                        cancellationToken
                    ),
                refuses: false
            )
        )
        {
            throw AuthenticationPolicyEvaluator.Denied();
        }
        end?.ThrowIfEnded();
        AuthenticationTenantFacts facts = await AskAsync(
            cancellationToken =>
                _evaluator.RequireTenantFactsAsync(
                    feature.Identity,
                    TenantId,
                    cancellationToken
                ),
            refuses: true
        );
        end?.ThrowIfEnded();
        // Bounded read by read: a proof is never left behind half redeemed.
        LimitReads(true);
        try
        {
            if (redeemsItself)
            {
                return new(
                    TenantId,
                    session.Id,
                    facts,
                    await StepUpAccess.RequireTenantEntryAsync(
                        http,
                        feature,
                        TenantId,
                        facts
                    )
                );
            }
            await StepUpAccess.RequireTenantAsync(
                http,
                feature,
                TenantId,
                facts
            );
            return new(TenantId, session.Id, facts, null);
        }
        catch (StrongAuthenticationException error)
            when (error.Code == "Authentication.AccessDenied"
                && error.ClientError is null
            )
        {
            // A host authority that denies the actor, as the assurance
            // wrapper answers it.
            throw AuthenticationPolicyEvaluator.Denied();
        }
        finally
        {
            LimitReads(false);
        }
    }

    // A source of the host that throws or does not answer makes the tenant
    // unavailable; it never lets the request through. refuses: the call may
    // answer with a refusal of its own.
    private async Task<T> AskAsync<T>(
        Func<CancellationToken, Task<T>> ask,
        bool refuses
    )
    {
        CancellationToken aborted = http.RequestAborted;
        var givenUp = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        Task<T> asked = CallAsync(ask, givenUp.Task, aborted);
        try
        {
            return await asked.WaitAsync(
                TenantAccess.HostLimit,
                _time,
                aborted
            );
        }
        catch (OperationCanceledException)
            when (aborted.IsCancellationRequested)
        {
            throw;
        }
        catch (StrongAuthenticationException error)
            when (refuses && error.ClientError is not null)
        {
            throw;
        }
#pragma warning disable CA1031 // A source that cannot answer refuses the request; it never lets it through.
        catch (Exception error)
#pragma warning restore CA1031
        {
            throw new TenantUnavailableException(error);
        }
        finally
        {
            if (!asked.IsCompleted)
            {
                LeftBehind = EndAsync(asked);
                givenUp.SetResult();
            }
        }
    }

    // Goes on after the request gave up waiting, until the source ends: a
    // callback of the host on the cancellation can throw or hang too.
    private static async Task<T> CallAsync<T>(
        Func<CancellationToken, Task<T>> ask,
        Task givenUp,
        CancellationToken aborted
    )
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(
            aborted
        );
        // Task.Run, so that the limit also holds for a source that blocks
        // before its first await.
        Task<T> answer = Task.Run(
            () => ask(limit.Token),
            CancellationToken.None
        );
        if (await Task.WhenAny(answer, givenUp) == givenUp)
        {
            await limit
                .CancelAsync()
                .ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        }
        return await answer;
    }

    private static async Task EndAsync(Task asked) =>
        await asked.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
}

// Closes the tenants a handler entered when the request ends, whether or not
// the handler awaited the work.
internal sealed class TenantRequestEnd
{
    private readonly Lock _gate = new();
    private readonly List<TenantFrame> _open = [];
    private bool _ended;

    // One for all the calls of a request, which may run in parallel: the
    // response keeps its callbacks without a lock and can lose one of two that
    // are registered at the same time.
    internal static TenantRequestEnd Of(HttpContext http)
    {
        AuthenticationActorScope scope =
            http.RequestServices.GetRequiredService<AuthenticationActorScope>();
        lock (scope)
        {
            if (scope.TenantEnd is not TenantRequestEnd end)
            {
                end = new();
                http.Response.OnCompleted(CloseAsync, end);
                scope.TenantEnd = end;
            }
            return end;
        }
    }

    // Runs work in the tenant of this flow, which ends with the request too.
    // There is no frame with an ITenantScope of the host's own.
    internal async Task HoldAsync(Func<Task> work)
    {
        TenantFrame? frame = TenantFrame.Current;
        lock (_gate)
        {
            ThrowIfEnded();
            if (frame is not null)
            {
                _open.Add(frame);
            }
        }
        try
        {
            await work();
        }
        finally
        {
            if (frame is not null)
            {
                lock (_gate)
                {
                    _open.Remove(frame);
                }
            }
        }
    }

    internal void ThrowIfEnded()
    {
        lock (_gate)
        {
            if (!_ended)
            {
                return;
            }
        }
        throw new InvalidOperationException(
            "The request ended before its tenant was entered. Await RunInTasselliTenantAsync."
        );
    }

    private static Task CloseAsync(object state)
    {
        var end = (TenantRequestEnd)state;
        lock (end._gate)
        {
            end._ended = true;
            end._open.ForEach(frame => frame.Close());
        }
        return Task.CompletedTask;
    }
}

// Runs the marked endpoints in their tenant and writes their refusals.
internal sealed partial class TenantMiddleware(
    RequestDelegate next,
    ILogger<TenantMiddleware> logger
)
{
    internal async Task InvokeAsync(HttpContext http)
    {
        if (
            http.GetEndpoint()?.Metadata.GetMetadata<TenantMark>() is null
            // A second UseTasselliTenant on the way.
            || TenantAccess.Marked(http) is not null
        )
        {
            await next(http);
            return;
        }
        bool entered = false;
        Error refusal;
        try
        {
            SessionHttpIdentityFeature feature = TenantAccess.Session(http);
            if (feature.Identity.Session.ContextId is { } tenantId)
            {
                await TenantAccess.RunMarkedAsync(
                    http,
                    feature,
                    tenantId,
                    next,
                    () => entered = true
                );
                return;
            }
            refusal = Error.Conflict(
                "Tenancy.TenantRequired",
                "Select a tenant for the session first."
            );
        }
        // What the handler throws of the authentication is its own answer.
        catch (StrongAuthenticationException error)
            when (!entered && error.ClientError is not null)
        {
            refusal = error.ClientError;
        }
        // Also from inside: a tenant can become unavailable in the handler.
        catch (TenantAccessException error)
            when (error.ClientError is not null && !http.Response.HasStarted)
        {
            if (error is TenantUnavailableException)
            {
                LogUnavailable(
                    logger,
                    (error.InnerException ?? error).GetType().Name
                );
            }
            refusal = error.ClientError;
            if (entered)
            {
                http.Response.Clear();
            }
        }
        int status = ErrorHttpStatus.Resolve(refusal);
        if (
            refusal is RetryAfterError retry
            && status
                is StatusCodes.Status429TooManyRequests
                    or StatusCodes.Status503ServiceUnavailable
        )
        {
            http.Response.Headers.RetryAfter = retry.RetryAfterSeconds.ToString(
                CultureInfo.InvariantCulture
            );
        }
        await TasselliDenials.WriteAsync(http, refusal, status);
    }

    [LoggerMessage(
        Level = LogLevel.Error,
        Message = "The tenant of a request is unavailable ({ErrorType}); the request is refused with 503."
    )]
    private static partial void LogUnavailable(
        ILogger logger,
        string errorType
    );
}
