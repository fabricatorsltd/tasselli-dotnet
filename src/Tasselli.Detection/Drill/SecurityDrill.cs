using System.Collections.Immutable;
using System.Diagnostics;
using System.Net;
using Fabricators.Application.Security.Credentials;
using Fabricators.Application.Security.Detection;
using Fabricators.Application.Security.Passwords;
using Fabricators.Application.Security.StrongAuthentication;
using Fabricators.Authentication;
using Fabricators.Detection.Decoys;
using Fabricators.Detection.Signals;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Fabricators.Detection.Drill;

// The security drill (design 9). A run refuses outside the environment gate,
// then fires every drillable rule of phase 1 with the drill's own decoys
// (placement "drill", Drill = true), waits until the alert of each rule is
// Delivered to every sink the router chose, reports one step per rule and
// deletes every signal, marker and delivery of the run, also when a step
// failed or the run was cancelled.
//
// The decoy, session and password steps call the public services in this
// process under a run scope, with a TEST-NET-2 partition: the route prefixes
// and client transports of those paths are the host's, so only the honeypot
// step needs HTTP. It sends the honeypot threshold of token-carrying
// requests through the client; the drill request filter gives them a
// TEST-NET-2 source address and the run scope.
//
// Order: every step except the cap step fires first and is verified, then the
// cap step floods the run's own cap, so the other steps never compete for it.
// A run waits at most DrillOptions.DeliveryTimeout for deliveries.
internal sealed class SecurityDrill(
    IServiceProvider services,
    IOptions<DrillOptions> options,
    DrillGateState gate,
    DrillNetwork network,
    TimeProvider clock,
    ILogger<SecurityDrill> logger
) : ISecurityDrill, IDisposable
{
    internal const string FloodRule = "drill.flood";
    internal const int MaximumFloodSignals = 1_000;
    internal static readonly TimeSpan Poll = TimeSpan.FromMilliseconds(100);
    internal static readonly TimeSpan CleanupBudget = TimeSpan.FromSeconds(30);

    // Frozen pre-rename value: stored and in-flight data use it.
    private const string StaffActorKey = "foundation.drill";

    private readonly SemaphoreSlim _one = new(1, 1);

    private const string StepPrefix = "drill: ";

    public async Task<DrillReport> RunAsync(
        DrillRequest request,
        HttpClient client,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(client);
        if (!gate.IsOpen)
        {
            throw DrillGate.Refused();
        }
        if (request.RunId == Guid.Empty)
        {
            throw new ArgumentException(
                "A drill run needs an id.",
                nameof(request)
            );
        }
        IDrillStore store = services.GetService<IDrillStore>()
            ?? throw new InvalidOperationException(
                "The drill needs AddFoundationSecurityAlerts."
            );
        ISecuritySignalWriter signals =
            services.GetService<ISecuritySignalWriter>()
            ?? throw new InvalidOperationException(
                "The drill needs AddFoundationSecurityAlerts."
            );
        DetectionOptions detection = services
            .GetRequiredService<IOptions<DetectionOptions>>()
            .Value;
        await _one.WaitAsync(cancellationToken);
        try
        {
            // Rechecked inside the lock: the gate is read on every use.
            if (!gate.IsOpen)
            {
                throw DrillGate.Refused();
            }
            var run = new Run(
                request,
                client,
                store,
                signals,
                detection,
                services.GetService<SecuritySignalWriter>()
            );
            using IDisposable scope = DrillRunScope.Begin(request.RunId);
            try
            {
                await ExecuteAsync(run, cancellationToken);
            }
            finally
            {
                await CleanupAsync(run);
            }
            return new DrillReport(
                request.RunId,
                run.Steps.All(step => step.Status != DrillStepStatus.Failed),
                [.. run.Steps.Select(step => step.Result())]
            );
        }
        finally
        {
            _one.Release();
        }
    }

    public void Dispose() => _one.Dispose();

    public override string ToString() => "[security drill]";

    private async Task ExecuteAsync(Run run, CancellationToken ct)
    {
        DrillOptions drill = options.Value;
        try
        {
            await run.Store.DeleteStaleAsync(
                clock.GetUtcNow() - DrillJanitor.MaximumAge,
                ct
            );
        }
        catch (Exception exception) when (!ct.IsCancellationRequested)
        {
            logger.LogWarning(
                "The drill could not purge old drill rows ({Failure}).",
                exception.GetType().Name
            );
        }
        await using AsyncServiceScope scope = services
            .GetRequiredService<IServiceScopeFactory>()
            .CreateAsyncScope();
        var context = new Context(
            run,
            scope.ServiceProvider,
            network.PartitionFor(run.Request.RunId),
            network.AddressFor(run.Request.RunId)
        );
        DrillDecoySet? decoys = null;
        string? decoyProblem = null;
        if (services.GetService<DecoyProvisioner>() is { } provisioner)
        {
            try
            {
                decoys = await provisioner.EnsureDrillDecoysAsync(ct);
            }
            catch (Exception exception) when (!ct.IsCancellationRequested)
            {
                decoyProblem =
                    "the drill decoys could not be made: "
                    + Describe(exception);
            }
        }
        else
        {
            decoyProblem = "decoys are not registered on this host";
        }
        context.Set = decoys;

        await Fire(
            run,
            SecurityRules.DecoyLoginAttempt,
            decoyProblem,
            () => LoginAsync(context, correct: false, ct),
            ct
        );
        await Fire(
            run,
            SecurityRules.DecoyLoginVerified,
            decoyProblem,
            () => LoginAsync(context, correct: true, ct),
            ct
        );
        await Fire(
            run,
            SecurityRules.DecoyEmailLinkRequest,
            decoyProblem,
            () => EmailLinkAsync(context, ct),
            ct
        );
        await Fire(
            run,
            SecurityRules.DecoyResetRequest,
            decoyProblem,
            () => ResetAsync(context, ct),
            ct
        );
        string? staff = run.Request.IncludeStaffSteps
            ? decoyProblem
            : "staff steps were not requested";
        await Fire(
            run,
            SecurityRules.DecoyStaffReset,
            staff,
            () => StaffResetAsync(context, ct),
            ct
        );
        await Fire(
            run,
            SecurityRules.DecoyStaffImpersonation,
            staff,
            () => ImpersonationAsync(context, ct),
            ct
        );
        await Fire(
            run,
            SecurityRules.DecoyCredentialPresented,
            decoyProblem,
            () => CredentialsAsync(context, ct),
            ct
        );
        await Fire(
            run,
            SecurityRules.DecoySessionRefused,
            decoyProblem,
            () => SessionRefusedAsync(context, ct),
            ct
        );
        await Fire(
            run,
            SecurityRules.DecoySessionProbe,
            decoyProblem,
            () => SessionProbeAsync(context, ct),
            ct
        );
        await Fire(
            run,
            SecurityRules.DecoyCollision,
            null,
            () => CollisionAsync(context),
            ct
        );
        await Fire(
            run,
            SecurityRules.HoneypotHits,
            null,
            () => HoneypotAsync(context, ct),
            ct
        );

        await VerifyAsync(run, drill.DeliveryTimeout, ct);

        StepState cap = run.Add(SecurityRules.AlertsSuppressed);
        await Fire(cap, null, () => CapAsync(context, ct), ct);
        await VerifyAsync(run, drill.DeliveryTimeout, ct);
        // Let the flood's own deliveries finish, so no sink is left
        // mid-send when the rows go; a failed one does not fail the run.
        await WaitTerminalAsync(run, drill.DeliveryTimeout, ct);
    }

    // Fires one step; a step with a reason to skip is Skipped, a thrown
    // failure is Failed with a class name or code, never a message.
    private Task Fire(
        Run run,
        string rule,
        string? skip,
        Func<Task<string?>> action,
        CancellationToken ct
    ) => Fire(run.Add(rule), skip, action, ct);

    private async Task Fire(
        StepState step,
        string? skip,
        Func<Task<string?>> action,
        CancellationToken ct
    )
    {
        if (skip is not null)
        {
            step.Status = DrillStepStatus.Skipped;
            step.Reason = skip;
            return;
        }
        try
        {
            if (await action() is { } reason)
            {
                step.Status = DrillStepStatus.Skipped;
                step.Reason = reason;
                return;
            }
            step.Fired = true;
        }
        catch (Exception exception) when (!ct.IsCancellationRequested)
        {
            step.Status = DrillStepStatus.Failed;
            step.Reason = "the step failed: " + Describe(exception);
        }
    }

    // A service the host did not wire completely fails its factory with an
    // InvalidOperationException; for the drill that is "not registered".
    private static T? Optional<T>(IServiceProvider provider)
        where T : class
    {
        try
        {
            return provider.GetService<T>();
        }
        catch (InvalidOperationException)
        {
            return null;
        }
    }

    private static InvalidOperationException Step(string message) =>
        new(StepPrefix + message);

    // A code or a type name: exception messages can hold values.
    private static string Describe(Exception exception) =>
        exception switch
        {
            StrongAuthenticationException known => known.Code,
            InvalidOperationException { Message: { } message }
                when message.StartsWith(StepPrefix, StringComparison.Ordinal) =>
                message[StepPrefix.Length..],
            InvalidOperationException { Message: { } message }
                when message.StartsWith(
                    "Detection.",
                    StringComparison.Ordinal
                ) => message.Split(':')[0],
            _ => exception.GetType().Name,
        };

    private async Task<string?> LoginAsync(
        Context c,
        bool correct,
        CancellationToken ct
    )
    {
        if (
            Optional<PasswordCredentialService>(c.Services) is not { } passwords
        )
        {
            return "password login is not registered";
        }
        string password = correct
            ? c.Set!.Password
            : "drill-wrong-" + Guid.NewGuid().ToString("N");
        PasswordLoginResult result = await passwords.VerifyLoginAsync(
            new(c.Set!.Account.Login!, password, c.Client)
            {
                NetworkPartition = c.Partition,
            },
            ct
        );
        return result.Status == PasswordLoginStatus.Failed
            ? null
            : throw Step(
                "the decoy login was not refused (" + result.Status + ")"
            );
    }

    private async Task<string?> EmailLinkAsync(Context c, CancellationToken ct)
    {
        if (Optional<EmailLinkLoginService>(c.Services) is not { } links)
        {
            return "email link login is not registered";
        }
        try
        {
            await links.RequestAsync(
                c.Set!.Account.Login!,
                c.Client,
                c.Partition,
                ct
            );
            return null;
        }
        catch (StrongAuthenticationException error)
            when (error.Code == "Authentication.MethodUnavailable")
        {
            return "email link login is not enabled on this host";
        }
    }

    private async Task<string?> ResetAsync(Context c, CancellationToken ct)
    {
        if (Optional<PasswordResetService>(c.Services) is not { } resets)
        {
            return "password reset is not registered";
        }
        try
        {
            await resets.RequestAsync(
                c.Set!.Account.Login!,
                c.Partition,
                null,
                ct
            );
            return null;
        }
        catch (StrongAuthenticationException error)
            when (error.Code == "Authentication.MethodUnavailable")
        {
            return "password reset is not enabled on this host";
        }
    }

    private async Task<string?> StaffResetAsync(Context c, CancellationToken ct)
    {
        if (Optional<PasswordResetService>(c.Services) is not { } resets)
        {
            return "password reset is not registered";
        }
        try
        {
            await resets.IssueForSubjectAsync(
                c.Subject,
                StaffActorKey,
                false,
                null,
                ct
            );
            return null;
        }
        catch (StrongAuthenticationException error)
            when (error.Code == "Authentication.MethodUnavailable")
        {
            return "password reset is not enabled on this host";
        }
    }

    private async Task<string?> ImpersonationAsync(
        Context c,
        CancellationToken ct
    )
    {
        if (Optional<IDrillStaffSessionSource>(c.Services) is not { } source)
        {
            return "no IDrillStaffSessionSource is registered";
        }
        if (Optional<InteractiveSessionService>(c.Services) is not { } sessions)
        {
            return "interactive sessions are not registered";
        }
        (SessionIdentity actor, ImpersonationGrant grant, _) =
            await source.GetAsync(ct);
        try
        {
            await sessions.StartImpersonationAsync(
                actor,
                c.Subject,
                "drill",
                InteractiveSessionService.NewRequestId(),
                c.Client,
                grant,
                ct
            );
        }
        catch (StrongAuthenticationException)
        {
            // The answer a refused target gets.
            return null;
        }
        throw Step("the impersonation of a decoy was not refused");
    }

    private async Task<string?> CredentialsAsync(
        Context c,
        CancellationToken ct
    )
    {
        if (Optional<CredentialService>(c.Services) is not { } credentials)
        {
            return "credentials are not registered";
        }
        try
        {
            await credentials.AuthenticateAsync(
                c.Set!.Bearer.PlantedSecret!,
                "drill",
                c.Address,
                ct
            );
            throw Step("the planted bearer credential was accepted");
        }
        catch (CredentialException) { }
        try
        {
            await credentials.ExchangeAsync(
                c.Set!.Exchange.CredentialSelector!,
                c.Set!.Exchange.PlantedSecret!,
                "drill",
                ["drill"],
                c.Address,
                ct
            );
            throw Step("the planted exchange credential was accepted");
        }
        catch (CredentialException) { }
        return null;
    }

    private async Task<string?> SessionRefusedAsync(
        Context c,
        CancellationToken ct
    )
    {
        if (
            Optional<InteractiveSessionService>(c.Services) is not { } sessions
            || Optional<StrongAuthenticationService>(c.Services)
                is not { } strong
            || Optional<AuthenticationActorScope>(c.Services) is not { } actors
        )
        {
            return "interactive sessions or strong authentication are not registered";
        }
        // The test-only exemption: a proof for the decoy that no login path
        // would give it, minted for this run's own client binding.
        AuthenticationTicket proof = await actors.RunAsAsync(
            new AuthenticationActor(
                c.Subject,
                c.Client.Binding,
                clock.GetUtcNow(),
                AuthenticationAssurance.Primary,
                null
            ),
            () => strong.CompletePrimaryLoginAsync(ct)
        );
        try
        {
            await sessions.LoginWithInformationAsync(
                c.Subject,
                proof.Token,
                InteractiveSessionService.NewRequestId(),
                c.Client,
                null,
                ct
            );
        }
        catch (StrongAuthenticationException error)
            when (error.Code == "Authentication.InvalidSession")
        {
            return null;
        }
        throw Step("the session of a decoy was not refused");
    }

    private async Task<string?> SessionProbeAsync(
        Context c,
        CancellationToken ct
    )
    {
        if (Optional<InteractiveSessionService>(c.Services) is not { } sessions)
        {
            return "interactive sessions are not registered";
        }
        try
        {
            await sessions.LoginWithInformationAsync(
                c.Subject,
                AuthenticationRules.Token(),
                InteractiveSessionService.NewRequestId(),
                c.Client,
                null,
                ct
            );
        }
        catch (StrongAuthenticationException)
        {
            return null;
        }
        throw Step("a garbage proof for a decoy was accepted");
    }

    private Task<string?> CollisionAsync(Context c)
    {
        bool queued = c.Run.Signals.TryWrite(
            new SecuritySignal(
                Guid.NewGuid(),
                SecurityRules.DecoyCollision,
                SecuritySeverity.High,
                clock.GetUtcNow()
            )
            {
                PlacementKey = DecoyProvisioner.DrillPlacement,
                DecoyEntryId = c.Set?.Account.Id,
                Detail = "drill",
                Drill = true,
                DrillRunId = c.Run.Request.RunId,
            }
        );
        return queued
            ? Task.FromResult<string?>(null)
            : throw Step("the signal queue is full");
    }

    private async Task<string?> HoneypotAsync(Context c, CancellationToken ct)
    {
        DrillHoneypotProbe? probe = services.GetService<DrillHoneypotProbe>();
        if (probe?.Current is not { } info)
        {
            return "honeypot routes are not enabled on this host";
        }
        if (!info.Trusted)
        {
            return "TrustedClientAddress is false, so a drill source address has no partition and hits reach only the global aggregate";
        }
        if (c.Run.Client.BaseAddress is null)
        {
            throw Step("the drill client has no base address");
        }
        byte[] key = [.. options.Value.Key];
        try
        {
            for (int hit = 0; hit < info.Threshold; hit++)
            {
                using var message = new HttpRequestMessage(
                    HttpMethod.Get,
                    new Uri(c.Run.Client.BaseAddress, info.SamplePath)
                );
                message.Headers.TryAddWithoutValidation(
                    "Authorization",
                    DrillTokenFormat.Create(
                        key,
                        "GET",
                        info.SamplePath,
                        [],
                        c.Run.Request.RunId,
                        clock.GetUtcNow()
                    )
                );
                // The host answers as it does for any unknown path.
                using HttpResponseMessage _ = await c.Run.Client.SendAsync(
                    message,
                    HttpCompletionOption.ResponseHeadersRead,
                    ct
                );
            }
        }
        finally
        {
            Array.Clear(key);
        }
        return null;
    }

    // Exceeds the run's own cap with a drill-only rule, each signal from its
    // own source so none folds into another: what the earlier steps already
    // took is counted, so the flood is as small as it can be.
    private async Task<string?> CapAsync(Context c, CancellationToken ct)
    {
        ImmutableArray<DrillDelivery> rows =
            await c.Run.Store.ListDeliveriesAsync(c.Run.Request.RunId, ct);
        int taken = rows.Where(row => !row.Update)
            .Select(row => row.AlertId)
            .Distinct()
            .Count();
        int cap = c.Run.Detection.MaxDrillAlertsPerRun;
        int needed = Math.Max(1, cap - taken + 1);
        if (needed > MaximumFloodSignals)
        {
            return "MaxDrillAlertsPerRun is too large for the cap step";
        }
        for (int index = 0; index < needed; index++)
        {
            if (
                !c.Run.Signals.TryWrite(
                    new SecuritySignal(
                        Guid.NewGuid(),
                        FloodRule,
                        SecuritySeverity.Low,
                        clock.GetUtcNow()
                    )
                    {
                        SourcePartition = "drill-flood-" + index,
                        Detail = "drill",
                        Drill = true,
                        DrillRunId = c.Run.Request.RunId,
                    }
                )
            )
            {
                throw Step("the signal queue is full");
            }
        }
        return null;
    }

    // Waits until every fired step has its alert Delivered to every sink,
    // or a delivery failed, or the budget ran out. The expected rule of the
    // cap step is the drill's own cap summary, which stands for
    // fab.alerts.suppressed.
    private async Task VerifyAsync(
        Run run,
        TimeSpan timeout,
        CancellationToken ct
    )
    {
        if (!run.Steps.Any(step => step.Awaiting))
        {
            return;
        }
        await SettleAsync(run, ct);
        long start = Stopwatch.GetTimestamp();
        while (true)
        {
            ImmutableArray<DrillDelivery> rows =
                await run.Store.ListDeliveriesAsync(run.Request.RunId, ct);
            foreach (StepState step in run.Steps.Where(step => step.Awaiting))
            {
                DrillDelivery[] mine =
                [
                    .. rows.Where(row =>
                        !row.Update && row.Rule == step.Expected
                    ),
                ];
                if (mine.Any(row => row.State == AlertDeliveryState.Failed))
                {
                    step.Status = DrillStepStatus.Failed;
                    step.Reason = "a sink refused the alert for good";
                }
                else if (
                    mine.Length > 0
                    && mine.All(row =>
                        row.State == AlertDeliveryState.Delivered
                    )
                )
                {
                    step.Status = DrillStepStatus.Passed;
                }
            }
            if (!run.Steps.Any(step => step.Awaiting))
            {
                return;
            }
            if (Stopwatch.GetElapsedTime(start) >= timeout)
            {
                foreach (
                    StepState step in run.Steps.Where(step => step.Awaiting)
                )
                {
                    step.Status = DrillStepStatus.Failed;
                    step.Reason = rows.Any(row => row.Rule == step.Expected)
                        ? "the alert was not delivered to every sink in time"
                        : "no alert was created for the rule";
                }
                return;
            }
            await Task.Delay(Poll, ct);
        }
    }

    private async Task WaitTerminalAsync(
        Run run,
        TimeSpan timeout,
        CancellationToken ct
    )
    {
        await SettleAsync(run, ct);
        long start = Stopwatch.GetTimestamp();
        while (Stopwatch.GetElapsedTime(start) < timeout)
        {
            ImmutableArray<DrillDelivery> rows =
                await run.Store.ListDeliveriesAsync(run.Request.RunId, ct);
            if (
                rows.All(row =>
                    row.State
                        is AlertDeliveryState.Delivered
                            or AlertDeliveryState.Failed
                )
            )
            {
                return;
            }
            await Task.Delay(Poll, ct);
        }
    }

    // Waits until the signals the run queued have left the queue and one
    // flush interval has passed, so their rows exist before they are read.
    private static async Task SettleAsync(Run run, CancellationToken ct)
    {
        long start = Stopwatch.GetTimestamp();
        while (
            run.Writer is { Pending: > 0 }
            && Stopwatch.GetElapsedTime(start) < TimeSpan.FromSeconds(30)
        )
        {
            await Task.Delay(Poll, ct);
        }
        await Task.Delay(run.Detection.FlushInterval + Poll, ct);
    }

    // Deletes the run's rows after the queue drained and again after one more
    // flush interval, which catches a batch that was in flight; never
    // cancelled, so a failed or cancelled run still cleans up.
    private async Task CleanupAsync(Run run)
    {
        using var budget = new CancellationTokenSource(CleanupBudget);
        try
        {
            await SettleAsync(run, budget.Token);
            await run.Store.DeleteRunAsync(run.Request.RunId, budget.Token);
            await Task.Delay(run.Detection.FlushInterval + Poll, budget.Token);
            await run.Store.DeleteRunAsync(run.Request.RunId, budget.Token);
        }
        catch (Exception exception)
        {
            logger.LogWarning(
                "The drill could not delete the rows of a run ({Failure}); the janitor removes them within the hour.",
                exception.GetType().Name
            );
        }
    }

    private sealed class Run(
        DrillRequest request,
        HttpClient client,
        IDrillStore store,
        ISecuritySignalWriter signals,
        DetectionOptions detection,
        SecuritySignalWriter? writer
    )
    {
        public DrillRequest Request { get; } = request;
        public HttpClient Client { get; } = client;
        public IDrillStore Store { get; } = store;
        public ISecuritySignalWriter Signals { get; } = signals;
        public DetectionOptions Detection { get; } = detection;
        public SecuritySignalWriter? Writer { get; } = writer;
        public List<StepState> Steps { get; } = [];

        public StepState Add(string rule)
        {
            var step = new StepState(rule);
            Steps.Add(step);
            return step;
        }
    }

    private sealed class StepState(string rule)
    {
        public string Rule { get; } = rule;
        public DrillStepStatus? Status { get; set; }
        public string? Reason { get; set; }
        public bool Fired { get; set; }

        // The rule of the alert to wait for: the cap step waits for the
        // drill's own cap summary.
        public string Expected =>
            Rule == SecurityRules.AlertsSuppressed
                ? SecurityRules.DrillCap
                : Rule;

        public bool Awaiting => Fired && Status is null;

        public DrillStepResult Result() =>
            new(
                Rule,
                Status ?? DrillStepStatus.Failed,
                Status is null ? "the step did not complete" : Reason
            );
    }

    private sealed class Context(
        Run run,
        IServiceProvider services,
        string partition,
        IPAddress address
    )
    {
        public Run Run { get; } = run;
        public IServiceProvider Services { get; } = services;
        public string Partition { get; } = partition;
        public IPAddress Address { get; } = address;
        public DrillDecoySet? Set { get; set; }

        public AuthenticationSubject Subject =>
            new(
                Services
                    .GetRequiredService<IOptions<StrongAuthenticationOptions>>()
                    .Value.Authority,
                Set!.Account.UserId!
            );

        public SessionClient Client { get; } =
            new(SessionProfile.Native, "drill", AuthenticationRules.Token());
    }
}
