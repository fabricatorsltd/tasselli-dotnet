using System.Collections.Immutable;
using System.Data.Common;
using System.Security.Cryptography;
using System.Text;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Query;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Application.Auditing;
using Tasselli.Application.Security.Secrets;
using Tasselli.Kernel.Net;
using Tasselli.Kernel.Webhooks;
using Tasselli.Tenancy;

namespace Tasselli.Webhooks.EntityFrameworkCore;

// What the worker of every database shares.
internal sealed class WebhookRuntime(
    IOptions<WebhookOptions> options,
    IOptions<WebhookStoreOptions> store,
    WebhookTypeRegistry registry,
    ISecretProtector secrets,
    IBinarySecretProtector payloads,
    IServiceProvider services,
    WebhookPorts ports,
    WebhookSignals signals,
    TimeProvider clock,
    ILogger<WebhookDispatcher> logger
)
{
    // The sends of the whole node, every database together, stay within
    // DatabaseParallelism times Parallelism: the bound the passes had when
    // each waited for its sends.
    private readonly int _nodeSlots =
        store.Value.DatabaseParallelism * options.Value.Parallelism;
    private readonly Lock _gate = new();
    private readonly Queue<(short Index, Action Wake)> _waiting = new();
    private readonly HashSet<short> _waitingIndexes = [];
    private int _nodeSending;

    public WebhookOptions Options { get; } = options.Value;

    public WebhookStoreOptions Store { get; } = store.Value;

    public WebhookTypeRegistry Registry { get; } = registry;

    public ISecretProtector Secrets { get; } = secrets;

    public IBinarySecretProtector Payloads { get; } = payloads;

    // Built with the runtime, so a client that cannot be built fails the
    // start; null in a process that does not dispatch.
    public WebhookSender? Sender { get; } =
        store.Value.Dispatch
            ? services.GetRequiredService<WebhookSender>()
            : null;

    // Follows the sender, so a later change of the options object never
    // starts a dispatcher without one.
    public bool Dispatch => Sender is not null;

    // The dispatcher's stop: what fails after it may fail because of it.
    public CancellationToken Stopping { get; set; }

    public WebhookPorts Ports { get; } = ports;

    public WebhookSignals Signals { get; } = signals;

    public TimeProvider Clock { get; } = clock;

    public ILogger Logger { get; } = logger;

    // Takes up to wanted node slots and returns how many it took. A database
    // that gets fewer is woken when a slot frees, so it is passed again then
    // rather than at its idle interval. The wakes keep no order: an entry can
    // be stale, a wake can find the slot already taken, and another pass can
    // take it first.
    public int TakeSlots(int wanted, short index, Action? wake)
    {
        int taken = TryTake(wanted);
        if (taken >= wanted || wake is null)
        {
            return taken;
        }
        lock (_gate)
        {
            if (_waitingIndexes.Add(index))
            {
                _waiting.Enqueue((index, wake));
            }
        }
        // A slot that freed before the database was registered woke no one.
        return taken + TryTake(wanted - taken);
    }

    public void ReturnSlots(int count)
    {
        Interlocked.Add(ref _nodeSending, -count);
        for (int freed = 0; freed < count; freed++)
        {
            Action wake;
            lock (_gate)
            {
                if (!_waiting.TryDequeue(out (short Index, Action Wake) next))
                {
                    return;
                }
                _waitingIndexes.Remove(next.Index);
                wake = next.Wake;
            }
            wake();
        }
    }

    private int TryTake(int wanted)
    {
        while (true)
        {
            int sending = Volatile.Read(ref _nodeSending);
            int take = Math.Min(wanted, _nodeSlots - sending);
            if (take <= 0)
            {
                return 0;
            }
            if (
                Interlocked.CompareExchange(
                    ref _nodeSending,
                    sending + take,
                    sending
                ) == sending
            )
            {
                return take;
            }
        }
    }
}

// The work on one tenant database: fan-out, the claim of due deliveries with
// per-scope fairness, the send and its marks, and the maintenance. Every state
// change is a conditional statement keyed by the row (and the lease token), so
// dispatchers on several nodes can share a database. Delivery is at least
// once: a lease that expires while a POST runs lets another node send again.
internal sealed partial class WebhookWorker(
    WebhookRuntime runtime,
    ITenantDatabaseRouter router,
    TenantDatabase database
)
{
    internal const int FanOutBatch = 200;

    // The messages one plan orders, and how long it is used: a scope that is
    // not in it waits no longer than that.
    internal const int FanOutPlan = 10 * FanOutBatch;
    internal static readonly TimeSpan FanOutPlanAge = TimeSpan.FromSeconds(5);
    internal const int RetentionPage = 1000;
    internal const int MarkAttempts = 3;
    internal const int FailuresBeforeDisable = 10;
    internal static readonly TimeSpan FanOutLease = TimeSpan.FromMinutes(2);
    internal static readonly TimeSpan GoneSpan = TimeSpan.FromHours(1);
    private static readonly TimeSpan LeaseMargin = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan ObserverBudget = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan GateBudget = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan GateWaitCap = TimeSpan.FromMinutes(10);
    private static readonly TimeSpan CollapseBudget = TimeSpan.FromSeconds(2);

    private readonly HashSet<Task> _sends = [];

    // The scopes whose delivery check fails: the wait each is at and its end.
    private readonly Dictionary<string, (long Wait, long Until)> _gateWaits =
    [];

    // The last scope a claim read; the next one starts after it.
    private volatile string _served = "";
    private int _sending;

    // The order of the waiting messages when they are more than a page. Only
    // the fan-out uses it, one pass at a time.
    private readonly Queue<Candidate> _plan = [];
    private long _planUntil;

    // The budget of one mark. Tests shorten it.
    internal TimeSpan MarkTimeout { get; set; } = TimeSpan.FromSeconds(30);

    private WebhookOptions Settings => runtime.Options;

    private TimeSpan Lease => Settings.Timeout + LeaseMargin;

    // ---- Fan-out -------------------------------------------------------

    // Claims up to one page of messages and gives each its deliveries. A
    // message is claimed with one conditional update, as the notification mail
    // fan-out does, so two dispatchers never fan the same message out.
    public async Task<int> FanOutAsync(CancellationToken cancellationToken)
    {
        long now = Now();
        Candidate[] candidates;
        ILookup<string, Subscriber> subscribers;
        await using (DbContext context = await OpenAsync(cancellationToken))
        {
            candidates = await CandidatesAsync(context, now, cancellationToken);
            // Read once for the page, after its messages, so a subscription
            // committed before one of them is seen. One created earlier but
            // committed after this read is missed; recovery can add it.
            string[] scopes =
            [
                .. candidates.Select(item => item.Scope).Distinct(),
            ];
            subscribers =
                scopes.Length == 0
                    ? Array.Empty<Subscriber>().ToLookup(item => item.Scope)
                    : (
                        await context
                            .Set<WebhookSubscriptionRecord>()
                            .AsNoTracking()
                            .Where(row =>
                                scopes.Contains(row.Scope)
                                && row.State == WebhookSubscriptionState.Enabled
                            )
                            .Select(row => new Subscriber(
                                row.Id,
                                row.Scope,
                                row.AllTypes,
                                row.Types,
                                row.CreatedUtcTicks
                            ))
                            .ToArrayAsync(cancellationToken)
                    ).ToLookup(item => item.Scope);
        }
        int fanned = 0;
        foreach (Candidate candidate in candidates)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var token = Guid.NewGuid();
            try
            {
                if (
                    await ClaimMessageAsync(
                        candidate.Id,
                        token,
                        cancellationToken
                    )
                    && await FanOutOneAsync(
                        candidate,
                        subscribers[candidate.Scope],
                        token,
                        cancellationToken
                    )
                )
                {
                    fanned++;
                }
            }
            catch (Exception error)
                when (!cancellationToken.IsCancellationRequested)
            {
                // One message never stops the pass: it keeps its lease and is
                // taken again when the lease expires. The log names the
                // message only.
                runtime.Logger.LogError(
                    "Webhook message {MessageId} on database {Index} failed to fan out with {ErrorType}.",
                    candidate.Id,
                    database.Index,
                    error.GetType().Name
                );
            }
        }
        return fanned;
    }

    // One bounded batch, awaited: claims what the free slots allow, sends it
    // and waits for those sends. The dispatcher calls StartAsync instead.
    public async Task<int> DispatchOnceAsync(
        CancellationToken cancellationToken
    )
    {
        int claimed = await StartAsync(null, cancellationToken);
        await DrainAsync();
        return claimed;
    }

    // Claims at most as many due deliveries as Parallelism has free slots on
    // this node and database, and the node as a whole has free slots, starts
    // their sends and returns at once, so a slow endpoint holds its own slot
    // and never the next claim. A send that ends with at least half of
    // Parallelism free calls ended, which passes the database again, and so
    // does a node slot that frees while the database waits for one. Returns
    // the number claimed.
    internal async Task<int> StartAsync(
        Action? ended,
        CancellationToken cancellationToken
    )
    {
        int wanted = Settings.Parallelism - Volatile.Read(ref _sending);
        if (wanted <= 0)
        {
            return 0;
        }
        int free = runtime.TakeSlots(wanted, database.Index, ended);
        if (free <= 0)
        {
            return 0;
        }
        WebhookDeliveryRecord[] rows;
        try
        {
            rows = await ClaimAsync(cancellationToken, free);
        }
        catch
        {
            runtime.ReturnSlots(free);
            throw;
        }
        runtime.ReturnSlots(free - rows.Length);
        foreach (WebhookDeliveryRecord row in rows)
        {
            Interlocked.Increment(ref _sending);
            var send = Task.Run(
                () => SendGuardedAsync(row, ended),
                CancellationToken.None
            );
            lock (_sends)
            {
                if (!send.IsCompleted)
                {
                    _sends.Add(send);
                }
            }
        }
        return rows.Length;
    }

    // Waits for every send this worker started; the dispatcher calls it at
    // shutdown, after the last pass.
    internal async Task DrainAsync()
    {
        Task[] sends;
        lock (_sends)
        {
            sends = [.. _sends];
        }
        await Task.WhenAll(sends);
    }

    // Claims one bounded batch of due deliveries without sending them: at
    // most BatchSize, and at most limit when one is given.
    internal async Task<WebhookDeliveryRecord[]> ClaimAsync(
        CancellationToken cancellationToken,
        int? limit = null
    )
    {
        long now = Now();
        await using DbContext context = await OpenAsync(cancellationToken);
        List<Guid> chosen = await ChooseAsync(
            context,
            now,
            Math.Min(runtime.Store.BatchSize, limit ?? int.MaxValue),
            cancellationToken
        );
        if (chosen.Count == 0)
        {
            return [];
        }
        var token = Guid.NewGuid();
        long until = now + Lease.Ticks;
        DbSet<WebhookDeliveryRecord> set = context.Set<WebhookDeliveryRecord>();
        int won = 0;
        foreach (Guid id in chosen)
        {
            try
            {
                won += await set.Where(row =>
                        row.Id == id
                        && (
                            row.State == WebhookDeliveryState.Pending
                                && row.DueUtcTicks <= now
                            || row.State == WebhookDeliveryState.Leased
                                && row.LeaseExpiresUtcTicks <= now
                        )
                    )
                    .ExecuteUpdateAsync(
                        update =>
                            update
                                .SetProperty(
                                    row => row.State,
                                    WebhookDeliveryState.Leased
                                )
                                .SetProperty(
                                    row => row.LeaseToken,
                                    (Guid?)token
                                )
                                .SetProperty(
                                    row => row.LeaseExpiresUtcTicks,
                                    (long?)until
                                ),
                        cancellationToken
                    );
            }
            catch (Exception error) when (IsStoreFailure(error))
            {
                // A lock conflict or deadlock loses this claim only.
            }
        }
        return won == 0
            ? []
            : await set.AsNoTracking()
                .Where(row =>
                    row.LeaseToken == token
                    && row.State == WebhookDeliveryState.Leased
                )
                .ToArrayAsync(cancellationToken);
    }

    // The due rows whose subscription lets a dispatcher claim them. The queue
    // metrics count with it too.
    internal static IQueryable<WebhookDeliveryRecord> Claimable(
        IQueryable<WebhookDeliveryRecord> due,
        DbContext context,
        long now
    ) =>
        due.Where(row =>
            // A ping also reaches a disabled subscription, but waits out
            // its pause like every other delivery.
            context
                .Set<WebhookSubscriptionRecord>()
                .Any(subscription =>
                    subscription.Id == row.SubscriptionId
                    && (
                        row.Ping
                        || subscription.State
                            == WebhookSubscriptionState.Enabled
                    )
                    && (
                        subscription.PausedUntilUtcTicks == null
                        || subscription.PausedUntilUtcTicks <= now
                    )
                )
        );

    // Sends one claimed row and marks it. Internal for the stale-lease test.
    internal Task ProcessAsync(WebhookDeliveryRecord row) =>
        ProcessAsync(row, []);

    // Keys receives the decoded signing keys, zeroed when the send is over or
    // does not happen. Internal for the test that reads them back.
    internal async Task ProcessAsync(
        WebhookDeliveryRecord row,
        List<byte[]> keys
    )
    {
        if (row.LeaseToken is not { } token)
        {
            return;
        }
        if (Now() >= row.AgeFromUtcTicks + Settings.MaximumAge.Ticks)
        {
            await EndAsync(row, token, WebhookDeliveryEndReason.Expired);
            return;
        }
        Loaded? loaded = await LoadAsync(row);
        if (loaded is null)
        {
            await EndAsync(row, token, WebhookDeliveryEndReason.Disabled);
            return;
        }
        if (!row.Ping && loaded.State != WebhookSubscriptionState.Enabled)
        {
            await EndAsync(row, token, WebhookDeliveryEndReason.Disabled);
            return;
        }
        if (
            loaded.MessageCreated < loaded.UrlChanged
            && row.UrlAcceptedUtcTicks != loaded.UrlChanged
        )
        {
            await EndAsync(row, token, WebhookDeliveryEndReason.UrlChanged);
            return;
        }
        byte[] body;
        try
        {
            body = WebhookProtection.OpenMessage(
                runtime.Payloads,
                Settings,
                database.Index,
                row.MessageId,
                loaded.Scope,
                loaded.Sealed
            );
        }
        catch (CryptographicException error)
            when (WebhookProtection.DoesNotOpen(error))
        {
            runtime.Logger.LogError(
                "Webhook delivery {DeliveryId} of database {Index} did not open.",
                row.Id,
                database.Index
            );
            await EndAsync(row, token, WebhookDeliveryEndReason.Unreadable);
            return;
        }
        Guid[] waiting;
        WebhookSendOutcome outcome;
        try
        {
            // A secret that does not open is skipped; the others still sign.
            foreach (WebhookSecretRecord secret in loaded.Secrets)
            {
                string text;
                try
                {
                    text = runtime.Secrets.Unprotect(
                        WebhookProtection.Secret(
                            Settings.ProtectionAuthority,
                            database.Index,
                            row.SubscriptionId,
                            secret.Id
                        ),
                        secret.Protected
                    );
                }
                catch (CryptographicException error)
                    when (WebhookProtection.DoesNotOpen(error))
                {
                    runtime.Logger.LogError(
                        "Webhook secret {SecretId} of subscription {SubscriptionId} on database {Index} did not open.",
                        secret.Id,
                        row.SubscriptionId,
                        database.Index
                    );
                    continue;
                }
                if (StandardWebhookSigner.TryParseSecret(text, out byte[] key))
                {
                    keys.Add(key);
                }
            }
            if (keys.Count == 0)
            {
                await EndAsync(row, token, WebhookDeliveryEndReason.Unreadable);
                return;
            }
            // Read before the gate and the POST, so the receiver is told after
            // each of these happened. Only a first attempt: a receiver answers
            // 2xx to a webhook-id it knows without acting on it.
            waiting =
                row.Attempts == 0 && runtime.Registry.Collapses(loaded.Type)
                    ? await WaitingAsync(row, loaded.Type)
                    : [];
            if (
                runtime.Ports.Gate is { } gate
                && !await PassesGateAsync(gate, row, token, loaded)
            )
            {
                return;
            }
            // Host shutdown never cancels a delivery that started: the send has
            // its own timeout, and a cancelled delivery would be sent again.
            if (!await RenewAsync(row.Id, token))
            {
                return;
            }
            // The attempt the renewal counted; the marks number and space it.
            row.Attempts++;
            outcome = await runtime.Sender!.SendAsync(
                new WebhookSend(
                    row.Scope,
                    row.SubscriptionId,
                    loaded.Url,
                    row.MessageId,
                    body,
                    keys,
                    loaded.Type == WebhookKeys.ChallengeType
                        ? WebhookChallenge.Read(body)
                        : null
                ),
                CancellationToken.None
            );
        }
        finally
        {
            foreach (byte[] key in keys)
            {
                CryptographicOperations.ZeroMemory(key);
            }
        }
        if (runtime.Logger.IsEnabled(LogLevel.Information))
        {
            runtime.Logger.LogInformation(
                "Webhook delivery {DeliveryId} of subscription {SubscriptionId} on database {Index}, attempt {Attempt}: {Class}.",
                row.Id,
                row.SubscriptionId,
                database.Index,
                row.Attempts,
                outcome.Class
            );
        }
        if (outcome.Refusal == GuardedRefusal.NonPublicAddress)
        {
            runtime.Signals.AddressRefusedFor(row.SubscriptionId);
        }
        bool completed = await CompleteAsync(row, token, outcome, loaded);
        if (
            completed
            && outcome.Class == WebhookAttemptClass.Delivered
            && waiting.Length > 0
        )
        {
            await CollapseAsync(row, loaded.UrlChanged, waiting);
        }
    }

    // A database failure that loses this step only: a driver error, a unique
    // violation, the transient failure the default execution strategy wraps,
    // or the one a retrying strategy gave up on.
    internal static bool IsStoreFailure(Exception error) =>
        error is DbException or DbUpdateException or RetryLimitExceededException
        || error
            is InvalidOperationException
            {
                InnerException: DbException
                    or DbUpdateException
                    or TimeoutException
            };

    private long Now() => runtime.Clock.GetUtcNow().UtcTicks;

    private ValueTask<DbContext> OpenAsync(
        CancellationToken cancellationToken
    ) =>
        router.OpenAsync(
            database,
            TenantDatabaseAccess.Application,
            cancellationToken
        );

    private async Task SendGuardedAsync(
        WebhookDeliveryRecord row,
        Action? ended
    )
    {
        try
        {
            // The pass that started this send can end first, and its frame
            // with it.
            await router.RunAsync(
                database,
                async (_, _) =>
                {
                    await ProcessAsync(row);
                    return true;
                },
                CancellationToken.None
            );
        }
        catch (Exception error)
        {
            // One row never stops the others: it keeps its lease and is
            // taken again when the lease expires. The log names the row
            // only, never its URL, secret or body.
            runtime.Logger.LogError(
                "Webhook delivery {DeliveryId} of subscription {SubscriptionId} on database {Index} failed with {ErrorType}.",
                row.Id,
                row.SubscriptionId,
                database.Index,
                error.GetType().Name
            );
        }
        finally
        {
            int sending = Interlocked.Decrement(ref _sending);
            runtime.ReturnSlots(1);
            lock (_sends)
            {
                _sends.RemoveWhere(task => task.IsCompleted);
            }
            // One pass per freed slot would claim a row or two each time;
            // waiting for half the slots, or for the last send, claims them
            // together.
            if (Settings.Parallelism - sending >= Settings.Parallelism / 2)
            {
                ended?.Invoke();
            }
        }
    }

    private async Task<bool> ClaimMessageAsync(
        string id,
        Guid token,
        CancellationToken cancellationToken
    )
    {
        long now = Now();
        long until = now + FanOutLease.Ticks;
        await using DbContext context = await OpenAsync(cancellationToken);
        int claimed = await context
            .Set<WebhookMessageRecord>()
            .Where(row =>
                row.Id == id
                && (
                    row.State == WebhookMessageState.Pending
                    || row.State == WebhookMessageState.FanningOut
                        && row.LeaseExpiresUtcTicks <= now
                )
            )
            .ExecuteUpdateAsync(
                update =>
                    update
                        .SetProperty(
                            row => row.State,
                            WebhookMessageState.FanningOut
                        )
                        .SetProperty(row => row.LeaseToken, (Guid?)token)
                        .SetProperty(
                            row => row.LeaseExpiresUtcTicks,
                            (long?)until
                        ),
                cancellationToken
            );
        return claimed == 1;
    }

    // The oldest messages. When more wait than a page takes, the scopes share
    // the next pages. That order reads every waiting message, so it is made
    // once for several pages and each page only drops what is no longer waiting.
    private async Task<Candidate[]> CandidatesAsync(
        DbContext context,
        long now,
        CancellationToken cancellationToken
    )
    {
        IQueryable<WebhookMessageRecord> waiting = context
            .Set<WebhookMessageRecord>()
            .AsNoTracking()
            .Where(row =>
                row.State == WebhookMessageState.Pending
                || row.State == WebhookMessageState.FanningOut
                    && row.LeaseExpiresUtcTicks <= now
            );
        if (now >= _planUntil)
        {
            _plan.Clear();
        }
        while (_plan.Count > 0)
        {
            Candidate[] next = NextOfPlan();
            string[] ids = [.. next.Select(row => row.Id)];
            HashSet<string> left =
            [
                .. await waiting
                    .Where(row => ids.Contains(row.Id))
                    .Select(row => row.Id)
                    .ToArrayAsync(cancellationToken),
            ];
            // A page that another node took whole is passed over.
            if (left.Count > 0)
            {
                return [.. next.Where(row => left.Contains(row.Id))];
            }
        }
        Candidate[] oldest = await OldestAsync(
            waiting,
            FanOutBatch,
            cancellationToken
        );
        if (oldest.Length < FanOutBatch)
        {
            return oldest;
        }
        foreach (Candidate row in await PlanAsync(waiting, cancellationToken))
        {
            _plan.Enqueue(row);
        }
        _planUntil = now + FanOutPlanAge.Ticks;
        return NextOfPlan();
    }

    private Candidate[] NextOfPlan()
    {
        var next = new List<Candidate>(FanOutBatch);
        while (
            next.Count < FanOutBatch
            && _plan.TryDequeue(out Candidate? candidate)
        )
        {
            next.Add(candidate);
        }
        return [.. next];
    }

    private static Task<Candidate[]> OldestAsync(
        IQueryable<WebhookMessageRecord> waiting,
        int count,
        CancellationToken cancellationToken
    ) =>
        waiting
            .OrderBy(row => row.CreatedUtcTicks)
            .Take(count)
            .Select(row => new Candidate(
                row.Id,
                row.Scope,
                row.Type,
                row.CreatedUtcTicks
            ))
            .ToArrayAsync(cancellationToken);

    // The scopes with the oldest message first, each with its oldest ones in
    // turn; what they leave free goes to the oldest messages of all.
    private static async Task<IEnumerable<Candidate>> PlanAsync(
        IQueryable<WebhookMessageRecord> waiting,
        CancellationToken cancellationToken
    )
    {
        Candidate[] oldest = await OldestAsync(
            waiting,
            FanOutPlan,
            cancellationToken
        );
        string[] scopes = await waiting
            .GroupBy(row => row.Scope)
            .OrderBy(group => group.Min(row => row.CreatedUtcTicks))
            .Select(group => group.Key)
            .Take(FanOutBatch)
            .ToArrayAsync(cancellationToken);
        if (scopes.Length < 2)
        {
            return oldest;
        }
        int share = (FanOutPlan + scopes.Length - 1) / scopes.Length;
        Candidate[] shared = await waiting
            .Where(row => scopes.Contains(row.Scope))
            .Select(row => row.Scope)
            .Distinct()
            .SelectMany(scope =>
                waiting
                    .Where(row => row.Scope == scope)
                    .OrderBy(row => row.CreatedUtcTicks)
                    .Take(share)
                    .Select(row => new Candidate(
                        row.Id,
                        row.Scope,
                        row.Type,
                        row.CreatedUtcTicks
                    ))
            )
            .ToArrayAsync(cancellationToken);
        return shared
            .GroupBy(row => row.Scope)
            .SelectMany(group =>
                group
                    .OrderBy(row => row.CreatedUtcTicks)
                    .Select((row, turn) => (Row: row, Turn: turn))
            )
            .OrderBy(item => item.Turn)
            .ThenBy(item => item.Row.CreatedUtcTicks)
            .Select(item => item.Row)
            .Concat(oldest)
            .DistinctBy(row => row.Id)
            .Take(FanOutPlan);
    }

    // One transaction: the deliveries, then the mark to FannedOut under the
    // lease token. A mark that changes no row rolls the inserts back. A
    // message with no delivery to add takes the mark alone, which is atomic.
    private async Task<bool> FanOutOneAsync(
        Candidate message,
        IEnumerable<Subscriber> subscribers,
        Guid token,
        CancellationToken cancellationToken
    )
    {
        string id = message.Id;
        await using DbContext context = await OpenAsync(cancellationToken);
        // A failed save rolls the attempt back, so no savepoint is needed.
        context.Database.AutoSavepointsEnabled = false;
        return await WebhookStrategy.RunAsync(context, async () =>
        {
            context.ChangeTracker.Clear();
            var matches = new List<Guid>();
            if (!WebhookKeys.IsReservedType(message.Type))
            {
                bool visible =
                    runtime.Registry.Find(message.Type) is not null
                    && (
                        runtime.Ports.TypeAccess is not { } access
                        || await access.VisibleAsync(
                            message.Scope,
                            message.Type,
                            cancellationToken
                        )
                    );
                if (visible)
                {
                    matches.AddRange(
                        subscribers
                            .Where(row =>
                                row.CreatedUtcTicks <= message.CreatedUtcTicks
                                && (
                                    row.AllTypes
                                    || Lists(row.Types, message.Type)
                                )
                            )
                            .Select(row => row.Id)
                    );
                }
            }
            Guid[] added = [];
            if (matches.Count > 0)
            {
                Guid[] existing = await context
                    .Set<WebhookDeliveryRecord>()
                    .AsNoTracking()
                    .Where(row => row.MessageId == id)
                    .Select(row => row.SubscriptionId)
                    .ToArrayAsync(cancellationToken);
                added = [.. matches.Except(existing)];
            }
            if (added.Length == 0)
            {
                return await MarkFannedOutAsync(
                        context,
                        id,
                        token,
                        cancellationToken
                    ) == 1;
            }
            foreach (Guid subscription in added)
            {
                context
                    .Set<WebhookDeliveryRecord>()
                    .Add(
                        new()
                        {
                            Id = Guid.NewGuid(),
                            MessageId = id,
                            SubscriptionId = subscription,
                            Scope = message.Scope,
                            State = WebhookDeliveryState.Pending,
                            CreatedUtcTicks = Now(),
                            DueUtcTicks = message.CreatedUtcTicks,
                            AgeFromUtcTicks = message.CreatedUtcTicks,
                        }
                    );
            }
            await using IDbContextTransaction transaction =
                await context.Database.BeginTransactionAsync(cancellationToken);
            try
            {
                await context.SaveChangesAsync(cancellationToken);
                int marked = await MarkFannedOutAsync(
                    context,
                    id,
                    token,
                    cancellationToken
                );
                if (marked != 1)
                {
                    await transaction.RollbackAsync(cancellationToken);
                    return false;
                }
                await transaction.CommitAsync(cancellationToken);
                return true;
            }
            catch (Exception error) when (IsStoreFailure(error))
            {
                // Another node fanned the message out after our lease expired.
                await transaction.RollbackAsync(CancellationToken.None);
                return false;
            }
        });
    }

    // Whether the stored list, separated by spaces, holds the type.
    private static bool Lists(ReadOnlySpan<char> types, string type)
    {
        foreach (Range item in types.Split(' '))
        {
            if (types[item].SequenceEqual(type))
            {
                return true;
            }
        }
        return false;
    }

    private static Task<int> MarkFannedOutAsync(
        DbContext context,
        string id,
        Guid token,
        CancellationToken cancellationToken
    ) =>
        context
            .Set<WebhookMessageRecord>()
            .Where(row =>
                row.Id == id
                && row.LeaseToken == token
                && row.State == WebhookMessageState.FanningOut
            )
            .ExecuteUpdateAsync(
                update =>
                    update
                        .SetProperty(
                            row => row.State,
                            WebhookMessageState.FannedOut
                        )
                        .SetProperty(row => row.LeaseToken, (Guid?)null)
                        .SetProperty(
                            row => row.LeaseExpiresUtcTicks,
                            (long?)null
                        ),
                cancellationToken
            );

    // ---- Claim and send --------------------------------------------------

    private static IQueryable<WebhookDeliveryRecord> Claimable(
        DbContext context,
        long now
    ) =>
        Claimable(
            context
                .Set<WebhookDeliveryRecord>()
                .Where(row =>
                    row.State == WebhookDeliveryState.Pending
                        && row.DueUtcTicks <= now
                    || row.State == WebhookDeliveryState.Leased
                        && row.LeaseExpiresUtcTicks <= now
                ),
            context,
            now
        );

    // The claimable rows with the time each has been ready since: its due
    // time or, when later, the end of its subscription's pause. The pause is
    // on the subscription alone, so without it a delivery that waited would
    // count as late, and go before the ones that did not wait.
    private static IQueryable<Ready> ReadyRows(DbContext context, long now) =>
        from row in Claimable(context, now)
        join subscription in context.Set<WebhookSubscriptionRecord>()
            on row.SubscriptionId equals subscription.Id
        select new Ready
        {
            Scope = row.Scope,
            SubscriptionId = row.SubscriptionId,
            Since =
                subscription.PausedUntilUtcTicks > row.DueUtcTicks
                    ? subscription.PausedUntilUtcTicks.Value
                    : row.DueUtcTicks,
            PausedUntil = subscription.PausedUntilUtcTicks ?? 0,
        };

    // The rows in flight on every node, the ones whose check failed included.
    private static IQueryable<WebhookDeliveryRecord> Flying(
        DbContext context,
        long now
    ) =>
        context
            .Set<WebhookDeliveryRecord>()
            .Where(row =>
                row.State == WebhookDeliveryState.Leased
                && row.LeaseExpiresUtcTicks > now
            );

    // The scopes with a row that a claim can take now, by name from the one
    // after the last scope read and around, so every scope gets its turn
    // whatever the age of the others' rows.
    private IQueryable<string> OpenScopes(DbContext context, long now)
    {
        string served = _served;
        return ScopesWithRoom(context, now)
            .OrderBy(scope => scope.CompareTo(served) > 0 ? 0 : 1)
            .ThenBy(scope => scope);
    }

    // A scope or a subscription that is full takes no place of the choice. The
    // full ones are two sets that the database reads once from the live
    // leases, not a count for each due row.
    private IQueryable<string> ScopesWithRoom(DbContext context, long now)
    {
        int perScope = Settings.PerScopeInFlight;
        int perSubscription = Settings.PerSubscriptionInFlight;
        IQueryable<WebhookDeliveryRecord> flying = Flying(context, now);
        IQueryable<string> fullScopes = flying
            .GroupBy(row => row.Scope)
            .Where(group => group.Count() >= perScope)
            .Select(group => group.Key);
        IQueryable<Guid> fullSubscriptions = flying
            .GroupBy(row => row.SubscriptionId)
            .Where(group => group.Count() >= perSubscription)
            .Select(group => group.Key);
        return Claimable(context, now)
            .Where(row =>
                !fullScopes.Contains(row.Scope)
                && !fullSubscriptions.Contains(row.SubscriptionId)
            )
            .Select(row => row.Scope)
            .Distinct();
    }

    // Reads the next scopes with room, then the rows of each: a scope is read
    // for its subscriptions, and each subscription for its earliest rows,
    // within the in-flight caps. The rows are taken round robin across the
    // scopes read, those with the fewest deliveries in flight first, so a slot
    // that frees goes to a scope that waits rather than to the slow one that
    // held it. At most take rows are chosen. With PerGroupInFlight a group of
    // scopes takes the place of one scope.
    private async Task<List<Guid>> ChooseAsync(
        DbContext context,
        long now,
        int take,
        CancellationToken cancellationToken
    )
    {
        Turn[] open = Settings.PerGroupInFlight is { } cap
            ? await OpenTurns(context, now, cap)
                .Take(runtime.Store.BatchSize)
                .ToArrayAsync(cancellationToken)
            :
            [
                .. (
                    await OpenScopes(context, now)
                        .Take(runtime.Store.BatchSize)
                        .ToArrayAsync(cancellationToken)
                ).Select(scope => new Turn { Scope = scope }),
            ];
        if (open.Length == 0)
        {
            return [];
        }
        string[] names = [.. open.Select(turn => turn.Scope)];
        Flight[] flying = Settings.PerGroupInFlight is null
            ? await FlightsAsync(context, now, names, cancellationToken)
            : await GroupFlightsAsync(context, now, names, cancellationToken);
        // The first round takes one row from each scope, so once take scopes
        // have rows the rest cannot be chosen and are not read. The next claim
        // starts after the furthest scope read: one passed over before it has
        // a delivery in flight, since those with none go first and in order.
        (Turn Turn, int InFlight, int Index)[] ordered =
        [
            .. open.Select(
                    (turn, index) =>
                        (
                            Turn: turn,
                            InFlight: flying
                                .Where(row => row.Turn == turn.Scope)
                                .Sum(row => row.Count),
                            Index: index
                        )
                )
                .OrderBy(item => item.InFlight)
                .ThenBy(item => item.Index),
        ];
        int furthest = 0;
        var chosen = new List<Guid>();
        var lines = new List<Line>();
        foreach (
            (Turn Turn, int InFlight, int Index)[] part in ordered.Chunk(take)
        )
        {
            if (chosen.Count >= take)
            {
                break;
            }
            Line[] next = await OpenLinesAsync(
                context,
                now,
                [.. part.Select(item => (item.Turn, item.InFlight))],
                cancellationToken
            );
            for (int place = 0; place < part.Length; place++)
            {
                if (chosen.Count >= take)
                {
                    break;
                }
                furthest = Math.Max(furthest, part[place].Index);
                if (await NextAsync(next[place]) is { } id)
                {
                    chosen.Add(id);
                    lines.Add(next[place]);
                }
            }
        }
        _served = names[furthest];
        while (chosen.Count < take && lines.Count > 0)
        {
            foreach (Line line in lines.ToArray())
            {
                if (chosen.Count >= take)
                {
                    break;
                }
                if (await NextAsync(line) is { } id)
                {
                    chosen.Add(id);
                }
                else
                {
                    lines.Remove(line);
                }
            }
        }
        return chosen;

        // The next row of a turn: the first one of each of its scopes, which
        // are read only when their turn comes, then the others around.
        async Task<Guid?> NextAsync(Line line)
        {
            if (line.Room <= 0)
            {
                return null;
            }
            while (line.Unread.TryDequeue(out string? scope))
            {
                Queue<Guid> rows = await ReadScopeAsync(
                    context,
                    now,
                    scope,
                    line.Room,
                    flying,
                    cancellationToken
                );
                if (rows.TryDequeue(out Guid first))
                {
                    if (line.Group is { } group)
                    {
                        _groupServed[group] = scope;
                    }
                    line.Read.Enqueue(rows);
                    line.Room--;
                    return first;
                }
            }
            while (line.Read.TryDequeue(out Queue<Guid>? rows))
            {
                if (rows.TryDequeue(out Guid id))
                {
                    line.Read.Enqueue(rows);
                    line.Room--;
                    return id;
                }
            }
            return null;
        }
    }

    private static async Task<Flight[]> FlightsAsync(
        DbContext context,
        long now,
        string[] names,
        CancellationToken cancellationToken
    )
    {
        var flying = await context
            .Set<WebhookDeliveryRecord>()
            .AsNoTracking()
            .Where(row =>
                names.Contains(row.Scope)
                && row.State == WebhookDeliveryState.Leased
                && row.LeaseExpiresUtcTicks > now
            )
            .GroupBy(row => new { row.Scope, row.SubscriptionId })
            .Select(group => new
            {
                group.Key.Scope,
                group.Key.SubscriptionId,
                Count = group.Count(),
            })
            .ToArrayAsync(cancellationToken);
        return
        [
            .. flying.Select(row => new Flight(
                row.Scope,
                row.Scope,
                row.SubscriptionId,
                row.Count
            )),
        ];
    }

    // The rows of one scope that fit in its caps, at most most of them.
    private async Task<Queue<Guid>> ReadScopeAsync(
        DbContext context,
        long now,
        string scope,
        int most,
        Flight[] flying,
        CancellationToken cancellationToken
    )
    {
        var picks = new Queue<Guid>();
        int room = Math.Min(
            most,
            Settings.PerScopeInFlight
                - flying.Where(row => row.Scope == scope).Sum(row => row.Count)
        );
        if (room <= 0)
        {
            return picks;
        }
        Guid[] full =
        [
            .. flying
                .Where(row =>
                    row.Scope == scope
                    && row.Count >= Settings.PerSubscriptionInFlight
                )
                .Select(row => row.SubscriptionId),
        ];
        var subscriptions = await ReadyRows(context, now)
            .Where(row =>
                row.Scope == scope && !full.Contains(row.SubscriptionId)
            )
            .GroupBy(row => row.SubscriptionId)
            .Select(group => new
            {
                Subscription = group.Key,
                Since = group.Min(row => row.Since),
                PausedUntil = group.Max(row => row.PausedUntil),
            })
            .OrderBy(entry => entry.Since)
            .Take(room)
            .ToArrayAsync(cancellationToken);
        foreach (var subscription in subscriptions)
        {
            int cap = Math.Min(
                room - picks.Count,
                Settings.PerSubscriptionInFlight
                    - flying
                        .Where(row =>
                            row.SubscriptionId == subscription.Subscription
                        )
                        .Sum(row => row.Count)
            );
            if (cap <= 0)
            {
                continue;
            }
            // After a pause the rows it held go by the attempts they had,
            // fewest first, so one the endpoint always refuses never keeps the
            // others from their turn. The length of the pause is the
            // subscription's, so a first attempt does not shorten it. A test
            // goes first: a person waits.
            long paused = subscription.PausedUntil;
            Guid[] rows = await Claimable(context, now)
                .Where(row =>
                    row.Scope == scope
                    && row.SubscriptionId == subscription.Subscription
                )
                .OrderByDescending(row => row.Ping)
                .ThenBy(row =>
                    row.DueUtcTicks < paused ? paused : row.DueUtcTicks
                )
                .ThenBy(row => row.Attempts)
                .ThenBy(row => row.Id)
                .Take(cap)
                .Select(row => row.Id)
                .ToArrayAsync(cancellationToken);
            foreach (Guid id in rows)
            {
                picks.Enqueue(id);
            }
        }
        return picks;
    }

    // Restarts the lease for the send and its marks and counts the attempt;
    // only the holder of an unexpired lease succeeds. A row whose lease ran
    // out while it waited in the batch is not counted and is claimed again.
    private async Task<bool> RenewAsync(Guid id, Guid token)
    {
        int changed = await MarkAsync(
            async (context, cancel) =>
            {
                long now = Now();
                long until = now + Lease.Ticks;
                return await context
                    .Set<WebhookDeliveryRecord>()
                    .Where(row =>
                        row.Id == id
                        && row.LeaseToken == token
                        && row.State == WebhookDeliveryState.Leased
                        && row.LeaseExpiresUtcTicks > now
                    )
                    .ExecuteUpdateAsync(
                        update =>
                            update
                                .SetProperty(
                                    row => row.LeaseExpiresUtcTicks,
                                    (long?)until
                                )
                                .SetProperty(
                                    row => row.Attempts,
                                    row => row.Attempts + 1
                                ),
                        cancel
                    );
            },
            1
        );
        return changed == 1;
    }

    // The subscription, the message and the live secrets, each of the
    // delivery's own scope. Null when the subscription or message is gone.
    private async Task<Loaded?> LoadAsync(WebhookDeliveryRecord row)
    {
        long now = Now();
        using var budget = new CancellationTokenSource(
            MarkTimeout,
            runtime.Clock
        );
        await using DbContext context = await OpenAsync(budget.Token);
        // One read for the subscription and the message, whose payload is
        // read once; the secrets stay a query of their own, or the payload
        // would repeat for each of them.
        var loaded = await (
            from subscription in context
                .Set<WebhookSubscriptionRecord>()
                .AsNoTracking()
            where
                subscription.Id == row.SubscriptionId
                && subscription.Scope == row.Scope
            from message in context.Set<WebhookMessageRecord>().AsNoTracking()
            where message.Id == row.MessageId && message.Scope == row.Scope
            select new
            {
                subscription.State,
                subscription.Url,
                subscription.UrlChangedUtcTicks,
                subscription.Version,
                subscription.FailureCount,
                subscription.PausedUntilUtcTicks,
                Subscriber = subscription.Scope,
                message.Scope,
                message.Type,
                message.CreatedUtcTicks,
                message.Sealed,
            }
        ).FirstOrDefaultAsync(budget.Token);
        if (
            loaded is null
            || !WebhookScopes.Same(loaded.Subscriber, row.Scope)
            || !WebhookScopes.Same(loaded.Scope, row.Scope)
        )
        {
            return null;
        }
        WebhookSecretRecord[] secrets = await context
            .Set<WebhookSecretRecord>()
            .AsNoTracking()
            .Where(item =>
                item.SubscriptionId == row.SubscriptionId
                && item.Scope == row.Scope
                && (item.ExpiresUtcTicks == null || item.ExpiresUtcTicks > now)
            )
            // Newest first, so the cap never drops the newest secret.
            .OrderByDescending(item => item.CreatedUtcTicks)
            .ThenByDescending(item => item.Id)
            .Take(WebhookKeys.MaximumSecrets)
            .ToArrayAsync(budget.Token);
        return new Loaded(
            loaded.State,
            new Uri(loaded.Url),
            loaded.UrlChangedUtcTicks,
            loaded.Version,
            // A row is claimed only while no pause runs, so one that runs now
            // comes from an attempt claimed with this one: the count has it.
            loaded.PausedUntilUtcTicks > now
                ? Math.Max(1, loaded.FailureCount)
                : loaded.FailureCount + 1,
            loaded.Scope,
            loaded.Type,
            loaded.CreatedUtcTicks,
            loaded.Sealed,
            secrets
        );
    }

    // ---- Gate ------------------------------------------------------------

    // Asks the host whether this attempt may leave and applies any other
    // answer. It runs outside a transaction and before the renewal, so a
    // refused delivery counts no attempt.
    private async Task<bool> PassesGateAsync(
        IWebhookDeliveryGate gate,
        WebhookDeliveryRecord row,
        Guid token,
        Loaded loaded
    )
    {
        WebhookGateDecision? decision = await AskGateAsync(gate, row, loaded);
        WebhookTelemetry.Count(
            WebhookTelemetry.Gate,
            "decision",
            decision switch
            {
                WebhookGateDecision.Send => "send",
                WebhookGateDecision.Skip => "skip",
                WebhookGateDecision.Disable => "disable",
                _ => "failed",
            }
        );
        if (decision is not null)
        {
            lock (_gateWaits)
            {
                _gateWaits.Remove(row.Scope);
            }
        }
        switch (decision)
        {
            case WebhookGateDecision.Send:
                return true;
            case WebhookGateDecision.Disable
                when loaded.State == WebhookSubscriptionState.Enabled:
                await RefuseAndDisableAsync(row, token, loaded.Version);
                return false;
            case WebhookGateDecision.Skip or WebhookGateDecision.Disable:
                await EndAsync(row, token, WebhookDeliveryEndReason.Refused);
                return false;
            default:
                await (
                    row.Ping
                        ? EndAsync(
                            row,
                            token,
                            WebhookDeliveryEndReason.Attempted
                        )
                        : DeferAsync(row, token)
                );
                return false;
        }
    }

    // Null when the check failed: an exception, a cancellation included, no
    // answer within the budget or an undefined value. The budget is not tied
    // to host shutdown, and the call runs apart, so a gate that ignores its
    // token or blocks its thread is abandoned.
    private async Task<WebhookGateDecision?> AskGateAsync(
        IWebhookDeliveryGate gate,
        WebhookDeliveryRecord row,
        Loaded loaded
    )
    {
        var check = new WebhookDeliveryCheck(
            row.Scope,
            row.SubscriptionId,
            row.MessageId,
            loaded.Type,
            new DateTimeOffset(loaded.MessageCreated, TimeSpan.Zero)
        );
        string failure;
        using var budget = new CancellationTokenSource(
            GateBudget,
            runtime.Clock
        );
        CancellationToken cancel = budget.Token;
        try
        {
            WebhookGateDecision decision = await Task.Run(
                    async () => await gate.CheckAsync(check, cancel),
                    CancellationToken.None
                )
                .WaitAsync(cancel);
            if (Enum.IsDefined(decision))
            {
                return decision;
            }
            failure = "an undefined decision";
        }
        catch (Exception error)
        {
            failure = error.GetType().Name;
        }
        runtime.Logger.LogWarning(
            "The gate check of webhook delivery {DeliveryId} of subscription {SubscriptionId} on database {Index} failed with {ErrorType}.",
            row.Id,
            row.SubscriptionId,
            database.Index,
            failure
        );
        return null;
    }

    // Keeps the lease until the next check, so the row holds a place of its
    // own scope and no other, and puts it behind the others of its
    // subscription and scope.
    private async Task DeferAsync(WebhookDeliveryRecord row, Guid token)
    {
        long now = Now();
        long until = GateWaitEnd(row.Scope, now);
        await MarkAsync(
            async (context, cancel) =>
                await context
                    .Set<WebhookDeliveryRecord>()
                    .Where(item =>
                        item.Id == row.Id
                        && item.LeaseToken == token
                        && item.State == WebhookDeliveryState.Leased
                    )
                    .ExecuteUpdateAsync(
                        update =>
                            update
                                .SetProperty(item => item.DueUtcTicks, now)
                                .SetProperty(
                                    item => item.LeaseExpiresUtcTicks,
                                    (long?)until
                                ),
                        cancel
                    )
        );
    }

    // The first wait of a scope is a lease, and a check that fails after a
    // wait doubles it, up to GateWaitCap. The checks that fail before its
    // end share it, so deliveries sent together count once. Kept in memory: a
    // restart, or another node, starts from the first wait.
    private long GateWaitEnd(string scope, long now)
    {
        lock (_gateWaits)
        {
            long wait = Lease.Ticks;
            if (_gateWaits.TryGetValue(scope, out (long Wait, long Until) last))
            {
                if (now < last.Until)
                {
                    return Math.Max(last.Until, now + wait);
                }
                wait = Math.Min(last.Wait * 2, GateWaitCap.Ticks);
            }
            _gateWaits[scope] = (wait, now + wait);
            return now + wait;
        }
    }

    // A scope whose wait ended an hour ago starts again from the first one.
    private void ForgetGateWaits()
    {
        long before = Now() - TimeSpan.TicksPerHour;
        lock (_gateWaits)
        {
            foreach (
                string scope in _gateWaits
                    .Where(item => item.Value.Until < before)
                    .Select(item => item.Key)
                    .ToArray()
            )
            {
                _gateWaits.Remove(scope);
            }
        }
    }

    // The subscription and the delivery in one transaction, in that order.
    // Either update changing nothing rolls both back: a person acted since
    // the read, or the lease is gone. The delivery then keeps what it has and
    // the gate is asked again.
    private async Task RefuseAndDisableAsync(
        WebhookDeliveryRecord row,
        Guid token,
        long version
    )
    {
        long now = Now();
        int changed = await MarkAsync(
            (context, cancel) => WebhookStrategy.RunAsync(context, async () =>
                {
                    context.ChangeTracker.Clear();
                    await using IDbContextTransaction transaction =
                        await context.Database.BeginTransactionAsync(cancel);
                    if (
                        await SetDisabledAsync(
                            context,
                            row.SubscriptionId,
                            item => item.Version == version,
                            WebhookDisableReason.Host,
                            cancel
                        ) != 1
                        || await EndRowAsync(
                            context,
                            row.Id,
                            token,
                            WebhookDeliveryEndReason.Refused,
                            now,
                            cancel
                        ) != 1
                    )
                    {
                        await transaction.RollbackAsync(cancel);
                        return 0;
                    }
                    await AuditDisabledAsync(
                        context,
                        row.SubscriptionId,
                        WebhookDisableReason.Host,
                        cancel
                    );
                    await context.SaveChangesAsync(cancel);
                    await transaction.CommitAsync(cancel);
                    return 1;
                })
        );
        if (changed == 0)
        {
            return;
        }
        WebhookTelemetry.Count(
            WebhookTelemetry.Completed,
            "reason",
            WebhookTelemetry.Name(WebhookDeliveryEndReason.Refused)
        );
        await AnnounceAsync(row.SubscriptionId, WebhookDisableReason.Host);
    }

    // The announcement of a disable made by a send, which has no token of the
    // host: the read of the notice, then the observer.
    private async Task AnnounceAsync(Guid id, WebhookDisableReason reason)
    {
        using var budget = new CancellationTokenSource(
            MarkTimeout + ObserverBudget,
            runtime.Clock
        );
        await AnnounceDisabledAsync(id, reason, budget.Token);
    }

    // ---- Marks -----------------------------------------------------------

    // Ends a delivery without an attempt: its row only, under the lease.
    private async Task EndAsync(
        WebhookDeliveryRecord row,
        Guid token,
        WebhookDeliveryEndReason reason
    )
    {
        long now = Now();
        int changed = await MarkAsync(
            (context, cancel) =>
                EndRowAsync(context, row.Id, token, reason, now, cancel)
        );
        if (changed == 0)
        {
            return;
        }
        WebhookTelemetry.Count(
            WebhookTelemetry.Completed,
            "reason",
            WebhookTelemetry.Name(reason)
        );
    }

    private static Task<int> EndRowAsync(
        DbContext context,
        Guid id,
        Guid token,
        WebhookDeliveryEndReason reason,
        long now,
        CancellationToken cancellationToken
    ) =>
        context
            .Set<WebhookDeliveryRecord>()
            .Where(item =>
                item.Id == id
                && item.LeaseToken == token
                && item.State == WebhookDeliveryState.Leased
            )
            .ExecuteUpdateAsync(
                update =>
                    update
                        .SetProperty(
                            item => item.State,
                            WebhookDeliveryState.Failed
                        )
                        .SetProperty(
                            item => item.EndReason,
                            (WebhookDeliveryEndReason?)reason
                        )
                        .SetProperty(item => item.CompletedUtcTicks, (long?)now)
                        .SetProperty(item => item.LeaseToken, (Guid?)null)
                        .SetProperty(
                            item => item.LeaseExpiresUtcTicks,
                            (long?)null
                        ),
                cancellationToken
            );

    // The attempt, the delivery's new state and the subscription's counters
    // in one transaction. A delivery whose lease is gone changes nothing.
    // A disable and a confirmation commit with their audit entry or not at all;
    // when that unit fails, the marks run once more without the effect, so an
    // answered delivery is not sent again at every lease. Answers whether this
    // call committed the marks.
    private async Task<bool> CompleteAsync(
        WebhookDeliveryRecord row,
        Guid token,
        WebhookSendOutcome outcome,
        Loaded loaded
    )
    {
        long now = Now();
        long version = loaded.Version;
        // A 2xx is not enough for a challenge.
        bool challenge = loaded.Type == WebhookKeys.ChallengeType;
        bool delivered =
            outcome.Class == WebhookAttemptClass.Delivered
            && (!challenge || outcome.Confirmed);
        WebhookDeliveryEndReason? ended = null;
        long? retryDue = null;
        // One jitter for the row and the pause: with as many attempts as the
        // subscription has failures, both end together.
        double jitter = WebhookRetry.Jitter();
        if (!delivered)
        {
            if (row.Ping)
            {
                ended =
                    outcome.Class == WebhookAttemptClass.Delivered
                        ? WebhookDeliveryEndReason.Unconfirmed
                        : WebhookDeliveryEndReason.Attempted;
            }
            else
            {
                long due = After(row.Attempts);
                if (due >= row.AgeFromUtcTicks + Settings.MaximumAge.Ticks)
                {
                    ended = WebhookDeliveryEndReason.Expired;
                }
                else
                {
                    retryDue = due;
                }
            }
        }
        WebhookDisableReason? final = FinalAnswer(row, outcome);
        bool disabled = false;
        // The last run of the unit got as far as its audit entry.
        bool audited = false;
        byte[]? excerpt = null;
        if (outcome.Excerpt is { } text)
        {
            excerpt = runtime.Payloads.Protect(
                WebhookProtection.Excerpt(
                    Settings.ProtectionAuthority,
                    database.Index,
                    row.Id,
                    row.Attempts
                ),
                Encoding.UTF8.GetBytes(text),
                1024
            );
        }
        string failure = "a store failure";
        int changed;
        try
        {
            changed = await MarkAsync(
                async (context, cancel) =>
                {
                    try
                    {
                        return await UnitAsync(context, cancel);
                    }
                    catch (Exception error)
                        when (audited && cancel.IsCancellationRequested)
                    {
                        // The budget is spent, and another run with the entry
                        // could outlive the lease.
                        failure = error.GetType().Name;
                        return 0;
                    }
                }
            );
        }
        catch (Exception error)
            when (audited && !runtime.Stopping.IsCancellationRequested)
        {
            failure = error.GetType().Name;
            changed = 0;
        }
        if (
            changed == 0
            && audited
            && !runtime.Stopping.IsCancellationRequested
        )
        {
            runtime.Logger.LogError(
                "The marks of webhook delivery {DeliveryId} of subscription {SubscriptionId} on database {Index} failed with their audit entry, with {ErrorType}; they run again without the disable or the verification.",
                row.Id,
                row.SubscriptionId,
                database.Index,
                failure
            );
            final = null;
            if (challenge)
            {
                delivered = false;
                ended = WebhookDeliveryEndReason.Attempted;
            }
            // A unit that did commit, its acknowledgement lost, cleared the
            // lease token: this one then changes nothing.
            changed = await MarkAsync(UnitAsync);
        }
        if (changed == 0)
        {
            return false;
        }
        WebhookTelemetry.Count(
            WebhookTelemetry.Attempts,
            "class",
            WebhookTelemetry.Name(outcome.Class)
        );
        if (outcome.DurationMilliseconds is { } milliseconds)
        {
            WebhookTelemetry.AttemptDuration.Record(milliseconds / 1000d);
        }
        if (disabled || retryDue is null)
        {
            WebhookTelemetry.Count(
                WebhookTelemetry.Completed,
                "reason",
                WebhookTelemetry.Name(
                    delivered ? null
                    : disabled ? WebhookDeliveryEndReason.Disabled
                    : ended
                )
            );
        }
        if (disabled)
        {
            await AnnounceAsync(row.SubscriptionId, final!.Value);
        }
        return true;

        long After(int failures) =>
            now
            + WebhookRetry
                .Delay(failures, Settings, outcome.RetryAfter, () => jitter)
                .Ticks;

        Task<int> UnitAsync(DbContext context, CancellationToken cancel) =>
            WebhookStrategy.RunAsync(context, async () =>
            {
                context.ChangeTracker.Clear();
                audited = false;
                await using IDbContextTransaction transaction =
                    await context.Database.BeginTransactionAsync(cancel);
                // A final answer disables the subscription the worker
                // read. One that changed since, perhaps because a person
                // just fixed it, gets an ordinary failure.
                disabled =
                    final is { } reason
                    && await SetDisabledAsync(
                        context,
                        row.SubscriptionId,
                        item => item.Version == version,
                        reason,
                        cancel
                    ) == 1;
                long? retry = disabled ? null : retryDue;
                WebhookDeliveryEndReason? end = disabled
                    ? WebhookDeliveryEndReason.Disabled
                    : ended;
                WebhookDeliveryState newState =
                    delivered ? WebhookDeliveryState.Delivered
                    : retry is not null ? WebhookDeliveryState.Pending
                    : WebhookDeliveryState.Failed;
                long dueValue = retry ?? row.DueUtcTicks;
                long? completedValue = retry is null ? now : null;
                // A non-ping attempt that changes the subscription row
                // updates it before the delivery row, so two deliveries of
                // one subscription never wait on each other's rows in
                // opposite orders.
                if (!row.Ping)
                {
                    await SubscriptionEffectsAsync(
                        context,
                        row,
                        outcome,
                        now,
                        loaded.Failure,
                        // Also when the row ends by its age: the others of
                        // that age would all be sent at once.
                        delivered || disabled
                            ? null
                            : (After(1), After(loaded.Failure)),
                        cancel
                    );
                }
                else if (
                    challenge
                    && delivered
                    && await VerifyAsync(
                        context,
                        row,
                        loaded.UrlChanged,
                        now,
                        cancel
                    ) != 1
                )
                {
                    // The URL that answered is no longer the one stored.
                    await transaction.RollbackAsync(cancel);
                    return 0;
                }
                int marked = await context
                    .Set<WebhookDeliveryRecord>()
                    .Where(item =>
                        item.Id == row.Id
                        && item.LeaseToken == token
                        && item.State == WebhookDeliveryState.Leased
                    )
                    .ExecuteUpdateAsync(
                        update =>
                            update
                                .SetProperty(item => item.State, newState)
                                .SetProperty(item => item.EndReason, end)
                                .SetProperty(item => item.DueUtcTicks, dueValue)
                                .SetProperty(
                                    item => item.CompletedUtcTicks,
                                    completedValue
                                )
                                .SetProperty(
                                    item => item.LastClass,
                                    (WebhookAttemptClass?)outcome.Class
                                )
                                .SetProperty(
                                    item => item.LastStatus,
                                    outcome.StatusCode
                                )
                                .SetProperty(
                                    item => item.LeaseToken,
                                    (Guid?)null
                                )
                                .SetProperty(
                                    item => item.LeaseExpiresUtcTicks,
                                    (long?)null
                                ),
                        cancel
                    );
                if (marked == 0)
                {
                    await transaction.RollbackAsync(cancel);
                    return 0;
                }
                context
                    .Set<WebhookAttemptRecord>()
                    .Add(
                        new()
                        {
                            DeliveryId = row.Id,
                            Number = row.Attempts,
                            Scope = row.Scope,
                            AtUtcTicks = now,
                            Class = outcome.Class,
                            Status = outcome.StatusCode,
                            DurationMilliseconds = outcome.DurationMilliseconds,
                            SealedExcerpt = excerpt,
                        }
                    );
                audited =
                    runtime.Ports.Audit is not null
                    && (disabled || challenge && delivered);
                if (disabled)
                {
                    await AuditDisabledAsync(
                        context,
                        row.SubscriptionId,
                        final!.Value,
                        cancel
                    );
                }
                if (challenge && delivered)
                {
                    await WebhookAudit.AppendAsync(
                        runtime.Ports,
                        context,
                        "webhooks.subscription-verified",
                        row.SubscriptionId.ToString("D"),
                        AuditAction.Modified,
                        [
                            WebhookAudit.Change(
                                "url",
                                null,
                                WebhookAudit.Origin(loaded.Url.AbsoluteUri)
                            ),
                        ],
                        system: true,
                        cancel
                    );
                }
                await context.SaveChangesAsync(cancel);
                await transaction.CommitAsync(cancel);
                return 1;
            });
    }

    // Records the proof of the URL the challenge was sent to, whatever the
    // state is now; only an unverified subscription starts to receive.
    private static Task<int> VerifyAsync(
        DbContext context,
        WebhookDeliveryRecord row,
        long urlChanged,
        long now,
        CancellationToken cancellationToken
    ) =>
        context
            .Set<WebhookSubscriptionRecord>()
            .Where(item =>
                item.Id == row.SubscriptionId
                && item.Scope == row.Scope
                && item.UrlChangedUtcTicks == urlChanged
            )
            .ExecuteUpdateAsync(
                update =>
                    update
                        .SetProperty(
                            item => item.State,
                            item =>
                                item.State
                                == WebhookSubscriptionState.Unverified
                                    ? WebhookSubscriptionState.Enabled
                                    : item.State
                        )
                        .SetProperty(item => item.VerifiedUtcTicks, (long?)now),
                cancellationToken
            );

    // The reason to disable for, when the host says the status is final; null
    // for a test message, a challenge and for an attempt with no answer.
    private WebhookDisableReason? FinalAnswer(
        WebhookDeliveryRecord row,
        WebhookSendOutcome outcome
    )
    {
        if (
            Settings.DisableOnStatus is not { } matches
            || row.Ping
            || outcome.Class
                is not (WebhookAttemptClass.Status or WebhookAttemptClass.Gone)
            || outcome.StatusCode is not { } status
        )
        {
            return null;
        }
        try
        {
            if (!matches(status))
            {
                return null;
            }
        }
        catch (Exception error)
        {
            runtime.Logger.LogWarning(
                "DisableOnStatus failed for webhook delivery {DeliveryId} of subscription {SubscriptionId} on database {Index} with {ErrorType}.",
                row.Id,
                row.SubscriptionId,
                database.Index,
                error.GetType().Name
            );
            return null;
        }
        return outcome.Class == WebhookAttemptClass.Gone
            ? WebhookDisableReason.Gone
            : WebhookDisableReason.Rejected;
    }

    // A 2xx clears the failure state. Any other answer starts or extends it,
    // keeps the 410 streak and pauses the subscription for a time that grows
    // with its failures in a row, whichever rows failed, so a dead endpoint
    // with many queued messages costs a few attempts per pause window. The
    // rows that wait stay as they are: the claim reads the pause.
    private static async Task SubscriptionEffectsAsync(
        DbContext context,
        WebhookDeliveryRecord row,
        WebhookSendOutcome outcome,
        long now,
        int failure,
        (long First, long Grown)? pause,
        CancellationToken cancellationToken
    )
    {
        DbSet<WebhookSubscriptionRecord> set =
            context.Set<WebhookSubscriptionRecord>();
        Guid id = row.SubscriptionId;
        if (outcome.Class == WebhookAttemptClass.Delivered)
        {
            await set.Where(item =>
                    item.Id == id
                    && (
                        item.FailingSinceUtcTicks != null
                        || item.PausedUntilUtcTicks != null
                        || item.GoneStreak > 0
                        || item.FailureCount > 0
                        || item.Warned
                    )
                )
                .ExecuteUpdateAsync(
                    update =>
                        update
                            .SetProperty(
                                item => item.FailingSinceUtcTicks,
                                (long?)null
                            )
                            .SetProperty(item => item.FailureCount, 0)
                            .SetProperty(item => item.GoneStreak, 0)
                            .SetProperty(
                                item => item.GoneSinceUtcTicks,
                                (long?)null
                            )
                            .SetProperty(
                                item => item.GoneLastUtcTicks,
                                (long?)null
                            )
                            .SetProperty(
                                item => item.PausedUntilUtcTicks,
                                (long?)null
                            )
                            .SetProperty(item => item.Warned, false)
                            .SetProperty(item => item.NoticeSent, false),
                    cancellationToken
                );
            return;
        }
        if (outcome.Class == WebhookAttemptClass.Gone)
        {
            await set.Where(item => item.Id == id)
                .ExecuteUpdateAsync(
                    update =>
                        update
                            .SetProperty(
                                item => item.FailingSinceUtcTicks,
                                item => item.FailingSinceUtcTicks ?? now
                            )
                            .SetFailure(failure, pause)
                            .SetProperty(
                                item => item.GoneStreak,
                                item => item.GoneStreak + 1
                            )
                            .SetProperty(
                                item => item.GoneSinceUtcTicks,
                                item => item.GoneSinceUtcTicks ?? now
                            )
                            .SetProperty(
                                item => item.GoneLastUtcTicks,
                                (long?)now
                            ),
                    cancellationToken
                );
        }
        else
        {
            await set.Where(item => item.Id == id)
                .ExecuteUpdateAsync(
                    update =>
                        update
                            .SetProperty(
                                item => item.FailingSinceUtcTicks,
                                item => item.FailingSinceUtcTicks ?? now
                            )
                            .SetFailure(failure, pause)
                            .SetProperty(item => item.GoneStreak, 0)
                            .SetProperty(
                                item => item.GoneSinceUtcTicks,
                                (long?)null
                            )
                            .SetProperty(
                                item => item.GoneLastUtcTicks,
                                (long?)null
                            ),
                    cancellationToken
                );
        }
    }

    // A mark runs on its own token, not the host's: the POST may already have
    // been sent. A database error is retried a few times, then logged; the
    // lease expires and the delivery is sent again.
    private async Task<int> MarkAsync(
        Func<DbContext, CancellationToken, Task<int>> mark,
        int attempts = MarkAttempts
    )
    {
        for (int attempt = 1; ; attempt++)
        {
            try
            {
                using var timeout = new CancellationTokenSource(
                    MarkTimeout,
                    runtime.Clock
                );
                await using DbContext context = await OpenAsync(timeout.Token);
                context.Database.AutoSavepointsEnabled = false;
                return await mark(context, timeout.Token);
            }
            catch (Exception error)
                when (IsStoreFailure(error)
                    || error is TimeoutException or OperationCanceledException
                )
            {
                // A retrying strategy already ran its own attempts.
                if (attempt >= attempts || error is RetryLimitExceededException)
                {
                    runtime.Logger.LogError(
                        "A webhook delivery mark failed with {ErrorType}.",
                        error.GetType().Name
                    );
                    return 0;
                }
                await Task.Delay(TimeSpan.FromMilliseconds(100 * attempt));
            }
        }
    }

    private sealed record Candidate(
        string Id,
        string Scope,
        string Type,
        long CreatedUtcTicks
    );

    private sealed record Subscriber(
        Guid Id,
        string Scope,
        bool AllTypes,
        string Types,
        long CreatedUtcTicks
    );

    // What takes one turn of a claim: a scope or, with PerGroupInFlight, a
    // group, named by the first of its scopes.
    internal sealed class Turn
    {
        public required string Scope { get; init; }
        public bool Grouped { get; init; }
    }

    // The deliveries of a subscription in flight, and the turn they count for.
    private sealed record Flight(
        string Turn,
        string Scope,
        Guid SubscriptionId,
        int Count
    );

    // A turn while a claim takes its rows: the scopes not read yet, the rows
    // left of those read, and the rows it may still take. Group is the first
    // scope of the group, or null.
    private sealed class Line(
        string? group,
        IEnumerable<string> scopes,
        int room
    )
    {
        public string? Group { get; } = group;
        public Queue<string> Unread { get; } = new(scopes);
        public Queue<Queue<Guid>> Read { get; } = new();
        public int Room { get; set; } = room;
    }

    private sealed class Ready
    {
        public required string Scope { get; init; }
        public required Guid SubscriptionId { get; init; }
        public required long Since { get; init; }
        public required long PausedUntil { get; init; }
    }

    private sealed record Loaded(
        WebhookSubscriptionState State,
        Uri Url,
        long UrlChanged,
        long Version,
        // The number of this attempt among the failures in a row, if it fails.
        int Failure,
        string Scope,
        string Type,
        long MessageCreated,
        byte[] Sealed,
        IReadOnlyList<WebhookSecretRecord> Secrets
    )
    {
        public override string ToString() => "[loaded webhook delivery]";
    }
}

internal static class WebhookUpdates
{
    // Counts a failure and raises the pause of the subscription in the same
    // statement. The failure is its number in a row, from the count read before
    // the send: attempts that run together have the same number, so however
    // many of them fail the count grows by one. A stored count under the one
    // read was cleared meanwhile, by a 2xx or a person: this failure is then a
    // first one. A longer pause stays, and none is set without a retry.
    public static UpdateSettersBuilder<WebhookSubscriptionRecord> SetFailure(
        this UpdateSettersBuilder<WebhookSubscriptionRecord> update,
        int failure,
        (long First, long Grown)? pause
    )
    {
        int before = failure - 1;
        update.SetProperty(
            item => item.FailureCount,
            item =>
                item.FailureCount == before ? failure
                : item.FailureCount == 0 ? 1
                : item.FailureCount
        );
        if (pause is not var (first, grown))
        {
            return update;
        }
        return update.SetProperty(
            item => item.PausedUntilUtcTicks,
            item =>
                item.PausedUntilUtcTicks
                >= (item.FailureCount < before ? first : grown)
                    ? item.PausedUntilUtcTicks
                    : (long?)(item.FailureCount < before ? first : grown)
        );
    }
}
