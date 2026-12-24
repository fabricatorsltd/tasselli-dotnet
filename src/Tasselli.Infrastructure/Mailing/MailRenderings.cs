using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Mailing;

namespace Tasselli.Infrastructure.Mailing;

/// <summary>
/// The renderings of one node, shared by every worker. A slow text of one
/// customer is held for a while, so that its mail does not take the time of the
/// others; a text that customers share never is. A rendering that ignores its
/// token cannot be stopped, not even when it blocks its thread, so the worker
/// goes on without it. What it was given stays valid until it ends, and what it
/// returns or throws is dropped.
/// </summary>
internal sealed class MailRenderings(
    IServiceScopeFactory scopes,
    TimeProvider clock,
    ILogger logger
)
{
    // Texts with a rendering left behind before no other starts, for one
    // sender and for the node. Each may hold a thread and a connection. They
    // count texts, because Parallelism can start one of them up to 16 times
    // before the first runs out of time. The renderings under way when a bound
    // is reached can still be left behind on top of it. Previews count for the
    // node only: they must not stop the mail of their sender.
    private const int MaximumLeftOfSender = 4;
    private const int MaximumLeft = 16;

    // Texts remembered; then the one whose hold ends first is forgotten.
    private const int MaximumHeld = 1024;

    // For the locale resolver and the renderer together.
    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(30);

    // For one that observes its token to end with its own error.
    private static readonly TimeSpan Grace = TimeSpan.FromSeconds(1);

    // One that takes longer holds its text even when it ends in time.
    private static readonly TimeSpan Slow = TimeSpan.FromSeconds(5);

    // Doubles each further time in a row that a text runs out of time. Longer
    // than Limit, so a rendering that started before a hold also ends before it.
    private static readonly TimeSpan FirstHold = TimeSpan.FromMinutes(1);
    private static readonly TimeSpan LongestHold = TimeSpan.FromHours(1);

    private readonly Lock _gate = new();
    private readonly List<(Text Text, Guid Item)> _left = [];
    private readonly Dictionary<
        Text,
        (long Until, int Times, bool Late)
    > _held = [];

    // The full senders, and null for a full node, that were logged.
    private readonly HashSet<Sender?> _reported = [];

    /// <summary>
    /// Null when a rendering of the item may start, otherwise the ticks until
    /// which it waits, or 0 when nobody knows. RunAsync may still find that the
    /// text of the item waits.
    /// </summary>
    public long? Wait(MailOutboxEntry entry, bool preview = false)
    {
        var sender = Sender.Of(entry);
        Sender? full;
        (Text Text, Guid Item)[] left;
        lock (_gate)
        {
            if (_held.Count == 0 && _left.Count == 0)
            {
                return null;
            }
            var template = Text.Of(entry, preview);
            long? until = Wait(template with { Context = entry.Context })
                ?? Wait(template);
            if (until is not null)
            {
                return until;
            }
            if (Full(sender))
            {
                full = sender;
            }
            else if (Full(null))
            {
                full = null;
            }
            else
            {
                return null;
            }
            if (!_reported.Add(full))
            {
                return 0;
            }
            left = Left(full);
        }
        IEnumerable<Guid> items = left.Select(rendering => rendering.Item);
        IEnumerable<string> templates = left.Select(rendering =>
                rendering.Text.Template
            )
            .Distinct();
        if (full is null)
        {
            logger.LogWarning(
                "No mail is rendered on this node until one of the renderings that ran out of time ends: items {ItemIds}, templates {TemplateKeys}.",
                items,
                templates
            );
        }
        else
        {
            logger.LogWarning(
                "No mail of one sender in database {DatabaseIndex} is rendered on this node until one of its renderings that ran out of time ends: items {ItemIds}, templates {TemplateKeys}.",
                entry.DatabaseIndex,
                items,
                templates
            );
        }
        return 0;
    }

    /// <summary>
    /// Runs one rendering in a service scope of its own and waits for it at
    /// most until its time ends. A host stop cancels its token but not the
    /// wait, so that its own error still arrives. Throws MailTextHeldException
    /// when the text of the item waits.
    /// </summary>
    public async Task<MailOutboxRendering> RunAsync(
        MailOutboxEntry entry,
        bool preview,
        Func<
            IServiceProvider,
            CancellationToken,
            Task<MailOutboxRendering>
        > render,
        CancellationToken stoppingToken
    )
    {
        var rendering = new Rendering(entry, preview);
        // The worker must not go on inside the cancellation, which still has to
        // reach the rendering.
        var ended = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        // On another thread, since it can block before its first await.
        Task<MailOutboxRendering> running = Task.Run(
            () => RenderAsync(rendering, render, ended, stoppingToken),
            CancellationToken.None
        );
        await Task.WhenAny(running, ended.Task);
        if (rendering.InTime is not { } inTime)
        {
            Hold(rendering, late: true);
            if (
                await Task.WhenAny(
                    running,
                    Task.Delay(Grace, CancellationToken.None)
                ) != running
            )
            {
                Leave(rendering, running);
                throw rendering.Held
                    ?? new OperationCanceledException(
                        "The rendering did not end in time."
                    );
            }
        }
        else if (
            rendering.Held is null
            && !stoppingToken.IsCancellationRequested
        )
        {
            if (rendering.Took > Slow)
            {
                Hold(rendering, late: false);
            }
            else if (inTime.IsCompletedSuccessfully)
            {
                Forget(rendering);
            }
        }
        Task<MailOutboxRendering> result = running;
        if (!running.IsCompleted)
        {
            // Rendered in time, but its services did not close.
            Leave(rendering, running);
            logger.LogWarning(
                "The services that rendered mail outbox item {ItemId} with template {TemplateKey} did not close in time: no mail with the same text is rendered on this node until they do.",
                entry.Id,
                entry.TemplateKey
            );
            result = rendering.InTime ?? running;
        }
        MailOutboxRendering rendered;
        try
        {
            rendered = await result;
        }
        catch (Exception) when (rendering.Held is not null)
        {
            throw rendering.Held;
        }
        if (rendering.Held is { } held)
        {
            // The renderer went on with something else.
            throw held;
        }
        return rendered;
    }

    private async Task<MailOutboxRendering> RenderAsync(
        Rendering rendering,
        Func<
            IServiceProvider,
            CancellationToken,
            Task<MailOutboxRendering>
        > render,
        TaskCompletionSource ended,
        CancellationToken stoppingToken
    )
    {
        MailOutboxEntry entry = rendering.Entry;
        using var limit = new CancellationTokenSource(Limit, clock);
        using var token = CancellationTokenSource.CreateLinkedTokenSource(
            stoppingToken,
            limit.Token
        );
        // Added last, so it runs before what the rendering added to its token,
        // which can block.
        await using CancellationTokenRegistration end = limit.Token.Register(
            ended.SetResult
        );
        // The one of the item is cleared when the item ends.
        using IDisposable ambient = MailDispatchContext.Begin(
            entry.DatabaseIndex,
            (locale, variant) => Use(rendering, locale, variant)
        );
        AsyncServiceScope? scope = null;
        long started = Now();
        async Task<MailOutboxRendering> StartAsync()
        {
            AsyncServiceScope opened = scopes.CreateAsyncScope();
            scope = opened;
            return await render(opened.ServiceProvider, token.Token);
        }
        Task<MailOutboxRendering> work = StartAsync();
        await Task.WhenAny(work);
        rendering.Took = TimeSpan.FromTicks(Now() - started);
        if (!limit.IsCancellationRequested)
        {
            rendering.InTime = work;
        }
        try
        {
            if (scope is { } used)
            {
                await used.DisposeAsync();
            }
        }
        catch (Exception error)
        {
            // The mail is rendered: it is sent all the same.
            logger.LogError(
                "Releasing the services that rendered mail outbox item {ItemId} failed with {ErrorType}.",
                entry.Id,
                error.GetType().Name
            );
        }
        return await work;
    }

    // The rendering is about to use a text of this variant. Nothing is said of a
    // common one, so it never takes the place of the variant.
    private void Use(Rendering rendering, string locale, string variant)
    {
        Text text = Text.Of(rendering.Entry, rendering.Preview) with
        {
            Locale = locale,
            Variant = variant,
        };
        lock (_gate)
        {
            if (rendering.Text != text)
            {
                rendering.Text = text;
                if (rendering.Held is null && Wait(text) is { } until)
                {
                    rendering.Held = new(until);
                }
            }
        }
        if (rendering.Held is { } held)
        {
            throw held;
        }
    }

    // Until when a text waits. A preview also waits for the mail of its text,
    // but the mail never waits for a preview.
    private long? Wait(Text text) =>
        _held.TryGetValue(text, out (long Until, int Times, bool Late) hold)
        && hold.Until > Now()
            ? hold.Until
        : _left.Exists(rendering => rendering.Text == text) ? 0
        : text.Preview ? Wait(text with { Preview = false })
        : null;

    // A text without a variant and a Context may be anybody's: it is not held.
    private void Hold(Rendering rendering, bool late)
    {
        if (rendering.Own is not { } text)
        {
            return;
        }
        long now = Now();
        TimeSpan wait = FirstHold;
        lock (_gate)
        {
            foreach (
                Text old in _held
                    .Where(hold => hold.Value.Until + LongestHold.Ticks <= now)
                    .Select(hold => hold.Key)
                    .ToArray()
            )
            {
                _held.Remove(old);
            }
            bool known = _held.TryGetValue(
                text,
                out (long Until, int Times, bool Late) hold
            );
            if (hold.Until > now && (hold.Late || !late))
            {
                // It started together with the one that set the hold. One that
                // ran out of time still counts next to a slow one that ended.
                return;
            }
            if (!known && _held.Count >= MaximumHeld)
            {
                _held.Remove(_held.MinBy(other => other.Value.Until).Key);
            }
            if (late)
            {
                wait = FirstHold * (1 << Math.Min(hold.Times++, 6));
                wait = wait < LongestHold ? wait : LongestHold;
            }
            _held[text] = (now + wait.Ticks, hold.Times, late);
        }
        logger.LogWarning(
            "Mail template {TemplateKey} took too long with item {ItemId} in database {DatabaseIndex}: no {Held} with the same text is rendered on this node for {Minutes} minutes.",
            text.Template,
            rendering.Entry.Id,
            rendering.Entry.DatabaseIndex,
            text.Preview ? "preview" : "mail",
            wait.TotalMinutes
        );
    }

    // It was fast, so the next hold of its text is a short one again.
    private void Forget(Rendering rendering)
    {
        lock (_gate)
        {
            if (
                _held.Count > 0
                && rendering.Own is { } text
                && _held.TryGetValue(
                    text,
                    out (long Until, int Times, bool Late) hold
                )
                && hold.Until <= Now()
            )
            {
                _held.Remove(text);
            }
        }
    }

    private void Leave(Rendering rendering, Task running)
    {
        (Text Text, Guid Item) left;
        lock (_gate)
        {
            left = (
                rendering.Text ?? Text.Of(rendering.Entry, rendering.Preview),
                rendering.Entry.Id
            );
            _left.Add(left);
        }
        _ = running.ContinueWith(
            late =>
            {
                // Read, or it would reach TaskScheduler.UnobservedTaskException.
                _ = late.Exception;
                lock (_gate)
                {
                    _left.Remove(left);
                    _reported.RemoveWhere(full => !Full(full));
                }
            },
            CancellationToken.None,
            TaskContinuationOptions.ExecuteSynchronously,
            TaskScheduler.Default
        );
    }

    // Of the sender, or of the whole node.
    private (Text Text, Guid Item)[] Left(Sender? sender) =>
        [
            .. _left.Where(rendering =>
                sender is null
                || rendering.Text.Sender == sender && !rendering.Text.Preview
            ),
        ];

    private bool Full(Sender? sender) =>
        Left(sender).DistinctBy(rendering => rendering.Text).Count()
        >= (sender is null ? MaximumLeft : MaximumLeftOfSender);

    private long Now() => clock.GetUtcNow().UtcTicks;

    // Each database has its own templates and connection names.
    private readonly record struct Sender(
        short? Database,
        string App,
        string? Name
    )
    {
        public static Sender Of(MailOutboxEntry entry) =>
            new(entry.DatabaseIndex, entry.AppId, entry.Sender);
    }

    // All the mail with one template, or the part of it with one variant and the
    // locale of its text, or with one Context.
    private sealed record Text(
        Sender Sender,
        string Template,
        bool Preview,
        string? Locale,
        string? Variant,
        string? Context
    )
    {
        public static Text Of(MailOutboxEntry entry, bool preview) =>
            new(Sender.Of(entry), entry.TemplateKey, preview, null, null, null);
    }

    private sealed class Rendering(MailOutboxEntry entry, bool preview)
    {
        private volatile Text? _text;
        private volatile MailTextHeldException? _held;
        private volatile Task<MailOutboxRendering>? _inTime;

        public MailOutboxEntry Entry => entry;

        public bool Preview => preview;

        // Without the release of its services.
        public TimeSpan Took { get; set; }

        // What the renderer returned or threw before its limit, null after it.
        // Its services may still be closing.
        public Task<MailOutboxRendering>? InTime
        {
            get => _inTime;
            set => _inTime = value;
        }

        // The last one with a variant, null when the renderer named none.
        public Text? Text
        {
            get => _text;
            set => _text = value;
        }

        // The one that belongs to one customer. Without a variant the Context
        // of the item stands for it.
        public Text? Own =>
            _text
            ?? (
                entry.Context is null
                    ? null
                    : Text.Of(entry, preview) with
                    {
                        Context = entry.Context,
                    }
            );

        // Set when that text waits, whatever the renderer makes of the error.
        public MailTextHeldException? Held
        {
            get => _held;
            set => _held = value;
        }
    }
}

/// <summary>
/// The text of an item waits until these ticks, or 0 when nobody knows. A
/// renderer sees a cancellation.
/// </summary>
internal sealed class MailTextHeldException(long until)
    : OperationCanceledException("The mail of this text waits.")
{
    public long Until => until;
}
