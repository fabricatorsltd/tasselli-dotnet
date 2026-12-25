using System.Collections.Immutable;
using System.Globalization;
using System.Net.Mail;
using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Mailing;
using Tasselli.Application.Security.Detection;

namespace Tasselli.Detection.Sinks;

// A validated copy of MailSinkOptions, taken when the sink is registered.
internal sealed record MailSinkSettings(
    ImmutableArray<string> Recipients,
    string Sender,
    string MessageIdDomain,
    int MaxMailsPerHour,
    bool IncludeSourceAddress,
    string Culture
)
{
    public override string ToString() => "[mail sink settings]";

    public static MailSinkSettings From(MailSinkOptions options)
    {
        if (options.Recipients.IsDefaultOrEmpty)
        {
            throw new ArgumentException(
                "A mail sink needs at least one recipient.",
                nameof(options)
            );
        }
        if (!options.Recipients.All(Mailbox))
        {
            throw new ArgumentException(
                "Every mail sink recipient must be a bare mailbox such as ops@example.com.",
                nameof(options)
            );
        }
        if (!Mailbox(options.Sender))
        {
            throw new ArgumentException(
                "The mail sink sender must be a bare mailbox such as alerts@example.com.",
                nameof(options)
            );
        }
        string domain = options.Sender[(options.Sender.IndexOf('@') + 1)..];
        if (
            domain.Length > 180
            || !domain.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-')
        )
        {
            throw new ArgumentException(
                "The mail sink sender domain must be at most 180 ASCII letters, digits, dots and hyphens.",
                nameof(options)
            );
        }
        if (options.MaxMailsPerHour is < 1 or > 1000)
        {
            throw new ArgumentOutOfRangeException(
                nameof(options),
                "MaxMailsPerHour is 1 to 1000."
            );
        }
        if (!MailAlertTemplates.IsCulture(options.Culture))
        {
            throw new ArgumentException(
                "The mail sink culture is en or it.",
                nameof(options)
            );
        }
        return new(
            options.Recipients,
            options.Sender,
            domain,
            options.MaxMailsPerHour,
            options.IncludeSourceAddress,
            options.Culture
        );
    }

    private static bool Mailbox(string? value) =>
        value is { Length: > 0 and <= 320 }
        && value.Contains('@', StringComparison.Ordinal)
        && MailAddress.TryCreate(value, out MailAddress? address)
        && address.Address == value;
}

// Sends alerts through the host's IMailTransport, never through the mail
// outbox. Up to MaxMailsPerHour mails go out per UTC hour and node, and up to
// as many again for Critical alerts: the two counts are apart, so lower alerts
// never hold back a Critical one. Past its count an alert is held in memory
// and the delivery is retried after the hour ends, so its outbox row stays
// Pending and durable. One digest of the held alerts is sent when the hour
// ends (timer) or when the first alert of a later hour arrives; the keys it
// covered are then remembered for the hour, so their retries report Delivered
// without a second mail. After a restart that memory is empty and a retried
// row takes the normal path: at-least-once, at worst one duplicate. Drill
// alerts are sent at once and never count against a limit.
internal sealed class MailAlertSink : ISecurityAlertSink, IDisposable
{
    private const int MaxDigestEntries = 100;
    private const int MaxHeld = 10_000;
    private static readonly TimeSpan DigestRetry = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan UnknownRetry = TimeSpan.FromMinutes(1);
    private static readonly TimeSpan MaxUnknownRetry = TimeSpan.FromHours(1);
    private static readonly TimeSpan DigestTimeout = TimeSpan.FromSeconds(60);

    private readonly MailSinkSettings _settings;
    private readonly IServiceScopeFactory _scopes;
    private readonly TimeProvider _time;
    private readonly Lock _gate = new();
    private readonly SemaphoreSlim _digestLock = new(1, 1);
    private readonly List<Held> _held = [];
    private readonly HashSet<string> _heldKeys = new(StringComparer.Ordinal);
    private readonly Dictionary<string, long> _digested = new(
        StringComparer.Ordinal
    );

    // Mails that may have arrived, by delivery key, with the hour of the last.
    private readonly Dictionary<string, (int Count, long Window)> _unknown =
        new(StringComparer.Ordinal);
    private long _window = long.MinValue;
    private int _digestUnknown;
    private DateTimeOffset _digestDue;
    private long _heldSince;
    private int _sent;
    private int _sentCritical;
    private bool _armed;
    private ITimer? _timer;
    private bool _disposed;

    public string Name { get; }

    public MailAlertSink(
        string name,
        MailSinkSettings settings,
        IServiceScopeFactory scopes,
        TimeProvider time
    )
    {
        Name = name;
        _settings = settings;
        _scopes = scopes;
        _time = time;
    }

    public async Task DeliverAsync(
        SecurityAlert alert,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(alert);
        if (alert.Drill)
        {
            await SendAlertAsync(alert, cancellationToken);
            return;
        }
        await FlushEndedHourAsync(cancellationToken);
        Admission admission = Admit(alert, out long window, out TimeSpan wait);
        switch (admission)
        {
            case Admission.AlreadyDigested:
                return;
            case Admission.Held:
                throw new AlertDeliveryRetryException(wait, null);
        }
        try
        {
            await SendAlertAsync(alert, cancellationToken);
        }
        catch
        {
            Release(alert, window);
            throw;
        }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            _disposed = true;
            _timer?.Dispose();
            _timer = null;
        }
        // _digestLock is not disposed: a flush may still be running.
    }

    // Sends the held alerts as one digest. The timer calls it at the end of
    // the hour; a failed send keeps them and tries again. Only one digest runs
    // at a time, and _armed stays set until the send has completed.
    internal async Task FlushDigestAsync(CancellationToken cancellationToken)
    {
        await _digestLock.WaitAsync(cancellationToken);
        try
        {
            Held[] items;
            lock (_gate)
            {
                if (_held.Count == 0)
                {
                    _armed = false;
                    return;
                }
                // A digest that ended while this one waited for the lock may
                // have arrived.
                TimeSpan left = _digestDue - _time.GetUtcNow();
                if (left > TimeSpan.Zero)
                {
                    _armed = false;
                    Arm(left);
                    return;
                }
                items = [.. _held];
            }
            TimeSpan? spaced = null;
            try
            {
                using var timeout =
                    CancellationTokenSource.CreateLinkedTokenSource(
                        cancellationToken
                    );
                timeout.CancelAfter(DigestTimeout);
                await SendDigestAsync(
                    items,
                    () =>
                    {
                        TimeSpan next = Spaced(DigestRetry, ++_digestUnknown);
                        spaced = next;
                        return next;
                    },
                    timeout.Token
                );
            }
            catch
            {
                lock (_gate)
                {
                    _armed = false;
                    if (spaced is { } next)
                    {
                        _digestDue = _time.GetUtcNow() + next;
                    }
                    Arm(spaced ?? DigestRetry);
                }
                throw;
            }
            _digestUnknown = 0;
            lock (_gate)
            {
                _digestDue = default;
                long window = Window(_time.GetUtcNow());
                foreach (Held item in items)
                {
                    _digested[item.Key] = window;
                    _heldKeys.Remove(item.Key);
                }
                // Alerts are only appended elsewhere, so the digested ones
                // are exactly the first items.Length entries.
                _held.RemoveRange(0, items.Length);
                _armed = false;
                if (_held.Count > 0)
                {
                    _heldSince = window;
                    Arm(WindowEnd(window) - _time.GetUtcNow());
                }
            }
        }
        finally
        {
            _digestLock.Release();
        }
    }

    // The wait before the next copy of a mail that may have arrived: it
    // doubles, so a server that answers too late does not fill the mailbox.
    private static TimeSpan Spaced(TimeSpan first, int copies)
    {
        TimeSpan wait = first * Math.Pow(2, Math.Min(copies, 10) - 1);
        return wait < MaxUnknownRetry ? wait : MaxUnknownRetry;
    }

    private TimeSpan SpacedAlert(string key)
    {
        lock (_gate)
        {
            long window = Window(_time.GetUtcNow());
            foreach (
                string stale in _unknown
                    .Where(entry => entry.Value.Window < window - 2)
                    .Select(entry => entry.Key)
                    .ToList()
            )
            {
                _unknown.Remove(stale);
            }
            int count = _unknown.GetValueOrDefault(key).Count + 1;
            _unknown[key] = (count, window);
            return Spaced(UnknownRetry, count);
        }
    }

    private static long Window(DateTimeOffset instant) =>
        instant.UtcTicks / TimeSpan.TicksPerHour;

    private static DateTimeOffset WindowEnd(long window) =>
        new((window + 1) * TimeSpan.TicksPerHour, TimeSpan.Zero);

    // The key of a delivery: the alert id, plus the update identity so an
    // update is not taken for its first alert.
    private static string Key(SecurityAlert alert) =>
        alert.Update
            ? string.Create(
                CultureInfo.InvariantCulture,
                $"{alert.Id:N}:u:{alert.Count}:{alert.LastSeenAt.UtcTicks}"
            )
            : alert.Id.ToString("N");

    private Admission Admit(
        SecurityAlert alert,
        out long window,
        out TimeSpan wait
    )
    {
        DateTimeOffset now = _time.GetUtcNow();
        lock (_gate)
        {
            window = Window(now);
            // The retry lands just after the hour, when the digest is out.
            wait =
                WindowEnd(window)
                - now
                + TimeSpan.FromSeconds(RandomNumberGenerator.GetInt32(3, 11));
            long current = window;
            if (window != _window)
            {
                _window = window;
                _sent = 0;
                _sentCritical = 0;
                foreach (
                    string stale in _digested
                        .Where(entry => entry.Value < current - 1)
                        .Select(entry => entry.Key)
                        .ToList()
                )
                {
                    _digested.Remove(stale);
                }
            }
            string key = Key(alert);
            if (_digested.ContainsKey(key))
            {
                return Admission.AlreadyDigested;
            }
            if (_heldKeys.Contains(key))
            {
                return Admission.Held;
            }
            ref int sent = ref Sent(alert);
            if (sent < _settings.MaxMailsPerHour)
            {
                sent++;
                return Admission.Send;
            }
            // Past the bound nothing more is held; the retry takes the normal
            // path in a later hour.
            if (_held.Count < MaxHeld)
            {
                if (_held.Count == 0)
                {
                    _heldSince = window;
                }
                _held.Add(new Held(alert, key));
                _heldKeys.Add(key);
                Arm(WindowEnd(window) - now);
            }
            return Admission.Held;
        }
    }

    private void Release(SecurityAlert alert, long window)
    {
        lock (_gate)
        {
            ref int sent = ref Sent(alert);
            if (_window == window && sent > 0)
            {
                sent--;
            }
        }
    }

    // The hour's count the alert belongs to. Caller holds the gate.
    private ref int Sent(SecurityAlert alert)
    {
        if (alert.Severity == SecuritySeverity.Critical)
        {
            return ref _sentCritical;
        }
        return ref _sent;
    }

    // Held alerts of an hour that has ended are sent before the next alert.
    // A failure is left to the timer; it must not fail the alert at hand.
    private async Task FlushEndedHourAsync(CancellationToken cancellationToken)
    {
        DateTimeOffset now = _time.GetUtcNow();
        bool ended;
        lock (_gate)
        {
            ended =
                _held.Count > 0
                && _heldSince < Window(now)
                && now >= _digestDue;
        }
        if (!ended)
        {
            return;
        }
        try
        {
            await FlushDigestAsync(cancellationToken);
        }
        catch (Exception error)
            when (!(
                    error is OperationCanceledException
                    && cancellationToken.IsCancellationRequested
                )
            )
        {
            // Retried by the timer armed in FlushDigestAsync.
        }
    }

    // Caller holds the gate.
    private void Arm(TimeSpan due)
    {
        if (_disposed || _armed)
        {
            return;
        }
        _armed = true;
        TimeSpan wait = due + TimeSpan.FromSeconds(1);
        if (wait < TimeSpan.FromSeconds(1))
        {
            wait = TimeSpan.FromSeconds(1);
        }
        if (_timer is null)
        {
            _timer = _time.CreateTimer(
                _ => _ = FlushFromTimerAsync(),
                null,
                wait,
                Timeout.InfiniteTimeSpan
            );
        }
        else
        {
            _timer.Change(wait, Timeout.InfiniteTimeSpan);
        }
    }

    private async Task FlushFromTimerAsync()
    {
        try
        {
            await FlushDigestAsync(CancellationToken.None);
        }
        catch (Exception)
        {
            // FlushDigestAsync kept the alerts and armed the retry.
        }
    }

    private async Task SendAlertAsync(
        SecurityAlert alert,
        CancellationToken cancellationToken
    )
    {
        Dictionary<string, string> values = new()
        {
            ["severity"] = alert.Severity.ToString(),
            ["rule"] = Text(alert.Rule, 128),
            ["firstSeen"] = Instant(alert.FirstSeenAt),
            ["lastSeen"] = Instant(alert.LastSeenAt),
            ["count"] = alert.Count.ToString(CultureInfo.InvariantCulture),
            ["placement"] = Text(alert.PlacementKey, 128),
            ["source"] = _settings.IncludeSourceAddress
                ? Text(alert.SourceAddress, 128)
                : "",
            ["detail"] = Text(alert.Detail, 500),
            ["drillRun"] = alert.Drill
                ? (alert.DrillRunId?.ToString("D") ?? "-")
                : "",
        };
        (string subject, string body) = MailAlertTemplates.Render(
            alert.Update ? "update" : "alert",
            _settings.Culture,
            values
        );
        string key = Key(alert);
        await SubmitAsync(
            alert.Drill ? "[DRILL] " + subject : subject,
            body,
            () => SpacedAlert(key),
            cancellationToken
        );
        lock (_gate)
        {
            _unknown.Remove(key);
        }
    }

    private Task SendDigestAsync(
        Held[] items,
        Func<TimeSpan> unknown,
        CancellationToken cancellationToken
    )
    {
        string lines = string.Join(
            '\n',
            items
                .OrderByDescending(item => item.Alert.Severity)
                .ThenBy(item => item.Alert.FirstSeenAt)
                .Take(MaxDigestEntries)
                .Select(item =>
                    string.Join(
                        ' ',
                        new[]
                        {
                            "[" + item.Alert.Severity + "]",
                            Text(item.Alert.Rule, 128),
                            "x"
                                + item.Alert.Count.ToString(
                                    CultureInfo.InvariantCulture
                                ),
                            Instant(item.Alert.FirstSeenAt),
                            Text(item.Alert.PlacementKey, 128),
                            _settings.IncludeSourceAddress
                                ? Text(item.Alert.SourceAddress, 128)
                                : "",
                        }.Where(part => part.Length > 0)
                    )
                )
        );
        int overflow = Math.Max(0, items.Length - MaxDigestEntries);
        (string subject, string body) = MailAlertTemplates.Render(
            "digest",
            _settings.Culture,
            new Dictionary<string, string>
            {
                ["total"] = items.Length.ToString(CultureInfo.InvariantCulture),
                ["lines"] = lines,
                ["more"] =
                    overflow > 0
                        ? "+" + overflow.ToString(CultureInfo.InvariantCulture)
                        : "",
            }
        );
        return SubmitAsync(subject, body, unknown, cancellationToken);
    }

    private async Task SubmitAsync(
        string subject,
        string body,
        Func<TimeSpan> unknown,
        CancellationToken cancellationToken
    )
    {
        OutgoingMail mail = new(
            Guid.NewGuid().ToString("N") + "@" + _settings.MessageIdDomain,
            _settings.Sender,
            _settings.Recipients,
            Text(subject, 200),
            body
        );
        await using AsyncServiceScope scope = _scopes.CreateAsyncScope();
        IMailTransport transport =
            scope.ServiceProvider.GetService<IMailTransport>()
            ?? throw new InvalidOperationException(
                "The mail alert sink needs an IMailTransport; register one of AddTasselliMail, AddTasselliGraphSystemMail or AddTasselliGoogleSystemMail."
            );
        try
        {
            await transport.SubmitAsync(mail, cancellationToken);
        }
        catch (MailSubmissionException error)
            when (error.Failure
                    is MailFailure.Unavailable
                        or MailFailure.Throttled
                        or MailFailure.UnknownOutcome
            )
        {
            TimeSpan? wait = error.RetryAfter;
            if (error.Failure == MailFailure.UnknownOutcome)
            {
                TimeSpan spaced = unknown();
                wait = wait > spaced ? wait : spaced;
            }
            throw new AlertDeliveryRetryException(wait, error.StatusCode);
        }
    }

    // Unsafe characters become spaces so a value cannot add a header, a line or
    // a bidirectional override to the mail; the length is bounded.
    private static string Text(string? value, int max)
    {
        if (string.IsNullOrEmpty(value))
        {
            return "";
        }
        string bounded = value.Length > max ? value[..max] : value;
        return string.Create(bounded.Length, bounded, static (span, source) =>
        {
            for (int i = 0; i < source.Length; i++)
            {
                span[i] = Unsafe(source[i]) ? ' ' : source[i];
            }
        });
    }

    // Control characters, Unicode format characters (such as U+202E) and the
    // line and paragraph separators.
    private static bool Unsafe(char c) =>
        char.IsControl(c)
        || CharUnicodeInfo.GetUnicodeCategory(c)
            is UnicodeCategory.Format
                or UnicodeCategory.LineSeparator
                or UnicodeCategory.ParagraphSeparator;

    private static string Instant(DateTimeOffset value) =>
        value.UtcDateTime.ToString(
            "yyyy-MM-dd HH:mm 'UTC'",
            CultureInfo.InvariantCulture
        );

    private readonly record struct Held(SecurityAlert Alert, string Key);

    private enum Admission
    {
        Send,
        Held,
        AlreadyDigested,
    }
}
