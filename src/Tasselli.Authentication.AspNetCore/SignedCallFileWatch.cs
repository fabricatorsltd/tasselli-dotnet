using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Security.Detection;

namespace Tasselli.Authentication.AspNetCore;

// Reads the files of signed calls at start, where a fault stops the start, and
// then every minute, where a fault changes nothing and is reported. A host has
// one for the files of its receiver, or one for those of its signer and all
// its clients, so that one log entry shows everything in use.
internal sealed class SignedCallFileWatch(
    IReadOnlyList<SignedCallFile> files,
    TimeProvider time,
    ILogger<SignedCallFileWatch> logger,
    ISecuritySignalWriter? signals
) : BackgroundService, IHostedLifecycleService
{
    internal const string Rule = "tasselli.signed-call.keys";

    internal static readonly TimeSpan Interval = TimeSpan.FromMinutes(1);
    internal static readonly TimeSpan Confirmation = TimeSpan.FromSeconds(5);

    private static readonly TimeSpan FaultReminder = TimeSpan.FromHours(1);
    private static readonly TimeSpan KeysReminder = TimeSpan.FromDays(1);

    private readonly Watched[] _files =
    [
        .. files.Select(file => new Watched(file)),
    ];

    private long _keysLoggedAt;

    // Register it with AddSingleton<IHostedService>(services => From(...)):
    // AddHostedService keeps one for each type and drops a second one
    // silently. files are the instances that the check or the signer reads.
    public static SignedCallFileWatch From(
        IServiceProvider services,
        IReadOnlyList<SignedCallFile> files
    ) =>
        new(
            files,
            services.GetRequiredService<TimeProvider>(),
            services.GetRequiredService<ILogger<SignedCallFileWatch>>(),
            services.GetService<ISecuritySignalWriter>()
        );

    // Before any server of the host listens.
    public Task StartingAsync(CancellationToken cancellationToken)
    {
        foreach (Watched watched in _files)
        {
            watched.File.Load();
            WarnWhenReadable(watched);
        }
        LogKeys();
        return Task.CompletedTask;
    }

    public Task StartedAsync(CancellationToken cancellationToken) =>
        Task.CompletedTask;

    public Task StoppingAsync(CancellationToken cancellationToken) =>
        Task.CompletedTask;

    public Task StoppedAsync(CancellationToken cancellationToken) =>
        Task.CompletedTask;

    // One look at every file. Those that changed are read again after five
    // seconds, all together.
    internal async Task CheckAsync(CancellationToken cancellationToken)
    {
        Watched[] changed =
        [
            .. _files.Where(watched => watched.File.HasChanged()),
        ];
        if (changed.Length > 0)
        {
            await Task.Delay(Confirmation, time, cancellationToken);
        }
        bool news = false;
        foreach (Watched watched in changed)
        {
            news |= watched.File.Confirm() == SignedCallFileState.Replaced;
        }
        foreach (Watched watched in _files)
        {
            WarnWhenReadable(watched);
            news |= ReportFault(watched);
        }
        if (news || time.GetElapsedTime(_keysLoggedAt) >= KeysReminder)
        {
            LogKeys();
        }
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await Task.Delay(Interval, time, stoppingToken);
                await CheckAsync(stoppingToken);
            }
            catch (OperationCanceledException)
                when (stoppingToken.IsCancellationRequested)
            {
                // Normal host shutdown.
            }
#pragma warning disable CA1031 // A log provider that throws must not end the reading: a key could then no longer be withdrawn.
            catch (Exception) { }
#pragma warning restore CA1031
        }
    }

    // True when a fault is over, so that the log shows the keys once more.
    private bool ReportFault(Watched watched)
    {
        if (watched.File.Fault is not { } fault)
        {
            bool repaired = watched.Fault is not null;
            watched.Fault = null;
            return repaired;
        }
        long now = time.GetTimestamp();
        if (watched.Fault is null)
        {
            watched.Since = now;
            watched.Signalled = false;
        }
        if (
            watched.Fault != fault
            || time.GetElapsedTime(watched.LoggedAt, now) >= FaultReminder
        )
        {
            watched.Fault = fault;
            watched.LoggedAt = now;
            SignedCallFileLog.Fault(logger, fault);
        }
        if (
            watched.File.HoldsKeys
            && !watched.Signalled
            && time.GetElapsedTime(watched.Since, now) >= FaultReminder
        )
        {
            watched.Signalled = true;
            Signal(fault);
        }
        return false;
    }

    private void Signal(string fault)
    {
        try
        {
            signals?.TryWrite(
                new SecuritySignal(
                    Guid.NewGuid(),
                    Rule,
                    SecuritySeverity.Medium,
                    time.GetUtcNow()
                )
                {
                    Detail = fault,
                }
            );
        }
#pragma warning disable CA1031 // A broken writer never stops the reading; the writer counts what it refuses.
        catch (Exception) { }
#pragma warning restore CA1031
    }

    private void WarnWhenReadable(Watched watched)
    {
        bool readable =
            watched.File is { IsSecret: true, ReadableByOthers: true };
        if (readable && !watched.Readable)
        {
            SignedCallFileLog.Readable(logger, watched.File.Path);
        }
        watched.Readable = readable;
    }

    private void LogKeys()
    {
        _keysLoggedAt = time.GetTimestamp();
        if (logger.IsEnabled(LogLevel.Information))
        {
            string keys = string.Join(
                "; ",
                _files.Select(watched => watched.File.Describe())
            );
            SignedCallFileLog.Keys(logger, keys);
        }
    }

    private sealed class Watched(SignedCallFile file)
    {
        public SignedCallFile File => file;

        // The fault in the last entry; null while the file is good.
        public string? Fault { get; set; }

        public long Since { get; set; }

        public long LoggedAt { get; set; }

        public bool Signalled { get; set; }

        public bool Readable { get; set; }
    }
}

internal static partial class SignedCallFileLog
{
    [LoggerMessage(
        Level = LogLevel.Information,
        Message = "Signed calls use these keys: {Keys}"
    )]
    internal static partial void Keys(ILogger logger, string keys);

    [LoggerMessage(
        Level = LogLevel.Error,
        Message = "{Fault} Signed calls go on with what was read before. Repair the file before the next restart, which it would stop."
    )]
    internal static partial void Fault(ILogger logger, string fault);

    [LoggerMessage(
        Level = LogLevel.Warning,
        Message = "Every user of this system can read the private key for signed calls in '{Path}'."
    )]
    internal static partial void Readable(ILogger logger, string path);
}
