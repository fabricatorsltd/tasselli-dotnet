using System.Globalization;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace Tasselli.Authentication;

/// <summary>
/// How many password checks fit in memory (RFC 0016). The work memory of a
/// check is native, so the heap limit does not count it.
/// </summary>
internal static class PasswordGate
{
    public const int MaximumSlots = 64;

    private const long Mebibyte = 1024 * 1024;

    // What the default hasher takes: m=19456 KiB.
    private const long DefaultSlot = 19 * Mebibyte;

    // The part of the managed budget hashing may take outside the heap.
    private const int BudgetShare = 8;

    /// <summary>The heap limit when there is one, else the physical memory.</summary>
    public static long Budget() =>
        GC.GetGCMemoryInfo().TotalAvailableMemoryBytes;

    /// <summary>The bytes one check takes; an unknown login costs one check of the dummy.</summary>
    public static long Slot(string? dummyHash)
    {
        const string Memory = "$m=";
        ReadOnlySpan<char> text = dummyHash;
        int start = text.IndexOf(Memory, StringComparison.Ordinal);
        if (!text.StartsWith("$argon2", StringComparison.Ordinal) || start < 0)
        {
            return DefaultSlot;
        }
        text = text[(start + Memory.Length)..];
        int end = text.IndexOf(',');
        return int.TryParse(
            end < 0 ? text : text[..end],
            NumberStyles.None,
            CultureInfo.InvariantCulture,
            out int kibibytes
        )
            ? Math.Max(DefaultSlot, kibibytes * 1024L)
            : DefaultSlot;
    }

    public static long Fitting(long budget, long slot) =>
        budget / BudgetShare / slot;

    public static int Default(int processors, long budget, long slot)
    {
        int bounded = Math.Clamp(processors, 1, MaximumSlots);
        return budget / BudgetShare == 0
            ? bounded
            : (int)Math.Max(1, Math.Min(bounded, Fitting(budget, slot)));
    }

    /// <summary>Always true: a gate that does not fit is logged, not refused.</summary>
    public static bool Report(
        PasswordCredentialOptions options,
        IServiceProvider provider
    )
    {
        provider
            .GetRequiredService<PasswordGateNotice>()
            .Report(options, provider.GetService<ILoggerFactory>());
        return true;
    }
}

/// <summary>Logs once per container, since options can be validated again.</summary>
internal sealed partial class PasswordGateNotice(Func<long> budget)
{
    private int _reported;

    public void Report(
        PasswordCredentialOptions options,
        ILoggerFactory? loggers
    )
    {
        int slots = options.MaximumConcurrentVerifications;
        long available = budget();
        long slot = PasswordGate.Slot(options.DummyHash);
        long fitting = PasswordGate.Fitting(available, slot);
        // Without a budget there is nothing to compare with, and a value
        // outside the range already stops the host.
        if (
            loggers is null
            || available <= 0
            || slots is < 1 or > PasswordGate.MaximumSlots
            || slots <= fitting
            || Interlocked.Exchange(ref _reported, 1) != 0
        )
        {
            return;
        }
        ILogger logger = loggers.CreateLogger(
            "Tasselli.Authentication.Passwords"
        );
        // Rounded up, so the message never understates a check.
        long mebibytes = (slot + 1024 * 1024 - 1) / (1024 * 1024);
        if (fitting == 0)
        {
            NoneFits(logger, mebibytes);
        }
        else
        {
            TooMany(logger, slots, fitting, mebibytes);
        }
    }

    [LoggerMessage(
        Level = LogLevel.Warning,
        Message = "PasswordCredentialOptions.MaximumConcurrentVerifications is {Configured}, but at {Mebibytes} MiB each only {Fitting} password checks fit in the native memory left beside the heap, an eighth of the memory .NET reports. A burst of logins can end the process. Set it to {Fitting} or less, or give the container more memory."
    )]
    private static partial void TooMany(
        ILogger logger,
        int configured,
        long fitting,
        long mebibytes
    );

    [LoggerMessage(
        Level = LogLevel.Warning,
        Message = "One password check takes {Mebibytes} MiB of native memory, which does not fit in what is left beside the heap, an eighth of the memory .NET reports. A login can end the process. Give the container more memory."
    )]
    private static partial void NoneFits(ILogger logger, long mebibytes);
}
