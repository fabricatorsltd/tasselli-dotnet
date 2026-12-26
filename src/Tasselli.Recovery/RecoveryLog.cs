using System.Text;
using Microsoft.Extensions.Logging;

namespace Tasselli.Recovery;

// An error is logged as its types and stack traces. The exception never goes to
// the logger, which would write its message: that can hold an address or a key.
internal static partial class RecoveryLog
{
    public static void StepFailed(ILogger logger, string step, Exception error)
    {
        if (logger.IsEnabled(LogLevel.Error))
        {
            StepFailed(logger, step, Describe(error));
        }
    }

    public static void HistoryFailed(ILogger logger, Exception error)
    {
        if (logger.IsEnabled(LogLevel.Error))
        {
            HistoryFailed(logger, Describe(error));
        }
    }

    [LoggerMessage(
        Level = LogLevel.Warning,
        Message = "The database is at the recovery generation {Generation} and this process still expects {Expected}. Update its configuration: with the old number it would not notice the next restore."
    )]
    public static partial void Newer(
        ILogger logger,
        int generation,
        int expected
    );

    [LoggerMessage(
        Level = LogLevel.Error,
        Message = "The recovery step {Step} failed with {Error}"
    )]
    private static partial void StepFailed(
        ILogger logger,
        string step,
        string error
    );

    [LoggerMessage(
        Level = LogLevel.Error,
        Message = "The history of the recovery could not be read: {Error}"
    )]
    private static partial void HistoryFailed(ILogger logger, string error);

    private static string Describe(Exception error)
    {
        var text = new StringBuilder();
        Describe(text, error);
        return text.ToString();
    }

    private static void Describe(StringBuilder text, Exception error)
    {
        text.AppendLine(error.GetType().ToString());
        if (error.StackTrace is { } stack)
        {
            text.AppendLine(stack);
        }
        foreach (
            Exception cause in error is AggregateException several
                ? several.InnerExceptions
                : [.. new[] { error.InnerException }.OfType<Exception>()]
        )
        {
            text.Append("caused by ");
            Describe(text, cause);
        }
    }
}
