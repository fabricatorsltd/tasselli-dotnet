using System.Diagnostics;
using System.Diagnostics.Metrics;
using Microsoft.Extensions.Logging;

namespace Tasselli.Infrastructure.Search;

// No span, tag, log line or metric carries the query, the residual, an
// interpreter's output, a result title or id, a subject or a scope. Provider
// and interpreter ids come from the startup catalog, so they form a closed set
// of at most 48 values; only allowed and enabled providers are ever named.
internal static partial class SearchTelemetry
{
    public const string Name = "Tasselli.Search";

    public static readonly ActivitySource Source = new(Name);

    public static readonly Meter Meter = new(Name);

    public static readonly Counter<long> Requests = Meter.CreateCounter<long>(
        "tasselli.search.requests",
        description: "Searches by outcome (success, refused, failed or cancelled) and error code."
    );

    public static readonly Histogram<double> Duration =
        Meter.CreateHistogram<double>(
            "tasselli.search.duration",
            unit: "s",
            description: "Search duration by outcome and error code."
        );

    public static readonly Counter<long> ProviderCalls =
        Meter.CreateCounter<long>(
            "tasselli.search.provider.calls",
            description: "Provider calls by provider and outcome."
        );

    public static readonly Histogram<double> ProviderDuration =
        Meter.CreateHistogram<double>(
            "tasselli.search.provider.duration",
            unit: "s",
            description: "Provider call duration by provider and outcome."
        );

    public static readonly Counter<long> ProviderAbandoned =
        Meter.CreateCounter<long>(
            "tasselli.search.provider.abandoned",
            description: "Provider calls abandoned at their timeout or the deadline, by provider."
        );

    public static readonly Counter<long> ProviderSkipped =
        Meter.CreateCounter<long>(
            "tasselli.search.provider.skipped",
            description: "Providers skipped, by provider and reason: bulkhead, breaker or initializer."
        );

    public static readonly Counter<long> InvalidHits =
        Meter.CreateCounter<long>(
            "tasselli.search.invalid_hits",
            description: "Hits dropped for breaking a rule, by provider."
        );

    public static readonly Counter<long> InterpreterFailures =
        Meter.CreateCounter<long>(
            "tasselli.search.interpreter.failures",
            description: "Interpreters that threw, by interpreter."
        );

    public static readonly Counter<long> InterpreterSlow =
        Meter.CreateCounter<long>(
            "tasselli.search.interpreter.slow",
            description: "Interpreter calls over InterpreterBudget, by interpreter."
        );

    public static readonly Counter<long> OptionsRejected =
        Meter.CreateCounter<long>(
            "tasselli.search.options.rejected",
            description: "Option reloads rejected for an invalid value; the last valid snapshot stays."
        );

    public static KeyValuePair<string, object?> Provider(string id) =>
        new("tasselli.search.provider", id);

    public static KeyValuePair<string, object?> ProviderOutcome(
        string outcome
    ) => new("tasselli.search.provider.outcome", outcome);

    [LoggerMessage(
        EventId = 1,
        Level = LogLevel.Warning,
        Message = "The search provider {Provider} failed with {ErrorType}."
    )]
    public static partial void ProviderFailed(
        ILogger logger,
        string provider,
        string errorType
    );

    [LoggerMessage(
        EventId = 2,
        Level = LogLevel.Warning,
        Message = "The search {Part} failed with {ErrorType}."
    )]
    public static partial void PartFailed(
        ILogger logger,
        string part,
        string errorType
    );

    [LoggerMessage(
        EventId = 3,
        Level = LogLevel.Warning,
        Message = "The search {Part} timed out."
    )]
    public static partial void PartTimedOut(ILogger logger, string part);

    [LoggerMessage(
        EventId = 4,
        Level = LogLevel.Warning,
        Message = "The search interpreter {Interpreter} failed with {ErrorType}."
    )]
    public static partial void InterpreterThrew(
        ILogger logger,
        string interpreter,
        string errorType
    );

    [LoggerMessage(
        EventId = 5,
        Level = LogLevel.Warning,
        Message = "The search interpreter {Interpreter} took longer than InterpreterBudget."
    )]
    public static partial void InterpreterWasSlow(
        ILogger logger,
        string interpreter
    );

    [LoggerMessage(
        EventId = 6,
        Level = LogLevel.Warning,
        Message = "A search options reload was rejected, and the last valid options stay: {Members}."
    )]
    public static partial void OptionsRejectedWarning(
        ILogger logger,
        string members
    );

    [LoggerMessage(
        EventId = 7,
        Level = LogLevel.Warning,
        Message = "A search options reload dropped the key {Key} of {Member}: no registered provider has that id."
    )]
    public static partial void OptionsKeyDropped(
        ILogger logger,
        string key,
        string member
    );

    [LoggerMessage(
        EventId = 8,
        Level = LogLevel.Warning,
        Message = "A search options reload changed {Members}, which a restart applies; the running sizes stay."
    )]
    public static partial void OptionsNeedRestart(
        ILogger logger,
        string members
    );
}
