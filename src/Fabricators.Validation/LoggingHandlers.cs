using Fabricators.Application.Messaging;
using Fabricators.Kernel.Common;
using Microsoft.Extensions.Logging;

namespace Fabricators.Validation;

/// <summary>
/// Log category and messages shared by the logging decorators. Failure and
/// Problem are server faults (Error); NotFound is a normal client outcome
/// (Debug); every other error type is a client error (Warning). A thrown
/// exception is logged by type and rethrown. Only the
/// error code and type are logged, never the request or the description.
/// </summary>
internal sealed partial class HandlerLog(ILogger<HandlerLog> logger)
{
    public async Task<T> RunAsync<T>(
        string kind,
        string name,
        Func<Task<T>> handle
    )
        where T : Result
    {
        Started(logger, kind, name);
        T result;
        try
        {
            result = await handle();
        }
        catch (OperationCanceledException)
        {
            Cancelled(logger, kind, name);
            throw;
        }
        catch (Exception exception)
        {
            Faulted(logger, kind, name, exception.GetType().Name);
            throw;
        }
        if (result.IsSuccess)
        {
            Completed(logger, kind, name);
        }
        else if (result.Error.Type is ErrorType.Failure or ErrorType.Problem)
        {
            ServerError(
                logger,
                kind,
                name,
                result.Error.Code,
                result.Error.Type
            );
        }
        else if (result.Error.Type is ErrorType.NotFound)
        {
            NotFound(logger, kind, name, result.Error.Code, result.Error.Type);
        }
        else
        {
            ClientError(
                logger,
                kind,
                name,
                result.Error.Code,
                result.Error.Type
            );
        }
        return result;
    }

    [LoggerMessage(
        Level = LogLevel.Information,
        Message = "Processing {Kind} {Name}"
    )]
    private static partial void Started(
        ILogger logger,
        string kind,
        string name
    );

    [LoggerMessage(
        Level = LogLevel.Error,
        Message = "Faulted {Kind} {Name} ({ErrorType})"
    )]
    private static partial void Faulted(
        ILogger logger,
        string kind,
        string name,
        string errorType
    );

    [LoggerMessage(Level = LogLevel.Debug, Message = "Cancelled {Kind} {Name}")]
    private static partial void Cancelled(
        ILogger logger,
        string kind,
        string name
    );

    [LoggerMessage(
        Level = LogLevel.Information,
        Message = "Completed {Kind} {Name}"
    )]
    private static partial void Completed(
        ILogger logger,
        string kind,
        string name
    );

    [LoggerMessage(
        Level = LogLevel.Error,
        Message = "Completed {Kind} {Name} with error {ErrorCode} ({ErrorType})"
    )]
    private static partial void ServerError(
        ILogger logger,
        string kind,
        string name,
        string errorCode,
        ErrorType errorType
    );

    [LoggerMessage(
        Level = LogLevel.Debug,
        Message = "Completed {Kind} {Name} with error {ErrorCode} ({ErrorType})"
    )]
    private static partial void NotFound(
        ILogger logger,
        string kind,
        string name,
        string errorCode,
        ErrorType errorType
    );

    [LoggerMessage(
        Level = LogLevel.Warning,
        Message = "Completed {Kind} {Name} with error {ErrorCode} ({ErrorType})"
    )]
    private static partial void ClientError(
        ILogger logger,
        string kind,
        string name,
        string errorCode,
        ErrorType errorType
    );
}

internal sealed class LoggingCommandHandler<TCommand>(
    ICommandHandler<TCommand> inner,
    HandlerLog log
) : ICommandHandler<TCommand>
    where TCommand : ICommand
{
    public Task<Result> Handle(
        TCommand command,
        CancellationToken cancellationToken
    ) =>
        log.RunAsync("command", typeof(TCommand).Name, () =>
            inner.Handle(command, cancellationToken)
        );
}

internal sealed class LoggingCommandHandler<TCommand, TResponse>(
    ICommandHandler<TCommand, TResponse> inner,
    HandlerLog log
) : ICommandHandler<TCommand, TResponse>
    where TCommand : ICommand<TResponse>
{
    public Task<Result<TResponse>> Handle(
        TCommand command,
        CancellationToken cancellationToken
    ) =>
        log.RunAsync("command", typeof(TCommand).Name, () =>
            inner.Handle(command, cancellationToken)
        );
}

internal sealed class LoggingQueryHandler<TQuery, TResponse>(
    IQueryHandler<TQuery, TResponse> inner,
    HandlerLog log
) : IQueryHandler<TQuery, TResponse>
    where TQuery : IQuery<TResponse>
{
    public Task<Result<TResponse>> Handle(
        TQuery query,
        CancellationToken cancellationToken
    ) =>
        log.RunAsync("query", typeof(TQuery).Name, () =>
            inner.Handle(query, cancellationToken)
        );
}
