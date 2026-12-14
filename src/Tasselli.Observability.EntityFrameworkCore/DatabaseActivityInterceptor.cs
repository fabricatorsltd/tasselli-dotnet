using System.Data.Common;
using System.Diagnostics;
using System.Runtime.CompilerServices;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;

namespace Tasselli.Observability.EntityFrameworkCore;

/// <summary>
/// Records one Tasselli.Database span per EF Core command. The span
/// carries only the database system, the operation when EF Core knows it and,
/// on failure, the exception type. It never reads the command text or its
/// parameters, so it works on every relational provider.
/// </summary>
public sealed class DatabaseActivityInterceptor
    : DbCommandInterceptor,
        IDbConnectionInterceptor
{
    // The error.type of a span whose command never reached its execute call.
    private const string Abandoned = "abandoned";

    private static readonly ActivitySource Source = new(
        ObservabilityRegistration.DatabaseSourceName
    );

    // Shared by every instance, so a second interceptor in the same context
    // finds the span of the first instead of starting another.
    private static readonly ConditionalWeakTable<object, Activity> Commands =
    [];

    // The command whose span started in CommandInitialized and has not run.
    private static readonly ConditionalWeakTable<
        DbConnection,
        Pending
    > Opening = [];

    // The span starts here, not in the Executing events: EF Core raises this
    // one synchronously inside ExecuteReaderAsync and the others, so the
    // driver call runs under the span even when two or more interceptors
    // make EF Core await the Executing events in a composite.
    public override DbCommand CommandInitialized(
        CommandEndEventData eventData,
        DbCommand result
    )
    {
        if (
            eventData.ExecuteMethod
            is not (
                DbCommandMethod.ExecuteReader
                or DbCommandMethod.ExecuteNonQuery
                or DbCommandMethod.ExecuteScalar
            )
        )
        {
            return result;
        }
        DbConnection connection = eventData.Connection;
        if (Opening.TryGetValue(connection, out Pending? pending))
        {
            if (pending.Id == eventData.CommandId)
            {
                Adopt(connection, pending, result);
                return result;
            }
            // An exception between this event and the execute call of the
            // previous command, such as a later interceptor throwing, left
            // its span open.
            Opening.Remove(connection);
            End(pending.Command, Abandoned);
        }
        Start(result, eventData.Context, eventData.CommandSource);
        Opening.AddOrUpdate(
            connection,
            new Pending(result, eventData.CommandId)
        );
        return result;
    }

    public override InterceptionResult<DbDataReader> ReaderExecuting(
        DbCommand command,
        CommandEventData eventData,
        InterceptionResult<DbDataReader> result
    )
    {
        Executing(command, eventData);
        return result;
    }

    public override ValueTask<
        InterceptionResult<DbDataReader>
    > ReaderExecutingAsync(
        DbCommand command,
        CommandEventData eventData,
        InterceptionResult<DbDataReader> result,
        CancellationToken cancellationToken = default
    )
    {
        Executing(command, eventData);
        return ValueTask.FromResult(result);
    }

    public override InterceptionResult<int> NonQueryExecuting(
        DbCommand command,
        CommandEventData eventData,
        InterceptionResult<int> result
    )
    {
        Executing(command, eventData);
        return result;
    }

    public override ValueTask<InterceptionResult<int>> NonQueryExecutingAsync(
        DbCommand command,
        CommandEventData eventData,
        InterceptionResult<int> result,
        CancellationToken cancellationToken = default
    )
    {
        Executing(command, eventData);
        return ValueTask.FromResult(result);
    }

    public override InterceptionResult<object> ScalarExecuting(
        DbCommand command,
        CommandEventData eventData,
        InterceptionResult<object> result
    )
    {
        Executing(command, eventData);
        return result;
    }

    public override ValueTask<InterceptionResult<object>> ScalarExecutingAsync(
        DbCommand command,
        CommandEventData eventData,
        InterceptionResult<object> result,
        CancellationToken cancellationToken = default
    )
    {
        Executing(command, eventData);
        return ValueTask.FromResult(result);
    }

    public override int NonQueryExecuted(
        DbCommand command,
        CommandExecutedEventData eventData,
        int result
    )
    {
        End(command, eventData, null);
        return result;
    }

    public override ValueTask<int> NonQueryExecutedAsync(
        DbCommand command,
        CommandExecutedEventData eventData,
        int result,
        CancellationToken cancellationToken = default
    )
    {
        End(command, eventData, null);
        return ValueTask.FromResult(result);
    }

    public override object? ScalarExecuted(
        DbCommand command,
        CommandExecutedEventData eventData,
        object? result
    )
    {
        End(command, eventData, null);
        return result;
    }

    public override ValueTask<object?> ScalarExecutedAsync(
        DbCommand command,
        CommandExecutedEventData eventData,
        object? result,
        CancellationToken cancellationToken = default
    )
    {
        End(command, eventData, null);
        return ValueTask.FromResult(result);
    }

    public override InterceptionResult DataReaderClosing(
        DbCommand command,
        DataReaderClosingEventData eventData,
        InterceptionResult result
    )
    {
        End(command, eventData.CommandId, null);
        return result;
    }

    public override ValueTask<InterceptionResult> DataReaderClosingAsync(
        DbCommand command,
        DataReaderClosingEventData eventData,
        InterceptionResult result
    )
    {
        End(command, eventData.CommandId, null);
        return ValueTask.FromResult(result);
    }

    public override InterceptionResult DataReaderDisposing(
        DbCommand command,
        DataReaderDisposingEventData eventData,
        InterceptionResult result
    )
    {
        End(command, eventData.CommandId, null);
        return result;
    }

    public override void CommandFailed(
        DbCommand command,
        CommandErrorEventData eventData
    ) => End(command, eventData, ErrorType(eventData.Exception));

    public override Task CommandFailedAsync(
        DbCommand command,
        CommandErrorEventData eventData,
        CancellationToken cancellationToken = default
    )
    {
        End(command, eventData, ErrorType(eventData.Exception));
        return Task.CompletedTask;
    }

    public override void CommandCanceled(
        DbCommand command,
        CommandEndEventData eventData
    ) => End(command, eventData, nameof(OperationCanceledException));

    public override Task CommandCanceledAsync(
        DbCommand command,
        CommandEndEventData eventData,
        CancellationToken cancellationToken = default
    )
    {
        End(command, eventData, nameof(OperationCanceledException));
        return Task.CompletedTask;
    }

    void IDbConnectionInterceptor.ConnectionFailed(
        DbConnection connection,
        ConnectionErrorEventData eventData
    ) => EndOpening(connection, ErrorType(eventData.Exception));

    Task IDbConnectionInterceptor.ConnectionFailedAsync(
        DbConnection connection,
        ConnectionErrorEventData eventData,
        CancellationToken cancellationToken
    )
    {
        EndOpening(connection, ErrorType(eventData.Exception));
        return Task.CompletedTask;
    }

    void IDbConnectionInterceptor.ConnectionCanceled(
        DbConnection connection,
        ConnectionEndEventData eventData
    ) => EndOpening(connection, nameof(OperationCanceledException));

    Task IDbConnectionInterceptor.ConnectionCanceledAsync(
        DbConnection connection,
        ConnectionEndEventData eventData,
        CancellationToken cancellationToken
    )
    {
        EndOpening(connection, nameof(OperationCanceledException));
        return Task.CompletedTask;
    }

    // A command that never reached its execute call, such as one whose
    // connection failed to open outside EF Core's open handler, ends when its
    // connection closes or is disposed.
    InterceptionResult IDbConnectionInterceptor.ConnectionClosing(
        DbConnection connection,
        ConnectionEventData eventData,
        InterceptionResult result
    )
    {
        EndOpening(connection, Abandoned);
        return result;
    }

    ValueTask<InterceptionResult> IDbConnectionInterceptor.ConnectionClosingAsync(
        DbConnection connection,
        ConnectionEventData eventData,
        InterceptionResult result
    )
    {
        EndOpening(connection, Abandoned);
        return ValueTask.FromResult(result);
    }

    InterceptionResult IDbConnectionInterceptor.ConnectionDisposing(
        DbConnection connection,
        ConnectionEventData eventData,
        InterceptionResult result
    )
    {
        EndOpening(connection, Abandoned);
        return result;
    }

    ValueTask<InterceptionResult> IDbConnectionInterceptor.ConnectionDisposingAsync(
        DbConnection connection,
        ConnectionEventData eventData,
        InterceptionResult result
    )
    {
        EndOpening(connection, Abandoned);
        return ValueTask.FromResult(result);
    }

    internal static string SystemName(string? provider) =>
        provider switch
        {
            "Microsoft.EntityFrameworkCore.Sqlite" => "sqlite",
            "Npgsql.EntityFrameworkCore.PostgreSQL" => "postgresql",
            "Microsoft.EntityFrameworkCore.SqlServer" => "microsoft.sql_server",
            _ => "other_sql",
        };

#pragma warning disable CS0618 // BulkUpdate is the name older EF Core versions use.
    internal static string? Operation(CommandSource source) =>
        source switch
        {
            CommandSource.LinqQuery => "SELECT",
            CommandSource.ExecuteUpdate or CommandSource.BulkUpdate => "UPDATE",
            CommandSource.ExecuteDelete => "DELETE",
            _ => null,
        };
#pragma warning restore CS0618

    private static string ErrorType(Exception exception) =>
        exception is OperationCanceledException
            ? nameof(OperationCanceledException)
            : exception.GetType().Name;

    // Normally a no-op: the span started in CommandInitialized. A later
    // interceptor may have replaced the command there; its span moves over.
    private static void Executing(DbCommand command, CommandEventData eventData)
    {
        DbConnection connection = eventData.Connection;
        if (Opening.TryGetValue(connection, out Pending? pending))
        {
            if (pending.Id == eventData.CommandId)
            {
                Adopt(connection, pending, command);
            }
            else
            {
                End(pending.Command, Abandoned);
            }
            Opening.Remove(connection);
        }
        if (!Commands.TryGetValue(command, out _))
        {
            Start(command, eventData.Context, eventData.CommandSource);
        }
    }

    private static void Adopt(
        DbConnection connection,
        Pending pending,
        DbCommand command
    )
    {
        if (ReferenceEquals(pending.Command, command))
        {
            return;
        }
        if (Commands.TryGetValue(pending.Command, out Activity? activity))
        {
            Commands.Remove(pending.Command);
            End(command, null);
            Commands.Add(command, activity);
        }
        Opening.AddOrUpdate(connection, pending with { Command = command });
    }

    // An interceptor before this one may throw in its Executing event after
    // a later one replaced the command, so Executing never moved the span:
    // move it now, or the command would end with no span to end.
    private static void End(
        DbCommand command,
        CommandEventData eventData,
        string? errorType
    ) => End(command, eventData.Connection, eventData.CommandId, errorType);

    private static void End(
        DbCommand command,
        Guid commandId,
        string? errorType
    ) => End(command, command.Connection, commandId, errorType);

    private static void End(
        DbCommand command,
        DbConnection? connection,
        Guid commandId,
        string? errorType
    )
    {
        if (
            connection is not null
            && Opening.TryGetValue(connection, out Pending? pending)
            && pending.Id == commandId
        )
        {
            Adopt(connection, pending, command);
            Opening.Remove(connection);
        }
        End(command, errorType);
    }

    // A non-query or scalar command opens its connection after
    // CommandInitialized; when that open fails no command event follows.
    private static void EndOpening(DbConnection connection, string errorType)
    {
        if (Opening.TryGetValue(connection, out Pending? pending))
        {
            Opening.Remove(connection);
            End(pending.Command, errorType);
        }
    }

    private static void Start(
        DbCommand command,
        DbContext? context,
        CommandSource commandSource
    )
    {
        End(command, null);
        if (!Source.HasListeners())
        {
            return;
        }
        string system = SystemName(context?.Database.ProviderName);
        string? operation = Operation(commandSource);
        Activity? activity = Source.StartActivity(
            operation ?? system,
            ActivityKind.Client
        );
        if (activity is null)
        {
            return;
        }
        if (activity.IsAllDataRequested)
        {
            activity.SetTag("db.system.name", system);
            if (operation is not null)
            {
                activity.SetTag("db.operation.name", operation);
            }
        }
        Commands.Add(command, activity);
    }

    private static void End(object command, string? errorType)
    {
        if (!Commands.TryGetValue(command, out Activity? activity))
        {
            return;
        }
        Commands.Remove(command);
        if (errorType is not null)
        {
            activity.SetTag("error.type", errorType);
            activity.SetStatus(ActivityStatusCode.Error);
        }
        // Stop makes the span's previous activity current, which is wrong
        // when the span ends in another async flow.
        Activity? current = Activity.Current;
        activity.Stop();
        if (current != activity)
        {
            Activity.Current = current;
        }
    }

    private sealed record Pending(DbCommand Command, Guid Id);
}
