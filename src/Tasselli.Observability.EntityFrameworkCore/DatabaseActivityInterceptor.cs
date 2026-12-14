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
    private static readonly ActivitySource Source = new(
        ObservabilityRegistration.DatabaseSourceName
    );

    private readonly ConditionalWeakTable<object, Activity> commands = [];

    // Commands whose span started before their connection opened.
    private readonly ConditionalWeakTable<DbConnection, object> opening = [];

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
            is DbCommandMethod.ExecuteReader
                or DbCommandMethod.ExecuteNonQuery
                or DbCommandMethod.ExecuteScalar
        )
        {
            Start(result, eventData.Context, eventData.CommandSource);
            opening.AddOrUpdate(eventData.Connection, result);
        }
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
        End(command, null);
        return result;
    }

    public override ValueTask<int> NonQueryExecutedAsync(
        DbCommand command,
        CommandExecutedEventData eventData,
        int result,
        CancellationToken cancellationToken = default
    )
    {
        End(command, null);
        return ValueTask.FromResult(result);
    }

    public override object? ScalarExecuted(
        DbCommand command,
        CommandExecutedEventData eventData,
        object? result
    )
    {
        End(command, null);
        return result;
    }

    public override ValueTask<object?> ScalarExecutedAsync(
        DbCommand command,
        CommandExecutedEventData eventData,
        object? result,
        CancellationToken cancellationToken = default
    )
    {
        End(command, null);
        return ValueTask.FromResult(result);
    }

    public override InterceptionResult DataReaderClosing(
        DbCommand command,
        DataReaderClosingEventData eventData,
        InterceptionResult result
    )
    {
        End(command, null);
        return result;
    }

    public override ValueTask<InterceptionResult> DataReaderClosingAsync(
        DbCommand command,
        DataReaderClosingEventData eventData,
        InterceptionResult result
    )
    {
        End(command, null);
        return ValueTask.FromResult(result);
    }

    public override InterceptionResult DataReaderDisposing(
        DbCommand command,
        DataReaderDisposingEventData eventData,
        InterceptionResult result
    )
    {
        End(command, null);
        return result;
    }

    public override void CommandFailed(
        DbCommand command,
        CommandErrorEventData eventData
    ) => End(command, ErrorType(eventData.Exception));

    public override Task CommandFailedAsync(
        DbCommand command,
        CommandErrorEventData eventData,
        CancellationToken cancellationToken = default
    )
    {
        End(command, ErrorType(eventData.Exception));
        return Task.CompletedTask;
    }

    public override void CommandCanceled(
        DbCommand command,
        CommandEndEventData eventData
    ) => End(command, nameof(OperationCanceledException));

    public override Task CommandCanceledAsync(
        DbCommand command,
        CommandEndEventData eventData,
        CancellationToken cancellationToken = default
    )
    {
        End(command, nameof(OperationCanceledException));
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

    // Normally a no-op: the span started in CommandInitialized.
    private void Executing(DbCommand command, CommandEventData eventData)
    {
        opening.Remove(eventData.Connection);
        if (!commands.TryGetValue(command, out _))
        {
            Start(command, eventData.Context, eventData.CommandSource);
        }
    }

    // A non-query or scalar command opens its connection after
    // CommandInitialized; when that open fails no command event follows.
    private void EndOpening(DbConnection connection, string errorType)
    {
        if (opening.TryGetValue(connection, out object? command))
        {
            opening.Remove(connection);
            End(command, errorType);
        }
    }

    private void Start(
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
        commands.Add(command, activity);
    }

    private void End(object command, string? errorType)
    {
        if (!commands.TryGetValue(command, out Activity? activity))
        {
            return;
        }
        commands.Remove(command);
        if (errorType is not null)
        {
            activity.SetTag("error.type", errorType);
            activity.SetStatus(ActivityStatusCode.Error);
        }
        activity.Stop();
        if (Activity.Current == activity)
        {
            Activity.Current = activity.Parent;
        }
    }
}
