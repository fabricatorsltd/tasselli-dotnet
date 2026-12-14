using System.Data.Common;
using System.Diagnostics;
using System.Runtime.CompilerServices;
using Microsoft.EntityFrameworkCore.Diagnostics;

namespace Tasselli.Observability.EntityFrameworkCore;

/// <summary>
/// Records one Tasselli.Database span per EF Core command. The span
/// carries only the database system, the operation when EF Core knows it and,
/// on failure, the exception type. It never reads the command text or its
/// parameters, so it works on every relational provider.
/// </summary>
public sealed class DatabaseActivityInterceptor : DbCommandInterceptor
{
    private static readonly ActivitySource Source = new(
        ObservabilityRegistration.DatabaseSourceName
    );

    private readonly ConditionalWeakTable<object, Activity> commands = [];

    public override InterceptionResult<DbDataReader> ReaderExecuting(
        DbCommand command,
        CommandEventData eventData,
        InterceptionResult<DbDataReader> result
    )
    {
        Start(command, eventData);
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
        Start(command, eventData);
        return ValueTask.FromResult(result);
    }

    public override InterceptionResult<int> NonQueryExecuting(
        DbCommand command,
        CommandEventData eventData,
        InterceptionResult<int> result
    )
    {
        Start(command, eventData);
        return result;
    }

    public override ValueTask<InterceptionResult<int>> NonQueryExecutingAsync(
        DbCommand command,
        CommandEventData eventData,
        InterceptionResult<int> result,
        CancellationToken cancellationToken = default
    )
    {
        Start(command, eventData);
        return ValueTask.FromResult(result);
    }

    public override InterceptionResult<object> ScalarExecuting(
        DbCommand command,
        CommandEventData eventData,
        InterceptionResult<object> result
    )
    {
        Start(command, eventData);
        return result;
    }

    public override ValueTask<InterceptionResult<object>> ScalarExecutingAsync(
        DbCommand command,
        CommandEventData eventData,
        InterceptionResult<object> result,
        CancellationToken cancellationToken = default
    )
    {
        Start(command, eventData);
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

    private void Start(DbCommand command, CommandEventData eventData)
    {
        End(command, null);
        if (!Source.HasListeners())
        {
            return;
        }
        string system = SystemName(eventData.Context?.Database.ProviderName);
        string? operation = Operation(eventData.CommandSource);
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

    private void End(DbCommand command, string? errorType)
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
