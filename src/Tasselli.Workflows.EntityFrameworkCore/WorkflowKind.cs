using System.Collections.Frozen;
using System.Reflection;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Tasselli.Application.Mailing;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Workflows.EntityFrameworkCore;

// A kind as the code declares it, without the type of its entity.
internal sealed class WorkflowKind(
    Type entityType,
    PropertyInfo state,
    Func<object, string> scope,
    FrozenDictionary<string, WorkflowFieldSource> fields,
    FrozenDictionary<string, WorkflowActionSource> actions,
    WorkflowKindInfo info
)
{
    private int _warned;

    public string Key => Info.Key;

    public Type EntityType { get; } = entityType;

    public PropertyInfo State { get; } = state;

    public Func<object, string> Scope { get; } = scope;

    public FrozenDictionary<string, WorkflowFieldSource> Fields { get; } =
        fields;

    public FrozenDictionary<string, WorkflowActionSource> Actions { get; } =
        actions;

    public WorkflowKindInfo Info { get; } = info;

    public PropertyInfo? Variant { get; init; }

    public PropertyInfo? Since { get; init; }

    public Func<object, string>? Link { get; init; }

    public Func<object, string?>? TimeZone { get; init; }

    // What a transition can send, offered while its writer is registered.
    public WorkflowNotificationSource? Notifications { get; init; }

    public WorkflowMailSource? Mail { get; init; }

    public FrozenDictionary<
        string,
        WorkflowWebhookSource
    > Webhooks { get; init; } =
        FrozenDictionary<string, WorkflowWebhookSource>.Empty;

    // Whether this is the first custom field of the kind that cannot be used, for one line in the log.
    public bool WarnsNow() => Interlocked.Exchange(ref _warned, 1) == 0;
}

internal sealed class WorkflowKinds(IReadOnlyList<WorkflowKind> all)
{
    public IReadOnlyList<WorkflowKind> All { get; } = all;
}

// Where the value of a field comes from.
internal abstract record WorkflowFieldSource
{
    // The options that the host gives at run time.
    public WorkflowOptionSource? Options { get; init; }
}

internal sealed record WorkflowColumn(string Property) : WorkflowFieldSource;

internal sealed record WorkflowPerson(Func<object, AuthenticationSubject?> Read)
    : WorkflowFieldSource;

internal sealed record WorkflowPeople(
    Func<
        object,
        DbContext,
        CancellationToken,
        ValueTask<IReadOnlyList<AuthenticationSubject>>
    > Read
) : WorkflowFieldSource;

internal sealed record WorkflowAddress(
    Func<object, string?> Read,
    Func<object, string?> Locale
) : WorkflowFieldSource;

internal sealed record WorkflowComputed(
    Func<object, DbContext, CancellationToken, ValueTask<object?>> Read
) : WorkflowFieldSource;

internal sealed record WorkflowActionSource(
    Type Implementation,
    IReadOnlyDictionary<string, WorkflowOptionSource> Options,
    WorkflowActionRunner Run
);

internal sealed record WorkflowNotificationSource(
    string PublisherApp,
    string Type
);

internal sealed record WorkflowMailSource(
    string AppId,
    string Template,
    Func<object, MailOutboxItem, MailOutboxItem>? Adjust
);

internal sealed record WorkflowWebhookSource(
    Func<object, WorkflowMove, JsonElement> Data,
    Func<object, IEnumerable<AuthenticationSubject>>? About
);

internal delegate Task WorkflowActionRunner(
    IServiceProvider services,
    DbContext db,
    object entity,
    WorkflowMove move,
    IReadOnlyDictionary<string, string> parameters,
    CancellationToken cancellationToken
);

internal static class WorkflowColumns
{
    private static readonly FrozenSet<Type> Numbers = new[]
    {
        typeof(int),
        typeof(long),
        typeof(decimal),
        typeof(short),
        typeof(byte),
        typeof(sbyte),
        typeof(ushort),
        typeof(uint),
        typeof(ulong),
    }.ToFrozenSet();

    // Null for a type that no condition reads. An enum gets its names as options.
    public static WorkflowFieldType? Type(
        Type property,
        WorkflowFieldBuilder field
    )
    {
        Type type = Nullable.GetUnderlyingType(property) ?? property;
        if (type.IsEnum)
        {
            return Names(type, field) ? WorkflowFieldType.Choice : null;
        }
        if (type == typeof(string) || type == typeof(Guid))
        {
            return field.HasOptions
                ? WorkflowFieldType.Choice
                : WorkflowFieldType.Text;
        }
        if (Numbers.Contains(type))
        {
            return field.HasOptions
                ? WorkflowFieldType.Choice
                : WorkflowFieldType.Number;
        }
        if (type == typeof(bool))
        {
            return WorkflowFieldType.YesNo;
        }
        if (type == typeof(DateOnly))
        {
            return WorkflowFieldType.Date;
        }
        if (type == typeof(DateTimeOffset) || type == typeof(DateTime))
        {
            return WorkflowFieldType.Instant;
        }
        return
            type != typeof(byte[])
            && Item(type) is { } item
            && (
                item.IsEnum
                    ? Names(item, field)
                    : field.HasOptions
                        && (
                            item == typeof(string)
                            || item == typeof(Guid)
                            || Numbers.Contains(item)
                        )
            )
            ? WorkflowFieldType.Choices
            : null;
    }

    private static bool Names(Type type, WorkflowFieldBuilder field) =>
        !type.IsDefined(typeof(FlagsAttribute), inherit: false)
        && field.Name(type);

    private static Type? Item(Type type) =>
        type.GetInterfaces()
            .Append(type)
            .FirstOrDefault(candidate =>
                candidate.IsGenericType
                && candidate.GetGenericTypeDefinition() == typeof(IEnumerable<>)
            )
            ?.GenericTypeArguments[0];
}
