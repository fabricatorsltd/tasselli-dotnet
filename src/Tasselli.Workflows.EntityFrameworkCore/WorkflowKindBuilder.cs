using System.Collections.Frozen;
using System.Linq.Expressions;
using System.Reflection;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Mailing;
using Tasselli.Application.Notifications;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Webhooks;

namespace Tasselli.Workflows.EntityFrameworkCore;

/// <summary>Reads options of the host at run time, such as the ticket categories of a customer. It runs at each move that names the field or the action. Two keys that differ only in case throw.</summary>
/// <param name="services">The services of the running scope.</param>
/// <param name="scope">The scope.</param>
/// <param name="cancellationToken">The token of the call.</param>
/// <returns>The options.</returns>
public delegate ValueTask<IReadOnlyList<WorkflowOption>> WorkflowOptionSource(
    IServiceProvider services,
    string scope,
    CancellationToken cancellationToken
);

/// <summary>The kinds of a host.</summary>
public sealed class WorkflowsBuilder
{
    private readonly List<WorkflowKind> _kinds = [];

    internal IReadOnlyList<WorkflowKind> Kinds => _kinds;

    internal WorkflowsBuilder() { }

    /// <summary>Declares an entity with a state. A key and an entity type belong to one kind only.</summary>
    /// <typeparam name="TEntity">The entity.</typeparam>
    /// <param name="key">1 to 64 letters, digits, '-' or '_'; it never changes.</param>
    /// <param name="configure">Declares what the workflow may use.</param>
    /// <returns>The builder.</returns>
    public WorkflowsBuilder Kind<TEntity>(
        string key,
        Action<WorkflowKindBuilder<TEntity>> configure
    )
        where TEntity : class
    {
        ArgumentNullException.ThrowIfNull(configure);
        if (!WorkflowKeys.IsKey(key))
        {
            throw new InvalidOperationException(
                "The key of a workflow kind has 1 to 64 letters, digits, '-' or '_'."
            );
        }
        if (
            _kinds.Any(kind =>
                string.Equals(kind.Key, key, StringComparison.OrdinalIgnoreCase)
                || kind.EntityType.IsAssignableFrom(typeof(TEntity))
                || typeof(TEntity).IsAssignableFrom(kind.EntityType)
            )
        )
        {
            throw new InvalidOperationException(
                "The workflow kind '"
                    + key
                    + "' has the key, or an entity type in the hierarchy, of another kind."
            );
        }
        var builder = new WorkflowKindBuilder<TEntity>(key);
        configure(builder);
        _kinds.Add(builder.Build());
        return this;
    }
}

/// <summary>Declares what a workflow of a kind may read and use. Whoever draws can learn every field declared here.</summary>
/// <typeparam name="TEntity">The entity.</typeparam>
public sealed class WorkflowKindBuilder<TEntity>
    where TEntity : class
{
    private readonly string _key;
    private readonly Dictionary<string, WorkflowFieldSource> _fields = new(
        StringComparer.Ordinal
    );
    private readonly Dictionary<string, WorkflowActionSource> _actions = new(
        StringComparer.Ordinal
    );
    private readonly List<WorkflowFieldInfo> _fieldInfos = [];
    private readonly List<WorkflowActionInfo> _actionInfos = [];
    private readonly List<string> _permissions = [];
    private readonly List<WorkflowDeclaration> _marks = [];
    private readonly List<WorkflowDeclaration> _triggers = [];
    private PropertyInfo? _state;
    private PropertyInfo? _variant;
    private PropertyInfo? _since;
    private Func<TEntity, string>? _scope;
    private Func<TEntity, string>? _link;
    private Func<TEntity, string?>? _timeZone;
    private WorkflowNotificationSource? _notifications;
    private WorkflowMailSource? _mail;
    private readonly Dictionary<string, WorkflowWebhookSource> _webhooks = new(
        StringComparer.Ordinal
    );

    internal WorkflowKindBuilder(string key) => _key = key;

    /// <summary>The property that holds the key of the state, which HasWorkflowState maps. Required.</summary>
    public WorkflowKindBuilder<TEntity> State(
        Expression<Func<TEntity, string>> property
    )
    {
        _state = Property(property);
        return this;
    }

    /// <summary>The scope, the tenant, of an entity. Read it from what a request never sets. Required.</summary>
    public WorkflowKindBuilder<TEntity> Scope(Func<TEntity, string> scope)
    {
        ArgumentNullException.ThrowIfNull(scope);
        _scope = scope;
        return this;
    }

    /// <summary>
    /// The property with the subtype that can have a workflow of its own. A
    /// value that is no key, or has no published workflow, uses the workflow
    /// without variant. A loaded entity follows the variant that was loaded,
    /// whatever a request changed; only PlaceAsync follows the one in memory,
    /// so a host that changes the variant calls it in the same save.
    /// </summary>
    public WorkflowKindBuilder<TEntity> Variant(
        Expression<Func<TEntity, string?>> property
    )
    {
        _variant = Property(property);
        return this;
    }

    /// <summary>The property that gets the time of each move.</summary>
    public WorkflowKindBuilder<TEntity> Since(
        Expression<Func<TEntity, DateTimeOffset?>> property
    )
    {
        PropertyInfo column = Property(property);
        if (
            (
                Nullable.GetUnderlyingType(column.PropertyType)
                ?? column.PropertyType
            ) != typeof(DateTimeOffset)
        )
        {
            throw new InvalidOperationException(
                "The workflow kind '"
                    + _key
                    + "' needs a DateTimeOffset for Since: "
                    + column.Name
            );
        }
        _since = column;
        return this;
    }

    /// <summary>The path of the page of an entity, for what a transition sends.</summary>
    public WorkflowKindBuilder<TEntity> Link(Func<TEntity, string> path)
    {
        ArgumentNullException.ThrowIfNull(path);
        _link = path;
        return this;
    }

    /// <summary>The IANA time zone for days and texts; UTC without it or for null. A move with an id that the machine does not know throws.</summary>
    public WorkflowKindBuilder<TEntity> TimeZone(Func<TEntity, string?> ianaId)
    {
        ArgumentNullException.ThrowIfNull(ianaId);
        _timeZone = ianaId;
        return this;
    }

    /// <summary>
    /// A mapped property of the entity itself: a text, a Guid, an integer, a
    /// decimal, a bool, a date, a time, an enum, or a list of keys. With
    /// options a text, a number and a Guid are a choice. A related entity, a
    /// double and an enum with Flags are refused: use Computed.
    /// </summary>
    public WorkflowKindBuilder<TEntity> Field<TValue>(
        string key,
        Expression<Func<TEntity, TValue>> property,
        Action<WorkflowFieldBuilder>? configure = null
    )
    {
        PropertyInfo column = Property(property);
        var field = WorkflowFieldBuilder.From(configure);
        WorkflowFieldType type = WorkflowColumns.Type(
            column.PropertyType,
            field
        )
            ?? throw new InvalidOperationException(
                "The workflow field '"
                    + key
                    + "' has a type that no condition reads, or a list without options."
            );
        return Add(key, type, field, new WorkflowColumn(column.Name));
    }

    /// <summary>One person, read from columns of the entity only. A rule on the actor reads the values that were loaded, in an entity without its related ones.</summary>
    public WorkflowKindBuilder<TEntity> Person(
        string key,
        Func<TEntity, AuthenticationSubject?> person,
        Action<WorkflowFieldBuilder>? configure = null
    )
    {
        ArgumentNullException.ThrowIfNull(person);
        return Add(
            key,
            WorkflowFieldType.Person,
            WorkflowFieldBuilder.From(configure),
            new WorkflowPerson(entity => person((TEntity)entity))
        );
    }

    /// <summary>Persons read from the database. The entity given has the columns that were loaded and none of its related entities.</summary>
    public WorkflowKindBuilder<TEntity> People(
        string key,
        Func<
            TEntity,
            DbContext,
            CancellationToken,
            ValueTask<IReadOnlyList<AuthenticationSubject>>
        > read,
        Action<WorkflowFieldBuilder>? configure = null
    )
    {
        ArgumentNullException.ThrowIfNull(read);
        return Add(
            key,
            WorkflowFieldType.Person,
            WorkflowFieldBuilder.From(configure),
            new WorkflowPeople(
                (entity, db, cancellationToken) =>
                    read((TEntity)entity, db, cancellationToken)
            )
        );
    }

    /// <summary>A mail address that the host has confirmed, with the language of its owner. Return null until it is confirmed.</summary>
    public WorkflowKindBuilder<TEntity> Address(
        string key,
        Func<TEntity, string?> address,
        Func<TEntity, string?>? locale = null,
        Action<WorkflowFieldBuilder>? configure = null
    )
    {
        ArgumentNullException.ThrowIfNull(address);
        return Add(
            key,
            WorkflowFieldType.Address,
            WorkflowFieldBuilder.From(configure),
            new WorkflowAddress(
                entity => address((TEntity)entity),
                entity => locale?.Invoke((TEntity)entity)
            )
        );
    }

    /// <summary>A value read from other data, only when a condition or a text of the transition names it. Not a person or an address.</summary>
    public WorkflowKindBuilder<TEntity> Computed(
        string key,
        WorkflowFieldType type,
        Func<TEntity, DbContext, CancellationToken, ValueTask<object?>> read,
        Action<WorkflowFieldBuilder>? configure = null
    )
    {
        ArgumentNullException.ThrowIfNull(read);
        var field = WorkflowFieldBuilder.From(configure);
        if (
            type is WorkflowFieldType.Person or WorkflowFieldType.Address
            || type is WorkflowFieldType.Choice or WorkflowFieldType.Choices
                && !field.HasOptions
        )
        {
            throw new InvalidOperationException(
                "The computed workflow field '"
                    + key
                    + "' is a person or an address, or a choice without options."
            );
        }
        return Add(
            key,
            type,
            field,
            new WorkflowComputed(
                (entity, db, cancellationToken) =>
                    read((TEntity)entity, db, cancellationToken)
            )
        );
    }

    /// <summary>A permission of the PermissionCatalog that a transition may ask for.</summary>
    public WorkflowKindBuilder<TEntity> Permission(string id)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(id);
        if (!_permissions.Contains(id, StringComparer.Ordinal))
        {
            _permissions.Add(id);
        }
        return this;
    }

    /// <summary>A mark that an administrator puts on states, such as "won", so that the code can ask for them.</summary>
    public WorkflowKindBuilder<TEntity> Mark(string key, string description)
    {
        Declare(_marks, key, description);
        return this;
    }

    /// <summary>Something the code reports with TriggerAsync.</summary>
    public WorkflowKindBuilder<TEntity> Trigger(string key, string description)
    {
        Declare(_triggers, key, description);
        return this;
    }

    /// <summary>An action that a transition may run. It says Requires or Unrestricted.</summary>
    /// <typeparam name="TAction">The code.</typeparam>
    public WorkflowKindBuilder<TEntity> Action<TAction>(
        string key,
        string description,
        Action<WorkflowActionBuilder> configure
    )
        where TAction : class, IWorkflowAction<TEntity>
    {
        ArgumentNullException.ThrowIfNull(description);
        ArgumentNullException.ThrowIfNull(configure);
        var action = new WorkflowActionBuilder();
        configure(action);
        RequireKey(key, _actions.ContainsKey(key));
        _actionInfos.Add(action.Build(key, description));
        _actions.Add(
            key,
            new WorkflowActionSource(
                typeof(TAction),
                action.Sources,
                (services, db, entity, move, parameters, cancellationToken) =>
                    services
                        .GetRequiredService<TAction>()
                        .RunAsync(
                            new WorkflowActionContext<TEntity>(
                                db,
                                (TEntity)entity,
                                move,
                                parameters
                            ),
                            cancellationToken
                        )
            )
        );
        return this;
    }

    /// <summary>
    /// Lets a transition notify persons and roles, with texts of the
    /// administrator. The type is registered with PublisherTexts and granted
    /// to the app; start fails otherwise. Without AddTasselliNotifications the
    /// editor does not offer it. The person who made the move is told nothing.
    /// One effect notifies at most 1,000 persons, and more make the move fail
    /// with InvalidOperationException: use a role for so many. The
    /// notifications of a move do not spend NotificationOptions.PublishBudget.
    /// A move publishes with the writer of Tasselli: an INotificationWriter
    /// that the host replaced or decorated does not see it.
    /// </summary>
    /// <param name="publisherApp">The app that publishes.</param>
    /// <param name="type">The notification type.</param>
    /// <returns>The builder.</returns>
    public WorkflowKindBuilder<TEntity> Notifications(
        string publisherApp,
        string type
    )
    {
        if (
            _notifications is not null
            || !NotificationKeys.IsPublisherApp(publisherApp)
            || !NotificationKeys.IsType(type)
        )
        {
            throw Refused("Notifications");
        }
        _notifications = new WorkflowNotificationSource(publisherApp, type);
        return this;
    }

    /// <summary>
    /// Lets a transition send mail to a field declared with Address. The
    /// template gets the values "title", "text" and "link", the last one as
    /// Link returns it or null. An address that is empty, or that the outbox
    /// refuses, is skipped and counted, and the move goes on. Without
    /// AddTasselliMailOutbox the editor does not offer it.
    /// </summary>
    /// <param name="appId">The app of the template.</param>
    /// <param name="template">The key of the template.</param>
    /// <param name="adjust">Changes each item before it is added, such as its sender. A SupersedeKey makes the move fail.</param>
    /// <returns>The builder.</returns>
    public WorkflowKindBuilder<TEntity> Mail(
        string appId,
        string template,
        Func<TEntity, MailOutboxItem, MailOutboxItem>? adjust = null
    )
    {
        if (
            _mail is not null
            || !LocalizedMailTemplates.IsIdentifier(appId)
            || !LocalizedMailTemplates.IsIdentifier(template)
        )
        {
            throw Refused("Mail");
        }
        _mail = new WorkflowMailSource(
            appId,
            template,
            adjust is null
                ? null
                : (entity, item) => adjust((TEntity)entity, item)
        );
        return this;
    }

    /// <summary>
    /// Lets a transition publish a webhook type declared with
    /// AddTasselliWebhooks; start fails for another type. Without
    /// AddTasselliWebhookStore the editor does not offer it.
    /// </summary>
    /// <param name="type">The webhook type.</param>
    /// <param name="data">Builds the data, a JSON object.</param>
    /// <param name="about">The people the data is about, at most 8, so that a subject erasure finds the message.</param>
    /// <returns>The builder.</returns>
    public WorkflowKindBuilder<TEntity> Webhook(
        string type,
        Func<TEntity, WorkflowMove, JsonElement> data,
        Func<TEntity, IEnumerable<AuthenticationSubject>>? about = null
    )
    {
        ArgumentNullException.ThrowIfNull(data);
        if (
            !WebhookKeys.IsType(type)
            || !_webhooks.TryAdd(
                type,
                new WorkflowWebhookSource(
                    (entity, move) => data((TEntity)entity, move),
                    about is null ? null : entity => about((TEntity)entity)
                )
            )
        )
        {
            throw Refused("Webhook");
        }
        return this;
    }

    internal WorkflowKind Build()
    {
        if (_state is null || _scope is not { } scope)
        {
            throw new InvalidOperationException(
                "The workflow kind '" + _key + "' needs State and Scope."
            );
        }
        return new WorkflowKind(
            typeof(TEntity),
            _state,
            entity => scope((TEntity)entity),
            _fields.ToFrozenDictionary(StringComparer.Ordinal),
            _actions.ToFrozenDictionary(StringComparer.Ordinal),
            new WorkflowKindInfo(_key)
            {
                Fields = _fieldInfos,
                Permissions = _permissions,
                Marks = _marks,
                Triggers = _triggers,
                Actions = _actionInfos,
            }
        )
        {
            Variant = _variant,
            Since = _since,
            Link = _link is { } link ? entity => link((TEntity)entity) : null,
            TimeZone = _timeZone is { } zone
                ? entity => zone((TEntity)entity)
                : null,
            Notifications = _notifications,
            Mail = _mail,
            Webhooks = _webhooks.ToFrozenDictionary(StringComparer.Ordinal),
        };
    }

    private WorkflowKindBuilder<TEntity> Add(
        string key,
        WorkflowFieldType type,
        WorkflowFieldBuilder field,
        WorkflowFieldSource source
    )
    {
        RequireKey(key, _fields.ContainsKey(key));
        _fieldInfos.Add(
            WorkflowFieldInfo.From(field.Build(key, type), custom: false)
        );
        _fields.Add(key, source with { Options = field.Source });
        return this;
    }

    private void Declare(
        List<WorkflowDeclaration> declared,
        string key,
        string description
    )
    {
        ArgumentNullException.ThrowIfNull(description);
        RequireKey(key, declared.Any(item => item.Key == key));
        declared.Add(new WorkflowDeclaration(key, description));
    }

    private void RequireKey(string key, bool known)
    {
        if (known || !WorkflowKeys.IsKey(key))
        {
            throw new InvalidOperationException(
                "The workflow kind '"
                    + _key
                    + "' declares '"
                    + key
                    + "' twice, or it is not 1 to 64 letters, digits, '-' or '_'."
            );
        }
    }

    private InvalidOperationException Refused(string call) =>
        new(
            "The workflow kind '"
                + _key
                + "' calls "
                + call
                + " twice for one thing, or with a key that is not valid."
        );

    // A related entity may not be loaded, and would read as empty.
    private PropertyInfo Property(LambdaExpression property)
    {
        ArgumentNullException.ThrowIfNull(property);
        Expression body =
            property.Body
                is UnaryExpression { NodeType: ExpressionType.Convert } convert
            && convert.Type == typeof(DateTimeOffset?)
                ? convert.Operand
                : property.Body;
        return
            body
                is MemberExpression
                {
                    Member: PropertyInfo column,
                    Expression: ParameterExpression,
                }
            ? column
            : throw new InvalidOperationException(
                "The workflow kind '"
                    + _key
                    + "' names something else than a property of the entity itself: "
                    + property.Body
            );
    }
}

/// <summary>What the editor shows of a field.</summary>
public sealed class WorkflowFieldBuilder
{
    private WorkflowText? _label;
    private bool _conditionsOnly;

    internal IReadOnlyList<WorkflowOption>? Fixed { get; private set; }

    internal WorkflowOptionSource? Source { get; private set; }

    internal bool HasOptions => Fixed is not null || Source is not null;

    internal WorkflowFieldBuilder() { }

    /// <summary>The name shown; the key without it.</summary>
    public WorkflowFieldBuilder Label(WorkflowText label)
    {
        ArgumentNullException.ThrowIfNull(label);
        _label = label;
        return this;
    }

    /// <summary>The options of a choice, or the names of an enum; for a bool, the words for the keys "yes" and "no" in a text.</summary>
    public WorkflowFieldBuilder Options(IReadOnlyList<WorkflowOption> options)
    {
        ArgumentNullException.ThrowIfNull(options);
        Fixed = options;
        return this;
    }

    /// <summary>The options of a choice, read from the host at run time.</summary>
    public WorkflowFieldBuilder Options(WorkflowOptionSource options)
    {
        ArgumentNullException.ThrowIfNull(options);
        Source = options;
        return this;
    }

    /// <summary>Keeps the value out of every text.</summary>
    public WorkflowFieldBuilder ConditionsOnly()
    {
        _conditionsOnly = true;
        return this;
    }

    internal static WorkflowFieldBuilder From(
        Action<WorkflowFieldBuilder>? configure
    )
    {
        var builder = new WorkflowFieldBuilder();
        configure?.Invoke(builder);
        return builder;
    }

    internal WorkflowField Build(string key, WorkflowFieldType type)
    {
        bool choice =
            type is WorkflowFieldType.Choice or WorkflowFieldType.Choices;
        if (
            Fixed is not null && Source is not null
            || Source is not null && !choice
            || Fixed is not null && !choice && type != WorkflowFieldType.YesNo
        )
        {
            throw new InvalidOperationException(
                "The workflow field '"
                    + key
                    + "' has options from two places, or a type without options."
            );
        }
        return new WorkflowField(key, _label ?? key, type)
        {
            Options = Fixed ?? [],
            ConditionsOnly = _conditionsOnly,
        };
    }

    // The names of an enum, unless the host gave them labels.
    internal bool Name(Type type)
    {
        string[] names =
        [
            .. Enum.GetValues(type)
                .Cast<object>()
                .Distinct()
                .Select(value => Enum.GetName(type, value)!),
        ];
        if (
            Source is not null
            || Fixed?.All(option => names.Contains(option.Key)) == false
        )
        {
            return false;
        }
        Fixed ??= [.. names.Select(name => new WorkflowOption(name, name))];
        return true;
    }
}

/// <summary>Declares what an action needs.</summary>
public sealed class WorkflowActionBuilder
{
    private readonly List<WorkflowParameterInfo> _parameters = [];
    private readonly Dictionary<string, WorkflowOptionSource> _sources = new(
        StringComparer.Ordinal
    );
    private string? _permission;
    private bool _unrestricted;

    internal IReadOnlyDictionary<string, WorkflowOptionSource> Sources =>
        _sources;

    internal WorkflowActionBuilder() { }

    /// <summary>Asks for this permission at every move that runs the action, whatever the administrator chose, also for a trigger.</summary>
    public WorkflowActionBuilder Requires(string permission)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(permission);
        _permission = permission;
        return this;
    }

    /// <summary>Says that the action needs no permission of its own.</summary>
    public WorkflowActionBuilder Unrestricted()
    {
        _unrestricted = true;
        return this;
    }

    /// <summary>A parameter that the administrator chooses from these options.</summary>
    public WorkflowActionBuilder Choice(
        string key,
        WorkflowText label,
        IReadOnlyList<WorkflowOption> options
    )
    {
        ArgumentNullException.ThrowIfNull(label);
        ArgumentNullException.ThrowIfNull(options);
        if (
            !WorkflowKeys.IsKey(key)
            || _parameters.Any(parameter => parameter.Key == key)
        )
        {
            throw new InvalidOperationException(
                "The parameter '"
                    + key
                    + "' is declared twice, or it is not 1 to 64 letters, digits, '-' or '_'."
            );
        }
        _parameters.Add(new WorkflowParameterInfo(key, label, options));
        return this;
    }

    /// <summary>A parameter that the administrator chooses from options of the host, such as the teams.</summary>
    public WorkflowActionBuilder Choice(
        string key,
        WorkflowText label,
        WorkflowOptionSource options
    )
    {
        ArgumentNullException.ThrowIfNull(options);
        Choice(key, label, []);
        _sources.Add(key, options);
        return this;
    }

    internal WorkflowActionInfo Build(string key, string description)
    {
        // Neither, or both.
        if (_unrestricted != _permission is null)
        {
            throw new InvalidOperationException(
                "The workflow action '"
                    + key
                    + "' says either Requires or Unrestricted."
            );
        }
        return new WorkflowActionInfo(key, description, _permission)
        {
            Parameters = _parameters,
        };
    }
}
