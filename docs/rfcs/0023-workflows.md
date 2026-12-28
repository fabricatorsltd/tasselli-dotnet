# RFC 0023: Workflows drawn at run time

- Status: Accepted
- Target version: Not scheduled
- Created: 2026-12-24
- Discussion: None yet
- Tracking issue: [#72](https://github.com/fabricatorsltd/tasselli-dotnet/issues/72)
- Supersedes: None
- Superseded by: None

## Summary

An administrator draws the states of a ticket, a task or a deal while the application
runs, and the transitions between them: who may make each one, what must be true of the
entity, and what happens next. The drawing is data. A new state, a new condition or a new
text needs no release.

Tasselli stores and versions the workflow, decides every transition on the server, and
adds the new state, the notifications, the mails and the webhooks to the `DbContext` of the
host, so that they commit together. The host declares in code which entities have a
workflow, what may be read from them, and the few special actions that only code can do.
Everything is opt-in.

This is about the state of one entity, as in an issue tracker. It is not an engine for
long processes with timers and parallel branches.

## Motivation

A help desk, a project tool and a CRM have the same need under three names: ticket states,
task boards, sales pipelines. Every customer wants other states and other rules, and wants
to change them without waiting for a developer. Each host that builds this meets the same
hard parts:

- **Rules only in the page.** The button is hidden, but the route accepts the change.
- **Two people at once.** Both read "open", both change it, and the second wins unnoticed.
- **A state that goes away.** Someone deletes "Waiting", and forty tickets are in a state
  that nobody knows.
- **News of something that never happened.** The mail leaves, then the save fails.
- **Conditions on anything.** A rule may read a number, an enum, a date, a person, or a
  field that a customer added last week.

Tasselli has the parts. `PermissionChecker` asks the host for each decision, and the
writers of notifications, mails and webhooks add rows to the caller's context. What is
missing is the piece that reads a drawn workflow and uses them.

## Guide-level explanation

### Terms

| Term | Meaning |
| --- | --- |
| Kind | A type of entity with a state: ticket, task, deal. Declared in code |
| Workflow | The states and transitions of a kind, for one scope and one variant. Drawn at run time |
| Scope | The tenant, as in webhooks and notifications |
| Variant | A subtype inside the kind, such as "incident", that can have a workflow of its own |
| Transition | A named step from one or more states to another. A person sees a button |
| Move | One transition made on one entity |
| Trigger | Something the code reports, such as "the customer answered", that can make a transition |
| Action | Code of the host that a transition runs |

### What is drawn and what is code

| Drawn in the editor, no release | Declared in code |
| --- | --- |
| States, their names, order and category | Which entity has a workflow, and in which property the state is |
| Transitions, who may make them, conditions, messages | Which properties may be read |
| Who is told what, and the text | Special actions and triggers |
| Conditions on the custom fields of the customer | Where custom fields, roles and variants come from |

**What still needs a release** in this version: setting or assigning a field as part of a
transition (an action of the host does it), asking for values in a form of the transition,
something that happens after a time without a job of the host, comparing two fields with
each other, and the name of the person who made the move in a text.

### Declare a kind

```csharp
builder.Services.AddTasselliWorkflows(workflows => workflows
    .Kind<Ticket>("ticket", ticket => ticket
        .State(t => t.State)
        .Scope(t => "company:" + t.CompanyId)
        .Variant(t => t.TypeKey)
        .Link(t => $"/tickets/{t.Id}")
        .Field("subject", t => t.Subject)
        .Field("priority", t => t.Priority)          // an enum
        .Field("resolution", t => t.Resolution)
        .Person("assignee", t => t.AssigneeId is { } id ? new("helpdesk", id) : null)
        .People("watchers", async (t, db, ct) => await db.Set<Watcher>()
            .Where(w => w.TicketId == t.Id)
            .Select(w => new AuthenticationSubject("helpdesk", w.UserId)).ToListAsync(ct))
        .Address("requester", t => t.RequesterEmail, t => t.RequesterLocale)
        .Computed("open-tasks", WorkflowFieldType.Number, async (t, db, ct) =>
            await db.Set<TicketTask>().CountAsync(x => x.TicketId == t.Id && !x.Done, ct))
        .Permission("helpdesk.tickets.close")
        .Trigger("customer-answered", "The customer answered by mail")
        .Action<StopTimers>("stop-timers", "Stop the running timers", a => a.Unrestricted())));

builder.Services.AddTasselliWorkflowStore<HelpdeskDb>();
builder.Services.AddScoped<IWorkflowAccess, HelpdeskWorkflowAccess>();     // who may draw
builder.Services.AddScoped<IWorkflowRoles, HelpdeskRoles>();               // optional
builder.Services.AddScoped<IWorkflowVariants, HelpdeskTicketTypes>();      // optional
builder.Services.AddScoped<IWorkflowCustomFields, HelpdeskCustomFields>(); // optional
```

`t.State` is a text column that holds the key of a state, not an enum. The type of a field
comes from its expression, so the editor offers "is one of" with the names of the enum for
`priority`, and "is empty" for `resolution`. The entity can be a class of the host or of
Tasselli. The variant here is the type of the ticket. A project tool can use the project, or
project and type together, as long as the key is text.

### Make a move

```csharp
app.MapPost("/tickets/{id:guid}/moves", async (Guid id, MoveTicket body, HelpdeskDb db,
    IWorkflows workflows, Agent agent, CancellationToken ct) =>
{
    Ticket ticket = await db.Tickets.SingleAsync(
        t => t.Id == id && t.CompanyId == agent.CompanyId, ct); // the host's rule
    ticket.Resolution = body.Resolution ?? ticket.Resolution;
    await workflows.MoveAsync(db, ticket, body.Transition, agent.Actor, agent.Locale, ct);
    await workflows.SaveAsync(db, ct);
    return TypedResults.NoContent();
});
```

For the page, `workflows.ViewAsync(db, ticket, agent.Actor, agent.Locale, ct)` returns the
name of the state and the buttons of this person. A button whose conditions are not met yet
comes with the message of the administrator, such as "Write a resolution first".

### What the administrator does

1. Opens the workflow of the tickets: a list of states and transitions, with a diagram.
2. Adds the state "Waiting for the supplier" and the transitions to and from it. Chooses
   who may make them among the roles and permissions of the application, and a condition
   as field, operator and value: `priority`, "is one of", High.
3. Writes the text for the assignee, in each language.
4. Publishes. The next move, on any node, follows the new version.

### Report an event

The code cannot know the transitions that somebody drew, so it reports what happened. The
administrator decides which transition answers.

```csharp
// The answer is saved. Read the ticket again, in a context of its own, and report.
await using HelpdeskDb db = await databases.CreateDbContextAsync(ct);
Ticket ticket = await db.Tickets.SingleAsync(t => t.Id == ticketId, ct);
using IDisposable audit = audits.RunAs(mailReaderActor); // only with the audit trail
if (await workflows.TriggerAsync(db, ticket, "customer-answered", mailReader, ct) is not null)
    await workflows.SaveAsync(db, ct);
```

**The order matters.** With a ticket read before the answer was saved, the trigger could find
nothing to do for "new" while an agent closes the ticket, and the answer would sit in a closed
ticket. When a transition was found and someone else moved the ticket first, the save answers
`Workflows.Changed`: the job starts again from the read.

Closing silent tickets works in the same way: a daily job of the host reports `silent`, and
the drawn transition has the condition "last answer, older than 14 days".

### Ask for entities by meaning

```csharp
Expression<Func<Ticket, bool>> open = await workflows.WhereAsync<Ticket>(
    db, scope, state => state.Category != WorkflowCategory.Done, ct);
var tickets = await db.Tickets.Where(t => t.CompanyId == companyId).Where(open).ToListAsync(ct);
```

Each state has one of three categories: to do, in progress, done. When the code needs more,
it declares a mark, such as `won`, and the administrator puts it on the states that mean it.

## Reference-level explanation

### Packages

| Package | Holds | Depends on |
| --- | --- | --- |
| `Tasselli.Workflows` | The definition, its validator, the conditions, `IWorkflowRoles`, `IWorkflowVariants`, `IWorkflowAccess`, `IWorkflowManagement`, the errors | `Tasselli.Application` |
| `Tasselli.Workflows.EntityFrameworkCore` | The kinds, `IWorkflows`, `IWorkflowWriter`, `IWorkflowCustomFields`, two tables, the save check | `Tasselli.Workflows`, the EF Core packages of webhooks, audit and tenancy, `Tasselli.Infrastructure` for mail and notifications |
| `Tasselli.Workflows.AspNetCore` | `MapTasselliWorkflows` | `Tasselli.Workflows`, `Tasselli.Kernel.AspNetCore` |

There is no background work. The editor offers mail, notifications and webhooks only when
their writer is registered.

### Public surface

```csharp
public sealed class WorkflowKindBuilder<TEntity> where TEntity : class
{
    // Required.
    public WorkflowKindBuilder<TEntity> State(Expression<Func<TEntity, string>> property);
    public WorkflowKindBuilder<TEntity> Scope(Func<TEntity, string> scope);

    public WorkflowKindBuilder<TEntity> Variant(Expression<Func<TEntity, string?>> property);
    public WorkflowKindBuilder<TEntity> Since(Expression<Func<TEntity, DateTimeOffset?>> property);
    public WorkflowKindBuilder<TEntity> Link(Func<TEntity, string> path);
    public WorkflowKindBuilder<TEntity> TimeZone(Func<TEntity, string?> ianaId); // UTC without it

    // What may be read.
    public WorkflowKindBuilder<TEntity> Field<TValue>(string key, Expression<Func<TEntity, TValue>> property,
        Action<WorkflowFieldBuilder>? configure = null); // label, options, ConditionsOnly
    public WorkflowKindBuilder<TEntity> Person(string key, Func<TEntity, AuthenticationSubject?> person);
    public WorkflowKindBuilder<TEntity> People(string key,
        Func<TEntity, DbContext, CancellationToken, ValueTask<IReadOnlyList<AuthenticationSubject>>> read);
    public WorkflowKindBuilder<TEntity> Address(string key, Func<TEntity, string?> address,
        Func<TEntity, string?>? locale = null);
    public WorkflowKindBuilder<TEntity> Computed(string key, WorkflowFieldType type,
        Func<TEntity, DbContext, CancellationToken, ValueTask<object?>> read);

    // What the administrator can choose from.
    public WorkflowKindBuilder<TEntity> Permission(string id);
    public WorkflowKindBuilder<TEntity> Mark(string key, string description);
    public WorkflowKindBuilder<TEntity> Trigger(string key, string description);
    public WorkflowKindBuilder<TEntity> Action<TAction>(string key, string description,
        Action<WorkflowActionBuilder> configure) // Requires or Unrestricted; Choice
        where TAction : class, IWorkflowAction<TEntity>;
    public WorkflowKindBuilder<TEntity> Notifications(string publisherApp, string type);
    public WorkflowKindBuilder<TEntity> Mail(string appId, string template,
        Func<TEntity, MailOutboxItem, MailOutboxItem>? adjust = null);
    public WorkflowKindBuilder<TEntity> Webhook(string type, Func<TEntity, WorkflowMove, JsonElement> data,
        Func<TEntity, IEnumerable<AuthenticationSubject>>? about = null); // for the subject erasure
}

public interface IWorkflows
{
    /// <summary>The state, and the transitions from it that the actor may make. A null locale is the first language.</summary>
    Task<WorkflowView> ViewAsync<TEntity>(DbContext db, TEntity entity, PermissionActor actor,
        string? locale, CancellationToken cancellationToken) where TEntity : class;

    /// <summary>Gives a new entity its first state, before the first save.</summary>
    Task<WorkflowMove> StartAsync<TEntity>(DbContext db, TEntity entity, PermissionActor actor,
        CancellationToken cancellationToken) where TEntity : class;

    Task<WorkflowMove> MoveAsync<TEntity>(DbContext db, TEntity entity, string transition,
        PermissionActor actor, string? locale, CancellationToken cancellationToken) where TEntity : class;

    /// <summary>With a reason, also when the conditions are not met, for those who may pass them.</summary>
    Task<WorkflowMove> MoveAsync<TEntity>(DbContext db, TEntity entity, string transition,
        PermissionActor actor, string? locale, string? reason, CancellationToken cancellationToken)
        where TEntity : class;

    /// <summary>Null when no transition from this state answers to the trigger with its conditions met.</summary>
    Task<WorkflowMove?> TriggerAsync<TEntity>(DbContext db, TEntity entity, string trigger,
        PermissionActor actor, CancellationToken cancellationToken) where TEntity : class;

    /// <summary>
    /// Sets a state without a transition: an import, a changed variant, a repair. It checks no
    /// rule and has no effect but the state, so the host decides who may call it.
    /// </summary>
    Task<WorkflowMove> PlaceAsync<TEntity>(DbContext db, TEntity entity, string state,
        PermissionActor actor, CancellationToken cancellationToken) where TEntity : class;

    /// <summary>SaveChangesAsync, with Workflows.Changed when an entity moved here was changed by someone else.</summary>
    Task SaveAsync(DbContext db, CancellationToken cancellationToken);

    /// <summary>The states of a workflow, in the order of the administrator, for a board or a filter.</summary>
    Task<IReadOnlyList<WorkflowState>> StatesAsync<TEntity>(DbContext db, string scope, string? variant,
        string? locale, CancellationToken cancellationToken) where TEntity : class;

    /// <summary>A filter on variant and state only. The caller still filters by tenant.</summary>
    Task<Expression<Func<TEntity, bool>>> WhereAsync<TEntity>(DbContext db, string scope,
        Func<WorkflowState, bool> states, CancellationToken cancellationToken) where TEntity : class;
}

public interface IWorkflowWriter
{
    /// <summary>Publishes in the open transaction of the caller.</summary>
    Task<WorkflowVersion> PublishAsync(DbContext db, string scope, Guid id, int revision,
        CancellationToken cancellationToken);

    /// <summary>Seeds in the open transaction of the caller.</summary>
    Task<bool> SeedAsync(DbContext db, string scope, string kind, string? variant, JsonElement definition,
        CancellationToken cancellationToken);
}

public sealed record WorkflowMove(Guid Id, string Kind, string EntityKey, string Scope, int Version,
    string? Transition, string? From, string To, PermissionActor Actor, DateTimeOffset At, string Authority)
{
    public string? OverrideReason { get; init; }                         // null when the conditions were met
    public IReadOnlyList<WorkflowUnmetCondition> Unmet { get; init; } = [];
}

public enum WorkflowCategory { ToDo, InProgress, Done }

public sealed record WorkflowState(string Key, string Label, WorkflowCategory Category,
    IReadOnlyList<string> Marks, bool Retired);

public sealed record WorkflowView(WorkflowState State, IReadOnlyList<WorkflowTransitionView> Transitions);

public sealed record WorkflowTransitionView(string Key, string Label, WorkflowState To, bool Allowed,
    string? Message)
{
    public bool CanOverride { get; init; }
}

public interface IWorkflowAction<TEntity> where TEntity : class
{
    /// <summary>Changes tracked entities and adds rows. Never saves, never calls another system.</summary>
    Task RunAsync(WorkflowActionContext<TEntity> context, CancellationToken cancellationToken);
}

public sealed record WorkflowActionContext<TEntity>(DbContext Db, TEntity Entity, WorkflowMove Move,
    IReadOnlyDictionary<string, string> Parameters) where TEntity : class;

public enum WorkflowFieldType { Text, Number, YesNo, Date, Instant, Choice, Choices, Person, Address }

public sealed record WorkflowOption(string Key, WorkflowText Label); // WorkflowText: a text by language

public sealed record WorkflowField(string Key, WorkflowText Label, WorkflowFieldType Type)
{
    public IReadOnlyList<WorkflowOption> Options { get; init; } = [];
    public bool ConditionsOnly { get; init; }
}

public interface IWorkflowRoles
{
    /// <summary>The roles and teams the editor offers. A key is also the group key of a notification.</summary>
    Task<IReadOnlyList<WorkflowOption>> ListAsync(string scope, CancellationToken cancellationToken);

    /// <summary>The entity is given, so that a role can be one of its project.</summary>
    Task<bool> HasAsync(string scope, PermissionActor actor, string role, PermissionResource entity,
        CancellationToken cancellationToken);
}

public interface IWorkflowVariants
{
    /// <summary>The variants for which the editor offers a workflow of their own.</summary>
    Task<IReadOnlyList<WorkflowOption>> ListAsync(string kind, string scope, CancellationToken cancellationToken);
}

public interface IWorkflowCustomFields
{
    Task<IReadOnlyList<WorkflowField>> ListAsync(string kind, string scope, string? variant,
        CancellationToken cancellationToken);
    Task<IReadOnlyDictionary<string, object?>> ReadAsync(DbContext db, string kind, object entity,
        IReadOnlySet<string> keys, CancellationToken cancellationToken);
}

public interface IWorkflowAccess
{
    ValueTask<bool> CanManageAsync(ClaimsPrincipal caller, string scope, string kind,
        CancellationToken cancellationToken);
}
```

`modelBuilder.ApplyTasselliWorkflows(schema)` maps the two tables and
`modelBuilder.Entity<Ticket>().HasWorkflowState(t => t.State)` makes the property a required
concurrency token of at most 64 characters. Start fails when either is missing for a
registered kind. It reads no database.

### The definition

```json
{
  "languages": ["en", "it"],
  "start": { "to": "new" },
  "states": [
    { "key": "new", "label": { "en": "New", "it": "Nuovo" }, "category": "to-do" },
    { "key": "waiting", "label": { "en": "Waiting", "it": "In attesa" }, "category": "in-progress" },
    { "key": "closed", "label": { "en": "Closed", "it": "Chiuso" }, "category": "done" }
  ],
  "transitions": [
    {
      "key": "close", "from": ["new", "waiting"], "to": "closed",
      "label": { "en": "Close", "it": "Chiudi" },
      "who": [{ "permission": "helpdesk.tickets.close" }, { "person": "assignee" }],
      "when": { "all": [
        { "field": "resolution", "is": "not-empty" },
        { "field": "open-tasks", "is": "equal", "value": 0 }
      ] },
      "message": { "en": "Write a resolution and finish the tasks." },
      "then": [
        { "mail": { "to": "requester", "title": { "en": "Closed: {subject}" },
          "text": { "en": "We closed your request. {resolution}" } } },
        { "action": "stop-timers" }
      ]
    },
    { "key": "reopen", "from": ["waiting", "closed"], "to": "new", "label": { "en": "Reopen" },
      "trigger": "customer-answered" }
  ]
}
```

- **Keys** have 1 to 64 letters, digits, `-` or `_`, and never change. A label can. An
  application that stores an enum as text can keep its column and its values as keys.
- **Languages** are among those the host accepts. The first one is required in every text
  and stands in for the others.
- **`from`** lists states, or is `"*"` for every state but the destination. It never holds
  the destination: such a move would change nothing in the row, so two clicks would both
  pass and send everything twice.
- **`who` or `trigger`.** A transition has at least one. Without `who`, no person can make it.
- **Unknown members** are an error, so that a rule written for a later version is never
  read as a weaker one.

### Who may make a transition

`who` is a list, and one match is enough:

| Entry | Asks |
| --- | --- |
| `permission` | `PermissionChecker`, with the entity as `PermissionResource(kind, key, scope)`. Only permissions that the kind declares |
| `role` | `IWorkflowRoles.HasAsync`, with the same resource |
| `person` | Whether the actor is the person, or one of the people, in that field |
| `everyone` | Nothing: the host already decided that this person may open the entity |

Permissions are declared in code, because code gives them a meaning. Roles and teams that
people create at run time come from the host through `IWorkflowRoles`. To ask for a role
*and* for the assignee, the second goes in the conditions: `assignee`, "is the actor".

**Rules on the actor read the values that were loaded**, in `who` and also in the
conditions, so a request cannot first make its sender the assignee, or someone else the
requester. `Person` may therefore read only columns of the entity itself; `People` reads the
database. A human actor is a person when the authority is the same and its subject, read as
a `Guid`, is the user id. When a human subject is no `Guid` it cannot be compared, and every
rule on persons then refuses the move, also "is not the actor". A workload is never a
person.

A trigger does not ask `who`: the code that reports it has decided. Its actor, usually a
`Workload`, goes in the audit. Conditions still apply. When several transitions of a state
answer to one trigger, the first whose conditions are met is made.

### Fields and conditions

| Type | From | Operators besides `empty` and `not-empty` |
| --- | --- | --- |
| Text | `string`, `Guid` | `equal`, `not-equal`, `contains`, `starts-with`, ignoring case |
| Number | integers, `decimal` | `equal`, `not-equal`, `less`, `at-most`, `more`, `at-least` |
| Yes or no | `bool` | `yes`, `no` |
| Date | `DateOnly` | `before`, `after`, `on`, `older-than`, `within` a number of days |
| Instant | `DateTimeOffset`, `DateTime` read as UTC | `before`, `after`, `older-than`, `within` a duration |
| Choice | an enum, or a text, number or `Guid` with options | `one-of`, `none-of` |
| Choices | a list of them | `any-of`, `all-of`, `none-of` |
| Person | `Person(...)`, `People(...)` | `actor`, `not-actor` |
| Address | `Address(...)` | none |

- Conditions form groups of `all` and `any`, up to three levels.
- **An empty value fails every operator** except `empty`, also the negative ones. A rule
  that cannot be checked refuses the move. The editor says so next to `none-of`.
- An enum is stored by name, never by number. Options can also come from the host at run
  time, for rows that a customer adds, such as ticket categories.
- `Field` takes a property of the entity itself. A related entity that was not loaded reads
  as empty, and "no open blockers" would pass, so start refuses it, as it refuses `[Flags]`,
  `double` and types outside the table. `Computed` is for those.
- Days and texts use the time zone of the kind.
- `Computed` reads other data, such as open tasks, and runs only when a condition or a text
  of the transition names it.
- `.Field("margin", t => t.Margin, f => f.ConditionsOnly())` keeps a value out of all texts.
- **Custom fields** come from `IWorkflowCustomFields` with key, type and options, are read
  at each move, and appear as `custom.<key>`. A transition that names one the customer has
  deleted gets `Workflows.Broken`. A role that was deleted is held by nobody.
- There are no scripts, no regular expressions and no expressions typed as text.

### Conditions passed with a reason

A transition may name who can make it although its conditions are not met, by writing why:

```json
"when": { "all": [{ "field": "resolution", "is": "not-empty" }] },
"override": { "who": [{ "role": "team-lead" }] }
```

- `override.who` has the entries and the limit of `who`, at least one. `override` needs `when`
  and `who`. Whoever passes is admitted by both lists.
- It covers the whole of `when`. It never passes the permission of an action, the state the
  transition starts from, a definition that is broken, a value that cannot be read, or an entity
  that changed. A trigger never uses it.
- When a rule on a person in `when` cannot compare the actor, because the subject of a human is
  no user id, nobody passes, whatever the other conditions say: the answer is
  `Workflows.ConditionNotMet`, and `CanOverride` is false.
- When the conditions are met, the reason is ignored and stored nowhere. Otherwise it has 1 to
  1,000 characters without the white space around it. A longer one gets
  `Workflows.ReasonTooLong`, and only someone who may pass learns that. Anybody else, and anybody
  without a reason, gets `Workflows.ConditionNotMet` as before.
- The entries of `override.who` follow the rule of `who` when one is broken: those that can be
  checked decide, and only someone they admit gets `Workflows.Broken`. They are read only while
  the conditions are not met, so they never stop a normal move.
- **The reason goes in the audit entry of the move, or the move is refused.** There is no column
  for it. So a definition with `override` is refused with `Workflows.Problem.AuditRequired` where
  the host has no audit trail. A version published before the audit trail was removed lets nobody
  pass, and otherwise works. Nobody passes for an entity without a key either. Where the capture
  is switched off, a move with a reason gets `Workflows.Broken`. That is known only when the entry
  is written, after the state was set, so the context is blocked as after an effect that fails.
- The entry has `workflow.override` (the paths of the unmet conditions),
  `workflow.override-authority` and `workflow.reason`. The paths follow the capture rule of the
  state, as the transition does. The reason is plain only when the state is: a protected or
  excluded state makes it protected, because excluded would lose it.
- `Authority` stays the entry of `who` that admitted the person. The view says `CanOverride`, and
  the answer for the editor says `overrides` for each kind.
- The reason is free text about people. It is in no log, metric, exception, notification or mail,
  and in a webhook only when the host puts it there.

### What happens after

| Entry | Does |
| --- | --- |
| `notify` | Publishes with the notification writer of Tasselli, not with an `INotificationWriter` of the host, to persons in fields and to roles. The person who made the move gets none |
| `mail` | Adds an item with `IMailOutboxWriter`, to a field declared with `Address`: someone without an account. The others get mail through the mail channel of their notifications |
| `webhook` | Publishes with `IWebhookWriter` ([RFC 0013](0013-outbound-webhooks.md)) a type that the host registered with `AddTasselliWebhooks`. The code builds the data, because receivers depend on its shape |
| `action` | Runs an `IWorkflowAction` of the host, with the values the administrator chose for its parameters |

- **Texts.** `{subject}` stands for a field, `{move.from}` and `{move.to}` for the names of
  the states. Values are written in the language and the time zone of the text, without
  line breaks in a title. A result that is too long is cut.
- **Mail** uses one template of the host, which receives title, text and link as values.
  What an administrator writes is never template source. The kind can adjust each item,
  for example to send from the mailbox of the company, but a move cannot replace an
  earlier mail (`SupersedeKey`), because that would stay when the move fails.
- **Parameters.** An action can declare a choice, with options from the host: "assign to a
  team" is one action with the team as parameter.
- **A floor for actions.** `a.Requires("orders.refund")` asks for that permission at the
  move, whatever `who` says, and the administrator cannot lower it. An action that needs none
  says `a.Unrestricted()`. Start refuses one that says neither.
- **Budget.** The notifications of a move do not spend `NotificationOptions.PublishBudget`. It
  counts for the whole application, so one busy tenant could stop the moves of all the others.
- **At most 1,000 persons.** One `notify` publishes a notification for each person, and a
  move with more of them fails before the effect adds anything. A role is one notification,
  whoever has it.
- **An action cannot start a move.** Code that closes the subtasks of a task moves them
  itself, in the same save.

### A move, step by step

1. The entity must be tracked by the context, and the context must be the database of its
   scope, checked through `ITenantDatabaseRouter` as the notification and webhook writers do.
2. The scope and the variant come from the entity, never from the request. The number of
   the current version is read from the database, with one indexed query. The version itself
   comes from the cache of the process.
3. `who` is checked, on the entity as it was loaded.
4. The transition must start from the state that was loaded, and lead to a state that is
   not retired. Someone may have moved the entity since the page was drawn: that is
   `Workflows.OtherState`.
5. `when` is checked, on the values now in memory, so the resolution sent with the same
   request counts. When it is not met, an override with a reason is checked. Only `actor`
   and `not-actor` still read the loaded values. A computed or custom field is read once for
   each call. Up to here a refusal changes nothing in the context.
6. The state is set, the actions run in order, and the rows of notifications, mails and
   webhooks are added. A recipient that is empty, or whose address the outbox refuses, is
   skipped and counted.
7. `SaveAsync` saves. The state is a concurrency token, so of two moves at the same time
   one gets `Workflows.Changed`.

**After a failure in step 6 or 7 the context cannot save any more**, also not through
`SaveChangesAsync`. The mail "we closed your request" is still in it, and a second attempt
would send it for a ticket that stayed open. A retry needs a new context, or
`ChangeTracker.Clear()` and the entity read again. The mark follows `ContextId`, so a pooled
context starts clean.

**A move is saved only where a failed save takes back every row.** EF Core does that with a
transaction of its own, or with a savepoint in the one from `Database.BeginTransaction`.
Elsewhere a host that catches the failure and commits would store the mail and not the move,
so `SaveAsync` and `SaveChangesAsync` refuse a move before they write: when
`Database.AutoSavepointsEnabled` is off or the transaction supports no savepoints, as on SQL
Server with `MultipleActiveResultSets`; in a `TransactionScope` or after
`Database.EnlistTransaction`; and with `AutoTransactionBehavior.Never` and no transaction.

A move is saved under the version it read, also when another one is published before the save.
A second move of the same entity before the save is refused: from "new" to "waiting" and back
would leave the row as it was, pass every token and still send the texts of both.

**What the token does not cover.** Someone can empty the resolution between step 5 and the
save. A row version on the entity turns that into `Workflows.Changed`; start logs a warning
for a kind without one. A computed field reads other rows, which no token covers: a host
that cannot accept a task opened in that moment uses a serializable transaction.

**A key that the database generates on insert** is not known at `StartAsync`, so for such an
entity the editor offers nothing to happen at the start. Keys that the application makes,
such as `Guid.CreateVersion7()`, have no such limit. The start then has no entry of its own in
the audit either, only the one that the audit captures for a new entity, and the key in the
returned move is empty.

### States that go away

Entities keep the state they had, so **a published state is retired, not deleted**. Nothing
enters a retired state, and its own transitions still work, so that its entities can leave.
Publishing a draft that lacks a published state is refused and names it.

- Only one version is in force. A rule that gets repaired is repaired for every entity.
- Retired states do not count towards the limit of states.
- An entity in a state that its workflow lacks shows the key as its name, has no buttons, and
  answers `Workflows.OtherState` to every move. `PlaceAsync` repairs it.
- A variant without a workflow uses the one without variant. The first workflow of a
  variant must hold the states of that one, because its entities are in them.
- When the host changes the variant of an entity, it calls `PlaceAsync` in the same save if
  the new workflow lacks the state.
- There is no call to go back. The editor loads an old version into the draft, adds the
  states published since as retired, and publishes it with a new number.

### Something drawn that the code no longer has

A release can remove a field, an enum name, an action or a permission. The next move of a
transition that names it gets `Workflows.Broken`, and the editor marks it. Other transitions
work, and the application starts. A condition is never skipped because it cannot be read.

When it is in `who`, the entries that can still be checked decide first. Someone they admit
gets `Workflows.Broken`; everyone else gets `Workflows.NotAllowed`, also when no entry can be
checked, as for a transition that does not exist.

**A version in force that this release cannot read**, such as one that a newer release
published before the host went back, gets `Workflows.Broken` for every view and move. No draft
can be published over it, because its states cannot be compared, and `SeedAsync` does nothing,
because there is a version. There are two ways out:

- Install the newer release again.
- Call `RemoveScopeAsync` and seed again. This deletes every workflow of the scope, of all
  kinds and variants, with the drafts and the earlier versions, so the host first copies the
  definitions, which `VersionAsync` still returns. The new seed is compared with nothing: it
  has to hold the states that entities are in, or `PlaceAsync` repairs them.

### Direct changes to the state

`ticket.State = "closed"` would skip every rule. A save interceptor refuses a changed state
that no move, start or `PlaceAsync` set in that context. It does not see `ExecuteUpdate` or
SQL; the guide says so.

### Storage and versions

| Table | Holds |
| --- | --- |
| `workflows` | Scope, kind and variant, with an empty text for no variant, and a SHA-256 hash of the three as the unique key, because servers compare text differently; the number of the current version; the draft and its revision |
| `workflow_versions` | Workflow, number, a random id, definition as JSON, time. Never changed |

Both live in the database of the entity and are read through the caller's context. A version
never changes, so its parsed form is cached and found by the random id. The number would not
do: it comes back after a restore. A process keeps the last version of each workflow it read,
up to 4 MiB of JSON in all, with at least 4 KiB counted for each one, because a parsed
definition takes up to 50 times its JSON. One without use for an hour leaves at the next read
that adds another. When the cache is full, a scope with more than an eighth of it gives way
first. `WhereAsync` needs only the states of each workflow, so they are kept apart by the same
rules, up to 40 MiB of memory: a list of entities reads no definition again when those of its
scope are larger than their cache. Nodes need no message to follow a publication, because each
move reads the number.

A new tenant has no workflow, and a move without one gets `Workflows.NotConfigured`.
`IWorkflowManagement.SeedAsync(scope, kind, variant, definition)` publishes version 1 when
there is none and otherwise does nothing, also when two nodes call it at once. It passes the
same validator as the editor, and the host calls it when it creates the tenant. The first
version of a variant, seeded or drawn, holds the workflow without variant until it is stored:
when that one got another version in the meantime, a seed is checked again and a draft gets
`Workflows.DraftChanged`. `RemoveScopeAsync(scope)` deletes the workflows of a tenant that
leaves.

**In the transaction of the caller.** `IWorkflowWriter` publishes and seeds in the context and
the open transaction of the host, so that a new tenant and its workflow commit together. It is
an interface of the EF Core package, because `Tasselli.Workflows` does not know `DbContext`. It
makes the same checks as `IWorkflowManagement`, and that of `IWorkflows` on the database of the
scope.

- It needs a transaction with savepoints, and refuses a `TransactionScope` and an enlisted
  transaction. It never commits, clears the context or tries again.
- The pending changes of the caller are saved first, in a save of their own. Then a savepoint is
  made, and any failure goes back to it and takes the new rows out of the context: a caller that
  catches the failure and commits stores its own changes and no half of a publication.
- A lost race is an error, `Workflows.DraftChanged` or, for a seed, `Workflows.Changed`. The
  caller rolls back, and tries again in a new or cleared context, because the old one takes the
  rows of the caller for stored.
- The ports of the host are asked inside the transaction. One that reads in a context of its own
  does not see what the caller has not committed.
- The row of the workflow stays locked until the caller commits. Others see the old version until
  then. A rolled-back version cannot come out of a cache, because it is found by its random id.

### Management

`MapTasselliWorkflows(prefix, authorizationPolicy, rateLimitPolicy)` follows
`MapTasselliWebhooks`: every route takes `?scope=`, asks `IWorkflowAccess`, and answers 404
when access is refused, before the database of the scope is opened when the caller manages no
kind there. `IWorkflowManagement` offers the same in code.

| Route | Does |
| --- | --- |
| `GET /kinds` | What the editor can offer for each kind: fields with operators and options, permissions, roles, marks, triggers, actions, languages, limits, and whether conditions can be passed with a reason |
| `GET /workflows`, `POST /workflows` | Lists them; creates one for a variant, as a copy |
| `GET /workflows/{id}` | The current version, the draft, and the problems of each |
| `PUT /workflows/{id}/draft`, `DELETE` | Saves the draft with the revision that was read; throws it away, and with it a workflow that was never published |
| `POST /workflows/{id}/publish` | Validates and publishes the draft with the revision in the request, the one the person looked at. A newer draft gets `Workflows.DraftChanged` |
| `GET /workflows/{id}/versions`, `/{number}` | Earlier versions |

A draft with problems can be saved, not published. Each problem has a code and the JSON path
of the place, so that the editor can show it there. The host puts step-up or a confirmation
on the `Publish` route, which the call returns in `WorkflowRoutes`, as webhooks do.

### Errors

| Code | Status | When |
| --- | --- | --- |
| `Workflows.NotAllowed` | 403 | `who` refuses, from any state, or the transition does not exist: the same answer |
| `Workflows.OtherState` | 409 | The transition does not start from the current state, or `PlaceAsync` names a state that is unknown or retired |
| `Workflows.ConditionNotMet` | 409 | With the message of the administrator, never a value. `WorkflowException.UnmetConditions` has the path, field and operator of each condition that is not met, and the path alone of an `any` group; the answer leaves them out, because a field name can tell a person something they may not see |
| `Workflows.ReasonTooLong` | 422 | The reason of someone who may pass the conditions has more than 1,000 characters |
| `Workflows.Changed` | 409 | Another request changed the entity first, or the workflow that `IWorkflowWriter` seeds |
| `Workflows.Broken` | 409 | The definition names something the application no longer has, or the audit trail does not keep the reason of a move |
| `Workflows.NotConfigured` | 409 | No workflow is published for the kind in this scope |
| `Workflows.DraftChanged` | 409 | The draft has another revision |
| `Workflows.Invalid` | 422 | The definition has problems, listed |
| `Workflows.InvalidRequest` | 400 | The request cannot be read, or names a variant that the kind does not offer |
| `Workflows.LimitReached` | 409 | One of the limits below |
| `Workflows.NotFound` | 404 | No access, or no such workflow |

A context of the wrong database throws `Workflows.WrongStore`, a programming error that
stays a 500, as in notifications and webhooks.

Limits: 64 workflows for each kind and scope, which the host can raise to 512; for each
workflow 64 states, 256 transitions, 16 languages and 256 KiB; for each transition 20
conditions and 10 effects; titles and texts as in notifications, 160 and 1,000 characters.

### Notifications with a text of their own

Today a type is declared in code and its text comes from the translation catalog. A tenant
can replace the text of a type there, but cannot write one for each transition. Two additions:

```csharp
types.Add("helpdesk.workflow", t => t.PublisherTexts());                        // instead of Catalog(...)
publication with { Texts = [new InboxPublicationText("en", "Closed: Printer on fire", "...")] };
```

The writer stores these texts instead of reading a catalog, with the limits it has now, and
needs one in the default locale. Workflows fill a missing language with their first one.
Preferences, digests, realtime and mail work as for any type.

### Tenancy, audit and erasure

- **Tenancy.** Each call names its scope, as [RFC 0017](0017-tenant-isolation.md) asks, and
  definitions live in the database of the tenant. Where that RFC filters rows by tenant,
  `AddTasselliWorkflowStore` goes before `AddTasselliTenantRows`, and the tenant column must be
  set before `StartAsync`, because the scope is read from it.
- **Audit.** With the audit trail registered, publishing appends an entry with both version
  numbers and the SHA-256 of the stored definition, and each move appends one of its own:
  transition, states, version, and what admitted it, such as
  `permission:helpdesk.tickets.close`. So a parent and a subtask moved in one save keep their
  own entries. The capture of an audited entity goes on as before, with the reason that the
  host asks for. The actor of every entry comes from the audit, so a job opens `RunAs`.
- **History.** There is no table of moves. It would copy the audit and need its own
  retention and erasure. A host without the audit trail can store the `WorkflowMove` it gets.
  `Since(t => t.StateSince)` keeps the time of the last move.
- **Erasure.** A definition names fields and roles, never a person. The notifications, mails
  and webhooks have the erasure of their own features.

### Kit

The Kit is the SvelteKit package for the pages of a host.

- **Editor.** The list is the editor and works with the keyboard. The diagram beside it is
  drawn from the definition, with the states in columns by category, and only shows.
  Drawing by drag and drop can come later.
- **Buttons of an entity**, from the `WorkflowView` that a route of the host returns.

### Compatibility

New packages, and two additions to notifications. A host that calls none of the new
registrations sees no new table, route or behavior. For a type with `PublisherTexts`, the
catalog keys of `NotificationType` are empty.

For an entity that gets a workflow, **every other save can now meet a conflict**: correcting
the subject of a ticket while someone moves it throws `DbUpdateConcurrencyException`, which the
exception handler answers with a 500 today. The host catches it where it saves the entity, as
for any concurrency token. The guide shows how.

### Test plan

- Conditions: every operator with a value, an empty value and the wrong type; a renamed
  enum; a computed field that throws; groups at the limit.
- Moves, on the three databases: two at once; a publication between the read and the save;
  a failure in each effect; a context reused after it, after a lost race and from the pool; a
  rollback, with no notification, mail or webhook left; a state changed directly, on a new
  entity too; a parent and a subtask in one save, with their audit entries; one entity moved
  twice before the save.
- Who: the same answer for a forbidden and an unknown transition, from every state; a role
  removed between the view and the move; a subject that is no `Guid`; a request that sets
  the assignee, or the requester, against `who` and against a condition; a trigger without
  `who`, and one that crosses a move; the floor of an action, for a trigger too.
- Override: each side of the two lists; a blank and a long reason; conditions that are met; a
  trigger; a broken entry; the entry and its rollback; a protected and an excluded state; a
  capture that is off; publication, seed and writer without the audit trail.
- Versions: retired states, a first variant, a seed called by two nodes at once, a draft
  that changes before it is published, a restored database, an unknown member.
- Tenants: the same kind in two databases, and a context of the wrong one.
- Nothing registered: no service, route or model change.

### Delivery plan

1. Notifications with a text of their own, which can ship alone.
2. Definition, moves, triggers and save check, with a seeded workflow. One real application
   uses it before the next part.
3. Management routes and audit.
4. The guide in English and Italian.
5. The Kit: editor and buttons.

Work starts after RFC 0017. The closest feature in size, outbound webhooks, has about
12,500 lines of source and 22,000 of tests.

## Security considerations

Who draws a workflow decides who may change the state of every entity of that kind in the
scope. The host has to give that right as it gives the management of users.

| Threat | Scenario | Control |
| --- | --- | --- |
| Rule only in the page | A person calls the route of a hidden button | Every check runs again in `MoveAsync` |
| Workflow of another tenant | A scope or variant from the request | Both come from the entity; management asks `IWorkflowAccess` for the scope |
| Reading a field through conditions | Someone who draws writes "margin, more, 50000" and watches where the button appears | Only declared fields can be read. Whoever draws can learn all of them, so the host declares only what that person may know |
| Conditions passed without a trace | Someone passes a four-eyes rule and nobody notices | Only those in `override.who`, with a reason in the audit entry, or the move is refused |
| A private value in a mail | `{internal-note}` in the text for the customer | `ConditionsOnly` |
| More rights through an action | A transition for everyone runs "refund the order" | Every action states in code the permission it requires, or that it requires none |
| A person approves their own request | The rule "requester, is not the actor" cannot compare the two | The move is refused |
| Fraud from a trusted sender | An administrator uses the mail of the application | No typed recipient, only declared fields and roles; plain text inside the template of the host |
| Mail to a stranger | Someone opens a ticket with the address of another person, who then gets every text | The host confirms an address before it declares it with `Address`, or returns null until then |
| Address in a value | The subject of a ticket holds a link, and a mail program makes it clickable | The guide tells hosts to keep text of outsiders out of titles |
| A definition that costs too much | Thousands of conditions, or many large workflows | The limits, no scripts, no regular expressions; `contains` looks at the first 4,000 characters of a value; the cache has a weight |
| Publishing what nobody looked at | Someone saves another draft just before an administrator confirms | The request names the revision; a newer one is refused |

- **When a dependency fails**, the move fails: a role port, permission authorizer or custom
  field source that throws, or a definition that cannot be read. Nothing is saved.
- **Refusals** name fields and never values.
- **An unauthenticated caller** learns nothing: no route is anonymous.

## Drawbacks

- Business rules live in data that no developer reviews and no test covers. A bad
  publication can stop the work of a customer until the next one.
- Code can rely on categories, marks and triggers, not on the names of states.
- The host declares its fields one by one, and its other saves can meet conflicts.
- It is a large feature to maintain, with an editor.

## Rationale and alternatives

- **Elsa.** A full engine for short and long processes. It brings its own tables,
  migrations and script expressions, and a designer in Blazor that today [draws flowcharts,
  with state machines planned](https://github.com/elsa-workflows/elsa-core#readme). It
  fits next to Tasselli in a product with long processes.
- **Stateless.** A [small library](https://github.com/dotnet-state-machine/stateless#readme)
  with guards, external state and export of diagrams. The machine is configured in code, so
  storage, versions, permissions, effects and the editor would still be ours, and those are
  almost all of the work.
- **Each entity stays on the version it started with.** Common for long processes. For a
  ticket it means that a corrected rule never reaches the open ones, and that every version
  in use has to be kept working.
- **Conditions as scripts or typed expressions.** More power, but the server would run the
  code of customers, which needs isolation. Field, operator and value fit in a form.
- **The state in a table of Tasselli.** Every list would need a join, and the entity could
  disagree with it. A key in the row of the entity gives a plain filter and one token.
- **A default workflow in code** instead of a seed. A release that changes it would change
  the rules of customers who never touched the editor.

If nothing changes, each host writes its own version, usually without the parts listed in
the motivation.

## Prior art

- **Jira** separates [conditions, validators and post
  functions](https://confluence.atlassian.com/adminjiraserver/advanced-workflow-configuration-938847443.html):
  a failed condition hides the button, a failed validator stops the transition. Here `who`
  hides and `when` explains. A workflow in use is [edited as a draft and
  published](https://confluence.atlassian.com/adminjiraserver/working-with-workflows-938847362.html),
  and a status cannot be deleted while an issue has it. Here it is retired, so nobody has to
  move the issues first.
- **YouTrack** binds a [state machine to a
  field](https://www.jetbrains.com/help/youtrack/server/workflow-constructor-state-machines.html)
  and draws it on a canvas. Guards, their messages and a machine for each issue type need
  [JavaScript](https://www.jetbrains.com/help/youtrack/devportal/state-machine-per-issue-type.html).
  Here all three are drawn.

## Unresolved questions

Answered on 2026-12-24 with the recommendation of each question below, which the text above
follows. There was no code yet when it was accepted, and nothing here had been tried on
the three databases.

1. **Setting a field in a transition**, such as "assign to whoever starts it", without a
   release? Jira has it built in. Recommended: not in the first version. An action of the
   host does it, and the wish list of the first application tells which fields matter.
2. **One workflow shared by many projects?** Here each variant has a copy of its own, and
   those without one share the workflow without variant. Recommended: start like this.
3. **States that go away.** Retire them, or keep each entity on the version it started
   with? Recommended: retire.
4. **A transition whose conditions are not met: shown or hidden?** Recommended: shown,
   disabled, with the message. One that the person may never make is hidden.
5. **Marks next to the three categories?** Recommended: yes. Without them the code cannot
   tell a won deal from a lost one.
6. **A choice as parameter of an action?** Recommended: yes. Without it "assign to a team"
   needs one action for each team.
7. **Texts that administrators write in notifications?** Recommended: yes, with the two
   additions. Otherwise they could only choose among texts shipped by the host.
8. **One line that declares every property of a class?** Recommended: no. A property added
   later would become readable without anyone deciding it, and a rename in C# would break
   published workflows.
9. **The name.** Recommended: `Tasselli.Workflows`. In Tasselli "flow" already means
   sign-in, as in `LoginFlowService`.
10. **What comes first.** Recommended: moves with a seeded workflow in one real application,
    then the editor.

## Future possibilities

- Timers in the editor, such as "after 14 days", instead of a job that reports a trigger.
- The form of a transition, with the fields it asks for.
- Step-up or a second person for a transition.
- Setting a field as an effect, without an action of the host (question 1).
- Two independent states on one entity, such as payment and delivery.
- The number of entities in each state, and a draft tried on one entity before publishing.
