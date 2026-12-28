using System.Collections.Immutable;
using System.Security.Claims;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Tasselli.Application.Auditing;
using Tasselli.Application.Localization;
using Tasselli.Application.Notifications;
using Tasselli.Application.Security.Secrets;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Auditing.EntityFrameworkCore;
using Tasselli.Authentication.EntityFrameworkCore;
using Tasselli.Infrastructure.Mailing;
using Tasselli.Infrastructure.Notifications;
using Tasselli.Webhooks;
using Tasselli.Webhooks.EntityFrameworkCore;
using Tasselli.Workflows.EntityFrameworkCore;

namespace Tasselli.Workflows.Tests;

// Two columns are the key, and the audit has names of its own for the record and its state.
[AuditedRecord]
internal sealed class Claim
{
    public string CompanyId { get; set; } = "";
    public int Number { get; set; }
    public string State { get; set; } = "";
}

// The database makes the key, and the audit keeps no value of the state.
[AuditedRecord]
internal sealed class Parcel
{
    public int Id { get; set; }
    public string State { get; set; } = "";
}

// The audit encrypts the state, and the key can be empty.
[AuditedRecord]
internal sealed class Crate
{
    public string Code { get; set; } = "";
    public string State { get; set; } = "";
}

// The tables of everything that a move can add.
internal sealed class SendDb(DbContextOptions<SendDb> options)
    : HelpdeskDb(options, new HelpdeskShape())
{
    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        base.OnModelCreating(modelBuilder);
        modelBuilder
            .ApplyTasselliNotifications()
            .ApplyConfiguration(new MailOutboxConfiguration())
            .ApplyConfiguration(new ActionLimitConfiguration())
            .ApplyTasselliWebhooks();
        modelBuilder.Entity<Claim>(claim =>
        {
            claim.HasKey(row => new { row.CompanyId, row.Number });
            claim.HasWorkflowState(row => row.State);
            claim.IsAuditedRecord(options =>
                options
                    .EntityType("claim-record")
                    .Field(row => row.State, "state")
            );
        });
        modelBuilder.Entity<Parcel>(parcel =>
        {
            parcel.HasWorkflowState(row => row.State);
            parcel.IsAuditedRecord(options =>
                options.Exclude(row => row.State)
            );
        });
        modelBuilder.Entity<Crate>(crate =>
        {
            crate.HasKey(row => row.Code);
            crate.HasWorkflowState(row => row.State);
            crate.IsAuditedRecord(options => options.Protect(row => row.State));
        });
    }
}

// What the host has beside the workflows, and what a test changes in it.
internal sealed class SendParts
    : IAuditActorSource,
        ITranslationCatalogSource,
        IBinarySecretProtector,
        ISecretProtector,
        IInboxAccess,
        IAuditCapturePolicy
{
    public const string App = "helpdesk";
    public const string Type = "helpdesk.workflow";
    public const string Hook = "ticket.moved";

    public bool Notifications { get; init; } = true;

    public bool Mail { get; init; } = true;

    public bool Webhooks { get; init; } = true;

    public bool Audit { get; init; } = true;

    public bool Protector { get; init; } = true;

    // Whether the audit trail records anything.
    public bool Captures { get; set; } = true;

    // The first is the default one.
    public string[] Locales { get; init; } = ["en", "it"];

    public Action<NotificationTypeRegistryBuilder> Types { get; init; } =
        types =>
            types
                .Add(Type, type => type.PublisherTexts())
                .Grant(App, App + ".");

    public string Link { get; set; } = "/tickets/";

    public Exception? MailFailure { get; set; }
    public string? SupersedeKey { get; set; }

    public Exception? WebhookFailure { get; set; }

    public Exception? ActionFailure { get; set; }

    // What the action does.
    public Action<Ticket>? Change { get; set; }

    // The move that the action was given.
    public WorkflowMove? Seen { get; private set; }

    public AuditActor? Actor { get; set; } =
        new("the-host", AuditActorKind.Service);

    // The publications of an hour.
    public int Budget { get; init; } = 1000;

    public HelpdeskSetup Setup(bool server) =>
        new()
        {
            Server = server,
            Seed = false,
            Before = services => Register<SendDb>(services),
            Ticket = Declare,
            Kinds = DeclareAudited,
        };

    public void Register<TContext>(IServiceCollection services)
        where TContext : DbContext
    {
        services.RemoveAll<IWorkflowEffects>();
        services.AddSingleton<IBinarySecretProtector>(this);
        if (Protector)
        {
            services.AddSingleton<ISecretProtector>(this);
        }
        services.AddSingleton(new ScriptBody(Run));
        if (Notifications)
        {
            services.AddSingleton<ITranslationCatalogSource>(this);
            services.AddTasselliActionLimiter<TContext>(options =>
                options.PartitionKey = [.. new byte[32]]
            );
            services.AddSingleton<IInboxAccess>(this);
            services.AddTasselliNotificationTypes(Types);
            services.AddTasselliNotifications<TContext>(options =>
            {
                options.Locales = Locales;
                options.DefaultLocale = Locales[0];
                options.PublishBudget = new(TimeSpan.FromHours(1), Budget);
            });
        }
        if (Mail)
        {
            services.AddTasselliMailOutbox<TContext>(options =>
                options.MessageIdDomain = "mail.test"
            );
        }
        if (Webhooks)
        {
            services.AddTasselliWebhooks(types =>
                types.Type(Hook, type => type.Describe("A ticket moved"))
            );
            services.AddTasselliWebhookStore<TContext>(options =>
                options.Dispatch = false
            );
        }
        if (Audit)
        {
            services.AddSingleton<IAuditActorSource>(this);
            services.AddSingleton<IAuditCapturePolicy>(this);
            services.AddTasselliAuditTrail<TContext>();
        }
        // Nothing takes the rows away while a test reads them.
        services.RemoveAll<IHostedService>();
    }

    public void Declare(WorkflowKindBuilder<Ticket> ticket) =>
        ticket
            .Link(t => Link + t.Id)
            .Field("margin", t => t.Impact, field => field.ConditionsOnly())
            .Address("customer", t => t.RequesterEmail, t => t.RequesterLocale)
            .Notifications(App, Type)
            .Mail(App, "workflow", (t, item) =>
                MailFailure is null
                    ? item with
                    {
                        Sender = "mailbox:" + t.CompanyId,
                        SupersedeKey = SupersedeKey,
                    }
                    : throw MailFailure
            )
            .Webhook(
                Hook,
                (t, move) =>
                    WebhookFailure is null
                        ? JsonSerializer.SerializeToElement(
                            new Dictionary<string, string?>
                            {
                                ["subject"] = t.Subject,
                                ["from"] = move.From,
                                ["to"] = move.To,
                            }
                        )
                        : throw WebhookFailure,
                t =>
                    Helpdesk.Person(t.AssigneeId) is { } person
                        ? [person, person]
                        : []
            );

    public ValueTask<AuditActor?> GetCurrentAsync(
        CancellationToken cancellationToken
    ) => ValueTask.FromResult(Actor);

    public ValueTask<bool> IsEnabledAsync(
        string partition,
        string entityType,
        CancellationToken cancellationToken
    ) => ValueTask.FromResult(Captures);

    public Task<TranslationCatalogSnapshot?> ReadAsync(
        TranslationCatalogScope scope,
        string locale,
        CancellationToken cancellationToken
    ) => Task.FromResult<TranslationCatalogSnapshot?>(null);

    // Readable, so that a test sees what is stored.
    public byte[] Protect(
        SecretProtectionScope scope,
        ReadOnlySpan<byte> plaintext,
        int maximumPlaintextBytes
    ) => plaintext.ToArray();

    public byte[] Unprotect(
        SecretProtectionScope scope,
        byte[] ciphertext,
        int maximumPlaintextBytes
    ) => ciphertext;

    public string Protect(SecretProtectionScope scope, string plaintext) =>
        plaintext;

    public string Unprotect(SecretProtectionScope scope, string ciphertext) =>
        ciphertext;

    // The name is the user id, and everyone is a lead.
    public ValueTask<InboxReader?> ResolveReaderAsync(
        ClaimsPrincipal principal,
        string scope,
        CancellationToken cancellationToken
    ) =>
        ValueTask.FromResult<InboxReader?>(
            new InboxReader(
                WorkflowFixture.Person(Guid.Parse(principal.Identity!.Name!)),
                [new InboxGroup("lead", DateTimeOffset.MinValue)],
                "en"
            )
        );

    public ValueTask<InboxGroupPage> ExpandAsync(
        string scope,
        string group,
        string? cursor,
        int limit,
        CancellationToken cancellationToken
    ) => throw new NotSupportedException();

    public ValueTask<IReadOnlySet<AuthenticationSubject>> VisibleToAsync(
        string scope,
        InboxAudience audience,
        DateTimeOffset createdAt,
        IReadOnlyCollection<AuthenticationSubject> subjects,
        CancellationToken cancellationToken
    ) => throw new NotSupportedException();

    public ValueTask<IReadOnlySet<int>> VisibleItemsAsync(
        AuthenticationSubject subject,
        string scope,
        IReadOnlyList<(InboxAudience Audience, DateTimeOffset CreatedAt)> items,
        CancellationToken cancellationToken
    ) => throw new NotSupportedException();

    public ValueTask<IReadOnlySet<string>> GroupLocalesAsync(
        string scope,
        string group,
        CancellationToken cancellationToken
    ) => throw new NotSupportedException();

    public ValueTask<IReadOnlySet<string>> VisibleTypesAsync(
        AuthenticationSubject subject,
        string scope,
        IReadOnlyCollection<string> types,
        CancellationToken cancellationToken
    ) => throw new NotSupportedException();

    public ValueTask<IReadOnlyList<InboxScopeChoice>> ScopesAsync(
        ClaimsPrincipal principal,
        CancellationToken cancellationToken
    ) => throw new NotSupportedException();

    private static void DeclareAudited(WorkflowsBuilder workflows) =>
        workflows
            .Kind<Claim>("claim", kind =>
                kind.State(row => row.State)
                    .Scope(row => "company:" + row.CompanyId)
            )
            .Kind<Parcel>("parcel", kind =>
                kind.State(row => row.State)
                    .Scope(_ => Helpdesk.Scope)
                    .Field("number", row => row.Id)
            )
            .Kind<Crate>("crate", kind =>
                kind.State(row => row.State)
                    .Scope(_ => Helpdesk.Scope)
                    .Field("code", row => row.Code)
            );

    private Task Run(WorkflowActionContext<Ticket> context)
    {
        Seen = context.Move;
        Change?.Invoke(context.Entity);
        return ActionFailure is null ? Task.CompletedTask : throw ActionFailure;
    }
}

// Everything that moves have added to one database, as text.
internal sealed record Sent(
    string[] Notifications,
    string[] Mails,
    string[] Webhooks,
    string[] Entries
)
{
    public bool IsEmpty =>
        Notifications.Length + Mails.Length + Webhooks.Length + Entries.Length
        == 0;

    // The placements that prepare a test are left out.
    public static async Task<Sent> ReadAsync(DbContext db, bool places = false)
    {
        NotificationRecord[] notifications = await db.Set<NotificationRecord>()
            .AsNoTracking()
            .ToArrayAsync();
        NotificationTextRecord[] texts = await db.Set<NotificationTextRecord>()
            .AsNoTracking()
            .ToArrayAsync();
        MailOutboxRecord[] mails = await db.Set<MailOutboxRecord>()
            .AsNoTracking()
            .ToArrayAsync();
        WebhookMessageRecord[] messages = await db.Set<WebhookMessageRecord>()
            .AsNoTracking()
            .ToArrayAsync();
        WebhookMessageSubjectRecord[] subjects =
            await db.Set<WebhookMessageSubjectRecord>()
                .AsNoTracking()
                .ToArrayAsync();
        // Those of the entities; a seed has an entry of its own.
        AuditEntryRecord[] entries = await db.Set<AuditEntryRecord>()
            .AsNoTracking()
            .Where(entry => entry.EntityType != "tasselli.workflow")
            .ToArrayAsync();
        return new Sent(
            [
                .. notifications
                    .OrderBy(row => row.SourceKey, StringComparer.Ordinal)
                    .Select(row =>
                        Name(row.AudienceKey)
                        + " by "
                        + Name(row.ActorKey)
                        + ": "
                        + string.Join(
                            " | ",
                            texts
                                .Where(text => text.NotificationId == row.Id)
                                .OrderBy(
                                    text => text.Locale,
                                    StringComparer.Ordinal
                                )
                                .Select(text =>
                                    text.Locale
                                    + " "
                                    + text.Title
                                    + ", "
                                    + text.Text
                                )
                        )
                        + " "
                        + row.Link
                    ),
            ],
            [
                .. mails.Select(row =>
                    row.Recipient
                    + " "
                    + (row.Locale ?? "none")
                    + " "
                    + row.Sender
                    + " "
                    + Model(row.Payload!)
                ),
            ],
            [
                .. messages.Select(row =>
                    row.Scope
                    + " "
                    + row.Type
                    + " "
                    + JsonDocument
                        .Parse(row.Sealed)
                        .RootElement.GetProperty("data")
                        .GetRawText()
                    + " about "
                    + string.Join(
                        ',',
                        subjects
                            .Where(subject => subject.MessageId == row.Id)
                            .Select(subject => Name(subject.SubjectKey))
                    )
                ),
            ],
            [
                .. entries
                    .Where(row => places || row.Authority != "place")
                    .OrderBy(row => row.Id)
                    .Select(row =>
                        row.Action
                        + " "
                        + row.EntityType
                        + " "
                        + row.EntityKey
                        + " by "
                        + row.PerformedByKey
                        + " through "
                        + (row.Authority ?? "none")
                        + ": "
                        + row.Payload
                    ),
            ]
        );
    }

    public static string Move(
        string from,
        string to,
        string transition,
        string state = "State"
    ) =>
        $$"""[{"name":"{{state}}","old":"{{from}}","new":"{{to}}"},{"name":"workflow.transition","new":"{{transition}}"},{"name":"workflow.version","new":1}]""";

    // The envelope has a length before its JSON, and the files after it.
    private static string Model(byte[] payload)
    {
        ReadOnlySpan<byte> member = "\"model\":"u8;
        var reader = new Utf8JsonReader(
            payload.AsSpan(payload.AsSpan().IndexOf(member) + member.Length)
        );
        return JsonElement.ParseValue(ref reader).GetRawText();
    }

    private static string Name(string? key) =>
        key
        == InboxRealtimeGroups.SubjectKey(
            WorkflowFixture.Person(WorkflowFixture.Anna)
        )
            ? "anna"
        : key
        == InboxRealtimeGroups.SubjectKey(
            WorkflowFixture.Person(WorkflowFixture.Bruno)
        )
            ? "bruno"
        : key ?? "nobody";
}
