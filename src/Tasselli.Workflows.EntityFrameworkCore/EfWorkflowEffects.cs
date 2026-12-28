using System.Collections.Immutable;
using System.Globalization;
using System.Text.Json;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Mailing;
using Tasselli.Application.Notifications;
using Tasselli.Application.Security.Secrets;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Auditing.EntityFrameworkCore;
using Tasselli.Infrastructure.Mailing;
using Tasselli.Infrastructure.Notifications;
using Tasselli.Webhooks;
using Tasselli.Webhooks.EntityFrameworkCore;

namespace Tasselli.Workflows.EntityFrameworkCore;

// Adds what a move sends to the context of the caller, with the writers that the host registered.
internal sealed class EfWorkflowEffects(
    IServiceProvider root,
    IServiceProviderIsService registered
) : IWorkflowEffects
{
    // The persons that one notify effect tells, each with a notification of their own. A role is one, whoever has it.
    public const int MaximumPeople = 1000;

    // A writer that is not registered is not offered. With the writer, a declaration that every move would trip over
    // stops the start.
    public WorkflowKindInfo Offer(WorkflowKind kind, IModel model)
    {
        bool notifications =
            kind.Notifications is not null
            && registered.IsService(typeof(EfNotificationWriter));
        bool mail =
            kind.Mail is not null
            && registered.IsService(typeof(IMailOutboxWriter));
        bool webhooks =
            kind.Webhooks.Count > 0
            && registered.IsService(typeof(IWebhookWriter));
        if (notifications)
        {
            RequireTable(
                kind,
                model,
                typeof(NotificationRecord),
                nameof(NotificationModel.ApplyTasselliNotifications)
            );
            RequireType(kind, kind.Notifications!);
        }
        if (mail)
        {
            RequireTable(
                kind,
                model,
                typeof(MailOutboxRecord),
                nameof(MailOutboxConfiguration)
            );
        }
        if (webhooks)
        {
            RequireTable(
                kind,
                model,
                typeof(WebhookMessageRecord),
                nameof(WebhookModelBuilderExtensions.ApplyTasselliWebhooks)
            );
            RequireTypes(kind);
        }
        bool audit = registered.IsService(typeof(IAuditTrail));
        if (audit)
        {
            RequireTable(
                kind,
                model,
                typeof(AuditEntryRecord),
                "ApplyTasselliAuditTables"
            );
        }
        return kind.Info with
        {
            Notifications = notifications,
            Mail = mail,
            Webhooks = webhooks
                ? [.. kind.Webhooks.Keys.Order(StringComparer.Ordinal)]
                : [],
            // The audit entry is the only place of a reason.
            Overrides =
                audit
                && WorkflowAudit.KeepsReasons(
                    kind,
                    model,
                    root.GetRequiredService<
                        IOptions<AuditTrailOptions>
                    >().Value,
                    registered.IsService(typeof(ISecretProtector))
                ),
        };
    }

    public Task WriteAsync(
        WorkflowRun run,
        WorkflowEffect effect,
        CancellationToken cancellationToken
    ) =>
        effect switch
        {
            WorkflowNotify notify => NotifyAsync(
                run,
                notify,
                cancellationToken
            ),
            WorkflowMail mail => MailAsync(run, mail, cancellationToken),
            WorkflowWebhook webhook => PublishAsync(
                run,
                webhook,
                cancellationToken
            ),
            _ => throw new InvalidOperationException(
                "Unknown workflow effect."
            ),
        };

    public Task MovedAsync(
        WorkflowRun run,
        CancellationToken cancellationToken
    ) => WorkflowAudit.AppendAsync(run, cancellationToken);

    // One publication for each person and each role: someone who is named and also has the role gets both.
    private static async Task NotifyAsync(
        WorkflowRun run,
        WorkflowNotify notify,
        CancellationToken cancellationToken
    )
    {
        var actor = new WorkflowActor(run.Move.Actor);
        List<InboxAudience> audiences = Audiences(run, notify, actor);
        if (audiences.Count == 0)
        {
            return;
        }
        WorkflowNotificationSource source = run.Kind.Notifications!;
        InboxPublication publication = new(
            run.Move.Scope,
            source.PublisherApp,
            source.Type,
            audiences[0],
            SourceKey(run, notify)
        )
        {
            Texts = Texts(run, notify),
            Link = run.Kind.Link?.Invoke(run.Entry.Entity),
            // Keeps the person who made the move out of the roles.
            Actor = NotificationKeys.IsSubject(actor.Person)
                ? actor.Person
                : null,
        };
        await run
            .Services.GetRequiredService<EfNotificationWriter>()
            .PublishAllAsync(publication, audiences, run.Db, cancellationToken)
            .ConfigureAwait(false);
    }

    private static List<InboxAudience> Audiences(
        WorkflowRun run,
        WorkflowNotify notify,
        WorkflowActor actor
    )
    {
        var audiences = new List<InboxAudience>();
        var told = new HashSet<AuthenticationSubject>();
        foreach (WorkflowRecipient recipient in notify.To)
        {
            if (recipient.IsRole)
            {
                audiences.Add(InboxAudience.ForGroup(recipient.Key));
                continue;
            }
            WorkflowValue people = run.Values.Current(recipient.Key);
            if (people.IsEmpty)
            {
                WorkflowTelemetry.Skip(WorkflowTelemetry.Notify);
                continue;
            }
            audiences.AddRange(
                people
                    .AsPeople.Where(person =>
                        person != actor.Person && told.Add(person)
                    )
                    .Select(InboxAudience.ForSubject)
            );
            if (told.Count > MaximumPeople)
            {
                throw new InvalidOperationException(
                    $"A transition of the workflow kind {run.Kind.Key} notifies more than {MaximumPeople} persons at once: notify a role instead, which is one notification for everyone who has it."
                );
            }
        }
        return audiences;
    }

    // In every locale that the host has now: a language it removed is left out, and one that the workflow lacks gets
    // the first text.
    private static ImmutableArray<InboxPublicationText> Texts(
        WorkflowRun run,
        WorkflowNotify notify
    ) =>
        [
            .. run
                .Services.GetRequiredService<IOptions<NotificationOptions>>()
                .Value.Locales.Select(locale => new InboxPublicationText(
                    locale,
                    notify.Title.Fill(
                        locale,
                        InboxFormatLimits.Title,
                        run.Texts
                    ),
                    notify.Text.Fill(locale, InboxFormatLimits.Text, run.Texts)
                )),
        ];

    private static async Task MailAsync(
        WorkflowRun run,
        WorkflowMail mail,
        CancellationToken cancellationToken
    )
    {
        WorkflowValue address = run.Values.Current(mail.To);
        // An address that the outbox refuses, from the profile of somebody, does not stop the move either.
        if (address.IsEmpty || !EfMailOutboxWriter.IsRecipient(address.AsText))
        {
            WorkflowTelemetry.Skip(WorkflowTelemetry.Mail);
            return;
        }
        object entity = run.Entry.Entity;
        WorkflowMailSource source = run.Kind.Mail!;
        // Nor does a locale that is none.
        string? locale = ((WorkflowAddress)run.Kind.Fields[mail.To]).Locale(
            entity
        );
        locale = MailTemplateLocales.IsLocale(locale) ? locale : null;
        var item = new MailOutboxItem(
            source.AppId,
            source.Template,
            address.AsText,
            JsonSerializer.SerializeToElement(
                new Dictionary<string, string?>(StringComparer.Ordinal)
                {
                    ["title"] = mail.Title.Fill(
                        locale,
                        InboxFormatLimits.Title,
                        run.Texts
                    ),
                    ["text"] = mail.Text.Fill(
                        locale,
                        InboxFormatLimits.Text,
                        run.Texts
                    ),
                    ["link"] = run.Kind.Link?.Invoke(entity),
                }
            )
        )
        {
            Locale = locale,
        };
        if (source.Adjust is { } adjust)
        {
            item = adjust(entity, item);
            // The outbox replaces the older mail at once, so a move that then fails would lose it.
            if (item.SupersedeKey is not null)
            {
                throw new InvalidOperationException(
                    $"The mail of the workflow kind {run.Kind.Key} has a SupersedeKey: a move can add a mail and cannot replace one."
                );
            }
        }
        await run
            .Services.GetRequiredService<IMailOutboxWriter>()
            .EnqueueAsync(item, run.Db, cancellationToken)
            .ConfigureAwait(false);
    }

    private static async Task PublishAsync(
        WorkflowRun run,
        WorkflowWebhook webhook,
        CancellationToken cancellationToken
    )
    {
        object entity = run.Entry.Entity;
        WorkflowWebhookSource source = run.Kind.Webhooks[webhook.Type];
        await run
            .Services.GetRequiredService<IWebhookWriter>()
            .PublishAsync(
                new WebhookEvent(
                    run.Move.Scope,
                    webhook.Type,
                    source.Data(entity, run.Move),
                    SourceKey(run, webhook)
                )
                {
                    OccurredAt = run.Move.At,
                    // The writer refuses more than it can store: one left out would survive an erasure.
                    SubjectKeys =
                    [
                        .. (source.About?.Invoke(entity) ?? [])
                            .Select(InboxRealtimeGroups.SubjectKey)
                            .Distinct(StringComparer.Ordinal),
                    ],
                },
                run.Db,
                cancellationToken
            )
            .ConfigureAwait(false);
    }

    // The id of the move is new each time, so nothing is taken for a repetition.
    private static string SourceKey(WorkflowRun run, WorkflowEffect effect)
    {
        int place = 0;
        while (!ReferenceEquals(run.Decision.Effects[place], effect))
        {
            place++;
        }
        return "workflow:"
            + run.Move.Id.ToString("N")
            + ":"
            + place.ToString(CultureInfo.InvariantCulture);
    }

    private void RequireType(
        WorkflowKind kind,
        WorkflowNotificationSource source
    )
    {
        NotificationTypeRegistry types =
            root.GetRequiredService<NotificationTypeRegistry>();
        if (
            types.Find(source.Type) is not { PublisherTexts: true }
            || !types.IsGranted(source.PublisherApp, source.Type)
        )
        {
            throw Unusable(
                kind,
                "needs the notification type '"
                    + source.Type
                    + "' registered with PublisherTexts and granted to '"
                    + source.PublisherApp
                    + "'"
            );
        }
    }

    private void RequireTypes(WorkflowKind kind)
    {
        WebhookTypeRegistry types =
            root.GetRequiredService<WebhookTypeRegistry>();
        foreach (string type in kind.Webhooks.Keys)
        {
            if (WebhookKeys.IsReservedType(type) || types.Find(type) is null)
            {
                throw Unusable(
                    kind,
                    "needs the webhook type '"
                        + type
                        + "' declared with AddTasselliWebhooks"
                );
            }
        }
    }

    private static void RequireTable(
        WorkflowKind kind,
        IModel model,
        Type record,
        string mapping
    )
    {
        if (model.FindEntityType(record) is null)
        {
            throw Unusable(
                kind,
                "needs " + mapping + " in the context of its entity"
            );
        }
    }

    private static InvalidOperationException Unusable(
        WorkflowKind kind,
        string reason
    ) => new("The workflow kind '" + kind.Key + "' " + reason + ".");
}
