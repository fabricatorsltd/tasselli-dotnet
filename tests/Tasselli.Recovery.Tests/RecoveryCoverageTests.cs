using System.Reflection;
using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Hosting;

namespace Tasselli.Integrations.Tests;

// Every table and every background service of the packages, each with its
// recovery step or the reason it needs none. A new one fails these tests until
// somebody has decided what a restore does to it (RFC 0021).
public sealed partial class RecoveryCoverageTests
{
    // The published names. They are recorded in the databases of the hosts, so
    // they do not change.
    internal static readonly string[] Steps =
    [
        "tasselli.accounts.keys",
        "tasselli.action-confirmations",
        "tasselli.alerts",
        "tasselli.api-keys",
        "tasselli.audit",
        "tasselli.calendar-grants",
        "tasselli.calendar-grants.keys",
        "tasselli.challenges",
        "tasselli.decoys",
        "tasselli.erasure",
        "tasselli.external-login-intents",
        "tasselli.factors",
        "tasselli.login-continuations",
        "tasselli.mail",
        "tasselli.mail.keys",
        "tasselli.mailbox-grants",
        "tasselli.mailbox-grants.keys",
        "tasselli.notifications",
        "tasselli.oidc-login-intents",
        "tasselli.one-time-intents",
        "tasselli.passwords",
        "tasselli.provider-grants",
        "tasselli.provider-grants.keys",
        "tasselli.refresh-sessions",
        "tasselli.remembered-factors",
        "tasselli.sessions",
        "tasselli.webhooks",
        "tasselli.webhooks.keys",
    ];

    private const string Trail =
        "The chains go on from the restored head, and recovery.completed says why.";
    private const string Told =
        "Goes back with the database, and the report tells the operator.";
    private const string Log = "Says what happened; nothing is done again.";
    private const string Catalog =
        "Only hosts with a database for each tenant have it, and the recovery refuses those.";

    // The name of a step, or the reason why not.
    private static readonly Dictionary<string, string> Tables = new()
    {
        // Tasselli.Authentication.EntityFrameworkCore
        ["AuthenticationAccountRecord"] = "tasselli.factors",
        ["AuthenticationCredentialRecord"] = "tasselli.factors",
        ["AuthenticationPasswordRecord"] = "tasselli.passwords",
        ["AuthenticationChallengeRecord"] = "tasselli.challenges",
        ["InteractiveSessionRecord"] = "tasselli.sessions",
        ["InteractiveSessionTokenRecord"] = "tasselli.sessions",
        ["LoginContinuationRecord"] = "tasselli.login-continuations",
        ["OidcLoginIntentRecord"] = "tasselli.oidc-login-intents",
        ["ExternalLoginIntentRecord"] = "tasselli.external-login-intents",
        ["OneTimeIntentRecord"] = "tasselli.one-time-intents",
        ["ActionConfirmationRecord"] = "tasselli.action-confirmations",
        ["RememberedFactorRecord"] = "tasselli.remembered-factors",
        ["ProviderGrantRecord"] = "tasselli.provider-grants",
        ["ActionLimitRecord"] = "It only refuses, and it expires.",
        ["NetworkZoneRecord"] = Told,
        ["AccessRuleRecord"] = Told,
        ["AuthenticationAccessContextRecord"] = Log,
        ["AuthenticationAuditRecord"] = Log,
        ["AuthenticationAuditInspectionRecord"] = Log,
        ["AuthenticationAuditActionRecord"] = Log,
        ["AuthenticationAuditAccessRecord"] = Log,
        ["AuthenticationAuditAccessSourceRecord"] = Log,
        ["AuthenticationAuditChainRecord"] = Trail,
        ["AccessPendingRecord"] = Trail,
        ["AccessSealRecord"] = Trail,
        ["AccessChainHeadRecord"] = Trail,
        ["AccessCheckpointRecord"] = Trail,
        // Tasselli.Infrastructure
        ["RefreshSessionRecord"] = "tasselli.refresh-sessions",
        ["UserSessionCounter"] = "tasselli.refresh-sessions",
        ["ApiKeyRecord"] = "tasselli.api-keys",
        ["ApiConsumer"] = Told,
        ["MailOutboxRecord"] = "tasselli.mail",
        ["MailOutboxMarkerRecord"] =
            "It stops a second mail with the same key; the RFC says that later ones are gone.",
        ["MailboxGrantRecord"] = "tasselli.mailbox-grants",
        ["MailboxRevocationRecord"] = "tasselli.mailbox-grants",
        ["CalendarGrantRecord"] = "tasselli.calendar-grants",
        ["CalendarRevocationRecord"] = "tasselli.calendar-grants",
        ["CalendarPublicationRecord"] = "tasselli.calendar-grants",
        ["MailDeliveryLogRecord"] = Log,
        ["MailPreviewRecord"] =
            "What a sent mail looked like; nothing sends from it, and it expires.",
        ["MailTemplateRecord"] = "Texts of the product.",
        ["NotificationDeliveryRecord"] = "tasselli.notifications",
        ["NotificationRecipientRecord"] = "tasselli.notifications",
        ["NotificationDigestRecord"] = "tasselli.notifications",
        ["NotificationPushRecord"] = "tasselli.notifications",
        ["NotificationRecord"] = "The inbox, which stays.",
        ["NotificationTextRecord"] = "The inbox, which stays.",
        ["NotificationMentionRecord"] = "The inbox, which stays.",
        ["NotificationReadRecord"] = "The inbox, which stays.",
        ["NotificationReadMarkRecord"] = "The inbox, which stays.",
        ["NotificationPreferenceRecord"] = Told,
        ["NotificationDigestSettingRecord"] = Told,
        ["NotificationUnsubscribeTargetRecord"] = Told,
        ["PresenceEntryRecord"] = "It expires in minutes.",
        ["IdempotencyRecord"] =
            "Goes back with what the requests changed in the same database, so a repeat runs again exactly where the change is gone; it expires.",
        ["UsageEntryRecord"] = "Counts of use; nothing is sent from them.",
        ["UsageOptOutRecord"] = Told,
        ["ServerSetting"] = "A view of the server, not a table.",
        // Tasselli.Webhooks.EntityFrameworkCore
        ["WebhookSubscriptionRecord"] = "tasselli.webhooks",
        ["WebhookMessageRecord"] = "tasselli.webhooks",
        ["WebhookDeliveryRecord"] = "tasselli.webhooks",
        ["WebhookSecretRecord"] = "tasselli.webhooks.keys",
        ["WebhookMessageSubjectRecord"] =
            "The people of a message, for the erasure.",
        ["WebhookAttemptRecord"] = Log,
        ["WebhookScopeGroupRecord"] = "A setting of the product.",
        ["WebhookReceiptRecord"] = Told,
        // Tasselli.Push.EntityFrameworkCore
        ["PushPhoneRecord"] =
            "Removed phones and old targets come back with the database; the guide says to have the apps send their target again.",
        ["PushHandleRecord"] =
            "Revoked handles come back with the database; the guide says to revoke them again.",
        // Tasselli.Workflows.EntityFrameworkCore
        ["WorkflowRecord"] =
            "Drawn by people, like the states of the entities beside it, and goes back with them.",
        ["WorkflowVersionRecord"] =
            "Never changed. Its id is random, so no process takes a version published after the restore for a lost one with its number.",
        // Tasselli.Detection.EntityFrameworkCore
        ["SecurityAlertDeliveryRecord"] = "tasselli.alerts",
        ["DecoyRegistryShardRecord"] = "tasselli.decoys",
        ["SecuritySignalRecord"] = Log,
        ["SecurityAlertMarkerRecord"] =
            "It joins repeated alerts; a repeated alert is better than a lost one.",
        // Tasselli.Auditing.EntityFrameworkCore
        ["AuditEntryRecord"] = "tasselli.audit",
        ["AuditPendingRecord"] = Trail,
        ["AuditSealRecord"] = Trail,
        ["AuditChainHeadRecord"] = Trail,
        ["AuditCheckpointRecord"] = Trail,
        ["AuditRetirementRecord"] = Trail,
        ["AuditVerificationRecord"] =
            "One that waited starts again, reads only and expires.",
        // Tasselli.Recovery.EntityFrameworkCore
        ["RecoveryStateRecord"] = "The recovery itself.",
        // Tasselli.Tenancy.*
        ["TenantIdentityRecord"] =
            "Says whose the database is, which a restore does not change.",
        ["TenantDatabaseRecord"] = Catalog,
        ["TenantApplicationConnectionRecord"] = Catalog,
        ["TenantSealerConnectionRecord"] = Catalog,
        ["TenantRetentionConnectionRecord"] = Catalog,
    };

    private const string Cleans =
        "Deletes only rows that have expired by their own dates.";
    private const string Anchors =
        "The chains go on from the restored head. It also gives new checkpoints to the IAuditCheckpointAnchor of the host, outside the database, where the later ones of the old chain stay.";
    private const string Reads = "Reads only.";

    // What works after the start: the start check keeps all of it from
    // running on a restored database. The step whose rows it takes up when it
    // runs afterwards, or the reason why it can take up anything it finds.
    private static readonly Dictionary<string, string> Workers = new()
    {
        ["MailOutboxDispatcher"] = "tasselli.mail",
        ["MailOutboxTenantDispatcher"] = "tasselli.mail",
        ["MailboxGrantWorker"] = "tasselli.mailbox-grants",
        ["CalendarGrantWorker"] = "tasselli.calendar-grants",
        ["NotificationDispatcher"] = "tasselli.notifications",
        ["WebhookDispatcher"] = "tasselli.webhooks",
        ["SecurityAlertDispatcher"] = "tasselli.alerts",
        ["DecoyRegistryRefresher"] = "tasselli.decoys",
        ["DecoyProvisioningJob"] = "tasselli.decoys",
        ["ProviderGrantHostedService"] = "tasselli.provider-grants",
        ["ApiKeyHostedService"] = "tasselli.api-keys",
        ["RealtimeSessionSweep"] = "tasselli.sessions",
        ["ActionConfirmationSweep"] = Cleans,
        ["AccessHostedService"] =
            "Deletes expired rows, and records refusals of this process.",
        ["DrillJanitor"] =
            "Deletes what a drill left more than an hour ago, by its age, only where drills may run.",
        ["IdempotencyPurge"] = Cleans,
        ["IdentityCleaner"] = Cleans,
        ["PresenceSweep"] = Cleans,
        ["PushPhoneSweep"] =
            "Removes phones by the dates of their rows, which a restore makes older; such a phone registers again.",
        ["SessionPruner"] = Cleans,
        ["SignalRetentionService"] = Cleans,
        ["UsageSweep"] = Cleans,
        ["WebhookReceiptPurge"] = Cleans,
        ["AuditRetentionService"] =
            "Deletes entries that are past their retention. It also gives the record of it to the IAuditCheckpointAnchor of the host, outside the database.",
        ["AuditSealer"] = Anchors,
        ["AuditTenantSealer"] = Anchors,
        ["AuditVerificationWorker"] = Reads,
        ["AccessBlockRefreshService"] = Reads,
        ["ConnectionLimitCheck"] = Reads,
        ["WebhookQueueSampler"] = Reads,
        ["DecoySweep"] =
            "Writes a signal for a refused password that has none; a repeated alert is better than a lost one.",
        ["SignalFlushService"] =
            "Writes the signals of this process, which has none at its start.",
        ["PresenceWatchCheck"] = "Holds the watches of this process only.",
        ["ApprovalWakeService"] =
            "Wakes phones for the requests of this process, which has none at its start, and only while the session of the phone is live.",
        // Each checks or logs a configuration once.
        ["DecoyStartup"] = Reads,
        ["ExportStartupLog"] = Reads,
        ["MailSinkStartCheck"] = Reads,
        ["RecentSessionWarning"] = Reads,
        ["StartCheck"] = Reads,
        ["UnrevocableRetentionWarning"] = Reads,
    };

    // What can work before the start check, in a StartingAsync of its own.
    private const string Checks =
        "Checks the configuration and writes nothing.";

    private static readonly Dictionary<string, string> Early = new()
    {
        ["AuditModelStartCheck"] = Checks,
        ["AuditRetentionStartCheck"] = Checks,
        ["AuditRetirementMappingCheck"] = Checks,
        ["AuditVerificationStartCheck"] = Checks,
        ["KeyRingStartWarning"] = Checks,
        ["MailDispatcherStartCheck"] = Checks,
        ["NotificationStartCheck"] = Checks,
        ["NotificationTypeStartCheck"] = Checks,
        ["PresenceStartCheck"] = Checks,
        ["SearchStartCheck"] = Checks,
        ["SecurityNotificationStartCheck"] = Checks,
        ["SignedCallFileWatch"] =
            "Reads key files and logs them. Its signals start an hour later.",
        ["TenantDatabaseStartCheck"] = Checks,
        ["TenantRowsStartCheck"] = Checks,
        ["UsageStartCheck"] = Checks,
        ["WorkflowStartCheck"] = Checks,
        ["RecoveryStartCheck"] = "The check itself.",
        ["TenantCatalogRefresher"] = Catalog,
        ["HostTenantListRefresher"] = Catalog,
    };

    [Fact]
    public void Every_table_has_a_step_or_a_reason()
    {
        var mapped = new SortedSet<string>(StringComparer.Ordinal);
        foreach (Assembly assembly in Packages(MappingText()))
        {
            mapped.UnionWith(
                assembly
                    .GetTypes()
                    .SelectMany(type => type.GetInterfaces())
                    .Where(type =>
                        type.IsGenericType
                        && type.GetGenericTypeDefinition()
                            == typeof(IEntityTypeConfiguration<>)
                    )
                    .Select(type => type.GenericTypeArguments[0].Name)
            );
        }
        // Mapped without a configuration class.
        mapped.UnionWith(
            Sources()
                .SelectMany(file => EntityText().Matches(file.Text))
                .Select(match => match.Groups[1].Value)
                .Where(name => name != "T")
        );

        Assert.Equal(mapped, Tables.Keys.Order(StringComparer.Ordinal));
        AssertSteps(Tables);
        // The other two work through the stores of the rows.
        Assert.Equal(
            [
                "tasselli.accounts.keys",
                "tasselli.calendar-grants.keys",
                "tasselli.erasure",
                "tasselli.mail.keys",
                "tasselli.mailbox-grants.keys",
                "tasselli.provider-grants.keys",
            ],
            Steps.Except(Tables.Values)
        );
    }

    [Fact]
    public void Every_background_service_waits_for_the_check_or_has_a_reason()
    {
        Type[] services =
        [
            .. Packages(ServiceText())
                .SelectMany(assembly => assembly.GetTypes())
                .Where(type =>
                    !type.IsAbstract
                    && typeof(IHostedService).IsAssignableFrom(type)
                ),
        ];
        ILookup<bool, string> early = services.ToLookup(
            typeof(IHostedLifecycleService).IsAssignableFrom,
            type => type.Name.Split('`')[0]
        );

        Assert.Equal(
            early[false].Order(StringComparer.Ordinal),
            Workers.Keys.Order(StringComparer.Ordinal)
        );
        Assert.Equal(
            early[true].Order(StringComparer.Ordinal),
            Early.Keys.Order(StringComparer.Ordinal)
        );
        AssertSteps(Workers);
    }

    [Fact]
    public void The_steps_are_those_of_the_rfc()
    {
        string rfc = File.ReadAllText(
            Path.Combine(
                Root(),
                "docs",
                "rfcs",
                "0021-recovery-after-a-restore.md"
            )
        );
        string table = rfc[
            rfc.IndexOf(
                "| Stage | Steps",
                StringComparison.Ordinal
            )..rfc.IndexOf("### Public surface", StringComparison.Ordinal)
        ];

        Assert.Equal(
            Steps,
            table
                .Split('\n')
                .Skip(2)
                .Where(line => line.StartsWith('|'))
                // The columns: nothing, stage, steps, package.
                .SelectMany(line => NameText().Matches(line.Split('|')[2]))
                .Select(match => "tasselli." + match.Groups[1].Value)
                .Order(StringComparer.Ordinal)
        );
    }

    private static void AssertSteps(Dictionary<string, string> table) =>
        Assert.Empty(
            table
                .Values.Where(value =>
                    value.StartsWith("tasselli.", StringComparison.Ordinal)
                )
                .Except(Steps)
        );

    // The packages whose source has the text. One that this project does not
    // reference fails here, and needs a reference.
    private static Assembly[] Packages(Regex text) =>
        [
            .. Sources()
                .Where(file => text.IsMatch(file.Text))
                .Select(file => file.Package)
                .Distinct()
                .Select(Assembly.Load),
        ];

    private static IEnumerable<(string Package, string Text)> Sources() =>
        from project in Directory.EnumerateDirectories(
            Path.Combine(Root(), "src")
        )
        from file in Directory.EnumerateFiles(
            project,
            "*.cs",
            SearchOption.AllDirectories
        )
        let path = Path.GetRelativePath(project, file)
        where
            !path.StartsWith("obj", StringComparison.Ordinal)
            && !path.StartsWith("bin", StringComparison.Ordinal)
        select (Path.GetFileName(project), File.ReadAllText(file));

    private static string Root()
    {
        DirectoryInfo? directory = new(AppContext.BaseDirectory);
        while (
            directory is not null
            && !File.Exists(Path.Combine(directory.FullName, "Tasselli.slnx"))
        )
        {
            directory = directory.Parent;
        }
        return directory?.FullName
            ?? throw new InvalidOperationException(
                "Tasselli.slnx was not found."
            );
    }

    [GeneratedRegex(@"IEntityTypeConfiguration<\w+>")]
    private static partial Regex MappingText();

    [GeneratedRegex(@"\b[mM]odelBuilder\s*\.Entity<(\w+)>")]
    private static partial Regex EntityText();

    [GeneratedRegex(
        @"\b(IHostedService|IHostedLifecycleService|BackgroundService)\b"
    )]
    private static partial Regex ServiceText();

    [GeneratedRegex("`([a-z.-]+)`")]
    private static partial Regex NameText();
}
