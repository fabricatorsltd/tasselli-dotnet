using System.Collections.Immutable;
using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Tasselli.Application.Auditing;
using Tasselli.Application.Localization;
using Tasselli.Application.Mailing;
using Tasselli.Application.Notifications;
using Tasselli.Application.Security.Secrets;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Auditing.EntityFrameworkCore;
using Tasselli.Infrastructure.Mailing;
using Tasselli.Infrastructure.Notifications;
using Tasselli.Security.DataProtection;

namespace Tasselli.Integrations.Tests;

// The features of the account database, with the catalog router registered:
// they work outside a tenant and inside one, always on the account database.
public sealed class CatalogAccountSideTests
{
    [Fact]
    public Task Account_mail_notifications_and_audit_stay_in_the_account_database() =>
        AccountAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task Account_mail_notifications_and_audit_stay_in_the_account_database_on_the_test_server() =>
        AccountAsync(server: true);

    private static async Task AccountAsync(bool server)
    {
        await using CatalogFixture fixture = await CatalogFixture.CreateAsync(
            server,
            "a"
        );
        IHost host = await fixture.StartAsync(after: Features);

        await WriteAsync("outside");
        await host.Scope()
            .RunAsync("a", _ => WriteAsync("inside"), CancellationToken.None);

        await using AccountDb stored = fixture.PlainAccount();
        Assert.Equal(2, await stored.Members.CountAsync());
        Assert.Equal(2, await stored.Set<AuditEntryRecord>().CountAsync());
        Assert.Equal(2, await stored.Set<MailOutboxRecord>().CountAsync());
        Assert.Equal(2, await stored.Set<NotificationRecord>().CountAsync());

        async Task WriteAsync(string name)
        {
            await using AsyncServiceScope scope =
                host.Services.CreateAsyncScope();
            IServiceProvider services = scope.ServiceProvider;
            await using AccountDb account = await services
                .GetRequiredService<IDbContextFactory<AccountDb>>()
                .CreateDbContextAsync();
            using IDisposable acting = services
                .GetRequiredService<IAuditScope>()
                .RunAs(new AuditActor("job", AuditActorKind.System));
            account.Add(new Member { Name = name });
            await services
                .GetRequiredService<IMailOutboxWriter>()
                .EnqueueAsync(
                    new MailOutboxItem(
                        "qa",
                        "welcome",
                        name + "@example.test",
                        JsonSerializer.SerializeToElement(new { Name = name })
                    ),
                    account
                );
            await account.SaveChangesAsync();
            // Tasselli's own notice, which goes through the router.
            await services
                .GetRequiredService<ITasselliInboxPublisher>()
                .PublishTasselliAndSaveAsync(
                    new InboxPublication(
                        NotificationKeys.AccountScope,
                        "tasselli",
                        "tasselli.security.test",
                        InboxAudience.ForSubject(new("tests", Guid.NewGuid())),
                        name
                    ),
                    CancellationToken.None
                );
        }
    }

    private static void Features(IServiceCollection services)
    {
        var ports = new Ports();
        // With a database for each tenant a partition names its database.
        services.AddSingleton<IAuditPartitionResolver, AccountPartition>();
        services.AddTasselliAuditTrail<AccountDb>();
        services.AddSingleton<IBinarySecretProtector>(
            new DataProtectionSecretProtector(
                new EphemeralDataProtectionProvider()
            )
        );
        services.AddTasselliMailOutbox<AccountDb>(options =>
        {
            options.MessageIdDomain = "mail.test";
            options.DefaultFrom = "noreply@app.test";
        });
        services.AddSingleton<ITranslationCatalogSource>(ports);
        services.AddSingleton<IInboxAccess>(ports);
        services.AddSingleton<IInboxRecipientDirectory>(ports);
        services.AddTasselliNotificationTypes(types =>
            types
                .AddTasselli("tasselli.security.test", type =>
                    type.Catalog("qa", "closed.title", "closed.text")
                        .Allow(InboxChannel.InApp)
                        .Mandatory()
                )
                .GrantTasselli("tasselli")
        );
        services.AddTasselliNotifications<AccountDb>(options =>
        {
            options.Locales = ["en"];
            options.DefaultLocale = "en";
        });
    }

    private sealed class AccountPartition : IAuditPartitionResolver
    {
        public ValueTask<string> ResolveAsync(
            AuditPartitionRequest request,
            CancellationToken cancellationToken
        ) => ValueTask.FromResult("s0.c-account");
    }

    private sealed class Ports
        : ITranslationCatalogSource,
            IInboxAccess,
            IInboxRecipientDirectory
    {
        public Task<TranslationCatalogSnapshot?> ReadAsync(
            TranslationCatalogScope scope,
            string locale,
            CancellationToken cancellationToken
        ) =>
            Task.FromResult<TranslationCatalogSnapshot?>(
                new(
                    scope,
                    locale,
                    "1",
                    new Dictionary<string, string>
                    {
                        ["closed.title"] = "Closed",
                        ["closed.text"] = "It is closed.",
                    }.ToImmutableDictionary()
                )
            );

        public ValueTask<InboxReader?> ResolveReaderAsync(
            ClaimsPrincipal principal,
            string scope,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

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
            IReadOnlyList<(
                InboxAudience Audience,
                DateTimeOffset CreatedAt
            )> items,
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

        public ValueTask<IReadOnlyList<InboxRecipient>> ResolveAsync(
            string scope,
            IReadOnlyList<AuthenticationSubject> subjects,
            CancellationToken cancellationToken
        ) => ValueTask.FromResult<IReadOnlyList<InboxRecipient>>([]);
    }
}
