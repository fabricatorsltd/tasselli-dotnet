using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Tasselli.Application.Security.Secrets;
using Tasselli.Infrastructure.Mailing;
using Tasselli.Infrastructure.Notifications;
using Tasselli.Recovery;
using Tasselli.Recovery.EntityFrameworkCore;
using Tasselli.Security.DataProtection;
using Tasselli.Tenancy.Catalog;
using Tasselli.Webhooks;
using Tasselli.Webhooks.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// Hosts whose registrations do not fit the recovery: they stop with the reason.
public sealed class RecoveryHostTests
{
    // Webhooks, notifications and mailboxes ask the router for their database, and the
    // catalog behind this one cannot be read.
    [Fact]
    public async Task A_catalog_router_is_named_before_a_store_opens_its_database()
    {
        HostApplicationBuilder builder = Host.CreateEmptyApplicationBuilder(
            new HostApplicationBuilderSettings()
        );
        builder
            .Services.AddLogging()
            .AddSingleton<IDataProtectionProvider>(
                new EphemeralDataProtectionProvider()
            )
            .AddSingleton<ISecretProtector, DataProtectionSecretProtector>()
            .AddSingleton<
                IBinarySecretProtector,
                DataProtectionSecretProtector
            >()
            .AddDbContextFactory<WholeDb>(options =>
                options.UseSqlite("Data Source=/none/none.db")
            )
            .AddTasselliTenantDatabases<WholeDb, EmptyDb>(
                (options, connection) => options.UseSqlite(connection)
            )
            .AddTasselliWebhooks(types =>
                types.Type("crm.ping", type => type.Describe("A ping."))
            )
            .AddTasselliWebhookStore<WholeDb>()
            .AddTasselliNotificationTypes(_ => { })
            .AddTasselliNotifications<WholeDb>(options =>
            {
                options.Locales = ["en"];
                options.DefaultLocale = "en";
            })
            .AddTasselliMailboxGrants<WholeDb>()
            .AddTasselliRecovery<WholeDb>(options =>
            {
                options.Environment = "production";
                options.Generation = 0;
                options.WithoutHistory = true;
            });
        using IHost host = builder.Build();
        await using AsyncServiceScope scope = host.Services.CreateAsyncScope();
        IRecoveryRunner runner =
            scope.ServiceProvider.GetRequiredService<IRecoveryRunner>();

        Exception[] errors =
        [
            await Assert.ThrowsAnyAsync<Exception>(host.CheckAsync),
            await Assert.ThrowsAnyAsync<Exception>(() =>
                runner.RunAsync(RecoveryFixture.Request())
            ),
            await Assert.ThrowsAnyAsync<Exception>(() =>
                runner.AcknowledgeStepAsync("tasselli.webhooks", "ops:restore")
            ),
        ];

        Assert.All(errors, error =>
            Assert.StartsWith(
                "The recovery works on one database",
                error.Message
            )
        );
    }

    // The outbox works in the unit of work of a scope, without a factory.
    [Fact]
    public async Task Mail_without_a_context_factory_stops_the_host()
    {
        await using RecoveryFixture fixture =
            await RecoveryFixture.CreateAsync();
        IServiceCollection services = fixture.Services([], options =>
            options.Generation = 0
        );
        services
            .AddDbContext<WholeDb>(fixture.Use)
            .AddTasselliMailOutbox<WholeDb>(options =>
            {
                options.MessageIdDomain = "mail.test";
                options.DefaultFrom = "noreply@app.test";
            });
        // Not validated, as a host of production is not.
        await using ServiceProvider process = services.BuildServiceProvider();

        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(
                process.StartAsync
            );

        Assert.Contains("IDbContextFactory", error.Message);
        Assert.Contains(nameof(WholeDb), error.Message);
    }
}
