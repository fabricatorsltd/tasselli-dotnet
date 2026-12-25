using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.Secrets;
using Tasselli.Tenancy;
using Tasselli.Webhooks;
using Tasselli.Webhooks.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

public sealed class WebhookOptInTests
{
    [Fact]
    public void AHostThatDoesNotRegisterWebhooksSeesNoWebhookService()
    {
        ServiceProvider provider = new ServiceCollection()
            .AddLogging()
            .BuildServiceProvider();
        Assert.Empty(provider.GetServices<IHostedService>());
        Assert.Null(provider.GetService<IWebhookWriter>());
        Assert.Null(provider.GetService<IWebhookSubscriptions>());
        Assert.Null(provider.GetService<IWebhookSecretResealer>());
        Assert.Null(provider.GetService<IWebhookVerification>());
        Assert.Null(provider.GetService<IWebhookScopeGroups>());
        Assert.Null(provider.GetService<IWebhookTraceReader>());
    }

    [Fact]
    public void RegisteringTheTypesAddsNoHostedServiceAndNoStore()
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddTasselliWebhooks(webhooks =>
            webhooks.Type("a.b", type => type.Describe("A."))
        );
        using ServiceProvider provider = services.BuildServiceProvider();
        Assert.Empty(provider.GetServices<IHostedService>());
        Assert.Null(provider.GetService<IWebhookWriter>());
        Assert.Null(provider.GetService<IWebhookPublisher>());
    }

    [Fact]
    public void RegisteringTheTypesTwiceIsRefused()
    {
        var services = new ServiceCollection();
        services.AddTasselliWebhooks(webhooks =>
            webhooks.Type("a.b", type => type.Describe("A."))
        );
        Assert.Throws<InvalidOperationException>(() =>
            services.AddTasselliWebhooks(webhooks =>
                webhooks.Type("a.c", type => type.Describe("A."))
            )
        );
    }

    [Fact]
    public void TheStoreNeedsTheTypes() =>
        Assert.Throws<InvalidOperationException>(() =>
            new ServiceCollection().AddTasselliWebhookStore<WebhookStoreFixture.WebhookContext>()
        );

    [Fact]
    public async Task StartFailsWithoutTheSecretProtector()
    {
        HostApplicationBuilder builder = Host.CreateEmptyApplicationBuilder(
            new HostApplicationBuilderSettings()
        );
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync();
        builder.Services.AddLogging();
        builder.Services.AddSingleton<ITenantDatabaseRouter>(fixture.Router);
        builder.Services.AddTasselliWebhooks(webhooks =>
            webhooks.Type("a.b", type => type.Describe("A."))
        );
        builder.Services.AddTasselliWebhookStore<WebhookStoreFixture.WebhookContext>();
        using IHost host = builder.Build();
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            host.StartAsync()
        );
    }

    [Fact]
    public async Task StartFailsWithAnInvalidInFlightCap()
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync();
        HostApplicationBuilder builder = Host.CreateEmptyApplicationBuilder(
            new HostApplicationBuilderSettings()
        );
        builder.Services.AddLogging();
        builder.Services.AddSingleton<ITenantDatabaseRouter>(fixture.Router);
        builder.Services.AddSingleton<ISecretProtector>(
            fixture.Runtime.Secrets
        );
        builder.Services.AddSingleton(fixture.Runtime.Payloads);
        builder.Services.AddTasselliWebhooks(
            webhooks => webhooks.Type("a.b", type => type.Describe("A.")),
            options =>
            {
                options.Parallelism = 4;
                options.PerScopeInFlight = 4;
            }
        );
        builder.Services.AddTasselliWebhookStore<WebhookStoreFixture.WebhookContext>();
        using IHost host = builder.Build();
        await Assert.ThrowsAsync<OptionsValidationException>(() =>
            host.StartAsync()
        );
    }

    [Fact]
    public async Task PrivateNetworkOutsideDevelopmentWithoutACallbackFailsStart()
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync();
        HostApplicationBuilder builder = Host.CreateEmptyApplicationBuilder(
            new HostApplicationBuilderSettings()
        );
        builder.Services.AddLogging();
        builder.Services.AddSingleton<ITenantDatabaseRouter>(fixture.Router);
        builder.Services.AddSingleton<ISecretProtector>(
            fixture.Runtime.Secrets
        );
        builder.Services.AddSingleton(fixture.Runtime.Payloads);
        builder.Services.AddTasselliWebhooks(
            webhooks => webhooks.Type("a.b", type => type.Describe("A.")),
            options => options.AllowPrivateNetwork = true
        );
        builder.Services.AddTasselliWebhookStore<WebhookStoreFixture.WebhookContext>();
        using IHost host = builder.Build();
        await Assert.ThrowsAsync<OptionsValidationException>(() =>
            host.StartAsync()
        );
    }
}
