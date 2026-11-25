using Fabricators.Kernel.AspNetCore;
using Fabricators.Kernel.Security.Authorization;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace Fabricators.Integrations.Tests;

public sealed class PermissionRouterTests
{
    private static readonly PermissionActor Actor = new(
        "cloud",
        "subject",
        PermissionActorKind.Human
    );

    private static readonly PermissionDefinition SalesRead = new(
        "acme.sales.order.read",
        "acme.sales",
        "Read an order."
    );

    private static readonly PermissionDefinition PayrollRead = new(
        "acme.payroll.slip.read",
        "acme.payroll",
        "Read a pay slip."
    );

    private static readonly PermissionDefinition ReportsRead = new(
        "acme.sales.reports.read",
        "acme.sales.reports",
        "Read a sales report."
    );

    [Fact]
    public async Task RouterUsesOnlyTheExactOwnerAndDeniesUncoveredOwners()
    {
        var sales = new Recording(true);
        var payroll = new Recording(false);
        var router = new PermissionOwnerRouter([
            KeyValuePair.Create<string, IPermissionAuthorizer>(
                "acme.sales",
                sales
            ),
            KeyValuePair.Create<string, IPermissionAuthorizer>(
                "acme.payroll",
                payroll
            ),
        ]);
        Assert.True(await router.IsGrantedAsync(new(Actor, SalesRead, null)));
        Assert.False(
            await router.IsGrantedAsync(new(Actor, PayrollRead, null))
        );
        Assert.False(
            await router.IsGrantedAsync(new(Actor, ReportsRead, null))
        );
        Assert.Equal(["acme.sales"], sales.Owners);
        Assert.Equal(["acme.payroll"], payroll.Owners);
    }

    [Fact]
    public async Task FallbackIsExplicitAndNeverOverridesADedicatedDenial()
    {
        var payroll = new Recording(false);
        var fallback = new Recording(true);
        var router = new PermissionOwnerRouter(
            [
                KeyValuePair.Create<string, IPermissionAuthorizer>(
                    "acme.payroll",
                    payroll
                ),
            ],
            fallback
        );
        Assert.False(
            await router.IsGrantedAsync(new(Actor, PayrollRead, null))
        );
        Assert.True(await router.IsGrantedAsync(new(Actor, ReportsRead, null)));
        Assert.Equal(["acme.sales.reports"], fallback.Owners);
    }

    [Fact]
    public void DuplicateOrInvalidOwnersAreRejected()
    {
        var any = new Recording(true);
        Assert.Throws<ArgumentException>(() =>
            new PermissionOwnerRouter([
                KeyValuePair.Create<string, IPermissionAuthorizer>(
                    "acme.sales",
                    any
                ),
                KeyValuePair.Create<string, IPermissionAuthorizer>(
                    "acme.sales",
                    any
                ),
            ])
        );
        Assert.ThrowsAny<ArgumentException>(() =>
            new PermissionOwnerRouter([
                KeyValuePair.Create<string, IPermissionAuthorizer>(
                    "Acme.Sales",
                    any
                ),
            ])
        );
        var services = new ServiceCollection();
        services.AddFoundationPermissionOwner<GrantSales>("acme.sales");
        Assert.Throws<InvalidOperationException>(() =>
            services.AddFoundationPermissionOwner<DenyAll>("acme.sales")
        );
        services.AddFoundationPermissionFallback<DenyAll>();
        Assert.Throws<InvalidOperationException>(() =>
            services.AddFoundationPermissionFallback<GrantSales>()
        );
        var plain = new ServiceCollection();
        plain.AddScoped<IPermissionAuthorizer, DenyAll>();
        Assert.Throws<InvalidOperationException>(() =>
            plain.AddFoundationPermissionOwner<GrantSales>("acme.sales")
        );
    }

    [Fact]
    public void APlainAuthorizerAddedAfterTheRouterFailsStartup()
    {
        var services = new ServiceCollection();
        services.AddFoundationPermissionOwner<GrantSales>("acme.sales");
        services.AddScoped<IPermissionAuthorizer, DenyAll>();
        using ServiceProvider provider = services.BuildServiceProvider();
        Assert.Throws<OptionsValidationException>(() =>
            provider.GetRequiredService<IStartupValidator>().Validate()
        );
    }

    [Fact]
    public async Task RegisteredRouterDrivesTheCheckerPerOwner()
    {
        var services = new ServiceCollection();
        services.AddFoundationAuthorization(
            SalesRead,
            PayrollRead,
            ReportsRead
        );
        services.AddFoundationPermissionOwner<GrantSales>("acme.sales");
        services.AddFoundationPermissionOwner<DenyAll>("acme.payroll");
        await using ServiceProvider provider = services.BuildServiceProvider();
        provider.GetRequiredService<IStartupValidator>().Validate();
        await using AsyncServiceScope scope = provider.CreateAsyncScope();
        PermissionChecker checker =
            scope.ServiceProvider.GetRequiredService<PermissionChecker>();
        Assert.True(await checker.IsGrantedAsync(Actor, SalesRead.Id));
        Assert.False(await checker.IsGrantedAsync(Actor, PayrollRead.Id));
        Assert.False(await checker.IsGrantedAsync(Actor, ReportsRead.Id));
        Assert.False(
            await checker.IsGrantedAsync(
                Actor,
                FoundationPermissions.DiagnosticsRead
            )
        );
    }

    private sealed class Recording(bool grant) : IPermissionAuthorizer
    {
        public List<string> Owners { get; } = [];

        public Task<bool> IsGrantedAsync(
            PermissionRequest request,
            CancellationToken cancellationToken = default
        )
        {
            Owners.Add(request.Permission.Owner);
            return Task.FromResult(grant);
        }
    }

    // A deliberately permissive module: the router must still confine it.
    private sealed class GrantSales : IPermissionAuthorizer
    {
        public Task<bool> IsGrantedAsync(
            PermissionRequest request,
            CancellationToken cancellationToken = default
        ) => Task.FromResult(true);
    }

    private sealed class DenyAll : IPermissionAuthorizer
    {
        public Task<bool> IsGrantedAsync(
            PermissionRequest request,
            CancellationToken cancellationToken = default
        ) => Task.FromResult(false);
    }
}
