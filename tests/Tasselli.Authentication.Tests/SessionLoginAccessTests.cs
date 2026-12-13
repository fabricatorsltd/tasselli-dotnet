using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Routing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.Access;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// RFC 0002, Composition with existing policy: the session /login of a host
// with access and without the identity services, and the start checks that
// keep the Login point from failing open or answering 500.
public sealed partial class SessionHttpTests
{
    [Fact]
    public async Task TheSessionLoginOfAHostWithoutTheIdentityServicesIsJudged()
    {
        await using var host = new HttpFixture();
        await host.StartAsync(services: services => SessionAccess(services));
        Assert.Null(host.App.Services.GetService<LoginFlowService>());
        string binding = await host.NativeContextAsync("ios");
        JsonElement proof = await host.JsonAsync(
            "/fixture/native/primary",
            new { },
            binding
        );

        using HttpResponseMessage response = await host.SendAsync(
            "/auth/session/native/login",
            new
            {
                userId = TestUserIds.Text("user-1"),
                proof = proof.GetProperty("token").GetString(),
                requestId = InteractiveSessionService.NewRequestId(),
            },
            binding
        );

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Contains(
            "Authentication.AccessDenied",
            await response.Content.ReadAsStringAsync(),
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task AStoreThatCannotAuditTheLoginPointFailsAtStart()
    {
        await using var host = new HttpFixture();
        OptionsValidationException error =
            await Assert.ThrowsAsync<OptionsValidationException>(() =>
                host.StartAsync(services: services =>
                {
                    SessionAccess(services);
                    services.AddSingleton<IStrongAuthenticationStore>(
                        new EfStrongAuthenticationStore<UnauditedContext>(
                            new UnauditedFactory(),
                            new DataProtectionAuthenticationStateProtector(
                                new EphemeralDataProtectionProvider()
                            )
                        )
                    );
                })
            );

        Assert.Contains(
            "AuthenticationAuditAccessConfiguration",
            error.Message,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task ARoleRuleAtTheLoginPointWithoutThePrincipalsFailsAtStart()
    {
        await using var host = new HttpFixture();
        OptionsValidationException error =
            await Assert.ThrowsAsync<OptionsValidationException>(() =>
                host.StartAsync(services: services =>
                    SessionAccess(
                        services,
                        LoginAccessHttpTests.Rule(AccessOutcome.Deny) with
                        {
                            SubjectRoles = ["contractor"],
                        }
                    )
                )
            );

        Assert.Contains(
            "names SubjectRoles",
            error.Message,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task ATenantDelegateWithAccessAndWithoutTheIdentityServicesFailsToBuild()
    {
        await using var host = new HttpFixture();

        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            {
                await host.StartAsync(
                    services: services => SessionAccess(services),
                    map: app =>
                        app.MapGet("/tenant-assurance", () => "ok")
                            .RequireTasselliAssurance(
                                AuthenticationAssurance.MultiFactor,
                                TimeSpan.FromMinutes(5),
                                false,
                                http => http.Request.Query["tenantId"]
                            )
                );
                _ = ((IEndpointRouteBuilder)host.App)
                    .DataSources.SelectMany(source => source.Endpoints)
                    .ToList();
            });

        Assert.Contains(
            "needs AddTasselliIdentity",
            error.Message,
            StringComparison.Ordinal
        );
    }

    // Access over the session harness, which registers no identity
    // services: the office zone and one Login rule for every login from
    // outside it, where the harness's requests come from.
    private static void SessionAccess(
        IServiceCollection services,
        AccessRule? rule = null
    )
    {
        services.AddScoped<IAccessPolicyStore, NoAccessStore>();
        services.AddTasselliAccess(options =>
        {
            options.AddressSource = ClientAddressSource.SocketPeer;
            options.HostZones =
            [
                new NetworkZone("office", "Office", ["198.51.100.0/24"]),
            ];
            options.HostRules =
            [
                rule ?? LoginAccessHttpTests.Rule(AccessOutcome.Deny),
            ];
        });
    }

    // The authentication tables without the access audit detail; only the
    // model is read, so no database exists.
    private sealed class UnauditedContext(
        DbContextOptions<UnauditedContext> options
    ) : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            modelBuilder.ApplyConfiguration(
                new AuthenticationAccountConfiguration()
            );
            modelBuilder.ApplyConfiguration(
                new AuthenticationAuditConfiguration()
            );
        }
    }

    private sealed class UnauditedFactory : IDbContextFactory<UnauditedContext>
    {
        public UnauditedContext CreateDbContext() =>
            new(
                new DbContextOptionsBuilder<UnauditedContext>()
                    .UseSqlite("Data Source=:memory:")
                    .Options
            );
    }
}
