using System.Net;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Auditing;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Auditing;
using Tasselli.Auditing.AspNetCore;
using Tasselli.Auditing.EntityFrameworkCore;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Authentication.EntityFrameworkCore;
using Tasselli.Tenancy;

namespace Tasselli.Integrations.Tests;

public sealed partial class SessionHttpTests
{
    [Fact]
    public Task AuditRoutesReachTenantDatabasesWithoutAContextFactory() =>
        TenantAuditRoutesAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresAuditRoutesReachTenantDatabasesWithoutAContextFactory() =>
        TenantAuditRoutesAsync(true);

    [Fact]
    public Task AuditRoutesReachALegacyChainOnlyWithTheLegacyPermission() =>
        LegacyAuditRoutesAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresAuditRoutesReachALegacyChainOnlyWithTheLegacyPermission() =>
        LegacyAuditRoutesAsync(true);

    [Fact]
    public async Task AuditRoutesRefuseToStartWithThePrefixOptInAndNoRouter()
    {
        await using var host = new HttpFixture();
        OptionsValidationException error =
            await Assert.ThrowsAsync<OptionsValidationException>(() =>
                host.StartAsync(services: services =>
                {
                    services.Configure<AuditPartitionOptions>(options =>
                        options.PrefixedPartitionsOnly = true
                    );
                    services.AddTasselliAuditTrail<AuditTestContext>();
                    services.AddTasselliAuditExport();
                })
            );
        Assert.Contains("ITenantDatabaseRouter", error.Message);
    }

    [Fact]
    public async Task AuditRoutesUnderAHostRouterServeOnlyTheDatabaseThePrefixNames()
    {
        await using AccessChainFixture<AccessChainContext> chain =
            await SealedChainAsync();
        await using TestTenantRouter router =
            await AuditTenantExportTests.TenantDatabasesAsync(
                false,
                chain.Signer
            );
        await using var host = new HttpFixture();
        // A host router without the opt-in still routes by the prefix: its
        // writer refuses unprefixed partitions, so they are legacy here.
        await StartTenantAuditAsync(host, chain, router, optIn: false);
        Caller caller = await OldSessionAsync(host, SessionProfile.Native);
        using (
            HttpResponseMessage exported = await caller.SendAsync(
                "/audit/records/export?partition=s1.c-acme",
                null,
                (StepUpHeader, await StepUpAsync(caller))
            )
        )
        {
            exported.EnsureSuccessStatusCode();
            // Database 1's entries, never the copy planted in database 2.
            Assert.Equal(
                3,
                AuditTenantExportTests
                    .Bundle(await exported.Content.ReadAsByteArrayAsync())
                    .Entries
            );
        }
        foreach (string partition in new[] { "s5.c-acme", "default" })
        {
            foreach (
                (string operation, object? body) in new (string, object?)[]
                {
                    ("export", null),
                    ("verify", new { }),
                }
            )
            {
                using HttpResponseMessage refused = await caller.SendAsync(
                    $"/audit/records/{operation}?partition={partition}",
                    body,
                    (StepUpHeader, await StepUpAsync(caller))
                );
                Assert.Equal(HttpStatusCode.NotFound, refused.StatusCode);
            }
        }
        Assert.Equal(1, await chain.CountAsync(AuditInspection.Exported));
        Assert.Equal(0, await chain.CountAsync(AuditInspection.Verified));
    }

    private static async Task TenantAuditRoutesAsync(bool postgres)
    {
        await using AccessChainFixture<AccessChainContext> chain =
            await SealedChainAsync();
        await using TestTenantRouter router =
            await AuditTenantExportTests.TenantDatabasesAsync(
                postgres,
                chain.Signer
            );
        await using var host = new HttpFixture();
        await StartTenantAuditAsync(host, chain, router);
        Assert.Null(
            host.App.Services.GetService<IDbContextFactory<AuditTestContext>>()
        );
        Assert.Equal(
            2,
            host.App.Services.GetServices<IAuditChainSource>().Count()
        );
        Caller caller = await OldSessionAsync(host, SessionProfile.Native);

        // The prefix names database 1, never the copy in database 2.
        using (
            HttpResponseMessage exported = await caller.SendAsync(
                "/audit/records/export?partition=s1.c-acme",
                null,
                (StepUpHeader, await StepUpAsync(caller))
            )
        )
        {
            exported.EnsureSuccessStatusCode();
            byte[] body = await exported.Content.ReadAsByteArrayAsync();
            (int entries, JsonElement manifest) = AuditTenantExportTests.Bundle(
                body
            );
            Assert.Equal(3, entries);
            Assert.Equal(
                "Records:s1.c-acme",
                manifest.GetProperty("chainId").GetString()
            );
            Assert.False(manifest.TryGetProperty("database", out _));
            using var bundle = new MemoryStream(body);
            Assert.True(
                (
                    await new AuditChainVerifier([]).VerifyBundleAsync(
                        bundle,
                        chain.Signer.PublicKeys
                    )
                ).IsValid
            );
        }
        using (
            HttpResponseMessage verified = await caller.SendAsync(
                "/audit/records/verify?partition=s1.c-acme",
                new { },
                (StepUpHeader, await StepUpAsync(caller))
            )
        )
        {
            verified.EnsureSuccessStatusCode();
            using var json = JsonDocument.Parse(
                await verified.Content.ReadAsStringAsync()
            );
            Assert.True(json.RootElement.GetProperty("isValid").GetBoolean());
            Assert.Equal(
                3,
                json.RootElement.GetProperty("lastSequence").GetInt64()
            );
        }

        // Access chains stay in the identity database.
        using (
            HttpResponseMessage access = await caller.SendAsync(
                "/audit/access/export?partition=default",
                null,
                (StepUpHeader, await StepUpAsync(caller))
            )
        )
        {
            access.EnsureSuccessStatusCode();
        }

        // An unprefixed partition names no database; s9 is unknown.
        foreach (
            (string path, object? body) in new (string, object?)[]
            {
                ("/audit/records/export?partition=default", null),
                ("/audit/records/verify?partition=default", new { }),
                ("/audit/records/export?partition=s9.c-acme", null),
                ("/audit/records/verify?partition=s9.c-acme", new { }),
            }
        )
        {
            using HttpResponseMessage missing = await caller.SendAsync(
                path,
                body,
                (StepUpHeader, await StepUpAsync(caller))
            );
            Assert.Equal(HttpStatusCode.NotFound, missing.StatusCode);
        }
        Assert.Equal(2, await chain.CountAsync(AuditInspection.Exported));
        Assert.Equal(1, await chain.CountAsync(AuditInspection.Verified));
    }

    private static async Task LegacyAuditRoutesAsync(bool postgres)
    {
        await using AccessChainFixture<AccessChainContext> chain =
            await SealedChainAsync();
        await using TestTenantRouter router =
            await AuditTenantExportTests.TenantDatabasesAsync(
                postgres,
                chain.Signer
            );
        await using var host = new HttpFixture();
        await StartTenantAuditAsync(host, chain, router);
        Caller caller = await OldSessionAsync(host, SessionProfile.Native);

        using (
            HttpResponseMessage exported = await caller.SendAsync(
                "/audit/records/export?partition=default&database=2",
                null,
                (StepUpHeader, await StepUpAsync(caller))
            )
        )
        {
            exported.EnsureSuccessStatusCode();
            byte[] body = await exported.Content.ReadAsByteArrayAsync();
            (int entries, JsonElement manifest) = AuditTenantExportTests.Bundle(
                body
            );
            Assert.Equal(3, entries);
            Assert.Equal(2, manifest.GetProperty("database").GetInt16());
            using var bundle = new MemoryStream(body);
            Assert.True(
                (
                    await new AuditChainVerifier([]).VerifyBundleAsync(
                        bundle,
                        chain.Signer.PublicKeys
                    )
                ).IsValid
            );
        }
        using (
            HttpResponseMessage verified = await caller.SendAsync(
                "/audit/records/verify?partition=default&database=2",
                new { },
                (StepUpHeader, await StepUpAsync(caller))
            )
        )
        {
            verified.EnsureSuccessStatusCode();
            using var json = JsonDocument.Parse(
                await verified.Content.ReadAsStringAsync()
            );
            Assert.True(json.RootElement.GetProperty("isValid").GetBoolean());
        }

        foreach (
            (string path, HttpStatusCode status) in new (
                string,
                HttpStatusCode
            )[]
            {
                // The caller lacks the legacy permission.
                (
                    "/audit-legacy-denied/records/{0}?partition=default&database=2",
                    HttpStatusCode.Forbidden
                ),
                // The host configured no legacy permission.
                (
                    "/audit-no-legacy/records/{0}?partition=default&database=2",
                    HttpStatusCode.BadRequest
                ),
                // A prefixed partition names its own database.
                (
                    "/audit/records/{0}?partition=s1.c-acme&database=1",
                    HttpStatusCode.BadRequest
                ),
                // Access chains live in the identity database.
                (
                    "/audit/access/{0}?partition=default&database=2",
                    HttpStatusCode.BadRequest
                ),
                (
                    "/audit/records/{0}?partition=default&database=-1",
                    HttpStatusCode.BadRequest
                ),
                // Index 0 passes the guard; no tenant database holds it here.
                (
                    "/audit/records/{0}?partition=default&database=0",
                    HttpStatusCode.NotFound
                ),
                (
                    "/audit/records/{0}?partition=default&database=7",
                    HttpStatusCode.NotFound
                ),
            }
        )
        {
            foreach (string operation in new[] { "export", "verify" })
            {
                using HttpResponseMessage refused = await caller.SendAsync(
                    string.Format(
                        System.Globalization.CultureInfo.InvariantCulture,
                        path,
                        operation
                    ),
                    operation == "verify" ? new { } : null,
                    (StepUpHeader, await StepUpAsync(caller))
                );
                Assert.Equal(status, refused.StatusCode);
            }
        }
        Assert.Equal(1, await chain.CountAsync(AuditInspection.Exported));
        Assert.Equal(1, await chain.CountAsync(AuditInspection.Verified));
        // Both events name the database that was read.
        await using AccessChainContext db = chain.CreateDbContext();
        Assert.Equal(
            ["Records:default@2", "Records:default@2"],
            await db.Set<AuthenticationAuditInspectionRecord>()
                .Where(row => row.ChainId.StartsWith("Records:"))
                .Select(row => row.ChainId)
                .ToListAsync()
        );
        Assert.True(await chain.SealAsync("Access:default") >= 2);
        AuditFixture.Consistent(await chain.VerifyAsync("Access:default"));
    }

    // Records chains through the router only: no IDbContextFactory of
    // AuditTestContext. /audit grants the legacy permission,
    // /audit-legacy-denied names a denied one, /audit-no-legacy none.
    private static Task StartTenantAuditAsync(
        HttpFixture host,
        AccessChainFixture<AccessChainContext> chain,
        TestTenantRouter router,
        bool optIn = true
    ) =>
        host.StartAsync(
            services: services =>
            {
                services.AddTasselliAssurance();
                services.AddSingleton<ITenantDatabaseRouter>(router);
                services.Configure<AuditPartitionOptions>(options =>
                    options.PrefixedPartitionsOnly = optIn
                );
                services.AddTasselliAuditTrail<AuditTestContext>();
                services.AddSingleton<IDbContextFactory<AccessChainContext>>(
                    chain
                );
                services.AddSingleton<IAuditChainSource>(chain.Source);
                services.AddSingleton<IAuditCheckpointSigner>(chain.Signer);
                services.AddTasselliAuditExport();
                services.AddTasselliAuditInspectionRecorder<AccessChainContext>();
            },
            map: app =>
            {
                foreach (
                    (string prefix, string legacy) in new[]
                    {
                        ("/audit", "test.secret.read"),
                        ("/audit-legacy-denied", "test.secret.denied"),
                        ("/audit-no-legacy", ""),
                    }
                )
                {
                    app.MapTasselliAuditExport(options =>
                    {
                        options.Prefix = prefix;
                        options.ExportPermission = "test.secret.read";
                        options.VerifyPermission = "test.secret.read";
                        options.ProtectedValuesPermission =
                            "test.secret.denied";
                        options.LegacyChainPermission = legacy;
                        options.RequireStepUp = routes =>
                            routes.RequireTasselliAssurance(
                                AuthenticationAssurance.Primary,
                                TimeSpan.FromMinutes(5)
                            );
                    });
                }
            }
        );
}
