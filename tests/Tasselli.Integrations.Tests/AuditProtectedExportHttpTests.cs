using System.Net;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Auditing;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Auditing;
using Tasselli.Auditing.AspNetCore;
using Tasselli.Auditing.EntityFrameworkCore;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

public sealed partial class SessionHttpTests
{
    private const string RecordsExport = "/records/export?partition=default";
    private const string ProtectedRecordsExport =
        RecordsExport + "&protected=true";

    [Fact]
    public async Task AuditProtectedExportNeedsTheRevealFloor()
    {
        await using AuditFixture records = await EntryDataAsync();
        await using var chain = AccessChainFixture.WithContext();
        await chain.InitializeAsync();
        await using var host = new HttpFixture();
        await StartProtectedExportAsync(host, records, chain);
        (Caller caller, string secret) = await MultiFactorCallerAsync(host);

        using (
            HttpResponseMessage exported = await caller.SendAsync(
                "/export-mfa" + ProtectedRecordsExport,
                null,
                (StepUpHeader, await FreshProofAsync(host, caller, secret))
            )
        )
        {
            exported.EnsureSuccessStatusCode();
            string text = await exported.Content.ReadAsStringAsync();
            Assert.Contains("\"revealed\":", text, StringComparison.Ordinal);
            Assert.Contains("note 2", text, StringComparison.Ordinal);
        }

        // Primary, or MultiFactor older than 15 minutes, still exports the
        // plain chain and refuses the protected values.
        foreach (string prefix in new[] { "/export-primary", "/export-stale" })
        {
            Assert.Equal(
                "Audit.ProtectedExportStepUpTooWeak",
                await EnvelopeAsync(
                    await caller.SendAsync(
                        prefix + ProtectedRecordsExport,
                        null,
                        (
                            StepUpHeader,
                            await FreshProofAsync(host, caller, secret)
                        )
                    ),
                    HttpStatusCode.Forbidden
                )
            );
            using HttpResponseMessage plain = await caller.SendAsync(
                prefix + RecordsExport,
                null,
                (StepUpHeader, await FreshProofAsync(host, caller, secret))
            );
            plain.EnsureSuccessStatusCode();
            Assert.DoesNotContain(
                "revealed",
                await plain.Content.ReadAsStringAsync(),
                StringComparison.Ordinal
            );
        }

        // The route parses protected ignoring case.
        Assert.Equal(
            "Audit.ProtectedExportStepUpTooWeak",
            await EnvelopeAsync(
                await caller.SendAsync(
                    "/export-primary" + RecordsExport + "&protected=True",
                    null,
                    (StepUpHeader, await FreshProofAsync(host, caller, secret))
                ),
                HttpStatusCode.Forbidden
            )
        );

        await using AccessChainContext db = chain.CreateDbContext();
        List<AuthenticationAuditInspectionRecord> exports =
            await db.Set<AuthenticationAuditInspectionRecord>().ToListAsync();
        Assert.Equal(3, exports.Count);
        Assert.Single(exports, row => row.IncludesProtectedValues);
    }

    [Fact]
    public async Task AuditProtectedExportIsRefusedUnderImpersonation()
    {
        await using AuditFixture records = await EntryDataAsync();
        await using var chain = AccessChainFixture.WithContext();
        await chain.InitializeAsync();
        await using var host = new HttpFixture();
        await StartProtectedExportAsync(
            host,
            records,
            chain,
            impersonation: true
        );
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller caller = await ImpersonatingAsync(
            host,
            SessionProfile.Native,
            device
        );

        // The assurance wrapper refuses it, and so does the route when the
        // convention lets impersonation through.
        foreach (string prefix in new[] { "/export-mfa", "/export-lenient" })
        {
            (HttpStatusCode status, string? action) = await RefusalAsync(
                await caller.SendAsync(prefix + ProtectedRecordsExport)
            );
            Assert.Equal(HttpStatusCode.Conflict, status);
            Assert.Equal(
                prefix == "/export-mfa"
                    ? "tasselli.step-up"
                    : "tasselli.audit-export",
                action
            );
        }
        Assert.Equal(0, await chain.CountAsync(AuditInspection.Exported));

        // A plain export keeps what the convention allows.
        using HttpResponseMessage plain = await caller.SendAsync(
            "/export-lenient" + RecordsExport
        );
        plain.EnsureSuccessStatusCode();
        Assert.Equal(1, await chain.CountAsync(AuditInspection.Exported));
    }

    [Fact]
    public async Task AuditProtectedExportRunsItsRateLimitPolicy()
    {
        await using AuditFixture records = await EntryDataAsync();
        await using var chain = AccessChainFixture.WithContext();
        await chain.InitializeAsync();
        await using var host = new HttpFixture();
        await StartProtectedExportAsync(host, records, chain);
        (Caller caller, string secret) = await MultiFactorCallerAsync(host);

        foreach (
            (string path, HttpStatusCode status) in new (
                string,
                HttpStatusCode
            )[]
            {
                (ProtectedRecordsExport, HttpStatusCode.OK),
                (
                    ProtectedRecordsExport,
                    (HttpStatusCode)StatusCodes.Status429TooManyRequests
                ),
                // The route parses the value ignoring case.
                (
                    RecordsExport + "&protected=True",
                    (HttpStatusCode)StatusCodes.Status429TooManyRequests
                ),
                // The policy partitions on protected: plain exports pass.
                (RecordsExport, HttpStatusCode.OK),
            }
        )
        {
            using HttpResponseMessage response = await caller.SendAsync(
                "/export-once" + path,
                null,
                (StepUpHeader, await FreshProofAsync(host, caller, secret))
            );
            Assert.Equal(status, response.StatusCode);
        }
        Assert.Equal(2, await chain.CountAsync(AuditInspection.Exported));
    }

    [Fact]
    public async Task AuditProtectedExportIsOffWithoutARateLimitPolicy()
    {
        await using AuditFixture records = await EntryDataAsync();
        await using var chain = AccessChainFixture.WithContext();
        await chain.InitializeAsync();
        await using var host = new HttpFixture();
        // Mapping without the policy starts.
        await StartProtectedExportAsync(host, records, chain);
        (Caller caller, string secret) = await MultiFactorCallerAsync(host);

        foreach (string query in new[] { "&protected=true", "&protected=True" })
        {
            Assert.Equal(
                "Audit.ProtectedExportUnavailable",
                await EnvelopeAsync(
                    await caller.SendAsync(
                        "/export-off" + RecordsExport + query,
                        null,
                        (
                            StepUpHeader,
                            await FreshProofAsync(host, caller, secret)
                        )
                    ),
                    HttpStatusCode.Forbidden
                )
            );
        }
        Assert.Equal(0, await chain.CountAsync(AuditInspection.Exported));

        foreach (string query in new[] { "", "&protected=false" })
        {
            using HttpResponseMessage plain = await caller.SendAsync(
                "/export-off" + RecordsExport + query,
                null,
                (StepUpHeader, await FreshProofAsync(host, caller, secret))
            );
            plain.EnsureSuccessStatusCode();
        }
        Assert.Equal(2, await chain.CountAsync(AuditInspection.Exported));
    }

    // The entries host with the records chain exportable: /export-mfa needs
    // MultiFactor within 5 minutes, /export-primary Primary, /export-stale
    // MultiFactor within 20 minutes, /export-lenient lets impersonation
    // through its convention and /export-once allows one protected export an
    // hour; /export-off names no rate limiting policy.
    private static Task StartProtectedExportAsync(
        HttpFixture host,
        AuditFixture records,
        AccessChainFixture<AccessChainContext> chain,
        bool impersonation = false
    ) =>
        StartEntriesAsync(
            host,
            records,
            chain,
            impersonation,
            more: services =>
            {
                services.AddSingleton<IAuditChainSource>(records.Source);
                services.AddSingleton<IAuditCheckpointSigner>(records.Signer);
                services.AddTasselliAuditExport();
                services.Configure<RateLimiterOptions>(options =>
                {
                    options.AddPolicy("audit-export", _ =>
                        RateLimitPartition.GetNoLimiter("export")
                    );
                    options.AddPolicy("audit-export-once", http =>
                        http.Request.Query.ContainsKey("protected")
                            ? RateLimitPartition.GetFixedWindowLimiter(
                                "protected",
                                _ => new FixedWindowRateLimiterOptions
                                {
                                    PermitLimit = 1,
                                    Window = TimeSpan.FromHours(1),
                                    QueueLimit = 0,
                                }
                            )
                            : RateLimitPartition.GetNoLimiter("plain")
                    );
                });
            },
            map: app =>
            {
                foreach (
                    (
                        string prefix,
                        AuthenticationAssurance level,
                        int minutes
                    ) in new[]
                    {
                        ("/export-mfa", AuthenticationAssurance.MultiFactor, 5),
                        ("/export-primary", AuthenticationAssurance.Primary, 5),
                        (
                            "/export-stale",
                            AuthenticationAssurance.MultiFactor,
                            20
                        ),
                        (
                            "/export-lenient",
                            AuthenticationAssurance.MultiFactor,
                            5
                        ),
                        (
                            "/export-once",
                            AuthenticationAssurance.MultiFactor,
                            5
                        ),
                        ("/export-off", AuthenticationAssurance.MultiFactor, 5),
                    }
                )
                {
                    app.MapTasselliAuditExport(options =>
                    {
                        options.Prefix = prefix;
                        options.ExportPermission = "test.secret.read";
                        options.VerifyPermission = "test.secret.read";
                        options.ProtectedValuesPermission = "test.secret.read";
                        options.ProtectedExportRateLimitPolicy = prefix switch
                        {
                            "/export-once" => "audit-export-once",
                            "/export-off" => "",
                            _ => "audit-export",
                        };
                        options.RequireStepUp = routes =>
                        {
                            routes.RequireTasselliAssurance(
                                level,
                                TimeSpan.FromMinutes(minutes)
                            );
                            if (prefix == "/export-lenient")
                            {
                                routes.AllowImpersonation();
                            }
                        };
                    });
                }
            }
        );
}
