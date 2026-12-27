using System.Net;
using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Auditing;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Auditing;
using Tasselli.Auditing.AspNetCore;
using Tasselli.Auditing.EntityFrameworkCore;
using Tasselli.Authentication;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Authentication.EntityFrameworkCore;
using Tasselli.Kernel.AspNetCore;
using Tasselli.Kernel.Security.Authorization;

namespace Tasselli.Integrations.Tests;

public sealed partial class SessionHttpTests
{
    [Fact]
    public async Task AuditExportNeedsThePermissionAndAFreshStepUp()
    {
        await using AccessChainFixture<AccessChainContext> chain =
            await SealedChainAsync();
        await using var host = new HttpFixture();
        await StartAuditExportAsync(host, chain);
        Caller caller = await OldSessionAsync(host, SessionProfile.Native);
        const string Export = "/access/export?partition=default";

        using (
            HttpResponseMessage denied = await caller.SendAsync(
                "/audit-denied" + Export,
                null,
                (StepUpHeader, await StepUpAsync(caller))
            )
        )
        {
            Assert.Equal(HttpStatusCode.Forbidden, denied.StatusCode);
        }
        Assert.Equal(
            "Authentication.ReauthenticationRequired",
            await EnvelopeAsync(
                await caller.SendAsync("/audit" + Export, null),
                HttpStatusCode.Unauthorized
            )
        );
        Assert.Equal(0, await chain.CountAsync(AuditInspection.Exported));

        using HttpResponseMessage exported = await caller.SendAsync(
            "/audit" + Export,
            null,
            (StepUpHeader, await StepUpAsync(caller))
        );
        exported.EnsureSuccessStatusCode();
        Assert.Equal(
            "application/x-ndjson",
            exported.Content.Headers.ContentType?.MediaType
        );
        Assert.Contains(
            "no-store",
            exported.Headers.CacheControl?.ToString() ?? ""
        );
        byte[] body = await exported.Content.ReadAsByteArrayAsync();
        string[] lines = System
            .Text.Encoding.UTF8.GetString(body)
            .Split('\n', StringSplitOptions.RemoveEmptyEntries);
        using (var manifest = JsonDocument.Parse(lines[^1]))
        {
            Assert.Equal(
                "manifest",
                manifest.RootElement.GetProperty("type").GetString()
            );
            Assert.Equal(
                "Access:default",
                manifest.RootElement.GetProperty("chainId").GetString()
            );
        }
        using var bundle = new MemoryStream(body);
        Assert.True(
            (
                await new AuditChainVerifier([]).VerifyBundleAsync(
                    bundle,
                    chain.Signer.PublicKeys
                )
            ).IsValid
        );

        // The export is itself an access event of the exporter.
        await using AccessChainContext db = chain.CreateDbContext();
        AuthenticationAuditRecord audited =
            await db.Set<AuthenticationAuditRecord>()
                .SingleAsync(row => row.EventCode == AuditInspection.Exported);
        Assert.Equal(
            AuthenticationRules.SubjectKey(host.State.Base.Subject),
            audited.AccountKey
        );
        AuthenticationAuditInspectionRecord details =
            await db.Set<AuthenticationAuditInspectionRecord>()
                .SingleAsync(row => row.AuditId == audited.Id);
        Assert.Equal("JsonLines", details.Format);
        Assert.False(details.IncludesProtectedValues);
    }

    [Fact]
    public async Task AuditVerifyRouteReportsARangeBeforeTheOriginAsRetired()
    {
        // Retired through 7 of 8.
        await using AuditRetentionFixture f =
            await AuditRetentionTests.RetiredAsync();
        await using var host = new HttpFixture();
        await host.StartAsync(
            services: services =>
            {
                services.AddTasselliAssurance();
                services.AddSingleton<IAuditChainSource>(f.Source);
                services.AddSingleton<IAuditChainSource>(f.Access);
                services.AddSingleton<IAuditInspectionRecorder>(f.Recorder);
                services.AddSingleton(new AuditChainVerifier([], f.Clock));
                services.AddTasselliAuditExport(options =>
                {
                    options.PublicKeys = f.Signer.PublicKeys;
                    options.RetentionKeys = f.RetentionKeys;
                    options.MinimumRetention = f.MinimumRetention;
                });
            },
            map: app =>
                app.MapTasselliAuditExport(options =>
                {
                    options.ExportPermission = "test.secret.read";
                    options.VerifyPermission = "test.secret.read";
                    options.ProtectedValuesPermission = "test.secret.denied";
                    options.RequireStepUp = routes =>
                        routes.RequireTasselliAssurance(
                            AuthenticationAssurance.Primary,
                            TimeSpan.FromMinutes(5)
                        );
                })
        );
        Caller caller = await OldSessionAsync(host, SessionProfile.Native);

        async Task<JsonElement> VerifyAsync(object body)
        {
            using HttpResponseMessage report = await caller.SendAsync(
                "/audit/records/verify?partition=default",
                body,
                (StepUpHeader, await StepUpAsync(caller))
            );
            report.EnsureSuccessStatusCode();
            using var json = JsonDocument.Parse(
                await report.Content.ReadAsStringAsync()
            );
            return json.RootElement.Clone();
        }

        JsonElement retired = await VerifyAsync(
            new { fromSequence = 1, toSequence = 3 }
        );
        Assert.False(retired.GetProperty("isValid").GetBoolean());
        Assert.Equal(7, retired.GetProperty("retiredThrough").GetInt64());
        Assert.Equal(0, retired.GetProperty("entriesChecked").GetInt64());
        JsonElement kind = Assert
            .Single(retired.GetProperty("issues").EnumerateArray())
            .GetProperty("kind");
        Assert.Equal(
            nameof(AuditVerificationIssueKind.RangeRetired),
            kind.ValueKind == JsonValueKind.Number
                ? ((AuditVerificationIssueKind)kind.GetInt32()).ToString()
                : kind.GetString()
        );

        JsonElement origin = await VerifyAsync(new { toSequence = 7 });
        Assert.True(origin.GetProperty("isValid").GetBoolean());
    }

    [Fact]
    public async Task AuditVerifyRouteReportsAndIsAudited()
    {
        await using AccessChainFixture<AccessChainContext> chain =
            await SealedChainAsync();
        await using var host = new HttpFixture();
        await StartAuditExportAsync(host, chain);
        Caller caller = await OldSessionAsync(host, SessionProfile.Native);

        using (
            HttpResponseMessage report = await caller.SendAsync(
                "/audit/access/verify?partition=default",
                new { },
                (StepUpHeader, await StepUpAsync(caller))
            )
        )
        {
            report.EnsureSuccessStatusCode();
            using var json = JsonDocument.Parse(
                await report.Content.ReadAsStringAsync()
            );
            Assert.True(json.RootElement.GetProperty("isValid").GetBoolean());
            Assert.Equal(
                "Access:default",
                json.RootElement.GetProperty("chainId").GetString()
            );
            Assert.Equal(0, json.RootElement.GetProperty("waiting").GetInt64());
            Assert.Equal(
                JsonValueKind.Null,
                json.RootElement.GetProperty("waitingSince").ValueKind
            );
            Assert.Equal(
                0,
                json.RootElement.GetProperty("revealedValues").GetInt64()
            );
        }
        Assert.Equal(1, await chain.CountAsync(AuditInspection.Verified));

        // The event of that call is on this chain and waits for its seal.
        using (
            HttpResponseMessage report = await caller.SendAsync(
                "/audit/access/verify?partition=default",
                new { },
                (StepUpHeader, await StepUpAsync(caller))
            )
        )
        {
            report.EnsureSuccessStatusCode();
            using var json = JsonDocument.Parse(
                await report.Content.ReadAsStringAsync()
            );
            Assert.False(json.RootElement.GetProperty("isValid").GetBoolean());
            Assert.Equal(1, json.RootElement.GetProperty("waiting").GetInt64());
            Assert.Equal(
                (await chain.AuditsAsync())
                    .First(row => row.EventCode == AuditInspection.Verified)
                    .OccurredUtcTicks,
                json.RootElement.GetProperty("waitingSince")
                    .GetDateTimeOffset()
                    .UtcTicks
            );
        }
        Assert.Equal(2, await chain.CountAsync(AuditInspection.Verified));

        // Access events have no protected values, and partitions are
        // restricted to [a-z0-9._-]. A range given without a value is refused:
        // read as absent, it would export more than the caller asked for.
        foreach (
            string path in new[]
            {
                "/audit/access/export?partition=default&protected=true",
                "/audit/access/export?partition=Default",
                "/audit/other/export?partition=default",
                "/audit/access/export?partition=default&from=",
                "/audit/access/export?partition=default&to=",
                "/audit/access/export?partition=default&fromUtc=",
                "/audit/access/export?partition=default&toUtc=",
                "/audit/access/export?partition=default&database=",
            }
        )
        {
            using HttpResponseMessage bad = await caller.SendAsync(
                path,
                null,
                (StepUpHeader, await StepUpAsync(caller))
            );
            Assert.Equal(HttpStatusCode.BadRequest, bad.StatusCode);
        }
        Assert.Equal(0, await chain.CountAsync(AuditInspection.Exported));
    }

    [Fact]
    public async Task AuditRoutesAreScopedPerPartitionByThePermissionBinder()
    {
        await using AccessChainFixture<AccessChainContext> chain =
            await SealedChainAsync();
        await using var host = new HttpFixture();
        await StartAuditExportAsync(host, chain, services =>
        {
            services.AddScoped<IPermissionRequestBinder, PartitionBinder>();
            services.AddScoped<IPermissionAuthorizer, TenantAuthority>();
        });
        Caller caller = await OldSessionAsync(host, SessionProfile.Native);
        using (
            HttpResponseMessage allowed = await caller.SendAsync(
                "/audit/access/verify?partition=default",
                new { },
                (StepUpHeader, await StepUpAsync(caller))
            )
        )
        {
            allowed.EnsureSuccessStatusCode();
        }
        foreach (
            (string path, object? body) in new (string, object?)[]
            {
                ("/audit/access/verify?partition=tenant-b", new { }),
                ("/audit/access/export?partition=tenant-b", null),
            }
        )
        {
            using HttpResponseMessage denied = await caller.SendAsync(
                path,
                body,
                (StepUpHeader, await StepUpAsync(caller))
            );
            Assert.Equal(HttpStatusCode.Forbidden, denied.StatusCode);
        }
        Assert.Equal(1, await chain.CountAsync(AuditInspection.Verified));
        Assert.Equal(0, await chain.CountAsync(AuditInspection.Exported));
    }

    [Fact]
    public async Task AuditVerifyRouteTakesAnchoredCheckpointsAsTrustInput()
    {
        await using AccessChainFixture<AccessChainContext> chain =
            await SealedChainAsync();
        AuditCheckpoint anchored = (
            await chain.Source.LastCheckpointAsync("Access:default", default)
        )!;
        await using var host = new HttpFixture();
        await StartAuditExportAsync(host, chain);
        Caller caller = await OldSessionAsync(host, SessionProfile.Native);

        // Every checkpoint row is deleted: the database alone proves
        // consistency only, and verification says so.
        await using (AccessChainContext db = chain.CreateDbContext())
        {
            await db.Set<AccessCheckpointRecord>().ExecuteDeleteAsync();
        }
        Assert.Equal(["Unauthenticated"], await IssueKindsAsync(caller, null));

        // A checkpoint for another head, with the original signature, is no
        // trust input.
        Assert.Equal(
            ["CheckpointSignatureInvalid", "Unauthenticated"],
            await IssueKindsAsync(
                caller,
                new
                {
                    trustedCheckpoints = new[]
                    {
                        anchored with
                        {
                            ChainHash = new string('0', 64),
                        },
                    },
                }
            )
        );

        // The list is bounded: each checkpoint costs a signature check.
        using (
            HttpResponseMessage tooMany = await caller.SendAsync(
                "/audit/access/verify?partition=default",
                new
                {
                    trustedCheckpoints = Enumerable.Repeat(
                        anchored,
                        AuditVerifyInput.MaxTrustedCheckpoints + 1
                    ),
                },
                (StepUpHeader, await StepUpAsync(caller))
            )
        )
        {
            Assert.Equal(HttpStatusCode.BadRequest, tooMany.StatusCode);
        }
        // Without fromSequence the range starts at 1.
        foreach (
            object range in new object[]
            {
                new { fromSequence = 3, toSequence = 2 },
                new { toSequence = 0 },
            }
        )
        {
            using HttpResponseMessage reversed = await caller.SendAsync(
                "/audit/access/verify?partition=default",
                range,
                (StepUpHeader, await StepUpAsync(caller))
            );
            Assert.Equal(HttpStatusCode.BadRequest, reversed.StatusCode);
        }
        using (
            HttpResponseMessage most = await caller.SendAsync(
                "/audit/access/verify?partition=default",
                new
                {
                    trustedCheckpoints = Enumerable.Repeat(
                        anchored,
                        AuditVerifyInput.MaxTrustedCheckpoints
                    ),
                },
                (StepUpHeader, await StepUpAsync(caller))
            )
        )
        {
            most.EnsureSuccessStatusCode();
        }

        // The anchored copy, kept outside the database, authenticates the
        // chain up to its sequence; the events of the calls above wait after
        // it.
        Assert.Empty(
            await IssueKindsAsync(
                caller,
                new
                {
                    toSequence = anchored.Sequence,
                    trustedCheckpoints = new[] { anchored },
                }
            )
        );
    }

    [Fact]
    public async Task AuditVerifyRouteReportsARemovedTail()
    {
        await using AccessChainFixture<AccessChainContext> chain =
            await SealedChainAsync();
        const string ChainId = "Access:default";
        AuditChainHead head = (
            await chain.Source.ReadHeadAsync(ChainId, default)
        )!;
        AuditCheckpoint anchor = await chain.SignHeadAsync()
            ?? (await chain.Source.LastCheckpointAsync(ChainId, default))!;
        Assert.Equal(head.Sequence, anchor.Sequence);
        Assert.True(head.Sequence >= 2);
        long last = head.Sequence;
        await using var host = new HttpFixture();
        await StartAuditExportAsync(host, chain);
        Caller caller = await OldSessionAsync(host, SessionProfile.Native);

        // A range that ends before the anchor is a range, not a cut.
        Assert.DoesNotContain(
            "Truncated",
            await IssueKindsAsync(
                caller,
                new
                {
                    toSequence = last - 1,
                    trustedCheckpoints = new[] { anchor },
                }
            )
        );

        // The last seal and its checkpoint are deleted, the head is kept: a
        // range that names the last sequence is short of the head.
        await using (AccessChainContext db = chain.CreateDbContext())
        {
            await db.Set<AccessSealRecord>()
                .Where(row => row.ChainId == ChainId && row.Sequence == last)
                .ExecuteDeleteAsync();
            await db.Set<AccessCheckpointRecord>()
                .Where(row => row.ChainId == ChainId && row.Sequence == last)
                .ExecuteDeleteAsync();
        }
        Assert.Contains(
            "Truncated",
            await IssueKindsAsync(caller, new { toSequence = last })
        );

        // The head is rewound as well: only the anchor shows the cut, even
        // for a range that ends before it.
        await using (AccessChainContext db = chain.CreateDbContext())
        {
            AccessSealRecord previous = await db.Set<AccessSealRecord>()
                .SingleAsync(row =>
                    row.ChainId == ChainId && row.Sequence == last - 1
                );
            await db.Set<AccessChainHeadRecord>()
                .Where(row => row.ChainId == ChainId)
                .ExecuteUpdateAsync(setters =>
                    setters
                        .SetProperty(row => row.Sequence, last - 1)
                        .SetProperty(row => row.ChainHash, previous.ChainHash)
                );
        }
        Assert.DoesNotContain(
            "Truncated",
            await IssueKindsAsync(caller, new { toSequence = last - 1 })
        );
        Assert.Contains(
            "Truncated",
            await IssueKindsAsync(
                caller,
                new
                {
                    toSequence = last - 1,
                    trustedCheckpoints = new[] { anchor },
                }
            )
        );

        // No seal left under the head: never valid.
        await using (AccessChainContext db = chain.CreateDbContext())
        {
            await db.Set<AccessSealRecord>()
                .Where(row => row.ChainId == ChainId)
                .ExecuteDeleteAsync();
        }
        Assert.Contains(
            "Truncated",
            await IssueKindsAsync(caller, new { toSequence = last - 1 })
        );
    }

    [Fact]
    public async Task AuditRoutesNameTheStaffMemberOfAnImpersonationSession()
    {
        await using AccessChainFixture<AccessChainContext> chain =
            await SealedChainAsync();
        await using var host = new HttpFixture();
        string staff = AuthenticationRules.SubjectKey(
            new("cloud", TestUserIds.Of("staff-1"))
        );
        string target = AuthenticationRules.SubjectKey(host.State.Base.Subject);
        await StartAuditExportAsync(host, chain, services =>
            services.AddSingleton<IAuditActorSource>(
                new FixedActorSource(
                    new AuditActor(staff, AuditActorKind.User)
                    {
                        OnBehalfOfKey = target,
                    }
                )
            )
        );
        Caller caller = await OldSessionAsync(host, SessionProfile.Native);
        using (
            HttpResponseMessage exported = await caller.SendAsync(
                "/audit/access/export?partition=default",
                null,
                (StepUpHeader, await StepUpAsync(caller))
            )
        )
        {
            exported.EnsureSuccessStatusCode();
            string text = await exported.Content.ReadAsStringAsync();
            Assert.Contains("\"exporterSubject\":\"" + staff + "\"", text);
            Assert.Contains("\"exporterOnBehalfOf\":\"" + target + "\"", text);
        }
        using (
            HttpResponseMessage verified = await caller.SendAsync(
                "/audit/access/verify?partition=default",
                new { },
                (StepUpHeader, await StepUpAsync(caller))
            )
        )
        {
            verified.EnsureSuccessStatusCode();
        }
        await using AccessChainContext db = chain.CreateDbContext();
        List<AuthenticationAuditRecord> rows =
            await db.Set<AuthenticationAuditRecord>()
                .Where(row =>
                    row.EventCode == AuditInspection.Exported
                    || row.EventCode == AuditInspection.Verified
                )
                .ToListAsync();
        Assert.Equal(2, rows.Count);
        Assert.All(rows, row =>
        {
            Assert.Equal(target, row.AccountKey);
            Assert.Equal(staff, row.ActorKey);
        });
        Assert.All(
            await db.Set<AuthenticationAuditInspectionRecord>().ToListAsync(),
            row =>
            {
                Assert.Equal(staff, row.PerformedByKey);
                Assert.Equal(target, row.OnBehalfOfKey);
            }
        );
    }

    [Fact]
    public async Task AuditExportsNameAnExporterKeyOfUpTo128Characters()
    {
        await using AccessChainFixture<AccessChainContext> chain =
            await SealedChainAsync();
        await using var host = new HttpFixture();
        string staff = new('s', 128);
        await StartAuditExportAsync(host, chain, services =>
            services.AddSingleton<IAuditActorSource>(
                new FixedActorSource(new AuditActor(staff, AuditActorKind.User))
            )
        );
        Caller caller = await OldSessionAsync(host, SessionProfile.Native);
        using HttpResponseMessage exported = await caller.SendAsync(
            "/audit/access/export?partition=default",
            null,
            (StepUpHeader, await StepUpAsync(caller))
        );
        exported.EnsureSuccessStatusCode();
        Assert.Contains(
            "\"exporterSubject\":\"" + staff + "\"",
            await exported.Content.ReadAsStringAsync(),
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task AuditExportRoutesNeedAnInspectionRecorder()
    {
        await using var host = new HttpFixture();
        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                host.StartAsync(
                    services: services => services.AddTasselliAuditExport(),
                    map: app =>
                        app.MapTasselliAuditExport(options =>
                        {
                            options.ExportPermission = "test.secret.read";
                            options.VerifyPermission = "test.secret.read";
                            options.ProtectedValuesPermission =
                                "test.secret.read";
                            options.RequireStepUp = routes =>
                                routes.RequireTasselliAssurance(
                                    AuthenticationAssurance.Primary,
                                    TimeSpan.FromMinutes(5)
                                );
                        })
                )
            );
        Assert.Contains("IAuditInspectionRecorder", error.Message);
    }

    [Fact]
    public async Task AuditExportRoutesNeedEveryPermissionAndTheExporter()
    {
        await using var blank = new HttpFixture();
        InvalidOperationException permission =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                blank.StartAsync(
                    services: services => services.AddTasselliAuditExport(),
                    map: app =>
                        app.MapTasselliAuditExport(options =>
                        {
                            options.ExportPermission = "test.secret.read";
                            options.VerifyPermission = " ";
                            options.ProtectedValuesPermission =
                                "test.secret.read";
                        })
                )
            );
        Assert.Contains(
            "needs export, verify and protected-values permissions",
            permission.Message,
            StringComparison.Ordinal
        );

        await using var bare = new HttpFixture();
        InvalidOperationException exporter =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                bare.StartAsync(map: app =>
                    app.MapTasselliAuditExport(options =>
                    {
                        options.ExportPermission = "test.secret.read";
                        options.VerifyPermission = "test.secret.read";
                        options.ProtectedValuesPermission = "test.secret.read";
                        options.RequireStepUp = routes =>
                            routes.RequireTasselliAssurance(
                                AuthenticationAssurance.Primary,
                                TimeSpan.FromMinutes(5)
                            );
                    })
                )
            );
        Assert.Contains(
            "requires AddTasselliAuditExport",
            exporter.Message,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task AuditRoutesRefuseToRunWithoutAStepUpRequirement()
    {
        await using var bare = new HttpFixture();
        InvalidOperationException missing =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                bare.StartAsync(
                    services: services => services.AddTasselliAuditExport(),
                    map: app =>
                        app.MapTasselliAuditExport(options =>
                        {
                            options.ExportPermission = "test.secret.read";
                            options.VerifyPermission = "test.secret.read";
                            options.ProtectedValuesPermission =
                                "test.secret.read";
                        })
                )
            );
        Assert.Contains("RequireStepUp", missing.Message);

        // A convention that adds no requirement, or one that only declares
        // it, fails every request.
        await using AccessChainFixture<AccessChainContext> chain =
            await SealedChainAsync();
        await using var host = new HttpFixture();
        await host.StartAsync(
            services: services =>
            {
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
                app.MapTasselliAuditExport(options =>
                {
                    options.ExportPermission = "test.secret.read";
                    options.VerifyPermission = "test.secret.read";
                    options.ProtectedValuesPermission = "test.secret.read";
                    options.RequireStepUp = _ => { };
                });
                // Declared, never enforced: a host metadata type that
                // claims a requirement no assurance wrapper checks.
                app.MapTasselliAuditExport(options =>
                {
                    options.Prefix = "/audit-claimed";
                    options.ExportPermission = "test.secret.read";
                    options.VerifyPermission = "test.secret.read";
                    options.ProtectedValuesPermission = "test.secret.read";
                    options.RequireStepUp = routes =>
                    {
                        routes.RequireAuthorization();
                        routes.Add(endpoint =>
                            endpoint.Metadata.Add(
                                new WeakRequirement(
                                    new(
                                        AuthenticationAssurance.MultiFactor,
                                        TimeSpan.FromMinutes(5)
                                    )
                                )
                            )
                        );
                    };
                });
            }
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        foreach (string prefix in new[] { "/audit", "/audit-claimed" })
        {
            InvalidOperationException error =
                await Assert.ThrowsAsync<InvalidOperationException>(() =>
                    caller.SendAsync(
                        prefix + "/access/export?partition=default",
                        null
                    )
                );
            Assert.Contains("step-up", error.Message);
            InvalidOperationException verify =
                await Assert.ThrowsAsync<InvalidOperationException>(() =>
                    caller.SendAsync(
                        prefix + "/access/verify?partition=default",
                        new { }
                    )
                );
            Assert.Contains("step-up", verify.Message);
        }
        Assert.Equal(0, await chain.CountAsync(AuditInspection.Exported));
        Assert.Equal(0, await chain.CountAsync(AuditInspection.Verified));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AReExecutedRequestKeepsNoStepUpOfTheEndpointBefore(
        bool exceptionHandler
    )
    {
        await using AccessChainFixture<AccessChainContext> chain =
            await SealedChainAsync();
        await using var host = new HttpFixture();
        await host.StartAsync(
            services: services =>
            {
                services.AddTasselliAssurance();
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
                // A status code page or the exception handler re-executes
                // the request on the same features, here into routes whose
                // step-up is only declared.
                if (exceptionHandler)
                {
                    app.UseExceptionHandler("/audit-claimed/access/verify");
                }
                else
                {
                    app.UseStatusCodePagesWithReExecute(
                        "/audit-claimed/access/verify",
                        "?partition=default"
                    );
                }
                app.UseRouting();
                app.UseAuthorization();
                app.MapPost("/assured-missing", () => Results.NotFound())
                    .RequireTasselliAssurance(
                        AuthenticationAssurance.Primary,
                        TimeSpan.FromMinutes(5)
                    );
                app.MapPost("/assured-throws", IResult () =>
                        throw new InvalidOperationException("thrown")
                    )
                    .RequireTasselliAssurance(
                        AuthenticationAssurance.Primary,
                        TimeSpan.FromMinutes(5)
                    );
                app.MapTasselliAuditExport(options =>
                {
                    options.Prefix = "/audit-claimed";
                    options.ExportPermission = "test.secret.read";
                    options.VerifyPermission = "test.secret.read";
                    options.ProtectedValuesPermission = "test.secret.read";
                    options.RequireStepUp = routes =>
                    {
                        routes.RequireAuthorization();
                        routes.Add(endpoint =>
                            endpoint.Metadata.Add(
                                new WeakRequirement(
                                    new(
                                        AuthenticationAssurance.MultiFactor,
                                        TimeSpan.FromMinutes(5)
                                    )
                                )
                            )
                        );
                    };
                });
            }
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                caller.SendAsync(
                    exceptionHandler
                        ? "/assured-throws?partition=default"
                        : "/assured-missing",
                    new { }
                )
            );
        // The re-executed verify refuses, so the exception handler, whose
        // handler failed, rethrows the endpoint's own exception.
        Assert.Contains(exceptionHandler ? "thrown" : "step-up", error.Message);
        Assert.Equal(0, await chain.CountAsync(AuditInspection.Verified));
    }

    private static async Task<
        AccessChainFixture<AccessChainContext>
    > SealedChainAsync()
    {
        var chain = AccessChainFixture.WithContext();
        await chain.InitializeAsync();
        await chain.LoginAsync();
        await chain.FailAsync();
        await chain.SealAsync();
        return chain;
    }

    private static Task StartAuditExportAsync(
        HttpFixture host,
        AccessChainFixture<AccessChainContext> chain,
        Action<IServiceCollection>? more = null
    ) =>
        host.StartAsync(
            services: services =>
            {
                more?.Invoke(services);
                services.AddTasselliAssurance();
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
                    (string prefix, string permission) in new[]
                    {
                        ("/audit", "test.secret.read"),
                        ("/audit-denied", "test.secret.denied"),
                    }
                )
                {
                    app.MapTasselliAuditExport(options =>
                    {
                        options.Prefix = prefix;
                        options.ExportPermission = permission;
                        options.VerifyPermission = permission;
                        options.ProtectedValuesPermission =
                            "test.secret.denied";
                        options.RequireStepUp = routes =>
                            routes.RequireTasselliAssurance(
                                AuthenticationAssurance.Primary,
                                TimeSpan.FromMinutes(5)
                            );
                    });
                }
            }
        );

    private static async Task<List<string?>> IssueKindsAsync(
        Caller caller,
        object? body
    )
    {
        using HttpResponseMessage report = await caller.SendAsync(
            "/audit/access/verify?partition=default",
            body ?? new { },
            (StepUpHeader, await StepUpAsync(caller))
        );
        report.EnsureSuccessStatusCode();
        using var json = JsonDocument.Parse(
            await report.Content.ReadAsStringAsync()
        );
        return
        [
            .. json
                .RootElement.GetProperty("issues")
                .EnumerateArray()
                .Select(issue => issue.GetProperty("kind"))
                .Select(kind =>
                    kind.ValueKind == JsonValueKind.Number
                        ? (
                            (AuditVerificationIssueKind)kind.GetInt32()
                        ).ToString()
                        : kind.GetString()
                ),
        ];
    }

    // Binds the partition of the query string as the resource, so the
    // authorizer decides per partition before the handler runs.
    private sealed class PartitionBinder : IPermissionRequestBinder
    {
        public Task<PermissionBinding?> BindAsync(
            ClaimsPrincipal principal,
            object? resource,
            CancellationToken cancellationToken = default
        ) =>
            Task.FromResult<PermissionBinding?>(
                new(
                    new("cloud", "auditor", PermissionActorKind.Human),
                    resource is HttpContext http
                        ? new PermissionResource(
                            "audit-partition",
                            http.Request.Query["partition"].ToString()
                        )
                        : null
                )
            );
    }

    private sealed class TenantAuthority : IPermissionAuthorizer
    {
        public Task<bool> IsGrantedAsync(
            PermissionRequest request,
            CancellationToken cancellationToken = default
        ) =>
            Task.FromResult(
                request.Permission.Id != "test.secret.denied"
                    && request.Resource?.Id == "default"
            );
    }

    private sealed class FixedActorSource(AuditActor actor) : IAuditActorSource
    {
        public ValueTask<AuditActor?> GetCurrentAsync(
            CancellationToken cancellationToken
        ) => ValueTask.FromResult<AuditActor?>(actor);
    }
}
