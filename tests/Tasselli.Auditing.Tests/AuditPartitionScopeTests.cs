using System.Collections.Concurrent;
using System.Diagnostics.Metrics;
using System.Runtime.CompilerServices;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Tasselli.Application.Auditing;
using Tasselli.Application.Security.Secrets;
using Tasselli.Auditing;
using Tasselli.Auditing.EntityFrameworkCore;
using Tasselli.Security.DataProtection;
using Tasselli.Tenancy;

namespace Tasselli.Integrations.Tests;

public sealed class AuditPartitionScopeTests
{
    private static readonly AuditReason Switched = new("capture.switched");

    [Fact]
    public void NestedPartitionScopesKeepTheirPartitionAndRefuseAnother()
    {
        IAuditScope scope = new AuditScope();
        Assert.Null(scope.Current?.Partition);
        using (scope.BeginPartition("t1", "company-member"))
        {
            using (scope.Begin(new AuditReason("r"), correlationId: "c-1"))
            using (scope.RunAs(AuditFixture.Staff))
            {
                Assert.Equal("t1", scope.Current!.Partition);
                Assert.Equal(
                    "company-member",
                    scope.Current.PartitionAuthority
                );
                Assert.Equal("c-1", scope.Current.CorrelationId);
            }
            using (scope.BeginPartition("t1", "company-admin"))
            {
                Assert.Equal(
                    "company-admin",
                    scope.Current!.PartitionAuthority
                );
            }
            Assert.Equal("company-member", scope.Current!.PartitionAuthority);
            Assert.Equal(
                AuditErrorCodes.InvalidPartition,
                Assert
                    .Throws<AuditException>(() =>
                        scope.BeginPartition("t2", "company-member")
                    )
                    .Code
            );
            using (
                scope.Begin(authority: "tenants.support", crossPartition: true)
            )
            using (scope.BeginPartition("t2", "tenants.support"))
            {
                Assert.Equal("t2", scope.Current!.Partition);
            }
            Assert.Equal("t1", scope.Current!.Partition);
        }
        Assert.Null(scope.Current);
        Assert.Equal(
            AuditErrorCodes.InvalidPartition,
            Assert
                .Throws<AuditException>(() =>
                    scope.BeginPartition("T1", "company-member")
                )
                .Code
        );
        Assert.Throws<ArgumentException>(() => scope.BeginPartition("t1", " "));
    }

    [Fact]
    public void APartitionAuthorityOfUpTo256CharactersIsAccepted()
    {
        IAuditScope scope = new AuditScope();
        string authority = new('a', 256);
        using (scope.BeginPartition("t1", authority))
        {
            Assert.Equal(authority, scope.Current!.PartitionAuthority);
        }
        Assert.Throws<ArgumentException>(() =>
            scope.BeginPartition("t1", authority + "a")
        );
        Assert.Null(scope.Current);
    }

    [Fact]
    public void ThePartitionGrammarIsExact()
    {
        Assert.Equal("s12.c-acme", AuditPartitions.Company(12, "acme"));
        Assert.Equal(
            "s0.c-acme_1.r2",
            AuditPartitions.Company(0, "acme_1", "r2")
        );
        Assert.True(
            AuditPartitions.TryParse(
                "s12.c-acme.r2",
                out AuditCompanyPartition parsed
            )
        );
        Assert.Equal(new AuditCompanyPartition(12, "acme", "r2"), parsed);
        Assert.True(AuditPartitions.TryParse("s32767.c-a", out parsed));
        Assert.Equal((short)32767, parsed.Index);
        foreach (
            string partition in new[]
            {
                "s12.c-acme.r2.x",
                "s012.c-acme",
                "s32768.c-acme",
                "s-1.c-acme",
                "s12.acme",
                "s12.c-",
                "s12.c-acme.2r",
                "s12.c-acme.r23456789012345678",
                "s.c-acme",
                "default",
            }
        )
        {
            Assert.False(AuditPartitions.TryParse(partition, out _), partition);
        }
        foreach (
            Action invalid in new Action[]
            {
                () => AuditPartitions.Company(12, "ac.me"),
                () => AuditPartitions.Company(12, "Acme"),
                () => AuditPartitions.Company(-1, "acme"),
                () => AuditPartitions.Company(12, "acme", "R2"),
                () => AuditPartitions.Company(12, new string('a', 65)),
            }
        )
        {
            Assert.Equal(
                AuditErrorCodes.InvalidPartition,
                Assert.Throws<AuditException>(invalid).Code
            );
        }
        Assert.True(AuditPartitions.IsPrefixed("s12.anything"));
        Assert.False(AuditPartitions.IsPrefixed("sales.x"));
    }

    [Fact]
    public void ThePartitionGrammarIncludesTheBoundsOfEveryPart()
    {
        string longestKey = new('a', AuditPartitions.MaximumCompanyKeyLength);
        string longestClass = new(
            'a',
            AuditPartitions.MaximumRetentionClassLength
        );
        foreach (
            (string companyKey, string? retentionClass) in new (
                string,
                string?
            )[]
            {
                ("0", null),
                ("9", null),
                (longestKey, null),
                ("x", "a"),
                ("x", "z"),
                ("x", "b0"),
                ("x", "b9"),
                ("x", longestClass),
            }
        )
        {
            string partition = AuditPartitions.Company(
                1,
                companyKey,
                retentionClass
            );
            Assert.True(
                AuditPartitions.TryParse(
                    partition,
                    out AuditCompanyPartition parsed
                ),
                partition
            );
            Assert.Equal(
                new AuditCompanyPartition(1, companyKey, retentionClass),
                parsed
            );
        }

        // A prefix needs a digit and then a dot; digits up to the end are
        // no prefix.
        Assert.True(AuditPartitions.IsPrefixed("s1."));
        Assert.False(AuditPartitions.IsPrefixed("s12"));
        Assert.False(AuditPartitions.IsPrefixed("s.c"));
    }

    [Fact]
    public async Task AModifiedRecordInsideBeginPartitionWithTheDefaultResolverIsWritten()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        using (f.Scope.RunAs(AuditFixture.Staff))
        using (f.Scope.BeginPartition("s0.c-acme", "company-member"))
        {
            await using AuditTestContext db = f.CreateDbContext();
            var batch = new AuditBatch { Name = "B-1" };
            db.Add(batch);
            await db.SaveChangesAsync();
            // Distinct times: ties order by Id, which providers sort apart.
            f.Clock.Advance(TimeSpan.FromSeconds(1));
            batch.Name = "B-2";
            await db.SaveChangesAsync();
            f.Clock.Advance(TimeSpan.FromSeconds(1));
            await f.Trail.AppendAsync(db, Draft("[\"d-1\"]"), default);
            await db.SaveChangesAsync();
        }
        List<AuditEntryRecord> entries = await f.EntriesAsync();
        Assert.Equal(3, entries.Count);
        Assert.All(entries, entry =>
        {
            Assert.Equal("Records:s0.c-acme", entry.ChainId);
            Assert.Equal("company-member", entry.Authority);
        });
        Assert.Equal(AuditAction.Modified, entries[1].Action);
        Assert.Equal(3, await f.SealAsync("Records:s0.c-acme"));
        AuditFixture.Consistent(await f.VerifyAsync("Records:s0.c-acme"));
    }

    [Fact]
    public async Task ChangingTheCompanyColumnInsideBeginPartitionFailsWithPartitionChanged()
    {
        await using var f = new AuditFixture(tenants: true);
        await f.InitializeAsync();
        using (f.Scope.RunAs(AuditFixture.Staff))
        using (f.Scope.BeginPartition("t1", "company-member"))
        {
            await using AuditTestContext db = f.CreateDbContext();
            var batch = new AuditBatch { Name = "B-1", Tenant = "t1" };
            db.Add(batch);
            await db.SaveChangesAsync();
            batch.Name = "B-2";
            await db.SaveChangesAsync();
            batch.Tenant = "t2";
            Assert.Equal(
                AuditErrorCodes.PartitionChanged,
                (
                    await Assert.ThrowsAsync<AuditException>(() =>
                        db.SaveChangesAsync()
                    )
                ).Code
            );
            db.Entry(batch).State = EntityState.Unchanged;
            db.Add(new AuditBatch { Name = "B-3", Tenant = "t2" });
            Assert.Equal(
                AuditErrorCodes.InvalidPartition,
                (
                    await Assert.ThrowsAsync<AuditException>(() =>
                        db.SaveChangesAsync()
                    )
                ).Code
            );
        }
        List<AuditEntryRecord> entries = await f.EntriesAsync();
        Assert.Equal(2, entries.Count);
        Assert.All(entries, entry => Assert.Equal("Records:t1", entry.ChainId));
    }

    [Fact]
    public async Task UserActorsMustBelongToThePartitionWhenTheyHaveAContext()
    {
        await using var f = new AuditFixture(tenants: true);
        await f.InitializeAsync();
        async Task<string?> SaveAsync(AuditActor actor, bool cross = false)
        {
            using (f.Scope.RunAs(actor))
            using (f.Scope.BeginPartition("t2", "company-member"))
            using (
                cross
                    ? f.Scope.Begin(
                        authority: "tenants.support",
                        crossPartition: true
                    )
                    : null
            )
            {
                await using AuditTestContext db = f.CreateDbContext();
                db.Add(new AuditBatch { Name = "B", Tenant = "t2" });
                try
                {
                    await db.SaveChangesAsync();
                    return null;
                }
                catch (AuditException error)
                {
                    return error.Code;
                }
            }
        }

        // Staff selected t1: the scope's t2 is someone else's company.
        Assert.Equal(
            AuditErrorCodes.InvalidPartition,
            await SaveAsync(AuditFixture.Staff)
        );
        Assert.Null(
            await SaveAsync(AuditFixture.Staff with { ContextKey = "t2" })
        );
        Assert.Null(
            await SaveAsync(AuditFixture.Staff with { ContextKey = null })
        );
        Assert.Null(
            await SaveAsync(
                new AuditActor("job:nightly", AuditActorKind.Service)
                {
                    ContextKey = "t1",
                }
            )
        );
        Assert.Null(await SaveAsync(AuditFixture.Staff, cross: true));
        Assert.Equal(4, (await f.EntriesAsync()).Count);
    }

    [Fact]
    public async Task AWriteFromDatabaseAIntoAPartitionOfBIsRefusedAndNothingIsAdded()
    {
        await using PartitionHost host = await PartitionHost.CreateAsync(false);
        await GuardAsync(host);
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresAWriteFromDatabaseAIntoAPartitionOfBIsRefusedAndNothingIsAdded()
    {
        await using PartitionHost host = await PartitionHost.CreateAsync(true);
        await GuardAsync(host);
    }

    [Fact]
    public async Task AnUnprefixedWriteFailsOnTheFirstDeployOfAMultiDatabaseHost()
    {
        await using PartitionHost host = await PartitionHost.CreateAsync(false);
        using (host.Scope.RunAs(AuditFixture.Staff with { ContextKey = null }))
        {
            Assert.Equal(
                AuditErrorCodes.InvalidPartition,
                await host.SaveBatchAsync(1, null)
            );
            Assert.Equal(
                AuditErrorCodes.InvalidPartition,
                await host.SaveBatchAsync(1, "default")
            );
            Assert.Equal(
                AuditErrorCodes.InvalidPartition,
                await host.SaveBatchAsync(1, "c-acme")
            );
            await using AuditTestContext db = host.Create(1);
            Assert.Equal(
                AuditErrorCodes.InvalidPartition,
                (
                    await Assert.ThrowsAsync<AuditException>(async () =>
                        await host.Trail.AppendAsync(
                            db,
                            Draft("[\"d-1\"]"),
                            default
                        )
                    )
                ).Code
            );
        }
        Assert.Equal(0, await host.CountAsync(1));
    }

    [Fact]
    public async Task ASingleDatabaseHostKeepsItsPartitionsAndRefusesAnotherIndex()
    {
        await using PartitionHost host = await PartitionHost.CreateAsync(
            false,
            single: true
        );
        using (host.Scope.RunAs(AuditFixture.Staff with { ContextKey = null }))
        {
            Assert.Null(await host.SaveBatchAsync(0, null));
            host.Clock.Advance(TimeSpan.FromSeconds(1));
            Assert.Null(await host.SaveBatchAsync(0, "s0.c-acme"));
            Assert.Equal(
                AuditErrorCodes.InvalidPartition,
                await host.SaveBatchAsync(0, "s1.c-acme")
            );
            Assert.Equal(
                AuditErrorCodes.InvalidPartition,
                await host.SaveBatchAsync(0, "s1.legacy")
            );
        }
        Assert.Equal(
            ["Records:default", "Records:s0.c-acme"],
            (await host.EntriesAsync(0)).Select(entry => entry.ChainId)
        );
    }

    [Fact]
    public async Task ADisabledCompanyWritesNothingAndTheSwitchLandsInItsChain()
    {
        await using PartitionHost host = await PartitionHost.CreateAsync(
            false,
            policy: true
        );
        await CapturePolicyAsync(host);
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresADisabledCompanyWritesNothingAndTheSwitchLandsInItsChain()
    {
        await using PartitionHost host = await PartitionHost.CreateAsync(
            true,
            policy: true
        );
        await CapturePolicyAsync(host);
    }

    [Fact]
    public async Task ASwitchCapturesTheRestOfItsOwnTransaction()
    {
        await using PartitionHost host = await PartitionHost.CreateAsync(
            false,
            policy: true
        );
        await SameTransactionAsync(host);
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresASwitchCapturesTheRestOfItsOwnTransaction()
    {
        await using PartitionHost host = await PartitionHost.CreateAsync(
            true,
            policy: true
        );
        await SameTransactionAsync(host);
    }

    [Fact]
    public async Task ForgedFutureAndMalformedSwitchesDoNotStopCapture()
    {
        await using PartitionHost host = await PartitionHost.CreateAsync(
            false,
            policy: true
        );
        long ignored = 0;
        using var listener = new MeterListener();
        listener.InstrumentPublished = (instrument, meter) =>
        {
            if (instrument.Name == "tasselli.audit.capture_switches_ignored")
            {
                meter.EnableMeasurementEvents(instrument);
            }
        };
        listener.SetMeasurementEventCallback<long>(
            (_, value, _, _) => Interlocked.Add(ref ignored, value)
        );
        listener.Start();
        IAuditCapturePolicy policy =
            host.Services.GetRequiredService<IAuditCapturePolicy>();
        string acme = AuditPartitions.Company(1, "acme");
        const string Off = "[{\"name\":\"enabled\",\"new\":false}]";
        await ForgeAsync(
            host,
            acme,
            "batch",
            Off,
            TimeSpan.FromMinutes(10),
            true
        );
        await ForgeAsync(host, acme, "*", Off, TimeSpan.Zero, false);
        await ForgeAsync(host, acme, "sales.", "not json", TimeSpan.Zero, true);
        await ForgeAsync(host, acme, ".bad", Off, TimeSpan.Zero, true);
        Assert.True(await policy.IsEnabledAsync(acme, "batch", default));
        Assert.True(await policy.IsEnabledAsync(acme, "sales.order", default));
        Assert.Equal(4, Interlocked.Read(ref ignored));
        using (host.Scope.RunAs(AuditFixture.Staff with { ContextKey = null }))
        {
            Assert.Null(await host.SaveBatchAsync(1, acme));
        }
        Assert.Equal(
            "batch",
            Assert
                .Single(await host.EntriesAsync(1), entry =>
                    entry.EntityType != "tasselli.audit-capture"
                )
                .EntityType
        );
    }

    [Fact]
    public async Task AHostWithoutARouterRefusesAnotherIndexAndAPrefixOutsideTheGrammar()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        async Task<string?> SaveAsync(string partition)
        {
            using (f.Scope.RunAs(AuditFixture.Staff with { ContextKey = null }))
            using (f.Scope.BeginPartition(partition, "company-member"))
            {
                await using AuditTestContext db = f.CreateDbContext();
                db.Add(new AuditBatch { Name = "B" });
                try
                {
                    await db.SaveChangesAsync();
                    return null;
                }
                catch (AuditException error)
                {
                    return error.Code;
                }
            }
        }

        Assert.Equal(
            AuditErrorCodes.InvalidPartition,
            await SaveAsync("s1.c-acme")
        );
        // Prefixed but not the company grammar: no retention class and no
        // database, so it is refused like a company of another index.
        Assert.Equal(
            AuditErrorCodes.InvalidPartition,
            await SaveAsync("s1.archive")
        );
        Assert.Equal(
            AuditErrorCodes.InvalidPartition,
            await SaveAsync("s0.legacy")
        );
        Assert.Null(await SaveAsync("s0.c-acme"));
        f.Clock.Advance(TimeSpan.FromSeconds(1));
        Assert.Null(await SaveAsync("archive"));
        Assert.Equal(
            ["Records:s0.c-acme", "Records:archive"],
            (await f.EntriesAsync()).Select(entry => entry.ChainId)
        );
    }

    [Fact]
    public async Task UnhashableAndLateSealedOffSwitchesAreIgnored()
    {
        await using PartitionHost host = await PartitionHost.CreateAsync(
            false,
            policy: true
        );
        IAuditCapturePolicy policy =
            host.Services.GetRequiredService<IAuditCapturePolicy>();
        string acme = AuditPartitions.Company(1, "acme");
        const string Off = "[{\"name\":\"enabled\",\"new\":false}]";
        await ForgeAsync(
            host,
            acme,
            "batch",
            Off,
            TimeSpan.Zero,
            true,
            version: 99
        );
        await ForgeAsync(
            host,
            acme,
            "*",
            Off,
            TimeSpan.Zero,
            false,
            sealedEarlier: TimeSpan.FromMinutes(10)
        );
        Assert.True(await policy.IsEnabledAsync(acme, "batch", default));
        Assert.True(await policy.IsEnabledAsync(acme, "sales.order", default));
    }

    [Fact]
    public async Task AnOnWrittenAfterASkewedOffWins()
    {
        await using PartitionHost host = await PartitionHost.CreateAsync(
            false,
            policy: true
        );
        IAuditCapturePolicy policy =
            host.Services.GetRequiredService<IAuditCapturePolicy>();
        string acme = AuditPartitions.Company(1, "acme");
        // A node whose clock runs a minute ahead turns it off; a node on time
        // turns it on afterwards, with an earlier timestamp.
        host.Clock.Advance(TimeSpan.FromMinutes(1));
        await SwitchAsync(host, acme, "batch", false);
        host.Clock.Advance(TimeSpan.FromMinutes(-1.5));
        await SwitchAsync(host, acme, "batch", true);
        Assert.True(await policy.IsEnabledAsync(acme, "batch", default));
        host.Clock.Advance(TimeSpan.FromMinutes(5));
        await SwitchAsync(host, acme, "batch", false);
        Assert.False(await policy.IsEnabledAsync(acme, "batch", default));
    }

    [Fact]
    public async Task SwitchesExactlyAtTheSkewBoundariesCount()
    {
        await using PartitionHost host = await PartitionHost.CreateAsync(
            false,
            policy: true
        );
        IAuditCapturePolicy policy =
            host.Services.GetRequiredService<IAuditCapturePolicy>();
        string acme = AuditPartitions.Company(1, "acme");
        const string Off = "[{\"name\":\"enabled\",\"new\":false}]";
        const string On = "[{\"name\":\"enabled\",\"new\":true}]";
        var skew = TimeSpan.FromMinutes(2);
        // Dated exactly the skew ahead: still read.
        await ForgeAsync(host, acme, "batch", Off, skew, true);
        // Sealed exactly the skew before its own time: still written then.
        await ForgeAsync(
            host,
            acme,
            "stock.",
            Off,
            TimeSpan.Zero,
            false,
            sealedEarlier: skew
        );
        // An "on" exactly the skew before the latest "off" still wins.
        await ForgeAsync(host, acme, "sales.", On, -skew, true);
        await ForgeAsync(host, acme, "sales.", Off, TimeSpan.Zero, true);
        Assert.False(await policy.IsEnabledAsync(acme, "batch", default));
        Assert.False(await policy.IsEnabledAsync(acme, "stock.item", default));
        Assert.True(await policy.IsEnabledAsync(acme, "sales.order", default));
    }

    [Fact]
    public async Task AReadThatIgnoresNothingCountsNothing()
    {
        await using PartitionHost host = await PartitionHost.CreateAsync(
            false,
            policy: true
        );
        var counted = new ConcurrentQueue<long>();
        using var listener = new MeterListener();
        listener.InstrumentPublished = (instrument, meter) =>
        {
            if (instrument.Name == "tasselli.audit.capture_switches_ignored")
            {
                meter.EnableMeasurementEvents(instrument);
            }
        };
        listener.SetMeasurementEventCallback<long>(
            (_, value, _, _) => counted.Enqueue(value)
        );
        listener.Start();
        string acme = AuditPartitions.Company(1, "acme");
        await SwitchAsync(host, acme, "batch", false);
        Assert.False(
            await host
                .Services.GetRequiredService<IAuditCapturePolicy>()
                .IsEnabledAsync(acme, "batch", default)
        );
        Assert.DoesNotContain(0L, counted);
    }

    [Fact]
    public void TheCaptureCacheDurationIsAboveZeroAndAtMostAnHour()
    {
        foreach (
            (TimeSpan duration, bool valid) in new[]
            {
                (TimeSpan.Zero, false),
                (TimeSpan.FromTicks(1), true),
                (TimeSpan.FromHours(1), true),
                (TimeSpan.FromHours(1) + TimeSpan.FromTicks(1), false),
            }
        )
        {
            Assert.Equal(
                valid,
                new AuditCapturePolicyOptions
                {
                    CacheDuration = duration,
                }.IsValid()
            );
        }
    }

    [Fact]
    public void ASwitchPatternOfUpTo200CharactersIsAPattern()
    {
        Assert.True(AuditCaptureSwitches.IsPattern(new string('a', 200)));
        Assert.False(AuditCaptureSwitches.IsPattern(new string('a', 201)));
    }

    [Fact]
    public void ACachedAnswerExpiresAtItsExpiry()
    {
        var cache = new AuditCaptureCache();
        var switches = new Dictionary<string, bool>(StringComparer.Ordinal)
        {
            ["batch"] = true,
        };
        cache.Store("t1", cache.Generation("t1"), switches, 100);
        Assert.Same(switches, cache.Find("t1", 99));
        Assert.Null(cache.Find("t1", 100));
    }

    [Fact]
    public async Task ARecordThatNeedsAReasonNeedsItWhenCaptureIsOff()
    {
        await using PartitionHost host = await PartitionHost.CreateAsync(
            false,
            policy: true
        );
        string acme = AuditPartitions.Company(1, "acme");
        await SwitchAsync(host, acme, "release", false);
        using (host.Scope.RunAs(AuditFixture.Staff with { ContextKey = null }))
        using (host.Scope.BeginPartition(acme, "company-member"))
        {
            await using AuditTestContext db = host.Create(1);
            db.Add(new AuditRelease { Title = "R-1" });
            Assert.Equal(
                AuditErrorCodes.ReasonRequired,
                (
                    await Assert.ThrowsAsync<AuditException>(() =>
                        db.SaveChangesAsync()
                    )
                ).Code
            );
            using (host.Scope.Begin(new AuditReason("release.approved")))
            {
                // The synchronous save reads the policy synchronously.
#pragma warning disable CA1849 // the synchronous save is the path under test
                db.SaveChanges();
#pragma warning restore CA1849
            }
        }
        Assert.DoesNotContain(await host.EntriesAsync(1), entry =>
            entry.EntityType == "release"
        );
    }

    [Fact]
    public async Task ACaptureSwitchNeedsAnAuthority()
    {
        await using PartitionHost host = await PartitionHost.CreateAsync(
            false,
            policy: true
        );
        using (host.Scope.RunAs(AuditFixture.Staff with { ContextKey = null }))
        {
            await using AuditTestContext db = host.Create(1);
            await Assert.ThrowsAsync<InvalidOperationException>(async () =>
                await host
                    .Services.GetRequiredService<IAuditCaptureSwitch>()
                    .RecordAsync(
                        db,
                        AuditPartitions.Company(1, "acme"),
                        "*",
                        false,
                        Switched,
                        default
                    )
            );
            Assert.Empty(db.ChangeTracker.Entries());
        }
    }

    [Fact]
    public async Task TheChainPolicyFollowsPatternPrecedenceAndCachesPerPartition()
    {
        await using PartitionHost host = await PartitionHost.CreateAsync(
            false,
            policy: true
        );
        IAuditCapturePolicy policy =
            host.Services.GetRequiredService<IAuditCapturePolicy>();
        string acme = AuditPartitions.Company(1, "acme");
        await SwitchAsync(host, acme, "*", false);
        await SwitchAsync(host, acme, "sales.", true);
        await SwitchAsync(host, acme, "sales.invoice.", false);
        await SwitchAsync(host, acme, "sales.invoice.line", true);
        Assert.False(await policy.IsEnabledAsync(acme, "batch", default));
        Assert.True(await policy.IsEnabledAsync(acme, "sales.order", default));
        Assert.False(
            await policy.IsEnabledAsync(acme, "sales.invoice.head", default)
        );
        Assert.True(
            await policy.IsEnabledAsync(acme, "sales.invoice.line", default)
        );
        Assert.True(
            await policy.IsEnabledAsync(
                AuditPartitions.Company(1, "other"),
                "batch",
                default
            )
        );

        // Another node's "on" is seen at once: an "off" is read again before
        // an entry is skipped. Its later "off" is seen after CacheDuration.
        Assert.False(await policy.IsEnabledAsync(acme, "batch", default));
        await using (ServiceProvider node = host.NewNode())
        {
            await NodeSwitchAsync(host, node, acme, "batch", true);
            Assert.True(await policy.IsEnabledAsync(acme, "batch", default));
            host.Clock.Advance(TimeSpan.FromMinutes(3));
            Assert.True(await policy.IsEnabledAsync(acme, "batch", default));
            await NodeSwitchAsync(host, node, acme, "batch", false);
        }
        Assert.True(await policy.IsEnabledAsync(acme, "batch", default));
        host.Clock.Advance(TimeSpan.FromSeconds(31));
        Assert.False(await policy.IsEnabledAsync(acme, "batch", default));

        // A switch saved on this node clears the cache at its commit.
        Assert.True(await policy.IsEnabledAsync(acme, "sales.order", default));
        await using (AuditTestContext db = host.Create(1))
        {
            await using IDbContextTransaction transaction =
                await db.Database.BeginTransactionAsync();
            using (
                host.Scope.RunAs(AuditFixture.Staff with { ContextKey = null })
            )
            using (host.Scope.Begin(authority: "company.settings"))
            {
                await host
                    .Services.GetRequiredService<IAuditCaptureSwitch>()
                    .RecordAsync(
                        db,
                        acme,
                        "sales.order",
                        false,
                        Switched,
                        default
                    );
                await db.SaveChangesAsync();
            }
            // Read before the commit: the old state is cached again.
            Assert.True(
                await policy.IsEnabledAsync(acme, "sales.order", default)
            );
            await transaction.CommitAsync();
        }
        Assert.False(await policy.IsEnabledAsync(acme, "sales.order", default));
    }

    [Fact]
    public async Task ThePolicyAndTheSwitchRefuseAnInvalidPartitionOrPattern()
    {
        await using PartitionHost host = await PartitionHost.CreateAsync(
            false,
            policy: true
        );
        string acme = AuditPartitions.Company(1, "acme");
        Assert.Equal(
            AuditErrorCodes.InvalidPartition,
            (
                await Assert.ThrowsAsync<AuditException>(async () =>
                    await host
                        .Services.GetRequiredService<IAuditCapturePolicy>()
                        .IsEnabledAsync(null!, "batch", default)
                )
            ).Code
        );
        IAuditCaptureSwitch captureSwitch =
            host.Services.GetRequiredService<IAuditCaptureSwitch>();
        await using AuditTestContext db = host.Create(1);
        // The partition is checked before the pattern.
        Assert.Equal(
            AuditErrorCodes.InvalidPartition,
            (
                await Assert.ThrowsAsync<AuditException>(async () =>
                    await captureSwitch.RecordAsync(
                        db,
                        "Not A Partition",
                        ".bad",
                        false,
                        Switched,
                        default
                    )
                )
            ).Code
        );
        using (host.Scope.RunAs(AuditFixture.Staff with { ContextKey = null }))
        using (host.Scope.Begin(authority: "company.settings"))
        {
            Assert.Equal(
                AuditErrorCodes.InvalidValue,
                (
                    await Assert.ThrowsAsync<AuditException>(async () =>
                        await captureSwitch.RecordAsync(
                            db,
                            acme,
                            ".bad",
                            false,
                            Switched,
                            default
                        )
                    )
                ).Code
            );
        }
        Assert.Empty(db.ChangeTracker.Entries());
    }

    [Fact]
    public async Task ASwitchForAnotherPartitionNeedsACrossPartitionScope()
    {
        await using PartitionHost host = await PartitionHost.CreateAsync(
            false,
            policy: true
        );
        string acme = AuditPartitions.Company(1, "acme");
        string other = AuditPartitions.Company(1, "other");
        IAuditCaptureSwitch captureSwitch =
            host.Services.GetRequiredService<IAuditCaptureSwitch>();
        using (host.Scope.RunAs(AuditFixture.Staff with { ContextKey = null }))
        {
            using (host.Scope.Begin(authority: "company.settings"))
            using (host.Scope.BeginPartition(acme, "company-member"))
            {
                await using AuditTestContext db = host.Create(1);
                Assert.Equal(
                    AuditErrorCodes.InvalidPartition,
                    (
                        await Assert.ThrowsAsync<AuditException>(async () =>
                            await captureSwitch.RecordAsync(
                                db,
                                other,
                                "batch",
                                false,
                                Switched,
                                default
                            )
                        )
                    ).Code
                );
                Assert.Empty(db.ChangeTracker.Entries());
            }
            using (
                host.Scope.Begin(authority: "audit.cross", crossPartition: true)
            )
            using (host.Scope.BeginPartition(acme, "company-member"))
            {
                await using AuditTestContext db = host.Create(1);
                await captureSwitch.RecordAsync(
                    db,
                    other,
                    "batch",
                    false,
                    Switched,
                    default
                );
                await db.SaveChangesAsync();
            }
        }
        AuditEntryRecord entry = Assert.Single(await host.EntriesAsync(1));
        Assert.Equal("Records:" + other, entry.ChainId);
        Assert.Equal("tasselli.audit-capture", entry.EntityType);
        Assert.Equal("audit.cross", entry.Authority);
    }

    [Fact]
    public async Task AnOffSwitchWhoseHashCannotBeComputedIsIgnored()
    {
        await using PartitionHost host = await PartitionHost.CreateAsync(
            false,
            policy: true
        );
        string acme = AuditPartitions.Company(1, "acme");
        await SwitchAsync(host, acme, "batch", false);
        string chainId = "Records:" + acme;
        await using (AuditTestContext db = host.CreateUnwatched(1))
        {
            Assert.Single(
                (
                    await ChainAuditCapturePolicy.UsableAsync(
                        db,
                        chainId,
                        long.MaxValue,
                        false,
                        default
                    )
                ).Usable
            );
        }
        string connection;
        await using (AuditTestContext db = host.CreateUnwatched(1))
        {
            connection = db.Database.GetConnectionString()!;
        }
        // A text the canonical writer refuses: the hash throws on read.
        await using var corrupt = new AuditTestContext(
            new DbContextOptionsBuilder<AuditTestContext>()
                .UseSqlite(connection)
                .AddInterceptors(new UnhashableSwitches())
                .Options
        );
        (
            List<(string Pattern, bool Enabled, AuditEntryRecord Row)> usable,
            int ignored
        ) = await ChainAuditCapturePolicy.UsableAsync(
            corrupt,
            chainId,
            long.MaxValue,
            false,
            default
        );
        Assert.Empty(usable);
        Assert.Equal(1, ignored);
    }

    [Fact]
    public async Task AReadThatACommittedSwitchOvertookIsNotCached()
    {
        await using PartitionHost host = await PartitionHost.CreateAsync(
            false,
            policy: true
        );
        string acme = AuditPartitions.Company(1, "acme");
        var cache = new AuditCaptureCache();
        long generation = cache.Generation(acme);
        await using (AuditTestContext db = host.Create(1))
        {
            cache.Track(db, acme);
        }
        var switches = new Dictionary<string, bool>(StringComparer.Ordinal)
        {
            ["batch"] = true,
        };
        cache.Store(acme, generation, switches, long.MaxValue);
        Assert.Null(cache.Find(acme, 0));
        cache.Store(acme, cache.Generation(acme), switches, long.MaxValue);
        Assert.Same(switches, cache.Find(acme, 0));
    }

    [Fact]
    public async Task ASynchronousCommitClearsTheCacheAndForgetsThePendingSwitch()
    {
        await using PartitionHost host = await PartitionHost.CreateAsync(
            false,
            policy: true
        );
        string acme = AuditPartitions.Company(1, "acme");
        IAuditCapturePolicy policy =
            host.Services.GetRequiredService<IAuditCapturePolicy>();
        AuditCaptureCache cache =
            host.Services.GetRequiredService<AuditCaptureCache>();
        await using AuditTestContext db = host.Create(1);
        using (host.Scope.RunAs(AuditFixture.Staff with { ContextKey = null }))
        using (host.Scope.Begin(authority: "company.settings"))
        {
#pragma warning disable CA1849 // the synchronous commit is the path under test
            await using IDbContextTransaction transaction =
                db.Database.BeginTransaction();
            await host
                .Services.GetRequiredService<IAuditCaptureSwitch>()
                .RecordAsync(db, acme, "batch", false, Switched, default);
            db.SaveChanges();
            // Read before the commit: the old state is cached again.
            Assert.True(await policy.IsEnabledAsync(acme, "batch", default));
            Assert.True(cache.HasPending(db, acme));
            transaction.Commit();
#pragma warning restore CA1849
        }
        Assert.False(cache.HasPending(db, acme));
        Assert.False(await policy.IsEnabledAsync(acme, "batch", default));
    }

    [Fact]
    public async Task ASynchronousRollbackForgetsThePendingSwitch()
    {
        await using PartitionHost host = await PartitionHost.CreateAsync(
            false,
            policy: true
        );
        string acme = AuditPartitions.Company(1, "acme");
        IAuditCapturePolicy policy =
            host.Services.GetRequiredService<IAuditCapturePolicy>();
        AuditCaptureCache cache =
            host.Services.GetRequiredService<AuditCaptureCache>();
        await using AuditTestContext db = host.Create(1);
        using (host.Scope.RunAs(AuditFixture.Staff with { ContextKey = null }))
        using (host.Scope.Begin(authority: "company.settings"))
        {
#pragma warning disable CA1849 // the synchronous rollback is the path under test
            await using IDbContextTransaction transaction =
                db.Database.BeginTransaction();
            await host
                .Services.GetRequiredService<IAuditCaptureSwitch>()
                .RecordAsync(db, acme, "batch", false, Switched, default);
            db.SaveChanges();
            Assert.True(cache.HasPending(db, acme));
            transaction.Rollback();
#pragma warning restore CA1849
        }
        Assert.False(cache.HasPending(db, acme));
        Assert.True(await policy.IsEnabledAsync(acme, "batch", default));
    }

    [Fact]
    public async Task ATransactionEndWithoutAContextIsIgnored()
    {
        var cache = new AuditCaptureCache();
        var data = new TransactionEndEventData(
            null!,
            null!,
            null!,
            null,
            Guid.Empty,
            Guid.Empty,
            false,
            DateTimeOffset.UnixEpoch,
            TimeSpan.Zero
        );
#pragma warning disable CA1849 // the synchronous handlers are under test too
        cache.TransactionCommitted(null!, data);
        cache.TransactionRolledBack(null!, data);
#pragma warning restore CA1849
        await cache.TransactionCommittedAsync(null!, data);
        await cache.TransactionRolledBackAsync(null!, data);
        Assert.Equal(0, cache.Generation(AuditPartitions.Company(1, "acme")));
    }

    [Fact]
    public async Task TheChainCapturePolicyRefusesToStartWithoutARouter()
    {
        HostApplicationBuilder builder = Host.CreateEmptyApplicationBuilder(
            new HostApplicationBuilderSettings()
        );
        builder.Services.AddTasselliAuditTrail<AuditTestContext>();
        builder.Services.AddTasselliChainCapturePolicy();
        using IHost host = builder.Build();
        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                host.StartAsync()
            );
        Assert.StartsWith(
            "No ITenantDatabaseRouter is registered",
            error.Message,
            StringComparison.Ordinal
        );
    }

    private static AuditEntryDraft Draft(string key) =>
        new(AuditAction.Annotated, "document", key)
        {
            TargetEntryId = Guid.NewGuid(),
            Reason = new AuditReason("note"),
        };

    private static async Task GuardAsync(PartitionHost host)
    {
        string own = AuditPartitions.Company(1, "acme");
        string foreign = AuditPartitions.Company(2, "acme");
        using (host.Scope.RunAs(AuditFixture.Staff with { ContextKey = null }))
        {
            Assert.Equal(
                AuditErrorCodes.InvalidPartition,
                await host.SaveBatchAsync(1, foreign)
            );
            Assert.Equal(
                AuditErrorCodes.InvalidPartition,
                await host.SaveBatchAsync(1, AuditPartitions.Company(7, "acme"))
            );
            host.UnknownContexts = true;
            Assert.Equal(
                AuditErrorCodes.InvalidPartition,
                await host.SaveBatchAsync(1, own)
            );
            host.UnknownContexts = false;
            await using (AuditTestContext db = host.Create(1))
            using (host.Scope.BeginPartition(foreign, "company-member"))
            {
                Assert.Equal(
                    AuditErrorCodes.InvalidPartition,
                    (
                        await Assert.ThrowsAsync<AuditException>(async () =>
                            await host.Trail.AppendAsync(
                                db,
                                Draft("[\"d-1\"]"),
                                default
                            )
                        )
                    ).Code
                );
                Assert.Equal(
                    AuditErrorCodes.InvalidPartition,
                    (
                        await Assert.ThrowsAsync<AuditException>(async () =>
                            await host
                                .Services.GetRequiredService<IAuditCaptureSwitch>()
                                .RecordAsync(
                                    db,
                                    foreign,
                                    "*",
                                    false,
                                    Switched,
                                    default
                                )
                        )
                    ).Code
                );
                Assert.Empty(db.ChangeTracker.Entries());
            }
            Assert.Equal(0, await host.CountAsync(1));
            Assert.Equal(0, await host.CountAsync(2));
            Assert.Null(await host.SaveBatchAsync(1, own));
            Assert.Null(await host.SaveBatchAsync(2, foreign));
        }
        Assert.Equal(
            ["Records:" + own],
            (await host.EntriesAsync(1)).Select(entry => entry.ChainId)
        );
        Assert.Equal(
            ["Records:" + foreign],
            (await host.EntriesAsync(2)).Select(entry => entry.ChainId)
        );
    }

    private static async Task CapturePolicyAsync(PartitionHost host)
    {
        long skipped = 0;
        // The counter belongs to the process and other tests run beside this one.
        var own = new AsyncLocal<bool> { Value = true };
        using var listener = new MeterListener();
        listener.InstrumentPublished = (instrument, meter) =>
        {
            if (instrument.Name == "tasselli.audit.capture_skipped")
            {
                meter.EnableMeasurementEvents(instrument);
            }
        };
        listener.SetMeasurementEventCallback<long>(
            (_, value, _, _) =>
            {
                if (own.Value)
                {
                    Interlocked.Add(ref skipped, value);
                }
            }
        );
        listener.Start();
        string acme = AuditPartitions.Company(1, "acme");
        string other = AuditPartitions.Company(1, "other");
        await SwitchAsync(host, acme, "batch", false);

        // A disabled entry resolves no actor: the save has none and succeeds.
        Assert.Null(await host.SaveBatchAsync(1, acme));
        await using (AuditTestContext db = host.Create(1))
        using (host.Scope.BeginPartition(acme, "company-member"))
        {
            await host.Trail.AppendAsync(
                db,
                new AuditEntryDraft(AuditAction.Modified, "batch", "[\"b-1\"]"),
                default
            );
            Assert.Empty(db.ChangeTracker.Entries());
        }
        Assert.Equal(2, Interlocked.Read(ref skipped));
        using (host.Scope.RunAs(AuditFixture.Staff with { ContextKey = null }))
        {
            Assert.Null(await host.SaveBatchAsync(1, other));
        }
        // The next switch would share this save's time; ties order by Id,
        // which SQL Server sorts differently from PostgreSQL and SQLite.
        host.Clock.Advance(TimeSpan.FromSeconds(1));
        await SwitchAsync(host, acme, "batch", true);
        using (host.Scope.RunAs(AuditFixture.Staff with { ContextKey = null }))
        {
            Assert.Null(await host.SaveBatchAsync(1, acme));
        }
        Assert.Equal(2, Interlocked.Read(ref skipped));
        await using (AuditTestContext db = host.Create(1))
        {
            Assert.Equal(3, await db.Set<AuditBatch>().CountAsync());
        }
        List<AuditEntryRecord> entries = await host.EntriesAsync(1);
        Assert.Equal(
            [
                (
                    "Records:" + acme,
                    "tasselli.audit-capture",
                    AuditAction.Created
                ),
                ("Records:" + other, "batch", AuditAction.Created),
                (
                    "Records:" + acme,
                    "tasselli.audit-capture",
                    AuditAction.Modified
                ),
                ("Records:" + acme, "batch", AuditAction.Created),
            ],
            entries.Select(entry =>
                (entry.ChainId, entry.EntityType, entry.Action)
            )
        );
        Assert.Equal("[\"batch\"]", entries[0].EntityKey);
        Assert.Equal("capture.switched", entries[0].ReasonCode);
        JsonElement field = AuditCaptureTests.Fields(entries[2])["enabled"];
        Assert.False(field.GetProperty("old").GetBoolean());
        Assert.True(field.GetProperty("new").GetBoolean());
        Assert.False(
            AuditCaptureTests
                .Fields(entries[0])["enabled"]
                .TryGetProperty("old", out JsonElement none)
                && none.ValueKind != JsonValueKind.Null
        );
    }

    // Writes before the switch are skipped, writes after it in the same
    // transaction are captured, and reads inside the transaction are not
    // cached: the chain matches what the switch says.
    private static async Task SameTransactionAsync(PartitionHost host)
    {
        string acme = AuditPartitions.Company(1, "acme");
        await SwitchAsync(host, acme, "batch", false);
        using (host.Scope.RunAs(AuditFixture.Staff with { ContextKey = null }))
        using (host.Scope.BeginPartition(acme, "company-member"))
        {
            await using AuditTestContext db = host.Create(1);
            await using IDbContextTransaction transaction =
                await db.Database.BeginTransactionAsync();
            db.Add(new AuditBatch { Name = "before-1" });
            await db.SaveChangesAsync();
            host.Clock.Advance(TimeSpan.FromSeconds(31));
            db.Add(new AuditBatch { Name = "before-2" });
            await db.SaveChangesAsync();
            await host
                .Services.GetRequiredService<IAuditCaptureSwitch>()
                .RecordAsync(db, acme, "batch", true, Switched, default);
            db.Add(new AuditBatch { Name = "with-switch" });
            await db.SaveChangesAsync();
            db.Add(new AuditBatch { Name = "after" });
            await db.SaveChangesAsync();
            await transaction.CommitAsync();
        }
        using (host.Scope.RunAs(AuditFixture.Staff with { ContextKey = null }))
        {
            Assert.Null(await host.SaveBatchAsync(1, acme));
        }
        // The switch and the batch saved with it share a timestamp.
        Assert.Equal(
            [
                "batch:Created",
                "batch:Created",
                "batch:Created",
                "tasselli.audit-capture:Created",
                "tasselli.audit-capture:Modified",
            ],
            (await host.EntriesAsync(1))
                .Select(entry => entry.EntityType + ":" + entry.Action)
                .Order(StringComparer.Ordinal)
        );
        await using AuditTestContext check = host.CreateUnwatched(1);
        Assert.Equal(5, await check.Set<AuditBatch>().CountAsync());
    }

    private static async Task NodeSwitchAsync(
        PartitionHost host,
        ServiceProvider node,
        string partition,
        string pattern,
        bool enabled
    )
    {
        using (host.Scope.RunAs(AuditFixture.Staff with { ContextKey = null }))
        using (host.Scope.Begin(authority: "company.settings"))
        {
            await using AuditTestContext db = host.CreateOn(node, 1);
            await node.GetRequiredService<IAuditCaptureSwitch>()
                .RecordAsync(
                    db,
                    partition,
                    pattern,
                    enabled,
                    Switched,
                    default
                );
            await db.SaveChangesAsync();
        }
    }

    // A switch row written straight into the table, as someone with write
    // access to it could.
    private static async Task ForgeAsync(
        PartitionHost host,
        string partition,
        string pattern,
        string payload,
        TimeSpan offset,
        bool bookkeeping,
        int version = 1,
        TimeSpan? sealedEarlier = null
    )
    {
        var row = new AuditEntryRecord
        {
            Id = Guid.CreateVersion7(),
            ChainId = "Records:" + partition,
            RecordedUtcTicks = host.Clock.GetUtcNow().Add(offset).UtcTicks,
            Stream = AuditStream.Records,
            Action = AuditAction.Modified,
            EntityType = "tasselli.audit-capture",
            EntityKey = JsonSerializer.Serialize(new[] { pattern }),
            PerformedByKey = "forger",
            ActorKind = AuditActorKind.User,
            TransactionId = Guid.NewGuid(),
            PayloadVersion = version,
            Payload = payload,
        };
        try
        {
            row.ContentHash = row.ToContent().ComputeHash();
        }
        catch (ArgumentException)
        {
            row.ContentHash = new string('0', 64);
        }
        await using AuditTestContext db = host.CreateUnwatched(1);
        db.Add(row);
        if (sealedEarlier is { } earlier)
        {
            db.Add(
                new AuditSealRecord
                {
                    EntryId = row.Id,
                    ChainId = row.ChainId,
                    Sequence = 1,
                    PreviousHash = new string('0', 64),
                    ContentHash = row.ContentHash,
                    ChainHash = new string('0', 64),
                    Status = AuditSealStatus.Sealed,
                    SealedUtcTicks = row.RecordedUtcTicks - earlier.Ticks,
                }
            );
        }
        if (bookkeeping)
        {
            db.Add(
                new AuditPendingRecord
                {
                    EntryId = row.Id,
                    ChainId = row.ChainId,
                    RecordedUtcTicks = row.RecordedUtcTicks,
                }
            );
        }
        await db.SaveChangesAsync();
    }

    private static async Task SwitchAsync(
        PartitionHost host,
        string partition,
        string pattern,
        bool enabled
    )
    {
        using (host.Scope.RunAs(AuditFixture.Staff with { ContextKey = null }))
        using (host.Scope.Begin(authority: "company.settings"))
        {
            await using AuditTestContext db = host.Create(1);
            await host
                .Services.GetRequiredService<IAuditCaptureSwitch>()
                .RecordAsync(
                    db,
                    partition,
                    pattern,
                    enabled,
                    Switched,
                    default
                );
            await db.SaveChangesAsync();
            host.Clock.Advance(TimeSpan.FromSeconds(1));
        }
    }

    // Gives every switch row a text the canonical writer refuses.
    private sealed class UnhashableSwitches : IMaterializationInterceptor
    {
        public object InitializedInstance(
            MaterializationInterceptionData materializationData,
            object entity
        )
        {
            if (
                entity is AuditEntryRecord row
                && row.EntityType == "tasselli.audit-capture"
            )
            {
                row.ReasonText = "x\uD800";
            }
            return entity;
        }
    }

    // Two tenant databases (1 and 2) behind a router that answers a context's
    // index from its connection string; or the built-in single router.
    private sealed class PartitionHost
        : ITenantDatabaseRouter,
            IDbContextFactory<AuditTestContext>,
            IAsyncDisposable
    {
        private readonly Dictionary<
            short,
            DbContextOptions<AuditTestContext>
        > _watched = [];
        private readonly Dictionary<
            short,
            DbContextOptions<AuditTestContext>
        > _unwatched = [];
        private readonly Dictionary<short, string> _connections = [];
        private readonly List<string> _files = [];
        private readonly bool _postgres;

        public TestClock Clock { get; } = new(AuditFixture.Start);

        public ServiceProvider Services { get; }

        public bool UnknownContexts { get; set; }

        public IAuditScope Scope => Services.GetRequiredService<IAuditScope>();

        public IAuditTrail Trail => Services.GetRequiredService<IAuditTrail>();

        public TenantDatabase AccountDatabase => new(1);

        private PartitionHost(bool postgres, bool single, bool policy)
        {
            _postgres = postgres;
            var services = new ServiceCollection();
            services.AddLogging();
            services.AddSingleton<TimeProvider>(Clock);
            services.AddSingleton<ISecretProtector>(
                new DataProtectionSecretProtector(
                    new EphemeralDataProtectionProvider()
                )
            );
            if (single)
            {
                services.AddSingleton<IDbContextFactory<AuditTestContext>>(
                    this
                );
                services.AddTasselliSingleTenantDatabase<AuditTestContext>();
            }
            else
            {
                services.AddSingleton<ITenantDatabaseRouter>(this);
            }
            services.AddTasselliAuditTrail<AuditTestContext>();
            if (policy)
            {
                services.AddTasselliChainCapturePolicy();
            }
            Services = services.BuildServiceProvider(validateScopes: true);
            foreach (short index in single ? new short[] { 0 } : [1, 2])
            {
                string connection;
                var watched = new DbContextOptionsBuilder<AuditTestContext>();
                var unwatched = new DbContextOptionsBuilder<AuditTestContext>();
                if (postgres)
                {
                    connection = TestServer.Use(watched, "auditscope");
                    TestServer.UseConnection(unwatched, connection);
                }
                else
                {
                    string path = Path.Combine(
                        Path.GetTempPath(),
                        "tasselli-audit-scope-"
                            + Guid.NewGuid().ToString("N")
                            + ".db"
                    );
                    _files.Add(path);
                    connection =
                        "Data Source="
                        + path
                        + ";Pooling=False;Default Timeout=30";
                    watched.UseSqlite(connection);
                    unwatched.UseSqlite(connection);
                }
                _connections[index] = connection;
                _watched[index] = watched
                    .UseTasselliAuditTrail(Services)
                    .Options;
                _unwatched[index] = unwatched.Options;
            }
        }

        public static async Task<PartitionHost> CreateAsync(
            bool postgres,
            bool single = false,
            bool policy = false
        )
        {
            var host = new PartitionHost(postgres, single, policy);
            foreach (short index in host._watched.Keys)
            {
                await using AuditTestContext context = host.CreateUnwatched(
                    index
                );
                await context.Database.EnsureCreatedAsync();
            }
            return host;
        }

        public AuditTestContext Create(short index) => new(_watched[index]);

        public AuditTestContext CreateUnwatched(short index) =>
            new(_unwatched[index]);

        public AuditTestContext CreateDbContext() => Create(0);

        /// <summary>Another node over the same databases, with its own capture cache.</summary>
        public ServiceProvider NewNode()
        {
            var services = new ServiceCollection();
            services.AddLogging();
            services.AddSingleton<TimeProvider>(Clock);
            services.AddSingleton<ITenantDatabaseRouter>(this);
            services.AddTasselliAuditTrail<AuditTestContext>();
            return services.BuildServiceProvider();
        }

        public AuditTestContext CreateOn(ServiceProvider node, short index)
        {
            var options = new DbContextOptionsBuilder<AuditTestContext>();
            if (_postgres)
            {
                TestServer.UseConnection(options, _connections[index]);
            }
            else
            {
                options.UseSqlite(_connections[index]);
            }
            return new AuditTestContext(
                options.UseTasselliAuditTrail(node).Options
            );
        }

        /// <summary>Saves a batch on database index, under BeginPartition when partition is set; the refusal code or null.</summary>
        public async Task<string?> SaveBatchAsync(
            short index,
            string? partition
        )
        {
            using IDisposable? scope = partition is null
                ? null
                : Scope.BeginPartition(partition, "company-member");
            await using AuditTestContext db = Create(index);
            db.Add(new AuditBatch { Name = "B" });
            try
            {
                await db.SaveChangesAsync();
                return null;
            }
            catch (AuditException error)
            {
                return error.Code;
            }
        }

        public async Task<int> CountAsync(short index)
        {
            await using AuditTestContext db = CreateUnwatched(index);
            return await db.Set<AuditBatch>().CountAsync()
                + await db.Set<AuditEntryRecord>().CountAsync()
                + await db.Set<AuditPendingRecord>().CountAsync();
        }

        public async Task<List<AuditEntryRecord>> EntriesAsync(short index)
        {
            await using AuditTestContext db = CreateUnwatched(index);
            return await db.Set<AuditEntryRecord>()
                .OrderBy(row => row.RecordedUtcTicks)
                .ThenBy(row => row.Id)
                .ToListAsync();
        }

        public ValueTask<TenantDatabase?> ForScopeAsync(
            string scope,
            CancellationToken cancellationToken
        ) => ValueTask.FromResult<TenantDatabase?>(null);

        public ValueTask<TenantDatabase?> ForIndexAsync(
            short index,
            CancellationToken cancellationToken
        ) =>
            ValueTask.FromResult(
                _watched.ContainsKey(index) ? new TenantDatabase(index) : null
            );

        public async IAsyncEnumerable<TenantDatabase> AllAsync(
            [EnumeratorCancellation] CancellationToken cancellationToken
        )
        {
            await Task.CompletedTask;
            foreach (short index in _watched.Keys)
            {
                yield return new TenantDatabase(index);
            }
        }

        public ValueTask<short?> IndexOfAsync(
            DbContext context,
            CancellationToken cancellationToken
        )
        {
            // The database itself, not the connection string: SQL Server
            // drops the password from it once the connection has opened.
            string? identity = Identity(context);
            short? index = UnknownContexts
                ? null
                : _watched
                    .Keys.Where(item =>
                    {
                        using AuditTestContext known = CreateUnwatched(item);
                        return Identity(known) == identity;
                    })
                    .Select(item => (short?)item)
                    .FirstOrDefault();
            return ValueTask.FromResult(index);
        }

#pragma warning disable CA2000 // the caller owns the opened context
        public ValueTask<DbContext> OpenAsync(
            TenantDatabase database,
            TenantDatabaseAccess access,
            CancellationToken cancellationToken
        ) => ValueTask.FromResult<DbContext>(CreateUnwatched(database.Index));
#pragma warning restore CA2000

        public async ValueTask DisposeAsync()
        {
            if (_postgres)
            {
                foreach (short index in _watched.Keys)
                {
                    await using AuditTestContext db = CreateUnwatched(index);
                    await db.Database.EnsureDeletedAsync();
                }
            }
            await Services.DisposeAsync();
            foreach (string file in _files.Where(File.Exists))
            {
                File.Delete(file);
            }
        }

        // SQLite reports the resolved file path once open, so it is placed by
        // its connection string; the servers by their database name.
        private static string? Identity(DbContext context) =>
            context.Database.IsSqlite()
                ? context.Database.GetConnectionString()
                : context.Database.GetDbConnection().Database;
    }
}
