using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Tasselli.Application.Auditing;
using Tasselli.Application.Scoping;
using Tasselli.Auditing;
using Tasselli.Auditing.EntityFrameworkCore;
using Tasselli.Tenancy.Rows;

namespace Tasselli.Integrations.Tests;

// RFC 0017, Rows, with one database for all tenants: next to the audit trail
// and to the interceptors of the host, and in a host without them.
public sealed class TenantRowsHostTests
{
    private static readonly AuditActor Staff = new(
        "staff-1",
        AuditActorKind.User
    );

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task The_audit_trail_records_the_tenant_that_a_new_row_did_not_name(
        bool synchronous
    )
    {
        await using LedgerHost host = await LedgerHost.StartAsync();
        await host.InAsync(RowsFixture.A, async context =>
        {
            // The database makes the key of an order, so the audit trail
            // records it after the insert, in a second save of the same
            // transaction.
            await using IDbContextTransaction transaction =
                await context.Database.BeginTransactionAsync();
            var order = new Order
            {
                Number = "1",
                Lines = { new OrderLine { Text = "first" } },
            };
            context.Add(order);
            await SaveAsync(context, synchronous);
            Assert.Equal(2, (await EntriesAsync(context)).Length);

            // The tracker does not know this line yet. It has a key before
            // the insert, so the audit trail records it before the check.
            order.Lines.Add(new OrderLine { Text = "second" });
            await SaveAsync(context, synchronous);
            Assert.Equal(3, (await EntriesAsync(context)).Length);

            // A refused save leaves no entry behind for the next one.
            var foreign = new Order
            {
                TenantId = RowsFixture.B,
                Number = "foreign",
            };
            context.Add(foreign);
            order.Number = "2";
            await Assert.ThrowsAsync<TenantRowException>(() =>
                SaveAsync(context, synchronous)
            );
            context.Entry(foreign).State = EntityState.Detached;
            await SaveAsync(context, synchronous);
            await transaction.CommitAsync();
            AuditEntryRecord[] entries = await EntriesAsync(context);
            Assert.Equal(4, entries.Length);
            Assert.All(
                entries.Where(entry => entry.Action == AuditAction.Created),
                entry =>
                    Assert.Contains(
                        RowsFixture.A,
                        entry.Payload,
                        StringComparison.Ordinal
                    )
            );
            Assert.DoesNotContain(entries, entry =>
                entry.Payload.Contains("foreign", StringComparison.Ordinal)
            );
        });

        await host.InAsync(null, async context =>
        {
            await using IDbContextTransaction transaction =
                await context.Database.BeginTransactionAsync();
            context.Add(new Order { Number = "nobody" });
            await Assert.ThrowsAsync<TenantRequiredException>(() =>
                SaveAsync(context, synchronous)
            );
        });
        await host.InAsync(null, async context =>
            Assert.Equal(4, (await EntriesAsync(context)).Length)
        );
    }

    // The audit trail reads the stored values of a row that this context did
    // not load, by its key and without the filter.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_row_loaded_elsewhere_is_audited_for_its_own_tenant_only(
        bool synchronous
    )
    {
        await using LedgerHost host = await LedgerHost.StartAsync();
        foreach (
            (string tenantId, string number) in ((string, string)[])
                [(RowsFixture.A, "A before"), (RowsFixture.B, "B before")]
        )
        {
            await host.InAsync(tenantId, async context =>
            {
                await using IDbContextTransaction transaction =
                    await context.Database.BeginTransactionAsync();
                context.Add(new Order { Number = number });
                await SaveAsync(context, synchronous);
                await transaction.CommitAsync();
            });
        }

        await host.InAsync(RowsFixture.A, async context =>
        {
            Order mine = await context
                .Set<Order>()
                .AsNoTracking()
                .SingleAsync();
            mine.Number = "A after";
            context.Update(mine);
            await SaveAsync(context, synchronous);
        });
        await host.InAsync(RowsFixture.A, async context =>
        {
            Order theirs = await context
                .Set<Order>()
                .IgnoreQueryFilters([TenantRows.FilterName])
                .AsNoTracking()
                .SingleAsync(order => order.TenantId == RowsFixture.B);
            theirs.TenantId = RowsFixture.A;
            theirs.Number = "stolen";
            context.Update(theirs);
            await Assert.ThrowsAsync<DbUpdateConcurrencyException>(() =>
                SaveAsync(context, synchronous)
            );
            context.Entry(theirs).State = EntityState.Detached;
            (await context.Set<Order>().SingleAsync()).Number = "A at last";
            await SaveAsync(context, synchronous);
        });

        await host.InAsync(null, async context =>
        {
            Assert.Equal(
                ["A at last", "B before"],
                await context
                    .Set<Order>()
                    .IgnoreQueryFilters([TenantRows.FilterName])
                    .OrderBy(order => order.Number)
                    .Select(order => order.Number)
                    .ToListAsync()
            );
            AuditEntryRecord[] entries = await EntriesAsync(context);
            Assert.Equal(4, entries.Length);
            Assert.Contains(entries, entry =>
                entry.Payload.Contains("A before", StringComparison.Ordinal)
                && entry.Payload.Contains("A after", StringComparison.Ordinal)
            );
            Assert.DoesNotContain(entries, entry =>
                entry.Payload.Contains("stolen", StringComparison.Ordinal)
            );
        });
    }

    // The audit tables belong to no tenant: the list needs none and reads the
    // same inside one.
    [Fact]
    public async Task The_list_of_the_audit_chains_needs_no_tenant()
    {
        await using LedgerHost host = await LedgerHost.StartAsync();
        AuditChainView[] inside = [];
        foreach (string tenantId in new[] { RowsFixture.A, RowsFixture.B })
        {
            await host.InAsync(tenantId, async context =>
            {
                await using IDbContextTransaction transaction =
                    await context.Database.BeginTransactionAsync();
                context.Add(new Order { Number = tenantId });
                await context.SaveChangesAsync();
                await transaction.CommitAsync();
                inside = await ListAsync(host);
            });
        }

        AuditChainView chain = Assert.Single(await ListAsync(host));

        Assert.Equal(2, chain.Waiting);
        Assert.Equal(chain, Assert.Single(inside));

        static async Task<AuditChainView[]> ListAsync(LedgerHost host) =>
            [
                .. (
                    await host.Chains.ListAsync(
                        new AuditChainQuery(AuditStream.Records),
                        CancellationToken.None
                    )
                )!.Items,
            ];
    }

    // The audit trail reads the old values of a row that it did not see being
    // loaded, and needs a token that shows a change after that read. The
    // tenant column is a token that never changes.
    [Fact]
    public async Task The_tenant_column_is_not_the_version_of_an_audited_row()
    {
        await using ServiceProvider services = new ServiceCollection()
            .AddLogging()
            .AddDbContext<UnversionedDb>(options =>
                options.UseSqlite("Data Source=:memory:")
            )
            .AddTasselliAuditTrail<UnversionedDb>()
            .AddTasselliTenantRows<UnversionedDb>()
            .BuildServiceProvider();
        await using AsyncServiceScope scope = services.CreateAsyncScope();
        UnversionedDb context =
            scope.ServiceProvider.GetRequiredService<UnversionedDb>();
        context.Add(new Unversioned());

        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                context.SaveChangesAsync()
            );

        Assert.Contains(
            "needs a concurrency token besides its tenant column",
            error.Message,
            StringComparison.Ordinal
        );
    }

    // The read of the old values has no tenant filter: the tenant column is
    // what keeps the row of another tenant and its values out.
    [Fact]
    public async Task A_record_without_a_version_stays_with_its_tenant()
    {
        using var file = new DatabaseFile();
        await using ServiceProvider services = new ServiceCollection()
            .AddLogging()
            .AddDbContextFactory<AcceptedDb>(options =>
                options.UseSqlite(file.Connection)
            )
            .AddTasselliAuditTrail<AcceptedDb>()
            .AddTasselliTenantRows<AcceptedDb>()
            .BuildServiceProvider();
        IDbContextFactory<AcceptedDb> databases = services.GetRequiredService<
            IDbContextFactory<AcceptedDb>
        >();
        ITenantScope tenants = services.GetRequiredService<ITenantScope>();
        using IDisposable actor = services
            .GetRequiredService<IAuditScope>()
            .RunAs(Staff);
        await using (AcceptedDb context = databases.CreateDbContext())
        {
            await context.Database.EnsureCreatedAsync();
        }
        await InAsync(RowsFixture.A, context =>
            context.Add(new Accepted { Id = 1, Name = "A-1" })
        );
        await InAsync(RowsFixture.B, context =>
            context.Add(new Accepted { Id = 2, Name = "B-1" })
        );

        await InAsync(RowsFixture.A, context => context.Update(
                new Accepted
                {
                    Id = 1,
                    TenantId = RowsFixture.A,
                    Name = "A-2",
                }
            ));
        foreach (
            Action<AcceptedDb> stolen in (Action<AcceptedDb>[])
                [
                    context => context.Update(Claimed()),
                    context => context.Remove(Claimed()),
                ]
        )
        {
            await Assert.ThrowsAsync<DbUpdateConcurrencyException>(() =>
                InAsync(RowsFixture.A, stolen)
            );
        }

        await using AcceptedDb read = databases.CreateDbContext();
        AuditEntryRecord[] entries = await read.Set<AuditEntryRecord>()
            .AsNoTracking()
            .ToArrayAsync();
        Assert.Equal(
            2,
            entries.Count(entry => entry.Action == AuditAction.Created)
        );
        AuditEntryRecord changed = Assert.Single(entries, entry =>
            entry.Action != AuditAction.Created
        );
        Assert.Contains("A-1", changed.Payload, StringComparison.Ordinal);
        Assert.Equal(
            ["A-2", "B-1"],
            await read.Set<Accepted>()
                .IgnoreQueryFilters([TenantRows.FilterName])
                .OrderBy(row => row.Id)
                .Select(row => row.Name)
                .ToArrayAsync()
        );

        // The row of tenant B under the name of tenant A.
        static Accepted Claimed() =>
            new()
            {
                Id = 2,
                TenantId = RowsFixture.A,
                Name = "stolen",
            };

        Task InAsync(string tenantId, Action<AcceptedDb> change) =>
            tenants.RunAsync(
                tenantId,
                async token =>
                {
                    await using AcceptedDb context =
                        await databases.CreateDbContextAsync(token);
                    change(context);
                    await context.SaveChangesAsync(token);
                },
                CancellationToken.None
            );
    }

    [Fact]
    public void The_audit_trail_runs_between_the_two_interceptors()
    {
        using ServiceProvider services = new ServiceCollection()
            .AddLogging()
            .AddTasselliAuditTrail<LedgerDb>()
            .BuildServiceProvider();
        IInterceptor audit =
            services.GetRequiredService<TasselliAuditSaveChangesInterceptor>();
        IInterceptor stamp = TenantRowStamp.Instance;
        IInterceptor check = TenantRowCheck.Instance;
        static void Check(params IInterceptor[] interceptors)
        {
            using var context = new LedgerDb(
                new DbContextOptionsBuilder<LedgerDb>()
                    .UseSqlite("Data Source=:memory:")
                    .AddInterceptors(interceptors)
                    .Options
            );
            TenantRowsRules.CheckInterceptors(context);
        }

        Check(stamp, check);
        Check(stamp, audit, check);
        foreach (
            IInterceptor[] wrong in (IInterceptor[][])
                [
                    [audit, stamp, check],
                    [stamp, check, audit],
                    [check, audit, stamp],
                    [stamp, audit],
                    [audit, check],
                    [check],
                    [audit],
                    [],
                ]
        )
        {
            Assert.Throws<InvalidOperationException>(() => Check(wrong));
        }
    }

    [Fact]
    public async Task What_an_interceptor_of_the_host_changes_is_checked_too()
    {
        Action<RowsDb>? change = null;
        await using RowsFixture fixture = await RowsFixture.CreateAsync(
            others: services =>
                services.ConfigureDbContext<RowsDb>(options =>
                    options.AddInterceptors(
                        new Changing(context => change?.Invoke(context))
                    )
                )
        );
        foreach (bool synchronous in (bool[])[true, false])
        {
            await fixture.InAsync(RowsFixture.A, async context =>
            {
                Invoice invoice = await context.Set<Invoice>().SingleAsync();
                change = db => db.Add(new Tag { Name = "added between" });
                await SaveAsync(context, synchronous);
                change = _ =>
                    invoice.Lines.Add(
                        new InvoiceLine { Text = "found between" }
                    );
                await SaveAsync(context, synchronous);
                change = null;
            });
            string before = await fixture.SnapshotAsync();
            foreach (
                Action<RowsDb> refused in (Action<RowsDb>[])
                    [
                        db => db.Add(new Tag { TenantId = RowsFixture.B }),
                        db =>
                            db
                                .ChangeTracker.Entries<Invoice>()
                                .Single(entry =>
                                    entry.Entity.TenantId == RowsFixture.A
                                )
                                .Entity.TenantId = RowsFixture.B,
                        db =>
                            db
                                .ChangeTracker.Entries<Invoice>()
                                .Single(entry =>
                                    entry.Entity.TenantId == RowsFixture.B
                                )
                                .Entity.Number = "stolen",
                    ]
            )
            {
                await fixture.InAsync(RowsFixture.A, async context =>
                {
                    await context
                        .Set<Invoice>()
                        .IgnoreQueryFilters([TenantRows.FilterName])
                        .LoadAsync();
                    change = refused;
                    await Assert.ThrowsAsync<TenantRowException>(() =>
                        SaveAsync(context, synchronous)
                    );
                    change = null;
                });
            }
            Assert.Equal(before, await fixture.SnapshotAsync());
        }

        Assert.Equal(
            2,
            (await fixture.StoredAsync<Tag>()).Count(tag =>
                tag is { Name: "added between", TenantId: RowsFixture.A }
            )
        );
        Assert.Equal(
            2,
            (await fixture.StoredAsync<InvoiceLine>()).Count(line =>
                line is { Text: "found between", TenantId: RowsFixture.A }
            )
        );
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_save_detects_changes_once(bool synchronous)
    {
        await using RowsFixture fixture = await RowsFixture.CreateAsync();
        await fixture.InAsync(RowsFixture.A, async context =>
        {
            Tag tag = await context.Set<Tag>().SingleAsync();
            int detections = 0;
            context.ChangeTracker.DetectingAllChanges += (_, _) => detections++;
            tag.Name = "first";
            await SaveAsync(context, synchronous);
            Assert.Equal(1, detections);
            Assert.True(context.ChangeTracker.AutoDetectChangesEnabled);
            tag.Name = "second";
            await SaveAsync(context, synchronous);
            Assert.Equal(2, detections);
        });

        Assert.Contains(
            "second",
            (await fixture.StoredAsync<Tag>()).Select(tag => tag.Name)
        );
    }

    [Fact]
    public async Task A_host_that_detects_changes_itself_saves_what_it_detected()
    {
        await using RowsFixture fixture = await RowsFixture.CreateAsync();
        await fixture.InAsync(RowsFixture.A, async context =>
        {
            context.ChangeTracker.AutoDetectChangesEnabled = false;
            Tag tag = await context.Set<Tag>().SingleAsync();
            tag.Name = "changed";
            Assert.Equal(0, await context.SaveChangesAsync());

            context.ChangeTracker.DetectChanges();
            Assert.Equal(1, await context.SaveChangesAsync());

            context.Add(new Tag { TenantId = RowsFixture.B });
            await Assert.ThrowsAsync<TenantRowException>(() =>
                context.SaveChangesAsync()
            );
            Assert.False(context.ChangeTracker.AutoDetectChangesEnabled);
        });
    }

    [Fact]
    public async Task A_host_that_does_not_register_the_rows_sees_no_change()
    {
        HostApplicationBuilder builder = Host.CreateEmptyApplicationBuilder(
            new HostApplicationBuilderSettings()
        );
        using var file = new DatabaseFile();
        builder.Services.AddDbContext<UndeclaredDb>(options =>
            options.UseSqlite(file.Connection)
        );
        builder.Services.AddTasselliAuditTrail<UndeclaredDb>();
        using IHost host = builder.Build();
        await host.StartAsync();
        await using AsyncServiceScope scope = host.Services.CreateAsyncScope();
        UndeclaredDb context =
            scope.ServiceProvider.GetRequiredService<UndeclaredDb>();
        await context.Database.EnsureCreatedAsync();
        context.Add(new Undeclared { TenantId = RowsFixture.A });
        context.Add(new Undeclared());
        await context.SaveChangesAsync();
        context.ChangeTracker.Clear();

        Assert.Equal(
            ["", RowsFixture.A],
            (await context.Set<Undeclared>().ToListAsync())
                .Select(row => row.TenantId)
                .Order(StringComparer.Ordinal)
        );
        Assert.Null(host.Services.GetService<ITenantRows>());
        Assert.All(context.Model.GetEntityTypes(), type =>
        {
            Assert.Empty(type.GetDeclaredQueryFilters());
            Assert.DoesNotContain(type.GetAnnotations(), annotation =>
                annotation.Name.Contains("Tenant", StringComparison.Ordinal)
            );
        });
        Assert.DoesNotContain(
            context
                .GetService<IDbContextOptions>()
                .FindExtension<CoreOptionsExtension>()!
                .Interceptors!,
            interceptor =>
                interceptor.GetType().Assembly == typeof(TenantRows).Assembly
        );
        await host.StopAsync();
    }

    private static Task<AuditEntryRecord[]> EntriesAsync(LedgerDb context) =>
        context.Set<AuditEntryRecord>().AsNoTracking().ToArrayAsync();

    private static async Task SaveAsync(DbContext context, bool synchronous)
    {
        if (synchronous)
        {
#pragma warning disable CA1849 // The synchronous save is what is tested.
            context.SaveChanges();
#pragma warning restore CA1849
        }
        else
        {
            await context.SaveChangesAsync();
        }
    }

    private sealed class Changing(Action<RowsDb> change)
        : SaveChangesInterceptor
    {
        public override InterceptionResult<int> SavingChanges(
            DbContextEventData eventData,
            InterceptionResult<int> result
        )
        {
            change((RowsDb)eventData.Context!);
            return result;
        }

        public override ValueTask<InterceptionResult<int>> SavingChangesAsync(
            DbContextEventData eventData,
            InterceptionResult<int> result,
            CancellationToken cancellationToken = default
        )
        {
            change((RowsDb)eventData.Context!);
            return ValueTask.FromResult(result);
        }
    }

    private sealed class DatabaseFile : IDisposable
    {
        private readonly string _path = Path.Combine(
            Path.GetTempPath(),
            "tasselli-rows-" + Guid.NewGuid().ToString("N") + ".db"
        );

        public string Connection => "Data Source=" + _path + ";Pooling=False";

        public void Dispose() => File.Delete(_path);
    }

    // A host with audited rows of tenants.
    private sealed class LedgerHost : IAsyncDisposable
    {
        private readonly DatabaseFile _file = new();
        private readonly IHost _host;

        public IAuditChainReader Chains =>
            _host.Services.GetRequiredService<IAuditChainReader>();

        private LedgerHost()
        {
            HostApplicationBuilder builder = Host.CreateEmptyApplicationBuilder(
                new HostApplicationBuilderSettings()
            );
            builder.Services.AddDbContextFactory<LedgerDb>(options =>
                options.UseSqlite(_file.Connection)
            );
            builder
                .Services.AddTasselliAuditTrail<LedgerDb>()
                .AddTasselliAuditChainReader<LedgerDb>()
                .AddTasselliTenantRows<LedgerDb>();
            _host = builder.Build();
        }

        public static async Task<LedgerHost> StartAsync()
        {
            var host = new LedgerHost();
            await host._host.StartAsync();
            await host.InAsync(null, context =>
                context.Database.EnsureCreatedAsync()
            );
            return host;
        }

        public async Task InAsync(string? tenantId, Func<LedgerDb, Task> work)
        {
            async Task RunAsync(CancellationToken cancellationToken)
            {
                await using AsyncServiceScope scope =
                    _host.Services.CreateAsyncScope();
                using (
                    _host
                        .Services.GetRequiredService<IAuditScope>()
                        .RunAs(Staff)
                )
                {
                    await work(
                        scope.ServiceProvider.GetRequiredService<LedgerDb>()
                    );
                }
            }
            await (
                tenantId is null
                    ? RunAsync(CancellationToken.None)
                    : _host
                        .Services.GetRequiredService<ITenantScope>()
                        .RunAsync(tenantId, RunAsync, CancellationToken.None)
            );
        }

        public async ValueTask DisposeAsync()
        {
            await _host.StopAsync();
            _host.Dispose();
            _file.Dispose();
        }
    }

    [AuditedRecord]
    private sealed class Order
    {
        public int Id { get; set; }

        public string TenantId { get; set; } = "";

        public string Number { get; set; } = "";

        public Guid Version { get; set; } = Guid.NewGuid();

        public List<OrderLine> Lines { get; } = [];
    }

    [AuditedRecord]
    private sealed class OrderLine
    {
        public Guid Id { get; set; }

        public string TenantId { get; set; } = "";

        public int OrderId { get; set; }

        public string Text { get; set; } = "";

        public Guid Version { get; set; } = Guid.NewGuid();
    }

    private sealed class LedgerDb(DbContextOptions<LedgerDb> options)
        : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            modelBuilder.ApplyTasselliAuditTables();
            modelBuilder.Entity<Order>(order =>
            {
                order.HasMany(row => row.Lines).WithOne();
                order.IsTenantOwned(this, row => row.TenantId);
                order.Property(row => row.Version).IsConcurrencyToken();
                order.IsAuditedRecord(options => options.EntityType("order"));
            });
            modelBuilder.Entity<OrderLine>(line =>
            {
                line.IsTenantOwned(this, row => row.TenantId);
                line.Property(row => row.Version).IsConcurrencyToken();
                line.IsAuditedRecord(options => options.EntityType("line"));
            });
        }
    }

    [AuditedRecord]
    private sealed class Unversioned
    {
        public int Id { get; set; }

        public string TenantId { get; set; } = "";
    }

    private sealed class UnversionedDb(DbContextOptions<UnversionedDb> options)
        : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            modelBuilder.ApplyTasselliAuditTables();
            modelBuilder.Entity<Unversioned>(row =>
            {
                row.IsTenantOwned(this, entity => entity.TenantId);
                row.IsAuditedRecord(options => options.EntityType("row"));
            });
        }
    }

    [AuditedRecord]
    private sealed class Accepted
    {
        public int Id { get; set; }

        public string TenantId { get; set; } = "";

        public string Name { get; set; } = "";
    }

    private sealed class AcceptedDb(DbContextOptions<AcceptedDb> options)
        : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            modelBuilder.ApplyTasselliAuditTables();
            modelBuilder.Entity<Accepted>(row =>
            {
                row.Property(entity => entity.Id).ValueGeneratedNever();
                row.IsTenantOwned(this, entity => entity.TenantId);
                row.IsAuditedRecord(options =>
                    options
                        .EntityType("accepted")
                        .ReloadWithoutConcurrencyToken()
                );
            });
        }
    }

    private sealed class Undeclared
    {
        public int Id { get; set; }

        public string TenantId { get; set; } = "";
    }

    private sealed class UndeclaredDb(DbContextOptions<UndeclaredDb> options)
        : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            modelBuilder.ApplyTasselliAuditTables();
            modelBuilder.Entity<Undeclared>();
        }
    }
}
