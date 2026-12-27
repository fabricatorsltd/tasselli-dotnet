using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.ChangeTracking;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Tasselli.Application.Scoping;
using Tasselli.Infrastructure.Persistence;
using Tasselli.Tenancy.Rows;

namespace Tasselli.Integrations.Tests;

// RFC 0017, Rows, with one database for all tenants: saving.
public sealed class TenantRowsSaveTests
{
    // Changes that touch the rows of tenant B, with the exact rows loaded.
    private static readonly Dictionary<string, Func<RowsDb, Task>> Foreign =
        new()
        {
            ["a new row"] = context =>
            {
                context.Add(new Tag { TenantId = RowsFixture.B });
                return Task.CompletedTask;
            },
            ["a new row of a derived type"] = context =>
            {
                context.Add(new Letter { TenantId = RowsFixture.B });
                return Task.CompletedTask;
            },
            ["a changed row"] = async context =>
                (await TheirsAsync(context)).Number = "stolen",
            ["a deleted row"] = async context =>
                context.Remove(await TheirsAsync(context)),
            ["a row taken over"] = async context =>
                (await TheirsAsync(context)).TenantId = RowsFixture.A,
            ["a row that loses its tenant"] = async context =>
                (await TheirsAsync(context)).TenantId = null!,
            ["an owned type changed alone"] = async context =>
                (await TheirsAsync(context)).Address!.City = "stolen",
            ["an owned type replaced alone"] = async context =>
                (await TheirsAsync(context)).Address = new Address
                {
                    City = "stolen",
                },
            ["an owned type in json changed alone"] = async context =>
                (await TheirsAsync(context)).Terms!.Days = 1,
            ["a changed row of a derived type"] = async context =>
                (
                    await context
                        .Set<Contract>()
                        .IgnoreQueryFilters([TenantRows.FilterName])
                        .SingleAsync(row => row.TenantId == RowsFixture.B)
                ).Title = "stolen",
            ["a changed row with a guid tenant"] = async context =>
                (
                    await context
                        .Set<Room>()
                        .IgnoreQueryFilters([TenantRows.FilterName])
                        .SingleAsync(row =>
                            row.TenantId == Guid.Parse(RowsFixture.B)
                        )
                ).Name = "stolen",
            ["a deleted row that names no tenant"] = async context =>
            {
                Invoice invoice = await TheirsAsync(context);
                context.ChangeTracker.Clear();
                context.Remove(new Invoice { Id = invoice.Id });
            },
        };

    // Rows of tenant B that a caller sends with the id of tenant A.
    private static readonly Dictionary<
        string,
        Action<RowsDb, Invoice, Contract>
    > Lies = new()
    {
        ["a changed row"] = (context, invoice, _) => context.Update(invoice),
        ["a deleted row"] = (context, invoice, _) => context.Remove(invoice),
        ["an owned type changed alone"] = (context, invoice, _) =>
        {
            context.Attach(invoice);
            invoice.Address!.City = "stolen";
        },
        ["an owned type in json changed alone"] = (context, invoice, _) =>
        {
            context.Attach(invoice);
            invoice.Terms!.Days = 1;
        },
        ["a changed row of a derived type"] = (context, _, contract) =>
        {
            context.Attach(contract);
            contract.Years = 99;
        },
    };

    [Fact]
    public Task A_save_writes_the_rows_of_the_tenant() =>
        OwnRowsAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task A_save_writes_the_rows_of_the_tenant_on_the_test_server() =>
        OwnRowsAsync(server: true);

    [Fact]
    public Task A_save_refuses_the_rows_of_another_tenant() =>
        ForeignRowsAsync<TenantRowException>(server: false, RowsFixture.A);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task A_save_refuses_the_rows_of_another_tenant_on_the_test_server() =>
        ForeignRowsAsync<TenantRowException>(server: true, RowsFixture.A);

    [Fact]
    public Task A_save_without_a_tenant_refuses_every_row_of_one() =>
        ForeignRowsAsync<TenantRequiredException>(server: false, null);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task A_save_without_a_tenant_refuses_every_row_of_one_on_the_test_server() =>
        ForeignRowsAsync<TenantRequiredException>(server: true, null);

    [Fact]
    public Task A_row_that_lies_about_its_tenant_matches_nothing() =>
        LiesAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task A_row_that_lies_about_its_tenant_matches_nothing_on_the_test_server() =>
        LiesAsync(server: true);

    [Fact]
    public Task Work_across_tenants_reads_and_saves_every_row() =>
        AcrossAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task Work_across_tenants_reads_and_saves_every_row_on_the_test_server() =>
        AcrossAsync(server: true);

    [Fact]
    public Task A_refused_save_leaves_the_transaction_and_the_context_usable() =>
        AfterAFailureAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task A_refused_save_leaves_the_transaction_and_the_context_usable_on_the_test_server() =>
        AfterAFailureAsync(server: true);

    [Fact]
    public Task A_tenant_that_is_part_of_the_key_keeps_the_rows_related() =>
        KeysAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task A_tenant_that_is_part_of_the_key_keeps_the_rows_related_on_the_test_server() =>
        KeysAsync(server: true);

    [Fact]
    public Task A_join_row_gets_the_tenant() => JoinRowsAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task A_join_row_gets_the_tenant_on_the_test_server() =>
        JoinRowsAsync(server: true);

    [Fact]
    public Task An_import_updates_the_rows_of_the_tenant() =>
        ImportAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task An_import_updates_the_rows_of_the_tenant_on_the_test_server() =>
        ImportAsync(server: true);

    [Fact]
    public Task An_import_refuses_the_row_of_another_owner() =>
        OwnerAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task An_import_refuses_the_row_of_another_owner_on_the_test_server() =>
        OwnerAsync(server: true);

    [Fact]
    public async Task A_shared_row_needs_no_tenant()
    {
        await using RowsFixture fixture = await RowsFixture.CreateAsync();
        await fixture.InAsync(null, async context =>
        {
            (await context.Set<Country>().SingleAsync()).Name = "France";
            context.Add(new Country { Id = 2, Name = "Spain" });
            await context.SaveChangesAsync();
        });

        Assert.Equal(
            ["France", "Spain"],
            (await fixture.StoredAsync<Country>())
                .Select(country => country.Name)
                .Order(StringComparer.Ordinal)
        );
    }

    // EF Core cascades when the save starts, after every interceptor.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_delete_does_not_cascade_to_the_row_of_another_tenant(
        bool onSave
    )
    {
        await using RowsFixture fixture = await RowsFixture.CreateAsync();
        int mine = (await fixture.InvoiceOfAsync(RowsFixture.A)).Id;
        await fixture.AcrossAsync(async context =>
        {
            context.Add(
                new InvoiceLine
                {
                    TenantId = RowsFixture.B,
                    InvoiceId = mine,
                    Text = "B line of an invoice of A",
                }
            );
            await context.SaveChangesAsync();
        });
        string before = await fixture.SnapshotAsync();

        await fixture.InAsync(RowsFixture.A, async context =>
        {
            Invoice invoice = await context.Set<Invoice>().SingleAsync();
            if (onSave)
            {
                context.ChangeTracker.CascadeDeleteTiming = Microsoft
                    .EntityFrameworkCore
                    .ChangeTracking
                    .CascadeTiming
                    .OnSaveChanges;
            }
            context.Remove(invoice);
            await context
                .Set<InvoiceLine>()
                .IgnoreQueryFilters([TenantRows.FilterName])
                .Where(line => line.InvoiceId == mine)
                .LoadAsync();
            await Assert.ThrowsAsync<TenantRowException>(() =>
                context.SaveChangesAsync()
            );
        });

        Assert.Equal(before, await fixture.SnapshotAsync());
    }

    // The save deletes the orphan when it starts, and then what depends on it.
    [Fact]
    public async Task An_orphan_does_not_cascade_to_the_row_of_another_tenant()
    {
        await using RowsFixture fixture = await RowsFixture.CreateAsync();
        int mine = (await fixture.StoredAsync<InvoiceLine>())
            .Single(line => line.TenantId == RowsFixture.A)
            .Id;
        await fixture.AcrossAsync(async context =>
        {
            context.Add(
                new LineNote { TenantId = RowsFixture.B, LineId = mine }
            );
            await context.SaveChangesAsync();
        });
        string before = await fixture.SnapshotAsync();

        await fixture.InAsync(RowsFixture.A, async context =>
        {
            context.ChangeTracker.DeleteOrphansTiming =
                CascadeTiming.OnSaveChanges;
            Invoice invoice = await context
                .Set<Invoice>()
                .Include(row => row.Lines)
                .SingleAsync();
            await context
                .Set<LineNote>()
                .IgnoreQueryFilters([TenantRows.FilterName])
                .LoadAsync();
            invoice.Lines.Clear();
            await Assert.ThrowsAsync<TenantRowException>(() =>
                context.SaveChangesAsync()
            );
        });

        Assert.Equal(before, await fixture.SnapshotAsync());
        Assert.Single(await fixture.StoredAsync<LineNote>());
    }

    // The tenant is part of the relation, so the orphan names none until the
    // save deletes it.
    [Fact]
    public async Task An_orphan_of_the_tenant_is_deleted_with_the_save()
    {
        await using RowsFixture fixture = await RowsFixture.CreateAsync();
        await fixture.InAsync(RowsFixture.A, async context =>
        {
            context.ChangeTracker.DeleteOrphansTiming =
                CascadeTiming.OnSaveChanges;
            Site site = await context.Set<Site>().SingleAsync();
            site.Desks.Add(new Desk());
            await context.SaveChangesAsync();
            Assert.Single(await fixture.StoredAsync<Desk>());

            site.Desks.Clear();
            await context.SaveChangesAsync();
        });

        Assert.Empty(await fixture.StoredAsync<Desk>());
    }

    [Fact]
    public async Task A_row_does_not_lose_its_tenant()
    {
        await using RowsFixture fixture = await RowsFixture.CreateAsync();
        string before = await fixture.SnapshotAsync();
        await fixture.InAsync(RowsFixture.A, async context =>
        {
            (await context.Set<Tag>().SingleAsync()).TenantId = null!;
            fixture.Commands.Clear();
            await Assert.ThrowsAnyAsync<InvalidOperationException>(() =>
                context.SaveChangesAsync()
            );
            Assert.Empty(fixture.Commands);
        });

        Assert.Equal(before, await fixture.SnapshotAsync());
    }

    // The tenants share this table, so only the map knows the owner of a row:
    // here the name. The new row of the refused batch is not written either.
    private static async Task OwnerAsync(bool server)
    {
        await using RowsFixture fixture = await RowsFixture.CreateAsync(server);
        var upserter = new EfBatchUpserter<RowsDb, Country, int>(
            fixture.Services.GetRequiredService<IDbContextFactory<RowsDb>>(),
            new EfUpsertMap<RowsDb, Country, int>(
                static context => context.Set<Country>(),
                static country => country.Id
            )
            {
                Owner = static country => country.Name,
            },
            NullLogger<EfBatchUpserter<RowsDb, Country, int>>.Instance
        );
        Task UpsertAsync(params Country[] countries) =>
            upserter.UpsertBatchAsync(
                countries,
                static _ => true,
                CancellationToken.None
            );
        async Task<string[]> StoredAsync() =>
            [
                .. (await fixture.StoredAsync<Country>())
                    .Select(row => $"{row.Id} {row.Name}")
                    .Order(StringComparer.Ordinal),
            ];

        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                UpsertAsync(
                    new Country { Id = 2, Name = "Spain" },
                    new Country { Id = 1, Name = "Spain" }
                )
            );
        Assert.Contains(
            "another owner",
            error.Message,
            StringComparison.Ordinal
        );
        Assert.Equal(["1 Italy"], await StoredAsync());

        await UpsertAsync(
            new Country { Id = 2, Name = "Spain" },
            new Country { Id = 1, Name = "Italy" }
        );
        Assert.Equal(["1 Italy", "2 Spain"], await StoredAsync());
    }

    // The key does not contain the tenant.
    private static async Task ImportAsync(bool server)
    {
        await using RowsFixture fixture = await RowsFixture.CreateAsync(server);
        var upserter = new EfBatchUpserter<RowsDb, Contract, string>(
            fixture.Services.GetRequiredService<IDbContextFactory<RowsDb>>(),
            new EfUpsertMap<RowsDb, Contract, string>(
                static context => context.Set<Contract>(),
                static contract => contract.Title
            ),
            NullLogger<EfBatchUpserter<RowsDb, Contract, string>>.Instance
        );
        Task UpsertAsync(params Contract[] contracts) =>
            upserter.UpsertBatchAsync(
                contracts,
                static _ => true,
                CancellationToken.None
            );
        async Task<string[]> StoredAsync() =>
            [
                .. (await fixture.StoredAsync<Contract>())
                    .Select(row =>
                        $"{(row.TenantId == RowsFixture.A ? "A" : "B")}: {row.Title}, {row.Years}"
                    )
                    .Order(StringComparer.Ordinal),
            ];

        // Across tenants the row of A is found, and it does not move to B.
        await fixture.AcrossAsync(_ =>
            Assert.ThrowsAsync<InvalidOperationException>(() =>
                UpsertAsync(
                    new Contract
                    {
                        TenantId = RowsFixture.B,
                        Title = "A contract",
                        Years = 9,
                    }
                )
            )
        );
        Assert.Equal(
            ["A: A contract, 0", "B: B contract, 0"],
            await StoredAsync()
        );

        await fixture.InAsync(RowsFixture.B, _ =>
            UpsertAsync(new Contract { Title = "A contract", Years = 1 })
        );
        await fixture.InAsync(RowsFixture.A, _ => UpsertAsync(
                new Contract { Title = "A contract", Years = 2 },
                new Contract
                {
                    TenantId = RowsFixture.A,
                    Title = "A second",
                    Years = 3,
                }
            ));
        await fixture.InAsync(RowsFixture.A, _ =>
            Assert.ThrowsAsync<TenantRowException>(() =>
                UpsertAsync(
                    new Contract
                    {
                        TenantId = RowsFixture.B,
                        Title = "A contract",
                        Years = 9,
                    }
                )
            )
        );

        Assert.Equal(
            [
                "A: A contract, 2",
                "A: A second, 3",
                "B: A contract, 1",
                "B: B contract, 0",
            ],
            await StoredAsync()
        );
    }

    private static async Task OwnRowsAsync(bool server)
    {
        await using RowsFixture fixture = await RowsFixture.CreateAsync(server);
        string theirs = Of(await fixture.SnapshotAsync(), RowsFixture.B);

        foreach (bool synchronous in (bool[])[true, false])
        {
            string name = synchronous ? "sync" : "async";
            await fixture.InAsync(RowsFixture.A, async context =>
            {
                // One row names no tenant, the other the current one.
                var unnamed = new Tag { Name = name + " unnamed" };
                context.Add(unnamed);
                context.Add(
                    new Tag { TenantId = RowsFixture.A, Name = name + " named" }
                );
                Invoice invoice = await context
                    .Set<Invoice>()
                    .Include(row => row.Lines)
                    .SingleAsync();
                invoice.Address!.City = name + " city";
                invoice.Terms!.Days = synchronous ? 1 : 2;
                // The tracker does not know this one yet.
                invoice.Lines.Add(new InvoiceLine { Text = name + " line" });
                (await context.Set<Contract>().SingleAsync()).Title =
                    name + " contract";
                await SaveAsync(context, synchronous);
                Assert.Equal(RowsFixture.A, unnamed.TenantId);

                context.Remove(unnamed);
                context.Remove(
                    invoice.Lines.Single(line => line.Text == name + " line")
                );
                await SaveAsync(context, synchronous);
            });

            Invoice stored = await fixture.InvoiceOfAsync(RowsFixture.A);
            Assert.Equal(name + " city", stored.Address?.City);
            Assert.Equal(synchronous ? 1 : 2, stored.Terms?.Days);
            Assert.Equal(
                name + " contract",
                (await fixture.StoredAsync<Document>())
                    .OfType<Contract>()
                    .Single(row => row.TenantId == RowsFixture.A)
                    .Title
            );
        }

        Assert.Equal(
            ["A tag", "async named", "sync named"],
            (await fixture.StoredAsync<Tag>())
                .Where(tag => tag.TenantId == RowsFixture.A)
                .Select(tag => tag.Name)
                .Order(StringComparer.Ordinal)
        );
        Assert.Equal(2, (await fixture.StoredAsync<InvoiceLine>()).Length);
        Assert.Equal(theirs, Of(await fixture.SnapshotAsync(), RowsFixture.B));
    }

    private static async Task ForeignRowsAsync<TException>(
        bool server,
        string? tenantId
    )
        where TException : Exception
    {
        await using RowsFixture fixture = await RowsFixture.CreateAsync(server);
        string before = await fixture.SnapshotAsync();
        foreach ((string name, Func<RowsDb, Task> change) in Foreign)
        {
            foreach (bool synchronous in (bool[])[true, false])
            {
                await fixture.InAsync(tenantId, async context =>
                {
                    await change(context);
                    fixture.Commands.Clear();
                    Exception? error = await Record.ExceptionAsync(() =>
                        SaveAsync(context, synchronous)
                    );
                    Assert.True(error is TException, name + ": " + error);
                    Assert.Empty(fixture.Commands);
                    // Asking again changes nothing.
                    await Assert.ThrowsAsync<TException>(() =>
                        SaveAsync(context, synchronous)
                    );
                });
            }
        }
        await fixture.InAsync(tenantId, async context =>
        {
            Invoice mine = await context
                .Set<Invoice>()
                .IgnoreQueryFilters([TenantRows.FilterName])
                .SingleAsync(row => row.TenantId == RowsFixture.A);
            mine.TenantId = RowsFixture.B;
            await Assert.ThrowsAsync<TException>(() =>
                context.SaveChangesAsync()
            );
        });

        Assert.Equal(before, await fixture.SnapshotAsync());
    }

    private static async Task LiesAsync(bool server)
    {
        await using RowsFixture fixture = await RowsFixture.CreateAsync(server);
        string before = await fixture.SnapshotAsync();
        foreach (
            (string name, Action<RowsDb, Invoice, Contract> change) in Lies
        )
        {
            foreach (bool synchronous in (bool[])[true, false])
            {
                Invoice invoice = await fixture.InvoiceOfAsync(RowsFixture.B);
                Contract contract = (await fixture.StoredAsync<Document>())
                    .OfType<Contract>()
                    .Single(row => row.TenantId == RowsFixture.B);
                invoice.TenantId = RowsFixture.A;
                contract.TenantId = RowsFixture.A;
                await fixture.InAsync(RowsFixture.A, async context =>
                {
                    change(context, invoice, contract);
                    Exception? error = await Record.ExceptionAsync(() =>
                        SaveAsync(context, synchronous)
                    );
                    Assert.True(
                        error is DbUpdateConcurrencyException,
                        name + ": " + error
                    );
                    // EF Core reports this failure in a place of its own.
                    Assert.True(context.ChangeTracker.AutoDetectChangesEnabled);
                });
                Assert.Equal(before, await fixture.SnapshotAsync());
            }
        }
    }

    private static async Task AcrossAsync(bool server)
    {
        await using RowsFixture fixture = await RowsFixture.CreateAsync(server);
        await fixture.AcrossAsync(async context =>
        {
            List<Invoice> invoices = await context
                .Set<Invoice>()
                .IgnoreQueryFilters([TenantRows.FilterName])
                .ToListAsync();
            // The filter of the host still applies.
            Assert.Equal(
                ["A-1", "B-1"],
                invoices
                    .Select(invoice => invoice.Number)
                    .Order(StringComparer.Ordinal)
            );
            invoices[0].Address!.City = "moved";
            invoices[1].Number += "!";
            context.Add(new Tag { TenantId = RowsFixture.B, Name = "B new" });
            await context.SaveChangesAsync();
        });
        Assert.Equal(
            1,
            (await fixture.StoredAsync<Tag>()).Count(tag =>
                tag.TenantId == RowsFixture.B && tag.Name == "B new"
            )
        );
        Assert.Equal(
            1,
            (await fixture.StoredAsync<Invoice>()).Count(invoice =>
                invoice.Number.EndsWith('!')
            )
        );

        string before = await fixture.SnapshotAsync();
        // A new row names its tenant, with an id that a tenant can have.
        foreach (string id in (string[])["", "Team-7", "team-7 "])
        {
            await fixture.AcrossAsync(async context =>
            {
                context.Add(new Tag { TenantId = id, Name = "new" });
                await Assert.ThrowsAsync<InvalidOperationException>(() =>
                    context.SaveChangesAsync()
                );
            });
        }
        // A row keeps its tenant.
        await fixture.AcrossAsync(async context =>
        {
            Tag tag = await context
                .Set<Tag>()
                .IgnoreQueryFilters([TenantRows.FilterName])
                .FirstAsync(row => row.TenantId == RowsFixture.A);
            tag.TenantId = RowsFixture.B;
            await Assert.ThrowsAsync<TenantRowException>(() =>
                context.SaveChangesAsync()
            );
        });
        // Neither starts inside the other, and the permission ends.
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            fixture.InAsync(RowsFixture.A, _ =>
                fixture.AcrossAsync(_ => Task.CompletedTask)
            )
        );
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            fixture.AcrossAsync(_ =>
                fixture.InAsync(RowsFixture.A, _ => Task.CompletedTask)
            )
        );
        await fixture.InAsync(null, async context =>
        {
            context.Add(new Tag { TenantId = RowsFixture.A, Name = "late" });
            await Assert.ThrowsAsync<TenantRequiredException>(() =>
                context.SaveChangesAsync()
            );
        });

        Assert.Equal(before, await fixture.SnapshotAsync());
    }

    private static async Task AfterAFailureAsync(bool server)
    {
        await using RowsFixture fixture = await RowsFixture.CreateAsync(server);
        foreach (bool synchronous in (bool[])[true, false])
        {
            await fixture.InAsync(RowsFixture.A, async context =>
            {
                async Task FailsAsync<TException>(Func<Task> save)
                    where TException : Exception
                {
                    await Assert.ThrowsAnyAsync<TException>(save);
                    // The context still detects changes on its own.
                    Assert.True(context.ChangeTracker.AutoDetectChangesEnabled);
                }
                await using IDbContextTransaction transaction =
                    await context.Database.BeginTransactionAsync();
                Tag tag = await context.Set<Tag>().SingleAsync();
                tag.Name = "first";
                await SaveAsync(context, synchronous);

                var foreign = new Tag
                {
                    TenantId = RowsFixture.B,
                    Name = "foreign",
                };
                context.Add(foreign);
                tag.Name = "never";
                await FailsAsync<TenantRowException>(() =>
                    SaveAsync(context, synchronous)
                );
                context.Entry(foreign).State = EntityState.Detached;

                // The database refuses this one: the site exists.
                var twice = new Site { Id = 1, Name = "twice" };
                context.Add(twice);
                await FailsAsync<DbUpdateException>(() =>
                    SaveAsync(context, synchronous)
                );
                context.Entry(twice).State = EntityState.Detached;

                tag.Name = synchronous ? "second" : "third";
                await SaveAsync(context, synchronous);
                await transaction.CommitAsync();

                // After the commit, because a canceled statement can end the
                // transaction of PostgreSQL.
                tag.Name = "canceled";
                using var canceled = new CancellationTokenSource();
                await canceled.CancelAsync();
                await FailsAsync<OperationCanceledException>(() =>
                    context.SaveChangesAsync(canceled.Token)
                );
            });

            Assert.Equal(
                ["B tag", synchronous ? "second" : "third"],
                (await fixture.StoredAsync<Tag>())
                    .Select(tag => tag.Name)
                    .Order(StringComparer.Ordinal)
            );
        }
        Assert.Equal(2, (await fixture.StoredAsync<Site>()).Length);
    }

    private static async Task KeysAsync(bool server)
    {
        await using RowsFixture fixture = await RowsFixture.CreateAsync(server);
        await fixture.InAsync(RowsFixture.A, async context =>
        {
            // From the child, from the parent, and in the list of a row
            // that was loaded.
            var child = new Room
            {
                Number = 1,
                Name = "2-1",
                Site = new Site { Id = 2, Name = "second" },
            };
            context.Add(child);
            var parent = new Site
            {
                Id = 3,
                Name = "third",
                Rooms =
                {
                    new Room { Number = 1, Name = "3-1" },
                    new Room { Number = 2, Name = "3-2" },
                },
            };
            context.Add(parent);
            Site loaded = await context
                .Set<Site>()
                .SingleAsync(site => site.Id == 1);
            loaded.Rooms.Add(new Room { Number = 2, Name = "1-2" });
            await context.SaveChangesAsync();

            Assert.Same(child, Assert.Single(child.Site!.Rooms));
            Assert.Equal(2, parent.Rooms.Count);
            Assert.All(parent.Rooms, room => Assert.Same(parent, room.Site));
            Assert.Equal(EntityState.Unchanged, context.Entry(child).State);
        });

        Assert.Equal(
            ["1 A room", "1 1-2", "2 2-1", "3 3-1", "3 3-2"],
            (await fixture.StoredAsync<Room>())
                .Where(room => room.TenantId == Guid.Parse(RowsFixture.A))
                .OrderBy(room => room.SiteId)
                .ThenBy(room => room.Number)
                .Select(room => room.SiteId + " " + room.Name)
        );
        // The key of the settings is the tenant, not a new Guid.
        Assert.Equal(
            ["A theme", "B theme"],
            (await fixture.StoredAsync<TenantSettings>())
                .OrderBy(
                    settings => settings.TenantId.ToString(),
                    StringComparer.Ordinal
                )
                .Select(settings => settings.Theme)
        );
    }

    private static async Task JoinRowsAsync(bool server)
    {
        await using RowsFixture fixture = await RowsFixture.CreateAsync(server);
        await fixture.InAsync(RowsFixture.A, async context =>
        {
            Invoice invoice = await context
                .Set<Invoice>()
                .Include(row => row.Tags)
                .SingleAsync();
            invoice.Tags.Add(new Tag { Name = "A second tag" });
            await context.SaveChangesAsync();
            Tag first = invoice.Tags.Single(tag => tag.Name == "A tag");
            invoice.Tags.Remove(first);
            await context.SaveChangesAsync();
        });

        await using RowsDb plain = fixture.Plain();
        Assert.Equal(
            [RowsFixture.A, RowsFixture.B],
            (
                await plain
                    .Set<Dictionary<string, object>>("InvoiceTag")
                    .IgnoreQueryFilters()
                    .Select(row => EF.Property<string>(row, "TenantId"))
                    .ToListAsync()
            ).Order(StringComparer.Ordinal)
        );
    }

    private static Task<Invoice> TheirsAsync(RowsDb context) =>
        context
            .Set<Invoice>()
            .IgnoreQueryFilters([TenantRows.FilterName])
            .SingleAsync(row => row.TenantId == RowsFixture.B);

    private static async Task SaveAsync(RowsDb context, bool synchronous)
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

    // The lines of a snapshot that name a tenant.
    private static string Of(string snapshot, string tenantId) =>
        string.Join(
            '\n',
            snapshot
                .Split('\n')
                .Where(line =>
                    line.Contains(tenantId, StringComparison.Ordinal)
                )
        );
}
