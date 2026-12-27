using Microsoft.EntityFrameworkCore;
using Tasselli.Application.Scoping;
using Tasselli.Tenancy.Rows;

namespace Tasselli.Integrations.Tests;

// RFC 0017, Rows, with one database for all tenants: reading.
public sealed class TenantRowsReadTests
{
    // Each names what it saw: the first letter is the tenant.
    private static readonly Dictionary<
        string,
        Func<RowsDb, Task<List<string>>>
    > Ways = new()
    {
        ["a list"] = context =>
            context
                .Set<Invoice>()
                .Select(invoice => invoice.Number)
                .ToListAsync(),
        ["a synchronous list"] = context =>
            Task.FromResult(
                context.Set<Invoice>().AsEnumerable().Select(Number).ToList()
            ),
        ["included rows"] = async context =>
        {
            Invoice invoice = await context
                .Set<Invoice>()
                .Include(row => row.Lines)
                .Include(row => row.Tags)
                .SingleAsync();
            return
            [
                invoice.Number,
                invoice.Lines.Single().Text,
                invoice.Tags.Single().Name,
            ];
        },
        ["included rows in split queries"] = async context =>
        {
            Invoice invoice = await context
                .Set<Invoice>()
                .Include(row => row.Lines)
                .Include(row => row.Tags)
                .AsSplitQuery()
                .SingleAsync();
            return
            [
                invoice.Number,
                invoice.Lines.Single().Text,
                invoice.Tags.Single().Name,
            ];
        },
        ["rows included in a shared one"] = async context =>
            [
                .. (
                    await context
                        .Set<Country>()
                        .Include(country => country.Invoices)
                        .SingleAsync()
                ).Invoices.Select(Number),
            ],
        ["rows loaded into a shared one"] = async context =>
        {
            Country country = await context.Set<Country>().SingleAsync();
            await context
                .Entry(country)
                .Collection(row => row.Invoices)
                .LoadAsync();
            return [.. country.Invoices.Select(Number)];
        },
        ["a subquery of a shared row"] = context =>
            context
                .Set<Country>()
                .SelectMany(country =>
                    country.Invoices.Select(invoice => invoice.Number)
                )
                .ToListAsync(),
        ["a join"] = context =>
            context
                .Set<InvoiceLine>()
                .Join(
                    context.Set<Invoice>(),
                    line => line.InvoiceId,
                    invoice => invoice.Id,
                    (line, invoice) => line.Text + invoice.Number
                )
                .ToListAsync(),
        ["a union"] = context =>
            context
                .Set<Invoice>()
                .Select(invoice => invoice.Number)
                .Union(context.Set<Tag>().Select(tag => tag.Name))
                .ToListAsync(),
        ["written sql"] = context =>
            context
                .Set<Tag>()
                .FromSqlRaw("SELECT * FROM \"Tag\"")
                .Select(tag => tag.Name)
                .ToListAsync(),
        ["the join rows"] = async context =>
            await context
                .Set<Dictionary<string, object>>("InvoiceTag")
                .CountAsync() == 1
                ? [context.Set<Tag>().Single().Name]
                : ["more than one"],
        ["a derived type"] = context =>
            context
                .Set<Contract>()
                .Select(contract => contract.Title)
                .ToListAsync(),
        ["the root of a hierarchy"] = context =>
            context
                .Set<Document>()
                .Select(document => document.Title)
                .ToListAsync(),
        ["a guid tenant"] = async context =>
            [
                .. (
                    await context
                        .Set<Site>()
                        .Include(site => site.Rooms)
                        .ToListAsync()
                ).SelectMany(site =>
                    site.Rooms.Select(room => room.Name).Append(site.Name)
                ),
            ],
        ["a table with the tenant as key"] = context =>
            context
                .Set<TenantSettings>()
                .Select(settings => settings.Theme)
                .ToListAsync(),
        ["without tracking"] = context =>
            context
                .Set<Invoice>()
                .AsNoTracking()
                .Select(invoice => invoice.Number)
                .ToListAsync(),
        ["with another filter ignored"] = async context =>
        {
            List<string> numbers = await context
                .Set<Invoice>()
                .IgnoreQueryFilters([RowsDb.ArchivedFilter])
                .Select(invoice => invoice.Number)
                .ToListAsync();
            Assert.Equal(2, numbers.Count);
            return numbers;
        },
    };

    [Fact]
    public async Task A_context_without_the_check_of_its_saves_reads_no_row_of_a_tenant()
    {
        await using RowsFixture rows = await RowsFixture.CreateAsync();

        await rows.Tenants.RunAsync(
            RowsFixture.A,
            async cancellationToken =>
            {
                await using RowsDb plain = rows.Plain();
                // A shared row has no filter to complete.
                Assert.Single(
                    await plain.Set<Country>().ToListAsync(cancellationToken)
                );
                InvalidOperationException error =
                    await Assert.ThrowsAsync<InvalidOperationException>(() =>
                        plain.Set<Invoice>().ToListAsync(cancellationToken)
                    );
                Assert.Contains(
                    nameof(TenantRowsRegistration.AddTasselliTenantRows),
                    error.Message,
                    StringComparison.Ordinal
                );
            },
            CancellationToken.None
        );
    }

    [Fact]
    public async Task A_context_that_only_reads_saves_nothing()
    {
        await using RowsFixture rows = await RowsFixture.CreateAsync();

        await rows.Tenants.RunAsync(
            RowsFixture.A,
            async cancellationToken =>
            {
                await using RowsDb reader = rows.ReadOnly();
                Invoice invoice = await reader
                    .Set<Invoice>()
                    .SingleAsync(cancellationToken);
                Assert.StartsWith(
                    "A",
                    invoice.Number,
                    StringComparison.Ordinal
                );

                invoice.Number = "A-changed";
                await Assert.ThrowsAsync<TenantRowException>(() =>
                    reader.SaveChangesAsync(cancellationToken)
                );
                Assert.Throws<TenantRowException>(() => reader.SaveChanges());
            },
            CancellationToken.None
        );
    }

    [Fact]
    public Task Each_way_to_read_returns_the_rows_of_the_tenant() =>
        ReadsAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task Each_way_to_read_returns_the_rows_of_the_tenant_on_the_test_server() =>
        ReadsAsync(server: true);

    [Fact]
    public Task Find_reaches_only_the_rows_of_the_tenant() =>
        FindAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task Find_reaches_only_the_rows_of_the_tenant_on_the_test_server() =>
        FindAsync(server: true);

    [Fact]
    public Task Bulk_writes_reach_only_the_rows_of_the_tenant() =>
        BulkWritesAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task Bulk_writes_reach_only_the_rows_of_the_tenant_on_the_test_server() =>
        BulkWritesAsync(server: true);

    [Fact]
    public async Task The_tenant_is_a_parameter_of_one_query_for_all()
    {
        await using RowsFixture fixture = await RowsFixture.CreateAsync();
        fixture.Compiled.Clear();
        foreach (string tenantId in (string[])[RowsFixture.A, RowsFixture.B])
        {
            await fixture.InAsync(tenantId, context =>
                context.Set<Tag>().Where(tag => tag.Id > -7).ToListAsync()
            );
        }

        Assert.Single(fixture.Compiled);
        Assert.Equal(2, fixture.Commands.Count);
        Assert.All(fixture.Commands, command =>
        {
            Assert.Contains("@ef_filter", command, StringComparison.Ordinal);
            Assert.DoesNotContain(
                RowsFixture.A,
                command,
                StringComparison.Ordinal
            );
            Assert.DoesNotContain(
                RowsFixture.B,
                command,
                StringComparison.Ordinal
            );
        });
    }

    [Fact]
    public Task A_pooled_context_serves_another_tenant_with_its_next_lease() =>
        PooledAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task A_pooled_context_serves_another_tenant_with_its_next_lease_on_the_test_server() =>
        PooledAsync(server: true);

    [Fact]
    public Task A_context_serves_one_tenant() => OneTenantAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task A_context_serves_one_tenant_on_the_test_server() =>
        OneTenantAsync(server: true);

    [Fact]
    public Task Only_ids_that_every_database_compares_exactly_reach_a_text_column() =>
        IdsAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task Only_ids_that_every_database_compares_exactly_reach_a_text_column_on_the_test_server() =>
        IdsAsync(server: true);

    private static async Task ReadsAsync(bool server)
    {
        await using RowsFixture fixture = await RowsFixture.CreateAsync(server);
        // Both tenants share it. It belongs to one model, so to one database.
        Func<RowsDb, IEnumerable<string>> compiled = EF.CompileQuery(
            (RowsDb context) =>
                context.Set<Invoice>().Select(invoice => invoice.Number)
        );
        var ways = new Dictionary<string, Func<RowsDb, Task<List<string>>>>(
            Ways
        )
        {
            ["a compiled query"] = context =>
                Task.FromResult(compiled(context).ToList()),
        };
        foreach ((string way, Func<RowsDb, Task<List<string>>> read) in ways)
        {
            foreach (
                string tenantId in (string[])[RowsFixture.A, RowsFixture.B]
            )
            {
                await fixture.InAsync(tenantId, async context =>
                {
                    List<string> seen = await read(context);
                    Assert.True(
                        seen.Count > 0
                            && seen.TrueForAll(text =>
                                text[0]
                                == (tenantId == RowsFixture.A ? 'A' : 'B')
                            ),
                        way + ": " + string.Join(", ", seen)
                    );
                });
            }
            // Nothing is sent without a tenant, except the shared row that
            // one of the ways reads first.
            fixture.Commands.Clear();
            await fixture.InAsync(null, context =>
                Assert.ThrowsAsync<TenantRequiredException>(() => read(context))
            );
            await fixture.AcrossAsync(context =>
                Assert.ThrowsAsync<InvalidOperationException>(() =>
                    read(context)
                )
            );
            Assert.All(fixture.Commands, command =>
                Assert.Contains("Country", command, StringComparison.Ordinal)
            );
        }
    }

    private static async Task FindAsync(bool server)
    {
        await using RowsFixture fixture = await RowsFixture.CreateAsync(server);
        int id = (await fixture.InvoiceOfAsync(RowsFixture.A)).Id;

        await fixture.InAsync(RowsFixture.A, async context =>
            Assert.Equal(
                "A-1",
                (await context.Set<Invoice>().FindAsync(id))?.Number
            )
        );
        await fixture.InAsync(RowsFixture.B, async context =>
        {
            Assert.Null(await context.Set<Invoice>().FindAsync(id));
            Assert.Null(context.Set<Invoice>().Find(id));
        });
        await fixture.InAsync(null, context =>
            Assert.ThrowsAsync<TenantRequiredException>(() =>
                context.Set<Invoice>().FindAsync(id).AsTask()
            )
        );
    }

    private static async Task BulkWritesAsync(bool server)
    {
        await using RowsFixture fixture = await RowsFixture.CreateAsync(server);

        await fixture.InAsync(RowsFixture.A, async context =>
        {
            Assert.Equal(
                1,
                await context
                    .Set<Tag>()
                    .ExecuteUpdateAsync(set =>
                        set.SetProperty(tag => tag.Name, "changed")
                    )
            );
            Assert.Equal(
                1,
                await context.Set<InvoiceLine>().ExecuteDeleteAsync()
            );
        });
        await fixture.InAsync(null, async context =>
        {
            await Assert.ThrowsAsync<TenantRequiredException>(() =>
                context.Set<InvoiceLine>().ExecuteDeleteAsync()
            );
            await Assert.ThrowsAsync<TenantRequiredException>(() =>
                context
                    .Set<Tag>()
                    .ExecuteUpdateAsync(set =>
                        set.SetProperty(tag => tag.Name, "changed")
                    )
            );
        });

        Assert.Equal(
            ["B tag", "changed"],
            (await fixture.StoredAsync<Tag>())
                .Select(tag => tag.Name)
                .Order(StringComparer.Ordinal)
        );
        Assert.Equal(
            "B line",
            Assert.Single(await fixture.StoredAsync<InvoiceLine>()).Text
        );
    }

    private static async Task PooledAsync(bool server)
    {
        await using RowsFixture fixture = await RowsFixture.CreateAsync(
            server,
            pooled: true
        );
        var instances = new HashSet<RowsDb>(ReferenceEqualityComparer.Instance);
        foreach (
            string tenantId in (string[])
                [RowsFixture.A, RowsFixture.B, RowsFixture.A]
        )
        {
            await fixture.InAsync(tenantId, async context =>
            {
                instances.Add(context);
                Tag tag = await context.Set<Tag>().SingleAsync();
                Assert.Equal(tenantId, tag.TenantId);
                tag.Name += "!";
                await context.SaveChangesAsync();
            });
        }
        await fixture.AcrossAsync(async context =>
        {
            instances.Add(context);
            context.Add(
                new Tag { TenantId = RowsFixture.B, Name = "B second tag" }
            );
            await context.SaveChangesAsync();
        });

        // The pool has one instance, so the tenants shared it.
        Assert.Single(instances);
        Assert.Equal(
            ["A tag!!", "B second tag", "B tag!"],
            (await fixture.StoredAsync<Tag>())
                .Select(tag => tag.Name)
                .Order(StringComparer.Ordinal)
        );
    }

    private static async Task OneTenantAsync(bool server)
    {
        await using RowsFixture fixture = await RowsFixture.CreateAsync(server);
        await using RowsDb context = fixture.Context();
        int id = 0;
        await fixture.Tenants.RunAsync(
            RowsFixture.A,
            async cancellationToken =>
                id = (
                    await context.Set<Invoice>().SingleAsync(cancellationToken)
                ).Id,
            CancellationToken.None
        );
        string before = await fixture.SnapshotAsync();
        await fixture.Tenants.RunAsync(
            RowsFixture.B,
            async cancellationToken =>
            {
                // Tracked rows come back without a query, so without a check:
                // the next query or save is what stops the mistake.
                Invoice? tracked = await context
                    .Set<Invoice>()
                    .FindAsync([id], cancellationToken);
                Assert.Equal(RowsFixture.A, tracked?.TenantId);
                await Assert.ThrowsAsync<TenantRowException>(() =>
                    context.Set<Tag>().ToListAsync(cancellationToken)
                );
                Assert.Throws<TenantRowException>(() =>
                    context.Set<Tag>().Find(-1)
                );
                context.Add(new Tag { Name = "new" });
                await Assert.ThrowsAsync<TenantRowException>(() =>
                    context.SaveChangesAsync(cancellationToken)
                );
            },
            CancellationToken.None
        );
        // The work across tenants is not the work of the tenant either.
        await fixture.Rows.RunAcrossTenantsAsync(
            async cancellationToken =>
                await Assert.ThrowsAsync<TenantRowException>(() =>
                    context.SaveChangesAsync(cancellationToken)
                ),
            CancellationToken.None
        );

        Assert.Equal(before, await fixture.SnapshotAsync());
        // It still serves its own.
        await fixture.Tenants.RunAsync(
            RowsFixture.A,
            async cancellationToken =>
                Assert.Single(
                    await context.Set<Contract>().ToListAsync(cancellationToken)
                ),
            CancellationToken.None
        );
    }

    private static async Task IdsAsync(bool server)
    {
        await using RowsFixture fixture = await RowsFixture.CreateAsync(server);
        await fixture.InAsync("team-7_x.y", async context =>
        {
            context.Add(new Tag { Name = "seven" });
            await context.SaveChangesAsync();
        });
        string before = await fixture.SnapshotAsync();
        fixture.Commands.Clear();
        foreach (
            string other in (string[])
                [
                    "Team-7_x.y",
                    "team-7_x.y ",
                    " team-7_x.y",
                    "team-7_x/y",
                    "tèam",
                ]
        )
        {
            await fixture.InAsync(other, async context =>
            {
                await Assert.ThrowsAsync<InvalidOperationException>(() =>
                    context.Set<Tag>().ToListAsync()
                );
                context.Add(new Tag { Name = "new" });
                await Assert.ThrowsAsync<InvalidOperationException>(() =>
                    context.SaveChangesAsync()
                );
            });
        }
        foreach (
            string other in (string[])
                [
                    RowsFixture.A.ToUpperInvariant(),
                    "{" + RowsFixture.A + "}",
                    RowsFixture.A.Replace("-", "", StringComparison.Ordinal),
                    RowsFixture.A + " ",
                    "team-7",
                ]
        )
        {
            await fixture.InAsync(other, async context =>
            {
                await Assert.ThrowsAsync<InvalidOperationException>(() =>
                    context.Set<TenantSettings>().ToListAsync()
                );
                context.Add(new Site { Id = 9, Name = "new" });
                await Assert.ThrowsAsync<InvalidOperationException>(() =>
                    context.SaveChangesAsync()
                );
            });
        }

        Assert.Empty(fixture.Commands);
        Assert.Equal(before, await fixture.SnapshotAsync());
        await fixture.InAsync("team-7_x.y", async context =>
            Assert.Equal("seven", (await context.Set<Tag>().SingleAsync()).Name)
        );
    }

    private static string Number(Invoice invoice) => invoice.Number;
}
