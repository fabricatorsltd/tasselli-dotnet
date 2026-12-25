using System.Collections.Immutable;
using System.Globalization;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Tasselli.Application.Security.Erasure;
using Tasselli.Webhooks;
using Tasselli.Webhooks.EntityFrameworkCore;
using Fixture = Tasselli.Integrations.Tests.WebhookRowLevelSecurityFixture;
using RlsContext = Tasselli.Integrations.Tests.WebhookRowLevelSecurityFixture.RlsContext;
using ScopeSetting = Tasselli.Integrations.Tests.WebhookRowLevelSecurityFixture.WebhookScopeInterceptor;

namespace Tasselli.Integrations.Tests;

// Runs the PostgreSQL scripts of "Row-level security on PostgreSQL" in
// docs/content/outbound-webhooks.md, then works as each role: the policies must
// hold one scope apart from another and must not stop Tasselli's own work.
public sealed class WebhookRowLevelSecurityTests
{
    private const string A = Fixture.ScopeA;
    private const string B = Fixture.ScopeB;
    private const string PolicyRefusal = "row-level security";
    private const string GrantRefusal = "permission denied";

    // In the order that deletes the rows that hang from others first.
    private static readonly TableCase[] Tables =
    [
        Table<WebhookAttemptRecord>("webhook_attempts", row => row.Scope),
        Table<WebhookDeliveryRecord>("webhook_deliveries", row => row.Scope),
        // The only table without a scope: the tests name the scope in the key.
        Table<WebhookMessageSubjectRecord>("webhook_message_subjects", row =>
            row.SubjectKey == Fixture.SubjectOf(B) ? B : A
        ),
        Table<WebhookMessageRecord>("webhook_messages", row => row.Scope),
        Table<WebhookSecretRecord>("webhook_secrets", row => row.Scope),
        Table<WebhookSubscriptionRecord>("webhook_subscriptions", row =>
            row.Scope
        ),
        Table<WebhookScopeGroupRecord>("webhook_scope_groups", row =>
            row.Scope
        ),
    ];

    // Needs no server: a table added to the mapping must join the guide.
    [Fact]
    public void TheScriptsForcePoliciesOnEveryMappedTable()
    {
        using var context = new RlsContext(
            new DbContextOptionsBuilder<RlsContext>().UseNpgsql().Options
        );
        string script =
            Fixture.TablesScript()
            + "\n"
            + Fixture.GroupsScript()
            + "\n"
            + Fixture.ReceiptsScript();
        string[] tables =
        [
            .. context
                .Model.GetEntityTypes()
                .Where(type => type.GetSchema() == "webhooks")
                .Select(type => type.GetTableName()!),
        ];
        Assert.Equal(8, tables.Length);
        foreach (string table in tables)
        {
            foreach (string clause in new[] { "ENABLE", "FORCE" })
            {
                Assert.Contains(
                    $"ALTER TABLE webhooks.{table} {clause} ROW LEVEL SECURITY;",
                    script,
                    StringComparison.Ordinal
                );
            }
            Assert.Contains(
                $"ON webhooks.{table}\n",
                script,
                StringComparison.Ordinal
            );
        }
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task ServerEveryTableIsForcedAndNoRoleGoesAroundThePolicies()
    {
        if (TestServer.UsesSqlServer)
        {
            return;
        }
        await using Fixture fixture = await Fixture.CreateAsync();
        await using RlsContext context = fixture.OpenDelivery();

        string[] unprotected = await context
            .Database.SqlQuery<string>(
                $"""
                SELECT c.relname::text AS "Value" FROM pg_class c
                JOIN pg_namespace n ON n.oid = c.relnamespace
                WHERE n.nspname = 'webhooks' AND c.relkind IN ('r', 'p')
                    AND NOT (c.relrowsecurity AND c.relforcerowsecurity)
                """
            )
            .ToArrayAsync();
        Assert.True(
            unprotected.Length == 0,
            "Tables without ENABLE and FORCE ROW LEVEL SECURITY: "
                + string.Join(", ", unprotected)
        );

        string[] roles =
        [
            fixture.AppRole,
            fixture.DispatcherRole,
            fixture.ReceiverRole,
        ];
        string[] privileged = await context
            .Database.SqlQuery<string>(
                $"""
                SELECT r.rolname::text AS "Value" FROM pg_roles r
                WHERE r.rolname = ANY({roles})
                    AND (r.rolsuper OR r.rolbypassrls OR EXISTS (
                        SELECT 1 FROM pg_auth_members m WHERE m.member = r.oid))
                """
            )
            .ToArrayAsync();
        Assert.True(
            privileged.Length == 0,
            "Roles that go around the policies: "
                + string.Join(", ", privileged)
        );
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task ServerTheApplicationReachesTheRowsOfItsScopeOnly()
    {
        if (TestServer.UsesSqlServer)
        {
            return;
        }
        await using Fixture fixture = await Fixture.CreateAsync();
        await fixture.SeedAsync();
        await fixture.PassAsync();
        Dictionary<string, ILookup<string, string>> all = await ReadAllAsync(
            fixture.OpenDelivery
        );
        foreach (TableCase table in Tables)
        {
            Assert.True(
                all[table.Name].Contains(A) && all[table.Name].Contains(B),
                $"The seed left {table.Name} without rows of both scopes. "
                    + fixture.Failures
            );
        }

        // Read.
        foreach (string scope in new[] { A, B })
        {
            ScopeSetting.Scope = scope;
            Dictionary<string, ILookup<string, string>> seen =
                await ReadAllAsync(fixture.OpenApplication);
            foreach (TableCase table in Tables)
            {
                AssertRows(
                    $"{table.Name} read with scope {scope}",
                    all[table.Name][scope],
                    seen[table.Name].SelectMany(rows => rows)
                );
            }
        }
        foreach (string? scope in new[] { null, "", "tenant", "TENANT-A" })
        {
            ScopeSetting.Scope = scope;
            Dictionary<string, ILookup<string, string>> seen =
                await ReadAllAsync(fixture.OpenApplication);
            foreach (TableCase table in Tables)
            {
                AssertRows(
                    $"{table.Name} read with scope '{scope ?? "null"}'",
                    [],
                    seen[table.Name].SelectMany(rows => rows)
                );
            }
        }

        // Insert: a row of B with the scope A, and any row with no scope.
        foreach (
            (string? current, string target) in new[]
            {
                ((string?)A, B),
                (null, A),
            }
        )
        {
            ScopeSetting.Scope = current;
            foreach ((object row, string refusal) in Forged(target))
            {
                await RefusedAsync(
                    $"The insert of a {row.GetType().Name} of {target} with scope '{current ?? "null"}'",
                    refusal,
                    async () =>
                    {
                        await using RlsContext context =
                            fixture.OpenApplication();
                        context.Add(row);
                        await context.SaveChangesAsync();
                    }
                );
            }
        }

        // Update without a condition: it changes the rows of A and no other.
        ScopeSetting.Scope = A;
        foreach (
            (string table, string sql) in new[]
            {
                (
                    "webhook_subscriptions",
                    """UPDATE webhooks.webhook_subscriptions SET "Description" = 'forged'"""
                ),
                (
                    "webhook_secrets",
                    """UPDATE webhooks.webhook_secrets SET "ExpiresUtcTicks" = 1"""
                ),
                (
                    "webhook_deliveries",
                    """UPDATE webhooks.webhook_deliveries SET "LastStatus" = 1"""
                ),
                (
                    "webhook_scope_groups",
                    """UPDATE webhooks.webhook_scope_groups SET "Group" = 'forged'"""
                ),
            }
        )
        {
            await using RlsContext context = fixture.OpenApplication();
            int changed = await context.Database.ExecuteSqlRawAsync(sql);
            Assert.True(
                changed == all[table][A].Count(),
                $"An update of every row of {table} with scope A changed {changed} rows, not the {all[table][A].Count()} of A."
            );
        }
        // Moving a row to B, and the updates the application has no right to.
        foreach (
            (string sql, string refusal) in new[]
            {
                (
                    """UPDATE webhooks.webhook_subscriptions SET "Scope" = 'tenant-b'""",
                    PolicyRefusal
                ),
                (
                    """UPDATE webhooks.webhook_secrets SET "Scope" = 'tenant-b'""",
                    PolicyRefusal
                ),
                (
                    """UPDATE webhooks.webhook_deliveries SET "Scope" = 'tenant-b'""",
                    PolicyRefusal
                ),
                (
                    """UPDATE webhooks.webhook_scope_groups SET "Scope" = 'tenant-b'""",
                    PolicyRefusal
                ),
                (
                    """UPDATE webhooks.webhook_messages SET "Type" = 'forged'""",
                    GrantRefusal
                ),
                (
                    """UPDATE webhooks.webhook_message_subjects SET "SubjectKey" = 'forged'""",
                    GrantRefusal
                ),
                (
                    """UPDATE webhooks.webhook_attempts SET "Number" = 9""",
                    GrantRefusal
                ),
            }
        )
        {
            await RefusedAsync(sql, refusal, async () =>
            {
                await using RlsContext context = fixture.OpenApplication();
                await context.Database.ExecuteSqlRawAsync(sql);
            });
        }

        // Delete without a condition: nothing with no scope, then every row of
        // A and none of B.
        foreach (string? scope in new[] { null, A })
        {
            ScopeSetting.Scope = scope;
            foreach (TableCase table in Tables)
            {
                await using RlsContext context = fixture.OpenApplication();
                int deleted = await table.Delete(context);
                int expected = scope is null ? 0 : all[table.Name][A].Count();
                Assert.True(
                    deleted == expected,
                    $"A delete of every row of {table.Name} with scope '{scope ?? "null"}' deleted {deleted} rows, not {expected}."
                );
            }
        }
        Dictionary<string, ILookup<string, string>> left = await ReadAllAsync(
            fixture.OpenDelivery
        );
        foreach (TableCase table in Tables)
        {
            AssertRows(
                $"{table.Name} of B after the writes with scope A",
                all[table.Name][B],
                left[table.Name].SelectMany(rows => rows)
            );
        }
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task ServerASubjectRowNeedsAMessageOfTheScopeAtTheCommit()
    {
        if (TestServer.UsesSqlServer)
        {
            return;
        }
        await using Fixture fixture = await Fixture.CreateAsync();
        await fixture.SeedAsync();
        string foreign = await fixture.SeenByDispatcherAsync(context =>
            context
                .Set<WebhookMessageRecord>()
                .Where(row => row.Scope == B)
                .Select(row => row.Id)
                .SingleAsync()
        );

        ScopeSetting.Scope = A;
        foreach (string message in new[] { foreign, "msg_missing" })
        {
            await using RlsContext context = fixture.OpenApplication();
            await using IDbContextTransaction transaction =
                await context.Database.BeginTransactionAsync();
            context.Add(
                new WebhookMessageSubjectRecord
                {
                    MessageId = message,
                    SubjectKey = "planted",
                }
            );
            // The insert passes: only the commit knows whether the message came.
            await context.SaveChangesAsync();
            await RefusedAsync(
                $"The commit of a subject row for the message {(message == foreign ? "of another scope" : "that does not exist")}",
                "names no message of the current scope",
                () => transaction.CommitAsync()
            );
        }

        Assert.Equal(
            0,
            await fixture.SeenByDispatcherAsync(context =>
                context
                    .Set<WebhookMessageSubjectRecord>()
                    .CountAsync(row => row.SubjectKey == "planted")
            )
        );
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task ServerAPublicationJoinsTheTransactionOfTheHost()
    {
        if (TestServer.UsesSqlServer)
        {
            return;
        }
        await using Fixture fixture = await Fixture.CreateAsync();
        IWebhookWriter writer =
            fixture.Application.GetRequiredService<IWebhookWriter>();

        // The scope of the flow, set when the connection opens.
        ScopeSetting.Scope = A;
        await PublishAsync(local: null, A, commit: true);
        // No scope in the flow: the transaction sets its own.
        ScopeSetting.Scope = null;
        await PublishAsync(local: B, B, commit: true);
        // A rollback leaves neither row.
        await PublishAsync(local: B, B, commit: false);
        // The scope of the transaction wins over the one of the flow.
        ScopeSetting.Scope = A;
        await PublishAsync(local: B, B, commit: true);
        // Another scope than the one that is set, and none at all: the
        // invoice goes too.
        await RefusedAsync(
            "A publication for B with scope A",
            PolicyRefusal,
            () => PublishAsync(local: null, B, commit: true)
        );
        ScopeSetting.Scope = null;
        await RefusedAsync("A publication without a scope", PolicyRefusal, () =>
            PublishAsync(local: null, A, commit: true)
        );

        Assert.Equal(
            [A, B, B],
            await fixture.SeenByDispatcherAsync(context =>
                context
                    .Set<WebhookMessageRecord>()
                    .OrderBy(row => row.Scope)
                    .Select(row => row.Scope)
                    .ToArrayAsync()
            )
        );
        await using RlsContext invoices = fixture.OpenApplication();
        Assert.Equal(3, await invoices.Invoices.CountAsync());

        async Task PublishAsync(string? local, string scope, bool commit)
        {
            await using RlsContext context = fixture.OpenApplication();
            await using IDbContextTransaction transaction =
                await context.Database.BeginTransactionAsync();
            if (local is not null)
            {
                await context.Database.ExecuteSqlAsync(
                    $"SELECT set_config('app.webhook_scope', {local}, true)"
                );
            }
            context.Add(new Fixture.Invoice { Id = Guid.NewGuid() });
            WebhookPublishResult result = await writer.PublishAsync(
                fixture.Event(scope, Fixture.SubjectOf(scope)),
                context
            );
            Assert.False(result.Duplicate);
            await context.SaveChangesAsync();
            if (commit)
            {
                await transaction.CommitAsync();
            }
            else
            {
                await transaction.RollbackAsync();
            }
        }
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task ServerManagementWorksInItsScopeAndFindsNothingOutsideIt()
    {
        if (TestServer.UsesSqlServer)
        {
            return;
        }
        await using Fixture fixture = await Fixture.CreateAsync();
        IWebhookSubscriptions service = fixture.Subscriptions;
        IWebhookPublisher publisher =
            fixture.Application.GetRequiredService<IWebhookPublisher>();
        IWebhookSecretResealer resealer =
            fixture.Application.GetRequiredService<IWebhookSecretResealer>();
        (Guid id, Guid other) = await fixture.SeedAsync();
        await fixture.PassAsync();

        ScopeSetting.Scope = A;
        Assert.Equal(id, Assert.Single(await service.ListAsync(A, default)).Id);
        WebhookSubscription current = (await service.GetAsync(A, id, default))!;
        current = await service.UpdateAsync(
            A,
            id,
            Fixture.Request(A) with
            {
                Description = "billing",
            },
            current.Version,
            default
        );
        current = await service.SetEnabledAsync(
            A,
            id,
            false,
            current.Version,
            default
        );
        current = await service.SetEnabledAsync(
            A,
            id,
            true,
            current.Version,
            default
        );
        await service.RotateSecretAsync(A, id, null, default);
        Assert.Equal(
            new WebhookSecretReseal(2, 0),
            await resealer.ResealAsync(A, default)
        );
        await service.ExpireSecretAsync(
            A,
            id,
            Assert.Single(current.Secrets).Id,
            default
        );
        // One statement and no transaction: a message without subjects.
        WebhookEvent plain = fixture.Event(A);
        Assert.False((await publisher.PublishAndSaveAsync(plain)).Duplicate);
        Assert.True((await publisher.PublishAndSaveAsync(plain)).Duplicate);
        Guid test = await service.SendTestAsync(A, id, default);
        await fixture.PassAsync();
        WebhookDeliveryPage page = await service.ListDeliveriesAsync(
            A,
            id,
            new WebhookDeliveryFilter(),
            null,
            default
        );
        Assert.Equal(3, page.Items.Count);
        Assert.All(page.Items, item =>
            Assert.True(
                item.State == WebhookDeliveryState.Delivered,
                $"A delivery is {item.State}. {fixture.Failures}"
            )
        );
        Guid sent = page.Items.First(item => item.Id != test).Id;
        Assert.Single(
            (await service.GetDeliveryAsync(A, sent, default))!.Attempts
        );
        await service.RedeliverAsync(A, sent, default);
        await fixture.PassAsync();
        Assert.Equal(
            2,
            (await service.GetDeliveryAsync(A, sent, default))!.Attempts.Count
        );
        Assert.Equal(
            2,
            (
                await service.RecoverAsync(
                    A,
                    id,
                    fixture.Clock.GetUtcNow() - TimeSpan.FromDays(1),
                    false,
                    default
                )
            ).Skipped
        );

        // A caller that passes A while the flow is in B, or in no scope.
        foreach (string? flow in new[] { B, null })
        {
            ScopeSetting.Scope = flow;
            Assert.Empty(await service.ListAsync(A, default));
            Assert.Null(await service.GetAsync(A, id, default));
            Assert.Null(await service.GetDeliveryAsync(A, sent, default));
            Assert.Equal(
                WebhookErrors.NotFound,
                (
                    await Assert.ThrowsAsync<WebhookException>(() =>
                        service.DeleteAsync(A, id, default)
                    )
                ).Code
            );
            // As the guide says: the refused insert looks like a lost race.
            Assert.Equal(
                WebhookErrors.Conflict,
                (
                    await Assert.ThrowsAsync<WebhookException>(() =>
                        service.CreateAsync(A, Fixture.Request(A), default)
                    )
                ).Code
            );
            await RefusedAsync(
                "A publication for A outside its scope",
                PolicyRefusal,
                () => publisher.PublishAndSaveAsync(fixture.Event(A))
            );
            Assert.Equal(
                new WebhookSecretReseal(0, 0),
                await resealer.ResealAsync(A, default)
            );
            await service.PurgeScopeAsync(A, default);
        }
        ScopeSetting.Scope = A;
        Assert.Equal(id, Assert.Single(await service.ListAsync(A, default)).Id);

        await service.DeleteAsync(A, id, default);
        Assert.Empty(await service.ListAsync(A, default));
        await service.PurgeScopeAsync(A, default);
        Dictionary<string, ILookup<string, string>> left = await ReadAllAsync(
            fixture.OpenDelivery
        );
        foreach (TableCase table in Tables)
        {
            Assert.True(
                !left[table.Name].Contains(A) && left[table.Name].Contains(B),
                $"After the purge of A, {table.Name} has {left[table.Name][A].Count()} rows of A and {left[table.Name][B].Count()} of B."
            );
        }
        ScopeSetting.Scope = B;
        Assert.Equal(
            other,
            Assert.Single(await service.ListAsync(B, default)).Id
        );
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task ServerTheDispatcherDeliversAndRetainsForEveryScope()
    {
        if (TestServer.UsesSqlServer)
        {
            return;
        }
        await using Fixture fixture = await Fixture.CreateAsync();
        (Guid a, Guid b) = await fixture.SeedAsync();
        foreach ((string scope, Guid id) in new[] { (A, a), (B, b) })
        {
            ScopeSetting.Scope = scope;
            await fixture.Subscriptions.RotateSecretAsync(
                scope,
                id,
                null,
                default
            );
        }
        ScopeSetting.Scope = null;

        // The first attempt of B fails, which also writes to its subscription.
        fixture.Receiver.Answer = request => new ReceiverAnswer(
            request.Path.Contains(B, StringComparison.Ordinal) ? 500 : 200
        );
        await fixture.PassAsync();
        Assert.True(
            fixture.Receiver.Requests.Count == 2,
            $"The dispatcher sent {fixture.Receiver.Requests.Count} requests, not one for each scope. {fixture.Failures}"
        );
        Assert.Equal(
            1,
            await fixture.SeenByDispatcherAsync(context =>
                context
                    .Set<WebhookSubscriptionRecord>()
                    .Where(row => row.Id == b)
                    .Select(row => row.FailureCount)
                    .SingleAsync()
            )
        );
        fixture.Receiver.Answer = _ => new ReceiverAnswer(200);
        fixture.Clock.Advance(TimeSpan.FromHours(1));
        await fixture.PassAsync();
        var deliveries = await fixture.SeenByDispatcherAsync(context =>
            context
                .Set<WebhookDeliveryRecord>()
                .OrderBy(row => row.Scope)
                .Select(row => new
                {
                    row.Scope,
                    row.State,
                    row.Attempts,
                })
                .ToArrayAsync()
        );
        Assert.True(
            deliveries.Select(row => row.Scope).SequenceEqual([A, B])
                && deliveries.All(row =>
                    row.State == WebhookDeliveryState.Delivered
                ),
            $"Expected one delivered row for each scope, got {string.Join("; ", deliveries.Select(row => row.ToString()))}. {fixture.Failures}"
        );
        Assert.Equal(1, deliveries[0].Attempts);
        Assert.Equal(2, deliveries[1].Attempts);

        // Past the retention and the overlap of the rotated secrets.
        fixture.Clock.Advance(TimeSpan.FromDays(15));
        await fixture.PassAsync();
        Dictionary<string, ILookup<string, string>> left = await ReadAllAsync(
            fixture.OpenDelivery
        );
        foreach (TableCase table in Tables)
        {
            int expected = table.Name
                is "webhook_subscriptions"
                    or "webhook_secrets"
                    or "webhook_scope_groups"
                ? 1
                : 0;
            foreach (string scope in new[] { A, B })
            {
                int count = left[table.Name][scope].Count();
                Assert.True(
                    count == expected,
                    $"After the retention {table.Name} has {count} rows of {scope}, not {expected}. {fixture.Failures}"
                );
            }
        }

        // What its grants do not allow.
        await RefusedAsync(
            "The insert of a subscription by the dispatcher",
            GrantRefusal,
            async () =>
            {
                await using RlsContext context = fixture.OpenDelivery();
                context.Add(Forged(A)[0].Row);
                await context.SaveChangesAsync();
            }
        );
        await RefusedAsync(
            "The update of a secret by the dispatcher",
            GrantRefusal,
            async () =>
            {
                await using RlsContext context = fixture.OpenDelivery();
                await context.Database.ExecuteSqlRawAsync(
                    """UPDATE webhooks.webhook_secrets SET "Protected" = 'x'"""
                );
            }
        );
        await RefusedAsync(
            "The update of a group by the dispatcher",
            GrantRefusal,
            async () =>
            {
                await using RlsContext context = fixture.OpenDelivery();
                await context.Database.ExecuteSqlRawAsync(
                    """UPDATE webhooks.webhook_scope_groups SET "Group" = 'x'"""
                );
            }
        );
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task ServerAnErasureNeedsTheDispatcherRole()
    {
        if (TestServer.UsesSqlServer)
        {
            return;
        }
        const string subject = "account-in-both";
        await using Fixture fixture = await Fixture.CreateAsync();
        await fixture.SeedAsync();
        foreach (string scope in new[] { A, B })
        {
            ScopeSetting.Scope = scope;
            await fixture
                .Application.GetRequiredService<IWebhookPublisher>()
                .PublishAndSaveAsync(fixture.Event(scope, subject));
        }
        ScopeSetting.Scope = null;
        await fixture.PassAsync();

        // The guide warns about this one: done, with nothing deleted.
        Assert.Equal(0, await EraseAsync(fixture.Application));
        Assert.Equal(4, await MessagesAsync());
        Assert.Equal(2, await EraseAsync(fixture.Delivery));
        Assert.Equal(2, await MessagesAsync());

        Task<int> MessagesAsync() =>
            fixture.SeenByDispatcherAsync(context =>
                context.Set<WebhookMessageRecord>().CountAsync()
            );

        async Task<int> EraseAsync(IServiceProvider process)
        {
            ImmutableArray<SubjectErasureStoreReport> reports = await process
                .GetServices<ISubjectErasureStore>()
                .Single(store => store.Name == "tasselli.webhooks")
                .EraseAsync(
                    new(
                        Guid.NewGuid(),
                        "test",
                        "user",
                        subject,
                        fixture.Clock.GetUtcNow()
                    ),
                    default
                );
            SubjectErasureStoreReport report = Assert.Single(reports);
            Assert.True(
                report.Outcome == SubjectErasureOutcome.Done,
                $"The erasure answered {report.Outcome}. {fixture.Failures}"
            );
            return report.Deleted;
        }
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task ServerAPooledConnectionCarriesNoScopeToItsNextUse()
    {
        if (TestServer.UsesSqlServer)
        {
            return;
        }
        await using Fixture fixture = await Fixture.CreateAsync();
        await fixture.SeedAsync();

        // One connection that keeps its settings: only the interceptor stands
        // between two uses. Its own data source, because a test that deletes
        // its database clears the pools of every connection string.
        await using var kept = NpgsqlDataSource.Create(
            fixture.ConnectionString(fixture.AppRole, builder =>
            {
                builder.MaxPoolSize = 1;
                builder.NoResetOnClose = true;
            })
        );
        var servers = new HashSet<int>();
        foreach (string? scope in new[] { A, null, B, "", A })
        {
            ScopeSetting.Scope = scope;
            await using var context = new RlsContext(
                new DbContextOptionsBuilder<RlsContext>()
                    .UseNpgsql(kept)
                    .AddInterceptors(new ScopeSetting())
                    .Options
            );
            string[] seen = await context
                .Set<WebhookMessageRecord>()
                .Select(row => row.Scope)
                .ToArrayAsync();
            string[] expected = string.IsNullOrEmpty(scope) ? [] : [scope];
            AssertRows(
                $"The pooled connection with scope '{scope ?? "null"}'",
                expected,
                seen
            );
            servers.Add(await ServerAsync(context));
        }
        Assert.True(
            servers.Count == 1,
            "The uses did not share one connection, so they prove nothing."
        );

        // Npgsql's own reset, with a context that has no interceptor.
        await using var reset = NpgsqlDataSource.Create(
            fixture.ConnectionString(fixture.AppRole, builder =>
            {
                builder.MaxPoolSize = 1;
                builder.ApplicationName = "reset";
            })
        );
        ScopeSetting.Scope = A;
        int first;
        await using (
            var context = new RlsContext(
                new DbContextOptionsBuilder<RlsContext>()
                    .UseNpgsql(reset)
                    .AddInterceptors(new ScopeSetting())
                    .Options
            )
        )
        {
            Assert.Equal(
                1,
                await context.Set<WebhookMessageRecord>().CountAsync()
            );
            first = await ServerAsync(context);
        }
        await using var bare = new RlsContext(
            new DbContextOptionsBuilder<RlsContext>().UseNpgsql(reset).Options
        );
        Assert.Equal(0, await bare.Set<WebhookMessageRecord>().CountAsync());
        Assert.Equal(first, await ServerAsync(bare));

        static Task<int> ServerAsync(RlsContext context) =>
            context
                .Database.SqlQuery<int>(
                    $"""SELECT pg_backend_pid() AS "Value" """
                )
                .SingleAsync();
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task ServerReceiptsBelongToTheReceiverRoleAlone()
    {
        if (TestServer.UsesSqlServer)
        {
            return;
        }
        await using Fixture fixture = await Fixture.CreateAsync();
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<TimeProvider>(fixture.Clock);
        services.AddDbContextFactory<Fixture.ReceiptsContext>(options =>
            options.UseNpgsql(fixture.ConnectionString(fixture.ReceiverRole))
        );
        services.AddTasselliWebhookReceipts<Fixture.ReceiptsContext>();
        await using ServiceProvider provider = services.BuildServiceProvider();
        IWebhookReceiptStore store =
            provider.GetRequiredService<IWebhookReceiptStore>();
        var lease = TimeSpan.FromMinutes(1);

        foreach (string partition in new[] { A, B })
        {
            var key = new WebhookReceiptKey("billing", partition, "msg-1");
            WebhookReceiptClaim claim = await store.ClaimAsync(
                key,
                lease,
                default
            );
            Assert.Equal(WebhookReceiptOutcome.Claimed, claim.Outcome);
            await store.CompleteAsync(
                key,
                claim.LeaseToken,
                fixture.Clock.GetUtcNow() + TimeSpan.FromHours(1),
                default
            );
            Assert.Equal(
                WebhookReceiptOutcome.Processed,
                (await store.ClaimAsync(key, lease, default)).Outcome
            );
            var refused = new WebhookReceiptKey("billing", partition, "msg-2");
            claim = await store.ClaimAsync(refused, lease, default);
            await store.ReleaseAsync(refused, claim.LeaseToken, default);
        }

        ScopeSetting.Scope = A;
        foreach (
            Func<RlsContext> open in new Func<RlsContext>[]
            {
                fixture.OpenApplication,
                fixture.OpenDelivery,
            }
        )
        {
            await RefusedAsync(
                "A read of the receipts by another role",
                GrantRefusal,
                async () =>
                {
                    await using RlsContext context = open();
                    await context.Set<WebhookReceiptRecord>().CountAsync();
                }
            );
        }
        await RefusedAsync(
            "A read of the subscriptions by the receiver role",
            GrantRefusal,
            async () =>
            {
                await using var context = new RlsContext(
                    new DbContextOptionsBuilder<RlsContext>()
                        .UseNpgsql(
                            fixture.ConnectionString(fixture.ReceiverRole)
                        )
                        .Options
                );
                await context.Set<WebhookSubscriptionRecord>().CountAsync();
            }
        );

        fixture.Clock.Advance(TimeSpan.FromHours(2));
        Assert.Equal(
            2,
            await provider
                .GetRequiredService<
                    EfWebhookReceiptStore<Fixture.ReceiptsContext>
                >()
                .PurgeAsync(1, default)
        );
    }

    // One row of each table with a scope, and what refuses it: the application
    // has no right to insert an attempt at all.
    private static (object Row, string Refusal)[] Forged(string scope) =>
        [
            (
                new WebhookSubscriptionRecord
                {
                    Id = Guid.NewGuid(),
                    Scope = scope,
                    Url = "http://hooks.example.com:8080/forged",
                    AllTypes = true,
                },
                PolicyRefusal
            ),
            (
                new WebhookSecretRecord
                {
                    Id = Guid.NewGuid(),
                    SubscriptionId = Guid.NewGuid(),
                    Scope = scope,
                    Protected = "forged",
                },
                PolicyRefusal
            ),
            (
                new WebhookScopeGroupRecord { Scope = scope, Group = "forged" },
                PolicyRefusal
            ),
            (
                new WebhookMessageRecord
                {
                    Id = "msg_" + Guid.NewGuid().ToString("N"),
                    Scope = scope,
                    Type = Fixture.Type,
                    SourceKey = "forged",
                    Sealed = [1],
                },
                PolicyRefusal
            ),
            (
                new WebhookDeliveryRecord
                {
                    Id = Guid.NewGuid(),
                    MessageId = "msg_forged",
                    SubscriptionId = Guid.NewGuid(),
                    Scope = scope,
                },
                PolicyRefusal
            ),
            (
                new WebhookAttemptRecord
                {
                    DeliveryId = Guid.NewGuid(),
                    Number = 1,
                    Scope = scope,
                },
                GrantRefusal
            ),
        ];

    // Both refusals are 42501, so the message tells a policy from a grant.
    private static async Task RefusedAsync(
        string what,
        string refusal,
        Func<Task> action
    )
    {
        Exception? error = await Record.ExceptionAsync(action);
        Exception? inner = error;
        while (inner is not null and not PostgresException)
        {
            inner = inner.InnerException;
        }
        Assert.True(
            inner
                is PostgresException
                {
                    SqlState: PostgresErrorCodes.InsufficientPrivilege,
                } refused
                && refused.MessageText.Contains(
                    refusal,
                    StringComparison.Ordinal
                ),
            $"{what} must be refused with 42501 and '{refusal}', but got: {(inner ?? error)?.Message ?? "no error"}"
        );
    }

    private static void AssertRows(
        string what,
        IEnumerable<string> expected,
        IEnumerable<string> actual
    )
    {
        string[] wanted = [.. expected.Order(StringComparer.Ordinal)];
        string[] found = [.. actual.Order(StringComparer.Ordinal)];
        Assert.True(
            wanted.SequenceEqual(found, StringComparer.Ordinal),
            string.Create(
                CultureInfo.InvariantCulture,
                $"{what}: expected {wanted.Length} rows, found {found.Length}.\nExpected: {string.Join("\n", wanted)}\nFound: {string.Join("\n", found)}"
            )
        );
    }

    // The rows of every table by scope, as the contexts of open see them.
    private static async Task<
        Dictionary<string, ILookup<string, string>>
    > ReadAllAsync(Func<RlsContext> open)
    {
        var rows = new Dictionary<string, ILookup<string, string>>();
        foreach (TableCase table in Tables)
        {
            await using RlsContext context = open();
            rows[table.Name] = await table.Read(context);
        }
        return rows;
    }

    private static TableCase Table<T>(string name, Func<T, string> scope)
        where T : class =>
        new(
            name,
            async context =>
                (await context.Set<T>().AsNoTracking().ToArrayAsync()).ToLookup(
                    scope,
                    row => JsonSerializer.Serialize(row)
                ),
            context => context.Set<T>().ExecuteDeleteAsync()
        );

    private sealed record TableCase(
        string Name,
        Func<RlsContext, Task<ILookup<string, string>>> Read,
        Func<RlsContext, Task<int>> Delete
    );
}
