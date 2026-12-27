using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Auditing;
using Tasselli.Auditing.EntityFrameworkCore;
using Tasselli.Integrations.Tests;
using Tasselli.Kernel.Security.Authorization;
using Tasselli.Tenancy;
using Tasselli.Tenancy.Rows;
using Tasselli.Workflows.EntityFrameworkCore;
using static Tasselli.Workflows.Tests.Helpdesk;

namespace Tasselli.Workflows.Tests;

// Drafts and publications, on SQLite and again on the test server.
internal static class WorkflowManagementScenarios
{
    public const string Other = "company:other";

    public static async Task A_draft_becomes_the_version_in_force(bool server)
    {
        await using HelpdeskHost<MainDb> host = await StartAsync(server);
        Guid id = await OnlyAsync(host);

        // Saved with its problems, each one with its place.
        WorkflowDetail saved = await SaveAsync(
            host,
            id,
            0,
            Drawing("new", "closed", "extra")
                .Replace("\"to-do\"", "\"later\"", StringComparison.Ordinal)
        );
        Assert.Equal(
            (1, true),
            (saved.Summary.Revision, saved.Summary.HasDraft)
        );
        Assert.Equal(
            [
                "Workflows.Problem.UnknownCategory $.states[0].category",
                "Workflows.Problem.UnknownCategory $.states[1].category",
                "Workflows.Problem.UnknownCategory $.states[2].category",
            ],
            Problems(saved.Draft)
        );
        Assert.Empty(saved.Current!.Problems);
        WorkflowException refused = await Assert.ThrowsAsync<WorkflowException>(
            () =>
                PublishAsync(host, id, 1)
        );
        Assert.Equal(WorkflowErrors.Invalid, refused.Code);
        Assert.Equal(3, refused.Problems.Count);
        Assert.Equal(("new", 1), await StartedAsync(host));

        string next = Drawing("extra", "new", "closed");
        await SaveAsync(host, id, 1, next);
        host.Clock.Advance(TimeSpan.FromMinutes(1));
        WorkflowVersion version = await PublishAsync(host, id, 2);

        Assert.Equal((2, host.Clock.GetUtcNow()), (version.Number, version.At));
        Assert.Equal(("extra", 2), await StartedAsync(host));
        WorkflowDetail detail = await GetAsync(host, id);
        Assert.Null(detail.Draft);
        Assert.Equal(next, detail.Current!.Definition.GetRawText());
        Assert.Equal(
            (version, 3, false),
            (
                detail.Summary.Version,
                detail.Summary.Revision,
                detail.Summary.HasDraft
            )
        );
        IReadOnlyList<WorkflowVersion> versions =
            await host.WithManagementAsync(management =>
                management.VersionsAsync(Scope, id, default)
            );
        Assert.Equal([2, 1], versions.Select(item => item.Number));
        Assert.Equal(version, versions[0]);
        Assert.Equal(
            Drawing("new", "closed"),
            (
                await host.WithManagementAsync(management =>
                    management.VersionAsync(Scope, id, 1, default)
                )
            ).GetRawText()
        );
        Assert.Equal(
            WorkflowErrors.NotFound,
            await CodeAsync(host, management =>
                management.VersionAsync(Scope, id, 3, default)
            )
        );
    }

    public static async Task An_old_revision_changes_nothing(bool server)
    {
        await using HelpdeskHost<MainDb> host = await StartAsync(server);
        Guid id = await OnlyAsync(host);
        string mine = Drawing("new", "closed", "mine");
        string yours = Drawing("new", "closed", "yours");
        await SaveAsync(host, id, 0, mine);

        Assert.Equal(
            WorkflowErrors.DraftChanged,
            await CodeAsync(() => SaveAsync(host, id, 0, yours))
        );
        // The same call again, after its answer was lost.
        Assert.Equal(1, (await SaveAsync(host, id, 0, mine)).Summary.Revision);
        foreach (int revision in new[] { 0, 2 })
        {
            Assert.Equal(
                WorkflowErrors.DraftChanged,
                await CodeAsync(() => PublishAsync(host, id, revision))
            );
            Assert.Equal(
                WorkflowErrors.DraftChanged,
                await CodeAsync(() => DiscardAsync(host, id, revision))
            );
        }
        WorkflowDetail detail = await GetAsync(host, id);
        Assert.Equal(mine, detail.Draft!.Definition.GetRawText());
        Assert.Equal(1, detail.Summary.Version!.Number);

        await DiscardAsync(host, id, 1);
        detail = await GetAsync(host, id);
        Assert.Null(detail.Draft);
        Assert.Equal(2, detail.Summary.Revision);
        // Nothing to throw away is no error, and nothing to publish is one.
        await DiscardAsync(host, id, 2);
        Assert.Equal(
            WorkflowErrors.DraftChanged,
            await CodeAsync(() => PublishAsync(host, id, 2))
        );
    }

    // Both found the draft without problems before either of them wrote.
    public static async Task Two_publications_at_once(bool server)
    {
        var gate = new GateRoles();
        await using HelpdeskHost<MainDb> host = await StartAsync(server, gate);
        Guid id = await OnlyAsync(host);
        await SaveAsync(host, id, 0, Drawing("new", "closed", "extra"));
        gate.Meet(2);

        string[] results = await Task.WhenAll(
            Enumerable
                .Range(0, 2)
                .Select(async _ =>
                {
                    try
                    {
                        WorkflowVersion version = await PublishAsync(
                            host,
                            id,
                            1
                        );
                        return "version " + version.Number;
                    }
                    catch (WorkflowException exception)
                    {
                        return exception.Code;
                    }
                })
        );

        Assert.Equal(
            ["version 2", WorkflowErrors.DraftChanged],
            results.OrderDescending(StringComparer.Ordinal)
        );
        await using MainDb db = host.Context();
        Assert.Equal(2, await db.Set<WorkflowVersionRecord>().CountAsync());
    }

    // A person confirmed one draft, and another one was saved while it was being checked.
    public static async Task A_draft_saved_during_a_publication(bool server)
    {
        var gate = new GateRoles();
        await using HelpdeskHost<MainDb> host = await StartAsync(server, gate);
        Guid id = await OnlyAsync(host);
        await SaveAsync(host, id, 0, Drawing("new", "closed", "seen"));
        string unseen = Drawing("new", "closed", "unseen");
        gate.Between = () => SaveAsync(host, id, 1, unseen);

        Assert.Equal(
            WorkflowErrors.DraftChanged,
            await CodeAsync(() => PublishAsync(host, id, 1))
        );

        WorkflowDetail detail = await GetAsync(host, id);
        Assert.Equal(1, detail.Summary.Version!.Number);
        Assert.Equal(unseen, detail.Draft!.Definition.GetRawText());
    }

    public static async Task A_published_state_that_the_draft_lacks(bool server)
    {
        await using HelpdeskHost<MainDb> host = await StartAsync(server);
        Guid id = await OnlyAsync(host);

        WorkflowDetail saved = await SaveAsync(host, id, 0, Drawing("new"));

        Assert.Equal(
            ["Workflows.Problem.RemovedState $.states"],
            Problems(saved.Draft)
        );
        Assert.Contains(
            "'closed'",
            saved.Draft!.Problems[0].Description,
            StringComparison.Ordinal
        );
        Assert.Equal(
            WorkflowErrors.Invalid,
            await CodeAsync(() => PublishAsync(host, id, 1))
        );

        await SaveAsync(host, id, 1, Drawing("new", "closed!"));
        await PublishAsync(host, id, 2);
        // A retired state is a published one too.
        Assert.Equal(
            ["Workflows.Problem.RemovedState $.states"],
            Problems((await SaveAsync(host, id, 3, Drawing("new"))).Draft)
        );
    }

    public static async Task The_first_workflow_of_a_variant(bool server)
    {
        await using HelpdeskHost<MainDb> host = await StartAsync(server);

        WorkflowDetail created = await CreateAsync(host, "bug");
        Guid id = created.Summary.Id;
        Assert.Equal(
            ("bug", null, 1, true),
            (
                created.Summary.Variant,
                created.Summary.Version,
                created.Summary.Revision,
                created.Summary.HasDraft
            )
        );
        Assert.Null(created.Current);
        Assert.Equal(
            Drawing("new", "closed"),
            created.Draft!.Definition.GetRawText()
        );
        Assert.Empty(created.Draft.Problems);
        Assert.Equal(id, (await CreateAsync(host, "bug")).Summary.Id);

        // Its entities are in the states of the other workflow, which decides until the publication.
        string own = Drawing("mine", "new", "closed");
        Assert.Equal(
            ["Workflows.Problem.RemovedState $.states"],
            Problems(
                (await SaveAsync(host, id, 1, Drawing("mine", "new"))).Draft
            )
        );
        Assert.Equal(
            WorkflowErrors.Invalid,
            await CodeAsync(() => PublishAsync(host, id, 2))
        );
        await SaveAsync(host, id, 2, own);
        Assert.Equal(("new", 1), await StartedAsync(host, "bug"));

        Assert.Equal(1, (await PublishAsync(host, id, 3)).Number);
        Assert.Equal(("mine", 1), await StartedAsync(host, "bug"));
        Assert.Equal(("new", 1), await StartedAsync(host));

        // From here on it has states of its own to keep.
        Assert.Equal(
            ["Workflows.Problem.RemovedState $.states"],
            Problems(
                (await SaveAsync(host, id, 4, Drawing("new", "closed"))).Draft
            )
        );
        await DiscardAsync(host, id, 5);
        Assert.Equal(id, (await CreateAsync(host, "bug")).Summary.Id);

        // Without a version nothing is left when the draft goes.
        Guid gone = (await CreateAsync(host, "task")).Summary.Id;
        await DiscardAsync(host, gone, 1);
        Assert.Equal(
            WorkflowErrors.NotFound,
            await CodeAsync(() => GetAsync(host, gone))
        );
        Assert.NotEqual(gone, (await CreateAsync(host, "task")).Summary.Id);
        Assert.Equal(
            [null, "bug", "task"],
            (await ListAsync(host, Scope)).Select(item => item.Variant)
        );
    }

    // The workflow without variant gets a state, and entities of the variant enter it, while the variant is checked.
    public static async Task A_state_published_beside_a_new_variant(bool server)
    {
        var gate = new GateRoles();
        await using HelpdeskHost<MainDb> host = await StartAsync(server, gate);
        Guid shared = await OnlyAsync(host);
        await SaveAsync(host, shared, 0, Drawing("new", "closed", "extra"));
        Guid id = (await CreateAsync(host, "bug")).Summary.Id;
        gate.Between = () => PublishAsync(host, shared, 1);

        Assert.Equal(
            WorkflowErrors.DraftChanged,
            await CodeAsync(() => PublishAsync(host, id, 1))
        );

        WorkflowDetail detail = await GetAsync(host, id);
        Assert.Null(detail.Summary.Version);
        Assert.Equal(
            ["Workflows.Problem.RemovedState $.states"],
            Problems(detail.Draft)
        );
    }

    // The same for a seed of a variant that nobody is drawing: it is checked again.
    public static async Task A_state_published_beside_a_seed(bool server)
    {
        var gate = new GateRoles();
        await using HelpdeskHost<MainDb> host = await StartAsync(server, gate);
        Guid shared = await OnlyAsync(host);
        await SaveAsync(host, shared, 0, Drawing("new", "closed", "extra"));
        gate.Between = () => PublishAsync(host, shared, 1);

        WorkflowException refused = await Assert.ThrowsAsync<WorkflowException>(
            () =>
                host.SeedAsync(Drawing("new", "closed"), "bug")
        );

        Assert.Equal(
            [WorkflowProblems.RemovedState],
            refused.Problems.Select(problem => problem.Code)
        );
        Assert.Single(await ListAsync(host, Scope));

        // One that has the new state is published at the second attempt.
        string[] states = ["new", "closed", "extra", "more"];
        await SaveAsync(host, shared, 2, Drawing(states));
        gate.Between = () => PublishAsync(host, shared, 3);
        Assert.True(await host.SeedAsync(Drawing(["mine", .. states]), "bug"));
        Assert.Null(gate.Between);
        Assert.Equal(("mine", 1), await StartedAsync(host, "bug"));
        Assert.Equal(("new", 3), await StartedAsync(host));
    }

    public static async Task A_variant_created_twice_at_once(bool server)
    {
        var gate = new SeedGate();
        await using HelpdeskHost<MainDb> host = await StartAsync(
            server,
            after: services =>
                services.ConfigureDbContext<MainDb>(options =>
                    options.AddInterceptors(gate)
                )
        );
        WorkflowDetail? first = null;
        gate.Between = async () => first = await CreateAsync(host, "bug");

        WorkflowDetail second = await CreateAsync(host, "bug");

        Assert.Equal(first!.Summary, second.Summary);
    }

    public static async Task What_cannot_be_created(bool server)
    {
        await using HelpdeskHost<MainDb> host = await StartAsync(
            server,
            after: services =>
                services.AddSingleton<IWorkflowVariants>(new TestVariants()),
            options: options => options.MaximumWorkflows = 2
        );

        async Task<string> RefusedAsync(
            string variant,
            string kind = "ticket",
            string scope = Scope
        ) => await CodeAsync(() => CreateAsync(host, variant, kind, scope));

        Assert.Equal(WorkflowErrors.InvalidRequest, await RefusedAsync(""));
        Assert.Equal(WorkflowErrors.InvalidRequest, await RefusedAsync("a b"));
        // Not one the host offers, and a kind that has none.
        Assert.Equal(WorkflowErrors.InvalidRequest, await RefusedAsync("BUG"));
        Assert.Equal(
            WorkflowErrors.InvalidRequest,
            await RefusedAsync("bug", "order")
        );
        Assert.Equal(
            WorkflowErrors.NotFound,
            await RefusedAsync("bug", "unknown")
        );
        Assert.Equal(
            WorkflowErrors.NotFound,
            await RefusedAsync("bug", scope: "tasselli:account")
        );
        Assert.Equal(
            WorkflowErrors.NotConfigured,
            await RefusedAsync("bug", scope: Other)
        );
        await CreateAsync(host, "bug");
        Assert.Equal(WorkflowErrors.LimitReached, await RefusedAsync("task"));
        Assert.Equal(2, (await ListAsync(host, Scope)).Count);
    }

    // Two scopes in one database, and one that differs only in case.
    public static async Task Scopes_in_one_shared_database(bool server)
    {
        await using HelpdeskHost<MainDb> host = await StartAsync(server);
        Assert.True(await host.SeedAsync(Drawing("a"), scope: Other));
        Assert.True(await host.SeedAsync(Drawing("a"), scope: "company:ACME"));

        await RefuseForeignAsync(host, Other, "company:ACME", "company:none");
    }

    public static async Task Scopes_in_databases_of_their_own(bool server)
    {
        await using HelpdeskHost<MainDb> second = await StartAsync(server);
        HelpdeskHost<MainDb>? first = null;
        await using HelpdeskHost<MainDb> host = await StartAsync(
            server,
            after: services =>
                services.AddSingleton<ITenantDatabaseRouter>(
                    new FakeTenantRouter(0, 1)
                    {
                        Scope = scope =>
                            scope switch
                            {
                                Scope => 0,
                                Other => 1,
                                _ => null,
                            },
                        Open = (database, _, _) =>
                            ValueTask.FromResult<DbContext>(
                                (
                                    database.Index == 0 ? first! : second
                                ).Context()
                            ),
                    }
                ),
            seed: false
        );
        first = host;
        Assert.True(await host.SeedAsync(Drawing("new", "closed")));
        Assert.True(await host.SeedAsync(Drawing("a"), scope: Other));

        await RefuseForeignAsync(host, Other, "company:none");
        Assert.Equal(
            WorkflowErrors.NotFound,
            await CodeAsync(() => ListAsync(host, "company:none"))
        );
        await using MainDb db = second.Context();
        Assert.Equal(
            [Scope, Other],
            await db.Set<WorkflowRecord>()
                .OrderBy(row => row.Scope)
                .Select(row => row.Scope)
                .ToArrayAsync()
        );
    }

    // With the rows of every tenant in one database, and the filter on them.
    public static async Task A_publication_with_rows_of_tenants(bool server)
    {
        await using HelpdeskHost<RowsDb> host =
            await HelpdeskHost<RowsDb>.CreateAsync(
                new HelpdeskSetup
                {
                    Server = server,
                    Seed = false,
                    After = services =>
                        services.AddTasselliTenantRows<RowsDb>(),
                }
            );
        Assert.True(await host.SeedAsync(Drawing("new")));
        Assert.True(await host.SeedAsync(Drawing("new"), scope: Other));

        WorkflowVersion version = await host.WithManagementAsync(
            async management =>
            {
                Guid id = (await management.ListAsync(Scope, default))[0].Id;
                await management.SaveDraftAsync(
                    Scope,
                    id,
                    0,
                    Json(Drawing("new", "more")),
                    default
                );
                return await management.PublishAsync(Scope, id, 1, default);
            }
        );

        Assert.Equal(2, version.Number);
        Assert.Equal(
            1,
            (
                await host.WithManagementAsync(management =>
                    management.ListAsync(Other, default)
                )
            )[0]
                .Version!
                .Number
        );
    }

    public static async Task A_seed_keeps_the_draft_of_a_variant(bool server)
    {
        await using HelpdeskHost<MainDb> host = await StartAsync(server);
        Guid id = (await CreateAsync(host, "bug")).Summary.Id;
        string seeded = Drawing("seeded", "new", "closed");

        Assert.True(await host.SeedAsync(seeded, "bug"));
        Assert.False(await host.SeedAsync(Drawing("again"), "bug"));

        Assert.Equal(("seeded", 1), await StartedAsync(host, "bug"));
        WorkflowDetail detail = await GetAsync(host, id);
        Assert.Equal(seeded, detail.Current!.Definition.GetRawText());
        Assert.Equal(
            Drawing("new", "closed"),
            detail.Draft!.Definition.GetRawText()
        );
        // The draft has to keep the states that entities can be in by now.
        Assert.Equal(
            ["Workflows.Problem.RemovedState $.states"],
            Problems(detail.Draft)
        );
        await SaveAsync(
            host,
            id,
            detail.Summary.Revision,
            Drawing("new", "closed", "seeded!")
        );
        Assert.Equal(
            2,
            (await PublishAsync(host, id, detail.Summary.Revision + 1)).Number
        );
    }

    public static async Task Two_seeds_over_a_draft(bool server)
    {
        var gate = new GateRoles();
        await using HelpdeskHost<MainDb> host = await StartAsync(server, gate);
        Guid id = (await CreateAsync(host, "bug")).Summary.Id;
        gate.Meet(2);

        bool[] published = await Task.WhenAll(
            host.SeedAsync(Drawing("one", "new", "closed"), "bug"),
            host.SeedAsync(Drawing("two", "new", "closed"), "bug")
        );

        Assert.Single(published, item => item);
        Assert.Equal(
            (published[0] ? "one" : "two", 1),
            await StartedAsync(host, "bug")
        );
        Assert.Single(
            await host.WithManagementAsync(management =>
                management.VersionsAsync(Scope, id, default)
            )
        );
    }

    // A draft is thrown away while a seed goes on over it, and the seed publishes all the same.
    public static async Task A_draft_thrown_away_during_a_seed(bool server)
    {
        var gate = new GateRoles();
        await using HelpdeskHost<MainDb> host = await StartAsync(server, gate);
        Guid id = (await CreateAsync(host, "bug")).Summary.Id;
        gate.Between = () => DiscardAsync(host, id, 1);

        Assert.True(
            await host.SeedAsync(Drawing("seeded", "new", "closed"), "bug")
        );

        Assert.Equal(("seeded", 1), await StartedAsync(host, "bug"));
    }

    public static async Task The_audit_of_a_workflow(bool server)
    {
        await using HelpdeskHost<MainDb> host = await StartAsync(
            server,
            after: services => services.AddTasselliAuditTrail<MainDb>(),
            seed: false
        );
        IAuditScope audits = host.Services.GetRequiredService<IAuditScope>();

        // Without an actor nothing is published, and what does nothing needs none.
        AuditException missing = await Assert.ThrowsAsync<AuditException>(() =>
            host.SeedAsync(Drawing("new"))
        );
        Assert.Equal(AuditErrorCodes.ActorMissing, missing.Code);
        Guid id;
        using (audits.RunAs(new AuditActor("anna", AuditActorKind.User)))
        {
            Assert.True(await host.SeedAsync(Drawing("new")));
            id = await OnlyAsync(host);
            await SaveAsync(host, id, 0, Drawing("new", "more"));
            await PublishAsync(host, id, 1);
            Guid variant = (await CreateAsync(host, "bug")).Summary.Id;
            await PublishAsync(host, variant, 1);
        }
        Assert.False(await host.SeedAsync(Drawing("new")));
        await SaveAsync(host, id, 2, Drawing("new", "more", "again"));
        await Assert.ThrowsAsync<AuditException>(() =>
            PublishAsync(host, id, 3)
        );
        await Assert.ThrowsAsync<AuditException>(() => RemoveAsync(host));
        Assert.Equal(("new", 2), await StartedAsync(host));
        using (audits.RunAs(new AuditActor("anna", AuditActorKind.User)))
        {
            await RemoveAsync(host);
        }

        await using MainDb db = host.Context();
        List<AuditEntryRecord> entries = await db.Set<AuditEntryRecord>()
            .Where(entry => entry.EntityType == "tasselli.workflow")
            .ToListAsync();
        Assert.All(entries, entry =>
            Assert.Equal("anna", entry.PerformedByKey)
        );
        Assert.Equal(
            [
                "workflows.published Created",
                "workflows.published Modified",
                "workflows.removed Deleted",
                "workflows.removed Deleted",
                "workflows.seeded Created",
            ],
            entries
                .Select(entry => entry.ReasonCode + " " + entry.Action)
                .Order(StringComparer.Ordinal)
        );
        AuditEntryRecord published = Assert.Single(entries, entry =>
            entry.Action == AuditAction.Modified
        );
        Assert.Equal(id.ToString("D"), published.EntityKey);
        Assert.All(entries, entry =>
            Assert.Equal(
                entry.Action != AuditAction.Deleted,
                entry.Payload.Contains(
                    "definition-sha256",
                    StringComparison.Ordinal
                )
            )
        );
        string fingerprint = Convert.ToHexStringLower(
            SHA256.HashData(Encoding.UTF8.GetBytes(Drawing("new", "more")))
        );
        Assert.Equal(
            $$"""[{"name":"definition-sha256","new":"{{fingerprint}}"},{"name":"kind","old":"ticket","new":"ticket"},{"name":"scope","old":"company:acme","new":"company:acme"},{"name":"version","old":1,"new":2}]""",
            published.Payload
        );
        Assert.Empty(await db.Set<WorkflowVersionRecord>().ToListAsync());
    }

    // The answer of the commit is lost, and the strategy runs the publication again.
    public static async Task A_commit_whose_answer_is_lost()
    {
        var commit = new FailingCommit();
        await using HelpdeskHost<MainDb> host = await StartAsync(
            server: false,
            after: services =>
                services.ConfigureDbContext<MainDb>(options =>
                    options
                        .AddInterceptors(commit)
                        .UseSqlite(sqlite =>
                            sqlite.ExecutionStrategy(
                                dependencies => new RetryingStrategy(
                                    dependencies
                                )
                            )
                        )
                )
        );
        Guid id = await OnlyAsync(host);
        string[] states = ["new", "closed"];
        foreach (bool landed in new[] { true, false })
        {
            states = [.. states, "landed-" + landed];
            WorkflowSummary now = (await GetAsync(host, id)).Summary;
            await SaveAsync(host, id, now.Revision, Drawing(states));
            commit.Arm(afterCommit: landed);

            WorkflowVersion version = await PublishAsync(
                host,
                id,
                now.Revision + 1
            );

            Assert.False(commit.Armed);
            Assert.Equal(now.Version!.Number + 1, version.Number);
            Assert.Equal(version, (await GetAsync(host, id)).Summary.Version);
        }
    }

    // States in this order, the first one for a new entity; "!" for a retired one.
    public static string Drawing(params string[] states) =>
        $$"""
            {"languages":["en"],"start":{"to":"{{states[0]}}"},"states":[{{string.Join(
                ",",
                states.Select(state =>
                    $$"""{"key":"{{state.TrimEnd('!')}}","label":{"en":"{{state.TrimEnd(
                        '!'
                    )}}"},"category":"to-do"{{(
                        state.EndsWith('!') ? ",\"retired\":true" : ""
                    )}}}"""
                )
            )}}],"transitions":[]}
            """;

    public static JsonElement Json(string text) =>
        JsonDocument.Parse(text).RootElement;

    public static string[] Problems(WorkflowContent? content) =>
        [
            .. content!.Problems.Select(problem =>
                problem.Code + " " + problem.Path
            ),
        ];

    public static async Task<HelpdeskHost<MainDb>> StartAsync(
        bool server,
        GateRoles? gate = null,
        Action<IServiceCollection>? after = null,
        Action<WorkflowOptions>? options = null,
        bool seed = true
    )
    {
        HelpdeskHost<MainDb> host = await HelpdeskHost<MainDb>.CreateAsync(
            new HelpdeskSetup
            {
                Server = server,
                Seed = false,
                Options = options,
                After = services =>
                {
                    if (gate is not null)
                    {
                        services.AddSingleton<IWorkflowRoles>(gate);
                    }
                    after?.Invoke(services);
                },
            }
        );
        if (seed)
        {
            Assert.True(await host.SeedAsync(Drawing("new", "closed")));
        }
        return host;
    }

    public static async Task<Guid> OnlyAsync(HelpdeskHost<MainDb> host) =>
        Assert.Single(await ListAsync(host, Scope)).Id;

    public static Task<IReadOnlyList<WorkflowSummary>> ListAsync(
        HelpdeskHost<MainDb> host,
        string scope
    ) =>
        host.WithManagementAsync(management =>
            management.ListAsync(scope, default)
        );

    public static Task<WorkflowDetail> CreateAsync(
        HelpdeskHost<MainDb> host,
        string variant,
        string kind = "ticket",
        string scope = Scope
    ) =>
        host.WithManagementAsync(management =>
            management.CreateAsync(scope, kind, variant, default)
        );

    public static Task<WorkflowDetail> GetAsync(
        HelpdeskHost<MainDb> host,
        Guid id
    ) =>
        host.WithManagementAsync(management =>
            management.GetAsync(Scope, id, default)
        );

    public static Task<WorkflowDetail> SaveAsync(
        HelpdeskHost<MainDb> host,
        Guid id,
        int revision,
        string definition
    ) =>
        host.WithManagementAsync(management =>
            management.SaveDraftAsync(
                Scope,
                id,
                revision,
                Json(definition),
                default
            )
        );

    public static Task<WorkflowVersion> PublishAsync(
        HelpdeskHost<MainDb> host,
        Guid id,
        int revision
    ) =>
        host.WithManagementAsync(management =>
            management.PublishAsync(Scope, id, revision, default)
        );

    public static Task<bool> DiscardAsync(
        HelpdeskHost<MainDb> host,
        Guid id,
        int revision
    ) =>
        host.WithManagementAsync(async management =>
        {
            await management.DiscardDraftAsync(Scope, id, revision, default);
            return true;
        });

    private static Task<bool> RemoveAsync(HelpdeskHost<MainDb> host) =>
        host.WithManagementAsync(async management =>
        {
            await management.RemoveScopeAsync(Scope, default);
            return true;
        });

    private static Task<string> CodeAsync(Func<Task> work) =>
        WorkflowScenarios.CodeAsync(work);

    private static Task<string> CodeAsync<T>(
        HelpdeskHost<MainDb> host,
        Func<IWorkflowManagement, Task<T>> work
    ) => CodeAsync(() => host.WithManagementAsync(work));

    // The id is right, and the scope is not the one of the workflow.
    private static async Task RefuseForeignAsync(
        HelpdeskHost<MainDb> host,
        params string[] scopes
    )
    {
        Guid id = await OnlyAsync(host);
        string draft = Drawing("new", "closed", "extra");
        await SaveAsync(host, id, 0, draft);
        foreach (string scope in scopes)
        {
            Func<IWorkflowManagement, Task>[] calls =
            [
                management => management.GetAsync(scope, id, default),
                management =>
                    management.SaveDraftAsync(
                        scope,
                        id,
                        1,
                        Json(Drawing("a")),
                        default
                    ),
                management =>
                    management.DiscardDraftAsync(scope, id, 1, default),
                management => management.PublishAsync(scope, id, 1, default),
                management => management.VersionsAsync(scope, id, default),
                management => management.VersionAsync(scope, id, 1, default),
                async management =>
                    Assert.NotNull(
                        await management.FindAsync(Scope, id, default)
                    ),
            ];
            foreach (Func<IWorkflowManagement, Task> call in calls[..^1])
            {
                Assert.Equal(
                    WorkflowErrors.NotFound,
                    await CodeAsync(host, async management =>
                    {
                        await call(management);
                        return true;
                    })
                );
            }
            await host.WithManagementAsync(async management =>
            {
                await calls[^1](management);
                try
                {
                    Assert.Null(await management.FindAsync(scope, id, default));
                }
                catch (WorkflowException exception)
                {
                    // No database for the scope.
                    Assert.Equal(WorkflowErrors.NotFound, exception.Code);
                }
                return true;
            });
        }
        WorkflowDetail detail = await GetAsync(host, id);
        Assert.Equal(
            (1, 1),
            (detail.Summary.Revision, detail.Summary.Version!.Number)
        );
        Assert.Equal(draft, detail.Draft!.Definition.GetRawText());
        Assert.NotEqual(id, Assert.Single(await ListAsync(host, Other)).Id);
    }

    // The first state of a new ticket, and the version that decided.
    private static async Task<(string State, int Version)> StartedAsync(
        HelpdeskHost<MainDb> host,
        string? type = null
    )
    {
        WorkflowMove? move = null;
        await host.WorkAsync(async workflows =>
        {
            await using MainDb db = host.Context();
            var ticket = new Ticket { CompanyId = Company, TypeKey = type };
            db.Add(ticket);
            move = await workflows.StartAsync(db, ticket, Anna, default);
        });
        return (move!.To, move.Version);
    }
}

// The roles are asked while a definition is checked, before anything is written: the place to hold a call.
internal sealed class GateRoles : IWorkflowRoles
{
    private readonly Lock _gate = new();
    private TaskCompletionSource? _met;
    private int _missing;

    // Runs once.
    public Func<Task>? Between { get; set; }

    // Holds the next calls until so many have come.
    public void Meet(int calls)
    {
        lock (_gate)
        {
            _missing = calls;
            _met = new(TaskCreationOptions.RunContinuationsAsynchronously);
        }
    }

    public async Task<IReadOnlyList<WorkflowOption>> ListAsync(
        string scope,
        CancellationToken cancellationToken
    )
    {
        if (Between is { } between)
        {
            Between = null;
            await between();
        }
        TaskCompletionSource? met;
        lock (_gate)
        {
            met = _met;
            if (met is not null && --_missing == 0)
            {
                _met = null;
                met.SetResult();
            }
        }
        if (met is not null)
        {
            await met.Task.WaitAsync(
                TimeSpan.FromMinutes(1),
                cancellationToken
            );
        }
        return [];
    }

    public Task<bool> HasAsync(
        string scope,
        PermissionActor actor,
        string role,
        PermissionResource entity,
        CancellationToken cancellationToken
    ) => Task.FromResult(false);
}

internal sealed class TestVariants : IWorkflowVariants
{
    public ConcurrentQueue<string> Asked { get; } = new();

    public Task<IReadOnlyList<WorkflowOption>> ListAsync(
        string kind,
        string scope,
        CancellationToken cancellationToken
    )
    {
        Asked.Enqueue(kind + " " + scope);
        return Task.FromResult<IReadOnlyList<WorkflowOption>>([
            new("bug", "Bug"),
            new("task", "Task"),
        ]);
    }
}
