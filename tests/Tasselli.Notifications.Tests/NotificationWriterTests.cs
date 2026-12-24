using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Tasselli.Application.Notifications;
using Tasselli.Application.Security.ActionLimits;
using Tasselli.Authentication;
using Tasselli.Infrastructure.Notifications;
using static Tasselli.Integrations.Tests.NotificationStoreFixture;

namespace Tasselli.Integrations.Tests;

// The notification writer (NT 6.2 to 6.5, 9.4): shape errors, reserved
// prefixes, the store guard, duplicates before catalog reads, the text
// fallback chain, the catalog snapshot cache, recipient locales, the start
// check and the D8 caps and budget.
public sealed class NotificationWriterTests
{
    [Fact]
    public async Task APublicationAddsTheNotificationTextsAndDeliveries()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        fixture.Directory.Locales[Subject(1)] = "it-CH";

        InboxPublishResult result = await fixture.PublishAsync(
            Publication("a/1", "s-1")
        );

        Assert.False(result.Duplicate);
        await using DbContext context = fixture.Open(0);
        NotificationRecord row = await context
            .Set<NotificationRecord>()
            .SingleAsync();
        Assert.Equal(result.NotificationId, row.Id);
        Assert.Equal(
            AuthenticationRules.SubjectKey(Subject(1)),
            row.AudienceKey
        );
        Assert.Equal("""{"name":"Ada"}""", row.Params);
        Assert.Equal(
            TimeSpan.FromDays(90).Ticks,
            row.ExpiresUtcTicks - row.CreatedUtcTicks
        );
        // it-CH has no catalog of its own, so its parent's text is stored.
        string[] locales =
        [
            .. (
                await context
                    .Set<NotificationTextRecord>()
                    .Select(text => text.Locale)
                    .ToArrayAsync()
            ).Order(StringComparer.Ordinal),
        ];
        Assert.Equal(["en", "it"], locales);
        Assert.Equal(
            "Ticket per Ada",
            (
                await context
                    .Set<NotificationTextRecord>()
                    .SingleAsync(text => text.Locale == "it")
            ).Title
        );
        Assert.Equal(
            2,
            await context.Set<NotificationDeliveryRecord>().CountAsync()
        );
    }

    [Theory]
    [InlineData("scope")]
    [InlineData("type")]
    [InlineData("grant")]
    [InlineData("source")]
    [InlineData("params")]
    [InlineData("link")]
    [InlineData("mentions")]
    [InlineData("lifetime")]
    [InlineData("actor")]
    public async Task PublishShapeErrorsThrowAndAddNothing(string error)
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        InboxPublication publication = Publication("a/1", "s-1");
        publication = error switch
        {
            "scope" => publication with { Scope = "a b" },
            "type" => publication with { Type = "helpdesk.unknown" },
            "grant" => publication with { PublisherApp = "other" },
            "source" => publication with { SourceKey = "a\u0000" },
            "params" => publication with { Params = Json("""{"x":1.5}""") },
            "link" => publication with { Link = "//evil.example" },
            "mentions" => publication with
            {
                Mentions = [.. Enumerable.Range(1, 9).Select(Subject)],
            },
            "lifetime" => publication with { Lifetime = TimeSpan.FromHours(1) },
            _ => publication with { Actor = new("tests", Guid.Empty) },
        };
        await using DbContext context = fixture.Open(0);
        int reads = fixture.Catalog.Reads;

        await Assert.ThrowsAsync<ArgumentException>(() =>
            fixture.Writer.PublishAsync(publication, context)
        );

        Assert.Empty(context.ChangeTracker.Entries());
        Assert.Equal(reads, fixture.Catalog.Reads);
    }

    [Theory]
    [InlineData("/inbox/1", true)]
    [InlineData("/", true)]
    [InlineData("//evil.example/x", false)]
    [InlineData("/\\evil.example", false)]
    [InlineData("\\inbox", false)]
    [InlineData("inbox/1", false)]
    [InlineData("/a\u200bb", false)]
    [InlineData("/a\nb", false)]
    [InlineData("https://app.example.com/x", true)]
    [InlineData("https://APP.example.com/x", true)]
    [InlineData("https://app.example.com:8443/x", false)]
    [InlineData("https://user@app.example.com/x", false)]
    [InlineData("https://app.example.com.evil.example/x", false)]
    [InlineData("http://app.example.com/x", false)]
    [InlineData("javascript:alert(1)", false)]
    public void LinksAreRelativePathsOrAllowedHttpsOrigins(
        string link,
        bool valid
    ) =>
        Assert.Equal(
            valid,
            EfNotificationWriter.IsLink(link, ["https://app.example.com"])
        );

    [Fact]
    public async Task ReservedTypesAndScopesAreRefusedOutsideTasselli()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        await using DbContext context = fixture.Open(0);

        await Assert.ThrowsAsync<ArgumentException>(() =>
            fixture.Writer.PublishAsync(
                Publication(
                    NotificationKeys.AccountScope,
                    "s-1",
                    type: SecurityType
                ) with
                {
                    PublisherApp = "tasselli",
                },
                context
            )
        );
        await Assert.ThrowsAsync<ArgumentException>(() =>
            fixture.Writer.PublishAsync(
                Publication("Tasselli:other", "s-2"),
                context
            )
        );
        await Assert.ThrowsAsync<ArgumentException>(() =>
            fixture
                .Services.GetRequiredService<IInboxPublisher>()
                .PublishAndSaveAsync(
                    Publication(
                        NotificationKeys.AccountScope,
                        "s-3",
                        type: SecurityType
                    ) with
                    {
                        PublisherApp = "tasselli",
                    }
                )
        );
        Assert.Empty(context.ChangeTracker.Entries());

        InboxPublishResult trusted = await fixture
            .Services.GetRequiredService<ITasselliInboxPublisher>()
            .PublishTasselliAndSaveAsync(
                Publication(
                    NotificationKeys.AccountScope,
                    "s-4",
                    type: SecurityType
                ) with
                {
                    PublisherApp = "tasselli",
                },
                default
            );
        Assert.False(trusted.Duplicate);
        Assert.Equal(1, await fixture.CountAsync<NotificationRecord>());
    }

    [Fact]
    public async Task TheTrustedPathPublishesOnlyTasselliTypesInTheAccountScope()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        ITasselliInboxPublisher publisher =
            fixture.Services.GetRequiredService<ITasselliInboxPublisher>();

        await Assert.ThrowsAsync<ArgumentException>(() =>
            publisher.PublishTasselliAndSaveAsync(
                Publication("a/1", "s-1", type: SecurityType) with
                {
                    PublisherApp = "tasselli",
                },
                default
            )
        );
        await Assert.ThrowsAsync<ArgumentException>(() =>
            publisher.PublishTasselliAndSaveAsync(
                Publication(NotificationKeys.AccountScope, "s-2"),
                default
            )
        );
    }

    [Fact]
    public async Task AGroupInTheAccountScopeIsRefused()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();

        await Assert.ThrowsAsync<ArgumentException>(() =>
            fixture
                .Services.GetRequiredService<ITasselliInboxPublisher>()
                .PublishTasselliAndSaveAsync(
                    Publication(
                        NotificationKeys.AccountScope,
                        "s-1",
                        InboxAudience.ForGroup("staff"),
                        SecurityType
                    ) with
                    {
                        PublisherApp = "tasselli",
                    },
                    default
                )
        );
        Assert.Equal(0, await fixture.CountAsync<NotificationRecord>());
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task TheStoreGuardRefusesAContextOnAnotherDatabase(
        bool catalog
    )
    {
        await using NotificationStoreFixture fixture = await CreateAsync(
            tenants: true,
            catalog: catalog
        );
        // Context on database 1 (scope a/...), publication for scope b/...
        // which lives in database 2.
        await using DbContext context = fixture.Open(1);

        NotificationException error =
            await Assert.ThrowsAsync<NotificationException>(() =>
                fixture.Writer.PublishAsync(Publication("b/1", "s-1"), context)
            );

        Assert.Equal(NotificationErrors.WrongStore, error.Code);
        Assert.Empty(context.ChangeTracker.Entries());
        await Assert.ThrowsAsync<NotificationException>(() =>
            fixture.Writer.PublishAsync(
                Publication("missing/1", "s-2"),
                context
            )
        );
        Assert.Empty(context.ChangeTracker.Entries());

        await using DbContext right = fixture.Open(2);
        await fixture.Writer.PublishAsync(Publication("b/1", "s-1"), right);
        await right.SaveChangesAsync();
        Assert.Equal(1, await fixture.CountAsync<NotificationRecord>(2));
        Assert.Equal(0, await fixture.CountAsync<NotificationRecord>(1));
    }

    [Fact]
    public async Task ADuplicateReturnsBeforeAnyCatalogRead()
    {
        await using NotificationStoreFixture fixture = await CreateAsync(
            configure: options => options.CatalogCacheDuration = TimeSpan.Zero
        );
        InboxPublishResult first = await fixture.PublishAsync(
            Publication("a/1", "s-1")
        );
        int reads = fixture.Catalog.Reads;

        InboxPublishResult stored = await fixture.PublishAsync(
            Publication("a/1", "s-1")
        );
        await using DbContext context = fixture.Open(0);
        InboxPublishResult added = await fixture.Writer.PublishAsync(
            Publication("a/2", "s-1"),
            context
        );
        InboxPublishResult again = await fixture.Writer.PublishAsync(
            Publication("a/2", "s-1"),
            context
        );

        Assert.True(stored.Duplicate);
        Assert.Equal(first.NotificationId, stored.NotificationId);
        Assert.False(added.Duplicate);
        Assert.True(again.Duplicate);
        Assert.Equal(added.NotificationId, again.NotificationId);
        // Only the new publication read its default base catalog.
        Assert.Equal(reads + 1, fixture.Catalog.Reads);
    }

    [Fact]
    public async Task ContentFailuresFallBackAlongTheChainAndNeverThrow()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        fixture.CatalogTenants["a/1"] = "acme";
        // The tenant's Italian override is broken, so the Italian base wins;
        // German has no catalog, so it stores no row and reads fall back to
        // the default.
        fixture.Catalog.Set(
            "acme",
            "it",
            new()
            {
                ["assigned.title"] = "Rotto {",
                ["assigned.text"] = "Rotto",
            }
        );
        fixture.Catalog.Set(
            "acme",
            "en",
            new()
            {
                ["assigned.title"] = "Acme ticket for {name}",
                ["assigned.text"] = "Acme: {name}.",
            }
        );
        fixture.Access.GroupLocales.UnionWith(["it", "de", "fr"]);

        await fixture.PublishAsync(
            Publication("a/1", "s-1", InboxAudience.ForGroup("staff"))
        );

        await using DbContext context = fixture.Open(0);
        Dictionary<string, NotificationTextRecord> texts = await context
            .Set<NotificationTextRecord>()
            .ToDictionaryAsync(text => text.Locale);
        Assert.Equal(["en", "it"], texts.Keys.Order(StringComparer.Ordinal));
        Assert.Equal("Acme ticket for Ada", texts["en"].Title);
        Assert.Equal("r-en-acme", texts["en"].CatalogRevision);
        Assert.Equal("Ticket per Ada", texts["it"].Title);
        Assert.Equal("r-it-base", texts["it"].CatalogRevision);
    }

    [Fact]
    public async Task PluralPatternsAreFormattedPerStoredLocale()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        fixture.Directory.Locales[Subject(1)] = "it";
        fixture.Catalog.Set(
            null,
            "en",
            new()
            {
                ["assigned.title"] =
                    "{name} uploaded {n, plural, one {# file} other {# files}}",
                ["assigned.text"] = "Files: {n}.",
            }
        );
        fixture.Catalog.Set(
            null,
            "it",
            new()
            {
                ["assigned.title"] =
                    "L'utente {name} ha caricato {n, plural, one {# file} other {# file}}",
                ["assigned.text"] =
                    "Nell'ordine '{'bozza'}' ci sono {n, plural, =0 {nessun articolo} one {un articolo} other {# articoli}}",
            }
        );

        await fixture.PublishAsync(
            Publication("a/1", "s-1") with
            {
                Params = Json("""{"name":"Ada","n":3}"""),
            }
        );

        await using DbContext context = fixture.Open(0);
        Dictionary<string, NotificationTextRecord> texts = await context
            .Set<NotificationTextRecord>()
            .ToDictionaryAsync(text => text.Locale);
        Assert.Equal("Ada uploaded 3 files", texts["en"].Title);
        Assert.Equal("L'utente Ada ha caricato 3 file", texts["it"].Title);
        Assert.Equal(
            "Nell'ordine {bozza} ci sono 3 articoli",
            texts["it"].Text
        );
    }

    [Fact]
    public async Task OnlyTheDefaultBasePatternFailsThePublication()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        // A parameter the default pattern needs is missing: a programming
        // error of the publisher.
        await using DbContext context = fixture.Open(0);

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            fixture.Writer.PublishAsync(
                Publication("a/1", "s-1") with
                {
                    Params = Json("""{"other":"x"}"""),
                },
                context
            )
        );
        Assert.Empty(context.ChangeTracker.Entries());
    }

    [Fact]
    public async Task ACatalogOutageServesTheLastGoodSnapshot()
    {
        await using NotificationStoreFixture fixture = await CreateAsync(
            configure: options => options.CatalogCacheDuration = TimeSpan.Zero
        );
        await fixture.PublishAsync(Publication("a/1", "s-1"));
        fixture.Catalog.Failing = true;

        await fixture.PublishAsync(Publication("a/1", "s-2"));

        Assert.Equal(2, await fixture.CountAsync<NotificationTextRecord>());
    }

    [Fact]
    public async Task AnOutageWithoutAnySnapshotOfTheDefaultFailsThePublication()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        fixture.Catalog.Failing = true;
        await using DbContext context = fixture.Open(0);

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            fixture.Writer.PublishAsync(Publication("a/1", "s-1"), context)
        );
    }

    [Fact]
    public async Task TasselliTypesReadTheBaseCatalogEvenWithATenantOverride()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        fixture.CatalogTenants[NotificationKeys.AccountScope] = "acme";
        fixture.Catalog.Set(
            "acme",
            "en",
            new()
            {
                ["security.title"] = "Rewritten",
                ["security.text"] = "Rewritten.",
            }
        );

        await fixture
            .Services.GetRequiredService<ITasselliInboxPublisher>()
            .PublishTasselliAndSaveAsync(
                Publication(
                    NotificationKeys.AccountScope,
                    "s-1",
                    type: SecurityType
                ) with
                {
                    PublisherApp = "tasselli",
                },
                default
            );

        await using DbContext context = fixture.Open(0);
        NotificationTextRecord text = await context
            .Set<NotificationTextRecord>()
            .SingleAsync(row => row.Locale == "en");
        Assert.Equal("Security", text.Title);
        Assert.True(
            (await context.Set<NotificationRecord>().SingleAsync()).Mandatory
        );
    }

    [Fact]
    public async Task APreparedPublicationReusesItsTexts()
    {
        await using NotificationStoreFixture fixture = await CreateAsync(
            configure: options => options.CatalogCacheDuration = TimeSpan.Zero
        );
        PreparedInboxPublication prepared = await fixture.Writer.PrepareAsync(
            Publication("a/1", "s-1")
        );
        int reads = fixture.Catalog.Reads;
        fixture.Catalog.Failing = true;

        await using DbContext context = fixture.Open(0);
        await fixture.Writer.PublishAsync(prepared, context);
        await context.SaveChangesAsync();

        Assert.Equal(reads, fixture.Catalog.Reads);
        Assert.Equal(1, await fixture.CountAsync<NotificationRecord>());
    }

    [Fact]
    public async Task TasselliNoticesNeverSpendTheProductBudget()
    {
        await using NotificationStoreFixture fixture = await CreateAsync(
            configure: options =>
                options.PublishBudget = new(TimeSpan.FromMinutes(1), 5),
            limiter: true
        );
        fixture.Limiter.Remaining = 0;

        InboxPublishResult result = await fixture
            .Services.GetRequiredService<ITasselliInboxPublisher>()
            .PublishTasselliAndSaveAsync(
                Publication(
                    NotificationKeys.AccountScope,
                    "s-1",
                    type: SecurityType
                ) with
                {
                    PublisherApp = "tasselli",
                },
                default
            );

        Assert.False(result.Duplicate);
        Assert.Empty(fixture.Limiter.Keys);
    }

    [Fact]
    public async Task AFailingDefaultPatternSpendsNoBudget()
    {
        await using NotificationStoreFixture fixture = await CreateAsync(
            configure: options =>
                options.PublishBudget = new(TimeSpan.FromMinutes(1), 5),
            limiter: true
        );
        await using DbContext context = fixture.Open(0);

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            fixture.Writer.PublishAsync(
                Publication("a/1", "s-1") with
                {
                    Params = Json("""{"other":"x"}"""),
                },
                context
            )
        );

        Assert.Empty(fixture.Limiter.Keys);
        Assert.Empty(context.ChangeTracker.Entries());
    }

    [Fact]
    public async Task AnEmptyCatalogTenantIsRefused()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        fixture.CatalogTenants["a/1"] = "";
        await using DbContext context = fixture.Open(0);
        int reads = fixture.Catalog.Reads;

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            fixture.Writer.PublishAsync(Publication("a/1", "s-1"), context)
        );

        Assert.Equal(reads, fixture.Catalog.Reads);
        Assert.Empty(context.ChangeTracker.Entries());
    }

    [Fact]
    public async Task TheBudgetIsOffByDefault()
    {
        await using NotificationStoreFixture fixture = await CreateAsync(
            limiter: true
        );
        fixture.Limiter.Remaining = 0;

        await fixture.PublishAsync(Publication("a/1", "s-1"));

        Assert.Empty(fixture.Limiter.Keys);
        Assert.Equal(1, await fixture.CountAsync<NotificationRecord>());
    }

    [Fact]
    public async Task APublicationOverBudgetThrowsAndAddsNothing()
    {
        await using NotificationStoreFixture fixture = await CreateAsync(
            configure: options =>
                options.PublishBudget = new(TimeSpan.FromMinutes(1), 5),
            limiter: true
        );
        fixture.Limiter.Remaining = 1;
        await fixture.PublishAsync(Publication("a/1", "s-1"));
        await using DbContext context = fixture.Open(0);

        NotificationException error =
            await Assert.ThrowsAsync<NotificationException>(() =>
                fixture.Writer.PublishAsync(Publication("a/1", "s-2"), context)
            );

        Assert.Equal(ActionLimits.ErrorCode, error.Code);
        Assert.Equal(9, error.RetryAfterSeconds);
        Assert.Empty(context.ChangeTracker.Entries());
        ActionLimitKey key = fixture.Limiter.Keys[0];
        Assert.Equal((App, 5), (key.Partition, key.Max));
        // A duplicate spends no budget.
        Assert.True(
            (
                await fixture.Writer.PublishAsync(
                    Publication("a/1", "s-1"),
                    context
                )
            ).Duplicate
        );
        Assert.Equal(2, fixture.Limiter.Keys.Count);
    }

    [Fact]
    public async Task TheStartCheckRangeChecksMaxGroupRecipientsAndTheBudgetLimiter()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();

        using IHost zero = fixture.Build(options =>
            options.MaxGroupRecipients = 0
        );
        await Assert.ThrowsAnyAsync<Exception>(() => zero.StartAsync());
        using IHost over = fixture.Build(options =>
            options.MaxGroupRecipients = 1_000_001
        );
        await Assert.ThrowsAnyAsync<Exception>(() => over.StartAsync());
        using IHost budget = fixture.Build(options =>
            options.PublishBudget = new(TimeSpan.FromMinutes(1), 5)
        );
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            budget.StartAsync()
        );
        using IHost fine = fixture.Build(options =>
            options.MaxGroupRecipients = 1_000_000
        );
        await fine.StartAsync();
        await fine.StopAsync();
    }

    [Fact]
    public async Task TheStartCheckFailsOnTheDefaultAndWarnsElsewhere()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        // Italian swallows the placeholder: only a warning.
        fixture.Catalog.Set(
            null,
            "it",
            new()
            {
                ["assigned.title"] = "Ticket",
                ["assigned.text"] = "Nuovo ticket.",
                ["closed.title"] = "Chiuso",
                ["closed.text"] = "Chiuso.",
                ["security.title"] = "Sicurezza",
                ["security.text"] = "Cambiato.",
            }
        );
        using (IHost warned = fixture.Build())
        {
            await warned.StartAsync();
            await warned.StopAsync();
        }

        fixture.Catalog.Set(
            null,
            "en",
            new()
            {
                ["assigned.title"] = "Ticket for {missing}",
                ["assigned.text"] = "Text.",
                ["closed.title"] = "Closed",
                ["closed.text"] = "Closed.",
                ["security.title"] = "Security",
                ["security.text"] = "Changed.",
            }
        );
        using IHost failed = fixture.Build();
        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                failed.StartAsync()
            );
        Assert.Contains(TicketType, error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task TheStartCheckReportsADeclaredParameterNoPatternUses()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        fixture.Catalog.Set(
            null,
            "en",
            new()
            {
                ["assigned.title"] = "Ticket",
                ["assigned.text"] = "A ticket.",
                ["closed.title"] = "Closed",
                ["closed.text"] = "Closed.",
                ["security.title"] = "Security",
                ["security.text"] = "Changed.",
            }
        );
        using IHost host = fixture.Build();

        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                host.StartAsync()
            );
        Assert.Contains("never used", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task TheStartCheckReportsAnApostropheThatSwallowsThePlaceholder()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        Dictionary<string, string> swallowed = new()
        {
            ["assigned.title"] = "Ticket",
            ["assigned.text"] = "Assegnato all'{name}' oggi.",
            ["closed.title"] = "Chiuso",
            ["closed.text"] = "Chiuso.",
            ["security.title"] = "Sicurezza",
            ["security.text"] = "Cambiato.",
        };
        // In a non-default locale it is only a warning.
        fixture.Catalog.Set(null, "it", swallowed);
        using (IHost warned = fixture.Build())
        {
            await warned.StartAsync();
            await warned.StopAsync();
        }

        // In the default locale it stops the start.
        fixture.Catalog.Set(null, "en", swallowed);
        using IHost failed = fixture.Build();
        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                failed.StartAsync()
            );
        Assert.Contains("never used", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ACatalogThatLoadsLaterIsUsedByLaterPublications()
    {
        // The start check sees no Italian catalog yet: a warning only.
        await using NotificationStoreFixture fixture = await CreateAsync(
            configure: options => options.CatalogCacheDuration = TimeSpan.Zero
        );
        fixture.Directory.Locales[Subject(1)] = "it";
        Dictionary<string, string> italian = new()
        {
            ["assigned.title"] = "Ticket per {name}",
            ["assigned.text"] = "{name} ha un ticket.",
            ["closed.title"] = "Chiuso",
            ["closed.text"] = "Chiuso.",
            ["security.title"] = "Sicurezza",
            ["security.text"] = "Cambiato.",
        };
        fixture.Catalog.Remove(null, "it");
        using (IHost started = fixture.Build())
        {
            await started.StartAsync();
            await started.StopAsync();
        }
        await fixture.PublishAsync(Publication("a/1", "s-1"));

        fixture.Catalog.Set(null, "it", italian);
        await fixture.PublishAsync(Publication("a/1", "s-2"));

        await using DbContext context = fixture.Open(0);
        Assert.Equal(
            3,
            await context.Set<NotificationTextRecord>().CountAsync()
        );
        Assert.Equal(
            1,
            await context
                .Set<NotificationTextRecord>()
                .CountAsync(text => text.Locale == "it")
        );
    }

    [Fact]
    public async Task AddTasselliNotificationsRegistersTheRegistryWithoutTypes()
    {
        HostApplicationBuilder builder = Host.CreateEmptyApplicationBuilder(
            new HostApplicationBuilderSettings()
        );
        builder.Services.AddLogging();
        builder.Services.AddDbContextFactory<TenantStoreContext>(options =>
            options.UseSqlite("Data Source=:memory:")
        );
        builder.Services.AddSingleton<Tasselli.Application.Localization.ITranslationCatalogSource>(
            new FakeCatalog()
        );
        builder.Services.AddTasselliNotifications<TenantStoreContext>();
        using IHost host = builder.Build();

        await host.StartAsync();

        Assert.Empty(
            host.Services.GetRequiredService<NotificationTypeRegistry>().Types
        );
        await host.StopAsync();
    }

    [Fact]
    public void TheSubjectKeyIsTheAuthenticationSubjectKey() =>
        Assert.Equal(
            AuthenticationRules.SubjectKey(Subject(7)),
            NotificationSubjects.Key(Subject(7))
        );

    [Fact]
    public Task PublishAndSaveAnswersDuplicateOnSqlite() =>
        PublishAndSaveAnswersDuplicateAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PublishAndSaveAnswersDuplicateOnTheTestServer() =>
        PublishAndSaveAnswersDuplicateAsync(server: true);

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task ConcurrentPublicationsOfOneSourceKeyStoreOneRowOnTheTestServer()
    {
        await using NotificationStoreFixture fixture = await CreateAsync(
            server: true
        );
        IServiceProvider root = fixture.Services;

        InboxPublishResult[] results = await Task.WhenAll(
            Enumerable
                .Range(0, 8)
                .Select(_ =>
                    Task.Run(async () =>
                    {
                        using IServiceScope scope = root.CreateScope();
                        return await scope
                            .ServiceProvider.GetRequiredService<IInboxPublisher>()
                            .PublishAndSaveAsync(Publication("a/1", "race"));
                    })
                )
        );

        Assert.Single(results, result => !result.Duplicate);
        Assert.Single(
            results.Select(result => result.NotificationId).Distinct()
        );
        Assert.Equal(1, await fixture.CountAsync<NotificationRecord>());
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task TheStoreGuardRefusesAContextOnAnotherDatabaseOnTheTestServer()
    {
        await using NotificationStoreFixture fixture = await CreateAsync(
            server: true,
            tenants: true
        );
        await using DbContext context = fixture.Open(1);

        await Assert.ThrowsAsync<NotificationException>(() =>
            fixture.Writer.PublishAsync(Publication("b/1", "s-1"), context)
        );
        Assert.Empty(context.ChangeTracker.Entries());
        Assert.Equal(0, await fixture.CountAsync<NotificationRecord>(2));
    }

    private static async Task PublishAndSaveAnswersDuplicateAsync(bool server)
    {
        await using NotificationStoreFixture fixture = await CreateAsync(
            server
        );
        IInboxPublisher publisher =
            fixture.Services.GetRequiredService<IInboxPublisher>();

        InboxPublishResult first = await publisher.PublishAndSaveAsync(
            Publication("a/1", "s-1")
        );
        InboxPublishResult second = await publisher.PublishAndSaveAsync(
            Publication("a/1", "s-1")
        );

        Assert.False(first.Duplicate);
        Assert.True(second.Duplicate);
        Assert.Equal(first.NotificationId, second.NotificationId);
        Assert.Equal(1, await fixture.CountAsync<NotificationRecord>());
    }
}
