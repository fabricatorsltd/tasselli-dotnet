using System.Data.Common;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Mailing;
using Tasselli.Infrastructure.Mailing;
using Tasselli.Tenancy;

namespace Tasselli.Integrations.Tests;

// A batch has ten places; the lane under test holds the "reset" template and
// keeps two of them.
public sealed class MailOutboxLaneTests
{
    [Fact]
    public async Task ALaneIsSentFirstWhateverIsDueBeforeIt()
    {
        await using var fixture = new MailOutboxFixture();
        var transport = new RecordingTransport();
        await using ServiceProvider provider = await StartAsync(
            fixture,
            transport,
            Urgent
        );
        await EnqueueAsync(fixture, provider, 40, "welcome");
        await EnqueueAsync(fixture, provider, 3, "reset");

        Assert.Equal(10, (await BatchAsync(provider)).Claimed);

        Assert.Equal(
            ["reset", "reset", .. Enumerable.Repeat("welcome", 8)],
            transport.Sent.Select(Template)
        );
        Assert.Equal(10, (await BatchAsync(provider)).Claimed);
        Assert.Equal(3, Count(transport, "reset"));
    }

    [Fact]
    public async Task WithoutLanesTheItemsDueFirstGoFirst()
    {
        await using var fixture = new MailOutboxFixture();
        var transport = new RecordingTransport();
        await using ServiceProvider provider = await StartAsync(
            fixture,
            transport,
            _ => { }
        );
        await EnqueueAsync(fixture, provider, 40, "welcome");
        await EnqueueAsync(fixture, provider, 3, "reset");

        Assert.Equal(10, (await BatchAsync(provider)).Claimed);

        Assert.Equal(0, Count(transport, "reset"));
    }

    [Fact]
    public async Task AFullLaneLeavesTheOtherItemsTheirPlaces()
    {
        await using var fixture = new MailOutboxFixture();
        var transport = new RecordingTransport();
        await using ServiceProvider provider = await StartAsync(
            fixture,
            transport,
            Urgent
        );
        await EnqueueAsync(fixture, provider, 40, "reset");
        await EnqueueAsync(fixture, provider, 5, "welcome");

        Assert.Equal(10, (await BatchAsync(provider)).Claimed);

        // The three places the other items do not need go to the lane.
        Assert.Equal(5, Count(transport, "welcome"));
        Assert.Equal(5, Count(transport, "reset"));
    }

    [Theory]
    [InlineData("welcome")]
    [InlineData("reset")]
    public async Task AnIdleShareGoesToWhoeverHasWork(string busy)
    {
        await using var fixture = new MailOutboxFixture();
        var transport = new RecordingTransport();
        await using ServiceProvider provider = await StartAsync(
            fixture,
            transport,
            Urgent
        );
        await EnqueueAsync(fixture, provider, 12, busy);

        // A full batch, so the hosted loop runs the next one at once.
        Assert.Equal(10, (await BatchAsync(provider)).Claimed);
        Assert.Equal(2, (await BatchAsync(provider)).Claimed);
    }

    [Fact]
    public async Task ALaneCanNameAppsAndAnItemOfTwoLanesIsSentOnce()
    {
        await using var fixture = new MailOutboxFixture();
        var transport = new RecordingTransport();
        await using ServiceProvider provider = await StartAsync(
            fixture,
            transport,
            options =>
            {
                options.Lanes.Add(new() { AppIds = { "ops" }, Reserved = 3 });
                options.Lanes.Add(
                    new() { AppIds = { "ops" }, TemplateKeys = { "reset" } }
                );
            }
        );
        await new EfMailTemplateStore<MailOutboxContext>(fixture).SaveAsync(
            "ops",
            "alert",
            "en",
            new MailTemplateContent("Alert {{ Name }}", "Alert", null),
            null,
            MailOutboxFixture.Start,
            default
        );
        await EnqueueAsync(fixture, provider, 20, "welcome");
        await EnqueueAsync(fixture, provider, 6, "alert", "ops");

        Assert.Equal(10, (await BatchAsync(provider)).Claimed);
        Assert.Equal(4, Count(transport, "alert"));

        Assert.Equal(10, (await BatchAsync(provider)).Claimed);
        Assert.Equal(6, (await BatchAsync(provider)).Claimed);
        Assert.Equal(26, transport.Sent.Count);
        Assert.Equal(26, Distinct(transport));
    }

    [Fact]
    public async Task ExpiredLeasesOfOtherItemsLeaveALaneItsPlaces()
    {
        await using var fixture = new MailOutboxFixture();
        var transport = new RecordingTransport();
        await using ServiceProvider provider = await StartAsync(
            fixture,
            transport,
            Urgent
        );
        await EnqueueAsync(fixture, provider, 15, "welcome");
        long expired = fixture.Clock.GetUtcNow().UtcTicks - 1;
        await using (MailOutboxContext context = fixture.CreateDbContext())
        {
            await context
                .Set<MailOutboxRecord>()
                .ExecuteUpdateAsync(update =>
                    update
                        .SetProperty(row => row.State, MailOutboxState.Leased)
                        .SetProperty(row => row.Attempts, 1)
                        .SetProperty(row => row.LeaseToken, Guid.NewGuid())
                        .SetProperty(row => row.LeaseExpiresUtcTicks, expired)
                );
        }
        await EnqueueAsync(fixture, provider, 1, "reset");

        // Nine of the fifteen are recovered; the rest wait for the next batch.
        Assert.Equal(
            new MailOutboxPass(10, false, true),
            await BatchAsync(provider)
        );
        Assert.Equal("reset", Template(transport.Sent.First()));
        Assert.Equal(
            new MailOutboxPass(6, false, false),
            await BatchAsync(provider)
        );
        Assert.Equal(16, Distinct(transport));
    }

    [Fact]
    public async Task APausedSenderHoldsItsItemsInEveryLane()
    {
        await using var fixture = new MailOutboxFixture();
        var transport = new RecordingTransport
        {
            Behavior = (_, _) =>
                throw new MailSubmissionException(
                    MailFailure.Throttled,
                    TimeSpan.FromMinutes(10),
                    429
                ),
        };
        var connected = new RecordingConnectedTransport();
        await using ServiceProvider provider = await StartAsync(
            fixture,
            transport,
            Urgent,
            services =>
                services.AddSingleton<IConnectedMailTransport>(connected)
        );
        await EnqueueAsync(fixture, provider, 1, "welcome");
        Assert.Equal(1, (await BatchAsync(provider)).Claimed);
        await EnqueueAsync(fixture, provider, 5, "reset");
        await EnqueueAsync(fixture, provider, 12, "welcome", sender: "box");

        Assert.Equal(10, (await BatchAsync(provider)).Claimed);
        Assert.Equal(2, (await BatchAsync(provider)).Claimed);
        Assert.Equal(0, (await BatchAsync(provider)).Claimed);

        Assert.Single(transport.Sent);
        Assert.Equal(12, connected.Sent.Count);
        transport.Behavior = null;
        fixture.Clock.Advance(TimeSpan.FromMinutes(20));
        Assert.Equal(6, (await BatchAsync(provider)).Claimed);
        Assert.Equal("reset", Template(transport.Sent.ElementAt(1)));
    }

    [Fact]
    public Task SqliteNodesWithDifferentLanesSendEachItemOnce() =>
        DifferentLanesAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresNodesWithDifferentLanesSendEachItemOnce() =>
        DifferentLanesAsync(true);

    [Fact]
    public async Task TheTenantDispatcherKeepsTheSharesInEachDatabase()
    {
        await using var fixture = new MailTenantFixture(2);
        await fixture.InitializeAsync();
        var transport = new RecordingTransport();
        await using ServiceProvider provider = fixture.Services(
            transport,
            options =>
                options.Lanes.Add(new() { AppIds = { "ops" }, Reserved = 2 })
        );
        TenantDatabase database = fixture.Database(1);
        IMailOutbox outbox = provider
            .GetRequiredService<ITenantMailOutbox>()
            .For(database);
        for (int index = 0; index < 40; index++)
        {
            await outbox.EnqueueAndSaveAsync(MailTenantFixture.Item());
        }
        await outbox.EnqueueAndSaveAsync(
            MailTenantFixture.Item("ops@example.test") with
            {
                AppId = "ops",
            }
        );

        Assert.True(
            await provider
                .GetRequiredService<MailOutboxTenantDispatcher>()
                .PassAsync(database, default)
        );

        // The template of the app is missing, so the claim shows as an attempt.
        MailOutboxRecord[] rows = await fixture.RowsAsync(1);
        Assert.Equal(10, rows.Sum(row => row.Attempts));
        Assert.Equal(
            "TemplateNotFound",
            rows.Single(row => row.AppId == "ops").LastError
        );
    }

    [Fact]
    public async Task TheDueReadsSearchTheDueIndex()
    {
        await using var fixture = new MailOutboxFixture();
        await fixture.InitializeAsync();
        await using MailOutboxContext context = fixture.CreateDbContext();
        await context.Database.OpenConnectionAsync();
        MailOutboxShare[] shares = Shares(Urgent);
        Assert.Equal([2, 8], shares.Select(share => share.Places));
        foreach (MailOutboxShare share in shares)
        {
            await using DbCommand explain = MailOutboxWorker
                .Due(context.Set<MailOutboxRecord>(), share, 1, 30)
                .CreateDbCommand();
#pragma warning disable CA2100 // The text EF Core made for the query.
            explain.CommandText = "EXPLAIN QUERY PLAN " + explain.CommandText;
#pragma warning restore CA2100
            await using DbDataReader reader =
                await explain.ExecuteReaderAsync();
            Assert.True(await reader.ReadAsync());
            Assert.Contains(
                "INDEX IX_mail_outbox_State_DueUtcTicks (State=? AND DueUtcTicks<?)",
                reader.GetString(3),
                StringComparison.Ordinal
            );
        }
    }

    // Membership is a comparison with plain parameters, and the last share is
    // the exact complement of the lanes.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void TheDueReadsTranslateOnBothServers(bool sqlServer)
    {
        var builder = new DbContextOptionsBuilder<MailOutboxContext>();
        using var context = new MailOutboxContext(
            (
                sqlServer
                    ? builder.UseSqlServer(
                        "Server=sqlserver.invalid;Database=tasselli;Encrypt=True"
                    )
                    : builder.UseNpgsql(
                        "Host=postgres.invalid;Database=tasselli"
                    )
            ).Options
        );
        string Sql(MailOutboxShare share) =>
            MailOutboxWorker
                .Due(context.Set<MailOutboxRecord>(), share, 1, 30)
                .ToQueryString()
                .Replace("[", "", StringComparison.Ordinal)
                .Replace("]", "", StringComparison.Ordinal)
                .Replace("\"", "", StringComparison.Ordinal);

        string all = Sql(Assert.Single(Shares(_ => { })));
        MailOutboxShare[] shares = Shares(options =>
            options.Lanes.Add(
                new() { AppIds = { "ops" }, TemplateKeys = { "reset", "code" } }
            )
        );
        string lane = Sql(shares[0]);
        string others = Sql(shares[1]);

        Assert.DoesNotContain("m.AppId", all, StringComparison.Ordinal);
        Assert.DoesNotContain("m.TemplateKey", all, StringComparison.Ordinal);
        Assert.Matches(
            @"\(m\.AppId = @\w+ OR m\.TemplateKey = @\w+ OR m\.TemplateKey = @\w+\)",
            lane
        );
        Assert.Matches(
            @"m\.AppId <> @\w+ AND m\.TemplateKey <> @\w+ AND m\.TemplateKey <> @\w+",
            others
        );
        foreach (string sql in new[] { all, lane, others })
        {
            Assert.Contains(
                "ORDER BY m.DueUtcTicks, m.Id",
                sql,
                StringComparison.Ordinal
            );
            Assert.DoesNotContain("json", sql, StringComparison.Ordinal);
            Assert.DoesNotContain("ANY", sql, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void LanesAreValidatedWithTheOptions()
    {
        Assert.True(Valid(_ => { }));
        Assert.True(Valid(Urgent));
        Assert.True(Valid(options => options.Lanes.Add(Lane(9))));
        // The items of no lane keep at least one place.
        Assert.False(Valid(options => options.Lanes.Add(Lane(10))));
        Assert.False(
            Valid(options =>
            {
                options.Lanes.Add(Lane(5));
                options.Lanes.Add(Lane(5));
            })
        );
        Assert.False(Valid(options => options.Lanes.Add(Lane(0))));
        Assert.False(Valid(options => options.Lanes.Add(new())));
        Assert.False(Valid(options => options.Lanes.Add(null!)));
        Assert.False(
            Valid(options =>
                options.Lanes.Add(new() { TemplateKeys = { "Not A Key" } })
            )
        );
        Assert.False(
            Valid(options => options.Lanes.Add(new() { AppIds = { null! } }))
        );
        Assert.False(
            Valid(options =>
            {
                for (int lane = 0; lane <= MailOutboxLane.MaximumLanes; lane++)
                {
                    options.Lanes.Add(Lane(1));
                }
            })
        );
        Assert.False(
            Valid(options =>
            {
                MailOutboxLane lane = new();
                for (int key = 0; key <= MailOutboxLane.MaximumKeys; key++)
                {
                    lane.TemplateKeys.Add("key" + key);
                }
                options.Lanes.Add(lane);
            })
        );
    }

    // A deploy that changes the lanes runs both settings for a while.
    private static async Task DifferentLanesAsync(bool postgres)
    {
        await using var fixture = new MailOutboxFixture(postgres);
        var transport = new RecordingTransport();
        await using ServiceProvider first = await StartAsync(
            fixture,
            transport,
            Urgent
        );
        await using ServiceProvider second = fixture.Services(
            transport,
            options =>
                options.Lanes.Add(
                    new() { TemplateKeys = { "welcome" }, Reserved = 7 }
                )
        );
        await using ServiceProvider third = fixture.Services(transport);
        await EnqueueAsync(fixture, first, 30, "welcome");
        await EnqueueAsync(fixture, first, 30, "reset");

        int claimed = 60;
        for (int round = 0; round < 40 && claimed > 0; round++)
        {
            claimed = (
                await Task.WhenAll(
                    new[] { first, second, third }.Select(provider =>
                        Task.Run(() => BatchAsync(provider))
                    )
                )
            ).Sum(pass => pass.Claimed);
        }

        Assert.Equal(60, transport.Sent.Count);
        Assert.Equal(60, Distinct(transport));
        await using MailOutboxContext context = fixture.CreateDbContext();
        Assert.Equal(
            60,
            await context
                .Set<MailOutboxRecord>()
                .CountAsync(row =>
                    row.State == MailOutboxState.Accepted && row.Attempts == 1
                )
        );
    }

    private static void Urgent(MailOutboxOptions options) =>
        options.Lanes.Add(new() { TemplateKeys = { "reset" }, Reserved = 2 });

    private static MailOutboxLane Lane(int reserved) =>
        new() { AppIds = { "ops" }, Reserved = reserved };

    private static bool Valid(Action<MailOutboxOptions> configure)
    {
        var options = new MailOutboxOptions { MessageIdDomain = "mail.test" };
        configure(options);
        return options.IsValid();
    }

    private static MailOutboxShare[] Shares(Action<MailOutboxOptions> configure)
    {
        var options = new MailOutboxOptions();
        configure(options);
        return MailOutboxShare.Of(options);
    }

    private static async Task<ServiceProvider> StartAsync(
        MailOutboxFixture fixture,
        RecordingTransport transport,
        Action<MailOutboxOptions> configure,
        Action<IServiceCollection>? extra = null
    )
    {
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        return fixture.Services(transport, configure, extra);
    }

    // A second after the items before, so the later ones are due later.
    private static async Task EnqueueAsync(
        MailOutboxFixture fixture,
        ServiceProvider provider,
        int count,
        string template,
        string app = "qa",
        string? sender = null
    )
    {
        fixture.Clock.Advance(TimeSpan.FromSeconds(1));
        IMailOutbox outbox = provider.GetRequiredService<IMailOutbox>();
        for (int index = 0; index < count; index++)
        {
            await outbox.EnqueueAndSaveAsync(
                new(
                    app,
                    template,
                    "ada@example.test",
                    JsonSerializer.SerializeToElement(
                        new
                        {
                            Name = "Ada",
                            ResetUrl = "https://app.test/reset",
                            Code = "123456",
                            Note = "",
                        }
                    )
                )
                {
                    Sender = sender,
                }
            );
        }
    }

    private static Task<MailOutboxPass> BatchAsync(ServiceProvider provider) =>
        provider
            .GetRequiredService<MailOutboxDispatcher<MailOutboxContext>>()
            .HostedBatchAsync();

    private static string Template(OutgoingMail mail) =>
        mail.Subject.StartsWith("Welcome", StringComparison.Ordinal) ? "welcome"
        : mail.Subject.StartsWith("Reset", StringComparison.Ordinal) ? "reset"
        : "alert";

    private static int Count(RecordingTransport transport, string template) =>
        transport.Sent.Count(mail => Template(mail) == template);

    private static int Distinct(RecordingTransport transport) =>
        transport.Sent.Select(mail => mail.MessageId).Distinct().Count();
}
