using System.Collections.Concurrent;
using System.Net;
using System.Text;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Mailing;
using Tasselli.Application.Notifications;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Infrastructure.Notifications;
using Tasselli.Notifications.AspNetCore;
using Tasselli.Tenancy;
using static Tasselli.Integrations.Tests.NotificationStoreFixture;

namespace Tasselli.Integrations.Tests;

// One-click unsubscribe (NT 9.6, 4.1 targets, 12): the headers on mail, the
// target rows, the token, the replay rule, the effect and the route.
public sealed partial class NotificationUnsubscribeTests
{
    private const string Prefix =
        UnsubscribeOrigin
        + NotificationDispatcherOptions.DefaultUnsubscribePath;
    private const string Route = "/notifications/unsubscribe/";
    private const string MultipartType = "multipart/form-data; boundary=b";
    private static readonly TenantDatabase Database = new(0);

    [Fact]
    public async Task MailOfATypeThatIsNotMandatoryCarriesTheOneClickHeaders()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        fixture.Directory.Addresses[Subject(1)] = "ada@example.com";
        await fixture.PublishAsync(Publication("a/1", "s-1"));
        await fixture.PublishAsync(
            Publication("a/1", "m-1", type: MandatoryType)
        );

        await DrainAsync(Dispatcher(fixture));

        MailOutboxItem[] items = [.. fixture.Outbox.Items];
        Assert.Equal(2, items.Length);
        MailOutboxItem mandatory = Assert.Single(items, item =>
            item.ListUnsubscribe is null
        );
        Assert.NotNull(mandatory);
        MailOutboxItem mail = Assert.Single(items, item =>
            item.ListUnsubscribe is not null
        );
        Assert.True(mail.ListUnsubscribe!.OneClick);
        Assert.Null(mail.ListUnsubscribe.MailTo);
        string token = Token(mail);
        Assert.True(
            NotificationUnsubscribeTokens.TryRead(
                token,
                [UnsubscribeKey],
                out NotificationUnsubscribeTokens.Claims claims
            )
        );
        NotificationUnsubscribeTargetRecord target = Assert.Single(
            await Targets(fixture)
        );
        Assert.Equal(
            (UnsubscribeKey.Id, (short)0, target.Id),
            (claims.KeyId, claims.Index, claims.Target)
        );
        Assert.Equal(
            fixture.Clock.Now.ToUnixTimeSeconds(),
            claims.IssuedSeconds
        );
        Assert.Equal(
            (
                Key(Subject(1)),
                "a/1",
                NotificationUnsubscribeKind.Type,
                TicketType
            ),
            (target.SubjectKey, target.Scope, target.Kind, target.Type)
        );
        Assert.Equal(
            fixture.Clock.Now.AddDays(180 + 60).UtcTicks,
            target.ExpiresUtcTicks
        );
    }

    [Fact]
    public async Task ADigestMailNamesTheScopesDigestTarget()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        string token = await DigestTokenAsync(fixture);

        NotificationUnsubscribeTargetRecord target = Assert.Single(
            await Targets(fixture)
        );
        Assert.Equal(
            (NotificationUnsubscribeKind.Digest, "", "a/1"),
            (target.Kind, target.Type, target.Scope)
        );
        Assert.True(
            NotificationUnsubscribeTokens.TryRead(
                token,
                [UnsubscribeKey],
                out NotificationUnsubscribeTokens.Claims claims
            )
        );
        Assert.Equal(target.Id, claims.Target);
    }

    [Fact]
    public Task UrlencodedAndMultipartBodiesTurnMailOffOnSqlite() =>
        BodiesAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task UrlencodedAndMultipartBodiesTurnMailOffOnTheTestServer() =>
        BodiesAsync(server: true);

    [Fact]
    public async Task TheEightKibCapCountsTheWholeBody()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        string token = await MailTokenAsync(fixture);
        await using WebApplication app = await StartAsync(fixture);
        using HttpClient client = app.GetTestClient();
        string field = "List-Unsubscribe=One-Click&pad=";

        await PostAsync(
            client,
            token,
            Form(field + new string('x', 8193 - field.Length))
        );
        Assert.Null(await MailSetting(fixture, Subject(1), TicketType));

        await PostAsync(
            client,
            token,
            Form(field + new string('x', 8192 - field.Length))
        );
        Assert.Equal(
            InboxSetting.Off,
            await MailSetting(fixture, Subject(1), TicketType)
        );
    }

    [Fact]
    public async Task AWrongFieldOrContentTypeChangesNothing()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        string token = await MailTokenAsync(fixture);
        await using WebApplication app = await StartAsync(fixture);
        using HttpClient client = app.GetTestClient();

        foreach (
            Body body in new Body[]
            {
                Form("List-Unsubscribe=one-click"),
                Form("List-Unsubscribe=One-Click&List-Unsubscribe=One-Click"),
                Form("list-unsubscribe=One-Click"),
                Form("Unsubscribe=One-Click"),
                Form(""),
                new("text/plain", "List-Unsubscribe=One-Click"),
                new("application/json", """{"List-Unsubscribe":"One-Click"}"""),
                Multipart("List-Unsubscribe", "Yes"),
                Multipart("List-Unsubscribe", "One-Click") with
                {
                    MediaType = "multipart/form-data",
                },
                new(MultipartType, "--b\r\nnot a part"),
                // The field twice, in two parts of one body.
                new(
                    MultipartType,
                    Multipart("List-Unsubscribe", "One-Click").Text[..^4]
                        + "\r\n"
                        + Multipart("List-Unsubscribe", "One-Click").Text[5..]
                ),
            }
        )
        {
            await PostAsync(client, token, body);
        }

        Assert.Null(await MailSetting(fixture, Subject(1), TicketType));
    }

    [Fact]
    public async Task GetAnswers303OrNotFoundAndChangesNothing()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        string token = await MailTokenAsync(fixture);
        await using WebApplication bare = await StartAsync(fixture);
        await using WebApplication redirecting = await StartAsync(
            fixture,
            options => options.PreferencesUrl = "/settings/notifications"
        );

        foreach (string path in new[] { token, token[..^1], "nonsense" })
        {
            using HttpResponseMessage missing = await bare.GetTestClient()
                .GetAsync(new Uri(Route + path, UriKind.Relative));
            Assert.Equal(HttpStatusCode.NotFound, missing.StatusCode);
            Assert.Empty(await missing.Content.ReadAsByteArrayAsync());
            AssertQuiet(missing);
            using HttpResponseMessage moved = await redirecting
                .GetTestClient()
                .GetAsync(new Uri(Route + path, UriKind.Relative));
            Assert.Equal(HttpStatusCode.SeeOther, moved.StatusCode);
            Assert.Equal(
                "/settings/notifications",
                moved.Headers.Location?.OriginalString
            );
            AssertQuiet(moved);
        }

        Assert.Null(await MailSetting(fixture, Subject(1), TicketType));
        Assert.Single(await Targets(fixture));
    }

    [Fact]
    public async Task TokenCasesAreRefused()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        string token = await MailTokenAsync(fixture);
        NotificationUnsubscribeTargetRecord target = Assert.Single(
            await Targets(fixture)
        );
        long now = fixture.Clock.Now.ToUnixTimeSeconds();
        NotificationUnsubscribeKey other = new(
            1,
            [.. Enumerable.Repeat((byte)7, 32)]
        );
        List<string> refused =
        [
            // Wrong key with the same id, and an unknown key id.
            NotificationUnsubscribeTokens.Issue(other, 0, target.Id, now),
            NotificationUnsubscribeTokens.Issue(
                other with
                {
                    Id = 9,
                },
                0,
                target.Id,
                now
            ),
            // Unknown store index and unknown target.
            NotificationUnsubscribeTokens.Issue(
                UnsubscribeKey,
                7,
                target.Id,
                now
            ),
            NotificationUnsubscribeTokens.Issue(
                UnsubscribeKey,
                0,
                Guid.NewGuid(),
                now
            ),
            // Issued in the future, beyond the skew.
            NotificationUnsubscribeTokens.Issue(
                UnsubscribeKey,
                0,
                target.Id,
                now + 600
            ),
            // Truncated, extended and empty.
            token[..^1],
            token[..40],
            token + "A",
            "u1.",
            "",
        ];
        // Every character of both segments with its lowest bit flipped,
        // which includes the unused trailing bits of each segment.
        const string alphabet =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        for (int position = 3; position < token.Length; position++)
        {
            if (token[position] == '.')
            {
                continue;
            }
            char[] flipped = token.ToCharArray();
            flipped[position] = alphabet[alphabet.IndexOf(token[position]) ^ 1];
            refused.Add(new string(flipped));
        }
        INotificationUnsubscriber unsubscriber = Unsubscriber(fixture);

        foreach (string candidate in refused)
        {
            Assert.Equal(
                NotificationUnsubscribeOutcome.Refused,
                await unsubscriber.UnsubscribeAsync(candidate)
            );
        }
        Assert.Null(await MailSetting(fixture, Subject(1), TicketType));

        // A purged target, then an expired one, refuse the genuine token.
        await using (DbContext context = fixture.Open(0))
        {
            await context
                .Set<NotificationUnsubscribeTargetRecord>()
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(
                        row => row.ExpiresUtcTicks,
                        fixture.Clock.Now.UtcTicks
                    )
                );
        }
        Assert.Equal(
            NotificationUnsubscribeOutcome.Refused,
            await unsubscriber.UnsubscribeAsync(token)
        );
        await using (DbContext context = fixture.Open(0))
        {
            await context
                .Set<NotificationUnsubscribeTargetRecord>()
                .ExecuteDeleteAsync();
        }
        Assert.Equal(
            NotificationUnsubscribeOutcome.Refused,
            await unsubscriber.UnsubscribeAsync(token)
        );
        Assert.Null(await MailSetting(fixture, Subject(1), TicketType));
    }

    [Fact]
    public async Task ATokenWorksFor180DaysByDefault()
    {
        Assert.Equal(
            TimeSpan.FromDays(180),
            new NotificationOptions().UnsubscribeTokenLifetime
        );
        await using NotificationStoreFixture fixture = await CreateAsync();
        string token = await MailTokenAsync(fixture);
        INotificationUnsubscriber unsubscriber = Unsubscriber(fixture);

        fixture.Clock.Advance(TimeSpan.FromDays(180));
        Assert.Equal(
            NotificationUnsubscribeOutcome.Refused,
            await unsubscriber.UnsubscribeAsync(token)
        );
        fixture.Clock.Advance(TimeSpan.FromSeconds(-1));
        Assert.Equal(
            NotificationUnsubscribeOutcome.Applied,
            await unsubscriber.UnsubscribeAsync(token)
        );
    }

    [Fact]
    public async Task TheLifetimeRangeIsSevenTo365DaysAtStart()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        foreach (int days in new[] { 6, 366 })
        {
            using IHost host = fixture.Build(options =>
                options.UnsubscribeTokenLifetime = TimeSpan.FromDays(days)
            );
            await Assert.ThrowsAnyAsync<Exception>(() => host.StartAsync());
        }
        foreach (int days in new[] { 7, 365 })
        {
            using IHost host = fixture.Build(options =>
                options.UnsubscribeTokenLifetime = TimeSpan.FromDays(days)
            );
            await host.StartAsync();
            await host.StopAsync();
        }
        // A 7-day token is refused on day 7.
        using IHost week = fixture.Build(options =>
            options.UnsubscribeTokenLifetime = TimeSpan.FromDays(7)
        );
        string token = await MailTokenAsync(fixture);
        fixture.Clock.Advance(TimeSpan.FromDays(7));
        Assert.Equal(
            NotificationUnsubscribeOutcome.Refused,
            await UnsubscribeAsync(week, token)
        );
    }

    [Fact]
    public async Task StartFailsWithoutAKeyOrAnOriginWhenATypeThatIsNotMandatoryAllowsMail()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();

        using IHost keyless = fixture.Build(options =>
            options.UnsubscribeKeys = []
        );
        InvalidOperationException missing =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                keyless.StartAsync()
            );
        Assert.Contains(
            "UnsubscribeKeys",
            missing.Message,
            StringComparison.Ordinal
        );
        using IHost originless = fixture.Build(dispatch: options =>
            options.PublicUnsubscribeOrigin = null
        );
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            originless.StartAsync()
        );
        foreach (
            Action<NotificationOptions> bad in new Action<NotificationOptions>[]
            {
                options =>
                    options.UnsubscribeKeys = [
                        UnsubscribeKey with
                        {
                            Secret = [.. new byte[31]],
                        },
                    ],
                options =>
                    options.UnsubscribeKeys = [UnsubscribeKey with { Id = 0 }],
                options =>
                    options.UnsubscribeKeys = [UnsubscribeKey, UnsubscribeKey],
                options => options.PreferencesUrl = "//evil.example",
                options => options.PreferencesUrl = "http://app.example.com",
                options => options.PreferencesUrl = "https://u@app.example.com",
                options => options.PreferencesUrl = "/a b",
            }
        )
        {
            using IHost host = fixture.Build(bad);
            await Assert.ThrowsAnyAsync<Exception>(() => host.StartAsync());
        }
        foreach (
            string path in new[] { "unsubscribe/", "/u", "/a//b/", "/../" }
        )
        {
            using IHost host = fixture.Build(dispatch: options =>
                options.UnsubscribePath = path
            );
            await Assert.ThrowsAnyAsync<Exception>(() => host.StartAsync());
        }
        // The origin goes into a header as it is: ASCII only.
        foreach (
            string origin in new[]
            {
                "https://b\u00fccher.example",
                "http://app.example.com",
                "https://app.example.com/",
            }
        )
        {
            using IHost host = fixture.Build(dispatch: options =>
                options.PublicUnsubscribeOrigin = origin
            );
            await Assert.ThrowsAnyAsync<Exception>(() => host.StartAsync());
        }
        using IHost fine = fixture.Build(
            options =>
                options.PreferencesUrl = "https://app.example.com/settings",
            dispatch: options =>
            {
                options.PublicUnsubscribeOrigin = null;
                options.PublicOrigin = "https://app.example.com";
                options.UnsubscribePath = "/u/";
            }
        );
        await fine.StartAsync();
        await fine.StopAsync();
    }

    [Fact]
    public async Task KeysRotateTheFirstSignsAndAllVerify()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        string old = await MailTokenAsync(fixture);
        NotificationUnsubscribeKey next = new(
            2,
            [.. Enumerable.Repeat((byte)42, 32)]
        );
        using IHost rotating = fixture.Build(options =>
            options.UnsubscribeKeys = [next, UnsubscribeKey]
        );
        fixture.Directory.Addresses[Subject(2)] = "bob@example.com";
        await fixture.PublishAsync(
            Publication("a/1", "s-2", InboxAudience.ForSubject(Subject(2)))
        );
        await DrainAsync(
            rotating.Services.GetRequiredService<NotificationDispatcher>()
        );
        string fresh = Token(fixture.Outbox.Items.Last());
        Assert.False(
            NotificationUnsubscribeTokens.TryRead(
                fresh,
                [UnsubscribeKey],
                out _
            )
        );
        Assert.True(
            NotificationUnsubscribeTokens.TryRead(
                fresh,
                [next],
                out NotificationUnsubscribeTokens.Claims claims
            )
        );
        Assert.Equal(2, claims.KeyId);

        Assert.Equal(
            NotificationUnsubscribeOutcome.Applied,
            await UnsubscribeAsync(rotating, old)
        );
        using IHost rotated = fixture.Build(options =>
            options.UnsubscribeKeys = [next]
        );
        Assert.Equal(
            NotificationUnsubscribeOutcome.Refused,
            await UnsubscribeAsync(rotated, old)
        );
        Assert.Equal(
            NotificationUnsubscribeOutcome.Applied,
            await UnsubscribeAsync(rotated, fresh)
        );
    }

    [Fact]
    public Task ATypeTokenIssuedBeforeTheLastUpdateIsIgnoredOnSqlite() =>
        TypeReplayAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ATypeTokenIssuedBeforeTheLastUpdateIsIgnoredOnTheTestServer() =>
        TypeReplayAsync(server: true);

    [Fact]
    public Task ADigestTokenIssuedBeforeTheSwitchChangedIsIgnoredOnSqlite() =>
        DigestReplayAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ADigestTokenIssuedBeforeTheSwitchChangedIsIgnoredOnTheTestServer() =>
        DigestReplayAsync(server: true);

    [Fact]
    public async Task ADigestTargetFlipsTheSwitchOnly()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        string token = await DigestTokenAsync(fixture);
        await using (DbContext context = fixture.Open(0))
        {
            context.Add(
                new NotificationPreferenceRecord
                {
                    SubjectKey = Key(Subject(1)),
                    Scope = "a/1",
                    Type = DigestType,
                    Channel = InboxChannel.Mail,
                    Setting = InboxSetting.Weekly,
                }
            );
            context.Add(
                new NotificationPreferenceRecord
                {
                    SubjectKey = Key(Subject(1)),
                    Scope = "a/1",
                    Type = TicketType,
                    Channel = InboxChannel.InApp,
                    Setting = InboxSetting.On,
                }
            );
            await context.SaveChangesAsync();
        }

        Assert.Equal(
            NotificationUnsubscribeOutcome.Applied,
            await Unsubscriber(fixture).UnsubscribeAsync(token)
        );

        await using DbContext check = fixture.Open(0);
        NotificationDigestSettingRecord settings = await check
            .Set<NotificationDigestSettingRecord>()
            .SingleAsync();
        Assert.Equal(
            (false, 8, 1, "a/1"),
            (settings.Enabled, settings.Hour, settings.Weekday, settings.Scope)
        );
        Assert.Equal(
            fixture.Clock.Now.UtcTicks,
            settings.EnabledChangedUtcTicks
        );
        Assert.Equal(
            [InboxSetting.On, InboxSetting.Weekly],
            (
                await check
                    .Set<NotificationPreferenceRecord>()
                    .OrderBy(row => row.Setting)
                    .Select(row => row.Setting)
                    .ToArrayAsync()
            ).Order()
        );
        Assert.Equal(
            NotificationUnsubscribeOutcome.Unchanged,
            await Unsubscriber(fixture).UnsubscribeAsync(token)
        );
    }

    [Fact]
    public async Task TargetRowsOutliveTheNotificationRetention()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        string token = await MailTokenAsync(fixture);
        fixture.Clock.Advance(TimeSpan.FromDays(100));

        await Dispatcher(fixture).MaintainAsync(Database, default);

        Assert.Equal(0, await fixture.CountAsync<NotificationRecord>());
        Assert.Equal(
            0,
            await fixture.CountAsync<NotificationRecipientRecord>()
        );
        Assert.Single(await Targets(fixture));
        Assert.Equal(
            NotificationUnsubscribeOutcome.Applied,
            await Unsubscriber(fixture).UnsubscribeAsync(token)
        );
        // The row goes only at its own expiry, past the token's.
        fixture.Clock.Advance(TimeSpan.FromDays(140));
        await Dispatcher(fixture).MaintainAsync(Database, default);
        Assert.Empty(await Targets(fixture));
    }

    [Fact]
    public Task OneTargetWritePerBatchAndThe30DayThresholdOnSqlite() =>
        TargetWritesAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task OneTargetWritePerBatchAndThe30DayThresholdOnTheTestServer() =>
        TargetWritesAsync(server: true);

    [Fact]
    public async Task EveryOutcomeGetsTheSameAnswer()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        string token = await MailTokenAsync(fixture);
        NotificationUnsubscribeTargetRecord target = Assert.Single(
            await Targets(fixture)
        );
        await using WebApplication app = await StartAsync(fixture);
        using HttpClient client = app.GetTestClient();
        var answers = new List<string>();
        string[] tokens =
        [
            token,
            token,
            token[..^2] + "AA",
            NotificationUnsubscribeTokens.Issue(
                UnsubscribeKey,
                9,
                target.Id,
                fixture.Clock.Now.ToUnixTimeSeconds()
            ),
            "nonsense",
        ];

        foreach (string candidate in tokens)
        {
            answers.Add(await PostAsync(client, candidate, OneClick()));
        }
        answers.Add(await PostAsync(client, token, Form("x=y")));
        answers.Add(
            await PostAsync(client, token, Form(new string('x', 9000)))
        );

        Assert.Single(answers.Distinct());
        Assert.Equal(
            InboxSetting.Off,
            await MailSetting(fixture, Subject(1), TicketType)
        );
    }

    [Fact]
    public async Task TasselliNeverLogsTheToken()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        string token = await MailTokenAsync(fixture);
        using var logs = new Logs();
        await using WebApplication app = await StartAsync(
            fixture,
            logs: logs,
            failing: true
        );
        using HttpClient client = app.GetTestClient();

        await PostAsync(client, token, OneClick());
        await PostAsync(client, token[..^1], OneClick());

        Assert.Contains(logs.Lines, line =>
            line.Category.StartsWith("Tasselli", StringComparison.Ordinal)
        );
        Assert.DoesNotContain(logs.Lines, line =>
            line.Category.StartsWith("Tasselli", StringComparison.Ordinal)
            && (
                line.Text.Contains(token[3..20], StringComparison.Ordinal)
                || line.Text.Contains(
                    "unsubscribe/u1",
                    StringComparison.Ordinal
                )
            )
        );
    }

    [Fact]
    public async Task MappingThrowsWithoutAPolicyAPatternOrTheServices()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        await using WebApplication app = Builder(fixture).Build();
        Assert.ThrowsAny<ArgumentException>(() =>
            app.MapTasselliNotificationUnsubscribe(
                NotificationUnsubscribeEndpoints.DefaultPattern,
                " "
            )
        );
        foreach (
            string pattern in new[]
            {
                "/notifications/unsubscribe",
                "/{token}",
                "notifications/{token}",
                "/{scope}/{token}",
            }
        )
        {
            Assert.ThrowsAny<ArgumentException>(() =>
                app.MapTasselliNotificationUnsubscribe(pattern, "unsubscribe")
            );
        }

        WebApplicationBuilder bare = WebApplication.CreateBuilder();
        bare.WebHost.UseTestServer();
        await using WebApplication empty = bare.Build();
        Assert.Throws<InvalidOperationException>(() =>
            empty.MapTasselliNotificationUnsubscribe(
                NotificationUnsubscribeEndpoints.DefaultPattern,
                "unsubscribe"
            )
        );
    }

    [Fact]
    public async Task AnUnsubscribedDigestIsSkippedAtItsSend()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        string token = await DigestTokenAsync(fixture);
        // The next item waits in the next day's digest.
        await fixture.PublishAsync(Publication("a/1", "s-2", type: DigestType));
        NotificationDispatcher dispatcher = Dispatcher(fixture);
        await DrainAsync(dispatcher);
        Assert.Contains(await DigestRows(fixture), row =>
            row.State == NotificationDigestState.Pending
        );

        Assert.Equal(
            NotificationUnsubscribeOutcome.Applied,
            await Unsubscriber(fixture).UnsubscribeAsync(token)
        );
        fixture.Clock.Now = new(2026, 12, 5, 8, 0, 0, TimeSpan.Zero);
        await DrainAsync(dispatcher);

        Assert.Single(fixture.Outbox.Items);
        Assert.DoesNotContain(await DigestRows(fixture), row =>
            row.State == NotificationDigestState.Pending
        );
        Assert.Contains(await DigestRows(fixture), row =>
            row.State == NotificationDigestState.Skipped
        );
    }

    [Fact]
    public async Task AMailNeverNamesATargetPurgedDuringItsBatch()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        await MailTokenAsync(fixture);
        NotificationUnsubscribeTargetRecord old = Assert.Single(
            await Targets(fixture)
        );
        await using (DbContext context = fixture.Open(0))
        {
            // Expired, not purged yet.
            long now = fixture.Clock.Now.UtcTicks;
            await context
                .Set<NotificationUnsubscribeTargetRecord>()
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(row => row.ExpiresUtcTicks, now)
                );
        }
        int fired = 0;
        // The purge deletes the row right after the batch read it.
        fixture.Commands.AfterReader = async command =>
        {
            if (
                command.CommandText.Contains(
                    "notification_unsubscribe_targets",
                    StringComparison.Ordinal
                )
                && command.CommandText.StartsWith(
                    "SELECT",
                    StringComparison.OrdinalIgnoreCase
                )
                && Interlocked.Exchange(ref fired, 1) == 0
            )
            {
                await using DbContext other = fixture.Open(0);
                await other
                    .Set<NotificationUnsubscribeTargetRecord>()
                    .ExecuteDeleteAsync();
            }
        };
        await fixture.PublishAsync(Publication("a/1", "s-2"));

        await DrainAsync(Dispatcher(fixture));
        fixture.Commands.AfterReader = null;

        Assert.Equal(1, fired);
        string token = Token(fixture.Outbox.Items.Last());
        NotificationUnsubscribeTargetRecord fresh = Assert.Single(
            await Targets(fixture)
        );
        Assert.NotEqual(old.Id, fresh.Id);
        Assert.True(
            NotificationUnsubscribeTokens.TryRead(
                token,
                [UnsubscribeKey],
                out NotificationUnsubscribeTokens.Claims claims
            )
        );
        Assert.Equal(fresh.Id, claims.Target);
        Assert.Equal(
            NotificationUnsubscribeOutcome.Applied,
            await Unsubscriber(fixture).UnsubscribeAsync(token)
        );
    }

    [Fact]
    public async Task AnErasedSubjectGetsNoPreferenceFromARacingUnsubscribe()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        string token = await MailTokenAsync(fixture);
        int fired = 0;
        // Erasure removes the targets after the unsubscribe found no
        // preference row and before it inserts one.
        fixture.Commands.AfterReader = async command =>
        {
            if (
                command.CommandText.Contains(
                    "notification_preferences",
                    StringComparison.Ordinal
                )
                && Interlocked.Exchange(ref fired, 1) == 0
            )
            {
                await using DbContext other = fixture.Open(0);
                await other
                    .Set<NotificationUnsubscribeTargetRecord>()
                    .ExecuteDeleteAsync();
            }
        };

        NotificationUnsubscribeOutcome outcome = await Unsubscriber(fixture)
            .UnsubscribeAsync(token);
        fixture.Commands.AfterReader = null;

        Assert.Equal(1, fired);
        Assert.Equal(NotificationUnsubscribeOutcome.Refused, outcome);
        Assert.Equal(
            0,
            await fixture.CountAsync<NotificationPreferenceRecord>()
        );
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task ATokenNamesItsTenantDatabaseOnSqlite(bool catalog) =>
        TenantAsync(server: false, catalog);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ATokenNamesItsTenantDatabaseOnTheTestServer() =>
        TenantAsync(server: true);

    private static async Task BodiesAsync(bool server)
    {
        await using NotificationStoreFixture fixture = await CreateAsync(
            server
        );
        string ada = await MailTokenAsync(fixture);
        fixture.Directory.Addresses[Subject(2)] = "bob@example.com";
        await fixture.PublishAsync(
            Publication("a/1", "s-2", InboxAudience.ForSubject(Subject(2)))
        );
        await DrainAsync(Dispatcher(fixture));
        string bob = Token(fixture.Outbox.Items.Last());
        await using WebApplication app = await StartAsync(fixture);
        using HttpClient client = app.GetTestClient();

        await PostAsync(client, ada, OneClick());
        await PostAsync(
            client,
            bob,
            Multipart("List-Unsubscribe", "One-Click") with
            {
                MediaType = "multipart/form-data; boundary=\"b\"",
            }
        );

        Assert.Equal(
            InboxSetting.Off,
            await MailSetting(fixture, Subject(1), TicketType)
        );
        Assert.Equal(
            InboxSetting.Off,
            await MailSetting(fixture, Subject(2), TicketType)
        );
        // The next mail of the type is skipped; another type still mails.
        int sent = fixture.Outbox.Items.Count;
        await fixture.PublishAsync(Publication("a/1", "s-3"));
        await fixture.PublishAsync(Publication("a/1", "c-1", type: MailType));
        await DrainAsync(Dispatcher(fixture));
        Assert.Equal(
            MailType,
            await TypeOf(
                fixture,
                Assert.Single(fixture.Outbox.Items.Skip(sent))
            )
        );
    }

    private static async Task TypeReplayAsync(bool server)
    {
        await using NotificationStoreFixture fixture = await CreateAsync(
            server
        );
        string token = await MailTokenAsync(fixture);
        INotificationUnsubscriber unsubscriber = Unsubscriber(fixture);
        // The subject turns mail on just after the mail was sent.
        fixture.Clock.Advance(TimeSpan.FromSeconds(2));
        await SetMailAsync(fixture, Subject(1), InboxSetting.Immediate);

        Assert.Equal(
            NotificationUnsubscribeOutcome.Superseded,
            await unsubscriber.UnsubscribeAsync(token)
        );
        Assert.Equal(
            InboxSetting.Immediate,
            await MailSetting(fixture, Subject(1), TicketType)
        );

        // A later mail's token applies; replaying it after the subject
        // turns mail on again changes nothing.
        fixture.Clock.Advance(TimeSpan.FromSeconds(2));
        await fixture.PublishAsync(Publication("a/1", "s-2"));
        await DrainAsync(Dispatcher(fixture));
        string later = Token(fixture.Outbox.Items.Last());
        Assert.Equal(
            NotificationUnsubscribeOutcome.Applied,
            await unsubscriber.UnsubscribeAsync(later)
        );
        Assert.Equal(
            NotificationUnsubscribeOutcome.Unchanged,
            await unsubscriber.UnsubscribeAsync(later)
        );
        fixture.Clock.Advance(TimeSpan.FromSeconds(2));
        await SetMailAsync(fixture, Subject(1), InboxSetting.Daily);
        Assert.Equal(
            NotificationUnsubscribeOutcome.Superseded,
            await unsubscriber.UnsubscribeAsync(later)
        );
        Assert.Equal(
            InboxSetting.Daily,
            await MailSetting(fixture, Subject(1), TicketType)
        );
    }

    private static async Task DigestReplayAsync(bool server)
    {
        await using NotificationStoreFixture fixture = await CreateAsync(
            server
        );
        string token = await DigestTokenAsync(fixture);
        INotificationUnsubscriber unsubscriber = Unsubscriber(fixture);
        // An hour edit after the mail does not void the link.
        fixture.Clock.Advance(TimeSpan.FromSeconds(2));
        await using (DbContext context = fixture.Open(0))
        {
            context.Add(
                new NotificationDigestSettingRecord
                {
                    SubjectKey = Key(Subject(1)),
                    Scope = "a/1",
                    Enabled = true,
                    Hour = 18,
                    Weekday = 5,
                    UpdatedUtcTicks = fixture.Clock.Now.UtcTicks,
                }
            );
            await context.SaveChangesAsync();
        }
        Assert.Equal(
            NotificationUnsubscribeOutcome.Applied,
            await unsubscriber.UnsubscribeAsync(token)
        );
        Assert.Equal((false, 18, 5), await DigestSettings(fixture));

        // Switched back on after the mail: the old link is ignored.
        fixture.Clock.Advance(TimeSpan.FromSeconds(2));
        await using (DbContext context = fixture.Open(0))
        {
            long now = fixture.Clock.Now.UtcTicks;
            await context
                .Set<NotificationDigestSettingRecord>()
                .ExecuteUpdateAsync(update =>
                    update
                        .SetProperty(row => row.Enabled, true)
                        .SetProperty(row => row.EnabledChangedUtcTicks, now)
                );
        }
        Assert.Equal(
            NotificationUnsubscribeOutcome.Superseded,
            await unsubscriber.UnsubscribeAsync(token)
        );
        Assert.Equal((true, 18, 5), await DigestSettings(fixture));
    }

    private static async Task TargetWritesAsync(bool server)
    {
        await using NotificationStoreFixture fixture = await CreateAsync(
            server
        );
        AuthenticationSubject[] members =
        [
            .. Enumerable.Range(1, 3).Select(Subject),
        ];
        fixture.Access.Members["team"] = members;
        foreach (AuthenticationSubject member in members)
        {
            fixture.Directory.Addresses[member] =
                "a" + member.UserId.ToString("N")[..8] + "@example.com";
        }
        NotificationDispatcher dispatcher = Dispatcher(fixture);
        await fixture.PublishAsync(
            Publication("a/1", "s-1", InboxAudience.ForGroup("team"))
        );
        await DrainAsync(dispatcher);
        NotificationUnsubscribeTargetRecord[] first = await Targets(fixture);
        Assert.Equal(3, first.Length);
        long expiry = fixture.Clock.Now.AddDays(240).UtcTicks;
        Assert.All(first, row => Assert.Equal(expiry, row.ExpiresUtcTicks));

        // 29 days later: one read, no write. A first drain runs the
        // retention purge, which is not part of the batch.
        fixture.Clock.Advance(TimeSpan.FromDays(29));
        await DrainAsync(dispatcher);
        await fixture.PublishAsync(
            Publication("a/1", "s-2", InboxAudience.ForGroup("team"))
        );
        string[] quiet = await TargetCommandsAsync(fixture, dispatcher);
        Assert.Single(quiet);
        Assert.DoesNotContain(quiet, IsWrite);
        Assert.All(await Targets(fixture), row =>
            Assert.Equal(expiry, row.ExpiresUtcTicks)
        );
        Assert.Equal(6, fixture.Outbox.Items.Count);

        // 31 days after the first write: one guarded update for the batch.
        fixture.Clock.Advance(TimeSpan.FromDays(2));
        await DrainAsync(dispatcher);
        await fixture.PublishAsync(
            Publication("a/1", "s-3", InboxAudience.ForGroup("team"))
        );
        string[] extended = await TargetCommandsAsync(fixture, dispatcher);
        Assert.Single(extended, IsWrite);
        Assert.All(await Targets(fixture), row =>
            Assert.Equal(
                fixture.Clock.Now.AddDays(240).UtcTicks,
                row.ExpiresUtcTicks
            )
        );
        Assert.Equal(
            first.Select(row => row.Id).Order(),
            (await Targets(fixture)).Select(row => row.Id).Order()
        );
    }

    private static async Task TenantAsync(bool server, bool catalog = false)
    {
        await using NotificationStoreFixture fixture = await CreateAsync(
            server,
            tenants: true,
            catalog: catalog
        );
        fixture.Directory.Addresses[Subject(1)] = "ada@example.com";
        await fixture.PublishAsync(Publication("b/1", "s-1"));
        NotificationDispatcher dispatcher = Dispatcher(fixture);
        for (int round = 0; round < 100; round++)
        {
            if (!await dispatcher.PassAsync(new TenantDatabase(2), default))
            {
                break;
            }
        }
        string token = Token(Assert.Single(fixture.Outbox.Items));
        Assert.True(
            NotificationUnsubscribeTokens.TryRead(
                token,
                [UnsubscribeKey],
                out NotificationUnsubscribeTokens.Claims claims
            )
        );
        Assert.Equal(2, claims.Index);
        INotificationUnsubscriber unsubscriber = Unsubscriber(fixture);
        long now = fixture.Clock.Now.ToUnixTimeSeconds();

        // The same target named in another store, or in no store. The catalog
        // reads for an unknown index at most once a second.
        fixture.Tenancy?.Advance(TimeSpan.FromSeconds(2));
        foreach (short index in new short[] { 0, 1, 7 })
        {
            Assert.Equal(
                NotificationUnsubscribeOutcome.Refused,
                await unsubscriber.UnsubscribeAsync(
                    NotificationUnsubscribeTokens.Issue(
                        UnsubscribeKey,
                        index,
                        claims.Target,
                        now
                    )
                )
            );
        }
        Assert.Equal(
            NotificationUnsubscribeOutcome.Applied,
            await unsubscriber.UnsubscribeAsync(token)
        );
        await using DbContext context = fixture.Open(2);
        NotificationPreferenceRecord row = await context
            .Set<NotificationPreferenceRecord>()
            .SingleAsync();
        Assert.Equal(
            ("b/1", TicketType, InboxChannel.Mail, InboxSetting.Off),
            (row.Scope, row.Type, row.Channel, row.Setting)
        );
        Assert.Equal(
            0,
            await fixture.CountAsync<NotificationPreferenceRecord>(1)
        );
    }

    // Sends one TicketType mail to subject 1 and returns its token.
    private static async Task<string> MailTokenAsync(
        NotificationStoreFixture fixture
    )
    {
        fixture.Directory.Addresses[Subject(1)] = "ada@example.com";
        await fixture.PublishAsync(Publication("a/1", "s-1"));
        await DrainAsync(Dispatcher(fixture));
        return Token(Assert.Single(fixture.Outbox.Items));
    }

    // Sends subject 1's digest of one DigestType item and returns its token.
    private static async Task<string> DigestTokenAsync(
        NotificationStoreFixture fixture
    )
    {
        fixture.Directory.Addresses[Subject(1)] = "ada@example.com";
        await fixture.PublishAsync(Publication("a/1", "s-1", type: DigestType));
        NotificationDispatcher dispatcher = Dispatcher(fixture);
        await DrainAsync(dispatcher);
        Assert.Empty(fixture.Outbox.Items);
        fixture.Clock.Now = new(2026, 12, 4, 8, 0, 0, TimeSpan.Zero);
        await DrainAsync(dispatcher);
        MailOutboxItem mail = Assert.Single(fixture.Outbox.Items);
        Assert.Equal(NotificationMailTemplates.DigestKey, mail.TemplateKey);
        return Token(mail);
    }

    private static string Token(MailOutboxItem item)
    {
        Assert.NotNull(item.ListUnsubscribe);
        Assert.True(item.ListUnsubscribe.OneClick);
        string url = item.ListUnsubscribe.Url.AbsoluteUri;
        Assert.StartsWith(Prefix, url, StringComparison.Ordinal);
        string token = url[Prefix.Length..];
        // The pattern the kit's forwarders accept.
        Assert.Matches(TokenPattern(), token);
        return token;
    }

    private static async Task<string> PostAsync(
        HttpClient client,
        string token,
        Body body
    )
    {
        using var content = new ByteArrayContent(
            Encoding.UTF8.GetBytes(body.Text)
        );
        content.Headers.TryAddWithoutValidation("Content-Type", body.MediaType);
        using HttpResponseMessage response = await client.PostAsync(
            new Uri(Route + token, UriKind.Relative),
            content
        );
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Empty(await response.Content.ReadAsByteArrayAsync());
        AssertQuiet(response);
        return string.Join(
            "\n",
            response
                .Headers.Concat(response.Content.Headers)
                .Where(header => header.Key != "Date")
                .OrderBy(header => header.Key, StringComparer.Ordinal)
                .Select(header =>
                    header.Key + ": " + string.Join(",", header.Value)
                )
        );
    }

    private static void AssertQuiet(HttpResponseMessage response)
    {
        Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
        Assert.Equal(
            "no-referrer",
            string.Join(",", response.Headers.GetValues("Referrer-Policy"))
        );
        Assert.Equal(
            "noindex",
            string.Join(",", response.Headers.GetValues("X-Robots-Tag"))
        );
    }

    private static Body Form(string text) =>
        new("application/x-www-form-urlencoded", text);

    private static Body OneClick() => Form("List-Unsubscribe=One-Click");

    // One form-data part between "--b" boundaries, as a mailbox provider
    // would send it.
    private static Body Multipart(string name, string value) =>
        new(
            MultipartType,
            "--b\r\nContent-Disposition: form-data; name=\""
                + name
                + "\"\r\n\r\n"
                + value
                + "\r\n--b--\r\n"
        );

    private static WebApplicationBuilder Builder(
        NotificationStoreFixture fixture,
        Action<NotificationOptions>? configure = null,
        Logs? logs = null,
        bool failing = false
    )
    {
        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        fixture.AddServices(builder.Services, configure);
        if (failing)
        {
            // An unsubscriber whose store throws, so the route logs.
            builder.Services.AddScoped<INotificationUnsubscriber>(
                _ => new Throwing()
            );
        }
        if (logs is not null)
        {
            builder.Logging.ClearProviders();
            builder.Logging.SetMinimumLevel(LogLevel.Trace);
            builder.Logging.AddProvider(logs);
        }
        builder.Services.AddRateLimiter(options =>
            options.AddPolicy("unsubscribe", _ =>
                RateLimitPartition.GetNoLimiter("unsubscribe")
            )
        );
        return builder;
    }

    private static async Task<WebApplication> StartAsync(
        NotificationStoreFixture fixture,
        Action<NotificationOptions>? configure = null,
        Logs? logs = null,
        bool failing = false
    )
    {
        WebApplication app = Builder(fixture, configure, logs, failing).Build();
        app.UseRateLimiter();
        app.MapTasselliNotificationUnsubscribe(
            NotificationUnsubscribeEndpoints.DefaultPattern,
            "unsubscribe"
        );
        await app.StartAsync();
        return app;
    }

    private static INotificationUnsubscriber Unsubscriber(
        NotificationStoreFixture fixture
    ) => fixture.Services.GetRequiredService<INotificationUnsubscriber>();

    private static async Task<NotificationUnsubscribeOutcome> UnsubscribeAsync(
        IHost host,
        string token
    )
    {
        using IServiceScope scope = host.Services.CreateScope();
        return await scope
            .ServiceProvider.GetRequiredService<INotificationUnsubscriber>()
            .UnsubscribeAsync(token);
    }

    private static NotificationDispatcher Dispatcher(
        NotificationStoreFixture fixture
    ) => fixture.Services.GetRequiredService<NotificationDispatcher>();

    private static async Task DrainAsync(NotificationDispatcher dispatcher)
    {
        for (int round = 0; round < 1000; round++)
        {
            if (!await dispatcher.PassAsync(Database, default))
            {
                return;
            }
        }
        throw new InvalidOperationException("The dispatcher never went idle.");
    }

    // Drains the dispatcher and returns the commands on the target table.
    private static async Task<string[]> TargetCommandsAsync(
        NotificationStoreFixture fixture,
        NotificationDispatcher dispatcher
    )
    {
        fixture.Commands.Executed.Clear();
        fixture.Commands.Recording = true;
        try
        {
            await DrainAsync(dispatcher);
        }
        finally
        {
            fixture.Commands.Recording = false;
        }
        return
        [
            .. fixture
                .Commands.Executed.Select(command => command.Text)
                .Where(text =>
                    text.Contains(
                        "notification_unsubscribe_targets",
                        StringComparison.Ordinal
                    )
                ),
        ];
    }

    private static bool IsWrite(string text) =>
        text.Contains("INSERT", StringComparison.OrdinalIgnoreCase)
        || text.Contains("UPDATE", StringComparison.OrdinalIgnoreCase);

    private static string Key(AuthenticationSubject subject) =>
        NotificationSubjects.Key(subject);

    private static async Task<NotificationUnsubscribeTargetRecord[]> Targets(
        NotificationStoreFixture fixture
    )
    {
        await using DbContext context = fixture.Open(0);
        return await context
            .Set<NotificationUnsubscribeTargetRecord>()
            .AsNoTracking()
            .ToArrayAsync();
    }

    private static async Task<InboxSetting?> MailSetting(
        NotificationStoreFixture fixture,
        AuthenticationSubject subject,
        string type
    )
    {
        string key = Key(subject);
        await using DbContext context = fixture.Open(0);
        return await context
            .Set<NotificationPreferenceRecord>()
            .Where(row =>
                row.SubjectKey == key
                && row.Scope == "a/1"
                && row.Type == type
                && row.Channel == InboxChannel.Mail
            )
            .Select(row => (InboxSetting?)row.Setting)
            .FirstOrDefaultAsync();
    }

    // The subject's own write through the inbox, as the preferences route does.
    private static async Task SetMailAsync(
        NotificationStoreFixture fixture,
        AuthenticationSubject subject,
        InboxSetting setting
    )
    {
        await fixture.Inbox.SetPreferenceAsync(
            fixture.Access.Reader("ada", "a/1", subject),
            "a/1",
            TicketType,
            InboxChannel.Mail,
            setting
        );
    }

    private static async Task<NotificationDigestRecord[]> DigestRows(
        NotificationStoreFixture fixture
    )
    {
        await using DbContext context = fixture.Open(0);
        return await context
            .Set<NotificationDigestRecord>()
            .AsNoTracking()
            .ToArrayAsync();
    }

    private static async Task<(bool, int, int)> DigestSettings(
        NotificationStoreFixture fixture
    )
    {
        await using DbContext context = fixture.Open(0);
        NotificationDigestSettingRecord row = await context
            .Set<NotificationDigestSettingRecord>()
            .AsNoTracking()
            .SingleAsync();
        return (row.Enabled, row.Hour, row.Weekday);
    }

    private static async Task<string> TypeOf(
        NotificationStoreFixture fixture,
        MailOutboxItem item
    )
    {
        var recipient = Guid.ParseExact(item.DeduplicationKey![3..], "N");
        await using DbContext context = fixture.Open(0);
        return await context
            .Set<NotificationRecipientRecord>()
            .Where(row => row.Id == recipient)
            .Join(
                context.Set<NotificationDeliveryRecord>(),
                row => row.DeliveryId,
                delivery => delivery.Id,
                (row, delivery) => delivery.NotificationId
            )
            .Join(
                context.Set<NotificationRecord>(),
                id => id,
                notification => notification.Id,
                (id, notification) => notification.Type
            )
            .SingleAsync();
    }

    [System.Text.RegularExpressions.GeneratedRegex(
        "^u1\\.[A-Za-z0-9_-]{35}\\.[A-Za-z0-9_-]{43}$"
    )]
    private static partial System.Text.RegularExpressions.Regex TokenPattern();

    private sealed record Body(string MediaType, string Text);

    private sealed class Throwing : INotificationUnsubscriber
    {
        public Task<NotificationUnsubscribeOutcome> UnsubscribeAsync(
            string token,
            CancellationToken cancellationToken = default
        ) => throw new InvalidOperationException("Store down for " + token);
    }

    private sealed class Logs : ILoggerProvider
    {
        public ConcurrentQueue<(string Category, string Text)> Lines { get; } =
        [];

        public ILogger CreateLogger(string categoryName) =>
            new Recorder(categoryName, Lines);

        public void Dispose() { }

        private sealed class Recorder(
            string category,
            ConcurrentQueue<(string Category, string Text)> lines
        ) : ILogger
        {
            public IDisposable? BeginScope<TState>(TState state)
                where TState : notnull => null;

            public bool IsEnabled(LogLevel logLevel) => true;

            public void Log<TState>(
                LogLevel logLevel,
                EventId eventId,
                TState state,
                Exception? exception,
                Func<TState, Exception?, string> formatter
            ) =>
                lines.Enqueue(
                    (category, formatter(state, exception) + exception)
                );
        }
    }
}
