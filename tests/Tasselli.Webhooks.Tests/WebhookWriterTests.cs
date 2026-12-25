using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Webhooks;
using Tasselli.Webhooks.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

public sealed class WebhookWriterTests
{
    [Fact]
    public Task APublicationInsideATransactionIsStoredAndSealed() =>
        StoredAndSealedAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerAPublicationInsideATransactionIsStoredAndSealed() =>
        StoredAndSealedAsync(true);

    [Fact]
    public Task ARollbackLeavesNoMessage() => RollbackAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerARollbackLeavesNoMessage() => RollbackAsync(true);

    [Fact]
    public Task TheSameSourceKeyIsADuplicateInOneScopeOnly() =>
        DuplicateAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerTheSameSourceKeyIsADuplicateInOneScopeOnly() =>
        DuplicateAsync(true);

    [Fact]
    public Task SourceKeysThatDifferOnlyInCaseAreTwoMessages() =>
        CaseAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerSourceKeysThatDifferOnlyInCaseAreTwoMessages() =>
        CaseAsync(true);

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task ACrossDatabaseWriteIsWrongStore(bool catalog) =>
        WrongStoreAsync(false, catalog);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerACrossDatabaseWriteIsWrongStore() =>
        WrongStoreAsync(true, false);

    [Fact]
    public Task RacingPublishersEndWithOneRow() => RaceAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerRacingPublishersEndWithOneRow() => RaceAsync(true);

    [Fact]
    public Task EveryShapeErrorIsRefusedBeforeAnyWrite() => ShapesAsync(false);

    [Fact]
    public async Task ASealedPayloadCopiedToAnotherRowDoesNotOpen()
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync();
        WebhookPublishResult first = await fixture.PublishAsync(sourceKey: "a");
        WebhookPublishResult second = await fixture.PublishAsync(
            sourceKey: "b"
        );
        byte[] sealedFirst = await fixture.ReadAsync(context =>
            context
                .Set<WebhookMessageRecord>()
                .Where(row => row.Id == first.MessageId)
                .Select(row => row.Sealed)
                .SingleAsync()
        );
        Assert.ThrowsAny<System.Security.Cryptography.CryptographicException>(
            () =>
                fixture.Runtime.Payloads.Unprotect(
                    WebhookProtection.Message(
                        "webhooks",
                        0,
                        second.MessageId,
                        "tenant"
                    ),
                    sealedFirst,
                    1_000_000
                )
        );
        Assert.ThrowsAny<System.Security.Cryptography.CryptographicException>(
            () =>
                fixture.Runtime.Payloads.Unprotect(
                    WebhookProtection.Message(
                        "webhooks",
                        1,
                        first.MessageId,
                        "tenant"
                    ),
                    sealedFirst,
                    1_000_000
                )
        );
        // Neither in another scope nor as a payload that names none.
        Assert.ThrowsAny<System.Security.Cryptography.CryptographicException>(
            () =>
                WebhookProtection.OpenMessage(
                    fixture.Runtime.Payloads,
                    fixture.Runtime.Options,
                    0,
                    first.MessageId,
                    "tenant-b",
                    sealedFirst
                )
        );
    }

    // The payload against the serializer's own bytes of the data.
    [Theory]
    [InlineData("{}")]
    [InlineData("{ \"a\" : [ 1 , 2.50e3 , null , true ] ,\n \"b\" : {} }")]
    [InlineData(
        "{\"\u00e8 <&'+\":\"\ud83d\ude80 \\u003c \\/ \\n\",\"a\":\"1\",\"a\":\"2\"}"
    )]
    public async Task ThePayloadHoldsTheSerializedData(string json)
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync();
        PreparedWebhookEvent prepared = await PrepareAsync(fixture, json);
        using var data = JsonDocument.Parse(json);
        Assert.Equal(
            "{\"type\":\"invoice.paid\",\"timestamp\":\"2026-12-18T10:00:00.123Z\",\"data\":"
                + Encoding.UTF8.GetString(
                    JsonSerializer.SerializeToUtf8Bytes(data.RootElement)
                )
                + "}",
            Encoding.UTF8.GetString(prepared.Payload.Span)
        );
    }

    // Counted as written: without white space, and with its escapes.
    [Theory]
    [InlineData("x", 1)]
    [InlineData("<", 6)]
    [InlineData("\u00e8", 6)]
    public async Task TheDataLimitCountsTheWrittenBytes(string item, int bytes)
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(configure: options =>
                options.MaximumDataBytes = 8 + 6_000 * bytes
            );
        string fits =
            "{ \"a\" : \""
            + string.Concat(Enumerable.Repeat(item, 6_000))
            + "\""
            + new string(' ', 50_000)
            + "}";
        using var data = JsonDocument.Parse(fits);
        Assert.Equal(
            8 + 6_000 * bytes,
            JsonSerializer.SerializeToUtf8Bytes(data.RootElement).Length
        );
        await PrepareAsync(fixture, fits);
        ArgumentException error = await Assert.ThrowsAsync<ArgumentException>(
            () =>
                PrepareAsync(fixture, fits.Replace("\"a\"", "\"ab\""))
        );
        Assert.StartsWith(
            "Data is larger than MaximumDataBytes.",
            error.Message,
            StringComparison.Ordinal
        );
    }

    // Data the serializer refuses: nested past its depth, or with half of a
    // surrogate pair.
    [Fact]
    public async Task DataTheSerializerRefusesIsRefusedTheSameWay()
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync();
        await PrepareAsync(fixture, Nested(64));
        foreach (string json in new[] { Nested(65), "{\"a\":\"\\ud83d\"}" })
        {
            using var data = JsonDocument.Parse(
                json,
                new JsonDocumentOptions { MaxDepth = 200 }
            );
            Exception expected = Assert.ThrowsAny<Exception>(() =>
                JsonSerializer.SerializeToUtf8Bytes(data.RootElement)
            );
            Exception actual = await Assert.ThrowsAnyAsync<Exception>(() =>
                PrepareAsync(fixture, json)
            );
            Assert.Equal(expected.GetType(), actual.GetType());
        }

        static string Nested(int depth) =>
            string.Concat(Enumerable.Repeat("{\"a\":", depth - 1))
            + "{}"
            + new string('}', depth - 1);
    }

    private static async Task<PreparedWebhookEvent> PrepareAsync(
        WebhookStoreFixture fixture,
        string json
    )
    {
        using var data = JsonDocument.Parse(
            json,
            new JsonDocumentOptions { MaxDepth = 200 }
        );
        return await fixture
            .Services.GetRequiredService<IWebhookWriter>()
            .PrepareAsync(
                new WebhookEvent(
                    "tenant",
                    WebhookStoreFixture.Type,
                    data.RootElement,
                    "k"
                )
                {
                    OccurredAt = new DateTimeOffset(
                        2026,
                        12,
                        18,
                        10,
                        0,
                        0,
                        123,
                        TimeSpan.Zero
                    ),
                }
            );
    }

    private static async Task StoredAndSealedAsync(bool server)
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(server);
        IWebhookWriter writer =
            fixture.Services.GetRequiredService<IWebhookWriter>();
        using var data = JsonDocument.Parse("{\"invoiceId\":42}");
        var webhookEvent = new WebhookEvent(
            "tenant",
            WebhookStoreFixture.Type,
            data.RootElement,
            "invoice:42:paid"
        )
        {
            OccurredAt = new DateTimeOffset(
                2026,
                12,
                18,
                10,
                0,
                0,
                123,
                TimeSpan.Zero
            ),
            SubjectKeys = ["acct-1", "acct-2", "acct-1"],
        };
        PreparedWebhookEvent prepared = await writer.PrepareAsync(webhookEvent);
        WebhookPublishResult result;
        await using (
            WebhookStoreFixture.WebhookContext context = fixture.Open()
        )
        {
            await using IDbContextTransaction transaction =
                await context.Database.BeginTransactionAsync();
            result = await writer.PublishAsync(prepared, context);
            await context.SaveChangesAsync();
            await transaction.CommitAsync();
        }
        Assert.False(result.Duplicate);
        Assert.StartsWith("msg_", result.MessageId, StringComparison.Ordinal);
        Assert.Equal(36, result.MessageId.Length);
        WebhookMessageRecord message = await fixture.ReadAsync(context =>
            context.Set<WebhookMessageRecord>().AsNoTracking().SingleAsync()
        );
        Assert.Equal(WebhookMessageState.Pending, message.State);
        Assert.Equal(
            fixture.Clock.GetUtcNow().UtcTicks,
            message.CreatedUtcTicks
        );
        Assert.DoesNotContain(
            "invoiceId",
            Encoding.UTF8.GetString(message.Sealed),
            StringComparison.Ordinal
        );
        string payload = Encoding.UTF8.GetString(
            fixture.Runtime.Payloads.Unprotect(
                WebhookProtection.Message(
                    "webhooks",
                    0,
                    result.MessageId,
                    "tenant"
                ),
                message.Sealed,
                1_000_000
            )
        );
        Assert.Equal(
            "{\"type\":\"invoice.paid\",\"timestamp\":\"2026-12-18T10:00:00.123Z\",\"data\":{\"invoiceId\":42}}",
            payload
        );
        string[] subjects = await fixture.ReadAsync(context =>
            context
                .Set<WebhookMessageSubjectRecord>()
                .AsNoTracking()
                .OrderBy(row => row.SubjectKey)
                .Select(row => row.SubjectKey)
                .ToArrayAsync()
        );
        Assert.Equal(["acct-1", "acct-2"], subjects);
    }

    private static async Task RollbackAsync(bool server)
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(server);
        IWebhookWriter writer =
            fixture.Services.GetRequiredService<IWebhookWriter>();
        using var data = JsonDocument.Parse("{}");
        await using (
            WebhookStoreFixture.WebhookContext context = fixture.Open()
        )
        {
            await using IDbContextTransaction transaction =
                await context.Database.BeginTransactionAsync();
            await writer.PublishAsync(
                new WebhookEvent(
                    "tenant",
                    WebhookStoreFixture.Type,
                    data.RootElement,
                    "k"
                ),
                context
            );
            await context.SaveChangesAsync();
            await transaction.RollbackAsync();
        }
        Assert.Equal(
            0,
            await fixture.ReadAsync(context =>
                context.Set<WebhookMessageRecord>().CountAsync()
            )
        );
    }

    private static async Task CaseAsync(bool server)
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(server);
        WebhookPublishResult lower = await fixture.PublishAsync(
            sourceKey: "invoice:abc:paid"
        );
        WebhookPublishResult upper = await fixture.PublishAsync(
            sourceKey: "invoice:ABC:paid"
        );
        WebhookPublishResult again = await fixture.PublishAsync(
            sourceKey: "invoice:ABC:paid"
        );
        Assert.False(lower.Duplicate);
        Assert.False(upper.Duplicate);
        Assert.NotEqual(lower.MessageId, upper.MessageId);
        Assert.True(again.Duplicate);
        Assert.Equal(upper.MessageId, again.MessageId);
        string[] keys = await fixture.ReadAsync(context =>
            context
                .Set<WebhookMessageRecord>()
                .Select(row => row.SourceKey)
                .ToArrayAsync()
        );
        Assert.Equal(2, keys.Length);
        Assert.Contains("invoice:abc:paid", keys);
        Assert.Contains("invoice:ABC:paid", keys);
    }

    private static async Task DuplicateAsync(bool server)
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(server);
        WebhookPublishResult first = await fixture.PublishAsync(
            sourceKey: "same"
        );
        WebhookPublishResult again = await fixture.PublishAsync(
            sourceKey: "same"
        );
        WebhookPublishResult other = await fixture.PublishAsync(
            scope: "other",
            sourceKey: "same"
        );
        Assert.False(first.Duplicate);
        Assert.True(again.Duplicate);
        Assert.Equal(first.MessageId, again.MessageId);
        Assert.False(other.Duplicate);
        Assert.NotEqual(first.MessageId, other.MessageId);
        // Two publications in one context see each other before the save.
        IWebhookWriter writer =
            fixture.Services.GetRequiredService<IWebhookWriter>();
        using var data = JsonDocument.Parse("{}");
        await using WebhookStoreFixture.WebhookContext context = fixture.Open();
        var webhookEvent = new WebhookEvent(
            "tenant",
            WebhookStoreFixture.Type,
            data.RootElement,
            "pending"
        );
        WebhookPublishResult one = await writer.PublishAsync(
            webhookEvent,
            context
        );
        WebhookPublishResult two = await writer.PublishAsync(
            webhookEvent,
            context
        );
        Assert.False(one.Duplicate);
        Assert.True(two.Duplicate);
        Assert.Equal(one.MessageId, two.MessageId);
    }

    private static async Task WrongStoreAsync(bool server, bool catalog)
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(
                server,
                databases: 2,
                catalog: catalog
            );
        IWebhookWriter writer =
            fixture.Services.GetRequiredService<IWebhookWriter>();
        using var data = JsonDocument.Parse("{}");
        // Scope "b/x" lives in database 1; the context is database 0.
        await using WebhookStoreFixture.WebhookContext wrong = fixture.Open(0);
        WebhookException error = await Assert.ThrowsAsync<WebhookException>(
            () =>
                writer.PublishAsync(
                    new WebhookEvent(
                        "b/x",
                        WebhookStoreFixture.Type,
                        data.RootElement,
                        "k"
                    ),
                    wrong
                )
        );
        Assert.Equal(WebhookErrors.WrongStore, error.Code);
        await using WebhookStoreFixture.WebhookContext right = fixture.Open(1);
        WebhookPublishResult result = await writer.PublishAsync(
            new WebhookEvent(
                "b/x",
                WebhookStoreFixture.Type,
                data.RootElement,
                "k"
            ),
            right
        );
        Assert.False(result.Duplicate);
        // A scope the router does not know is refused too.
        await Assert.ThrowsAsync<WebhookException>(() =>
            fixture.Publisher.PublishAndSaveAsync(
                new WebhookEvent(
                    "missing/x",
                    WebhookStoreFixture.Type,
                    data.RootElement,
                    "k"
                )
            )
        );
    }

    private static async Task RaceAsync(bool server)
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(server);
        WebhookPublishResult[] results = await Task.WhenAll(
            Enumerable
                .Range(0, 8)
                .Select(_ =>
                    Task.Run(() => fixture.PublishAsync(sourceKey: "race"))
                )
        );
        Assert.Equal(1, results.Count(result => !result.Duplicate));
        Assert.Single(results.Select(result => result.MessageId).Distinct());
        Assert.Equal(
            1,
            await fixture.ReadAsync(context =>
                context.Set<WebhookMessageRecord>().CountAsync()
            )
        );
    }

    private static async Task ShapesAsync(bool server)
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(server);
        IWebhookWriter writer =
            fixture.Services.GetRequiredService<IWebhookWriter>();
        using var data = JsonDocument.Parse("{}");
        using var array = JsonDocument.Parse("[]");
        string type = WebhookStoreFixture.Type;
        WebhookEvent[] bad =
        [
            new("", type, data.RootElement, "k"),
            new("tasselli:account", type, data.RootElement, "k"),
            new("tenant", "undeclared.type", data.RootElement, "k"),
            new("tenant", WebhookKeys.PingType, data.RootElement, "k"),
            new("tenant", type, array.RootElement, "k"),
            new("tenant", type, default, "k"),
            new("tenant", type, data.RootElement, ""),
            new("tenant", type, data.RootElement, "tasselli:ping:1"),
            new("tenant", type, data.RootElement, new string('a', 201)),
            new("tenant", type, data.RootElement, "k")
            {
                SubjectKeys = default,
            },
            new("tenant", type, data.RootElement, "k")
            {
                SubjectKeys = [.. Enumerable.Range(0, 9).Select(i => "s" + i)],
            },
            new("tenant", type, data.RootElement, "k") { SubjectKeys = [" "] },
        ];
        foreach (WebhookEvent webhookEvent in bad)
        {
            await Assert.ThrowsAsync<ArgumentException>(() =>
                writer.PrepareAsync(webhookEvent)
            );
        }
        using var big = JsonDocument.Parse(
            "{\"a\":\"" + new string('x', 70_000) + "\"}"
        );
        await Assert.ThrowsAsync<ArgumentException>(() =>
            writer.PrepareAsync(
                new WebhookEvent("tenant", type, big.RootElement, "k")
            )
        );
        Assert.Equal(
            0,
            await fixture.ReadAsync(context =>
                context.Set<WebhookMessageRecord>().CountAsync()
            )
        );
    }
}
