using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Metadata;
using Tasselli.Webhooks;
using Tasselli.Webhooks.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

public sealed class WebhookStoreShapeTests
{
    [Fact]
    public void TheModelHasSixTablesAndNoFilterOrCheckConstraint()
    {
        using WebhookStoreFixture.WebhookContext context = new(
            new DbContextOptionsBuilder<WebhookStoreFixture.WebhookContext>()
                .UseSqlite("Data Source=:memory:")
                .Options,
            0
        );
        IEntityType[] types =
        [
            .. context.GetService<IDesignTimeModel>().Model.GetEntityTypes(),
        ];
        Assert.Equal(
            [
                "webhook_attempts",
                "webhook_deliveries",
                "webhook_message_subjects",
                "webhook_messages",
                "webhook_secrets",
                "webhook_subscriptions",
            ],
            types.Select(type => type.GetTableName()!).Order()
        );
        foreach (IEntityType type in types)
        {
            Assert.Empty(type.GetCheckConstraints());
            Assert.All(type.GetIndexes(), index =>
                Assert.Null(index.GetFilter())
            );
        }
    }

    [Fact]
    public void TheUniqueSourceKeyFitsTheSqlServerKeyLimit()
    {
        using WebhookStoreFixture.WebhookContext context = new(
            new DbContextOptionsBuilder<WebhookStoreFixture.WebhookContext>()
                .UseSqlite("Data Source=:memory:")
                .Options,
            0
        );
        IEntityType messages = context.Model.FindEntityType(
            typeof(WebhookMessageRecord)
        )!;
        IIndex unique = Assert.Single(messages.GetIndexes(), index =>
            index.IsUnique
        );
        int characters = unique.Properties.Sum(property =>
            property.GetMaxLength() ?? 0
        );
        // nvarchar is two bytes a character; the key limit is 900 bytes.
        Assert.True(characters <= 400);
        Assert.True(characters * 2 <= 900);
    }

    [Fact]
    public void EveryRecordHidesItsFieldsFromToString()
    {
        Assert.Equal(
            "[webhook subscription record]",
            new WebhookSubscriptionRecord
            {
                Url = "https://x/secret",
            }.ToString()
        );
        Assert.Equal(
            "[webhook secret record]",
            new WebhookSecretRecord { Protected = "cipher" }.ToString()
        );
        Assert.Equal(
            "[webhook message record]",
            new WebhookMessageRecord().ToString()
        );
    }

    [Fact]
    public void TheJitterStaysBetweenHalfTheCeilingAndTheCeiling()
    {
        var options = new WebhookOptions();
        foreach (int attempt in new[] { 1, 2, 3, 5, 10, 20, 40 })
        {
            TimeSpan ceiling = WebhookRetry.Ceiling(attempt, options);
            Assert.True(ceiling <= options.MaximumBackoff);
            foreach (double jitter in new[] { 0, 0.25, 0.5, 1 })
            {
                TimeSpan delay = WebhookRetry.Delay(
                    attempt,
                    options,
                    null,
                    () => jitter
                );
                Assert.InRange(delay, ceiling / 2, ceiling);
            }
            TimeSpan random = WebhookRetry.Delay(attempt, options, null);
            Assert.InRange(random, ceiling / 2, ceiling);
        }
        Assert.Equal(
            TimeSpan.FromSeconds(10),
            WebhookRetry.Ceiling(1, options)
        );
        Assert.Equal(
            TimeSpan.FromSeconds(20),
            WebhookRetry.Ceiling(2, options)
        );
        Assert.Equal(TimeSpan.FromHours(2), WebhookRetry.Ceiling(30, options));
        Assert.Equal(
            TimeSpan.FromSeconds(5),
            WebhookRetry.Delay(1, options, null, () => 0)
        );
    }

    [Fact]
    public void RetryAfterReplacesTheDelayWithinTheCaps()
    {
        var options = new WebhookOptions();
        Assert.Equal(
            TimeSpan.FromSeconds(90),
            WebhookRetry.Delay(1, options, TimeSpan.FromSeconds(90))
        );
        Assert.Equal(
            options.FirstBackoff,
            WebhookRetry.Delay(1, options, TimeSpan.FromSeconds(1))
        );
        Assert.Equal(
            options.FirstBackoff,
            WebhookRetry.Delay(1, options, TimeSpan.FromSeconds(-50))
        );
        Assert.Equal(
            TimeSpan.FromHours(1),
            WebhookRetry.Delay(1, options, TimeSpan.FromDays(2))
        );
    }
}
