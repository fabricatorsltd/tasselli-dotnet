using Fabricators.Application.Localization;

namespace Fabricators.Integrations.Tests;

public sealed class TranslationCatalogBoundsTests
{
    private static readonly TranslationCatalogScope Scope = new(
        "cloud",
        "example.product",
        "tenant-a"
    );

    [Fact]
    public void DefaultsKeepTheOriginalBounds()
    {
        var defaults = new TranslationCatalogOptions();
        Assert.Equal(5000, defaults.MaximumMessages);
        Assert.Equal(256, defaults.MaximumKeyLength);
        Assert.Equal(16384, defaults.MaximumMessageLength);
        Assert.Equal(1_048_576, defaults.MaximumCatalogLength);
        Assert.Equal(5000, defaults.MaximumComposedMessages);
        Assert.True(defaults.IsValid());

        Assert.Throws<ArgumentException>(() =>
            TranslationCatalogComposer.Compose(Scope, App(Keys("a", 5001)))
        );
        Assert.Throws<ArgumentException>(() =>
            TranslationCatalogComposer.Compose(
                Scope,
                App(Message(new string('k', 257), "v"))
            )
        );
        Assert.Throws<ArgumentException>(() =>
            TranslationCatalogComposer.Compose(
                Scope,
                App(Message("k", new string('v', 16385)))
            )
        );
        Assert.Throws<ArgumentException>(() =>
            TranslationCatalogComposer.Compose(
                Scope,
                App(Keys("a", 100, 16384))
            )
        );
        Assert.Throws<ArgumentException>(() =>
            TranslationCatalogComposer.Compose(
                Scope,
                App(Keys("a", 5000)),
                Tenant(Keys("b", 1))
            )
        );
        Assert.Equal(
            5000,
            TranslationCatalogComposer
                .Compose(Scope, App(Keys("a", 5000)), Tenant(Keys("a", 5000)))
                .Messages.Count
        );
    }

    [Fact]
    public void RaisedBoundsComposeLargeAppAndTenantLayers()
    {
        var options = new TranslationCatalogOptions
        {
            MaximumKeyLength = 512,
            MaximumCatalogLength = 5000 * (512 + 16384),
            MaximumComposedMessages = 10_000,
        };
        TranslationCatalogSnapshot resolved =
            TranslationCatalogComposer.Compose(
                Scope,
                App(Keys("a", 5000)),
                Tenant(Keys("b", 5000)),
                options
            );
        Assert.Equal(10_000, resolved.Messages.Count);
        Assert.Equal(
            TranslationCatalogComposer
                .Compose(Scope, App(Keys("a", 1)), Tenant(Keys("b", 1)))
                .Revision,
            TranslationCatalogComposer
                .Compose(
                    Scope,
                    App(Keys("a", 1)),
                    Tenant(Keys("b", 1)),
                    options
                )
                .Revision
        );
        Assert.Equal(
            100,
            TranslationCatalogComposer
                .Compose(Scope, App(Keys("a", 100, 16384)), null, options)
                .Messages.Count
        );
        Assert.Single(
            TranslationCatalogComposer
                .Compose(
                    Scope,
                    App(Message(new string('k', 512), "v")),
                    null,
                    options
                )
                .Messages
        );
        Assert.Throws<ArgumentException>(() =>
            TranslationCatalogComposer.Compose(
                Scope,
                App(Keys("a", 5001)),
                null,
                options
            )
        );
    }

    [Theory]
    [InlineData(0, 256, 16384, 1_048_576, 5000)]
    [InlineData(100_001, 256, 16384, 1_048_576, 200_000)]
    [InlineData(5000, 4097, 16384, 1_048_576, 5000)]
    [InlineData(5000, 256, 1_048_577, 1_048_576, 5000)]
    [InlineData(5000, 256, 16384, 134_217_729, 5000)]
    [InlineData(5000, 256, 16384, 1_048_576, 4999)]
    [InlineData(5000, 256, 16384, 1_048_576, 200_001)]
    public void BoundsKeepHardCaps(
        int messages,
        int keyLength,
        int messageLength,
        int catalogLength,
        int composedMessages
    )
    {
        var options = new TranslationCatalogOptions
        {
            MaximumMessages = messages,
            MaximumKeyLength = keyLength,
            MaximumMessageLength = messageLength,
            MaximumCatalogLength = catalogLength,
            MaximumComposedMessages = composedMessages,
        };
        Assert.False(options.IsValid());
        Assert.Throws<ArgumentException>(() =>
            TranslationCatalogComposer.Compose(
                Scope,
                App(Keys("a", 1)),
                null,
                options
            )
        );
    }

    private static TranslationCatalogSnapshot App(
        Dictionary<string, string> messages
    ) => new(Scope with { TenantId = null }, "it-IT", "app-v1", messages);

    private static TranslationCatalogSnapshot Tenant(
        Dictionary<string, string> messages
    ) => new(Scope, "it-IT", "tenant-v1", messages);

    private static Dictionary<string, string> Message(
        string key,
        string value
    ) => new() { [key] = value };

    private static Dictionary<string, string> Keys(
        string prefix,
        int count,
        int valueLength = 1
    ) =>
        Enumerable
            .Range(0, count)
            .ToDictionary(
                index => prefix + "." + index,
                _ => new string('v', valueLength)
            );
}
