using System.Collections;
using System.Data.Common;
using System.Text;
using System.Text.Json;
using Fabricators.Application.Mailing;
using Fabricators.Infrastructure.Mailing;
using Fabricators.Templating.Scriban;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Primitives;

namespace Fabricators.Integrations.Tests;

public sealed class PackagedMailTemplateTests
{
    private static readonly DateTimeOffset Now = new(
        2026,
        11,
        19,
        9,
        0,
        0,
        TimeSpan.Zero
    );
    private static readonly MailTemplateLocales Locales = new(
        ["en", "it", "it-CH"],
        "en"
    );
    private static readonly JsonElement Data =
        JsonSerializer.SerializeToElement(new { Name = "Ada <admin>" });

    private const string English = """
        {
          "format": 1,
          "appId": "lab",
          "locale": "en",
          "templates": [
            {
              "key": "password-reset",
              "subject": "Reset for {{ Name }}",
              "text": "Hello {{ Name }}",
              "html": "<p>Hello {{ Name }}</p>"
            },
            {
              "key": "welcome",
              "subject": "Welcome",
              "text": "Text",
              "html": "<p>{{ html.escape Name }}</p>",
              "htmlKind": "HtmlExplicitEscaping"
            }
          ]
        }
        """;

    private const string Italian = """
        {
          "format": 1,
          "appId": "lab",
          "locale": "it",
          "templates": [
            {
              "key": "password-reset",
              "subject": "Reimposta per {{ Name }}",
              "text": "Ciao {{ Name }}"
            }
          ]
        }
        """;

    [Fact]
    public async Task PackagedStoreResolvesThroughTheFallbackChain()
    {
        PackagedMailTemplates packaged = Package(
            ("en.json", English),
            ("it.json", "\uFEFF" + Italian),
            ("readme.txt", "ignored")
        );
        var store = new PackagedMailTemplateStore(packaged);
        using var renderer = new ScribanTemplateRenderer();
        var templates = new LocalizedMailTemplates(store, renderer, Locales);

        LocalizedMail italian = await templates.RenderAsync(
            "lab",
            "password-reset",
            "it-CH",
            Data
        );
        LocalizedMail fallback = await templates.RenderAsync(
            "lab",
            "welcome",
            "it",
            Data
        );

        Assert.Equal(3, packaged.Templates.Count);
        Assert.Equal("it", italian.Locale);
        Assert.Equal("Reimposta per Ada <admin>", italian.Subject);
        Assert.Null(italian.HtmlBody);
        Assert.Equal("en", fallback.Locale);
        Assert.Equal("<p>Ada &lt;admin&gt;</p>", fallback.HtmlBody);
        Assert.All(packaged.Templates, template =>
        {
            Assert.Equal(template.Content.ComputeRevision(), template.Revision);
            Assert.Equal(DateTimeOffset.UnixEpoch, template.UpdatedAt);
        });
        Assert.Null(await templates.ResolveAsync("lab", "missing", "it"));
        Assert.Null(await templates.ResolveAsync("qa", "welcome", "en"));
        Assert.Empty(
            await store.ReadAsync("lab", "password-reset", ["IT"], default)
        );
        await Assert.ThrowsAsync<ArgumentException>(() =>
            store.ReadAsync("lab", "welcome", [], default)
        );
        await Assert.ThrowsAsync<ArgumentException>(() =>
            store.ReadAsync(
                "lab",
                "welcome",
                [.. Enumerable.Repeat("en", 17)],
                default
            )
        );
        await Assert.ThrowsAsync<NotSupportedException>(() =>
            store.SaveAsync(
                "lab",
                "welcome",
                "en",
                new("S", "T"),
                null,
                Now,
                default
            )
        );
        await Assert.ThrowsAsync<NotSupportedException>(() =>
            store.DeleteAsync("lab", "welcome", "en", default)
        );
    }

    [Theory]
    [InlineData(
        """{"format":2,"appId":"lab","locale":"en","templates":[{"key":"a","subject":"S","text":"T"}]}"""
    )]
    [InlineData(
        """{"format":1,"appId":"LAB","locale":"en","templates":[{"key":"a","subject":"S","text":"T"}]}"""
    )]
    [InlineData(
        """{"format":1,"appId":"lab","locale":"e n","templates":[{"key":"a","subject":"S","text":"T"}]}"""
    )]
    [InlineData("""{"format":1,"appId":"lab","locale":"en","templates":[]}""")]
    [InlineData(
        """{"format":1,"appId":"lab","locale":"en","templates":[{"key":"A","subject":"S","text":"T"}]}"""
    )]
    [InlineData(
        """{"format":1,"appId":"lab","locale":"en","templates":[{"key":"a","subject":" ","text":"T"}]}"""
    )]
    [InlineData(
        """{"format":1,"appId":"lab","locale":"en","templates":[{"key":"a","subject":"S"}]}"""
    )]
    [InlineData(
        """{"format":1,"appId":"lab","locale":"en","templates":[{"key":"a","subject":"S","text":"T","htmlKind":"Text"}]}"""
    )]
    [InlineData(
        """{"format":1,"appId":"lab","locale":"en","templates":[{"key":"a","subject":"S","text":"T","revision":"x"}]}"""
    )]
    [InlineData(
        """{"format":1,"appId":"lab","appId":"qa","locale":"en","templates":[{"key":"a","subject":"S","text":"T"}]}"""
    )]
    [InlineData(
        """{"format":1,"appId":"lab","locale":"en","templates":[{"key":"a","subject":"S","text":"T"},{"key":"a","subject":"S","text":"T"}]}"""
    )]
    [InlineData(
        """{"format":1,"appId":"lab","locale":"en","templates":[{"key":"a","subject":"S","text":null}]}"""
    )]
    [InlineData(
        """{"format":1,"appId":"lab","locale":"en","templates":[{"key":"a","subject":"S","text":"T",}]}"""
    )]
    public void InvalidContentFailsWhenLoaded(string json)
    {
        Assert.Throws<InvalidDataException>(() => Package(("en.json", json)));
    }

    [Fact]
    public void BoundsAndDuplicatesFailWhenLoaded()
    {
        string oversized = Template("en", "a", new string('s', 2001));
        string nested = English.Replace(
            "\"Welcome\"",
            "\"Welcome\", \"x\": [[[[[[[[1]]]]]]]]",
            StringComparison.Ordinal
        );

        Assert.Throws<InvalidDataException>(() =>
            Package(("en.json", oversized))
        );
        Assert.Throws<InvalidDataException>(() => Package(("en.json", nested)));
        Assert.Throws<InvalidDataException>(() =>
            Package(("en.json", English), ("en-copy.json", English))
        );
        Assert.Throws<InvalidDataException>(() =>
            Package(
                ("it.json", Italian),
                (
                    "it-upper.json",
                    Italian.Replace(
                        "\"it\"",
                        "\"IT\"",
                        StringComparison.Ordinal
                    )
                )
            )
        );
        Assert.Throws<InvalidDataException>(() =>
            Package(("en.json", English + new string(' ', 4 * 1024 * 1024)))
        );
        Assert.Throws<InvalidDataException>(() =>
            Package([
                .. Enumerable
                    .Range(0, 65)
                    .Select(index =>
                        ($"l{index}.json", Template("en", "k" + index, "S"))
                    ),
            ])
        );
        Assert.Throws<InvalidDataException>(() => Package());
        Assert.Throws<InvalidDataException>(() =>
            PackagedMailTemplates.FromFileProvider(
                new MemoryFileProvider([]),
                "Other"
            )
        );
        Assert.Throws<InvalidDataException>(() =>
            PackagedMailTemplates.FromAssembly(
                typeof(PackagedMailTemplateTests).Assembly,
                "Fabricators.Integrations.Tests.MailTemplates."
            )
        );
    }

    [Fact]
    public async Task CombinedModulePackagesServeEveryTemplateOnce()
    {
        PackagedMailTemplates identity = Package(
            ("en.json", English),
            ("it.json", Italian)
        );
        PackagedMailTemplates controlPlane = Package(
            ("en.json", Template("en", "invite", "Join")),
            ("it.json", Template("it", "invite", "Unisciti"))
        );

        var combined = PackagedMailTemplates.Combine(identity, controlPlane);
        using var renderer = new ScribanTemplateRenderer();
        var templates = new LocalizedMailTemplates(
            new PackagedMailTemplateStore(combined),
            renderer,
            Locales
        );

        Assert.Equal(5, combined.Templates.Count);
        Assert.Equal(
            "Unisciti",
            (await templates.RenderAsync("lab", "invite", "it", Data)).Subject
        );
        Assert.Equal(
            "Reimposta per Ada <admin>",
            (
                await templates.RenderAsync("lab", "password-reset", "it", Data)
            ).Subject
        );
        Assert.Throws<InvalidDataException>(() =>
            PackagedMailTemplates.Combine(
                identity,
                Package(("it.json", Template("IT", "password-reset", "S")))
            )
        );
        PackagedMailTemplates[] full =
        [
            .. Enumerable
                .Range(0, 65)
                .Select(index =>
                    Package(("en.json", Templates("m" + index, 256)))
                ),
        ];
        Assert.Throws<InvalidDataException>(() =>
            PackagedMailTemplates.Combine(full)
        );
        Assert.Equal(
            16384,
            PackagedMailTemplates.Combine(full[..64]).Templates.Count
        );
        Assert.Throws<ArgumentException>(() => PackagedMailTemplates.Combine());
        Assert.Throws<ArgumentNullException>(() =>
            PackagedMailTemplates.Combine(identity, null!)
        );
    }

    [Fact]
    public async Task RegistrationLoadsOnceAndRejectsASecondStore()
    {
        var services = new ServiceCollection();
        services.AddFoundationMailTemplates(options =>
        {
            options.Locales.Add("en");
            options.Locales.Add("it");
            options.DefaultLocale = "en";
        });
        services.AddFoundationPackagedMailTemplateStore(
            Package(("en.json", English), ("it.json", Italian))
        );
        await using (ServiceProvider provider = services.BuildServiceProvider())
        {
            await using AsyncServiceScope scope = provider.CreateAsyncScope();
            Assert.Equal(
                "Reimposta per Ada <admin>",
                (
                    await scope
                        .ServiceProvider.GetRequiredService<LocalizedMailTemplates>()
                        .RenderAsync("lab", "password-reset", "it", Data)
                ).Subject
            );
        }

        Assert.Throws<InvalidOperationException>(() =>
            services.AddFoundationPackagedMailTemplateStore(
                Package(("en.json", English))
            )
        );
        var efFirst = new ServiceCollection();
        efFirst.AddFoundationMailTemplateStore<PrimitivesContext>();
        Assert.Throws<InvalidOperationException>(() =>
            efFirst.AddFoundationPackagedMailTemplateStore(
                Package(("en.json", English))
            )
        );
    }

    [Fact]
    public async Task SyncUpsertsByRevisionAndIsIdempotent()
    {
        await using var f = new PrimitivesFixture();
        await f.InitializeAsync();
        var store = new EfMailTemplateStore<PrimitivesContext>(f);
        await store.SaveAsync(
            "lab",
            "custom",
            "en",
            new("Kept", "Kept"),
            null,
            Now,
            default
        );
        PackagedMailTemplates first = Package(
            ("en.json", English),
            ("it.json", Italian)
        );

        Assert.Equal(
            new MailTemplateSyncResult(3, 0, 0, 0),
            await store.SyncAsync(
                first,
                MailTemplateSyncMode.ReplaceChanged,
                Now,
                default
            )
        );
        Assert.Equal(
            new MailTemplateSyncResult(0, 0, 3, 0),
            await store.SyncAsync(
                first,
                MailTemplateSyncMode.ReplaceChanged,
                Now.AddHours(1),
                default
            )
        );
        MailTemplate stored = Assert.Single(
            await store.ReadAsync("lab", "password-reset", ["it"], default)
        );
        Assert.Equal(Now, stored.UpdatedAt);
        Assert.Equal(first.Templates[2].Revision, stored.Revision);

        await store.SaveAsync(
            "lab",
            "welcome",
            "en",
            new("Edited", "Edited"),
            null,
            Now,
            default
        );
        PackagedMailTemplates second = Package(
            ("en.json", English),
            (
                "it.json",
                Italian.Replace(
                    "Ciao {{ Name }}",
                    "Salve {{ Name }}",
                    StringComparison.Ordinal
                )
            )
        );
        Assert.Equal(
            new MailTemplateSyncResult(0, 2, 1, 0),
            await store.SyncAsync(
                second,
                MailTemplateSyncMode.ReplaceChanged,
                Now.AddHours(2),
                default
            )
        );

        MailTemplate italian = Assert.Single(
            await store.ReadAsync("lab", "password-reset", ["it"], default)
        );
        MailTemplate english = Assert.Single(
            await store.ReadAsync("lab", "password-reset", ["en"], default)
        );
        MailTemplate restored = Assert.Single(
            await store.ReadAsync("lab", "welcome", ["en"], default)
        );
        Assert.Equal("Salve {{ Name }}", italian.Content.TextSource);
        Assert.Equal(italian.Content.ComputeRevision(), italian.Revision);
        Assert.Equal(Now.AddHours(2), italian.UpdatedAt);
        Assert.Equal(Now, english.UpdatedAt);
        Assert.Equal("Welcome", restored.Content.SubjectSource);
        Assert.Equal(
            TemplateOutputKind.HtmlExplicitEscaping,
            restored.Content.HtmlKind
        );
        Assert.Single(await store.ReadAsync("lab", "custom", ["en"], default));
        await using PrimitivesContext context = f.CreateDbContext();
        Assert.Equal(4, await context.Set<MailTemplateRecord>().CountAsync());
    }

    [Fact]
    public async Task SyncInsertMissingKeepsEditedRows()
    {
        await using var f = new PrimitivesFixture();
        await f.InitializeAsync();
        var store = new EfMailTemplateStore<PrimitivesContext>(f);
        await store.SyncAsync(
            Package(("en.json", English)),
            MailTemplateSyncMode.InsertMissing,
            Now,
            default
        );
        MailTemplate edited = (
            await store.SaveAsync(
                "lab",
                "welcome",
                "en",
                new("Edited", "Edited"),
                null,
                Now.AddHours(1),
                default
            )
        )!;

        Assert.Equal(
            new MailTemplateSyncResult(1, 0, 2, 0),
            await store.SyncAsync(
                Package(("en.json", English), ("it.json", Italian)),
                MailTemplateSyncMode.InsertMissing,
                Now.AddHours(2),
                default
            )
        );
        MailTemplate kept = Assert.Single(
            await store.ReadAsync("lab", "welcome", ["en"], default)
        );
        Assert.Equal("Edited", kept.Content.SubjectSource);
        Assert.Equal(edited.Revision, kept.Revision);
        Assert.Single(
            await store.ReadAsync("lab", "password-reset", ["it"], default)
        );
    }

    [Fact]
    public async Task SyncSkipsARowEditedBetweenItsReadAndReplacement()
    {
        var concurrent = new BeforeFirstUpdate();
        await using var f = new PrimitivesFixture(false, concurrent);
        await f.InitializeAsync();
        var store = new EfMailTemplateStore<PrimitivesContext>(f);
        await store.SaveAsync(
            "lab",
            "welcome",
            "en",
            new("Old", "Old"),
            null,
            Now,
            default
        );
        concurrent.Action = () =>
            store.SaveAsync(
                "lab",
                "welcome",
                "en",
                new("Admin", "Admin"),
                null,
                Now.AddHours(1),
                default
            );

        Assert.Equal(
            new MailTemplateSyncResult(1, 0, 0, 1),
            await store.SyncAsync(
                Package(("en.json", English)),
                MailTemplateSyncMode.ReplaceChanged,
                Now.AddHours(2),
                default
            )
        );
        MailTemplate kept = Assert.Single(
            await store.ReadAsync("lab", "welcome", ["en"], default)
        );
        Assert.Equal("Admin", kept.Content.SubjectSource);
        Assert.Equal(Now.AddHours(1), kept.UpdatedAt);
    }

    // Runs a concurrent write just before the first UPDATE that EF sends.
    private static string Template(string locale, string key, string subject) =>
        JsonSerializer.Serialize(
            new
            {
                format = 1,
                appId = "lab",
                locale,
                templates = new[]
                {
                    new
                    {
                        key,
                        subject,
                        text = "T",
                    },
                },
            }
        );

    private static string Templates(string prefix, int count) =>
        JsonSerializer.Serialize(
            new
            {
                format = 1,
                appId = "lab",
                locale = "en",
                templates = Enumerable
                    .Range(0, count)
                    .Select(index => new
                    {
                        key = prefix + "-" + index,
                        subject = "S",
                        text = "T",
                    }),
            }
        );

    private static PackagedMailTemplates Package(
        params (string Name, string Content)[] files
    ) =>
        PackagedMailTemplates.FromFileProvider(
            new MemoryFileProvider(files),
            "MailTemplates"
        );

    private sealed class BeforeFirstUpdate : DbCommandInterceptor
    {
        public Func<Task>? Action { get; set; }

        public override async ValueTask<
            InterceptionResult<int>
        > NonQueryExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<int> result,
            CancellationToken cancellationToken = default
        )
        {
            Func<Task>? action = Action;
            if (
                action is not null
                && command.CommandText.StartsWith(
                    "UPDATE",
                    StringComparison.Ordinal
                )
            )
            {
                Action = null;
                await action();
            }
            return result;
        }
    }

    private sealed class MemoryFileProvider(
        (string Name, string Content)[] files
    ) : IFileProvider
    {
        public IDirectoryContents GetDirectoryContents(string subpath) =>
            subpath == "MailTemplates"
                ? new Contents([
                    .. files.Select(file => new MemoryFile(
                        file.Name,
                        file.Content
                    )),
                ])
                : NotFoundDirectoryContents.Singleton;

        public IFileInfo GetFileInfo(string subpath) =>
            new NotFoundFileInfo(subpath);

        public IChangeToken Watch(string filter) => NullChangeToken.Singleton;
    }

    private sealed class Contents(IFileInfo[] files) : IDirectoryContents
    {
        public bool Exists => true;

        public IEnumerator<IFileInfo> GetEnumerator() =>
            ((IEnumerable<IFileInfo>)files).GetEnumerator();

        IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();
    }

    private sealed class MemoryFile(string name, string content) : IFileInfo
    {
        private readonly byte[] _bytes = Encoding.UTF8.GetBytes(content);

        public bool Exists => true;
        public long Length => _bytes.Length;
        public string? PhysicalPath => null;
        public string Name => name;
        public DateTimeOffset LastModified => DateTimeOffset.UnixEpoch;
        public bool IsDirectory => false;

        public Stream CreateReadStream() => new MemoryStream(_bytes);
    }
}
