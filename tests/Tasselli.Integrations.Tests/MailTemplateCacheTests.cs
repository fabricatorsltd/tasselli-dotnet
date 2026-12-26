using System.Data.Common;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Mailing;
using Tasselli.Application.Services;
using Tasselli.Caching.FusionCache;
using Tasselli.Infrastructure.Mailing;

namespace Tasselli.Integrations.Tests;

public sealed class MailTemplateCacheTests
{
    private static readonly DateTimeOffset Now = new(
        2026,
        12,
        21,
        9,
        0,
        0,
        TimeSpan.Zero
    );

    [Fact]
    public async Task ACachedSourceIsNotReadAgainAndAnEditAppliesAtOnce()
    {
        await using Harness h = await Harness.CreateAsync();
        await h.SaveAsync("en", "Hello");
        await h.SaveAsync("it", "Ciao");
        IReadOnlyList<MailTemplate> first = await h.ReadAsync();
        Assert.Equal(1, h.Reads.Sources);

        IReadOnlyList<MailTemplate> second = await h.ReadAsync();

        Assert.Equal(1, h.Reads.Sources);
        Assert.Equal(
            first.OrderBy(row => row.Locale),
            second.OrderBy(row => row.Locale)
        );

        // Another instance writes: this one never hears of it.
        await new EfMailTemplateStore<PrimitivesContext>(h.Fixture).SaveAsync(
            "qa",
            "welcome",
            "en",
            Content("Hi"),
            null,
            Now.AddMinutes(1),
            default
        );
        MailTemplate edited = (await h.ReadAsync()).Single(row =>
            row.Locale == "en"
        );
        Assert.Equal("Hi", edited.Content.SubjectSource);
        Assert.Equal(Now.AddMinutes(1), edited.UpdatedAt);

        await h.Store.DeleteAsync("qa", "welcome", "en", default);
        Assert.Equal("it", Assert.Single(await h.ReadAsync()).Locale);
    }

    [Fact]
    public async Task EveryPartOfTheContentSurvivesTheCache()
    {
        await using Harness h = await Harness.CreateAsync();
        MailTemplateContent content = new("S", null, "<p>H</p>")
        {
            HtmlKind = TemplateOutputKind.HtmlExplicitEscaping,
            LayoutKey = "frame",
        };
        await h.Store.SaveAsync(
            "qa",
            "welcome",
            "en",
            content,
            null,
            Now,
            default
        );
        await h.ReadAsync();

        Assert.Equal(content, Assert.Single(await h.ReadAsync()).Content);
        Assert.Equal(1, h.Reads.Sources);
        // A distributed cache stores the entry as JSON.
        Assert.Equal(
            content,
            System.Text.Json.JsonSerializer.Deserialize<MailTemplateContent>(
                System.Text.Json.JsonSerializer.Serialize(content)
            )
        );
    }

    [Fact]
    public async Task ARevisionThatIsNotTheHashOfTheSourcesIsNeverCached()
    {
        await using Harness h = await Harness.CreateAsync();
        await h.SaveAsync("en", "Hello");
        await SetAsync("Hello", "1");
        await h.ReadAsync();
        await SetAsync("Edited by hand", "1");

        Assert.Equal(
            "Edited by hand",
            Assert.Single(await h.ReadAsync()).Content.SubjectSource
        );

        async Task SetAsync(string subject, string revision)
        {
            await using PrimitivesContext context = h.Fixture.CreateDbContext();
            await context
                .Set<MailTemplateRecord>()
                .ExecuteUpdateAsync(update =>
                    update
                        .SetProperty(row => row.SubjectSource, subject)
                        .SetProperty(row => row.Revision, revision)
                );
        }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ACacheThatFailsOrLiesCostsAReadNotTheMail(bool fails)
    {
        await using Harness h = await Harness.CreateAsync(
            new BrokenCache(fails ? null : Content("Forged"))
        );
        await h.SaveAsync("en", "Hello");

        for (int read = 1; read <= 2; read++)
        {
            Assert.Equal(
                "Hello",
                Assert.Single(await h.ReadAsync()).Content.SubjectSource
            );
            Assert.Equal(read, h.Reads.Sources);
        }
    }

    // The cache ignores its token, as a host's own may.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ACacheThatNeverAnswersIsAskedOnceAndTheMailGoesOn(
        bool onRead
    )
    {
        var cache = new HungCache(onRead);
        await using Harness h = await Harness.CreateAsync(cache);
        await h.SaveAsync("en", "Hello");
        await h.SaveAsync("it", "Ciao");

        IReadOnlyList<MailTemplate> rows = await h.ReadAsync()
            .WaitAsync(TimeSpan.FromSeconds(20));

        Assert.Equal(2, rows.Count);
        Assert.Equal(onRead ? (1, 0) : (1, 1), (cache.Reads, cache.Writes));
    }

    [Fact]
    public async Task ACallerThatGivesUpIsNotAnsweredFromTheDatabase()
    {
        using var gone = new CancellationTokenSource();
        // The caller leaves while the cache is asked, whatever the load.
        var cache = new HungCache(true) { OnRead = gone.Cancel };
        await using Harness h = await Harness.CreateAsync(cache);
        await h.SaveAsync("en", "Hello");

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            h.Store.ReadAsync("qa", "welcome", ["en"], gone.Token)
        );
        Assert.Equal(1, cache.Reads);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task WithoutACacheOrWithItOffOneQueryReadsTheRows(
        bool switchedOff
    )
    {
        await using Harness h = await Harness.CreateAsync(
            cache: switchedOff ? new BrokenCache(null) : null,
            fusion: false,
            configure: options => options.Cache = !switchedOff
        );
        await h.SaveAsync("en", "Hello");
        h.Reads.All = 0;

        await h.ReadAsync();
        await h.ReadAsync();

        Assert.Equal(2, h.Reads.All);
        Assert.Equal(2, h.Reads.Sources);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(8 * 24 * 3600)]
    public void ADurationOutOfRangeIsRefused(int seconds)
    {
        using ServiceProvider provider = new ServiceCollection()
            .AddTasselliMailTemplateStore<PrimitivesContext>(options =>
                options.CacheDuration = TimeSpan.FromSeconds(seconds)
            )
            .BuildServiceProvider();

        Assert.Throws<OptionsValidationException>(() =>
            provider
                .GetRequiredService<IOptions<MailTemplateStoreOptions>>()
                .Value
        );
    }

    private static MailTemplateContent Content(string subject) =>
        new(subject, "Text", "<p>Html</p>");

    private sealed class Harness : IAsyncDisposable
    {
        private readonly ServiceProvider _provider;
        private readonly AsyncServiceScope _scope;

        public PrimitivesFixture Fixture { get; }

        public SourceReads Reads { get; }

        public IMailTemplateStore Store { get; }

        private Harness(
            PrimitivesFixture fixture,
            SourceReads reads,
            ServiceProvider provider
        )
        {
            Fixture = fixture;
            Reads = reads;
            _provider = provider;
            _scope = provider.CreateAsyncScope();
            Store =
                _scope.ServiceProvider.GetRequiredService<IMailTemplateStore>();
        }

        public static async Task<Harness> CreateAsync(
            ICacheService? cache = null,
            bool fusion = true,
            Action<MailTemplateStoreOptions>? configure = null
        )
        {
            var reads = new SourceReads();
            var fixture = new PrimitivesFixture(false, reads);
            await fixture.InitializeAsync();
            var services = new ServiceCollection();
            services.AddLogging();
            services.AddSingleton<IDbContextFactory<PrimitivesContext>>(
                fixture
            );
            if (cache is not null)
            {
                services.AddSingleton(cache);
            }
            else if (fusion)
            {
                services.AddTasselliCache();
            }
            if (configure is null)
            {
                services.AddTasselliMailTemplateStore<PrimitivesContext>();
            }
            else
            {
                services.AddTasselliMailTemplateStore<PrimitivesContext>(
                    configure
                );
            }
            return new(fixture, reads, services.BuildServiceProvider());
        }

        public Task<MailTemplate?> SaveAsync(string locale, string subject) =>
            Store.SaveAsync(
                "qa",
                "welcome",
                locale,
                Content(subject),
                null,
                Now,
                default
            );

        public async Task<IReadOnlyList<MailTemplate>> ReadAsync()
        {
            return await Store.ReadAsync(
                "qa",
                "welcome",
                ["en", "it"],
                default
            );
        }

        public async ValueTask DisposeAsync()
        {
            await _scope.DisposeAsync();
            await _provider.DisposeAsync();
            await Fixture.DisposeAsync();
        }
    }

    // Counts the reads of a list of rows, and those that fetch the sources.
    private sealed class SourceReads : DbCommandInterceptor
    {
        public int All { get; set; }

        public int Sources { get; private set; }

        public override ValueTask<
            InterceptionResult<DbDataReader>
        > ReaderExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<DbDataReader> result,
            CancellationToken cancellationToken = default
        )
        {
            if (
                command.CommandText.StartsWith(
                    "SELECT",
                    StringComparison.Ordinal
                )
                && !command.CommandText.Contains(
                    "LIMIT",
                    StringComparison.Ordinal
                )
            )
            {
                All++;
                Sources += command.CommandText.Contains(
                    "HtmlSource",
                    StringComparison.Ordinal
                )
                    ? 1
                    : 0;
            }
            return ValueTask.FromResult(result);
        }
    }

    private sealed class HungCache(bool onRead) : ICacheService
    {
        public int Reads { get; private set; }

        public int Writes { get; private set; }

        public Action? OnRead { get; init; }

        public Task<T?> GetOrSetAsync<T>(
            string key,
            Func<CancellationToken, Task<T>> factory,
            TimeSpan duration,
            CancellationToken token = default
        ) => throw new NotSupportedException();

        public Task<T?> GetOrDefaultAsync<T>(
            string key,
            CancellationToken token = default
        )
        {
            Reads++;
            OnRead?.Invoke();
            return onRead
                ? new TaskCompletionSource<T?>().Task
                : Task.FromResult(default(T));
        }

        public Task SetAsync<T>(
            string key,
            T value,
            TimeSpan duration,
            CancellationToken token = default
        )
        {
            Writes++;
            return new TaskCompletionSource().Task;
        }

        public Task RemoveAsync(
            string key,
            CancellationToken token = default
        ) => throw new NotSupportedException();
    }

    // Answers with a forged entry, or fails when there is none.
    private sealed class BrokenCache(MailTemplateContent? forged)
        : ICacheService
    {
        public Task<T?> GetOrSetAsync<T>(
            string key,
            Func<CancellationToken, Task<T>> factory,
            TimeSpan duration,
            CancellationToken token = default
        ) => throw new NotSupportedException();

        public Task<T?> GetOrDefaultAsync<T>(
            string key,
            CancellationToken token = default
        ) =>
            forged is null
                ? throw new TimeoutException()
                : Task.FromResult((T?)(object)forged);

        public Task SetAsync<T>(
            string key,
            T value,
            TimeSpan duration,
            CancellationToken token = default
        ) => throw new TimeoutException();

        public Task RemoveAsync(
            string key,
            CancellationToken token = default
        ) => throw new NotSupportedException();
    }
}
