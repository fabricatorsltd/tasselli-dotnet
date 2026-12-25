using System.Reflection;
using System.Text.Json;
using FluentValidation;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Mailing;
using Tasselli.Application.Scheduling;
using Tasselli.Application.Services;
using Tasselli.Caching.FusionCache;
using Tasselli.Kernel.Common;
using Tasselli.Mailing.MailKit;
using Tasselli.Observability;
using Tasselli.Scheduling.Cronos;
using Tasselli.Templating.Scriban;
using Tasselli.Validation;
using ZiggyCreatures.Caching.Fusion;

namespace Tasselli.Integrations.Tests;

public sealed class ServiceTests
{
    [Fact]
    public async Task CacheAdapterIsUsableWithoutEfAndScopeKeysCannotCollide()
    {
        var services = new ServiceCollection();
        services.AddTasselliCache();
        using ServiceProvider provider = services.BuildServiceProvider();
        ICacheService cache = provider.GetRequiredService<ICacheService>();
        string a = new CacheScope("tenant", "a", "maker.app").Key("contact:1");
        string b = new CacheScope("tenant", "b", "maker.app").Key("contact:1");
        Assert.NotEqual(a, b);
        Assert.NotEqual(
            new CacheScope("a:b", "c", "d").Key("x"),
            new CacheScope("a", "b:c", "d").Key("x")
        );
        int generated = 0;
        Assert.Equal(
            42,
            await cache.GetOrSetAsync(
                a,
                _ =>
                {
                    generated++;
                    return Task.FromResult(42);
                },
                TimeSpan.FromMinutes(1)
            )
        );
        Assert.Equal(
            42,
            await cache.GetOrSetAsync(
                a,
                _ => Task.FromResult(100),
                TimeSpan.FromMinutes(1)
            )
        );
        Assert.Equal(1, generated);
        Assert.Null(await cache.GetOrDefaultAsync<string>(b));
        await cache.RemoveAsync(a);
        Assert.Null(await cache.GetOrDefaultAsync<string>(a));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task CacheAdapterUsesTheHostFusionCacheRegisteredBeforeOrAfter(
        bool hostFirst
    )
    {
        var services = new ServiceCollection();
        void AddHostCache() =>
            services
                .AddFusionCache()
                .WithOptions(options => options.CacheKeyPrefix = "host:")
                .WithDefaultEntryOptions(options =>
                    options.Duration = TimeSpan.FromMinutes(7)
                );
        if (hostFirst)
        {
            AddHostCache();
            services.AddTasselliCache();
        }
        else
        {
            services.AddTasselliCache();
            AddHostCache();
        }
        using ServiceProvider provider = services.BuildServiceProvider();
        IFusionCache fusion = provider.GetRequiredService<IFusionCache>();
        Assert.Equal(
            TimeSpan.FromMinutes(7),
            fusion.DefaultEntryOptions.Duration
        );
        ICacheService cache = provider.GetRequiredService<ICacheService>();
        await cache.SetAsync("probe", 5, TimeSpan.FromMinutes(1));
        Assert.Equal(5, await fusion.GetOrDefaultAsync<int>("probe"));
    }

    // The adapter keeps the options of its last duration: the host's defaults
    // still apply, and so do another duration and defaults chosen by key.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task CacheAdapterAppliesTheDefaultsAndEachDuration(bool byKey)
    {
        using var memory = new SeenEntries();
        using var fusion = new FusionCache(
            new FusionCacheOptions
            {
                DefaultEntryOptions = new() { Size = 7 },
                DefaultEntryOptionsProvider = byKey ? new SizeOfKey() : null,
            },
            memory
        );
        var cache = new FusionCacheService(fusion);
        int[] minutes = [1, 1, 5, 5, 1];
        for (int i = 0; i < minutes.Length; i++)
        {
            string key = new('k', i + 1);
            var duration = TimeSpan.FromMinutes(minutes[i]);
            DateTimeOffset before = DateTimeOffset.UtcNow;
            if (i % 2 == 0)
            {
                await cache.SetAsync(key, i, duration);
            }
            else
            {
                await cache.GetOrSetAsync(
                    key,
                    _ => Task.FromResult(i),
                    duration
                );
            }

            ICacheEntry entry = memory.Entries[key];
            Assert.Equal(byKey ? key.Length : 7, entry.Size);
            Assert.InRange(
                entry.AbsoluteExpiration!.Value - before,
                duration,
                duration + TimeSpan.FromSeconds(30)
            );
        }
        Assert.Equal(7, fusion.DefaultEntryOptions.Size);
    }

    [Fact]
    public async Task CacheAdapterAddsADefaultCacheNextToAKeyedOneOfTheHost()
    {
        var services = new ServiceCollection();
        using var keyed = new FusionCache(new FusionCacheOptions());
        services.AddKeyedSingleton<IFusionCache>("host", keyed);
        services.AddTasselliCache();
        using ServiceProvider provider = services.BuildServiceProvider();

        ICacheService cache = provider.GetRequiredService<ICacheService>();
        await cache.SetAsync("probe", 5, TimeSpan.FromMinutes(1));

        Assert.Equal(5, await cache.GetOrDefaultAsync<int>("probe"));
        Assert.Equal(0, await keyed.GetOrDefaultAsync<int>("probe"));
    }

    [Fact]
    public void CronCalculationUsesExplicitTimeZoneAndUtcAcrossDst()
    {
        var calculator = new CronScheduleCalculator();
        var schedule = new ScheduleDefinition("0 9 * * *", "Europe/Rome");
        var before = DateTimeOffset.Parse(
            "2026-03-28T08:00:00Z",
            System.Globalization.CultureInfo.InvariantCulture
        );
        Assert.Equal(
            DateTimeOffset.Parse(
                "2026-03-29T07:00:00Z",
                System.Globalization.CultureInfo.InvariantCulture
            ),
            calculator.Next(schedule, before)
        );
        Assert.ThrowsAny<Exception>(() =>
            calculator.Next(schedule with { Expression = "invalid" }, before)
        );
        Assert.Throws<TimeZoneNotFoundException>(() =>
            calculator.Next(
                schedule with
                {
                    TimeZoneId = "not/a/timezone",
                },
                before
            )
        );
    }

    [Fact]
    public async Task TemplatesHavePerRenderDataHtmlEscapingAndStrictVariables()
    {
        using var renderer = new ScribanTemplateRenderer();
        JsonElement data = JsonSerializer.SerializeToElement(
            new { name = "<b>A&B</b>" }
        );
        Assert.Equal(
            "Hello &lt;b&gt;A&amp;B&lt;/b&gt;",
            await renderer.RenderAsync(
                "Hello {{ name }}",
                data,
                TemplateOutputKind.Html
            )
        );
        Assert.Equal(
            "Hello <b>A&B</b>",
            await renderer.RenderAsync(
                "Hello {{ name }}",
                data,
                TemplateOutputKind.Text
            )
        );
        await Assert.ThrowsAnyAsync<Exception>(() =>
            renderer.RenderAsync("{{ missing }}", data, TemplateOutputKind.Text)
        );
        await Assert.ThrowsAnyAsync<Exception>(() =>
            renderer.RenderAsync(
                "{{ include 'private-file' }}",
                data,
                TemplateOutputKind.Text
            )
        );
        string[] results = await Task.WhenAll(
            Enumerable
                .Range(0, 20)
                .Select(i =>
                    renderer.RenderAsync(
                        "{{ name }}",
                        JsonSerializer.SerializeToElement(
                            new
                            {
                                name = i.ToString(
                                    System
                                        .Globalization
                                        .CultureInfo
                                        .InvariantCulture
                                ),
                            }
                        ),
                        TemplateOutputKind.Text
                    )
                )
        );
        Assert.Equal(20, results.Distinct().Count());
    }

    [Fact]
    public async Task TemplatesRejectOversizedInputOutputAndCancelledRendering()
    {
        using var renderer = new ScribanTemplateRenderer();
        JsonElement data = JsonSerializer.SerializeToElement(
            new { name = "ok" }
        );
        TemplateLimitException sourceLimit =
            await Assert.ThrowsAsync<TemplateLimitException>(() =>
                renderer.RenderAsync(
                    new string('a', 65537),
                    data,
                    TemplateOutputKind.Text
                )
            );
        Assert.Equal(TemplateLimit.Source, sourceLimit.Limit);
        TemplateLimitException outputLimit =
            await Assert.ThrowsAsync<TemplateLimitException>(() =>
                renderer.RenderAsync(
                    "{{ for i in 1..1000 }}"
                        + new string('a', 2000)
                        + "{{ end }}",
                    data,
                    TemplateOutputKind.Text
                )
            );
        Assert.Equal(TemplateLimit.Output, outputLimit.Limit);
        using var cancelled = new CancellationTokenSource();
        await cancelled.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            renderer.RenderAsync(
                "{{ name }}",
                data,
                TemplateOutputKind.Text,
                cancelled.Token
            )
        );
    }

    [Theory]
    [InlineData("smtp.example.test", SmtpSecurity.UnencryptedLoopback, false)]
    [InlineData("127.0.0.1", SmtpSecurity.UnencryptedLoopback, true)]
    [InlineData("smtp.example.test", SmtpSecurity.StartTls, true)]
    [InlineData("smtp.example.test", SmtpSecurity.Tls, true)]
    public void SmtpNeverSilentlyDowngradesRemoteTransport(
        string host,
        SmtpSecurity security,
        bool valid
    )
    {
        var options = new SmtpOptions { Host = host, Security = security };
        Assert.Equal(valid, options.IsValid());
        if (!valid)
        {
            Assert.Throws<OptionsValidationException>(() =>
                new SmtpMailTransport(
                    Options.Create(options),
                    TimeProvider.System
                )
            );
        }
    }

    [Fact]
    public async Task ExplicitValidatorRegistrationReturnsTasselliErrors()
    {
        var services = new ServiceCollection();
        Assert.Throws<ArgumentException>(() =>
            services.AddTasselliValidation()
        );
        services.AddTasselliValidation(typeof(PayloadValidator).Assembly);
        using ServiceProvider provider = services.BuildServiceProvider();
        using IServiceScope scope = provider.CreateScope();
        RequestValidation<Payload> validation =
            scope.ServiceProvider.GetRequiredService<
                RequestValidation<Payload>
            >();
        Assert.True((await validation.ValidateAsync(new("valid"))).IsSuccess);
        Assert.True((await validation.ValidateAsync(new(""))).IsFailure);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AValidatorNamesItsFieldsOnlyWithTheOption(bool named)
    {
        var services = new ServiceCollection();
        Assembly assembly = typeof(PayloadValidator).Assembly;
        if (named)
        {
            services.AddTasselliValidation(
                options => options.NameFields = true,
                assembly
            );
            // A later call without options keeps them.
            services.AddTasselliValidation(
                typeof(RequestValidation<>).Assembly
            );
        }
        else
        {
            services.AddTasselliValidation(assembly);
        }
        using ServiceProvider provider = services.BuildServiceProvider();
        using IServiceScope scope = provider.CreateScope();
        Result result = await scope
            .ServiceProvider.GetRequiredService<RequestValidation<Parcel>>()
            .ValidateAsync(new([new(""), new("00100")]));
        Error[] errors = Assert.IsType<ValidationError>(result.Error).Errors;
        Assert.Equal(
            [
                (named ? "lines[0].postalCode" : null, "NotEmptyValidator"),
                (null, "Parcel.Refused"),
            ],
            errors.Select(error =>
                ((error as FieldValidationError)?.Field, error.Code)
            )
        );
    }

    [Theory]
    [InlineData("Name", "name")]
    [InlineData("VATNumber", "vatNumber")]
    [InlineData("ID", "id")]
    [InlineData("IDs[12].URL", "iDs[12].url")]
    [InlineData("Rows[Key.One].Value", "rows[Key.One].value")]
    [InlineData("Grid[0][1]", "grid[0][1]")]
    public async Task AFieldIsWrittenAsJsonWritesTheProperty(
        string property,
        string field
    )
    {
        var validator = new InlineValidator<Payload>();
        validator
            .RuleFor(x => x.Name)
            .NotEmpty()
            .OverridePropertyName(property);
        Result result = await new RequestValidation<Payload>(
            [validator],
            new RequestValidationOptions { NameFields = true }
        ).ValidateAsync(new(""));
        Assert.Equal(
            field,
            Assert
                .IsType<FieldValidationError>(
                    Assert.Single(
                        Assert.IsType<ValidationError>(result.Error).Errors
                    )
                )
                .Field
        );
    }

    [Fact]
    public async Task RequestMeasurementsAreIsolatedAcrossParallelAsyncFlows()
    {
        TimingSnapshot[] snapshots = await Task.WhenAll(
            Enumerable
                .Range(1, 20)
                .Select(async i =>
                {
                    var measurements = new RequestMeasurements();
                    using IDisposable scope = measurements.Activate();
                    await Task.Yield();
                    await Task.WhenAll(
                        Enumerable
                            .Range(0, 10)
                            .Select(_ =>
                                Task.Run(() =>
                                    RequestMeasurements.Current!.Record(
                                        TimingComponent.Database,
                                        TimeSpan.FromMilliseconds(i)
                                    )
                                )
                            )
                    );
                    return measurements.Snapshot;
                })
        );
        for (int i = 0; i < snapshots.Length; i++)
        {
            Assert.Equal(10, snapshots[i].DatabaseCount);
            Assert.Equal((i + 1) * 10, snapshots[i].DatabaseMilliseconds);
        }
        Assert.Null(RequestMeasurements.Current);
    }

    public sealed record Payload(string Name);

    public sealed record ParcelLine(string PostalCode);

    public sealed record Parcel(ParcelLine[] Lines);

    public sealed class ParcelValidator : AbstractValidator<Parcel>
    {
        public ParcelValidator()
        {
            RuleForEach(x => x.Lines)
                .ChildRules(line => line.RuleFor(x => x.PostalCode).NotEmpty());
            RuleFor(x => x).Must(_ => false).WithErrorCode("Parcel.Refused");
        }
    }

    public sealed class PayloadValidator : AbstractValidator<Payload>
    {
        public PayloadValidator() => RuleFor(x => x.Name).NotEmpty();
    }

    private sealed class SizeOfKey : FusionCacheEntryOptionsProvider
    {
        public override FusionCacheEntryOptions? GetEntryOptions(
            FusionCacheEntryOptionsProviderContext ctx,
            string key,
            out bool canMutate
        )
        {
            canMutate = true;
            return new() { Size = key.Length };
        }
    }

    private sealed class SeenEntries : IMemoryCache
    {
        private readonly MemoryCache _inner = new(new MemoryCacheOptions());

        public Dictionary<object, ICacheEntry> Entries { get; } = [];

        public ICacheEntry CreateEntry(object key) =>
            Entries[key] = _inner.CreateEntry(key);

        public bool TryGetValue(object key, out object? value) =>
            _inner.TryGetValue(key, out value);

        public void Remove(object key) => _inner.Remove(key);

        public void Dispose() => _inner.Dispose();
    }
}
