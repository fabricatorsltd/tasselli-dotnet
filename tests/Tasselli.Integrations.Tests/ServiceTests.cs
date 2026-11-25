using System.Text.Json;
using Fabricators.Application.Mailing;
using Fabricators.Application.Scheduling;
using Fabricators.Application.Services;
using Fabricators.Caching.FusionCache;
using Fabricators.Mailing.MailKit;
using Fabricators.Observability;
using Fabricators.Scheduling.Cronos;
using Fabricators.Templating.Scriban;
using Fabricators.Validation;
using FluentValidation;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace Fabricators.Integrations.Tests;

public sealed class ServiceTests
{
    [Fact]
    public async Task CacheAdapterIsUsableWithoutEfAndScopeKeysCannotCollide()
    {
        var services = new ServiceCollection();
        services.AddFabricatorsCache();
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
    public async Task ExplicitValidatorRegistrationReturnsFoundationErrors()
    {
        var services = new ServiceCollection();
        Assert.Throws<ArgumentException>(() =>
            services.AddFabricatorsValidation()
        );
        services.AddFabricatorsValidation(typeof(PayloadValidator).Assembly);
        using ServiceProvider provider = services.BuildServiceProvider();
        using IServiceScope scope = provider.CreateScope();
        RequestValidation<Payload> validation =
            scope.ServiceProvider.GetRequiredService<
                RequestValidation<Payload>
            >();
        Assert.True((await validation.ValidateAsync(new("valid"))).IsSuccess);
        Assert.True((await validation.ValidateAsync(new(""))).IsFailure);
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

    public sealed class PayloadValidator : AbstractValidator<Payload>
    {
        public PayloadValidator() => RuleFor(x => x.Name).NotEmpty();
    }
}
