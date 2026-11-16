using Fabricators.Application.Messaging;
using Fabricators.Kernel.Common;
using Fabricators.Validation;
using FluentValidation;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace Fabricators.Integrations.Tests;

public sealed class HandlerRegistrationTests
{
    [Fact]
    public void RegistrationRequiresApprovedAssemblies()
    {
        var services = new ServiceCollection();
        Assert.Throws<ArgumentException>(() =>
            services.AddFoundationHandlers()
        );
        Assert.Throws<ArgumentException>(() =>
            services.AddFoundationHandlers(
                HandlerDecorators.None,
                [typeof(Ping).Assembly, null!]
            )
        );
    }

    [Fact]
    public async Task UndecoratedHandlersOfEveryShapeResolveAndRun()
    {
        var probe = new Probe();
        using ServiceProvider provider = Build(probe, HandlerDecorators.None);
        using IServiceScope scope = provider.CreateScope();
        IServiceProvider services = scope.ServiceProvider;

        Assert.True(
            (
                await services
                    .GetRequiredService<ICommandHandler<Ping>>()
                    .Handle(new(""), default)
            ).IsSuccess
        );
        Assert.Equal(
            "",
            (
                await services
                    .GetRequiredService<ICommandHandler<Echo, string>>()
                    .Handle(new(""), default)
            ).Value
        );
        Assert.Equal(
            0,
            (
                await services
                    .GetRequiredService<IQueryHandler<Count, int>>()
                    .Handle(new(""), default)
            ).Value
        );
        Assert.Equal(3, probe.Handled);
        Assert.Equal(0, probe.Validated);
        Assert.Null(services.GetService<InternalPingHandler>());
    }

    [Fact]
    public async Task ValidationShortCircuitsEveryShapeWithValidationErrors()
    {
        var probe = new Probe();
        using ServiceProvider provider = Build(
            probe,
            HandlerDecorators.Validation
        );
        using IServiceScope scope = provider.CreateScope();
        IServiceProvider services = scope.ServiceProvider;

        Result[] failures =
        [
            await services
                .GetRequiredService<ICommandHandler<Ping>>()
                .Handle(new(""), default),
            await services
                .GetRequiredService<ICommandHandler<Echo, string>>()
                .Handle(new(""), default),
            await services
                .GetRequiredService<IQueryHandler<Count, int>>()
                .Handle(new(""), default),
        ];

        Assert.Equal(0, probe.Handled);
        Assert.Equal(3, probe.Validated);
        foreach (Result failure in failures)
        {
            ValidationError error = Assert.IsType<ValidationError>(
                failure.Error
            );
            Error entry = Assert.Single(error.Errors);
            Assert.Equal(ErrorType.Validation, entry.Type);
            Assert.Equal("NotEmptyValidator", entry.Code);
        }
        Assert.True(
            (
                await services
                    .GetRequiredService<IQueryHandler<Count, int>>()
                    .Handle(new("ok"), default)
            ).IsSuccess
        );
        Assert.Equal(1, probe.Handled);
    }

    [Fact]
    public async Task RepeatedRegistrationDecoratesEachHandlerOnce()
    {
        var probe = new Probe();
        var services = new ServiceCollection();
        services.AddSingleton(probe);
        services.AddFabricatorsValidation(typeof(Ping).Assembly);
        const HandlerDecorators both =
            HandlerDecorators.Validation | HandlerDecorators.Logging;
        services.AddLogging();
        services.AddFoundationHandlers(both, typeof(Ping).Assembly);
        services.AddFoundationHandlers(
            both,
            typeof(Ping).Assembly,
            typeof(Result).Assembly
        );
        Assert.Single(services, x =>
            x.ServiceType == typeof(ICommandHandler<Ping>) && !x.IsKeyedService
        );
        using ServiceProvider provider = services.BuildServiceProvider(
            new ServiceProviderOptions
            {
                ValidateOnBuild = true,
                ValidateScopes = true,
            }
        );
        using IServiceScope scope = provider.CreateScope();

        await scope
            .ServiceProvider.GetRequiredService<ICommandHandler<Ping>>()
            .Handle(new("ok"), default);

        Assert.Equal(1, probe.Validated);
        Assert.Equal(1, probe.Handled);
    }

    [Fact]
    public async Task LoggingWrapsValidationAndLevelsFollowTheErrorType()
    {
        var probe = new Probe();
        using var sink = new LogSink();
        var services = new ServiceCollection();
        services.AddSingleton(probe);
        services.AddLogging(x =>
            x.SetMinimumLevel(LogLevel.Trace).AddProvider(sink)
        );
        services.AddFabricatorsValidation(typeof(Ping).Assembly);
        services.AddFoundationHandlers(
            HandlerDecorators.Validation | HandlerDecorators.Logging,
            typeof(Ping).Assembly
        );
        using ServiceProvider provider = services.BuildServiceProvider();
        using IServiceScope scope = provider.CreateScope();
        IServiceProvider scoped = scope.ServiceProvider;

        await scoped
            .GetRequiredService<ICommandHandler<Ping>>()
            .Handle(new(""), default);
        await scoped
            .GetRequiredService<ICommandHandler<Echo, string>>()
            .Handle(new("missing"), default);
        await scoped
            .GetRequiredService<IQueryHandler<Count, int>>()
            .Handle(new("boom"), default);

        Assert.Contains(sink.Entries, x =>
            x.Level == LogLevel.Warning && x.Text.Contains("Ping")
        );
        Assert.Contains(sink.Entries, x =>
            x.Level == LogLevel.Debug && x.Text.Contains("Echo")
        );
        Assert.Contains(sink.Entries, x =>
            x.Level == LogLevel.Error
            && x.Text.Contains("Count")
            && x.Text.Contains("Test.Boom")
        );
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            scoped
                .GetRequiredService<IQueryHandler<Count, int>>()
                .Handle(new("throw"), default)
        );
        Assert.Contains(sink.Entries, x =>
            x.Level == LogLevel.Error
            && x.Text == "Faulted query Count (InvalidOperationException)"
        );
        Assert.DoesNotContain(sink.Entries, x => x.Text.Contains("boom"));
        Assert.DoesNotContain(sink.Entries, x =>
            x.Text.Contains("Secret.ExceptionCanary")
        );
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            scoped
                .GetRequiredService<IQueryHandler<Count, int>>()
                .Handle(new("cancel"), default)
        );
        Assert.Contains(sink.Entries, entry =>
            entry.Level == LogLevel.Debug
            && entry.Text == "Cancelled query Count"
        );
        Assert.DoesNotContain(sink.Entries, entry =>
            entry.Text.Contains("OperationCanceledException")
        );
        Assert.All(sink.Exceptions, Assert.Null);
    }

    private static ServiceProvider Build(
        Probe probe,
        HandlerDecorators decorators
    )
    {
        var services = new ServiceCollection();
        services.AddSingleton(probe);
        services.AddLogging();
        services.AddFabricatorsValidation(typeof(Ping).Assembly);
        services.AddFoundationHandlers(decorators, typeof(Ping).Assembly);
        return services.BuildServiceProvider(
            new ServiceProviderOptions
            {
                ValidateOnBuild = true,
                ValidateScopes = true,
            }
        );
    }

    public sealed record Ping(string Name) : ICommand;

    public sealed record Echo(string Name) : ICommand<string>;

    public sealed record Count(string Name) : IQuery<int>;

    public sealed class Probe
    {
        public int Handled { get; set; }

        public int Validated { get; set; }
    }

    public sealed class PingValidator : AbstractValidator<Ping>
    {
        public PingValidator(Probe probe) =>
            RuleFor(x => x.Name).Must(_ => ++probe.Validated > 0).NotEmpty();
    }

    public sealed class EchoValidator : AbstractValidator<Echo>
    {
        public EchoValidator(Probe probe) =>
            RuleFor(x => x.Name).Must(_ => ++probe.Validated > 0).NotEmpty();
    }

    public sealed class CountValidator : AbstractValidator<Count>
    {
        public CountValidator(Probe probe) =>
            RuleFor(x => x.Name).Must(_ => ++probe.Validated > 0).NotEmpty();
    }

    internal sealed class InternalPingHandler(Probe probe)
        : ICommandHandler<Ping>
    {
        public Task<Result> Handle(Ping command, CancellationToken token)
        {
            probe.Handled++;
            return Task.FromResult(Result.Success());
        }
    }

    internal sealed class EchoHandler(Probe probe)
        : ICommandHandler<Echo, string>
    {
        public Task<Result<string>> Handle(
            Echo command,
            CancellationToken token
        )
        {
            probe.Handled++;
            return Task.FromResult(
                command.Name == "missing"
                    ? Result.Failure<string>(
                        Error.NotFound("Test.Missing", "x")
                    )
                    : Result.Success(command.Name)
            );
        }
    }

    internal sealed class CountHandler(Probe probe) : IQueryHandler<Count, int>
    {
        public Task<Result<int>> Handle(Count query, CancellationToken token)
        {
            probe.Handled++;
            if (query.Name == "throw")
            {
                throw new InvalidOperationException("Secret.ExceptionCanary");
            }
            if (query.Name == "cancel")
            {
                throw new OperationCanceledException(
                    "Secret.CancellationCanary"
                );
            }
            return Task.FromResult(
                query.Name == "boom"
                    ? Result.Failure<int>(Error.Problem("Test.Boom", "boom"))
                    : Result.Success(query.Name.Length)
            );
        }
    }

    private sealed class LogSink : ILoggerProvider, ILogger
    {
        public List<Exception?> Exceptions { get; } = [];

        public List<(LogLevel Level, string Text)> Entries { get; } = [];

        public ILogger CreateLogger(string categoryName) => this;

        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter
        )
        {
            lock (Entries)
            {
                Entries.Add((logLevel, formatter(state, exception)));
                Exceptions.Add(exception);
            }
        }

        public void Dispose() { }
    }
}
