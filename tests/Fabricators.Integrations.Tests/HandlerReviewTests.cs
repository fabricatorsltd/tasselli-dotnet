using System.Reflection;
using Fabricators.Application.Messaging;
using Fabricators.Kernel.Common;
using Fabricators.Validation;
using Microsoft.Extensions.DependencyInjection;

namespace Fabricators.Integrations.Tests;

public sealed class HandlerReviewTests
{
    [Fact]
    public void AmbiguousHandlersFailBeforeChangingTheContainer()
    {
        var services = new ServiceCollection();
        var assembly = new CountingAssembly([
            typeof(FirstHandler<ReviewCommand>),
            typeof(SecondHandler<ReviewCommand>),
        ]);
        Assert.Throws<InvalidOperationException>(() =>
            services.AddFoundationHandlers(
                HandlerDecorators.Validation | HandlerDecorators.Logging,
                assembly
            )
        );
        Assert.Empty(services);
    }

    [Fact]
    public async Task KeyedHostRegistrationDoesNotSuppressTheDefaultHandler()
    {
        var services = new ServiceCollection();
        services.AddKeyedScoped<
            ICommandHandler<ReviewCommand>,
            SecondHandler<ReviewCommand>
        >("host-only");
        services.AddFoundationHandlers(
            new CountingAssembly([typeof(FirstHandler<ReviewCommand>)])
        );
        using ServiceProvider provider = services.BuildServiceProvider();
        using IServiceScope scope = provider.CreateScope();
        Assert.True(
            (
                await scope
                    .ServiceProvider.GetRequiredService<
                        ICommandHandler<ReviewCommand>
                    >()
                    .Handle(new(), default)
            ).IsSuccess
        );
        Assert.Single(services, descriptor =>
            descriptor.ServiceType == typeof(ICommandHandler<ReviewCommand>)
            && !descriptor.IsKeyedService
        );
    }

    [Fact]
    public void AssemblyMetadataIsReusedAcrossHostCompositions()
    {
        var assembly = new CountingAssembly([
            typeof(FirstHandler<ReviewCommand>),
        ]);
        var first = new ServiceCollection();
        first.AddFoundationHandlers(assembly);
        first.AddFoundationHandlers(assembly);
        var second = new ServiceCollection();
        second.AddFoundationHandlers(assembly);
        Assert.Equal(1, assembly.Reads);
    }

    [Fact]
    public void UnknownDecoratorFlagsFailBeforeRegistration()
    {
        var services = new ServiceCollection();
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            services.AddFoundationHandlers(
                (HandlerDecorators)8,
                typeof(ReviewCommand).Assembly
            )
        );
        Assert.Empty(services);
    }

    public sealed record ReviewCommand : ICommand;

    public sealed class FirstHandler<T> : ICommandHandler<T>
        where T : ICommand
    {
        public Task<Result> Handle(
            T command,
            CancellationToken cancellationToken
        ) => Task.FromResult(Result.Success());
    }

    public sealed class SecondHandler<T> : ICommandHandler<T>
        where T : ICommand
    {
        public Task<Result> Handle(
            T command,
            CancellationToken cancellationToken
        ) => Task.FromResult(Result.Success());
    }

    private sealed class CountingAssembly(Type[] types) : Assembly
    {
        public int Reads { get; private set; }

        public override Type[] GetTypes()
        {
            Reads++;
            return types;
        }
    }
}
