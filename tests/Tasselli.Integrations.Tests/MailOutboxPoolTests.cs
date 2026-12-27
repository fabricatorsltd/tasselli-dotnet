using System.Collections.Concurrent;
using System.Data.Common;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Mailing;
using Tasselli.Infrastructure.Mailing;

namespace Tasselli.Integrations.Tests;

public sealed class MailOutboxPoolTests
{
    // A dispatcher whose context connects with a string of its own, over the
    // outbox that another context writes: the pool of the writer is not used
    // for the outbox, and an observer gets the context of the dispatcher.
    [Fact]
    public async Task ADispatcherWithItsOwnContextLeavesTheOtherPoolAlone()
    {
        var commands = new CommandLog();
        await using var fixture = new MailOutboxFixture(interceptors: commands);
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        var transport = new RecordingTransport
        {
            Behavior = (message, _) =>
                message.To.Contains("bob@example.test")
                    ? throw new MailSubmissionException(
                        MailFailure.Unavailable,
                        statusCode: 503
                    )
                    : Task.FromResult(
                        new MailSubmission(
                            message.MessageId,
                            DateTimeOffset.UnixEpoch
                        )
                    ),
        };
        var observer = new ContextObserver();
        await using ServiceProvider provider = fixture.Services(
            transport,
            options => options.MaxAttempts = 1,
            services =>
            {
                services.AddDbContextFactory<MailPoolContext>(options =>
                    options.UseSqlite(
                        "Data Source=" + fixture.Path + ";Pooling=False"
                    )
                );
                services.AddTasselliMailOutboxDispatcher<MailPoolContext>();
                services.AddSingleton<IMailOutboxObserver>(observer);
            }
        );
        IMailOutbox outbox = provider.GetRequiredService<IMailOutbox>();
        await outbox.EnqueueAndSaveAsync(MailOutboxFixture.Item());
        await outbox.EnqueueAndSaveAsync(
            MailOutboxFixture.Item("bob@example.test")
        );
        commands.Texts.Clear();

        Assert.Equal(
            2,
            await provider
                .GetRequiredService<MailOutboxDispatcher<MailPoolContext>>()
                .DispatchOnceAsync()
        );

        // The templates are still read through the context of their store.
        Assert.NotEmpty(commands.Texts);
        Assert.DoesNotContain(commands.Texts, text =>
            text.Contains("mail_outbox", StringComparison.Ordinal)
        );
        Assert.Equal(typeof(MailPoolContext), Assert.Single(observer.Contexts));
        await using MailOutboxContext read = fixture.CreateDbContext();
        Assert.Equal(
            [MailOutboxState.Accepted, MailOutboxState.Failed],
            await read.Set<MailOutboxRecord>()
                .OrderBy(row => row.Recipient)
                .Select(row => row.State)
                .ToArrayAsync()
        );
    }

    private sealed class MailPoolContext(
        DbContextOptions<MailPoolContext> options
    ) : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            modelBuilder.ApplyConfiguration(new MailOutboxConfiguration());
            modelBuilder.ApplyConfiguration(
                new MailOutboxMarkerConfiguration()
            );
            modelBuilder.ApplyConfiguration(new MailDeliveryLogConfiguration());
        }
    }

    private sealed class ContextObserver : IMailOutboxObserver
    {
        public ConcurrentQueue<Type> Contexts { get; } = new();

        public Task OnFailedAsync(
            MailOutboxOutcome outcome,
            DbContext context,
            CancellationToken cancellationToken
        )
        {
            Contexts.Enqueue(context.GetType());
            return Task.CompletedTask;
        }

        public Task OnUnknownOutcomeAsync(
            MailOutboxOutcome outcome,
            DbContext context,
            CancellationToken cancellationToken
        ) => OnFailedAsync(outcome, context, cancellationToken);
    }

    private sealed class CommandLog : DbCommandInterceptor
    {
        public ConcurrentQueue<string> Texts { get; } = new();

        public override ValueTask<
            InterceptionResult<DbDataReader>
        > ReaderExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<DbDataReader> result,
            CancellationToken cancellationToken = default
        )
        {
            Texts.Enqueue(command.CommandText);
            return ValueTask.FromResult(result);
        }

        public override ValueTask<
            InterceptionResult<int>
        > NonQueryExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<int> result,
            CancellationToken cancellationToken = default
        )
        {
            Texts.Enqueue(command.CommandText);
            return ValueTask.FromResult(result);
        }
    }
}
