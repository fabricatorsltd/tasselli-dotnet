using System.Data.Common;
using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security.Secrets;
using Tasselli.Push.EntityFrameworkCore;

namespace Tasselli.Push.Tests;

public sealed class PushHandleSendTests
{
    [Theory]
    [InlineData("replaced", PushHandleOutcome.Sent, 2)]
    [InlineData("removed", PushHandleOutcome.UnknownHandle, 1)]
    [InlineData("revoked", PushHandleOutcome.UnknownHandle, 1)]
    [InlineData("platform", PushHandleOutcome.Stopped, 1)]
    public async Task The_phone_is_read_again_before_every_attempt(
        string change,
        PushHandleOutcome outcome,
        int sends
    )
    {
        await using PhoneHost host = await PhoneHost.StartAsync();
        (string id, string handle, string tag) = await host.PhoneAsync(
            PhoneHost.Apple("aaaa")
        );
        host.Providers.OnSend = async (number, _) =>
        {
            if (number > 1)
            {
                return Answer.Ok;
            }
            await using PhoneContext context = host.Open();
            bool done = change switch
            {
                "removed" => await host.Phones.RemoveAsync(context, id),
                "revoked" => await host.Phones.RevokeHandleAsync(
                    context,
                    id,
                    tag
                ),
                "platform" => await host.Phones.ReplaceTargetAsync(
                    context,
                    id,
                    PushTarget.ForFirebaseToken("cccc")
                ),
                _ => await host.Phones.ReplaceTargetAsync(
                    context,
                    id,
                    PhoneHost.Apple("bbbb")
                ),
            };
            Assert.True(done);
            return new Answer(503);
        };

        PushHandleResult result = await host.SendAsync(handle);

        Assert.Equal(outcome, result.Outcome);
        Assert.Equal(sends, host.Providers.Sends.Count);
        if (sends == 2)
        {
            Assert.Equal("bbbb", host.Providers.Sends[1].Token);
        }
    }

    [Fact]
    public async Task A_gone_phone_sleeps_until_its_target_is_replaced()
    {
        await using PhoneHost host = await PhoneHost.StartAsync();
        (string id, string handle, _) = await host.PhoneAsync(
            PhoneHost.Apple("aaaa")
        );
        host.Providers.OnSend = (number, _) =>
            Task.FromResult(
                number == 1 ? Answer.Apple(410, "Unregistered") : Answer.Ok
            );

        Assert.Equal(
            PushHandleOutcome.Gone,
            (await host.SendAsync(handle)).Outcome
        );
        Assert.Equal(
            host.Clock.Now.UtcTicks,
            (await host.FindAsync(id))!.DeadSinceUtcTicks
        );
        Assert.Equal(
            PushHandleOutcome.Asleep,
            (await host.SendAsync(handle)).Outcome
        );
        Assert.Single(host.Providers.Sends);

        await host.WithAsync(context =>
            host.Phones.ReplaceTargetAsync(context, id, PhoneHost.Apple("bbbb"))
        );
        Assert.Equal(
            PushHandleOutcome.Sent,
            (await host.SendAsync(handle)).Outcome
        );
    }

    [Fact]
    public async Task A_target_replaced_during_the_send_is_not_marked_dead()
    {
        await using PhoneHost host = await PhoneHost.StartAsync();
        (string id, string handle, _) = await host.PhoneAsync(
            PhoneHost.Apple("aaaa")
        );
        host.Providers.OnSend = async (_, _) =>
        {
            await host.WithAsync(context =>
                host.Phones.ReplaceTargetAsync(
                    context,
                    id,
                    PhoneHost.Apple("bbbb")
                )
            );
            return Answer.Apple(410, "Unregistered");
        };

        Assert.Equal(
            PushHandleOutcome.Gone,
            (await host.SendAsync(handle)).Outcome
        );
        Assert.Null((await host.FindAsync(id))!.DeadSinceUtcTicks);
    }

    [Fact]
    public async Task A_rejected_target_is_not_marked()
    {
        await using PhoneHost host = await PhoneHost.StartAsync();
        (string id, string handle, _) = await host.PhoneAsync(
            PhoneHost.Apple("aaaa")
        );
        host.Providers.OnSend = (_, _) =>
            Task.FromResult(Answer.Apple(400, "BadDeviceToken"));

        PushHandleResult result = await host.SendAsync(handle);

        Assert.Equal(
            new PushHandleResult(PushHandleOutcome.Rejected, "BadDeviceToken"),
            result
        );
        Assert.Null((await host.FindAsync(id))!.DeadSinceUtcTicks);
    }

    [Fact]
    public async Task A_sealed_target_moved_to_another_phone_does_not_open()
    {
        await using PhoneHost host = await PhoneHost.StartAsync();
        (string id, _, _) = await host.PhoneAsync(PhoneHost.Apple("aaaa"));
        (string other, string handle, _) = await host.PhoneAsync(
            PhoneHost.Apple("bbbb")
        );
        byte[] moved = (await host.FindAsync(id))!.SealedTarget;
        await host.WithAsync(context =>
            context
                .Set<PushPhoneRecord>()
                .Where(row => row.Id == other)
                .ExecuteUpdateAsync(set =>
                    set.SetProperty(row => row.SealedTarget, moved)
                )
        );

        PushHandleResult result = await host.SendAsync(handle);

        Assert.Equal(
            new PushHandleResult(PushHandleOutcome.Failed, "target_unreadable"),
            result
        );
        Assert.Empty(host.Providers.Sends);
        Assert.Null((await host.FindAsync(other))!.DeadSinceUtcTicks);
    }

    [Theory]
    [InlineData("wrong", "target_unreadable")]
    [InlineData("wrapped", "key_unavailable")]
    [InlineData("bare", "key_unavailable")]
    [InlineData("slow", "key_unavailable")]
    public async Task A_wrong_or_unreachable_key_fails_without_marking(
        string key,
        string reason
    )
    {
        await using PhoneHost host = await PhoneHost.StartAsync();
        (string id, string handle, _) = await host.PhoneAsync(
            PhoneHost.Apple("aaaa")
        );
        ServiceProvider process = host.Build(
            protector: key == "wrong"
                ? PhoneHost.NewProtector()
                : new LostKeyStore(
                    key switch
                    {
                        "bare" => new IOException(LostKeyStore.Message),
                        "slow" => new TaskCanceledException(
                            LostKeyStore.Message
                        ),
                        _ => new CryptographicException(
                            LostKeyStore.Message,
                            new IOException()
                        ),
                    }
                )
        );

        PushHandleResult result = await process
            .GetRequiredService<IPushHandleSender>()
            .SendAsync(host.Request(handle));

        Assert.Equal(
            new PushHandleResult(PushHandleOutcome.Failed, reason),
            result
        );
        Assert.Empty(host.Providers.Sends);
        Assert.Null((await host.FindAsync(id))!.DeadSinceUtcTicks);
        Assert.DoesNotContain(
            LostKeyStore.Message,
            host.Logs.Text,
            StringComparison.Ordinal
        );
    }

    [Theory]
    [InlineData("first read", 1, 0)]
    [InlineData("second read", 2, 0)]
    [InlineData("limiter", 0, 0)]
    public async Task The_budget_includes_the_database_and_the_limiter(
        string where,
        int read,
        int sends
    )
    {
        await using PhoneHost host = await PhoneHost.StartAsync();
        (_, string handle, _) = await host.PhoneAsync(PhoneHost.Apple("aaaa"));
        var database = new Stuck(read: read);
        var limiter = new Waiting();
        ServiceProvider process = host.Build(extra: services =>
        {
            services.ConfigureDbContext<PhoneContext>(options =>
                options.AddInterceptors(database)
            );
            if (where == "limiter")
            {
                services.AddSingleton<IPushLimiter>(limiter);
            }
        });

        Task<PushHandleResult> sending = process
            .GetRequiredService<IPushHandleSender>()
            .SendAsync(host.Request(handle));
        await (where == "limiter" ? limiter.Seen : database.Seen).WaitAsync(
            TimeSpan.FromSeconds(30)
        );
        host.Clock.Advance(TimeSpan.FromSeconds(10));

        Assert.Equal(
            new PushHandleResult(PushHandleOutcome.Failed, "timeout"),
            await sending.WaitAsync(TimeSpan.FromSeconds(30))
        );
        Assert.Equal(sends, host.Providers.Sends.Count);
    }

    [Fact]
    public async Task A_slow_limiter_leaves_less_to_the_send()
    {
        await using PhoneHost host = await PhoneHost.StartAsync();
        (_, string handle, _) = await host.PhoneAsync(PhoneHost.Apple("aaaa"));
        var limiter = new Waiting(() =>
            host.Clock.Advance(TimeSpan.FromSeconds(9))
        );
        ServiceProvider process = host.Build(extra: services =>
            services.AddSingleton<IPushLimiter>(limiter)
        );
        host.Providers.OnSend = (_, _) =>
        {
            host.Clock.Advance(TimeSpan.FromSeconds(1));
            return new TaskCompletionSource<Answer>().Task;
        };

        Assert.Equal(
            new PushHandleResult(PushHandleOutcome.Failed, "timeout"),
            await process
                .GetRequiredService<IPushHandleSender>()
                .SendAsync(host.Request(handle))
                .WaitAsync(TimeSpan.FromSeconds(30))
        );
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_phone_that_cannot_be_marked_is_still_gone(bool hangs)
    {
        await using PhoneHost host = await PhoneHost.StartAsync();
        (string id, string handle, _) = await host.PhoneAsync(
            PhoneHost.Apple("aaaa")
        );
        var database = new Stuck(write: true, hangs: hangs);
        ServiceProvider process = host.Build(extra: services =>
            services.ConfigureDbContext<PhoneContext>(options =>
                options.AddInterceptors(database)
            )
        );
        host.Providers.OnSend = (_, _) =>
            Task.FromResult(Answer.Apple(410, "Unregistered"));

        Task<PushHandleResult> sending = process
            .GetRequiredService<IPushHandleSender>()
            .SendAsync(host.Request(handle));
        await database.Seen.WaitAsync(TimeSpan.FromSeconds(30));
        host.Clock.Advance(TimeSpan.FromSeconds(10));

        Assert.Equal(
            new PushHandleResult(PushHandleOutcome.Gone, "Unregistered"),
            await sending.WaitAsync(TimeSpan.FromSeconds(30))
        );
        Assert.Null((await host.FindAsync(id))!.DeadSinceUtcTicks);
        string line = Assert
            .Single(host.Logs.Entries, x =>
                x.Text.Contains("was not marked", StringComparison.Ordinal)
            )
            .Text;
        Assert.DoesNotContain(Stuck.Message, line, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_late_push_counts_against_nothing()
    {
        await using PhoneHost host = await PhoneHost.StartAsync(
            configure: options =>
                options.HandleLimits = [new(1, TimeSpan.FromMinutes(1))]
        );
        (_, string handle, _) = await host.PhoneAsync(PhoneHost.Apple("aaaa"));
        PushHandleRequest late = host.Request(handle);
        host.Clock.Advance(TimeSpan.FromSeconds(60));

        Assert.Equal(
            PushHandleOutcome.Expired,
            (await host.Sender.SendAsync(late)).Outcome
        );
        Assert.Equal(
            PushHandleOutcome.Sent,
            (await host.SendAsync(handle)).Outcome
        );
    }

    [Fact]
    public async Task A_limited_push_asks_nothing_of_the_provider()
    {
        await using PhoneHost host = await PhoneHost.StartAsync(
            configure: options =>
                options.HandleLimits = [new(1, TimeSpan.FromMinutes(1))]
        );
        (_, string handle, _) = await host.PhoneAsync(PhoneHost.Apple("aaaa"));

        await host.SendAsync(handle);
        host.Clock.Advance(TimeSpan.FromSeconds(20));

        Assert.Equal(
            new PushHandleResult(
                PushHandleOutcome.Limited,
                "limit",
                TimeSpan.FromSeconds(40)
            ),
            await host.SendAsync(handle)
        );
        Assert.Single(host.Providers.Sends);
    }

    [Fact]
    public async Task The_limiter_of_the_host_replaces_the_built_in_one()
    {
        await using PhoneHost host = await PhoneHost.StartAsync();
        (string id, string handle, _) = await host.PhoneAsync(
            PhoneHost.Apple("aaaa")
        );
        var limiter = new Refusing();
        ServiceProvider process = host.Build(extra: services =>
            services.AddSingleton<IPushLimiter>(limiter)
        );

        PushHandleResult result = await process
            .GetRequiredService<IPushHandleSender>()
            .SendAsync(host.Request(handle, "one"));

        Assert.Equal(PushHandleOutcome.Limited, result.Outcome);
        Assert.Equal(
            (id, "one"),
            (limiter.Asked!.PhoneId, limiter.Asked.Group)
        );
        Assert.Equal(64, limiter.Asked.HandleHash.Length);
    }

    [Fact]
    public async Task No_log_result_or_text_names_a_handle_a_target_or_a_tag()
    {
        await using PhoneHost host = await PhoneHost.StartAsync();
        string token = PhoneHost.NewToken();
        (string id, string handle, string tag) = await host.PhoneAsync(
            PhoneHost.Apple(token)
        );
        PushHandleCreation created = await host.HandleAsync(id);
        host.Providers.OnSend = (number, _) =>
            Task.FromResult(
                number == 1
                    ? Answer.Apple(400, "BadDeviceToken")
                    : Answer.Apple(410, "Unregistered")
            );
        List<string> texts = [];
        PushHandleRequest request = host.Request(handle);
        texts.Add(request.ToString()!);
        texts.Add(created.ToString());
        PushRecipient recipient = new(id, "main", PushPlatform.Apple, tag);
        texts.Add(recipient.ToString());
        texts.Add(request.Content(recipient)!.ToString()!);
        texts.Add(new PushLimitSubject("hash", id, "one").ToString());

        texts.Add((await host.Sender.SendAsync(request)).ToString());
        texts.Add((await host.SendAsync(handle)).ToString());
        ServiceProvider process = host.Build(
            protector: PhoneHost.NewProtector()
        );
        await host.WithAsync(context =>
            host.Phones.ReplaceTargetAsync(context, id, PhoneHost.Apple(token))
        );
        texts.Add(
            (
                await process
                    .GetRequiredService<IPushHandleSender>()
                    .SendAsync(host.Request(handle))
            ).ToString()
        );

        Assert.Contains(
            "does not open",
            host.Logs.Text,
            StringComparison.Ordinal
        );
        string all = host.Logs.Text + string.Join('\n', texts);
        foreach (
            string secret in new[]
            {
                token,
                handle,
                tag,
                created.Handle!,
                created.Tag!,
            }
        )
        {
            Assert.DoesNotContain(
                secret,
                all,
                StringComparison.OrdinalIgnoreCase
            );
        }
    }

    // A database that does not answer, and reports a cancelled command as an
    // error of its own, as some providers do.
    private sealed class Stuck(
        int read = 0,
        bool write = false,
        bool hangs = true
    ) : DbCommandInterceptor
    {
        public const string Message = "The text of the database.";
        private readonly TaskCompletionSource _seen = new(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        private int _reads;

        public Task Seen => _seen.Task;

        public override async ValueTask<
            InterceptionResult<DbDataReader>
        > ReaderExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<DbDataReader> result,
            CancellationToken cancellationToken = default
        )
        {
            if (++_reads == read)
            {
                await FailAsync(cancellationToken);
            }
            return result;
        }

        public override async ValueTask<
            InterceptionResult<int>
        > NonQueryExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<int> result,
            CancellationToken cancellationToken = default
        )
        {
            if (write)
            {
                await FailAsync(cancellationToken);
            }
            return result;
        }

        private async Task FailAsync(CancellationToken cancellationToken)
        {
            _seen.TrySetResult();
            if (hangs)
            {
                try
                {
                    await Task.Delay(Timeout.Infinite, cancellationToken);
                }
                catch (OperationCanceledException)
                {
                    // Reported below.
                }
            }
            throw new InvalidOperationException(Message);
        }
    }

    // Waits for the budget to end, or lets the push go after some work.
    private sealed class Waiting(Action? work = null) : IPushLimiter
    {
        private readonly TaskCompletionSource _seen = new(
            TaskCreationOptions.RunContinuationsAsynchronously
        );

        public Task Seen => _seen.Task;

        public async ValueTask<TimeSpan?> TryTakeAsync(
            PushLimitSubject subject,
            CancellationToken cancellationToken = default
        )
        {
            _seen.TrySetResult();
            if (work is null)
            {
                await Task.Delay(Timeout.Infinite, cancellationToken);
            }
            work?.Invoke();
            return null;
        }
    }

    private sealed class Refusing : IPushLimiter
    {
        public PushLimitSubject? Asked { get; private set; }

        public ValueTask<TimeSpan?> TryTakeAsync(
            PushLimitSubject subject,
            CancellationToken cancellationToken = default
        )
        {
            Asked = subject;
            return ValueTask.FromResult<TimeSpan?>(TimeSpan.FromSeconds(1));
        }
    }

    private sealed class LostKeyStore(Exception failure)
        : IBinarySecretProtector
    {
        public const string Message = "The key ring is not there.";

        public byte[] Protect(
            SecretProtectionScope scope,
            ReadOnlySpan<byte> plaintext,
            int maximumPlaintextBytes
        ) => throw new NotSupportedException();

        public byte[] Unprotect(
            SecretProtectionScope scope,
            byte[] ciphertext,
            int maximumPlaintextBytes
        ) => throw failure;
    }
}
