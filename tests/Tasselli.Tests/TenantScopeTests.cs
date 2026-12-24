using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Scoping;
using Xunit;

namespace Tasselli.Tests;

// RFC 0017, The tenant scope.
public sealed class TenantScopeTests
{
    private readonly TenantScope _tenants = new();

    [Fact]
    public async Task The_tenant_holds_for_the_work_and_ends_with_it()
    {
        Assert.Null(_tenants.Current);

        await _tenants.RunAsync(
            "team-a",
            async _ =>
            {
                Assert.Equal("team-a", _tenants.Current);
                await Task.Yield();
                Assert.Equal("team-a", _tenants.Current);
            },
            CancellationToken.None
        );

        Assert.Null(_tenants.Current);
    }

    [Fact]
    public async Task The_tenant_reaches_singletons_and_child_service_scopes()
    {
        await using ServiceProvider services = new ServiceCollection()
            .AddSingleton<ITenantScope, TenantScope>()
            .AddSingleton<TenantReader>()
            .AddScoped<ScopedReader>()
            .BuildServiceProvider();

        await services
            .GetRequiredService<ITenantScope>()
            .RunAsync(
                "team-a",
                async _ =>
                {
                    await using AsyncServiceScope child =
                        services.CreateAsyncScope();
                    Assert.Equal(
                        "team-a",
                        child
                            .ServiceProvider.GetRequiredService<ScopedReader>()
                            .Tenant
                    );
                    Assert.Equal(
                        "team-a",
                        services.GetRequiredService<TenantReader>().Tenant
                    );
                },
                CancellationToken.None
            );
    }

    [Fact]
    public async Task The_same_tenant_can_be_entered_again()
    {
        await _tenants.RunAsync(
            "team-a",
            async cancellationToken =>
            {
                await _tenants.RunAsync(
                    "team-a",
                    _ =>
                    {
                        Assert.Equal("team-a", _tenants.Current);
                        return Task.CompletedTask;
                    },
                    cancellationToken
                );
                // The end of the inner entry leaves the outer one open.
                Assert.Equal("team-a", _tenants.Current);
            },
            CancellationToken.None
        );
    }

    [Theory]
    [InlineData("team-b")]
    [InlineData("Team-A")]
    [InlineData("team-a ")]
    public async Task Another_tenant_is_never_entered_from_inside_one(
        string other
    )
    {
        bool ran = false;
        await _tenants.RunAsync(
            "team-a",
            async cancellationToken =>
            {
                await Assert.ThrowsAsync<InvalidOperationException>(() =>
                    _tenants.RunAsync(
                        other,
                        _ =>
                        {
                            ran = true;
                            return Task.CompletedTask;
                        },
                        cancellationToken
                    )
                );
                Assert.Equal("team-a", _tenants.Current);
            },
            CancellationToken.None
        );

        Assert.False(ran);
    }

    [Fact]
    public async Task Parallel_tenants_do_not_see_each_other()
    {
        string[] ids = [.. Enumerable.Range(0, 50).Select(n => "team-" + n)];

        await Task.WhenAll(
            ids.Select(id =>
                _tenants.RunAsync(
                    id,
                    async _ =>
                    {
                        for (int turn = 0; turn < 20; turn++)
                        {
                            Assert.Equal(id, _tenants.Current);
                            await Task.Yield();
                        }
                    },
                    CancellationToken.None
                )
            )
        );

        Assert.Null(_tenants.Current);
    }

    [Fact]
    public async Task Work_that_outlives_its_tenant_has_none()
    {
        var started = new TaskCompletionSource();
        var ended = new TaskCompletionSource();
        Task<(string? Before, string? After)> late = null!;
        await _tenants.RunAsync(
            "team-a",
            _ =>
            {
                late = Task.Run(async () =>
                {
                    string? before = _tenants.Current;
                    started.SetResult();
                    await ended.Task;
                    return (before, _tenants.Current);
                });
                return started.Task;
            },
            CancellationToken.None
        );
        ended.SetResult();

        Assert.Equal(("team-a", null), await late);
    }

    [Fact]
    public async Task Work_that_outlives_an_inner_entry_does_not_fall_back_to_the_outer()
    {
        await _tenants.RunAsync(
            "team-a",
            async cancellationToken =>
            {
                var ended = new TaskCompletionSource();
                Task<string?> late = null!;
                await _tenants.RunAsync(
                    "team-a",
                    _ =>
                    {
                        late = Task.Run(async () =>
                        {
                            await ended.Task;
                            return _tenants.Current;
                        });
                        return Task.CompletedTask;
                    },
                    cancellationToken
                );
                ended.SetResult();

                Assert.Null(await late);
                Assert.Equal("team-a", _tenants.Current);
            },
            CancellationToken.None
        );
    }

    [Fact]
    public async Task A_timer_made_inside_a_tenant_can_enter_another_one_later()
    {
        var fired = new TaskCompletionSource<(string?, string?)>(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        Timer? timer = null;
        await _tenants.RunAsync(
            "team-a",
            _ =>
            {
                timer = new Timer(
                    _ => fired.TrySetResult(ReadThenEnter()),
                    null,
                    Timeout.Infinite,
                    Timeout.Infinite
                );
                return Task.CompletedTask;
            },
            CancellationToken.None
        );
        await using (timer)
        {
            timer!.Change(0, Timeout.Infinite);

            Assert.Equal((null, "team-b"), await fired.Task);
        }

        (string?, string?) ReadThenEnter()
        {
            string? before = _tenants.Current;
            string? inside = null;
            _tenants
                .RunAsync(
                    "team-b",
                    _ =>
                    {
                        inside = _tenants.Current;
                        return Task.CompletedTask;
                    },
                    CancellationToken.None
                )
                .GetAwaiter()
                .GetResult();
            return (before, inside);
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_failed_or_cancelled_work_ends_its_tenant(bool cancelled)
    {
        using var source = new CancellationTokenSource();
        Exception failure = cancelled
            ? new OperationCanceledException(source.Token)
            : new TimeoutException("The work failed.");
        var ended = new TaskCompletionSource();
        Task<string?> late = null!;

        Exception? seen = await Record.ExceptionAsync(() =>
            _tenants.RunAsync(
                "team-a",
                async _ =>
                {
                    late = Task.Run(async () =>
                    {
                        await ended.Task;
                        return _tenants.Current;
                    });
                    await Task.Yield();
                    throw failure;
                },
                source.Token
            )
        );
        ended.SetResult();

        Assert.Same(failure, seen);
        Assert.Null(await late);
        Assert.Null(_tenants.Current);
    }

    [Fact]
    public async Task A_cancelled_token_enters_nothing()
    {
        using var source = new CancellationTokenSource();
        await source.CancelAsync();
        bool ran = false;

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            _tenants.RunAsync(
                "team-a",
                _ =>
                {
                    ran = true;
                    return Task.CompletedTask;
                },
                source.Token
            )
        );

        Assert.False(ran);
    }

    [Fact]
    public async Task A_suppressed_execution_context_enters_no_tenant()
    {
        bool ran = false;
        Task entry;
        using (ExecutionContext.SuppressFlow())
        {
            entry = _tenants.RunAsync(
                "team-a",
                _ =>
                {
                    ran = true;
                    return Task.CompletedTask;
                },
                CancellationToken.None
            );
        }

        await Assert.ThrowsAsync<InvalidOperationException>(() => entry);
        Assert.False(ran);
    }

    [Fact]
    public async Task Work_started_without_the_context_has_no_tenant()
    {
        await _tenants.RunAsync(
            "team-a",
            async _ =>
            {
                Task<string?> apart;
                using (ExecutionContext.SuppressFlow())
                {
                    apart = Task.Run(() => _tenants.Current);
                }
                Assert.Null(await apart);
                Assert.Equal("team-a", _tenants.Current);
            },
            CancellationToken.None
        );
    }

    [Theory]
    [InlineData("")]
    [InlineData("  ")]
    [InlineData("team\n")]
    [InlineData("team\u0000a")]
    public async Task An_id_outside_the_rule_is_refused(string tenantId)
    {
        await Assert.ThrowsAsync<ArgumentException>(() =>
            _tenants.RunAsync(
                tenantId,
                _ => Task.CompletedTask,
                CancellationToken.None
            )
        );
    }

    [Fact]
    public async Task An_id_has_at_most_128_characters()
    {
        string longest = new('a', 128);
        await _tenants.RunAsync(
            longest,
            _ =>
            {
                Assert.Equal(longest, _tenants.Current);
                return Task.CompletedTask;
            },
            CancellationToken.None
        );

        await Assert.ThrowsAsync<ArgumentException>(() =>
            _tenants.RunAsync(
                longest + "a",
                _ => Task.CompletedTask,
                CancellationToken.None
            )
        );
        await Assert.ThrowsAsync<ArgumentNullException>(() =>
            _tenants.RunAsync(
                null!,
                _ => Task.CompletedTask,
                CancellationToken.None
            )
        );
        await Assert.ThrowsAsync<ArgumentNullException>(() =>
            _tenants.RunAsync("team-a", null!, CancellationToken.None)
        );
    }

    [Fact]
    public async Task Work_across_tenants_and_a_tenant_exclude_each_other()
    {
        await TenantFrame.RunAcrossAsync(
            async cancellationToken =>
            {
                Assert.Null(_tenants.Current);
                Assert.NotNull(TenantFrame.Current);
                Assert.Null(TenantFrame.Current.TenantId);
                await Assert.ThrowsAsync<InvalidOperationException>(() =>
                    _tenants.RunAsync(
                        "team-a",
                        _ => Task.CompletedTask,
                        cancellationToken
                    )
                );
                // Its own kind again, as a tenant can be entered again.
                await TenantFrame.RunAcrossAsync(
                    _ => Task.CompletedTask,
                    cancellationToken
                );
                Assert.NotNull(TenantFrame.Current);
            },
            CancellationToken.None
        );
        Assert.Null(TenantFrame.Current);

        await _tenants.RunAsync(
            "team-a",
            cancellationToken =>
                Assert.ThrowsAsync<InvalidOperationException>(() =>
                    TenantFrame.RunAcrossAsync(
                        _ => Task.CompletedTask,
                        cancellationToken
                    )
                ),
            CancellationToken.None
        );
    }

    [Fact]
    public async Task A_frame_can_be_closed_before_its_work_ends()
    {
        await _tenants.RunAsync(
            "team-a",
            async _ =>
            {
                TenantFrame.Current!.Close();
                Assert.Null(_tenants.Current);
                await Task.Yield();
                Assert.Null(_tenants.Current);
            },
            CancellationToken.None
        );
    }

    private sealed class TenantReader(ITenantScope tenants)
    {
        public string? Tenant => tenants.Current;
    }

    private sealed class ScopedReader(ITenantScope tenants)
    {
        public string? Tenant { get; } = tenants.Current;
    }
}
