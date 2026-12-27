using System.Net;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Tasselli.Application.Security.SignedCalls;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication.AspNetCore;

namespace Tasselli.Integrations.Tests;

// The registered client against the registered receiver, over TLS.
public sealed class SignedCallRoundTripTests : IAsyncLifetime, IAsyncDisposable
{
    private const string Target = "/orders/a%2Fb?state=open&customer=R%26D";

    private static readonly SignedCallPerson Person = new(
        new AuthenticationSubject("example", SignedCallReceiverFixture.User),
        SignedCallReceiverFixture.Account
    );

    private readonly StepClock _clock = new();
    private readonly SignedCallReceiverFixture _receiver = new();
    private IHost? _caller;

    public Task InitializeAsync()
    {
        _receiver.Clock = _clock;
        _receiver.Certificate = SignedCallTestAuthority
            .UnderFirst
            .TargetCertificate;
        _receiver.Write("roots", SignedCallTestAuthority.FirstRoot);
        return Task.CompletedTask;
    }

    Task IAsyncLifetime.DisposeAsync() => DisposeAsync().AsTask();

    public async ValueTask DisposeAsync()
    {
        if (_caller is not null)
        {
            await _caller.StopAsync();
            _caller.Dispose();
        }
        await _receiver.DisposeAsync();
    }

    [Fact]
    public async Task The_receiver_reads_what_the_client_signed()
    {
        _receiver.Map = app =>
            app.MapGet("/orders/{**rest}", (HttpContext http, string rest) =>
                    SignedCallReceiverFixture.Text(http)
                    + $"{rest}|{http.GetSignedCallContext<CallContext>()}"
                )
                .RequireSignedCall(_receiver.Edge);
        HttpClient client = await StartAsync(NewKey());

        string body = await CallAsync(client);

        Assert.StartsWith(_receiver.Edge + "|", body, StringComparison.Ordinal);
        Assert.Contains(
            "|example|2f1c8d6e-5b7a-4c39-9e40-8a6d3b1f7c25|acct-1042|/orders/a%2Fb|?state=open&customer=R%26D|",
            body,
            StringComparison.Ordinal
        );
        Assert.EndsWith(
            "a%2Fb|CallContext { Channel = web, Locale = it }",
            body,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task A_key_changes_without_a_restart_or_a_lost_call()
    {
        (string Private, string Public) first = NewKey();
        (string secondPrivate, string secondPublic) = SignedCallTestKeys.New();
        HttpClient client = await StartAsync(first);
        using var stop = new CancellationTokenSource();
        int answered = 0;
        Task[] callers =
        [
            .. Enumerable
                .Range(0, 8)
                .Select(async _ =>
                {
                    while (!stop.IsCancellationRequested)
                    {
                        await CallAsync(client);
                        Interlocked.Increment(ref answered);
                    }
                }),
        ];
        await MoreCallsAsync();

        _receiver.Write(_receiver.Edge, first.Public + secondPublic);
        await ReadAgainAsync(_receiver.Services);
        await MoreCallsAsync();

        _receiver.Write("key", secondPrivate);
        await ReadAgainAsync(_caller!.Services);
        await MoreCallsAsync();

        _receiver.Write(_receiver.Edge, secondPublic);
        await ReadAgainAsync(_receiver.Services);
        await MoreCallsAsync();
        await stop.CancelAsync();
        await Task.WhenAll(callers);

        _receiver.Write(_receiver.Edge, "none");
        await ReadAgainAsync(_receiver.Services);
        SignedCallException refused =
            await Assert.ThrowsAsync<SignedCallException>(() =>
                CallAsync(client)
            );
        Assert.Equal(HttpStatusCode.Unauthorized, refused.StatusCode);

        // Forty more answers, or the failure of a caller.
        async Task MoreCallsAsync()
        {
            int enough = Volatile.Read(ref answered) + 40;
            while (Volatile.Read(ref answered) < enough)
            {
                await Task.WhenAny(Task.WhenAny(callers), Task.Delay(5));
                Assert.DoesNotContain(callers, caller => caller.IsFaulted);
            }
        }
    }

    private static async Task<string> CallAsync(HttpClient client)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, Target);
        request.SignFor(
            Person,
            new CallContext { Channel = "web", Locale = "it" },
            CallJson.Default.CallContext
        );
        using HttpResponseMessage response = await client.SendAsync(request);
        response.EnsureSuccessStatusCode();
        return await response.Content.ReadAsStringAsync();
    }

    // The public half goes to the receiver.
    private (string Private, string Public) NewKey()
    {
        (string Private, string Public) key = SignedCallTestKeys.New();
        _receiver.Write(_receiver.Edge, key.Public);
        return key;
    }

    private async Task<HttpClient> StartAsync(
        (string Private, string Public) key
    )
    {
        await _receiver.StartAsync();
        _receiver.Write("key", key.Private);
        HostApplicationBuilder builder = Host.CreateEmptyApplicationBuilder(
            null
        );
        builder.Services.AddSingleton<TimeProvider>(_clock);
        builder.Services.AddTasselliSignedCallSigner(options =>
        {
            options.Name = _receiver.Edge;
            options.KeyFile = _receiver.PathOf("key");
            options.Authority = "example";
        });
        builder.Services.AddTasselliSignedCallClient("orders", options =>
        {
            options.Receiver = SignedCallReceiverFixture.Name;
            options.BaseAddress = new(
                "https://localhost:" + _receiver.Address(plain: false).Port
            );
            options.TrustedRootsFile = _receiver.PathOf("roots");
        });
        _caller = builder.Build();
        await _caller.StartAsync();
        return _caller
            .Services.GetRequiredService<IHttpClientFactory>()
            .CreateClient("orders");
    }

    // One look at the files, with the second read after five seconds.
    private async Task ReadAgainAsync(IServiceProvider services)
    {
        Task check = Assert
            .Single(
                services
                    .GetServices<IHostedService>()
                    .OfType<SignedCallFileWatch>()
            )
            .CheckAsync(default);
        _clock.Advance(SignedCallFileWatch.Confirmation);
        await check;
    }
}
