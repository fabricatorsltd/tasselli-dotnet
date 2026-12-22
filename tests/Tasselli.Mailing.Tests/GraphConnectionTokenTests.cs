using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Tasselli.Application.Mailing;
using Tasselli.Mailing.MicrosoftGraph;

namespace Tasselli.Integrations.Tests;

public sealed class GraphConnectionTokenTests
{
    private static readonly TimeSpan Guard = TimeSpan.FromSeconds(60);

    private static readonly ServiceProviderOptions Strict = new()
    {
        ValidateScopes = true,
        ValidateOnBuild = true,
    };

    [Fact]
    public async Task EachDatabaseAndConnectionHasItsOwnToken()
    {
        await using Fixture f = await Fixture.StartAsync();
        MailConnection first = Connection("same", 1, 1);
        MailConnection second = Connection("same", 1, 2);
        MailAccessToken a = await f.GetAsync(first);
        MailAccessToken b = await f.GetAsync(second);
        MailAccessToken c = await f.GetAsync(Connection("same", 1, null));
        Assert.Equal((short?)1, a.DatabaseIndex);
        Assert.Equal((short?)2, b.DatabaseIndex);
        Assert.Null(c.DatabaseIndex);
        Assert.Equal(
            3,
            new[] { a.Reveal(), b.Reveal(), c.Reveal() }.Distinct().Count()
        );
        Assert.Same(a, await f.GetAsync(first));
        Assert.Same(b, await f.GetAsync(second));
        Assert.Equal(3, f.Server.Requests.Count);
        Assert.Equal(first, f.Port.Opened.First());
    }

    [Fact]
    public async Task AHigherRevisionReplacesTheTokenAndALowerOneSendsNoRequest()
    {
        await using Fixture f = await Fixture.StartAsync();
        MailAccessToken old = await f.GetAsync(Connection("a", 1));
        MailAccessToken current = await f.GetAsync(Connection("a", 2));
        Assert.NotEqual(old.Reveal(), current.Reveal());
        Assert.Equal(2, current.ConnectionRevision);
        Assert.Equal(
            MailFailure.InvalidConfiguration,
            await f.FailureAsync(Connection("a", 1))
        );
        Assert.Equal(2, f.Server.Requests.Count);
        Assert.Same(current, await f.GetAsync(Connection("a", 2)));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task AnOvertakenRequestFailsItsWaitersAndStoresNothing(
        bool forget
    )
    {
        await using Fixture f = await Fixture.StartAsync();
        f.Server.Hold = Source();
        Task<MailAccessToken> waiting = f.GetAsync(Connection("a", 1));
        await f.Server.Arrived.Task.WaitAsync(Guard);
        TaskCompletionSource hold = f.Server.Hold;
        f.Server.Hold = null;
        long revision = 1;
        if (forget)
        {
            f.Cache.Forget(null, "a");
        }
        else
        {
            revision = 2;
        }
        MailAccessToken next = await f.GetAsync(Connection("a", revision));
        hold.SetResult();
        MailSubmissionException error =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                waiting.WaitAsync(Guard)
            );
        Assert.Equal(MailFailure.Unavailable, error.Failure);
        Assert.Same(next, await f.GetAsync(Connection("a", revision)));
        Assert.Equal(2, f.Server.Requests.Count);
    }

    [Fact]
    public async Task AnOvertakenRequestThatFailsHidesItsOwnError()
    {
        await using Fixture f = await Fixture.StartAsync();
        f.Port.Open = _ =>
        {
            f.Cache.Forget(null, "a");
            return Task.FromResult<GraphApplicationCredential?>(null);
        };
        Assert.Equal(
            MailFailure.Unavailable,
            await f.FailureAsync(Connection("a", 1))
        );
        Assert.Empty(f.Server.Requests);
    }

    [Fact]
    public async Task AnUnreadableAnswerIsAKnownOutcome()
    {
        await using Fixture f = await Fixture.StartAsync();
        // A lone surrogate makes the JSON reader throw.
        f.Server.Body =
            """{"token_type":"Bearer","expires_in":3600,"access_token":"\ud800"}""";
        Assert.Equal(
            MailFailure.Unavailable,
            await f.FailureAsync(Connection("a", 1))
        );
    }

    [Fact]
    public async Task ForgetDropsOnlyTheNamedConnection()
    {
        await using Fixture f = await Fixture.StartAsync();
        MailAccessToken one = await f.GetAsync(Connection("a", 1, 1));
        MailAccessToken two = await f.GetAsync(Connection("a", 1, 2));
        f.Cache.Forget(1, "a");
        f.Cache.Forget(3, "missing");
        Assert.NotSame(one, await f.GetAsync(Connection("a", 1, 1)));
        Assert.Same(two, await f.GetAsync(Connection("a", 1, 2)));
    }

    [Fact]
    public async Task ParallelCallersShareOneRequestThatOutlivesTheFirst()
    {
        await using Fixture f = await Fixture.StartAsync();
        f.Server.Hold = Source();
        using var cancel = new CancellationTokenSource();
        Task<MailAccessToken> first = f.GetAsync(
            Connection("a", 1),
            cancellationToken: cancel.Token
        );
        await f.Server.Arrived.Task.WaitAsync(Guard);
        Task<MailAccessToken>[] others =
        [
            .. Enumerable
                .Range(0, 10)
                .Select(_ => f.GetAsync(Connection("a", 1))),
        ];
        await cancel.CancelAsync();
        MailSubmissionException error =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                first.WaitAsync(Guard)
            );
        Assert.Equal(MailFailure.Unavailable, error.Failure);
        f.Server.Hold.SetResult();
        MailAccessToken[] tokens = await Task.WhenAll(others).WaitAsync(Guard);
        Assert.All(tokens, token => Assert.Same(tokens[0], token));
        Assert.Single(f.Server.Requests);
    }

    [Fact]
    public async Task TheLeastRecentlyUsedConnectionLeavesFirst()
    {
        await using Fixture f = await Fixture.StartAsync(options =>
            options.MaximumConnections = 2
        );
        MailAccessToken a = await f.GetAsync(Connection("a", 1));
        MailAccessToken b = await f.GetAsync(Connection("b", 1));
        Assert.Same(a, await f.GetAsync(Connection("a", 1)));
        await f.GetAsync(Connection("c", 1));
        Assert.Same(a, await f.GetAsync(Connection("a", 1)));
        Assert.NotSame(b, await f.GetAsync(Connection("b", 1)));
    }

    [Fact]
    public async Task AFullCacheOfRequestsInProgressThrottlesANewConnection()
    {
        await using Fixture f = await Fixture.StartAsync(options =>
            options.MaximumConnections = 1
        );
        f.Server.Hold = Source();
        using var cancel = new CancellationTokenSource();
        Task<MailAccessToken> first = f.GetAsync(
            Connection("a", 1),
            cancellationToken: cancel.Token
        );
        await f.Server.Arrived.Task.WaitAsync(Guard);
        Assert.Equal(
            MailFailure.Throttled,
            await f.FailureAsync(Connection("b", 1))
        );
        // No caller waits any more, but the request still runs.
        await cancel.CancelAsync();
        await Assert.ThrowsAsync<MailSubmissionException>(() =>
            first.WaitAsync(Guard)
        );
        Assert.Equal(
            MailFailure.Throttled,
            await f.FailureAsync(Connection("b", 1))
        );
        f.Server.Hold.SetResult();
        await f.GetAsync(Connection("a", 1)).WaitAsync(Guard);
        await f.GetAsync(Connection("b", 1)).WaitAsync(Guard);
    }

    [Fact]
    public async Task ARefusedTokenIsDroppedAndTheNextSendAsksForANewOne()
    {
        await using Fixture f = await Fixture.StartAsync();
        await using GraphServer graph = await GraphServer.StartAsync();
        var authority = new MailAuthority();
        await using ServiceProvider provider = f.Services(services =>
            {
                services.AddSingleton<IMailConnectionAuthority>(authority);
                services.AddTasselliGraphMail(options =>
                {
                    options.ServiceRoot = graph.Root;
                    options.AllowUnencryptedLoopback = true;
                });
            })
            .BuildServiceProvider(Strict);
        async Task<MailFailure?> SendAsync()
        {
            await using AsyncServiceScope scope = provider.CreateAsyncScope();
            try
            {
                await scope
                    .ServiceProvider.GetRequiredService<IConnectedMailTransport>()
                    .SubmitAsync("fixture", null, Message());
                return null;
            }
            catch (MailSubmissionException error)
            {
                return error.Failure;
            }
        }
        Assert.Null(await SendAsync());
        graph.Status = 403;
        Assert.Equal(MailFailure.AccessDenied, await SendAsync());
        graph.Status = 401;
        Assert.Equal(MailFailure.AuthenticationRequired, await SendAsync());
        graph.Status = 202;
        Assert.Null(await SendAsync());
        Assert.Equal(
            [
                "Bearer app-token-1",
                "Bearer app-token-1",
                "Bearer app-token-1",
                "Bearer app-token-2",
            ],
            graph.Requests.Select(request => request.Authorization)
        );
    }

    [Fact]
    public async Task EveryPortFailureIsAKnownOutcome()
    {
        await using Fixture f = await Fixture.StartAsync();
        MailConnection connection = Connection("a", 1);
        foreach (
            Exception thrown in new Exception[]
            {
                new InvalidOperationException("port-secret-canary"),
                new OperationCanceledException(),
                new MailSubmissionException(MailFailure.UnknownOutcome),
            }
        )
        {
            f.Port.Open = _ => throw thrown;
            MailSubmissionException error =
                await Assert.ThrowsAsync<MailSubmissionException>(() =>
                    f.GetAsync(connection)
                );
            Assert.Equal(MailFailure.Unavailable, error.Failure);
            Assert.DoesNotContain("port-secret-canary", error.ToString());
        }
        f.Port.Open = _ => Task.FromResult<GraphApplicationCredential?>(null);
        Assert.Equal(
            MailFailure.AuthenticationRequired,
            await f.FailureAsync(connection)
        );
        foreach (
            GraphApplicationCredential invalid in new[]
            {
                GraphApplicationCredential.FromSecret(
                    "common",
                    GraphApplicationTokenTests.ClientId,
                    "secret"
                ),
                GraphApplicationCredential.FromSecret(
                    "evil.test/x",
                    GraphApplicationTokenTests.ClientId,
                    "secret"
                ),
                GraphApplicationCredential.FromSecret(
                    "contoso.onmicrosoft.com",
                    "not-a-guid",
                    "secret"
                ),
                GraphApplicationCredential.FromSecret(
                    "contoso.onmicrosoft.com",
                    GraphApplicationTokenTests.ClientId,
                    null!
                ),
                GraphApplicationCredential.FromCertificate(
                    "contoso.onmicrosoft.com",
                    GraphApplicationTokenTests.ClientId,
                    null!
                ),
            }
        )
        {
            f.Port.Open = _ => Answer(() => invalid);
            Assert.Equal(
                MailFailure.InvalidConfiguration,
                await f.FailureAsync(connection)
            );
        }
        Assert.Empty(f.Server.Requests);
    }

    [Theory]
    [InlineData(401, "invalid_client", MailFailure.AuthenticationRequired)]
    [InlineData(400, "unauthorized_client", MailFailure.InvalidConfiguration)]
    [InlineData(400, "invalid_request", MailFailure.InvalidConfiguration)]
    [InlineData(503, null, MailFailure.Unavailable)]
    public async Task TokenEndpointFailuresKeepTheirMeaning(
        int status,
        string? code,
        MailFailure expected
    )
    {
        await using Fixture f = await Fixture.StartAsync();
        f.Server.Status = status;
        f.Server.ErrorCode = code;
        f.Server.EchoForm = true;
        MailSubmissionException error =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                f.GetAsync(Connection("a", 1))
            );
        Assert.Equal(expected, error.Failure);
        Assert.DoesNotContain(
            GraphApplicationTokenTests.Secret,
            error.ToString()
        );
    }

    [Fact]
    public async Task AThrottledConnectionDoesNotBlockAnother()
    {
        await using Fixture f = await Fixture.StartAsync();
        f.Server.Status = 429;
        Assert.Equal(
            MailFailure.Throttled,
            await f.FailureAsync(Connection("a", 1))
        );
        f.Server.Status = 200;
        Assert.Equal(
            MailFailure.Throttled,
            await f.FailureAsync(Connection("a", 1))
        );
        Assert.Single(f.Server.Requests);
        await f.GetAsync(Connection("b", 1));
        Assert.Equal(2, f.Server.Requests.Count);
    }

    [Fact]
    public async Task ACertificateIsDisposedAfterSuccessAndFailure()
    {
        await using Fixture f = await Fixture.StartAsync();
        X509Certificate2 used = GraphApplicationTokenTests.Certificate();
        X509Certificate2 small = GraphApplicationTokenTests.Certificate(1024);
        f.Port.Open = _ => Answer(() => Credential(used));
        await f.GetAsync(Connection("a", 1));
        AssertDisposed(used);
        f.Port.Open = _ => Answer(() => Credential(small));
        Assert.Equal(
            MailFailure.InvalidConfiguration,
            await f.FailureAsync(Connection("b", 1))
        );
        AssertDisposed(small);
        Assert.Single(f.Server.Requests);
    }

    [Fact]
    public async Task ACertificateThatArrivesAfterTheDeadlineIsDisposed()
    {
        await using Fixture f = await Fixture.StartAsync(options =>
            options.TimeoutMilliseconds = 1000
        );
        X509Certificate2 late = GraphApplicationTokenTests.Certificate();
        TaskCompletionSource<GraphApplicationCredential?> answer = new(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        f.Port.Open = _ => answer.Task;
        MailSubmissionException error =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                f.GetAsync(Connection("c", 1)).WaitAsync(Guard)
            );
        Assert.Equal(MailFailure.Unavailable, error.Failure);
        Assert.Equal(MailTransportCause.Timeout, error.Diagnostics?.Cause);
        answer.SetResult(Credential(late));
        await GraphApplicationTokenTests.WaitForAsync(() => IsDisposed(late));
        Assert.Empty(f.Server.Requests);
    }

    [Fact]
    public async Task ThePortRunsInItsOwnScopeWithoutTheCallersContext()
    {
        await using Fixture f = await Fixture.StartAsync();
        var ambient = new AsyncLocal<string?> { Value = "caller" };
        string? seen = "unset";
        f.Port.Open = connection =>
        {
            seen = ambient.Value;
            return Port.Default(connection);
        };
        await f.GetAsync(Connection("a", 1));
        await f.GetAsync(Connection("b", 1));
        Assert.Null(seen);
        Assert.Equal("caller", ambient.Value);
        Assert.Equal(2, f.Port.Scopes);
    }

    [Fact]
    public async Task OtherRequestsReachTheHostSourceInTheCallersScope()
    {
        await using Fixture f = await Fixture.StartAsync();
        await using ServiceProvider provider = f.Services(before: services =>
                services.AddScoped<IMailAccessTokenSource, HostSource>()
            )
            .BuildServiceProvider(Strict);
        await using AsyncServiceScope scope = provider.CreateAsyncScope();
        IMailAccessTokenSource source =
            scope.ServiceProvider.GetRequiredService<IMailAccessTokenSource>();
        MailConnection delegated = Connection("a", 1) with
        {
            Authentication = MailAuthentication.DelegatedOAuth,
        };
        MailConnection smtp = Connection("a", 1) with
        {
            Provider = MailProvider.Smtp,
        };
        string first = (
            await source.GetAsync(
                delegated,
                MailTokenAudience.MicrosoftGraph,
                default
            )
        ).Reveal();
        Assert.StartsWith("host-", first);
        Assert.Equal(
            first,
            (
                await source.GetAsync(smtp, MailTokenAudience.Smtp, default)
            ).Reveal()
        );
        await using AsyncServiceScope other = provider.CreateAsyncScope();
        Assert.NotEqual(
            first,
            (
                await other
                    .ServiceProvider.GetRequiredService<IMailAccessTokenSource>()
                    .GetAsync(smtp, MailTokenAudience.Smtp, default)
            ).Reveal()
        );
        Assert.Empty(f.Server.Requests);
        Assert.Equal(
            "app-token-1",
            (
                await source.GetAsync(
                    Connection("a", 1),
                    MailTokenAudience.MicrosoftGraph,
                    default
                )
            ).Reveal()
        );
    }

    [Fact]
    public async Task InstanceAndFactorySourcesAreKeptAndWithoutOneTheRequestFails()
    {
        await using Fixture f = await Fixture.StartAsync();
        MailConnection smtp = Connection("a", 1) with
        {
            Provider = MailProvider.Smtp,
        };
        var instance = new HostSource();
        foreach (
            Action<IServiceCollection> before in new Action<IServiceCollection>[]
            {
                services =>
                    services.AddSingleton<IMailAccessTokenSource>(instance),
                services =>
                    services.AddTransient<IMailAccessTokenSource>(_ =>
                        instance
                    ),
            }
        )
        {
            await using ServiceProvider provider = f.Services(before: before)
                .BuildServiceProvider(Strict);
            await using AsyncServiceScope scope = provider.CreateAsyncScope();
            Assert.Equal(
                instance.Value,
                (
                    await scope
                        .ServiceProvider.GetRequiredService<IMailAccessTokenSource>()
                        .GetAsync(smtp, MailTokenAudience.Smtp, default)
                ).Reveal()
            );
        }
        MailSubmissionException error =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                f.GetAsync(smtp, audience: MailTokenAudience.Smtp)
            );
        Assert.Equal(MailFailure.AuthenticationRequired, error.Failure);
    }

    [Fact]
    public async Task TheStartFailsWhenAnotherSourceReplacedThisOne()
    {
        await using Fixture f = await Fixture.StartAsync();
        await StartAsync(f, before: AddHost);
        OptionsValidationException error =
            await Assert.ThrowsAsync<OptionsValidationException>(() =>
                StartAsync(f, after: AddHost)
            );
        Assert.Contains("replaced", error.Message);
        Assert.Throws<InvalidOperationException>(() =>
            f.Services().AddTasselliGraphConnectionTokens<Port>()
        );
        static void AddHost(IServiceCollection services) =>
            services.AddScoped<IMailAccessTokenSource, HostSource>();
    }

    [Fact]
    public void InvalidHostOptionsAreRejected()
    {
        Assert.True(new GraphConnectionTokenOptions().IsValid());
        foreach (
            Action<GraphConnectionTokenOptions> change in new Action<GraphConnectionTokenOptions>[]
            {
                options => options.Authority = new("https://evil.test/"),
                options => options.Authority = new("http://127.0.0.1:5000/"),
                options => options.MaximumConnections = 0,
                options => options.MaximumConnections = 100_001,
                options => options.TimeoutMilliseconds = 999,
                options => options.RefreshBeforeExpiry = TimeSpan.Zero,
            }
        )
        {
            var options = new GraphConnectionTokenOptions();
            change(options);
            Assert.False(options.IsValid());
        }
    }

    [Fact]
    public async Task TheCheckRequestsANewTokenAndSaysWhatItConfirmed()
    {
        await using Fixture f = await Fixture.StartAsync();
        MailAuthority authority = Verifiable();
        await using ServiceProvider provider = Verifier(f, authority);
        MailAccessToken cached = await f.GetAsync(
            authority.Connection,
            provider: provider
        );
        MailConnectionVerification result = await VerifyAsync(provider);
        Assert.Equal(MailVerificationScope.Credentials, result.Scope);
        Assert.Equal(MailProvider.MicrosoftGraph, result.Provider);
        Assert.Equal(1, authority.Rechecks);
        Assert.Equal(2, f.Server.Requests.Count);
        Assert.NotSame(
            cached,
            await f.GetAsync(authority.Connection, provider: provider)
        );
        Assert.Equal(3, f.Server.Requests.Count);
    }

    [Fact]
    public async Task ASuccessfulCheckEndsTheWaitAfterAThrottledRequest()
    {
        await using Fixture f = await Fixture.StartAsync();
        MailAuthority authority = Verifiable();
        await using ServiceProvider provider = Verifier(f, authority);
        f.Server.Status = 429;
        await Assert.ThrowsAsync<MailSubmissionException>(() =>
            f.GetAsync(authority.Connection, provider: provider)
        );
        f.Server.Status = 200;
        await VerifyAsync(provider);
        await f.GetAsync(authority.Connection, provider: provider);
        Assert.Equal(3, f.Server.Requests.Count);
    }

    [Fact]
    public async Task AFailedCheckKeepsTheCachedToken()
    {
        await using Fixture f = await Fixture.StartAsync();
        MailAuthority authority = Verifiable();
        await using ServiceProvider provider = Verifier(f, authority);
        MailAccessToken cached = await f.GetAsync(
            authority.Connection,
            provider: provider
        );
        foreach (
            (int Status, string? Code, MailFailure Expected) row in new (
                int,
                string?,
                MailFailure
            )[]
            {
                (401, "invalid_client", MailFailure.AuthenticationRequired),
                (400, "invalid_request", MailFailure.InvalidConfiguration),
                (429, null, MailFailure.Throttled),
                (503, null, MailFailure.Unavailable),
            }
        )
        {
            f.Server.Status = row.Status;
            f.Server.ErrorCode = row.Code;
            Assert.Equal(row.Expected, await CheckFailureAsync(provider));
        }
        f.Port.Open = _ => Task.FromResult<GraphApplicationCredential?>(null);
        Assert.Equal(
            MailFailure.AuthenticationRequired,
            await CheckFailureAsync(provider)
        );
        f.Port.Open = _ => throw new InvalidOperationException();
        Assert.Equal(
            MailFailure.Unavailable,
            await CheckFailureAsync(provider)
        );
        Assert.Same(
            cached,
            await f.GetAsync(authority.Connection, provider: provider)
        );
    }

    [Fact]
    public async Task TheCheckRefusesConnectionsItCannotJudge()
    {
        await using Fixture f = await Fixture.StartAsync();
        MailAuthority authority = Verifiable();
        await using ServiceProvider provider = Verifier(f, authority);
        MailConnection valid = authority.Connection;
        authority.Connection = valid with
        {
            Authentication = MailAuthentication.DelegatedOAuth,
        };
        Assert.Equal(
            MailFailure.InvalidConfiguration,
            await CheckFailureAsync(provider)
        );
        Assert.Equal(
            MailFailure.Unavailable,
            await CheckFailureAsync(provider, "unknown")
        );
        await using AsyncServiceScope scope = provider.CreateAsyncScope();
        IMailConnectionVerifier verifier = scope
            .ServiceProvider.GetServices<IMailConnectionVerifier>()
            .Single();
        MailConnectionVerificationException error =
            await Assert.ThrowsAsync<MailConnectionVerificationException>(() =>
                verifier.VerifyAsync(
                    valid with
                    {
                        Capabilities = MailCapability.Send,
                    }
                )
            );
        Assert.Equal(MailFailure.AccessDenied, error.Failure);
        Assert.Empty(f.Server.Requests);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task TheStartFailsWithASecondGraphVerifier(bool before)
    {
        await using Fixture f = await Fixture.StartAsync();
        void Add(IServiceCollection services, bool second)
        {
            services.AddSingleton<IMailConnectionAuthority>(Verifiable());
            if (second && before)
            {
                services.AddSingleton<
                    IMailConnectionVerifier,
                    SecondVerifier
                >();
            }
            services.AddTasselliGraphConnectionVerifier();
            if (second && !before)
            {
                services.AddSingleton<
                    IMailConnectionVerifier,
                    SecondVerifier
                >();
            }
        }
        await StartAsync(f, after: services => Add(services, false));
        OptionsValidationException error =
            await Assert.ThrowsAsync<OptionsValidationException>(() =>
                StartAsync(f, after: services => Add(services, true))
            );
        Assert.Contains("More than one", error.Message);
    }

    [Fact]
    public async Task TheCheckNeedsTheTokensPerConnection()
    {
        HostApplicationBuilder builder = Host.CreateEmptyApplicationBuilder(
            new()
        );
        builder.Services.AddSingleton<IMailConnectionAuthority>(Verifiable());
        builder.Services.AddTasselliGraphConnectionVerifier();
        using IHost host = builder.Build();
        OptionsValidationException error =
            await Assert.ThrowsAsync<OptionsValidationException>(() =>
                host.StartAsync()
            );
        Assert.Contains(
            "needs AddTasselliGraphConnectionTokens",
            error.Message
        );
    }

    [Fact]
    public void CredentialsAreNeverPrinted()
    {
        using var secret = GraphApplicationCredential.FromSecret(
            "contoso.onmicrosoft.com",
            GraphApplicationTokenTests.ClientId,
            "secret-canary"
        );
        Assert.Equal("[Graph application credential]", secret.ToString());
    }

    private static TaskCompletionSource Source() =>
        new(TaskCreationOptions.RunContinuationsAsynchronously);

    private static MailConnection Connection(
        string id,
        long revision,
        short? databaseIndex = null
    ) =>
        new MailAuthority().Connection with
        {
            Id = id,
            Revision = revision,
            DatabaseIndex = databaseIndex,
        };

    private static OutgoingMail Message() =>
        new(
            "stable-id@example.test",
            "sender@example.test",
            ["to@example.test"],
            "Hello",
            "Plain",
            "<b>HTML</b>"
        );

    private static Task<GraphApplicationCredential?> Answer(
        Func<GraphApplicationCredential?> open
    ) => Task.FromResult(open());

    private static GraphApplicationCredential Credential(
        X509Certificate2 certificate
    ) =>
        GraphApplicationCredential.FromCertificate(
            "contoso.onmicrosoft.com",
            GraphApplicationTokenTests.ClientId,
            certificate
        );

    private static bool IsDisposed(X509Certificate2 certificate) =>
        certificate.Handle == IntPtr.Zero;

    private static void AssertDisposed(X509Certificate2 certificate) =>
        Assert.True(IsDisposed(certificate));

    private static MailAuthority Verifiable()
    {
        var authority = new MailAuthority();
        authority.Connection = authority.Connection with
        {
            Capabilities =
                MailCapability.Send | MailCapability.VerifyConnection,
        };
        return authority;
    }

    private static ServiceProvider Verifier(
        Fixture f,
        MailAuthority authority
    ) =>
        f.Services(services =>
            {
                services.AddSingleton<IMailConnectionAuthority>(authority);
                services.AddTasselliGraphConnectionVerifier();
            })
            .BuildServiceProvider(Strict);

    private static async Task<MailConnectionVerification> VerifyAsync(
        ServiceProvider provider,
        string id = "fixture"
    )
    {
        await using AsyncServiceScope scope = provider.CreateAsyncScope();
        return await scope
            .ServiceProvider.GetRequiredService<IConnectedMailConnectionVerifier>()
            .VerifyAsync(id, null);
    }

    private static async Task<MailFailure> CheckFailureAsync(
        ServiceProvider provider,
        string id = "fixture"
    ) =>
        (
            await Assert.ThrowsAsync<MailConnectionVerificationException>(() =>
                VerifyAsync(provider, id)
            )
        ).Failure;

    private static async Task StartAsync(
        Fixture f,
        Action<IServiceCollection>? before = null,
        Action<IServiceCollection>? after = null
    )
    {
        HostApplicationBuilder builder = Host.CreateEmptyApplicationBuilder(
            new()
        );
        foreach (ServiceDescriptor service in f.Services(after, before))
        {
            builder.Services.Add(service);
        }
        using IHost host = builder.Build();
        await host.StartAsync();
        await host.StopAsync();
    }

    private sealed class HostSource : IMailAccessTokenSource
    {
        public string Value { get; } = "host-" + Guid.NewGuid();

        public Task<MailAccessToken> GetAsync(
            MailConnection connection,
            MailTokenAudience audience,
            CancellationToken cancellationToken
        ) =>
            Task.FromResult(
                new MailAccessToken(
                    connection.Id,
                    connection.DatabaseIndex,
                    connection.Revision,
                    audience,
                    DateTimeOffset.UtcNow.AddMinutes(5),
                    Value
                )
            );
    }

    private sealed class SecondVerifier : IMailConnectionVerifier
    {
        public MailProvider Provider => MailProvider.MicrosoftGraph;

        public Task<MailConnectionVerification> VerifyAsync(
            MailConnection connection,
            CancellationToken cancellationToken = default
        ) => throw new NotSupportedException();
    }

    private sealed class PortState
    {
        private int _scopes;

        public System.Collections.Concurrent.ConcurrentQueue<MailConnection> Opened { get; } =
            new();
        public Func<
            MailConnection,
            Task<GraphApplicationCredential?>
        > Open { get; set; } = Port.Default;
        public int Scopes => _scopes;

        public void Created() => Interlocked.Increment(ref _scopes);
    }

    private sealed class Port : IGraphConnectionCredentials
    {
        private readonly PortState _state;

        public Port(PortState state)
        {
            _state = state;
            state.Created();
        }

        public static Task<GraphApplicationCredential?> Default(
            MailConnection connection
        ) =>
            Task.FromResult<GraphApplicationCredential?>(
                GraphApplicationCredential.FromSecret(
                    "contoso.onmicrosoft.com",
                    GraphApplicationTokenTests.ClientId,
                    GraphApplicationTokenTests.Secret
                )
            );

        public Task<GraphApplicationCredential?> OpenAsync(
            MailConnection connection,
            CancellationToken cancellationToken
        )
        {
            _state.Opened.Enqueue(connection);
            return _state.Open(connection);
        }
    }

    private sealed class Fixture : IAsyncDisposable
    {
        private readonly Action<GraphConnectionTokenOptions>? _configure;
        private readonly ServiceProvider _provider;

        public TokenServer Server { get; }
        public PortState Port { get; } = new();
        public GraphConnectionTokenCache Cache =>
            _provider.GetRequiredService<GraphConnectionTokenCache>();

        private Fixture(
            TokenServer server,
            Action<GraphConnectionTokenOptions>? configure
        )
        {
            Server = server;
            _configure = configure;
            _provider = Services().BuildServiceProvider(Strict);
        }

        public static async Task<Fixture> StartAsync(
            Action<GraphConnectionTokenOptions>? configure = null
        ) => new(await TokenServer.StartAsync(), configure);

        public ServiceCollection Services(
            Action<IServiceCollection>? after = null,
            Action<IServiceCollection>? before = null
        )
        {
            var services = new ServiceCollection();
            services.AddSingleton(Port);
            before?.Invoke(services);
            services.AddTasselliGraphConnectionTokens<GraphConnectionTokenTests.Port>(
                options =>
                {
                    options.Authority = Server.Authority;
                    options.AllowUnencryptedLoopback = true;
                    // Wide, so a loaded machine never times out a request in
                    // a test that is not about timeouts.
                    options.TimeoutMilliseconds = 60000;
                    _configure?.Invoke(options);
                }
            );
            after?.Invoke(services);
            return services;
        }

        public async Task<MailAccessToken> GetAsync(
            MailConnection connection,
            MailTokenAudience audience = MailTokenAudience.MicrosoftGraph,
            ServiceProvider? provider = null,
            CancellationToken cancellationToken = default
        )
        {
            await using AsyncServiceScope scope = (
                provider ?? _provider
            ).CreateAsyncScope();
            return await scope
                .ServiceProvider.GetRequiredService<IMailAccessTokenSource>()
                .GetAsync(connection, audience, cancellationToken);
        }

        public async Task<MailFailure> FailureAsync(
            MailConnection connection
        ) =>
            (
                await Assert.ThrowsAsync<MailSubmissionException>(() =>
                    GetAsync(connection)
                )
            ).Failure;

        public async ValueTask DisposeAsync()
        {
            await _provider.DisposeAsync();
            await Server.DisposeAsync();
        }
    }
}
