using System.Collections.Concurrent;
using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Tasselli.Application.Mailing;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.Secrets;
using Tasselli.Authentication.OpenIdConnect;
using Tasselli.Mailing;
using Tasselli.Mailing.Google;
using Tasselli.Mailing.MicrosoftGraph;
using Tasselli.Security.DataProtection;

namespace Tasselli.Integrations.Tests;

// The tokens of mailboxes connected by consent, through the registrations a
// host makes. Only the network of the provider is replaced.
public sealed class MailboxTokenTests
{
    private const string Graph = "graph";
    private const string Gmail = "gmail";
    private const string App = "app";
    private const string Address = "ada@example.test";

    [Fact]
    public async Task AStoredConsentSendsThroughGraphAndGmail()
    {
        await using Fixture f = await Fixture.StartAsync();
        await using ServiceProvider provider = f.Build();
        for (int mail = 0; mail < 2; mail++)
        {
            await SendAsync(provider, Graph);
            await SendAsync(provider, Gmail);
        }
        Assert.Equal(
            ["Bearer consent-1", "Bearer consent-1"],
            f.GraphServer.Requests.Select(request => request.Authorization)
        );
        Assert.Equal(
            ["Bearer consent-2", "Bearer consent-2"],
            f.GoogleServer.Uploads.Select(upload => upload.Authorization)
        );
        Assert.Equal(
            ["login.microsoftonline.com", "oauth2.googleapis.com"],
            f.Provider.Seen.Select(seen => seen.Uri.Host)
        );
        Assert.Equal(
            ["refresh-graph", "refresh-gmail"],
            f.Provider.Seen.Select(seen => seen.Form["refresh_token"])
        );
    }

    [Theory]
    [InlineData(Graph, true)]
    [InlineData(Graph, false)]
    [InlineData(Gmail, true)]
    [InlineData(Gmail, false)]
    public async Task ATokenRefusedWith401IsDroppedHere(
        string mailbox,
        bool appOnlyFirst
    )
    {
        await using Fixture f = await Fixture.StartAsync();
        await using ServiceProvider provider = f.Build(
            before: appOnlyFirst ? f.AddAppOnly : null,
            after: appOnlyFirst ? null : f.AddAppOnly
        );
        await SendAsync(provider, mailbox);
        f.GraphServer.Status = 401;
        f.GoogleServer.SendStatus = 401;
        MailSubmissionException error = await FailureAsync(provider, mailbox);
        Assert.Equal(MailFailure.AuthenticationRequired, error.Failure);
        Assert.False(error.Hold);
        f.GraphServer.Status = 202;
        f.GoogleServer.SendStatus = 200;
        await SendAsync(provider, mailbox);
        Assert.Equal(
            ["Bearer consent-1", "Bearer consent-1", "Bearer consent-2"],
            mailbox == Graph
                ? f.GraphServer.Requests.Select(request =>
                    request.Authorization
                )
                : f.GoogleServer.Uploads.Select(upload => upload.Authorization)
        );
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task BothSourcesAndTheOneOfTheHostAnswerInEitherOrder(
        bool appOnlyFirst
    )
    {
        await using Fixture f = await Fixture.StartAsync();
        var host = new HostSource();
        void Before(IServiceCollection services)
        {
            services.AddSingleton<IMailAccessTokenSource>(host);
            if (appOnlyFirst)
            {
                f.AddAppOnly(services);
            }
        }
        Action<IServiceCollection>? after = appOnlyFirst ? null : f.AddAppOnly;
        await RunAsync(f, Before, after);

        await using ServiceProvider provider = f.Build(Before, after);
        MailConnection smtp = f.Mailboxes.Connections[Graph] with
        {
            Provider = MailProvider.Smtp,
        };
        await using AsyncServiceScope scope = provider.CreateAsyncScope();
        IMailAccessTokenSource source =
            scope.ServiceProvider.GetRequiredService<IMailAccessTokenSource>();
        async Task<string> TokenAsync(
            MailConnection connection,
            MailTokenAudience audience
        ) => (await source.GetAsync(connection, audience, default)).Reveal();
        MailConnection graph = f.Mailboxes.Connections[Graph];
        MailConnection gmail = f.Mailboxes.Connections[Gmail];
        MailConnection app = f.Mailboxes.Connections[App];
        Assert.Equal(
            "consent-1",
            await TokenAsync(graph, MailTokenAudience.MicrosoftGraph)
        );
        Assert.Equal(
            "consent-2",
            await TokenAsync(gmail, MailTokenAudience.Gmail)
        );
        Assert.Equal(
            "app-token-1",
            await TokenAsync(app, MailTokenAudience.MicrosoftGraph)
        );
        Assert.Equal("host", await TokenAsync(smtp, MailTokenAudience.Smtp));
        // Not a pair of these sources.
        Assert.Equal("host", await TokenAsync(gmail, MailTokenAudience.Smtp));
        Assert.Equal("host", await TokenAsync(graph, MailTokenAudience.Gmail));

        Task<bool?> LargeAsync(MailConnection connection) =>
            source.AllowsLargeMessagesAsync(connection, default);
        f.Grant(Graph, large: false);
        Assert.False(await LargeAsync(graph));
        Assert.True(await LargeAsync(gmail));
        Assert.Null(await LargeAsync(app));
        Assert.Empty(host.Asked);
        Assert.True(await LargeAsync(smtp));
        Assert.Equal([smtp], host.Asked);

        Task<bool?> ReadAsync(MailConnection connection) =>
            source.AllowsAsync(connection, MailCapability.Read, default);
        Assert.False(await ReadAsync(graph));
        Assert.False(await ReadAsync(gmail));
        Assert.Null(await ReadAsync(app));
        Assert.Empty(host.Questions);
        Assert.True(await ReadAsync(smtp));
        Assert.Equal([(smtp, MailCapability.Read)], host.Questions);

        MailAccessToken refused = await source.GetAsync(
            smtp,
            MailTokenAudience.Smtp,
            default
        );
        Assert
            .IsType<IRefusedTokenSource>(source, exactMatch: false)
            .Invalidate(refused);
        Assert.Same(refused, Assert.Single(host.Refused));
    }

    [Fact]
    public async Task WithoutASourceBehindOtherRequestsFailAndNothingIsKnown()
    {
        await using Fixture f = await Fixture.StartAsync();
        await using ServiceProvider provider = f.Build();
        await using AsyncServiceScope scope = provider.CreateAsyncScope();
        IMailAccessTokenSource source =
            scope.ServiceProvider.GetRequiredService<IMailAccessTokenSource>();
        MailConnection app = f.Mailboxes.Connections[App];
        MailSubmissionException error =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                source.GetAsync(app, MailTokenAudience.MicrosoftGraph, default)
            );
        Assert.Equal(MailFailure.AuthenticationRequired, error.Failure);
        Assert.Null(await source.AllowsLargeMessagesAsync(app, default));
        Assert.Null(
            await source.AllowsAsync(app, MailCapability.Read, default)
        );
    }

    [Fact]
    public async Task TheStartNeedsEveryPartAndASourceThatIsReached()
    {
        await using Fixture f = await Fixture.StartAsync();
        await RunAsync(f);
        foreach (
            Type part in new[]
            {
                typeof(IMailboxGrantRenewal),
                typeof(IMailboxGrantStore),
                typeof(ISecretProtector),
                typeof(IOidcClientSecretSource),
            }
        )
        {
            await RefusedAsync(
                "needs AddTasselliMailboxProviders",
                after: services => services.RemoveAll(part)
            );
        }
        static void AddHost(IServiceCollection services) =>
            services.AddSingleton<IMailAccessTokenSource>(new HostSource());
        await RefusedAsync(
            "AddTasselliMailboxTokens. Register",
            after: AddHost
        );
        await RefusedAsync(
            "AddTasselliMailboxTokens. Register",
            after: services =>
            {
                AddHost(services);
                f.AddAppOnly(services);
            }
        );
        await RefusedAsync(
            "AddTasselliGraphConnectionTokens. Register",
            before: services =>
            {
                f.AddAppOnly(services);
                AddHost(services);
            }
        );
        await RefusedAsync(
            "Invalid mailbox token configuration",
            after: services =>
                services.Configure<MailboxTokenOptions>(options =>
                    options.MaximumConnections = 0
                )
        );
        Assert.Throws<InvalidOperationException>(() =>
            f.Services().AddTasselliMailboxTokens()
        );

        async Task RefusedAsync(
            string message,
            Action<IServiceCollection>? before = null,
            Action<IServiceCollection>? after = null
        )
        {
            // Several checks of one start come together.
            Exception? error = await Record.ExceptionAsync(() =>
                RunAsync(f, before, after)
            );
            Assert.True(
                error is OptionsValidationException or AggregateException
            );
            Assert.Contains(message, error!.Message);
        }
    }

    [Fact]
    public void OptionsHaveBounds()
    {
        var standard = new MailboxTokenOptions();
        Assert.True(standard.IsValid());
        Assert.Equal(TimeSpan.FromDays(3), standard.HoldQueuedMail);
        Assert.True(
            new MailboxTokenOptions { HoldQueuedMail = TimeSpan.Zero }.IsValid()
        );
        foreach (
            Action<MailboxTokenOptions> change in new Action<MailboxTokenOptions>[]
            {
                options => options.HoldQueuedMail = TimeSpan.FromTicks(-1),
                options => options.HoldQueuedMail = TimeSpan.FromDays(31),
                options => options.MaximumConnections = 0,
                options => options.MaximumConnections = 100_001,
                options => options.TimeoutMilliseconds = 999,
                options => options.TimeoutMilliseconds = 60_001,
                options => options.RefreshBeforeExpiry = TimeSpan.Zero,
                options => options.RefreshBeforeExpiry = TimeSpan.FromHours(1),
            }
        )
        {
            var options = new MailboxTokenOptions();
            change(options);
            Assert.False(options.IsValid());
        }
    }

    [Theory]
    [InlineData(null)]
    [InlineData(0)]
    [InlineData(10)]
    public async Task MailWaitsForAPersonFromTheEndOfTheConsentAndNoLonger(
        int? days
    )
    {
        await using Fixture f = await Fixture.StartAsync();
        var limit = TimeSpan.FromDays(days ?? 3);
        await using ServiceProvider provider = f.Build(configure: options =>
        {
            if (days is not null)
            {
                options.HoldQueuedMail = limit;
            }
        });
        f.Provider.Refusal = "invalid_grant";
        // The renewal that finds the end, then only the stored end.
        MailSubmissionException first = await FailureAsync(provider, Graph);
        Assert.Equal(f.Clock.Now, f.Store.Get(Graph)!.EndedAt);
        MailSubmissionException second = await FailureAsync(provider, Graph);
        foreach (MailSubmissionException error in new[] { first, second })
        {
            Assert.Equal(MailFailure.AuthenticationRequired, error.Failure);
            Assert.Equal(limit > TimeSpan.Zero, error.Hold);
            // One reason in the delivery log for the whole wait.
            Assert.Null(error.ProviderErrorCode);
            Assert.Null(error.StatusCode);
            Assert.Null(error.RetryAfter);
            Assert.Null(error.Diagnostics);
        }
        f.Clock.Advance(limit - TimeSpan.FromTicks(1));
        Assert.Equal(
            limit > TimeSpan.Zero,
            (await FailureAsync(provider, Graph)).Hold
        );
        f.Clock.Advance(TimeSpan.FromTicks(1));
        MailSubmissionException late = await FailureAsync(provider, Graph);
        Assert.Equal(MailFailure.AuthenticationRequired, late.Failure);
        Assert.False(late.Hold);
        Assert.Single(f.Provider.Seen);
        Assert.Empty(f.GraphServer.Requests);

        // The person connects again: a new consent and a higher revision.
        f.Provider.Refusal = null;
        f.Grant(Graph);
        f.Mailboxes.Connections[Graph] = f.Mailboxes.Connections[Graph] with
        {
            Revision = 2,
        };
        await SendAsync(provider, Graph);
    }

    [Fact]
    public async Task AConsentThatEndedElsewhereIsNoticedWhenTheTokenExpires()
    {
        await using Fixture f = await Fixture.StartAsync();
        await using ServiceProvider provider = f.Build();
        await SendAsync(provider, Gmail);
        f.Store.Save(
            f.Store.Get(Gmail)! with
            {
                EndedAt = f.Clock.Now,
                SubjectKey = null,
                ProtectedPayload = null,
            }
        );
        await SendAsync(provider, Gmail);
        f.Clock.Advance(TimeSpan.FromHours(1));
        Assert.True((await FailureAsync(provider, Gmail)).Hold);
        Assert.Single(f.Provider.Seen);
    }

    [Fact]
    public async Task AMailboxWithoutAConsentIsRefusedAndNotHeld()
    {
        await using Fixture f = await Fixture.StartAsync();
        await using ServiceProvider provider = f.Build();
        f.Store.Remove(Graph);
        MailSubmissionException error = await FailureAsync(provider, Graph);
        Assert.Equal(MailFailure.AuthenticationRequired, error.Failure);
        Assert.False(error.Hold);
        Assert.Empty(f.Provider.Seen);

        // Disconnected while the renewal was refused.
        f.Provider.Refusal = "invalid_grant";
        f.Provider.OnRequest = () => f.Store.Remove(Gmail);
        error = await FailureAsync(provider, Gmail);
        Assert.Equal(MailFailure.AuthenticationRequired, error.Failure);
        Assert.False(error.Hold);
    }

    [Fact]
    public async Task OtherFailuresPassWithTheirMeaning()
    {
        await using Fixture f = await Fixture.StartAsync();
        await using ServiceProvider provider = f.Build();
        f.Provider.Refusal = "invalid_client";
        MailSubmissionException error = await FailureAsync(provider, Graph);
        Assert.Equal(MailFailure.InvalidConfiguration, error.Failure);
        Assert.Equal("invalid_client", error.ProviderErrorCode);
        Assert.False(error.Hold);
        Assert.Null(f.Store.Get(Graph)!.EndedAt);
    }

    [Fact]
    public async Task LargeMessagesAreAnsweredFromTheGrantAlsoOnceItEnded()
    {
        await using Fixture f = await Fixture.StartAsync();
        var store = new WrongStore(f.Store);
        await using ServiceProvider provider = f.Build(store: store);
        await using AsyncServiceScope scope = provider.CreateAsyncScope();
        IMailAccessTokenSource source =
            scope.ServiceProvider.GetRequiredService<IMailAccessTokenSource>();
        MailConnection graph = f.Mailboxes.Connections[Graph];
        foreach (bool large in new[] { true, false })
        {
            f.Grant(Graph, large: large);
            Assert.Equal(
                large,
                await source.AllowsLargeMessagesAsync(graph, default)
            );
            f.Store.Save(
                f.Store.Get(Graph)! with
                {
                    EndedAt = f.Clock.Now.AddDays(-30),
                    SubjectKey = null,
                    ProtectedPayload = null,
                }
            );
            Assert.Equal(
                large,
                await source.AllowsLargeMessagesAsync(graph, default)
            );
        }
        f.Store.Remove(Graph);
        Assert.Null(await source.AllowsLargeMessagesAsync(graph, default));
        Assert.Empty(f.Provider.Seen);

        using var canceled = new CancellationTokenSource();
        await canceled.CancelAsync();
        foreach (
            (Exception? failure, CancellationToken token) in new (
                Exception?,
                CancellationToken
            )[]
            {
                (new IOException("canary"), default),
                (
                    new MailSubmissionException(MailFailure.UnknownOutcome),
                    default
                ),
                (null, canceled.Token),
            }
        )
        {
            store.Failure = failure;
            MailSubmissionException error =
                await Assert.ThrowsAsync<MailSubmissionException>(() =>
                    source.AllowsLargeMessagesAsync(graph, token)
                );
            Assert.Equal(MailFailure.Unavailable, error.Failure);
            Assert.DoesNotContain("canary", error.ToString());
        }
    }

    [Fact]
    public async Task AGrantOfAnotherMailboxDatabaseOrProviderIsNotUsed()
    {
        await using Fixture f = await Fixture.StartAsync();
        var store = new WrongStore(f.Store);
        await using ServiceProvider provider = f.Build(store: store);
        MailboxGrant graph = f.Store.Get(Graph)!;
        foreach (
            MailboxGrant wrong in new[]
            {
                f.Store.Get(Gmail)!,
                // Sealed for that database, so only the comparison stops it.
                f.Grant(Graph, databaseIndex: 2),
                graph with
                {
                    ConnectionId = "GRAPH",
                },
                graph with
                {
                    Version = 0,
                },
            }
        )
        {
            store.Answer = wrong;
            MailSubmissionException error = await FailureAsync(provider, Graph);
            Assert.Equal(MailFailure.Unavailable, error.Failure);
        }
        // The row was copied: the seal does not open.
        store.Answer = f.Store.Get(Gmail)! with { ConnectionId = Graph };
        Assert.Equal(
            MailFailure.Unavailable,
            (await FailureAsync(provider, Graph)).Failure
        );
        Assert.Empty(f.Provider.Seen);

        // A consent of Google on a connection of Graph: its token goes nowhere.
        store.Answer = null;
        f.Grant(Graph, provider: "google-mail");
        Assert.Equal(
            MailFailure.InvalidConfiguration,
            (await FailureAsync(provider, Graph)).Failure
        );
        Assert.Empty(f.GraphServer.Requests);
    }

    // A token of Microsoft can carry permissions of an earlier consent, so the
    // stored one decides, and the connection of the host still says Send.
    [Fact]
    public async Task AConsentThatOnlyReadsSendsNothingAndGoesOn()
    {
        await using Fixture f = await Fixture.StartAsync();
        await using ServiceProvider provider = f.Build();
        MailboxGrant grant = f.Grant(
            Graph,
            large: false,
            capabilities: MailCapability.Read
        );
        for (int mail = 0; mail < 2; mail++)
        {
            MailSubmissionException error = await FailureAsync(provider, Graph);
            Assert.Equal(MailFailure.AuthenticationRequired, error.Failure);
            // It has not ended, so nobody knows until when to wait.
            Assert.False(error.Hold);
        }
        Assert.Empty(f.GraphServer.Requests);
        // The token is good: the refusal did not drop it.
        Assert.Single(f.Provider.Seen);
        Assert.Equal(grant, f.Store.Get(Graph));
    }

    [Theory]
    [InlineData(MailCapability.Send, false, false)]
    [InlineData(MailCapability.Read, true, true)]
    [InlineData(MailCapability.Send | MailCapability.Read, true, true)]
    // The names of the folders alone.
    [InlineData(MailCapability.ListFolders, false, true)]
    public async Task TheStoredConsentSaysWhatItCovers(
        MailCapability consented,
        bool read,
        bool list
    )
    {
        await using Fixture f = await Fixture.StartAsync();
        await using ServiceProvider provider = f.Build();
        await using AsyncServiceScope scope = provider.CreateAsyncScope();
        IMailAccessTokenSource source =
            scope.ServiceProvider.GetRequiredService<IMailAccessTokenSource>();
        MailConnection graph = f.Mailboxes.Connections[Graph];
        f.Grant(Graph, capabilities: consented);
        Assert.Equal(
            read,
            await source.AllowsAsync(graph, MailCapability.Read, default)
        );
        Assert.Equal(
            list,
            await source.AllowsAsync(graph, MailCapability.ListFolders, default)
        );
        Assert.Empty(f.Provider.Seen);
        // Without a consent the request for the token says so.
        f.Store.Remove(Graph);
        Assert.Null(
            await source.AllowsAsync(graph, MailCapability.Read, default)
        );
    }

    [Fact]
    public async Task TheTokenOfASharedMailboxIsForThatMailboxAlone()
    {
        await using Fixture f = await Fixture.StartAsync();
        await using ServiceProvider provider = f.Build();
        f.Grant(Graph, sharedMailbox: "sales@example.test");
        // The host names the mailbox of the person, or of someone else.
        MailSubmissionException error = await FailureAsync(provider, Graph);
        Assert.Equal(MailFailure.InvalidConfiguration, error.Failure);
        Assert.DoesNotContain("sales", error.ToString());
        Assert.Empty(f.GraphServer.Requests);

        f.Mailboxes.Connections[Graph] = f.Mailboxes.Connections[Graph] with
        {
            Revision = 2,
            MailboxId = "Sales@example.test",
        };
        await SendAsync(provider, Graph);
        Assert.Single(f.GraphServer.Requests);
    }

    // The token of Microsoft can open a shared mailbox the person connected
    // elsewhere, so their own consent must not reach it.
    [Fact]
    public async Task TheTokenOfTheOwnMailboxOpensNoSharedOne()
    {
        await using Fixture f = await Fixture.StartAsync();
        await using ServiceProvider provider = f.Build();
        f.Grant(Graph);
        MailConnection own = f.Mailboxes.Connections[Graph];
        f.Mailboxes.Connections[Graph] = own with
        {
            Revision = 2,
            MailboxId = "sales@example.test",
        };
        MailSubmissionException error = await FailureAsync(provider, Graph);
        Assert.Equal(MailFailure.InvalidConfiguration, error.Failure);
        Assert.Empty(f.GraphServer.Requests);

        f.Mailboxes.Connections[Graph] = own with
        {
            Revision = 3,
            MailboxId = own.MailboxId.ToUpperInvariant(),
        };
        await SendAsync(provider, Graph);
        Assert.Single(f.GraphServer.Requests);

        // The token is kept, and the host forgot to raise the revision.
        f.Mailboxes.Connections[Graph] = own with
        {
            Revision = 3,
            MailboxId = "sales@example.test",
        };
        error = await FailureAsync(provider, Graph);
        Assert.Equal(MailFailure.InvalidConfiguration, error.Failure);
        Assert.Single(f.GraphServer.Requests);
    }

    [Fact]
    public async Task TheStoreRunsInItsOwnScopeWithoutTheCallersContext()
    {
        await using Fixture f = await Fixture.StartAsync();
        var ambient = new AsyncLocal<string?>();
        string? seen = "unset";
        var store = new WrongStore(f.Store)
        {
            OnRead = () => seen = ambient.Value,
        };
        await using ServiceProvider provider = f.Build(store: store);
        ambient.Value = "caller";
        await SendAsync(provider, Graph);
        Assert.Null(seen);
        Assert.Equal("caller", ambient.Value);
    }

    [Fact]
    public async Task AStoreThatFailsOrNeverAnswersIsAKnownOutcome()
    {
        await using Fixture f = await Fixture.StartAsync();
        var store = new WrongStore(f.Store)
        {
            Failure = new MailSubmissionException(MailFailure.UnknownOutcome),
        };
        await using ServiceProvider provider = f.Build(
            store: store,
            configure: options => options.TimeoutMilliseconds = 1000
        );
        Assert.Equal(
            MailFailure.Unavailable,
            (await FailureAsync(provider, Graph)).Failure
        );
        store.Failure = null;
        store.Never = true;
        MailSubmissionException error = await FailureAsync(provider, Graph);
        Assert.Equal(MailFailure.Unavailable, error.Failure);
        Assert.Equal(MailTransportCause.Timeout, error.Diagnostics?.Cause);
        store.Never = false;
        await SendAsync(provider, Graph);
    }

    [Fact]
    public void AHostWithoutTheRegistrationHasNoneOfIt()
    {
        var services = new ServiceCollection();
        services.AddTasselliGraphMail();
        services.AddTasselliConnectedGmail();
        services.AddTasselliGraphConnectionTokens<AppCredentials>();
        Assert.DoesNotContain(services, service =>
            service.ServiceType == typeof(MailboxTokensEnabled)
            || service.ServiceType == typeof(MailboxTokenCache)
            || service.ServiceType == typeof(IMailboxGrantRenewal)
        );
    }

    private static async Task SendAsync(
        ServiceProvider provider,
        string connection
    )
    {
        await using AsyncServiceScope scope = provider.CreateAsyncScope();
        await scope
            .ServiceProvider.GetRequiredService<IConnectedMailTransport>()
            .SubmitAsync(
                connection,
                null,
                new(
                    "stable@example.test",
                    Address,
                    ["to@example.test"],
                    "Subject",
                    "Body"
                )
            );
    }

    private static Task<MailSubmissionException> FailureAsync(
        ServiceProvider provider,
        string connection
    ) =>
        Assert.ThrowsAsync<MailSubmissionException>(() =>
            SendAsync(provider, connection)
        );

    private static async Task RunAsync(
        Fixture f,
        Action<IServiceCollection>? before = null,
        Action<IServiceCollection>? after = null
    )
    {
        HostApplicationBuilder builder = Host.CreateEmptyApplicationBuilder(
            new()
        );
        foreach (ServiceDescriptor service in f.Services(before, after))
        {
            builder.Services.Add(service);
        }
        using IHost host = builder.Build();
        await host.StartAsync();
        await host.StopAsync();
    }

    private sealed class Mailboxes : IMailConnectionAuthority
    {
        public Dictionary<string, MailConnection> Connections { get; } =
            new()
            {
                [Graph] = Connection(Graph, MailProvider.MicrosoftGraph),
                [Gmail] = Connection(Gmail, MailProvider.Gmail),
                [App] = Connection(App, MailProvider.MicrosoftGraph) with
                {
                    Authentication = MailAuthentication.ApplicationOAuth,
                },
            };

        public Task<MailConnection?> ResolveAsync(
            string connectionId,
            short? databaseIndex,
            MailCapability capability,
            CancellationToken cancellationToken
        ) => Task.FromResult(Connections.GetValueOrDefault(connectionId));

        public Task EnsureCurrentAsync(
            MailConnection connection,
            MailCapability capability,
            CancellationToken cancellationToken
        ) =>
            Connections[connection.Id] == connection
                ? Task.CompletedTask
                : throw new MailSubmissionException(MailFailure.Unavailable);

        private static MailConnection Connection(
            string id,
            MailProvider provider
        ) =>
            new(
                id,
                1,
                provider,
                MailboxOwnership.User,
                MailAuthentication.DelegatedOAuth,
                Address,
                MailCapability.Send,
                [Address]
            );
    }

    private sealed class HostSource
        : IMailAccessTokenSource,
            IRefusedTokenSource
    {
        public ConcurrentQueue<MailConnection> Asked { get; } = new();
        public ConcurrentQueue<MailAccessToken> Refused { get; } = new();
        public ConcurrentQueue<(
            MailConnection,
            MailCapability
        )> Questions { get; } = new();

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
                    "host"
                )
            );

        public Task<bool?> AllowsLargeMessagesAsync(
            MailConnection connection,
            CancellationToken cancellationToken
        )
        {
            Asked.Enqueue(connection);
            return Task.FromResult<bool?>(true);
        }

        public Task<bool?> AllowsAsync(
            MailConnection connection,
            MailCapability capability,
            CancellationToken cancellationToken
        )
        {
            Questions.Enqueue((connection, capability));
            return Task.FromResult<bool?>(true);
        }

        public void Invalidate(MailAccessToken token) => Refused.Enqueue(token);
    }

    private sealed class AppCredentials : IGraphConnectionCredentials
    {
        public Task<GraphApplicationCredential?> OpenAsync(
            MailConnection connection,
            CancellationToken cancellationToken
        ) =>
            Task.FromResult<GraphApplicationCredential?>(
                GraphApplicationCredential.FromSecret(
                    "contoso.onmicrosoft.com",
                    GraphApplicationTokenTests.ClientId,
                    GraphApplicationTokenTests.Secret
                )
            );
    }

    private sealed class Secrets : IOidcClientSecretSource
    {
        public Task<string> GetAsync(
            string providerId,
            CancellationToken cancellationToken
        ) => Task.FromResult("client-secret");
    }

    // A store of a host with a fault.
    private sealed class WrongStore(MemoryMailboxGrants inner)
        : IMailboxGrantStore
    {
        public MailboxGrant? Answer { get; set; }
        public Exception? Failure { get; set; }
        public bool Never { get; set; }
        public Action? OnRead { get; set; }

        public async Task<MailboxGrant?> FindAsync(
            string connectionId,
            short? databaseIndex,
            CancellationToken cancellationToken
        )
        {
            OnRead?.Invoke();
            if (Never)
            {
                // It ignores the deadline.
                await Task.Delay(
                    Timeout.InfiniteTimeSpan,
                    CancellationToken.None
                );
            }
            return Failure is not null
                ? throw Failure
                : Answer
                    ?? await inner.FindAsync(
                        connectionId,
                        databaseIndex,
                        cancellationToken
                    );
        }

        public Task<bool> TryRenewAsync(
            MailboxGrant grant,
            string protectedPayload,
            DateTimeOffset renewedAt,
            CancellationToken cancellationToken
        ) =>
            inner.TryRenewAsync(
                grant,
                protectedPayload,
                renewedAt,
                cancellationToken
            );

        public Task<bool> TryEndAsync(
            MailboxGrant grant,
            DateTimeOffset endedAt,
            CancellationToken cancellationToken
        ) => inner.TryEndAsync(grant, endedAt, cancellationToken);
    }

    // Both token endpoints, under the pinning of the real clients.
    private sealed class ProviderNetwork : HttpMessageHandler
    {
        private int _issued;

        public ConcurrentQueue<(
            Uri Uri,
            Dictionary<string, string> Form
        )> Seen { get; } = new();
        public string? Refusal { get; set; }
        public Action? OnRequest { get; set; }

        protected override async Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken
        )
        {
            string body = await request.Content!.ReadAsStringAsync(
                cancellationToken
            );
            Seen.Enqueue(
                (
                    request.RequestUri!,
                    body.Split('&')
                        .Select(pair => pair.Split('=', 2))
                        .ToDictionary(
                            pair => pair[0],
                            pair => WebUtility.UrlDecode(pair[1])
                        )
                )
            );
            OnRequest?.Invoke();
            Dictionary<string, object> answer = Refusal is { } code
                ? new() { ["error"] = code }
                : new()
                {
                    ["token_type"] = "Bearer",
                    ["expires_in"] = 3600,
                    ["access_token"] =
                        "consent-" + Interlocked.Increment(ref _issued),
                };
            return new HttpResponseMessage(
                Refusal is null ? HttpStatusCode.OK : HttpStatusCode.BadRequest
            )
            {
                Content = new StringContent(JsonSerializer.Serialize(answer)),
            };
        }
    }

    private sealed class Fixture : IAsyncDisposable
    {
        private const string GoogleClient = "google-client";
        private const string MicrosoftClient =
            "6f1a7c1e-93f5-4a0b-8b0f-7a1c2d3e4f50";
        private readonly DataProtectionSecretProtector _protector = new(
            new EphemeralDataProtectionProvider()
        );
        private TokenServer _appTokens = null!;

        public GraphServer GraphServer { get; private set; } = null!;
        public GoogleServer GoogleServer { get; private set; } = null!;
        public ProviderNetwork Provider { get; } = new();
        public MemoryMailboxGrants Store { get; } = new();
        public Mailboxes Mailboxes { get; } = new();
        public ManualClock Clock { get; } = new();

        private Fixture()
        {
            Grant(Graph);
            Grant(Gmail);
        }

        public static async Task<Fixture> StartAsync() =>
            new()
            {
                GraphServer = await GraphServer.StartAsync(),
                GoogleServer = await GoogleServer.StartAsync(),
                _appTokens = await TokenServer.StartAsync(),
            };

        // Stores a new consent and returns it.
        public MailboxGrant Grant(
            string id,
            string? provider = null,
            bool large = true,
            short? databaseIndex = null,
            MailCapability capabilities = MailCapability.Send,
            string? sharedMailbox = null
        )
        {
            provider ??= id == Graph ? "microsoft-mail" : "google-mail";
            bool google = provider == "google-mail";
            var grant = new MailboxGrant(
                id,
                databaseIndex,
                Math.Max(
                    Clock.Now.UtcTicks,
                    (Store.Get(id, databaseIndex)?.Version ?? 0) + 1
                ),
                provider,
                new string('a', 64),
                capabilities,
                large,
                Clock.Now,
                null,
                MailboxGrantSeal.Protect(
                    _protector,
                    MailboxGrantSeal.Grant(id, databaseIndex),
                    new(
                        new(
                            provider,
                            google
                                ? "https://accounts.google.com"
                                : "https://login.microsoftonline.com/0b3f0f5c-2f8e-4a57-9d5e-3c1b7a9d2e11/v2.0",
                            google
                                ? "account"
                                : Mailboxes.Connections[id].MailboxId
                        ),
                        google ? GoogleClient : MicrosoftClient,
                        MailboxScopes.For(
                            google
                                ? OidcProviderProfile.Google
                                : OidcProviderProfile.Microsoft,
                            capabilities,
                            large,
                            sharedMailbox is not null
                        ),
                        "refresh-" + id,
                        sharedMailbox
                    )
                )
            );
            Store.Save(grant);
            return grant;
        }

        public void AddAppOnly(IServiceCollection services) =>
            services.AddTasselliGraphConnectionTokens<AppCredentials>(options =>
            {
                options.Authority = _appTokens.Authority;
                options.AllowUnencryptedLoopback = true;
                options.TimeoutMilliseconds = 60000;
            });

        public ServiceCollection Services(
            Action<IServiceCollection>? before = null,
            Action<IServiceCollection>? after = null,
            Action<MailboxTokenOptions>? configure = null,
            IMailboxGrantStore? store = null
        )
        {
            var origin = new Uri("https://app.example.test");
            var services = new ServiceCollection();
            services.AddSingleton<TimeProvider>(Clock);
            services.AddSingleton<IMailConnectionAuthority>(Mailboxes);
            services.AddScoped<IMailboxGrantStore>(_ => store ?? Store);
            services.AddSingleton<ISecretProtector>(_protector);
            services.AddScoped<IOidcClientSecretSource, Secrets>();
            services.AddSingleton(_ => new FixedRevocationTransport(_ =>
                Provider
            ));
            services.AddTasselliMailboxProviders(
                new(
                    "microsoft-mail",
                    OidcProviderProfile.Microsoft,
                    MicrosoftClient,
                    origin,
                    "organizations"
                ),
                new(
                    "google-mail",
                    OidcProviderProfile.Google,
                    GoogleClient,
                    origin
                )
            );
            services.AddTasselliGraphMail(options =>
            {
                options.ServiceRoot = GraphServer.Root;
                options.AllowUnencryptedLoopback = true;
            });
            services.AddTasselliConnectedGmail(options =>
            {
                options.ServiceRoot = GoogleServer.Root;
                options.AllowUnencryptedLoopback = true;
            });
            before?.Invoke(services);
            services.AddTasselliMailboxTokens(options =>
            {
                // Wide, so a loaded machine never times out a request in a
                // test that is not about timeouts.
                options.TimeoutMilliseconds = 60000;
                configure?.Invoke(options);
            });
            after?.Invoke(services);
            return services;
        }

        public ServiceProvider Build(
            Action<IServiceCollection>? before = null,
            Action<IServiceCollection>? after = null,
            Action<MailboxTokenOptions>? configure = null,
            IMailboxGrantStore? store = null
        ) =>
            Services(before, after, configure, store)
                .BuildServiceProvider(
                    new ServiceProviderOptions
                    {
                        ValidateScopes = true,
                        ValidateOnBuild = true,
                    }
                );

        public async ValueTask DisposeAsync()
        {
            Provider.Dispose();
            await GraphServer.DisposeAsync();
            await GoogleServer.DisposeAsync();
            await _appTokens.DisposeAsync();
        }
    }
}
