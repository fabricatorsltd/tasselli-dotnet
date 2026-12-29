using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Calendars;
using Tasselli.Application.Security.Erasure;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.Secrets;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication.EntityFrameworkCore;
using Tasselli.Authentication.OpenIdConnect;
using Tasselli.Calendars;
using Tasselli.Calendars.Google;
using Tasselli.Calendars.MicrosoftGraph;
using Tasselli.Calendars.Tests;
using Tasselli.Infrastructure.Calendars;
using Tasselli.Infrastructure.Consents;
using Tasselli.Security.DataProtection;

namespace Tasselli.Integrations.Tests;

// The whole way of calendars connected by consent, in an application that has
// no mail at all.
public sealed class CalendarConsentProductTests
{
    private const string Google = "google-calendar";
    private const string Microsoft = "microsoft-calendar";
    private const string First = "Bearer access-of-refresh-of-code-1";
    private const string Second = "Bearer access-of-refresh-of-code-2";

    [Theory]
    [InlineData(Google)]
    [InlineData(Microsoft)]
    public async Task Connected_calendars_are_read_with_their_consent(
        string provider
    )
    {
        await using Product host = await Product.StartAsync(provider);
        // Before the consent the authority knows no connection.
        await host.FailsAsync(CalendarFailure.AccessDenied);
        Assert.Equal("connected", await host.ConnectAsync());
        Assert.Equal(1, await host.ReadAsync());
        Assert.Equal("meeting", await host.ReadEventAsync("calendar"));
        await Assert.ThrowsAsync<CalendarException>(() =>
            host.ReadEventAsync("not-chosen")
        );
        Assert.Equal([First, First], host.Calendars.Tokens);
        Assert.Single(host.Provider.Renewed);

        // An hour later the stored token still works, also the replaced one
        // of Microsoft.
        host.Clock.Advance(TimeSpan.FromHours(1));
        await host.ReadAsync();
        Assert.Equal(
            [
                "refresh-of-code-1",
                "refresh-of-code-1" + (provider == Google ? "" : "+"),
            ],
            host.Provider.Renewed
        );
        host.AssertNothingLogged();
    }

    [Fact]
    public async Task A_refused_token_is_renewed_once()
    {
        await using Product host = await Product.StartAsync(Google);
        Assert.Equal("connected", await host.ConnectAsync());
        await host.ReadAsync();
        host.Calendars.Refuse = 1;
        Assert.Equal(1, await host.ReadAsync());
        Assert.Equal(2, host.Provider.Renewed.Count);

        host.Calendars.Refuse = 2;
        await host.FailsAsync(CalendarFailure.AuthenticationRequired);
        Assert.Equal(3, host.Provider.Renewed.Count);
    }

    [Theory]
    [InlineData(Google)]
    [InlineData(Microsoft)]
    public async Task An_ended_consent_asks_the_person_again(string provider)
    {
        await using Product host = await Product.StartAsync(provider);
        Assert.Equal("connected", await host.ConnectAsync());
        await host.ReadAsync();
        host.Provider.EndConsents();
        host.Clock.Advance(TimeSpan.FromHours(1));
        await host.FailsAsync(CalendarFailure.AuthenticationRequired);
        Assert.NotNull((await host.GrantAsync())!.EndedUtcTicks);
        int renewed = host.Provider.Renewed.Count;
        await host.FailsAsync(CalendarFailure.AuthenticationRequired);
        Assert.Equal(renewed, host.Provider.Renewed.Count);

        Assert.Equal("connected", await host.ConnectAsync());
        await host.ReadAsync();
        Assert.Equal(Second, host.Calendars.Tokens.Last());
        host.AssertNothingLogged();
    }

    // The cached token of the first consent has not expired.
    [Fact]
    public async Task A_new_consent_never_reads_with_the_token_before()
    {
        await using Product host = await Product.StartAsync(Google);
        Assert.Equal("connected", await host.ConnectAsync());
        await host.ReadAsync();
        Assert.Equal("connected", await host.ConnectAsync());
        await host.ReadAsync();
        Assert.Equal([First, Second], host.Calendars.Tokens);

        string account = host.Provider.Account;
        host.Provider.Account = "another-account";
        Assert.Equal("other-account", await host.ConnectAsync());
        await host.ReadAsync();
        Assert.Equal(Second, host.Calendars.Tokens.Last());

        // Nor after a disconnect, which lets another account connect.
        await host.DisconnectAsync();
        await host.FailsAsync(CalendarFailure.AccessDenied);
        host.Clock.Advance(ConsentRevocations.Wait);
        await host.PassAsync();
        Assert.Equal("connected", await host.ConnectAsync());
        await host.ReadAsync();
        Assert.Equal(
            "Bearer access-of-refresh-of-code-4",
            host.Calendars.Tokens.Last()
        );
        Assert.NotEqual(account, (await host.CalendarAsync()).AccountId);
    }

    [Theory]
    [InlineData(Google)]
    [InlineData(Microsoft)]
    public async Task A_disconnect_removes_the_token(string provider)
    {
        await using Product host = await Product.StartAsync(provider);
        Assert.Equal("connected", await host.ConnectAsync());
        await host.DisconnectAsync();
        Assert.Null(await host.GrantAsync());
        host.Clock.Advance(ConsentRevocations.Wait);
        await host.PassAsync();
        // Microsoft has no call for it.
        Assert.Equal(
            provider == Google ? ["refresh-of-code-1"] : [],
            host.Provider.Revoked
        );
        await using CalendarDb db = await host.OpenAsync();
        CalendarRevocationRecord row = await db.Set<CalendarRevocationRecord>()
            .SingleAsync();
        Assert.NotNull(row.FinishedUtcTicks);
        Assert.Null(row.ProtectedPayload);
    }

    [Fact]
    public async Task An_erasure_takes_the_consent_and_its_token()
    {
        await using Product host = await Product.StartAsync(Google);
        Assert.Equal("connected", await host.ConnectAsync());
        await host.ReadAsync();
        await host.EraseAsync();
        host.Clock.Advance(ConsentRevocations.Wait);
        await host.PassAsync();
        CalendarGrantRecord grant = (await host.GrantAsync())!;
        Assert.NotNull(grant.EndedUtcTicks);
        Assert.Null(grant.ProtectedPayload);
        Assert.Equal(["refresh-of-code-1"], host.Provider.Revoked);
        // The access token of before lives on for its hour at most.
        host.Clock.Advance(TimeSpan.FromHours(1));
        await host.FailsAsync(CalendarFailure.AuthenticationRequired);
        host.AssertNothingLogged();
    }

    // From the consent to the event, through the stored calendar.
    [Theory]
    [InlineData(Google)]
    [InlineData(Microsoft)]
    public async Task A_consent_to_publish_writes_to_its_own_calendar(
        string provider
    )
    {
        using PublishingServer server =
            provider == Google
                ? new GooglePublishingServer()
                : new GraphPublishingServer();
        await using Product host = await Product.StartAsync(
            provider,
            CalendarCapability.Publish,
            server
        );
        Assert.Equal("connected", await host.ConnectAsync());
        var item = new PublishedEvent(
            "Private-key",
            "Private title",
            CalendarTime.On(new(2027, 3, 2)),
            CalendarTime.On(new(2027, 3, 3))
        );

        string id = await host.PublishAsync(
            (publisher, connection) =>
                publisher.CreateCalendarAsync(
                    connection,
                    null,
                    "Private shifts"
                )
        );
        for (int time = 0; time < 2; time++)
        {
            await host.PublishAsync(
                async (publisher, connection) =>
                {
                    await publisher.PutAsync(connection, null, item);
                    return true;
                }
            );
            // An hour later with another token.
            host.Clock.Advance(TimeSpan.FromHours(1));
        }
        Assert.Single(server.Only.Shown);
        Assert.Equal(2, host.Provider.Renewed.Count);
        Assert.Equal(id, Assert.Single(server.Calendars).Key);

        // The calendar outlives a disconnect, and is of no use without one.
        await host.DisconnectAsync();
        host.Clock.Advance(ConsentRevocations.Wait);
        await host.PassAsync();
        // The revocation of Google ends what was agreed until now.
        host.Clock.Advance(TimeSpan.FromSeconds(1));
        Assert.Equal("connected", await host.ConnectAsync());
        Assert.Equal(
            id,
            await host.PublishAsync(
                (publisher, connection) =>
                    publisher.CreateCalendarAsync(connection, null, "Another")
            )
        );
        await host.PublishAsync(
            async (publisher, connection) =>
            {
                await publisher.DeleteCalendarAsync(connection, null);
                return true;
            }
        );
        Assert.Empty(server.Calendars);
        CalendarException error = await Assert.ThrowsAsync<CalendarException>(
            () =>
                host.PublishAsync(
                    async (publisher, connection) =>
                    {
                        await publisher.PutAsync(connection, null, item);
                        return true;
                    }
                )
        );
        Assert.Equal(CalendarFailure.CalendarNotFound, error.Failure);
        host.AssertNothingLogged();
    }

    // A worker has no web server and no signed-in person: it shares the
    // database and the keys, and has no completion.
    [Fact]
    public async Task A_process_without_a_web_server_reads_and_renews()
    {
        await using Product host = await Product.StartAsync(Microsoft);
        Assert.Equal("connected", await host.ConnectAsync());
        await host.ReadAsync();
        using IHost worker = host.Worker();
        await worker.StartAsync();
        Assert.Equal(1, await Product.ReadAsync(worker.Services));
        await worker.StopAsync();
        Assert.Equal(
            ["refresh-of-code-1", "refresh-of-code-1+"],
            host.Provider.Renewed
        );
    }

    [Fact]
    public async Task An_application_with_calendars_only_has_nothing_of_mail()
    {
        await using Product host = await Product.StartAsync(Google);
        Assert.DoesNotContain(host.Registered, service =>
            service.ServiceType.Namespace == "Tasselli.Application.Mailing"
            || service.ServiceType.Namespace == "Tasselli.Mailing"
            || service.ServiceType.Namespace
                == "Tasselli.Infrastructure.Mailing"
        );
        await using CalendarDb db = await host.OpenAsync();
        Assert.DoesNotContain(db.Model.GetEntityTypes(), type =>
            type.GetTableName()!.Contains("mail")
        );
    }

    private sealed class Calendar
    {
        public string Id { get; set; } = "";
        public Guid OwnerId { get; set; }
        public long Revision { get; set; }
        public bool Enabled { get; set; }
        public CalendarProvider Provider { get; set; }
        public string? AccountId { get; set; }
    }

    private sealed class CalendarDb(DbContextOptions<CalendarDb> options)
        : DbContext(options)
    {
        public DbSet<Calendar> Calendars => Set<Calendar>();

        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            modelBuilder
                .Entity<Calendar>()
                .Property(row => row.Revision)
                .IsConcurrencyToken();
            modelBuilder.ApplyConfiguration(new OneTimeIntentConfiguration());
            modelBuilder.ApplyTasselliCalendarGrants();
        }
    }

    private sealed class ConnectCalendar(
        IDbContextFactory<CalendarDb> databases,
        ICalendarGrantWriter grants
    ) : ICalendarConsentCompletion
    {
        public async Task CompleteAsync(
            CalendarConsent consent,
            CancellationToken cancellationToken
        )
        {
            await using CalendarDb db = await databases.CreateDbContextAsync(
                cancellationToken
            );
            Calendar calendar = await db.Calendars.SingleAsync(
                row =>
                    row.Id == consent.ConnectionId
                    && row.OwnerId == consent.Subject.UserId
                    && row.Revision == consent.Revision,
                cancellationToken
            );
            calendar.Provider = consent.Provider;
            calendar.AccountId = consent.Account.Subject;
            calendar.Enabled = true;
            calendar.Revision++;
            await grants.SaveAsync(consent, db, cancellationToken);
            await db.SaveChangesAsync(cancellationToken);
        }
    }

    private sealed class CalendarAuthority(
        IDbContextFactory<CalendarDb> databases,
        CalendarCapability capabilities
    ) : ICalendarConnectionAuthority
    {
        public async Task<CalendarConnection?> ResolveAsync(
            string connectionId,
            short? databaseIndex,
            CalendarCapability capability,
            CancellationToken cancellationToken
        )
        {
            await using CalendarDb db = await databases.CreateDbContextAsync(
                cancellationToken
            );
            return
                await db.Calendars.SingleOrDefaultAsync(
                    row => row.Id == connectionId && row.Enabled,
                    cancellationToken
                )
                    is { } calendar
                ? new(
                    calendar.Id,
                    calendar.Revision,
                    calendar.Provider,
                    capabilities
                )
                {
                    AccountId = calendar.AccountId,
                    ReadableCalendars = ["calendar"],
                }
                : null;
        }
    }

    // The calendars of either provider: one calendar.
    private sealed class CalendarSide : HttpMessageHandler
    {
        private int _refuse;

        public ConcurrentQueue<string> Tokens { get; } = [];

        // How many of the next calls get a 401.
        public int Refuse
        {
            set => _refuse = value;
        }

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken
        )
        {
            Tokens.Enqueue(request.Headers.Authorization!.ToString());
            return Task.FromResult(
                Interlocked.Decrement(ref _refuse) >= 0
                    ? new HttpResponseMessage(HttpStatusCode.Unauthorized)
                    : new(HttpStatusCode.OK)
                    {
                        Content =
                            request.RequestUri!.AbsolutePath.Contains(
                                "/calendars/calendar/"
                            )
                                ? Events(request.RequestUri)
                            : request.RequestUri.Host.Contains("google")
                                ? JsonContent.Create(
                                    new
                                    {
                                        kind = "calendar#calendarList",
                                        items = new[]
                                        {
                                            new
                                            {
                                                id = "calendar",
                                                summary = "Private",
                                                accessRole = "owner",
                                            },
                                        },
                                    }
                                )
                            : JsonContent.Create(
                                new
                                {
                                    value = new[]
                                    {
                                        new
                                        {
                                            id = "calendar",
                                            name = "Private",
                                        },
                                    },
                                }
                            ),
                    }
            );
        }

        private static JsonContent Events(Uri address)
        {
            const string start = "2027-03-02T09:00:00";
            const string end = "2027-03-02T10:00:00";
            return address.Host.Contains("google")
                ? JsonContent.Create(
                    new
                    {
                        kind = "calendar#events",
                        items = new[]
                        {
                            new
                            {
                                id = "meeting",
                                etag = "1",
                                start = new { dateTime = start + "Z" },
                                end = new { dateTime = end + "Z" },
                            },
                        },
                    }
                )
                : JsonContent.Create(
                    new
                    {
                        value = new[]
                        {
                            new
                            {
                                id = "meeting",
                                changeKey = "1",
                                isAllDay = false,
                                start = new
                                {
                                    dateTime = start,
                                    timeZone = "UTC",
                                },
                                end = new { dateTime = end, timeZone = "UTC" },
                            },
                        },
                    }
                );
        }
    }

    private sealed class Product : IAsyncDisposable
    {
        private const string Id = "calendar-connection-1";
        private static readonly Uri Origin = new("https://app.example.test");

        private readonly string _path = Path.Combine(
            Path.GetTempPath(),
            "tasselli-calendar-" + Guid.NewGuid().ToString("N") + ".db"
        );
        private readonly EphemeralDataProtectionProvider _keys = new();
        private readonly PlayedLog _log = new();
        private readonly CalendarCapability _capabilities;
        private readonly CalendarHttp _http;
        private WebApplication _app = null!;

        public TestClock Clock { get; } = new();
        public ProviderSide Provider { get; }
        public CalendarSide Calendars { get; } = new();
        public ServiceDescriptor[] Registered { get; private set; } = [];

        private Product(
            CalendarCapability capabilities,
            HttpMessageHandler? server
        )
        {
            Provider = new(Clock);
            _capabilities = capabilities;
            _http = new(server ?? Calendars, Clock);
        }

        public static async Task<Product> StartAsync(
            string provider,
            CalendarCapability capabilities =
                CalendarCapability.Read | CalendarCapability.ListCalendars,
            HttpMessageHandler? server = null
        )
        {
            var host = new Product(capabilities, server);
            await host.Provider.StartAsync();
            host._app = host.Build(provider);
            await using (CalendarDb db = await host.OpenAsync())
            {
                await db.Database.EnsureCreatedAsync();
                db.Add(
                    new Calendar
                    {
                        Id = Id,
                        OwnerId = SignedIn.Person.UserId,
                        Revision = 1,
                    }
                );
                await db.SaveChangesAsync();
            }
            await host._app.StartAsync();
            return host;
        }

        public Task<CalendarDb> OpenAsync() =>
            _app
                .Services.GetRequiredService<IDbContextFactory<CalendarDb>>()
                .CreateDbContextAsync();

        public async Task<string> ConnectAsync()
        {
            using HttpClient client = _app.GetTestClient();
            client.BaseAddress = Origin;
            client.DefaultRequestHeaders.Add(
                "Origin",
                Origin.GetLeftPart(UriPartial.Authority)
            );
            Dictionary<string, string> cookies = [];
            using HttpResponseMessage begun = await SendAsync(
                HttpMethod.Post,
                "/calendars/connect"
            );
            using HttpResponseMessage back = await SendAsync(
                HttpMethod.Get,
                Provider.Agree(await WordAsync(begun, "authorizationUrl"))
            );
            Assert.Equal(
                "/settings/calendars?calendar=finish",
                back.Headers.Location?.OriginalString
            );
            using HttpResponseMessage finished = await SendAsync(
                HttpMethod.Post,
                "/calendars/finish"
            );
            return await WordAsync(finished, "calendar");

            async Task<HttpResponseMessage> SendAsync(
                HttpMethod method,
                string address
            )
            {
                using var request = new HttpRequestMessage(method, address);
                if (method == HttpMethod.Post)
                {
                    request.Content = JsonContent.Create(new { });
                }
                if (cookies.Count > 0)
                {
                    request.Headers.Add(
                        "Cookie",
                        string.Join(
                            "; ",
                            cookies.Select(item => item.Key + "=" + item.Value)
                        )
                    );
                }
                HttpResponseMessage response = await client.SendAsync(request);
                if (
                    response.Headers.TryGetValues(
                        "Set-Cookie",
                        out IEnumerable<string>? values
                    )
                )
                {
                    foreach (string value in values)
                    {
                        string[] pair = value.Split(';')[0].Split('=', 2);
                        cookies[pair[0]] = pair[1];
                    }
                }
                return response;
            }

            static async Task<string> WordAsync(
                HttpResponseMessage response,
                string name
            )
            {
                string body = await response.Content.ReadAsStringAsync();
                Assert.True(response.StatusCode == HttpStatusCode.OK, body);
                using var answer = JsonDocument.Parse(body);
                return answer.RootElement.GetProperty(name).GetString()!;
            }
        }

        public async Task DisconnectAsync()
        {
            await using CalendarDb db = await OpenAsync();
            Calendar calendar = await db.Calendars.SingleAsync();
            calendar.Enabled = false;
            calendar.Revision++;
            await _app
                .Services.GetRequiredService<ICalendarGrantWriter>()
                .DisconnectAsync(Id, db);
            await db.SaveChangesAsync();
        }

        public Task<int> ReadAsync() => ReadAsync(_app.Services);

        // How many calendars there are.
        public static async Task<int> ReadAsync(IServiceProvider services)
        {
            await using AsyncServiceScope scope = services.CreateAsyncScope();
            return (
                await scope
                    .ServiceProvider.GetRequiredService<ICalendarReader>()
                    .ListCalendarsAsync(Id, null)
            ).Length;
        }

        public async Task<T> PublishAsync<T>(
            Func<ICalendarPublisher, string, Task<T>> call
        )
        {
            await using AsyncServiceScope scope =
                _app.Services.CreateAsyncScope();
            return await call(
                scope.ServiceProvider.GetRequiredService<ICalendarPublisher>(),
                Id
            );
        }

        public async Task<string> ReadEventAsync(string calendar)
        {
            await using AsyncServiceScope scope =
                _app.Services.CreateAsyncScope();
            DateTimeOffset from = new(2027, 3, 1, 0, 0, 0, TimeSpan.Zero);
            CalendarWindow window = await scope
                .ServiceProvider.GetRequiredService<ICalendarReader>()
                .ReadAsync(new(Id, null, calendar, from, from.AddDays(7)));
            Assert.True(window.IsComplete);
            return Assert.Single(window.Events).Id;
        }

        public async Task FailsAsync(CalendarFailure expected)
        {
            CalendarException error =
                await Assert.ThrowsAsync<CalendarException>(ReadAsync);
            Assert.Equal(expected, error.Failure);
        }

        public async Task EraseAsync()
        {
            foreach (
                ISubjectErasureParticipant participant in _app.Services.GetServices<ISubjectErasureParticipant>()
            )
            {
                await participant.EraseAsync(
                    new(new(SignedIn.Person, "operator"), Clock.Now),
                    default
                );
            }
        }

        public Task PassAsync() =>
            _app
                .Services.GetRequiredService<
                    ConsentPass<CalendarGrantRecord, CalendarRevocationRecord>
                >()
                .RunAsync(
                    _app.Services.GetRequiredService<
                        ConsentDatabases<
                            CalendarGrantRecord,
                            CalendarRevocationRecord
                        >
                    >().Single,
                    default
                );

        public async Task<CalendarGrantRecord?> GrantAsync()
        {
            string key = ConsentKeys.OfConnection(Id);
            await using CalendarDb db = await OpenAsync();
            return await db.Set<CalendarGrantRecord>()
                .SingleOrDefaultAsync(row => row.KeyHash == key);
        }

        public async Task<Calendar> CalendarAsync()
        {
            await using CalendarDb db = await OpenAsync();
            return await db.Calendars.SingleAsync();
        }

        public void AssertNothingLogged() => Assert.All(_log.Warnings, line =>
            {
                Assert.DoesNotContain(Id, line);
                Assert.DoesNotContain("refresh-of", line);
                Assert.DoesNotContain("Private", line);
                Assert.DoesNotContain(Provider.Account, line);
                Assert.DoesNotContain(Provider.Address, line);
            });

        public IHost Worker()
        {
            HostApplicationBuilder builder = Host.CreateEmptyApplicationBuilder(
                new()
            );
            AddShared(builder.Services, builder.Configuration);
            return builder.Build();
        }

        public async ValueTask DisposeAsync()
        {
            await _app.DisposeAsync();
            await Provider.StopAsync();
            _http.Dispose();
            Calendars.Dispose();
            File.Delete(_path);
        }

        // What reads and renews, in either process.
        private void AddShared(
            IServiceCollection services,
            ConfigurationManager configuration
        )
        {
            configuration["Oidc:ClientSecrets:" + Microsoft] = "secret";
            configuration["Oidc:ClientSecrets:" + Google] = "secret";
            services.AddLogging(logging =>
                logging
                    .ClearProviders()
                    .AddProvider(_log)
                    .AddFilter("Microsoft", LogLevel.Warning)
            );
            services.AddSingleton<TimeProvider>(Clock);
            services.AddDbContextFactory<CalendarDb>(options =>
                options.UseSqlite(
                    "Data Source=" + _path + ";Pooling=False;Default Timeout=30"
                )
            );
            services.AddSingleton<IDataProtectionProvider>(_keys);
            services.AddSingleton<
                ISecretProtector,
                DataProtectionSecretProtector
            >();
            services.AddSingleton<ICalendarConnectionAuthority>(
                provider => new CalendarAuthority(
                    provider.GetRequiredService<
                        IDbContextFactory<CalendarDb>
                    >(),
                    _capabilities
                )
            );
            services.AddTasselliCalendarProviders(
                new OidcProvider(
                    Microsoft,
                    OidcProviderProfile.Microsoft,
                    ProviderSide.MicrosoftClient,
                    Origin,
                    "organizations"
                ),
                new OidcProvider(
                    Google,
                    OidcProviderProfile.Google,
                    ProviderSide.GoogleClient,
                    Origin
                )
            );
            services.AddTasselliOidcClientSecrets(
                configuration.GetSection("Oidc")
            );
            services.AddTasselliCalendarTokens();
            services.AddTasselliCalendarGrants<CalendarDb>();
            services.AddTasselliGraphCalendars();
            services.AddTasselliGoogleCalendars();
            services.AddTasselliCalendarPublishing();

            services.AddSingleton(_ => new FixedRevocationTransport(_ =>
                Provider
            ));
            services.AddSingleton(_ => _http);
            // The tests run its pass themselves.
            foreach (
                ServiceDescriptor worker in services
                    .Where(service =>
                        service.ImplementationType
                        == typeof(CalendarGrantWorker)
                    )
                    .ToArray()
            )
            {
                services.Remove(worker);
            }
        }

        private WebApplication Build(string provider)
        {
            WebApplicationBuilder builder = WebApplication.CreateBuilder();
            builder.WebHost.UseTestServer();
            IServiceCollection services = builder.Services;
            AddShared(services, builder.Configuration);
            services.AddSingleton<IStrongAuthenticationAuthority, SignedIn>();
            services.AddTasselliOneTimeIntentStore<CalendarDb>();
            services.AddTasselliCalendarConsent<ConnectCalendar>();
            Registered = [.. services];
            // After the registration, which sets a client of its own.
            foreach (string id in new[] { Microsoft, Google })
            {
                services.Configure<OpenIdConnectOptions>(
                    "tasselli.oidc." + id,
                    options => options.Backchannel = new(Provider, false)
                );
            }

            WebApplication app = builder.Build();
            app.UseAuthentication();
            app.MapPost(
                "/calendars/connect",
                async (HttpContext http, CalendarConsentFlow flow) =>
                {
                    Calendar calendar = await CalendarAsync();
                    await flow.BeginAsync(
                        http,
                        new CalendarConsentRequest(
                            provider,
                            calendar.Id,
                            null,
                            calendar.Revision,
                            _capabilities,
                            "/settings/calendars"
                        )
                    );
                }
            );
            app.MapPost(
                "/calendars/finish",
                (
                    HttpContext http,
                    CalendarConsentFlow flow,
                    CancellationToken ct
                ) => flow.FinishAsync(http, ct)
            );
            return app;
        }
    }
}
