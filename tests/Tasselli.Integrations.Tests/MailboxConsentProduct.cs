using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Tasselli.Application.Mailing;
using Tasselli.Application.Recovery;
using Tasselli.Application.Security.Erasure;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.Secrets;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication.EntityFrameworkCore;
using Tasselli.Authentication.OpenIdConnect;
using Tasselli.Infrastructure.Mailing;
using Tasselli.Mailing;
using Tasselli.Mailing.Google;
using Tasselli.Mailing.MicrosoftGraph;
using Tasselli.Security.DataProtection;
using Tasselli.Templating.Scriban;

namespace Tasselli.Integrations.Tests;

internal sealed class Mailbox
{
    public string Id { get; set; } = "";
    public Guid OwnerId { get; set; }
    public string ProviderId { get; set; } = "";
    public long Revision { get; set; }
    public bool Enabled { get; set; }
    public MailProvider Provider { get; set; }
    public string? MailboxId { get; set; }
    public string? Address { get; set; }

    public void Connected(MailProvider provider, string id, string address)
    {
        Provider = provider;
        MailboxId = id;
        Address = address;
        Enabled = true;
        Revision++;
    }

    public void Disable()
    {
        Enabled = false;
        Revision++;
    }
}

internal sealed class AppDb(DbContextOptions<AppDb> options)
    : DbContext(options)
{
    public DbSet<Mailbox> Mailboxes => Set<Mailbox>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.Entity<Mailbox>(mailbox =>
        {
            mailbox.ToTable("host_mailboxes");
            mailbox.Property(row => row.Revision).IsConcurrencyToken();
        });
        modelBuilder.ApplyConfiguration(new OneTimeIntentConfiguration());
        modelBuilder.ApplyConfiguration(new MailTemplateConfiguration());
        modelBuilder.ApplyConfiguration(new MailOutboxConfiguration());
        modelBuilder.ApplyConfiguration(new MailOutboxMarkerConfiguration());
        modelBuilder.ApplyConfiguration(new MailDeliveryLogConfiguration());
        modelBuilder.ApplyConfiguration(new MailPreviewConfiguration());
        modelBuilder.ApplyTasselliMailboxGrants();
    }
}

internal sealed class Mailboxes(
    IDbContextFactory<AppDb> databases,
    IStrongAuthenticationAuthority people
)
{
    public async Task<Mailbox> RequireOwnAsync(string id, CancellationToken ct)
    {
        AuthenticationActor actor = await people.GetActorAsync(ct);
        await using AppDb db = await databases.CreateDbContextAsync(ct);
        return await db.Mailboxes.SingleAsync(
            m => m.Id == id && m.OwnerId == actor.Subject!.UserId,
            ct
        );
    }
}

internal sealed class ConnectMailbox(
    IDbContextFactory<AppDb> databases,
    IMailboxGrantWriter grants,
    CompletionFailure failure
) : IMailboxConsentCompletion
{
    public async Task CompleteAsync(
        MailboxConsent consent,
        CancellationToken ct
    )
    {
        await using AppDb db = await databases.CreateDbContextAsync(ct);
        Mailbox mailbox = await db.Mailboxes.SingleAsync(
            m =>
                m.Id == consent.ConnectionId
                && m.OwnerId == consent.Subject.UserId
                && m.Revision == consent.ConnectionRevision,
            ct
        );
        mailbox.Connected(consent.Provider, consent.MailboxId, consent.Address);
        await grants.SaveAsync(consent, db, ct);
        failure.Throw?.Invoke();
        await db.SaveChangesAsync(ct);
    }
}

// What a test adds to the completion, between the two saves.
internal sealed class CompletionFailure
{
    public Action? Throw { get; set; }
}

internal sealed class MailboxAuthority(IDbContextFactory<AppDb> databases)
    : IMailConnectionAuthority
{
    public async Task<MailConnection?> ResolveAsync(
        string connectionId,
        short? databaseIndex,
        MailCapability capability,
        CancellationToken cancellationToken
    )
    {
        await using AppDb db = await databases.CreateDbContextAsync(
            cancellationToken
        );
        return
            await db.Mailboxes.SingleOrDefaultAsync(
                m => m.Id == connectionId && m.Enabled,
                cancellationToken
            )
                is { } mailbox
            ? new(
                mailbox.Id,
                mailbox.Revision,
                mailbox.Provider,
                MailboxOwnership.User,
                MailAuthentication.DelegatedOAuth,
                mailbox.MailboxId!,
                MailCapability.Send,
                [mailbox.Address!]
            )
            : null;
    }

    public async Task EnsureCurrentAsync(
        MailConnection connection,
        MailCapability capability,
        CancellationToken cancellationToken
    )
    {
        if (
            (
                await ResolveAsync(
                    connection.Id,
                    connection.DatabaseIndex,
                    capability,
                    cancellationToken
                )
            )?.Revision != connection.Revision
        )
        {
            throw new MailSubmissionException(MailFailure.Unavailable);
        }
    }
}

// The person is always the same one and has just signed in.
internal sealed class SignedIn(TimeProvider clock)
    : IStrongAuthenticationAuthority
{
    public static readonly AuthenticationSubject Person = new(
        "app",
        new("8f1d7c52-1a0b-4c8e-b7a6-5d4e3f2a1b0c")
    );

    public Task<AuthenticationActor> GetActorAsync(
        CancellationToken cancellationToken
    ) =>
        Task.FromResult(
            new AuthenticationActor(
                Person,
                "browser",
                clock.GetUtcNow(),
                AuthenticationAssurance.Primary,
                3
            )
        );

    public Task<AuthenticationPolicy> AuthorizeAsync(
        AuthenticationActor actor,
        AuthenticationSubject? subject,
        AuthenticationOperation operation,
        CancellationToken cancellationToken
    ) =>
        Task.FromResult(
            new AuthenticationPolicy(
                StrongAuthenticationMethods.Primary,
                AuthenticationAssurance.Primary,
                false,
                false,
                TimeSpan.FromMinutes(10),
                "app"
            )
        );
}

// The application of a product, on SQLite, with the registrations of the RFC.
// Only the network of the providers is replaced. The test runs the two workers
// itself, so nothing depends on their timers.
internal sealed class ProductHost : IAsyncDisposable
{
    public const string Google = "google-mail";
    public const string Microsoft = "microsoft-mail";
    public const string Box = "box";
    private static readonly Uri Origin = new("https://app.example.test");

    private readonly string _path = Path.Combine(
        Path.GetTempPath(),
        "tasselli-product-" + Guid.NewGuid().ToString("N") + ".db"
    );
    private WebApplication _app = null!;

    public TestClock Clock { get; } = new();
    public ProviderSide Provider { get; }
    public CompletionFailure Failure { get; } = new();
    public RecordingTransport System { get; } = new();

    private ProductHost() => Provider = new(Clock);

    public static async Task<ProductHost> StartAsync(
        string provider = Microsoft,
        int attempts = 1
    )
    {
        var host = new ProductHost();
        await host.Provider.StartAsync();
        host._app = host.Build(attempts);
        await using (AppDb db = await host.OpenAsync())
        {
            await db.Database.EnsureCreatedAsync();
            db.Add(
                new Mailbox
                {
                    Id = Box,
                    OwnerId = SignedIn.Person.UserId,
                    ProviderId = provider,
                    Revision = 1,
                }
            );
            await db.SaveChangesAsync();
        }
        await host
            ._app.Services.GetRequiredService<IMailTemplateStore>()
            .SaveAsync(
                "app",
                "quote",
                "en",
                new("Quote", "Your quote", "<p>Your quote</p>"),
                null,
                host.Clock.Now,
                default
            );
        await host._app.StartAsync();
        return host;
    }

    public Task<AppDb> OpenAsync() =>
        _app
            .Services.GetRequiredService<IDbContextFactory<AppDb>>()
            .CreateDbContextAsync();

    // The page of the product: the two posts, and the way through the provider.
    public async Task<string> ConnectAsync(
        string query = "",
        Func<Task>? beforeFinish = null
    )
    {
        using HttpClient client = _app.GetTestClient();
        client.BaseAddress = Origin;
        client.DefaultRequestHeaders.Add(
            "Origin",
            Origin.GetLeftPart(UriPartial.Authority)
        );
        Dictionary<string, string> cookies = [];
        using HttpResponseMessage begun = await SendAsync(
            client,
            cookies,
            HttpMethod.Post,
            "/mailboxes/" + Box + "/connect" + query
        );
        using HttpResponseMessage back = await SendAsync(
            client,
            cookies,
            HttpMethod.Get,
            Provider.Agree(await WordAsync(begun, "authorizationUrl"))
        );
        Assert.Equal(
            "/settings/mailboxes?mailbox=finish",
            back.Headers.Location?.OriginalString
        );
        if (beforeFinish is not null)
        {
            await beforeFinish();
        }
        using HttpResponseMessage finished = await SendAsync(
            client,
            cookies,
            HttpMethod.Post,
            "/mailboxes/finish"
        );
        return await WordAsync(finished, "mailbox");
    }

    public async Task DisconnectAsync()
    {
        await using AppDb db = await OpenAsync();
        Mailbox mailbox = await db.Mailboxes.SingleAsync();
        mailbox.Disable();
        await _app
            .Services.GetRequiredService<IMailboxGrantWriter>()
            .DisconnectAsync(Box, db);
        await db.SaveChangesAsync();
    }

    // Queues a mail from the mailbox, gives it one try, and reads its row.
    public async Task<MailOutboxRecord> SendAsync(int attachment = 0)
    {
        MailOutboxItem item = new(
            "app",
            "quote",
            "customer@example.test",
            JsonSerializer.SerializeToElement(new { })
        )
        {
            Sender = Box,
            From = Provider.Address,
        };
        if (attachment > 0)
        {
            byte[] file = new byte[attachment];
            "%PDF-1.7\n"u8.CopyTo(file);
            item = item with
            {
                Attachments =
                [
                    MailAttachment.FromContent(
                        "quote.pdf",
                        "application/pdf",
                        [.. file]
                    ),
                ],
            };
        }
        MailEnqueueResult queued = await _app
            .Services.GetRequiredService<IMailOutbox>()
            .EnqueueAndSaveAsync(item);
        return await TryAsync(queued.ItemId);
    }

    // One more try for the mail that is due.
    public async Task<MailOutboxRecord> TryAsync(Guid id)
    {
        Assert.Equal(
            1,
            await _app
                .Services.GetRequiredService<MailOutboxDispatcher<AppDb>>()
                .DispatchOnceAsync()
        );
        await using AppDb db = await OpenAsync();
        return await db.Set<MailOutboxRecord>()
            .SingleAsync(row => row.Id == id);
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

    // Every step this host has, in the order of a recovery without a history.
    public async Task RecoverAsync()
    {
        await using AsyncServiceScope scope = _app.Services.CreateAsyncScope();
        var context = new FakeRecoveryContext { NoHistory = true };
        foreach (
            IRecoveryStep step in scope
                .ServiceProvider.GetServices<IRecoveryStep>()
                .OrderBy(step => step.Stage)
        )
        {
            if (await step.AppliesAsync(default))
            {
                await step.RunAsync(context, default);
            }
        }
    }

    public Task PassAsync() =>
        _app
            .Services.GetRequiredService<MailboxGrantPass>()
            .RunAsync(
                _app.Services.GetRequiredService<MailboxGrantDatabases>().Single,
                default
            );

    public async Task<MailboxGrantRecord?> GrantAsync()
    {
        await using AppDb db = await OpenAsync();
        string key = MailboxGrantKey.OfConnection(Box);
        return await db.Set<MailboxGrantRecord>()
            .SingleOrDefaultAsync(row => row.KeyHash == key);
    }

    public async Task<Mailbox> MailboxAsync()
    {
        await using AppDb db = await OpenAsync();
        return await db.Mailboxes.SingleAsync();
    }

    public async Task<MailboxRevocationRecord[]> RevocationsAsync()
    {
        await using AppDb db = await OpenAsync();
        return await db.Set<MailboxRevocationRecord>().ToArrayAsync();
    }

    public async ValueTask DisposeAsync()
    {
        await _app.DisposeAsync();
        await Provider.StopAsync();
        File.Delete(_path);
    }

    private WebApplication Build(int attempts)
    {
        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.UseTestServer();
        builder.Configuration["Oidc:ClientSecrets:" + Microsoft] = "secret";
        builder.Configuration["Oidc:ClientSecrets:" + Google] = "secret";
        IServiceCollection services = builder.Services;
        services.AddSingleton<TimeProvider>(Clock);

        // What the host has already.
        services.AddDbContextFactory<AppDb>(options =>
            options.UseSqlite(
                "Data Source=" + _path + ";Pooling=False;Default Timeout=30"
            )
        );
        services.AddSingleton<IDataProtectionProvider>(
            new EphemeralDataProtectionProvider()
        );
        services.AddSingleton<DataProtectionSecretProtector>();
        services.AddSingleton<ISecretProtector>(provider =>
            provider.GetRequiredService<DataProtectionSecretProtector>()
        );
        services.AddSingleton<IBinarySecretProtector>(provider =>
            provider.GetRequiredService<DataProtectionSecretProtector>()
        );
        services.AddSingleton<IStrongAuthenticationAuthority, SignedIn>();
        services.AddSingleton<IMailConnectionAuthority, MailboxAuthority>();
        services.AddScoped<Mailboxes>();
        services.AddSingleton(Failure);
        services.AddSingleton<IMailTransport>(System);
        services.AddTasselliMailTemplates(options =>
        {
            options.Locales.Add("en");
            options.DefaultLocale = "en";
        });
        services.AddTasselliMailTemplateStore<AppDb>();
        services.AddTasselliMailOutbox<AppDb>(options =>
        {
            options.MessageIdDomain = "app.example.test";
            options.DefaultFrom = "noreply@app.example.test";
            options.MaxAttempts = attempts;
        });
        services.AddTasselliMailOutboxDispatcher<AppDb>();

        // As in the RFC.
        services.AddTasselliMailboxProviders(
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
            builder.Configuration.GetSection("Oidc")
        );
        services.AddTasselliMailboxTokens();
        services.AddTasselliMailboxGrants<AppDb>();
        services.AddTasselliGraphMail(options =>
        {
            options.ServiceRoot = new(Provider.Mail, "/v1.0/");
            options.AllowUnencryptedLoopback = true;
        });
        services.AddTasselliConnectedGmail(options =>
        {
            options.ServiceRoot = Provider.Mail;
            options.AllowUnencryptedLoopback = true;
        });
        services.AddTasselliOneTimeIntentStore<AppDb>();
        services.AddTasselliMailboxConsent<ConnectMailbox>();

        // The network of the providers.
        services.AddSingleton(_ => new FixedRevocationTransport(_ => Provider));
        foreach (string id in new[] { Microsoft, Google })
        {
            services.Configure<OpenIdConnectOptions>(
                "tasselli.oidc." + id,
                options => options.Backchannel = new(Provider, false)
            );
        }
        foreach (
            ServiceDescriptor worker in services
                .Where(service =>
                    service.ServiceType == typeof(IHostedService)
                    && (
                        service.ImplementationFactory is not null
                        || service.ImplementationType
                            == typeof(MailboxGrantWorker)
                    )
                )
                .ToArray()
        )
        {
            services.Remove(worker);
        }

        WebApplication app = builder.Build();
        app.UseAuthentication();
        app.MapPost(
            "/mailboxes/{id}/connect",
            async (
                string id,
                bool? small,
                HttpContext http,
                Mailboxes mailboxes,
                IMailboxGrantStore grants,
                MailboxConsentFlow flow,
                CancellationToken ct
            ) =>
            {
                Mailbox mailbox = await mailboxes.RequireOwnAsync(id, ct);
                MailboxGrant? before = await grants.FindAsync(
                    mailbox.Id,
                    null,
                    ct
                );
                await flow.BeginAsync(
                    http,
                    new MailboxConsentRequest(
                        mailbox.ProviderId,
                        mailbox.Id,
                        DatabaseIndex: null,
                        mailbox.Revision,
                        MailCapability.Send,
                        "/settings/mailboxes"
                    )
                    {
                        LargeMessages = small is null
                            ? before?.LargeMessages ?? true
                            : !small.Value,
                    }
                );
            }
        );
        app.MapPost(
            "/mailboxes/finish",
            (HttpContext http, MailboxConsentFlow flow, CancellationToken ct) =>
                flow.FinishAsync(http, ct)
        );
        return app;
    }

    private static async Task<HttpResponseMessage> SendAsync(
        HttpClient client,
        Dictionary<string, string> cookies,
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
                    cookies.Select(cookie => cookie.Key + "=" + cookie.Value)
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

    private static async Task<string> WordAsync(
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

// Microsoft and Google: discovery, consent, tokens, profile and revocation as
// a message handler, and the two mail services on a loopback port.
internal sealed class ProviderSide(TimeProvider clock) : HttpMessageHandler
{
    public const string MicrosoftClient =
        "6f1a7c1e-93f5-4a0b-8b0f-7a1c2d3e4f50";
    public const string GoogleClient = "google-mail-client";
    private const string GoogleIssuer = "https://accounts.google.com";
    private const string Directory = "0b3f0f5c-2f8e-4a57-9d5e-3c1b7a9d2e11";

    private readonly RSA _signing = RSA.Create(2048);
    private readonly ConcurrentDictionary<string, Consent> _codes = new();

    // The refresh tokens in force.
    private readonly ConcurrentDictionary<string, bool> _live = new();
    private WebApplication _mail = null!;
    private int _count;

    public string Account { get; set; } =
        "4c9f0f5c-2f8e-4a57-9d5e-3c1b7a9d2e11";
    public string Address { get; } = "person@mail.example.test";
    public Uri Mail => new(_mail.Urls.Single());

    // The scopes of the last consent, and how many codes were used.
    public string Scopes { get; private set; } = "";
    public int Redeemed { get; private set; }

    // Every refresh, and every mail with the token it came with.
    public ConcurrentQueue<string> Renewed { get; } = [];
    public ConcurrentQueue<(string Path, string Token)> Sent { get; } = [];
    public ConcurrentQueue<string> Revoked { get; } = [];

    // Runs while the revocation is at the provider.
    public Func<Task>? WhileRevoking { get; set; }

    // Runs while a file of a large mail is uploaded.
    public Func<Task>? WhileUploading { get; set; }

    // The provider ended every consent, as after a new password.
    public void EndConsents() => _live.Clear();

    public async Task StartAsync()
    {
        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Logging.ClearProviders();
        _mail = builder.Build();
        _mail.MapFallback(AnswerMailAsync);
        await _mail.StartAsync();
    }

    public async Task StopAsync()
    {
        await _mail.DisposeAsync();
        _signing.Dispose();
        Dispose();
    }

    // The person agrees: the address of the callback.
    public string Agree(string authorization)
    {
        var asked = QueryHelpers
            .ParseQuery(new Uri(authorization).Query)
            .ToDictionary(pair => pair.Key, pair => pair.Value.ToString());
        string code = "code-" + Interlocked.Increment(ref _count);
        Scopes = asked["scope"];
        _codes[code] = new(
            asked["nonce"],
            asked["code_challenge"],
            asked["scope"]
        );
        var answer = new Dictionary<string, string?>
        {
            ["code"] = code,
            ["state"] = asked["state"],
        };
        if (authorization.StartsWith(GoogleIssuer, StringComparison.Ordinal))
        {
            answer["iss"] = GoogleIssuer;
        }
        return QueryHelpers.AddQueryString(asked["redirect_uri"], answer);
    }

    protected override async Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request,
        CancellationToken cancellationToken
    )
    {
        Uri uri = request.RequestUri!;
        bool google =
            uri.Host.EndsWith(".google.com", StringComparison.Ordinal)
            || uri.Host == "oauth2.googleapis.com";
        if (request.Method == HttpMethod.Get)
        {
            return uri.AbsolutePath switch
            {
                "/keys" => Json(Keys(google)),
                "/v1.0/me" => Json(new { id = Account, mail = Address }),
                _ => Json(Discovery(google)),
            };
        }
        var form = QueryHelpers
            .ParseQuery(
                await request.Content!.ReadAsStringAsync(cancellationToken)
            )
            .ToDictionary(pair => pair.Key, pair => pair.Value.ToString());
        if (uri.AbsolutePath == "/revoke")
        {
            Revoked.Enqueue(form["token"]);
            if (WhileRevoking is { } during)
            {
                await during();
            }
            // Google ends every consent of the account.
            _live.Clear();
            return Json(new { });
        }
        Assert.Equal("secret", form["client_secret"]);
        Assert.Equal(
            google ? GoogleClient : MicrosoftClient,
            form["client_id"]
        );
        return form["grant_type"] == "refresh_token"
            ? Renew(google, form["refresh_token"])
            : Redeem(google, form);
    }

    // A small mail in one request, or the draft of a large one.
    private async Task AnswerMailAsync(HttpContext context)
    {
        using var reader = new StreamReader(context.Request.Body);
        string body = await reader.ReadToEndAsync();
        string path = context.Request.Path;
        string method = context.Request.Method;
        if (method == "GET")
        {
            // No draft and no sent mail of an earlier try.
            await context.Response.WriteAsJsonAsync(
                new { value = Array.Empty<object>() }
            );
        }
        else if (method == "DELETE")
        {
            context.Response.StatusCode = 204;
        }
        else if (path.EndsWith("/attachments", StringComparison.Ordinal))
        {
            if (WhileUploading is { } during)
            {
                WhileUploading = null;
                await during();
            }
            context.Response.StatusCode = 201;
            await context.Response.WriteAsJsonAsync(new { id = "file" });
        }
        else if (
            path.EndsWith(
                "/v1.0/users/" + Account + "/messages",
                StringComparison.Ordinal
            )
        )
        {
            string id = Encoding
                .UTF8.GetString(Convert.FromBase64String(body))
                .Split("\r\n")
                .Single(line =>
                    line.StartsWith(
                        "Message-Id: ",
                        StringComparison.OrdinalIgnoreCase
                    )
                )["Message-Id: ".Length..];
            context.Response.StatusCode = 201;
            await context.Response.WriteAsJsonAsync(
                new
                {
                    id = "draft",
                    isDraft = true,
                    internetMessageId = id,
                }
            );
        }
        else
        {
            Sent.Enqueue((path, context.Request.Headers.Authorization!));
            context.Response.StatusCode = path.StartsWith(
                "/v1.0/",
                StringComparison.Ordinal
            )
                ? 202
                : 200;
            if (context.Response.StatusCode == 200)
            {
                await context.Response.WriteAsJsonAsync(new { id = "sent" });
            }
        }
    }

    private static HttpResponseMessage Json(
        object body,
        HttpStatusCode status = HttpStatusCode.OK
    ) => new(status) { Content = JsonContent.Create(body) };

    private static HttpResponseMessage Refused() =>
        Json(new { error = "invalid_grant" }, HttpStatusCode.BadRequest);

    private static object Discovery(bool google)
    {
        string root = google
            ? GoogleIssuer
            : "https://login.microsoftonline.com";
        return new
        {
            issuer = google ? GoogleIssuer : root + "/{tenantid}/v2.0",
            authorization_endpoint = root + "/authorize",
            token_endpoint = root + "/token",
            jwks_uri = root + "/keys",
        };
    }

    private object Keys(bool google)
    {
        RSAParameters key = _signing.ExportParameters(false);
        var row = new Dictionary<string, string>
        {
            ["kty"] = "RSA",
            ["use"] = "sig",
            ["kid"] = "key",
            ["n"] = Base64UrlEncoder.Encode(key.Modulus!),
            ["e"] = Base64UrlEncoder.Encode(key.Exponent!),
        };
        if (!google)
        {
            row["issuer"] = "https://login.microsoftonline.com/{tenantid}/v2.0";
        }
        return new { keys = new[] { row } };
    }

    private HttpResponseMessage Redeem(
        bool google,
        Dictionary<string, string> form
    )
    {
        if (
            !_codes.TryRemove(form["code"], out Consent? consent)
            || Base64UrlEncoder.Encode(
                SHA256.HashData(Encoding.ASCII.GetBytes(form["code_verifier"]))
            ) != consent.Challenge
        )
        {
            return Refused();
        }
        Redeemed++;
        string refresh = "refresh-of-" + form["code"];
        _live[refresh] = true;
        return Json(
            new Dictionary<string, object>
            {
                ["token_type"] = "Bearer",
                ["expires_in"] = 3600,
                ["access_token"] = "access-of-" + form["code"],
                ["refresh_token"] = refresh,
                ["scope"] = consent.Scopes,
                ["id_token"] = IdToken(google, consent.Nonce),
            }
        );
    }

    // Microsoft gives a new refresh token each time and Google keeps the old
    // one. The access token names the refresh token it came from.
    private HttpResponseMessage Renew(bool google, string refresh)
    {
        Renewed.Enqueue(refresh);
        if (!_live.ContainsKey(refresh))
        {
            return Refused();
        }
        var answer = new Dictionary<string, object>
        {
            ["token_type"] = "Bearer",
            ["expires_in"] = 3600,
            ["access_token"] = "access-of-" + refresh,
        };
        if (!google)
        {
            _live[refresh + "+"] = true;
            answer["refresh_token"] = refresh + "+";
        }
        return Json(answer);
    }

    private string IdToken(bool google, string nonce)
    {
        var claims = new Dictionary<string, object> { ["nonce"] = nonce };
        if (google)
        {
            claims["sub"] = Account;
            claims["email"] = Address;
            claims["email_verified"] = true;
        }
        else
        {
            claims["sub"] = "pairwise";
            claims["oid"] = Account;
            claims["tid"] = Directory;
        }
        DateTime now = clock.GetUtcNow().UtcDateTime;
        return new JsonWebTokenHandler().CreateToken(
            new SecurityTokenDescriptor
            {
                Issuer = google
                    ? GoogleIssuer
                    : "https://login.microsoftonline.com/"
                        + Directory
                        + "/v2.0",
                Audience = google ? GoogleClient : MicrosoftClient,
                Claims = claims,
                IssuedAt = now,
                NotBefore = now,
                Expires = now.AddHours(1),
                SigningCredentials = new(
                    new RsaSecurityKey(_signing) { KeyId = "key" },
                    SecurityAlgorithms.RsaSha256
                ),
            }
        );
    }

    private sealed record Consent(
        string Nonce,
        string Challenge,
        string Scopes
    );
}
