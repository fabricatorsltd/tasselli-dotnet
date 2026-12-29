using System.Collections.Concurrent;
using System.Diagnostics.Metrics;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Diagnostics;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;
using Tasselli.Application.Mailing;
using Tasselli.Application.Security.OneTimeIntents;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.Secrets;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication.OpenIdConnect;
using Tasselli.Kernel.Common;

namespace Tasselli.Integrations.Tests;

// A host with the two routes of the RFC, in front of a provider that answers
// as Microsoft and Google document it.
internal sealed class MailboxConsentFixture : IAsyncDisposable
{
    public const string Connection = "mailbox-1";
    public const string Google = "google-mail";
    public const string Microsoft = "microsoft-mail";
    public const string OneDirectory = "one-directory";
    public const string Directory = "0b3f0f5c-2f8e-4a57-9d5e-3c1b7a9d2e11";
    public const string GoogleIssuer = "https://accounts.google.com";
    public const string MicrosoftIssuer =
        "https://login.microsoftonline.com/" + Directory + "/v2.0";
    public const string Address = "person@mail.example.test";
    public static readonly Uri Origin = new("https://app.example.test");

    // The flow refuses the second by itself.
    private static readonly string[] Methods = ["POST", "PUT"];

    private readonly WebApplication _product;
    private readonly RSA _signing = RSA.Create(2048);
    private readonly ConcurrentDictionary<string, IssuedCode> _codes = new();

    public ConsentClock Clock { get; } = new();
    public ConsentAuthority Authority { get; } = new();
    public MemoryIntents Intents { get; }
    public MemoryMailboxGrants Grants { get; } = new();
    public ScopedProtector Protector { get; } = new();
    public ConnectCompletion Completion { get; }
    public RevocationProvider Provider { get; }
    public ConcurrentQueue<(string Category, string Line)> Logs { get; } =
        new();

    /// <summary>What the host builds on the server for the next begin.</summary>
    public MailboxConsentRequest Request { get; set; } =
        new(
            Microsoft,
            Connection,
            null,
            7,
            MailCapability.Send,
            "/settings/mailboxes"
        );

    /// <summary>The assurance wrapper accepted the request of the next begin.</summary>
    public bool Verified { get; set; }

    /// <summary>The account that signs in at the provider: oid or sub.</summary>
    public string Account { get; set; } =
        "5d0f1c4e-6b7a-4c3d-8e9f-0a1b2c3d4e5f";
    public Action<Dictionary<string, object>>? Claims { get; set; }
    public Action<Dictionary<string, object?>>? Tokens { get; set; }
    public Func<string>? Profile { get; set; }

    /// <summary>What Graph answers about the account, in place of Profile.</summary>
    public Func<HttpResponseMessage>? Me { get; set; }

    /// <summary>What Graph answers for the inbox of a shared mailbox.</summary>
    public Func<HttpResponseMessage> Inbox { get; set; } =
        () => RevocationProvider.Json(HttpStatusCode.OK, "{}");

    /// <summary>Runs while the token endpoint answers.</summary>
    public Action? WhileRedeeming { get; set; }
    public int CodeLength { get; set; } = 32;
    public CountingClientSecretSource Secrets { get; } = new();

    /// <summary>Ends the request of the next finish, as a browser that leaves.</summary>
    public CancellationTokenSource? Gone { get; set; }

    public IServiceProvider Services => _product.Services;

    public int TokenCalls =>
        Provider.Seen.Count(seen =>
            seen.Uri.AbsolutePath.EndsWith("/token", StringComparison.Ordinal)
        );

    private MailboxConsentFixture(Action<IServiceCollection>? configure)
    {
        Intents = new(Clock);
        Completion = new(Grants);
        Provider = new(Answer);
        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.Logging.ClearProviders();
        builder.Logging.SetMinimumLevel(LogLevel.Trace);
        builder.Logging.Services.AddSingleton<ILoggerProvider>(_ => new Lines(
            Logs
        ));
        builder.WebHost.UseTestServer();
        IServiceCollection services = builder.Services;
        services.AddSingleton<TimeProvider>(Clock);
        services.AddSingleton<IStrongAuthenticationAuthority>(Authority);
        services.AddSingleton<IOneTimeIntentStore>(Intents);
        services.AddSingleton<IMailboxGrantStore>(Grants);
        services.AddSingleton<ISecretProtector>(Protector);
        services.AddSingleton<IOidcClientSecretSource>(Secrets);
        services.AddSingleton(Completion);
        services.AddSingleton(_ => new FixedRevocationTransport(_ => Provider));
        services.AddTasselliMailboxProviders(
            new(
                Microsoft,
                OidcProviderProfile.Microsoft,
                "6f1a7c1e-93f5-4a0b-8b0f-7a1c2d3e4f50",
                Origin,
                "organizations"
            )
            {
                AdditionalPublicOrigins = [new("https://other.example.test")],
            },
            new(
                OneDirectory,
                OidcProviderProfile.Microsoft,
                "6f1a7c1e-93f5-4a0b-8b0f-7a1c2d3e4f50",
                Origin,
                Directory
            ),
            new(
                Google,
                OidcProviderProfile.Google,
                "google-mail-client",
                Origin
            )
        );
        services.AddTasselliMailboxConsent<ScopedCompletion>();
        configure?.Invoke(services);
        foreach (string id in new[] { Microsoft, OneDirectory, Google })
        {
            services.Configure<OpenIdConnectOptions>(
                "tasselli.oidc." + id,
                options =>
                    options.ConfigurationManager =
                        new StaticConfigurationManager<OpenIdConnectConfiguration>(
                            Metadata(id)
                        )
            );
        }
        _product = builder.Build();
        _product.UseExceptionHandler(
            new ExceptionHandlerOptions { ExceptionHandler = RefuseAsync }
        );
        _product.UseAuthentication();
        _product.MapMethods(
            "/connect",
            Methods,
            (HttpContext http, MailboxConsentFlow flow) =>
            {
                if (Verified)
                {
                    http.Features.Set<IAssuranceVerifiedFeature>(
                        new VerifiedAssurance()
                    );
                }
                return flow.BeginAsync(http, Request);
            }
        );
        _product.MapMethods(
            "/finish",
            Methods,
            (HttpContext http, MailboxConsentFlow flow, CancellationToken ct) =>
            {
                if (Gone is { } gone)
                {
                    http.RequestAborted = gone.Token;
                    ct = gone.Token;
                }
                return flow.FinishAsync(http, ct);
            }
        );
    }

    public static async Task<MailboxConsentFixture> StartAsync(
        string provider = Microsoft,
        Action<IServiceCollection>? configure = null
    )
    {
        var fixture = new MailboxConsentFixture(configure);
        fixture.Request = fixture.Request with { ProviderId = provider };
        await fixture._product.StartAsync();
        return fixture;
    }

    public ConsentBrowser Browser() => new(this, Client());

    public HttpClient Client()
    {
        HttpClient client = _product.GetTestClient();
        client.BaseAddress = Origin;
        return client;
    }

    /// <summary>One whole flow in a new browser; the answer of the finish.</summary>
    public async Task<string> ConnectAsync(Uri? authorization = null)
    {
        ConsentBrowser browser = Browser();
        await browser.ReturnAsync(
            Agree(authorization ?? await browser.BeginAsync())
        );
        return await browser.FinishAsync();
    }

    /// <summary>The person agrees at the provider: the query of the callback.</summary>
    public Dictionary<string, string?> Agree(Uri authorization)
    {
        Dictionary<string, string> asked = Query(authorization);
        string provider = asked["redirect_uri"].Split('/')[^1];
        string code = Guid.NewGuid().ToString("N").PadRight(CodeLength, 'x');
        _codes[code] = new(
            asked["nonce"],
            asked["code_challenge"],
            asked["redirect_uri"],
            asked["scope"].Split(' ')
        );
        var answer = new Dictionary<string, string?>
        {
            ["code"] = code,
            ["state"] = asked["state"],
        };
        if (provider == Google)
        {
            answer["iss"] = GoogleIssuer;
        }
        return answer;
    }

    public MailboxGrantSecret Open(MailboxGrant grant) =>
        MailboxGrantSeal.Open(
            Protector,
            MailboxGrantSeal.Grant(grant.ConnectionId, grant.DatabaseIndex),
            grant.ProtectedPayload!
        )!;

    /// <summary>The one refusal logged by the flow, as "step, reason".</summary>
    public string Reason() =>
        Assert
            .Single(Logs, log =>
                log.Category == typeof(MailboxConsentFlow).FullName
                && log.Line.Contains("was not connected")
            )
            .Line.Split("not connected: ")[1]
            .TrimEnd('.');

    /// <summary>Refused before the code was used: the row is as it was.</summary>
    public void AssertCodeUnused()
    {
        Assert.Empty(Provider.Seen);
        Assert.Empty(Secrets.Calls);
        Assert.All(Intents.Rows, row => Assert.Null(row.ConsumedAt));
        Assert.Empty(Completion.Consents);
    }

    public static Dictionary<string, string> Query(Uri uri) =>
        QueryHelpers
            .ParseQuery(uri.Query)
            .ToDictionary(pair => pair.Key, pair => pair.Value.ToString());

    public async ValueTask DisposeAsync()
    {
        await _product.DisposeAsync();
        _signing.Dispose();
    }

    private static async Task RefuseAsync(HttpContext http)
    {
        Exception? error = http.Features.Get<IExceptionHandlerFeature>()?.Error;
        http.Response.StatusCode = error switch
        {
            StrongAuthenticationException strong => strong.ClientError
            is ImpersonationRefusedError
                ? 409
                : 401,
            _ => 403,
        };
        await http.Response.WriteAsync(
            (error as StrongAuthenticationException)?.Code
                ?? error!.GetType().Name
        );
    }

    private OpenIdConnectConfiguration Metadata(string provider)
    {
        JsonWebKey key = JsonWebKeyConverter.ConvertFromRSASecurityKey(
            new RsaSecurityKey(_signing.ExportParameters(false))
            {
                KeyId = "key",
            }
        );
        if (provider != Google)
        {
            key.AdditionalData["issuer"] =
                "https://login.microsoftonline.com/{tenantid}/v2.0";
        }
        var keys = new JsonWebKeySet();
        keys.Keys.Add(key);
        var metadata = new OpenIdConnectConfiguration
        {
            Issuer =
                provider == Google
                    ? GoogleIssuer
                    : "https://login.microsoftonline.com/{tenantid}/v2.0",
            AuthorizationEndpoint =
                "https://" + provider + ".example.test/authorize",
            TokenEndpoint = "https://unused.example.test/token",
            JsonWebKeySet = keys,
        };
        metadata.SigningKeys.Add(key);
        return metadata;
    }

    private HttpResponseMessage Answer(SeenRequest seen)
    {
        if (seen.Uri.AbsolutePath.EndsWith("/inbox", StringComparison.Ordinal))
        {
            return Inbox();
        }
        if (seen.Uri.Host == "graph.microsoft.com")
        {
            if (Me is { } me)
            {
                return me();
            }
            return RevocationProvider.Json(
                HttpStatusCode.OK,
                Profile?.Invoke()
                    ?? JsonSerializer.Serialize(
                        new { id = Account, mail = Address }
                    )
            );
        }
        WhileRedeeming?.Invoke();
        Dictionary<string, string> form = seen.Form;
        if (
            !_codes.TryRemove(form["code"], out IssuedCode? code)
            || form["grant_type"] != "authorization_code"
            || form["client_secret"] != "web-secret"
            || form["redirect_uri"] != code.RedirectUri
            || Base64UrlEncoder.Encode(
                SHA256.HashData(Encoding.ASCII.GetBytes(form["code_verifier"]))
            ) != code.Challenge
        )
        {
            return RevocationProvider.Json(
                HttpStatusCode.BadRequest,
                """{"error":"invalid_grant","error_description":"canary"}"""
            );
        }
        bool google = seen.Uri.Host == "oauth2.googleapis.com";
        var answer = new Dictionary<string, object?>
        {
            ["access_token"] = "access-canary",
            ["refresh_token"] = "refresh-canary",
            ["id_token"] = IdToken(google, form["client_id"], code.Nonce),
            ["token_type"] = "Bearer",
            ["expires_in"] = 3600,
            ["scope"] = string.Join(
                ' ',
                code.Scopes.Where(scope => scope != "offline_access")
                    .Select(scope =>
                        scope switch
                        {
                            "email" =>
                                "https://www.googleapis.com/auth/userinfo.email",
                            "User.Read" or "Mail.Send" or "Mail.ReadWrite" =>
                                "https://graph.microsoft.com/" + scope,
                            _ => scope,
                        }
                    )
            ),
        };
        Tokens?.Invoke(answer);
        return RevocationProvider.Json(
            HttpStatusCode.OK,
            JsonSerializer.Serialize(answer)
        );
    }

    private string IdToken(bool google, string client, string nonce)
    {
        var claims = new Dictionary<string, object>
        {
            ["iss"] = google ? GoogleIssuer : MicrosoftIssuer,
            ["sub"] = google ? Account : "pairwise-subject",
            ["nonce"] = nonce,
            // At Microsoft a claim nobody guarantees.
            ["email"] = google ? Address : "claimed@mail.example.test",
        };
        if (google)
        {
            claims["email_verified"] = true;
        }
        else
        {
            claims["tid"] = Directory;
            claims["oid"] = Account;
        }
        Claims?.Invoke(claims);
        claims.Remove("iss", out object? issuer);
        DateTime now = Clock.Now.UtcDateTime;
        return new JsonWebTokenHandler().CreateToken(
            new SecurityTokenDescriptor
            {
                Issuer = (string)issuer!,
                Audience = client,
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

    private sealed record IssuedCode(
        string Nonce,
        string Challenge,
        string RedirectUri,
        string[] Scopes
    );

    private sealed class VerifiedAssurance : IAssuranceVerifiedFeature
    {
        public AssuranceRequirement Requirement { get; } =
            new(AuthenticationAssurance.Primary, TimeSpan.FromMinutes(5));
    }

    private sealed class Lines(
        ConcurrentQueue<(string Category, string Line)> lines
    ) : ILoggerProvider
    {
        public ILogger CreateLogger(string categoryName) =>
            new Line(lines, categoryName);

        public void Dispose() { }

        private sealed class Line(
            ConcurrentQueue<(string Category, string Line)> lines,
            string category
        ) : ILogger
        {
            public IDisposable? BeginScope<TState>(TState state)
                where TState : notnull => null;

            public bool IsEnabled(LogLevel logLevel) => true;

            public void Log<TState>(
                LogLevel logLevel,
                EventId eventId,
                TState state,
                Exception? exception,
                Func<TState, Exception?, string> formatter
            ) =>
                lines.Enqueue(
                    (category, formatter(state, exception) + exception)
                );
        }
    }
}

// One browser with its cookies.
internal sealed class ConsentBrowser(
    MailboxConsentFixture fixture,
    HttpClient client
)
{
    public Dictionary<string, string> Cookies { get; } = [];
    public string? Body { get; private set; }

    public string[] FinishCookies =>
        [
            .. Cookies.Keys.Where(name =>
                name.StartsWith(
                    MailboxConsentCookie.Name,
                    StringComparison.Ordinal
                )
            ),
        ];

    /// <summary>The address of the provider the page is sent to.</summary>
    public async Task<Uri> BeginAsync()
    {
        using HttpResponseMessage response = await PostAsync("/connect");
        Assert.True(response.StatusCode == HttpStatusCode.OK, Body);
        Assert.Null(response.Headers.Location);
        Assert.True(response.Headers.CacheControl?.NoStore);
        using var answer = JsonDocument.Parse(Body!);
        return new(
            Assert
                .Single(answer.RootElement.EnumerateObject())
                .Value.GetString()!
        );
    }

    /// <summary>The callback; the word the page finds, or null for a refusal.</summary>
    public Task<string?> ReturnAsync(
        Dictionary<string, string?> answer,
        string? provider = null
    ) =>
        ReturnAtAsync(
            QueryHelpers.AddQueryString(
                "/auth/oidc/callback/"
                    + (provider ?? fixture.Request.ProviderId),
                answer
            )
        );

    /// <summary>The callback at an address, as a POST when it has a form.</summary>
    public async Task<string?> ReturnAtAsync(
        string address,
        Dictionary<string, string?>? form = null
    )
    {
        using HttpResponseMessage response = await SendAsync(
            new(form is null ? HttpMethod.Get : HttpMethod.Post, address)
            {
                Content = form is null ? null : new FormUrlEncodedContent(form),
            }
        );
        // The address of this answer held the code.
        Assert.True(response.Headers.CacheControl?.NoStore);
        Assert.Equal(
            "no-referrer",
            Assert.Single(response.Headers.GetValues("Referrer-Policy"))
        );
        if (response.StatusCode == HttpStatusCode.Unauthorized)
        {
            Assert.Null(response.Headers.Location);
            Assert.Contains("Authentication.ExternalRejected", Body);
            return null;
        }
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        string location = response.Headers.Location!.OriginalString;
        const string page = "/settings/mailboxes?mailbox=";
        Assert.StartsWith(page, location);
        return location[page.Length..];
    }

    public async Task<string> FinishAsync()
    {
        using HttpResponseMessage response = await PostAsync("/finish");
        Assert.True(response.StatusCode == HttpStatusCode.OK, Body);
        Assert.True(response.Headers.CacheControl?.NoStore);
        Assert.Empty(FinishCookies);
        using var answer = JsonDocument.Parse(Body!);
        JsonProperty word = Assert.Single(answer.RootElement.EnumerateObject());
        Assert.Equal("mailbox", word.Name);
        return word.Value.GetString()!;
    }

    public Task<HttpResponseMessage> PostAsync(
        string path,
        string? origin = "https://app.example.test",
        string type = "application/json",
        string host = "https://app.example.test",
        HttpMethod? method = null
    )
    {
        var request = new HttpRequestMessage(
            method ?? HttpMethod.Post,
            host + path
        )
        {
            Content = new StringContent("{}", Encoding.UTF8, type),
        };
        if (origin is not null)
        {
            request.Headers.Add("Origin", origin);
        }
        return SendAsync(request);
    }

    private async Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request
    )
    {
        using (request)
        {
            // No header at all for a browser without cookies.
            _ =
                Cookies.Count > 0
                && request.Headers.TryAddWithoutValidation(
                    "Cookie",
                    string.Join(
                        "; ",
                        Cookies.Select(cookie =>
                            cookie.Key + "=" + cookie.Value
                        )
                    )
                );
            HttpResponseMessage response = await client.SendAsync(request);
            Body = await response.Content.ReadAsStringAsync();
            if (
                response.Headers.TryGetValues(
                    "Set-Cookie",
                    out IEnumerable<string>? values
                )
            )
            {
                foreach (string value in values)
                {
                    Keep(value);
                }
            }
            return response;
        }
    }

    private void Keep(string value)
    {
        Assert.Contains("secure", value, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("httponly", value, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("path=/;", value);
        Assert.StartsWith("__Host-tasselli.mailbox", value);
        string[] pair = value.Split(';')[0].Split('=', 2);
        if (value.Contains("expires=Thu, 01 Jan 1970"))
        {
            Cookies.Remove(pair[0]);
        }
        else
        {
            Cookies[pair[0]] = pair[1];
        }
    }
}

// A clock whose timers of one length can run out when a test says so.
internal sealed class ConsentClock : TimeProvider
{
    private readonly ConcurrentQueue<(TimeSpan Due, Action Fire)> _timers =
        new();

    public DateTimeOffset Now { get; set; } = new ManualTime().Now;

    public override DateTimeOffset GetUtcNow() => Now;

    public void Fire(TimeSpan due) =>
        Assert.Single(_timers, timer => timer.Due == due).Fire();

    public override ITimer CreateTimer(
        TimerCallback callback,
        object? state,
        TimeSpan dueTime,
        TimeSpan period
    )
    {
        _timers.Enqueue((dueTime, () => callback(state)));
        return base.CreateTimer(callback, state, dueTime, period);
    }
}

internal sealed class ConsentAuthority : IStrongAuthenticationAuthority
{
    private static readonly DateTimeOffset Noon = new ManualTime().Now;

    /// <summary>Who is signed in; null is nobody.</summary>
    public AuthenticationActor? Actor { get; set; } =
        new(
            new("app", Guid.Parse("8f1d7c52-1a0b-4c8e-b7a6-5d4e3f2a1b0c")),
            "browser-1",
            Noon,
            AuthenticationAssurance.Primary,
            3
        )
        {
            SessionId = Guid.Parse("11111111-2222-4333-8444-555555555555"),
        };

    public AuthenticationPolicy Policy { get; set; } =
        new(
            StrongAuthenticationMethods.Totp
                | StrongAuthenticationMethods.Primary,
            AuthenticationAssurance.Primary,
            false,
            false,
            TimeSpan.FromMinutes(10),
            "app"
        )
        {
            AllowStepUpFromExistingSession = true,
        };
    public AuthenticationOperation? Asked { get; private set; }

    public Task<AuthenticationActor> GetActorAsync(
        CancellationToken cancellationToken
    ) =>
        Task.FromResult(
            Actor
                ?? throw new StrongAuthenticationException(
                    "Authentication.AccessDenied"
                )
        );

    public Task<AuthenticationPolicy> AuthorizeAsync(
        AuthenticationActor actor,
        AuthenticationSubject? subject,
        AuthenticationOperation operation,
        CancellationToken cancellationToken
    )
    {
        Assert.Equal(actor.Subject, subject);
        Asked = operation;
        return Task.FromResult(Policy);
    }
}

internal sealed class MemoryIntents(TimeProvider clock) : IOneTimeIntentStore
{
    private readonly ConcurrentDictionary<Guid, OneTimeIntent> _rows = new();

    public IReadOnlyCollection<OneTimeIntent> Rows => [.. _rows.Values];

    public void Clear() => _rows.Clear();

    public void Replace(OneTimeIntent row) => _rows[row.Id] = row;

    public Task AddAsync(
        OneTimeIntent intent,
        CancellationToken cancellationToken
    )
    {
        Assert.Equal(clock.GetUtcNow(), intent.CreatedAt);
        Assert.True(_rows.TryAdd(intent.Id, intent));
        return Task.CompletedTask;
    }

    public Task<OneTimeIntent?> FindAsync(
        Guid id,
        CancellationToken cancellationToken
    ) => Task.FromResult(_rows.GetValueOrDefault(id));

    public Task<bool> TryConsumeAsync(
        Guid id,
        string tokenHash,
        string purpose,
        long credentialVersion,
        DateTimeOffset now,
        CancellationToken cancellationToken
    ) =>
        Task.FromResult(
            _rows.TryGetValue(id, out OneTimeIntent? row)
                && row.TokenHash == tokenHash
                && row.Purpose == purpose
                && row.CredentialVersion == credentialVersion
                && row.ConsumedAt is null
                && row.ExpiresAt > now
                && _rows.TryUpdate(id, row with { ConsumedAt = now }, row)
        );

    public Task<bool> TryFinishAsync(
        Guid id,
        DateTimeOffset now,
        CancellationToken cancellationToken
    ) => throw new NotSupportedException();

    public Task<int> PurgeAsync(
        DateTimeOffset expiredBefore,
        CancellationToken cancellationToken
    ) => throw new NotSupportedException();
}

// The host's table: a mailbox has a revision, which a connection raises.
internal sealed class ConnectCompletion(MemoryMailboxGrants grants)
{
    public ConcurrentQueue<MailboxConsent> Consents { get; } = new();
    public long Revision { get; set; } = 7;
    public Exception? Failure { get; set; }
    public bool ForgetsTheGrant { get; set; }

    /// <summary>What happens to the grant between the save and the read of the flow.</summary>
    public Func<MailboxGrant, MailboxGrant>? Afterwards { get; set; }

    public Task CompleteAsync(
        MailboxConsent consent,
        CancellationToken cancellationToken
    )
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (Failure is not null)
        {
            throw Failure;
        }
        if (consent.ConnectionRevision != Revision)
        {
            throw new InvalidOperationException("canary of the host");
        }
        Revision++;
        Consents.Enqueue(consent);
        if (!ForgetsTheGrant)
        {
            grants.Save(Afterwards?.Invoke(consent.Grant) ?? consent.Grant);
        }
        return Task.CompletedTask;
    }
}

internal sealed class ScopedCompletion(ConnectCompletion completion)
    : IMailboxConsentCompletion
{
    public Task CompleteAsync(
        MailboxConsent consent,
        CancellationToken cancellationToken
    ) => completion.CompleteAsync(consent, cancellationToken);
}

// Opens only under the scope it was sealed with, as the real one.
internal sealed class ScopedProtector : ISecretProtector
{
    public Exception? Failure { get; set; }

    public string Protect(SecretProtectionScope scope, string plaintext) =>
        JsonSerializer.Serialize(new[] { Name(scope), plaintext });

    public string Unprotect(SecretProtectionScope scope, string ciphertext)
    {
        if (Failure is not null)
        {
            throw Failure;
        }
        string[] parts = JsonSerializer.Deserialize<string[]>(ciphertext)!;
        return parts[0] == Name(scope)
            ? parts[1]
            : throw new CryptographicException();
    }

    private static string Name(SecretProtectionScope scope) =>
        JsonSerializer.Serialize(scope.Purposes.Prepend(scope.Authority));
}

internal sealed class FlowMetrics : IDisposable
{
    private readonly MeterListener _listener = new();
    private readonly ConcurrentQueue<string> _values = new();

    public FlowMetrics()
    {
        _listener.InstrumentPublished = (instrument, listener) =>
        {
            if (instrument.Name == "tasselli.mail.mailbox.flows")
            {
                listener.EnableMeasurementEvents(instrument);
            }
        };
        _listener.SetMeasurementEventCallback<long>(
            (_, _, tags, _) =>
            {
                string line = "";
                foreach (KeyValuePair<string, object?> tag in tags)
                {
                    line += tag.Key + "=" + tag.Value + " ";
                }
                _values.Enqueue(line.TrimEnd());
            }
        );
        _listener.Start();
    }

    // The meter is one for the process: other tests count too.
    public bool Has(string provider, string outcome) =>
        _values.Contains("provider=" + provider + " outcome=" + outcome);

    public void Dispose() => _listener.Dispose();
}
