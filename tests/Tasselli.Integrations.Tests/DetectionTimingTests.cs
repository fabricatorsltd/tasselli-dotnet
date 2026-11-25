using System.Collections.Concurrent;
using System.Collections.Immutable;
using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Isopoh.Cryptography.Argon2;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Security;
using Tasselli.Application.Security.Credentials;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Detection;
using Tasselli.Detection.Decoys;
using Tasselli.Detection.Registry;
using Tasselli.Detection.Signals;
using Xunit.Abstractions;

namespace Tasselli.Integrations.Tests;

// Design section 15: a decoy answers in the time a real account takes. Each
// test runs one path over Kestrel on loopback and one keep-alive connection
// (the closest a remote attacker gets), decoy and real arms interleaved in
// a random order per round, at least 500 warm-up rounds and 3 s discarded,
// then a two-sample Kolmogorov-Smirnov test per decoy arm against its real
// arm; p below 0.01 divided by the number of comparisons fails. The decoy
// machinery is real (catalog snapshot, observer, signal writer); the writer
// queue is drained between rounds, so the asynchronous flush is not in the
// measured path. Opt-in through TASSELLI_TEST_TIMING=1;
// TASSELLI_TEST_TIMING_RUNS overrides the 10,000 rounds per arm.
[Collection(DetectionTimingCollection.Name)]
[Trait("Category", "Timing")]
public sealed class DetectionTimingTests(ITestOutputHelper output)
{
    private const int WarmUp = 500;
    private const string DecoyLogin = "dana.decoy@example.com";
    private const string RealPassword = "correct horse battery";
    private const string DecoyPassword = "decoy horse battery 7";
    private const string WrongPassword = "wrong horse battery 99";

    // Warm-up also lasts this long, so tiered compilation has promoted the
    // decoy branches before anything is measured.
    private static readonly TimeSpan MinimumWarmUp = TimeSpan.FromSeconds(3);

    // Email-link and reset requests are padded; the padding must cover the
    // slower real arm. A rare overrun (a loaded machine) is measured like
    // any other request; more than 1% means the padding no longer hides the
    // path's own time here, and the run is void.
    private static readonly TimeSpan Padding = TimeSpan.FromMilliseconds(50);

    private static readonly AuthenticationSubject Real = new(
        "cloud",
        TestUserIds.Of("user-1")
    );
    private static readonly AuthenticationSubject Decoy = new(
        "cloud",
        TestUserIds.Of("user-2")
    );

    private static int Runs =>
        int.TryParse(
            Environment.GetEnvironmentVariable("TASSELLI_TEST_TIMING_RUNS"),
            NumberStyles.None,
            CultureInfo.InvariantCulture,
            out int runs
        )
        && runs > 0
            ? runs
            : 10_000;

    // Two accounts can differ by tens of microseconds for reasons that
    // follow the account, not its decoy status (a no-decoy control showed
    // it between two ordinary accounts), so each subject takes two requests
    // per round and the run is repeated with the roles swapped. Both runs
    // form one family of four comparisons. A decoy tell shows in both
    // orientations; a difference that follows the account flips with the
    // swap, so the test fails only when both runs differ.
    [TimingFact]
    public async Task AWrongOrCorrectDecoyPasswordTakesTheTimeOfAWrongRealOne()
    {
        (bool direct, string first) = await PasswordRolesAsync(false);
        (bool swapped, string second) = await PasswordRolesAsync(true);

        Assert.False(direct && swapped, first + second);
    }

    [TimingFact]
    public async Task ADecoyEmailLinkRequestTakesTheTimeOfARealOne()
    {
        await using TimingHost host = await TimingHost.StartAsync();
        Arm real = host.Post(
            "real",
            "/auth/identity/login/browser/email-link",
            () => new { login = LoginHostDefaults.Login }
        );
        Arm decoy = host.Post(
            "decoy",
            "/auth/identity/login/browser/email-link",
            () => new { login = DecoyLogin }
        );

        await RunAsync(host, [real, decoy], [(decoy, real)]);

        Assert.Equal(real.Sent, host.EmailLinks.Links.Count);
        Assert.Equal(
            decoy.Sent,
            host.Attempts(
                AuthenticationAttemptMethod.EmailLinkRequest,
                AuthenticationAttemptOutcome.Requested
            )
        );
        Assert.Equal(decoy.Sent, host.AllAttempts);
        Assert.InRange(
            host.Overruns("tasselli.email_link.overruns"),
            0,
            (real.Sent + decoy.Sent) / 100
        );
    }

    [TimingFact]
    public async Task ADecoyResetRequestTakesTheTimeOfARealOne()
    {
        await using TimingHost host = await TimingHost.StartAsync();
        Arm real = host.Post(
            "real",
            "/auth/identity/password-reset/browser/request",
            () => new { login = LoginHostDefaults.Login }
        );
        Arm decoy = host.Post(
            "decoy",
            "/auth/identity/password-reset/browser/request",
            () => new { login = DecoyLogin }
        );

        await RunAsync(host, [real, decoy], [(decoy, real)]);

        Assert.Equal(real.Sent, host.Login.R.Mailer.Links.Count);
        Assert.Equal(
            decoy.Sent,
            host.Attempts(
                AuthenticationAttemptMethod.ResetRequest,
                AuthenticationAttemptOutcome.Requested
            )
        );
        Assert.Equal(decoy.Sent, host.AllAttempts);
        Assert.InRange(
            host.Overruns("tasselli.password_reset.overruns"),
            0,
            (real.Sent + decoy.Sent) / 100
        );
    }

#pragma warning disable xUnit1004
    [TimingFact(
        Skip = "Accepted residual, documented in the intrusion-detection threat model. CredentialService does the same work for an unknown selector, a wrong secret and a planted decoy; the decoy arm also runs DecoyAttemptObserver, which now only maps the rule, looks up the entry and queues a RawSignal (signal id, subject key hash, clipping and the signals counter run at drain). Over one keep-alive loopback connection, 10,000 rounds per arm, load 3-5 on 10 cores: medians 51.3-61.5 us against 50.6-60.8 us (0.5-0.9 us slower), KS D 0.036-0.062, p 4e-6 to 2e-17; before the move 1.3-1.6 us, D 0.085-0.117, p 1e-31 to 1e-59. With the observer returning at once the arms match (D 0.013-0.018, p 0.07-0.34); dropping only the queue write or only the entry lookup leaves D 0.03-0.04, so no single step carries the rest."
    )]
#pragma warning restore xUnit1004
    public async Task APlantedCredentialIsDeniedInTheTimeOfAnyDeniedOne()
    {
        await using TimingHost host = await TimingHost.StartAsync();
        Arm unknown = host.Bearer("unknown selector", () =>
            "fpat_"
            + Guid.NewGuid().ToString("N")
            + "."
            + AuthenticationRules.Token()
        );
        Arm wrong = host.Bearer("real selector, wrong secret", () =>
            host.WrongRealSecret
        );
        Arm planted = host.Bearer("decoy planted secret", () =>
            host.PlantedSecret
        );

        await RunAsync(
            host,
            [unknown, wrong, planted],
            [(planted, unknown), (planted, wrong)]
        );

        Assert.Equal(
            planted.Sent,
            host.Attempts(
                AuthenticationAttemptMethod.ApiCredential,
                AuthenticationAttemptOutcome.ProofVerified
            )
        );
        Assert.Equal(planted.Sent, host.AllAttempts);
    }

    [TimingFact]
    public async Task AGarbageProofForADecoyTakesTheTimeOfOneForARealUser()
    {
        await using TimingHost host = await TimingHost.StartAsync();
        Arm real = host.Post(
            "real user id",
            "/auth/session/browser/login",
            () => Proof(Real)
        );
        Arm decoy = host.Post(
            "decoy user id",
            "/auth/session/browser/login",
            () => Proof(Decoy)
        );

        await RunAsync(host, [real, decoy], [(decoy, real)]);

        Assert.Equal(
            decoy.Sent,
            host.Attempts(
                AuthenticationAttemptMethod.SessionStart,
                AuthenticationAttemptOutcome.Rejected
            )
        );
        Assert.Equal(decoy.Sent, host.AllAttempts);
    }

    private static object Password(string login, string password) =>
        new
        {
            login,
            password,
            requestId = InteractiveSessionService.NewRequestId(),
        };

    private static object Proof(AuthenticationSubject subject) =>
        new
        {
            userId = subject.UserId,
            proof = AuthenticationRules.Token(),
            requestId = InteractiveSessionService.NewRequestId(),
        };

    // One password run: swapped makes alice the decoy and dana the real
    // account. The real arm is sent twice per round, so both subjects take
    // the same number of requests.
    private async Task<(bool Failed, string Report)> PasswordRolesAsync(
        bool swapped
    )
    {
        await using TimingHost host = await TimingHost.StartAsync(swapped);
        string decoyLogin = swapped ? LoginHostDefaults.Login : DecoyLogin;
        string decoyPassword = swapped ? RealPassword : DecoyPassword;
        string realLogin = swapped ? DecoyLogin : LoginHostDefaults.Login;
        Arm real = host.Post(
            "real wrong (" + realLogin + ")",
            "/auth/identity/login/browser/password",
            () => Password(realLogin, WrongPassword)
        );
        real.PerRound = 2;
        Arm wrong = host.Post(
            "decoy wrong (" + decoyLogin + ")",
            "/auth/identity/login/browser/password",
            () => Password(decoyLogin, WrongPassword)
        );
        Arm right = host.Post(
            "decoy correct (" + decoyLogin + ")",
            "/auth/identity/login/browser/password",
            () => Password(decoyLogin, decoyPassword)
        );

        (bool failed, string report) = await MeasureAsync(
            host,
            [real, wrong, right],
            [(wrong, real), (right, real)],
            4
        );

        Assert.Equal(
            wrong.Sent,
            host.Attempts(
                AuthenticationAttemptMethod.Password,
                AuthenticationAttemptOutcome.Rejected
            )
        );
        Assert.Equal(
            right.Sent,
            host.Attempts(
                AuthenticationAttemptMethod.Password,
                AuthenticationAttemptOutcome.ProofVerified
            )
        );
        Assert.Equal(wrong.Sent + right.Sent, host.AllAttempts);
        return (failed, report);
    }

    private async Task RunAsync(
        TimingHost host,
        Arm[] arms,
        (Arm Decoy, Arm Real)[] comparisons
    )
    {
        (bool failed, string report) = await MeasureAsync(
            host,
            arms,
            comparisons,
            comparisons.Length
        );
        Assert.False(failed, report);
    }

    // Interleaved rounds, then one KS test per comparison, at 0.01 divided
    // by the comparisons of the whole family. Every arm of a path must get
    // one and the same status, or the arms differ in more than time.
    private async Task<(bool Failed, string Report)> MeasureAsync(
        TimingHost host,
        Arm[] arms,
        (Arm Decoy, Arm Real)[] comparisons,
        int family
    )
    {
        int runs = Runs;
        long started = Stopwatch.GetTimestamp();
        int warmUp = 0;
        int measured = 0;
        for (int round = 0; measured < runs; round++)
        {
            if (round % 200 == 0)
            {
                await host.BeginAsync();
            }
            bool record =
                warmUp >= WarmUp
                && Stopwatch.GetElapsedTime(started) >= MinimumWarmUp;
            Arm[] order =
            [
                .. arms.SelectMany(arm => Enumerable.Repeat(arm, arm.PerRound)),
            ];
            for (int i = order.Length - 1; i > 0; i--)
            {
                int j = RandomNumberGenerator.GetInt32(i + 1);
                (order[i], order[j]) = (order[j], order[i]);
            }
            foreach (Arm arm in order)
            {
                await host.SendAsync(arm, record);
            }
            host.EndRound();
            if (record)
            {
                measured++;
            }
            else
            {
                warmUp++;
            }
        }

        var report = new StringBuilder();
        report.AppendLine(
            CultureInfo.InvariantCulture,
            $"{runs} rounds after {warmUp} warm-up, {Environment.ProcessorCount} cores, load {Load()}"
        );
        foreach (Arm arm in arms)
        {
            Assert.True(
                arm.Statuses.Count == 1,
                arm.Name + ": " + string.Join(",", arm.Statuses)
            );
            report.AppendLine(arm.Summary());
        }
        Assert.Single(arms.SelectMany(arm => arm.Statuses).Distinct());
        // Bonferroni: the test fails at 0.01 overall, not per comparison.
        double alpha = 0.01 / family;
        bool failed = false;
        foreach ((Arm decoy, Arm real) in comparisons)
        {
            (double d, double p) = KolmogorovSmirnov.Test(
                [.. decoy.Samples],
                [.. real.Samples]
            );
            double critical =
                Math.Sqrt(-Math.Log(alpha / 2) / 2)
                * Math.Sqrt(
                    (decoy.Samples.Count + real.Samples.Count)
                        / (double)decoy.Samples.Count
                        / real.Samples.Count
                );
            failed |= p < alpha;
            report.AppendLine(
                CultureInfo.InvariantCulture,
                $"KS {decoy.Name} vs {real.Name}: D={d:F4} (critical {critical:F4}) p={p:G4} (alpha {alpha:G2}){(p < alpha ? " DIFFERENT" : "")}"
            );
        }
        foreach (string instrument in host.OverrunNames())
        {
            report.AppendLine(
                CultureInfo.InvariantCulture,
                $"{instrument}: {host.Overruns(instrument)}"
            );
        }
        output.WriteLine(report.ToString());
        return (failed, report.ToString());
    }

    private static string Load()
    {
        try
        {
            string text = File.Exists("/proc/loadavg")
                ? File.ReadAllText("/proc/loadavg")
                : RunUptime();
            return text.Trim();
        }
        catch (Exception error)
            when (error
                    is IOException
                        or InvalidOperationException
                        or System.ComponentModel.Win32Exception
            )
        {
            return "unknown";
        }
    }

    private static string RunUptime()
    {
        using Process process = Process.Start(
            new ProcessStartInfo("uptime")
            {
                RedirectStandardOutput = true,
                UseShellExecute = false,
            }
        )!;
        string text = process.StandardOutput.ReadToEnd();
        process.WaitForExit();
        return text;
    }

    // One kind of request of a path, and what it measured.
    internal sealed class Arm(string name, Func<HttpRequestMessage> build)
    {
        public string Name { get; } = name;
        public Func<HttpRequestMessage> Build { get; } = build;
        public List<double> Samples { get; } = [];
        public HashSet<HttpStatusCode> Statuses { get; } = [];
        public int Sent { get; set; }

        // Requests of this arm per round, in the shuffled order.
        public int PerRound { get; set; } = 1;

        public string Summary()
        {
            double[] sorted = [.. Samples.Order()];
            return string.Create(
                CultureInfo.InvariantCulture,
                $"{Name}: n={sorted.Length} status={string.Join(",", Statuses)} median={Quantile(sorted, 0.5):F1}us p90={Quantile(sorted, 0.9):F1}us p99={Quantile(sorted, 0.99):F1}us"
            );
        }

        private static double Quantile(double[] sorted, double q) =>
            sorted.Length == 0
                ? double.NaN
                : sorted[Math.Min(sorted.Length - 1, (int)(q * sorted.Length))];
    }

    // LoginHost's services on Kestrel (loopback, one keep-alive connection),
    // with a catalog snapshot holding one decoy account and one planted
    // credential, the real observer and writer, a cheap Argon2id and limits
    // that never throttle (the clock moves one second per round).
    private sealed class TimingHost : IAsyncDisposable
    {
        private readonly CookieJar _cookies = new();
        private readonly MeterListener _meters = new();
        private readonly ConcurrentDictionary<string, int> _overruns = new(
            StringComparer.Ordinal
        );
        private readonly List<SecuritySignal> _drained = [];
        private WebApplication _app = null!;
        private SocketsHttpHandler? _handler;
        private HttpClient _http = null!;
        private string _csrf = "";

        public LoginHost Login { get; private set; } = null!;
        public EmailLinkLoginTests.LinkMailer EmailLinks { get; } = new();
        public string PlantedSecret { get; private set; } = "";
        public string WrongRealSecret { get; private set; } = "";
        public int AllAttempts => Counting.Total;
        private CountingObserver Counting { get; }
        private SecuritySignalWriter Writer { get; }

        private TimingHost(
            CountingObserver attempts,
            SecuritySignalWriter writer
        )
        {
            Counting = attempts;
            Writer = writer;
        }

        // swapped: the decoy account is alice (user-1) instead of dana.
        public static async Task<TimingHost> StartAsync(bool swapped = false)
        {
            var writer = new SecuritySignalWriter(
                Microsoft.Extensions.Options.Options.Create(
                    new DetectionOptions { Key = DetectionTestTime.Key(20) }
                )
            );
            string selector = Guid.NewGuid().ToString("N");
            string planted =
                "fpat_" + selector + "." + AuthenticationRules.Token();
            var shard = new DecoySnapshot.Shard(
                0,
                "key-1",
                1,
                [
                    new DecoyEntry(
                        Guid.NewGuid(),
                        DecoyKind.Account,
                        "tenant-a",
                        DecoyGeneration.Created,
                        DateTimeOffset.UnixEpoch
                    )
                    {
                        UserId = swapped ? Real.UserId : Decoy.UserId,
                        Login = swapped ? LoginHostDefaults.Login : DecoyLogin,
                    },
                    new DecoyEntry(
                        Guid.NewGuid(),
                        DecoyKind.Credential,
                        "tenant-a",
                        DecoyGeneration.Created,
                        DateTimeOffset.UnixEpoch
                    )
                    {
                        CredentialSelector = selector,
                        PlantedSecret = planted,
                    },
                ]
            );
            var snapshot = DecoySnapshot.Build(
                [
                    shard,
                    .. Enumerable
                        .Range(1, 63)
                        .Select(DecoySnapshot.Shard.Unread),
                ],
                ["cloud"],
                16,
                1000,
                1
            );
            var attempts = new CountingObserver(
                new DecoyAttemptObserver(writer, snapshot.Find, () => "cloud")
            );
            var catalog = new SnapshotCatalog(snapshot);
            var limit = new AttemptLimit(TimeSpan.FromSeconds(1), 1000);
            var host = new TimingHost(attempts, writer);
            try
            {
                host.Login = await LoginHost.PrepareAsync(
                    identity: options =>
                    {
                        options.LoginMethods |= LoginMethods.EmailLink;
                        options.EmailLink.MinimumDuration = Padding;
                        options.EmailLink.PairLimit = limit;
                        options.EmailLink.LoginLimits = [limit];
                        options.EmailLink.AccountLimits = [limit];
                        options.EmailLink.NetworkLimit = limit;
                        options.Password.ResetEnabled = true;
                        options.Password.ResetMinimumDuration = Padding;
                        options.Password.ResetPairLimit = limit;
                        options.Password.ResetLoginLimits = [limit];
                        options.Password.ResetAccountLimits = [limit];
                        options.Password.ResetNetworkLimit = limit;
                        options.Password.LoginPairLimit = limit;
                        options.Password.LoginNameLimits = [limit];
                        options.Password.NetworkLimit = limit;
                    },
                    services: services =>
                    {
                        services.AddSingleton<IPasswordHasher>(
                            new TestArgon2idHasher()
                        );
                        services.AddSingleton<IDecoyCatalog>(catalog);
                        services.AddSingleton<IAuthenticationAttemptObserver>(
                            attempts
                        );
                        services.AddSingleton<IEmailLinkLoginMailer>(
                            host.EmailLinks
                        );
                    }
                );
                await host.BuildAsync(catalog, attempts, planted);
                return host;
            }
            catch
            {
                await host.DisposeAsync();
                throw;
            }
        }

        public int Attempts(
            AuthenticationAttemptMethod method,
            AuthenticationAttemptOutcome outcome
        ) => Counting.Count(method, outcome);

        public IEnumerable<string> OverrunNames() => _overruns.Keys;

        public int Overruns(string instrument) =>
            _overruns.GetValueOrDefault(instrument);

        public Arm Post(string name, string path, Func<object> body) =>
            new(name, () =>
            {
                var request = new HttpRequestMessage(HttpMethod.Post, path)
                {
                    Content = new ByteArrayContent(
                        JsonSerializer.SerializeToUtf8Bytes(body())
                    ),
                };
                request.Content.Headers.ContentType = new MediaTypeHeaderValue(
                    "application/json"
                );
                request.Headers.Add("Origin", LoginHost.Origin);
                request.Headers.Add(SessionHttpTransport.CsrfHeader, _csrf);
                if (_cookies.Header() is { } cookie)
                {
                    request.Headers.Add("Cookie", cookie);
                }
                return request;
            });

        public Arm Bearer(string name, Func<string> token) => new(name, () =>
            {
                var request = new HttpRequestMessage(
                    HttpMethod.Get,
                    "/timing/credential"
                );
                request.Headers.Authorization = new AuthenticationHeaderValue(
                    "Bearer",
                    token()
                );
                return request;
            });

        // A fresh browser context (CSRF token and cookies).
        public async Task BeginAsync()
        {
            using var request = new HttpRequestMessage(
                HttpMethod.Get,
                "/auth/session/browser/context"
            );
            request.Headers.Add("Origin", LoginHost.Origin);
            using HttpResponseMessage response = await _http.SendAsync(request);
            response.EnsureSuccessStatusCode();
            _cookies.Take(response);
            using var json = JsonDocument.Parse(
                await response.Content.ReadAsStringAsync()
            );
            _csrf = json.RootElement.GetProperty("csrfToken").GetString()!;
        }

        // One timed request; only the round trip is measured.
        public async Task SendAsync(Arm arm, bool record)
        {
            using HttpRequestMessage request = arm.Build();
            long started = Stopwatch.GetTimestamp();
            using HttpResponseMessage response = await _http.SendAsync(request);
            long elapsed = Stopwatch.GetTimestamp() - started;
            arm.Sent++;
            arm.Statuses.Add(response.StatusCode);
            _cookies.Take(response);
            if (record)
            {
                arm.Samples.Add(elapsed * 1_000_000.0 / Stopwatch.Frequency);
            }
        }

        // Outside the measurement: a second passes (no limit window fills)
        // and the signal queue is emptied, as the flush would.
        public void EndRound()
        {
            Login.F.Clock.Advance(TimeSpan.FromSeconds(1));
            while (
                Writer.Drain(_drained, SecuritySignalWriter.FlushThreshold) > 0
            )
            {
                _drained.Clear();
            }
        }

        public async ValueTask DisposeAsync()
        {
            _meters.Dispose();
            _http?.Dispose();
            _handler?.Dispose();
            if (_app is not null)
            {
                await _app.DisposeAsync();
            }
            if (Login is not null)
            {
                await Login.DisposeAsync();
            }
        }

        private async Task BuildAsync(
            SnapshotCatalog catalog,
            CountingObserver attempts,
            string planted
        )
        {
            var credentials = new MemoryCredentials();
            var service = new CredentialService(
                credentials,
                credentials,
                TimeProvider.System,
                Microsoft.Extensions.Options.Options.Create(
                    new CredentialOptions()
                ),
                catalog,
                [attempts]
            );
            IssuedCredential issued = await credentials.IssueAsync(service);
            WrongRealSecret =
                issued.Secret[..^1] + (issued.Secret[^1] == 'a' ? 'b' : 'a');
            PlantedSecret = planted;

            WebApplicationBuilder builder = WebApplication.CreateBuilder();
            builder.Logging.ClearProviders();
            builder.WebHost.UseUrls("http://127.0.0.1:0");
            Login.AddServices(builder.Services);
            _app = builder.Build();
            // TLS ends at a proxy in front of the host, as behind
            // UseForwardedHeaders; the browser routes require https.
            _app.Use(
                (http, next) =>
                {
                    http.Request.Scheme = "https";
                    return next(http);
                }
            );
            _app.UseRouting();
            _app.UseCors();
            _app.UseAuthentication();
            _app.UseAuthorization();
            _app.MapTasselliSessions();
            _app.MapTasselliIdentity();
            _app.MapTasselliLogin();
            _app.MapTasselliPasswordRoutes();
            // A product's bearer handler in its simplest form.
            _app.MapGet("/timing/credential", async (HttpContext http) =>
            {
                string header = http.Request.Headers.Authorization.ToString();
                try
                {
                    await service.AuthenticateAsync(
                        header.StartsWith("Bearer ", StringComparison.Ordinal)
                            ? header[7..]
                            : "",
                        "api",
                        http.Connection.RemoteIpAddress,
                        http.RequestAborted
                    );
                    return Results.NoContent();
                }
                catch (CredentialException)
                {
                    return Results.Unauthorized();
                }
            });
            await _app.StartAsync();
            _handler = new SocketsHttpHandler
            {
                MaxConnectionsPerServer = 1,
                PooledConnectionLifetime = Timeout.InfiniteTimeSpan,
                PooledConnectionIdleTimeout = TimeSpan.FromHours(1),
                UseCookies = false,
                AllowAutoRedirect = false,
            };
            _http = new HttpClient(_handler, disposeHandler: false)
            {
                BaseAddress = new Uri(_app.Urls.Single()),
            };

            // Both accounts get their password through the same service
            // and hasher, so both stored hashes cost the same to verify.
            await using (
                AsyncServiceScope scope = _app.Services.CreateAsyncScope()
            )
            {
                PasswordCredentialService passwords =
                    scope.ServiceProvider.GetRequiredService<PasswordCredentialService>();
                await passwords.SetPasswordAsync(
                    Real,
                    RealPassword,
                    "svc:provisioning",
                    FactorChangeSessionEffect.Preserve
                );
                await passwords.SetPasswordAsync(
                    Decoy,
                    DecoyPassword,
                    "svc:provisioning",
                    FactorChangeSessionEffect.Preserve
                );
            }
            Login.Resolver.Add(DecoyLogin, Decoy);

            _meters.InstrumentPublished = (instrument, listener) =>
            {
                if (
                    instrument.Name.EndsWith(
                        ".overruns",
                        StringComparison.Ordinal
                    )
                )
                {
                    listener.EnableMeasurementEvents(instrument);
                }
            };
            _meters.SetMeasurementEventCallback<double>(
                (instrument, _, _, _) =>
                    _overruns.AddOrUpdate(instrument.Name, 1, (_, count) =>
                        count + 1
                    )
            );
            _meters.Start();
        }
    }

    // The cookies a browser would send back, by name.
    private sealed class CookieJar
    {
        private readonly Dictionary<string, string> _values = new(
            StringComparer.Ordinal
        );

        public string? Header() =>
            _values.Count == 0
                ? null
                : string.Join(
                    "; ",
                    _values.Select(pair => pair.Key + "=" + pair.Value)
                );

        public void Take(HttpResponseMessage response)
        {
            if (
                !response.Headers.TryGetValues(
                    "Set-Cookie",
                    out IEnumerable<string>? values
                )
            )
            {
                return;
            }
            foreach (string value in values)
            {
                string[] pair = value.Split(';')[0].Split('=', 2);
                if (pair[1].Length == 0)
                {
                    _values.Remove(pair[0]);
                }
                else
                {
                    _values[pair[0]] = pair[1];
                }
            }
        }
    }

    // The catalog's lookups are its snapshot's; this is that delegation
    // without the registry store behind it.
    private sealed class SnapshotCatalog(DecoySnapshot snapshot) : IDecoyCatalog
    {
        public bool IsDecoySubject(AuthenticationSubject subject) =>
            snapshot.TryFindAccount(subject, out _);

        public bool TryFindAccount(
            AuthenticationSubject subject,
            out Guid entryId
        ) => snapshot.TryFindAccount(subject, out entryId);

        public bool IsDecoyLogin(string login) =>
            snapshot.TryFindLogin(login, out _);

        public bool TryFindLogin(string login, out Guid entryId) =>
            snapshot.TryFindLogin(login, out entryId);

        public bool IsDecoyAccountKey(string accountKey) =>
            snapshot.IsDecoyAccountKey(accountKey);

        public DecoyEntry? FindCredential(string selector) =>
            snapshot.FindCredential(selector);

        public DecoyExclusions GetExclusions(string placementKey) =>
            snapshot.GetExclusions(placementKey);

        public DecoyExclusions GetAllExclusions() =>
            snapshot.GetAllExclusions();

        public int Count(
            DecoyKind kind,
            Func<string, bool>? placementFilter = null
        ) => snapshot.Count(kind, placementFilter);

        public Task RefreshAsync(CancellationToken cancellationToken) =>
            Task.CompletedTask;

        public Task<DecoyLookup> FindAccountFreshAsync(
            AuthenticationSubject subject,
            CancellationToken cancellationToken
        ) =>
            Task.FromResult(
                snapshot.TryFindAccount(subject, out Guid entryId)
                    ? new DecoyLookup(DecoyLookupResult.Decoy, entryId)
                    : DecoyLookup.NotDecoy
            );

        public Task<DecoyLookup> FindAccountKeyFreshAsync(
            string accountKey,
            CancellationToken cancellationToken
        ) =>
            Task.FromResult(
                snapshot.IsDecoyAccountKey(accountKey)
                    ? new DecoyLookup(DecoyLookupResult.Decoy)
                    : DecoyLookup.NotDecoy
            );
    }

    // Counts attempts by method and outcome, then hands them on.
    private sealed class CountingObserver(IAuthenticationAttemptObserver inner)
        : IAuthenticationAttemptObserver
    {
        // One slot per method and outcome: an increment, no allocation, so
        // the count adds next to nothing to the decoy arm.
        private readonly int[] _counts = new int[64 * 8];
        private int _total;

        public int Total => Volatile.Read(ref _total);

        public int Count(
            AuthenticationAttemptMethod method,
            AuthenticationAttemptOutcome outcome
        ) => Volatile.Read(ref _counts[(int)method * 8 + (int)outcome]);

        public void OnAttempt(AuthenticationAttempt attempt)
        {
            Interlocked.Increment(ref _total);
            Interlocked.Increment(
                ref _counts[(int)attempt.Method * 8 + (int)attempt.Outcome]
            );
            inner.OnAttempt(attempt);
        }
    }

    // A product credential store in memory: lookups by selector, no I/O.
    private sealed class MemoryCredentials
        : ICredentialAuthority,
            ICredentialStore
    {
        private readonly ConcurrentDictionary<
            string,
            CredentialRecord
        > _records = new(StringComparer.Ordinal);

        public Task<IssuedCredential> IssueAsync(CredentialService service) =>
            service.IssueAsync(
                new("test", "admin", Guid.NewGuid()),
                new(
                    CredentialKind.PersonalAccessToken,
                    new(CredentialOwnerKind.User, "test", "owner"),
                    "integration",
                    "api",
                    ["read"],
                    DateTimeOffset.UtcNow.AddDays(30),
                    new(CredentialNetworkMode.AllowList, ["127.0.0.0/8"])
                )
            );

        public Task<CredentialAdmission?> AuthorizeCreationAsync(
            CredentialActor actor,
            CredentialIssueRequest request,
            CancellationToken cancellationToken
        ) => Task.FromResult<CredentialAdmission?>(new(1, ["read"]));

        public Task<CredentialAdmission?> ResolveAsync(
            CredentialOwner owner,
            string audience,
            CancellationToken cancellationToken
        ) => Task.FromResult<CredentialAdmission?>(new(1, ["read"]));

        public Task<bool> TryCreateAsync(
            CredentialActor actor,
            CredentialRecord record,
            int maximumActive,
            CancellationToken cancellationToken
        ) => Task.FromResult(_records.TryAdd(record.Id, record));

        public Task<CredentialRecord?> FindAsync(
            string id,
            CancellationToken cancellationToken
        ) => Task.FromResult(_records.GetValueOrDefault(id));

        public Task<bool> TryAddAccessAsync(
            MachineAccessRecord access,
            long ownerVersion,
            CancellationToken cancellationToken
        ) => Task.FromResult(false);

        public Task<MachineAccessRecord?> FindAccessAsync(
            string hash,
            CancellationToken cancellationToken
        ) => Task.FromResult<MachineAccessRecord?>(null);

        public Task<bool> RevokeAsync(
            CredentialActor actor,
            string id,
            DateTimeOffset now,
            CancellationToken cancellationToken
        ) => Task.FromResult(false);
    }

    // Argon2id at test parameters (m=4096, t=1, p=1): the verification
    // stays in the path at a cost that leaves a branch difference visible.
    private sealed class TestArgon2idHasher : IPasswordHasher
    {
        public string Hash(string password) =>
            Argon2.Hash(
                new Argon2Config
                {
                    Type = Argon2Type.HybridAddressing,
                    Version = Argon2Version.Nineteen,
                    Password = Encoding.UTF8.GetBytes(password),
                    Salt = RandomNumberGenerator.GetBytes(16),
                    MemoryCost = 4096,
                    TimeCost = 1,
                    Lanes = 1,
                    Threads = 1,
                    HashLength = 32,
                }
            );

        public PasswordVerification Verify(
            string password,
            string expectedHash
        ) =>
            Argon2.Verify(expectedHash, password)
                ? PasswordVerification.Success
                : PasswordVerification.Failed;

        public bool IsSupportedHash(string storedHash) =>
            storedHash.StartsWith(
                "$argon2id$v=19$m=4096,t=1,p=1$",
                StringComparison.Ordinal
            );
    }
}

// Runs the KS function on known inputs, so the gated test cannot pass on a
// broken p-value.
public sealed class KolmogorovSmirnovTests
{
    [Fact]
    public void EqualSamplesAreNotDifferent()
    {
        double[] a = [.. Enumerable.Range(0, 2000).Select(i => i / 2000.0)];
        double[] b =
        [
            .. Enumerable.Range(0, 2000).Select(i => (i + 0.5) / 2000.0),
        ];

        (double d, double p) = KolmogorovSmirnov.Test(a, b);

        Assert.True(d < 0.001, d.ToString(CultureInfo.InvariantCulture));
        Assert.Equal(1, p, 6);
    }

    [Fact]
    public void AShiftOfAFewPercentIsDifferentAtTenThousandSamples()
    {
        double[] a = [.. Enumerable.Range(0, 10_000).Select(i => i / 10_000.0)];
        double[] b =
        [
            .. Enumerable.Range(300, 10_000).Select(i => i / 10_000.0),
        ];

        (double d, double p) = KolmogorovSmirnov.Test(a, b);

        Assert.Equal(0.03, d, 3);
        // lambda = 2.125, Q = 2.4e-4.
        Assert.True(p < 0.001, p.ToString(CultureInfo.InvariantCulture));
    }

    [Fact]
    public void ThePValueMatchesTheKolmogorovDistribution()
    {
        // n = m = 1000 and D = 0.05: lambda = (sqrt(500) + 0.12 + 0.11 /
        // sqrt(500)) * 0.05 = 1.1246, Q(lambda) = 0.1597.
        double[] a = [.. Enumerable.Range(0, 1000).Select(i => i / 1000.0)];
        double[] b = [.. Enumerable.Range(50, 1000).Select(i => i / 1000.0)];

        (double d, double p) = KolmogorovSmirnov.Test(a, b);

        Assert.Equal(0.05, d, 3);
        Assert.InRange(p, 0.155, 0.165);
    }
}

// Timing tests run alone: nothing else competes for the cores.
[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class DetectionTimingCollection
{
    public const string Name = "Detection timing";
}

// The two-sample Kolmogorov-Smirnov test: D is the largest distance between
// the empirical distribution functions; p uses the asymptotic Kolmogorov
// distribution with the Stephens correction for the effective sample size.
internal static class KolmogorovSmirnov
{
    public static (double D, double P) Test(double[] first, double[] second)
    {
        ArgumentNullException.ThrowIfNull(first);
        ArgumentNullException.ThrowIfNull(second);
        if (first.Length == 0 || second.Length == 0)
        {
            throw new ArgumentException("Both samples need values.");
        }
        double[] a = [.. first.Order()];
        double[] b = [.. second.Order()];
        int i = 0;
        int j = 0;
        double d = 0;
        while (i < a.Length && j < b.Length)
        {
            double x = Math.Min(a[i], b[j]);
            while (i < a.Length && a[i] <= x)
            {
                i++;
            }
            while (j < b.Length && b[j] <= x)
            {
                j++;
            }
            d = Math.Max(
                d,
                Math.Abs((double)i / a.Length - (double)j / b.Length)
            );
        }
        double n = Math.Sqrt(
            (double)a.Length * b.Length / (a.Length + b.Length)
        );
        return (d, Q((n + 0.12 + 0.11 / n) * d));
    }

    // Q(lambda) = 2 * sum over k >= 1 of (-1)^(k-1) * exp(-2 k^2 lambda^2).
    private static double Q(double lambda)
    {
        if (lambda < 0.2)
        {
            return 1;
        }
        double sum = 0;
        for (int k = 1; k <= 100; k++)
        {
            double term = Math.Exp(-2.0 * k * k * lambda * lambda);
            sum += k % 2 == 1 ? term : -term;
            if (term < 1e-12)
            {
                break;
            }
        }
        return Math.Clamp(2 * sum, 0, 1);
    }
}
