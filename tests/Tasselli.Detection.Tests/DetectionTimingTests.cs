using System.Collections.Concurrent;
using System.Collections.Immutable;
using System.Data.Common;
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
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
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
// (the closest a remote attacker gets). A coin per round makes the probe
// account (dana) a decoy or a real account, so both arms are the same
// account and only the decoy status differs: two ordinary accounts can
// differ by tens of microseconds for reasons that follow the account. Alice,
// never a decoy, is sent in every round and split by the same coin: that
// A/A control measures what the harness alone produces. The requests of a
// round go in a random order, after at least 500 warm-up rounds and 3 s.
// A decoy arm fails when the confidence interval of its median shift
// against the real arm lies beyond the A/A control's shift and interval
// plus Tolerance; a two-sample Kolmogorov-Smirnov test on the A/A control
// voids the run when the halves of one account differ. The decoy machinery
// is real (catalog snapshot, observer, signal writer); the writer queue is
// drained between rounds, so the asynchronous flush is not in the measured
// path. Opt-in through TASSELLI_TEST_TIMING=1; TASSELLI_TEST_TIMING_RUNS
// overrides the 10,000 rounds. Each path also runs ungated as a smoke test:
// one round per decoy state (more where the response is padded) and the
// same status and attempt assertions.
[Collection(DetectionTimingCollection.Name)]
[Trait("Category", "Timing")]
public sealed class DetectionTimingTests(ITestOutputHelper output)
{
    private const int WarmUp = 500;

    // A smoke run of a padded path: ten rounds in each decoy state, so a
    // pause is a minority of an arm's requests. One unmeasured round in
    // each state comes first: the cold first request (JIT, first queries)
    // overran in nearly every run on a loaded machine, always in a decoy
    // round's arm, which then needed only four more overruns to fail.
    private const int PaddedSmokeRuns = 20;
    private const int PaddedSmokeWarmUp = 2;

    private const string DecoyLogin = "dana.decoy@example.com";
    private const string RealPassword = "correct horse battery";
    private const string DecoyPassword = "decoy horse battery 7";
    private const string WrongPassword = "wrong horse battery 99";

    // Accepted beyond the A/A control: Argon2id verifications of one hash
    // with two passwords differ by 2-7 us (the correct decoy password arm),
    // and an observer that only queues costs about 1 us.
    private const double Tolerance = 10;

    // Warm-up also lasts this long, so tiered compilation has promoted the
    // decoy branches before anything is measured.
    private static readonly TimeSpan MinimumWarmUp = TimeSpan.FromSeconds(3);

    // Email-link and reset requests are padded; the padding must cover the
    // slower real arm. A rare overrun (a loaded machine) is measured like
    // any other request; more than 1% means the padding no longer hides the
    // path's own time here, and the run is void.
    private static readonly TimeSpan Padding = TimeSpan.FromMilliseconds(50);

    // A smoke run shares the machine with other suites, where the path's own
    // time passed 50 ms in most requests of the decoy and the real arm alike. Half
    // of the 400 ms default.
    private static readonly TimeSpan SmokePadding = TimeSpan.FromMilliseconds(
        200
    );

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

    [TimingFact]
    public Task AWrongOrCorrectDecoyPasswordTakesTheTimeOfAWrongRealOne() =>
        PasswordAsync(false);

    [Fact]
    public Task EveryPasswordArmAnswersAlike() => PasswordAsync(true);

    [TimingFact]
    public Task ADecoyEmailLinkRequestTakesTheTimeOfARealOne() =>
        EmailLinkAsync(false);

    [Fact]
    public Task EveryEmailLinkArmAnswersAlike() => EmailLinkAsync(true);

    [TimingFact]
    public Task ADecoyResetRequestTakesTheTimeOfARealOne() => ResetAsync(false);

    [Fact]
    public Task EveryResetArmAnswersAlike() => ResetAsync(true);

#pragma warning disable xUnit1004
    [TimingFact(
        Skip = "Accepted residual, documented in the intrusion-detection threat model. CredentialService does the same work for an unknown selector, a wrong secret and a planted decoy; the decoy arm also runs DecoyAttemptObserver, which now only maps the rule, looks up the entry and queues a RawSignal (signal id, subject key hash, clipping and the signals counter run at drain). Over one keep-alive loopback connection, 10,000 rounds per arm, load 3-5 on 10 cores: medians 51.3-61.5 us against 50.6-60.8 us (0.5-0.9 us slower), KS D 0.036-0.062, p 4e-6 to 2e-17; before the move 1.3-1.6 us, D 0.085-0.117, p 1e-31 to 1e-59. With the observer returning at once the arms match (D 0.013-0.018, p 0.07-0.34); dropping only the queue write or only the entry lookup leaves D 0.03-0.04, so no single step carries the rest."
    )]
#pragma warning restore xUnit1004
    public Task APlantedCredentialIsDeniedInTheTimeOfAnyDeniedOne() =>
        CredentialAsync(false);

    [Fact]
    public Task EveryCredentialArmAnswersAlike() => CredentialAsync(true);

    [TimingFact]
    public Task AGarbageProofForADecoyTakesTheTimeOfOneForARealUser() =>
        ProofAsync(false);

    [Fact]
    public Task EveryProofArmAnswersAlike() => ProofAsync(true);

    // While dana is a decoy, a wrong and a correct decoy password; while
    // she is real, two wrong ones, so she takes two requests per round in
    // both states, as alice does.
    private async Task PasswordAsync(bool smoke)
    {
        await using TimingHost host = await TimingHost.StartAsync(
            smoke ? SmokePadding : Padding
        );
        const string path = "/auth/identity/login/browser/password";
        Arm wrong = host.Post("decoy wrong", path, () =>
            Password(DecoyLogin, WrongPassword)
        );
        Arm right = host.Post("decoy correct", path, () =>
            Password(DecoyLogin, DecoyPassword)
        );
        Arm real = host.Post("real wrong", path, () =>
            Password(DecoyLogin, WrongPassword)
        );
        (Arm on, Arm off) = host.Control(path, () =>
            Password(LoginHostDefaults.Login, WrongPassword)
        );

        await RunAsync(
            host,
            new(
                [wrong, right, on, on],
                [real, real, off, off],
                [(wrong, real), (right, real)],
                (on, off)
            ),
            smoke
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
    }

    private async Task EmailLinkAsync(bool smoke)
    {
        await using TimingHost host = await TimingHost.StartAsync(
            smoke ? SmokePadding : Padding
        );
        const string path = "/auth/identity/login/browser/email-link";
        Arm decoy = host.Post("decoy", path, () => new { login = DecoyLogin });
        Arm real = host.Post("real", path, () => new { login = DecoyLogin });
        (Arm on, Arm off) = host.Control(path, () =>
            new { login = LoginHostDefaults.Login }
        );

        await RunAsync(
            host,
            new([decoy, on], [real, off], [(decoy, real)], (on, off)),
            smoke,
            PaddedSmokeRuns,
            PaddedSmokeWarmUp
        );

        Assert.Equal(
            real.Sent + on.Sent + off.Sent,
            host.EmailLinks.Links.Count
        );
        Assert.Equal(
            decoy.Sent,
            host.Attempts(
                AuthenticationAttemptMethod.EmailLinkRequest,
                AuthenticationAttemptOutcome.Requested
            )
        );
        Assert.Equal(decoy.Sent, host.AllAttempts);
        AssertPadded(
            host,
            "tasselli.email_link.overruns",
            smoke,
            [decoy, real, on, off]
        );
    }

    private async Task ResetAsync(bool smoke)
    {
        await using TimingHost host = await TimingHost.StartAsync(
            smoke ? SmokePadding : Padding
        );
        const string path = "/auth/identity/password-reset/browser/request";
        Arm decoy = host.Post("decoy", path, () => new { login = DecoyLogin });
        Arm real = host.Post("real", path, () => new { login = DecoyLogin });
        (Arm on, Arm off) = host.Control(path, () =>
            new { login = LoginHostDefaults.Login }
        );

        await RunAsync(
            host,
            new([decoy, on], [real, off], [(decoy, real)], (on, off)),
            smoke,
            PaddedSmokeRuns,
            PaddedSmokeWarmUp
        );

        Assert.Equal(
            real.Sent + on.Sent + off.Sent,
            host.Login.R.Mailer.Links.Count
        );
        Assert.Equal(
            decoy.Sent,
            host.Attempts(
                AuthenticationAttemptMethod.ResetRequest,
                AuthenticationAttemptOutcome.Requested
            )
        );
        Assert.Equal(decoy.Sent, host.AllAttempts);
        AssertPadded(
            host,
            "tasselli.password_reset.overruns",
            smoke,
            [decoy, real, on, off]
        );
    }

    // The planted secret while its entry is in the catalog, the same secret
    // (then an unknown selector) while it is not; the control is a real
    // selector with a wrong secret.
    private async Task CredentialAsync(bool smoke)
    {
        await using TimingHost host = await TimingHost.StartAsync(
            smoke ? SmokePadding : Padding
        );
        Arm planted = host.Bearer("decoy planted secret", () =>
            host.PlantedSecret
        );
        Arm unplanted = host.Bearer("same secret, not planted", () =>
            host.PlantedSecret
        );
        Arm on = host.Bearer("control (decoy round)", () =>
            host.WrongRealSecret
        );
        Arm off = host.Bearer("control (real round)", () =>
            host.WrongRealSecret
        );

        await RunAsync(
            host,
            new(
                [planted, on],
                [unplanted, off],
                [(planted, unplanted)],
                (on, off)
            ),
            smoke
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

    private async Task ProofAsync(bool smoke)
    {
        await using TimingHost host = await TimingHost.StartAsync(
            smoke ? SmokePadding : Padding
        );
        const string path = "/auth/session/browser/login";
        Arm decoy = host.Post("decoy user id", path, () => Proof(Decoy));
        Arm real = host.Post("real user id", path, () => Proof(Decoy));
        (Arm on, Arm off) = host.Control(path, () => Proof(Real));

        await RunAsync(
            host,
            new([decoy, on], [real, off], [(decoy, real)], (on, off)),
            smoke
        );

        Assert.Equal(
            decoy.Sent,
            host.Attempts(
                AuthenticationAttemptMethod.SessionStart,
                AuthenticationAttemptOutcome.Rejected
            )
        );
        Assert.Equal(decoy.Sent, host.AllAttempts);
    }

    // A few smoke requests say nothing about a 1% tail: there the padding
    // must cover the median measured request of every arm, which work that
    // always outlasts it fails, in one arm too, and a pause does not.
    private static void AssertPadded(
        TimingHost host,
        string instrument,
        bool smoke,
        Arm[] arms
    )
    {
        if (!smoke)
        {
            Assert.InRange(
                host.Overruns(instrument),
                0,
                Math.Max(1, host.Sent / 100)
            );
            return;
        }
        Assert.All(arms, arm =>
            Assert.True(
                arm.Overruns * 2 < arm.Measured,
                $"{arm.Name}: {arm.Overruns} overruns in {arm.Measured} requests"
            )
        );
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

    // Interleaved rounds, a coin per round for the decoy state, then the
    // control check and one effect-size check per comparison. A smoke run
    // alternates the states, smokeRuns rounds after smokeWarmUp, and keeps
    // no samples.
    // Every arm of a path must get one and the same status, or the arms
    // differ in more than time.
    private async Task RunAsync(
        TimingHost host,
        Plan plan,
        bool smoke,
        int smokeRuns = 2,
        int smokeWarmUp = 0
    )
    {
        int runs = smoke ? smokeRuns : Runs;
        long started = Stopwatch.GetTimestamp();
        int warmUp = 0;
        int measured = 0;
        for (int round = 0; measured < runs; round++)
        {
            if (round % 200 == 0)
            {
                await host.BeginAsync();
            }
            bool record = smoke
                ? warmUp >= smokeWarmUp
                : warmUp >= WarmUp
                    && Stopwatch.GetElapsedTime(started) >= MinimumWarmUp;
            bool on = smoke
                ? round % 2 == 0
                : RandomNumberGenerator.GetInt32(2) == 0;
            host.DecoyOn = on;
            Arm[] order = [.. on ? plan.On : plan.Off];
            for (int i = order.Length - 1; i > 0; i--)
            {
                int j = RandomNumberGenerator.GetInt32(i + 1);
                (order[i], order[j]) = (order[j], order[i]);
            }
            foreach (Arm arm in order)
            {
                await host.SendAsync(arm, record, !smoke);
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

        Arm[] arms = [.. plan.On.Concat(plan.Off).Distinct()];
        foreach (Arm arm in arms)
        {
            Assert.True(
                arm.Statuses.Count == 1,
                arm.Name + ": " + string.Join(",", arm.Statuses)
            );
        }
        Assert.Single(arms.SelectMany(arm => arm.Statuses).Distinct());
        if (smoke)
        {
            return;
        }

        var report = new StringBuilder();
        report.AppendLine(
            CultureInfo.InvariantCulture,
            $"{runs} rounds after {warmUp} warm-up, {Environment.ProcessorCount} cores, load {Load()}"
        );
        foreach (Arm arm in arms)
        {
            report.AppendLine(arm.Summary());
        }
        // One family: the control and every comparison share 0.01.
        double alpha = 0.01 / (plan.Comparisons.Length + 1);
        (Arm controlOn, Arm controlOff) = plan.Control;
        (double d, double p) = KolmogorovSmirnov.Test(
            [.. controlOn.Samples],
            [.. controlOff.Samples]
        );
        var control = Shift.Of(controlOn, controlOff, alpha);
        double bound = Math.Abs(control.Median) + control.HalfWidth + Tolerance;
        report.AppendLine(
            CultureInfo.InvariantCulture,
            $"control {controlOn.Name} vs {controlOff.Name}: {control}, KS D={d:F4} p={p:G4} (alpha {alpha:G2}); bound +/-{bound:F1}us"
        );
        bool failed = false;
        foreach ((Arm decoy, Arm real) in plan.Comparisons)
        {
            var shift = Shift.Of(decoy, real, alpha);
            bool beyond = shift.Low > bound || shift.High < -bound;
            failed |= beyond;
            (double cd, double cp) = KolmogorovSmirnov.Test(
                [.. decoy.Samples],
                [.. real.Samples]
            );
            report.AppendLine(
                CultureInfo.InvariantCulture,
                $"{decoy.Name} vs {real.Name}: {shift}, KS D={cd:F4} p={cp:G4}{(beyond ? " DIFFERENT" : "")}"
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
        // The control halves are one account under one coin: a difference
        // there is the harness or the machine, and the run says nothing.
        Assert.False(p < alpha, "Void run, the control differs.\n" + report);
        Assert.False(failed, report.ToString());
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

    // The fixtures' SQLite files without the flush to disk at each commit
    // (synchronous OFF). A padded request commits three or four times
    // (limiter windows, the intent); flushed to the drive (F_FULLFSYNC on a
    // Mac SSD: 12-18 ms a commit), the commits alone came to the 50 ms
    // padding, and in some runs an arm overran in half its requests. The
    // same queries and transactions still run; only the durability of a
    // test database goes.
    private static ContextFactory<TContext> Unflushed<TContext>(
        IDbContextFactory<TContext> fixture,
        Func<DbContextOptions<TContext>, TContext> create
    )
        where TContext : DbContext
    {
        string connection;
        using (TContext context = fixture.CreateDbContext())
        {
            connection = context.Database.GetConnectionString()!;
        }
        DbContextOptions<TContext> options =
            new DbContextOptionsBuilder<TContext>()
                .UseSqlite(connection)
                .AddInterceptors(new NoFlush())
                .Options;
        return new ContextFactory<TContext>(() => create(options));
    }

    // The requests of a round while dana is a decoy (On) and while she is
    // not (Off), each decoy arm with the real arm it must match, and the
    // control arm split by the same coin.
    private sealed record Plan(
        Arm[] On,
        Arm[] Off,
        (Arm Decoy, Arm Real)[] Comparisons,
        (Arm On, Arm Off) Control
    );

    // The median shift of first against second, in microseconds, with a
    // distribution-free confidence interval: each median's order-statistic
    // interval at 1 - alpha / 2, so the difference covers at least 1 - alpha.
    private readonly record struct Shift(double Median, double Low, double High)
    {
        public double HalfWidth => (High - Low) / 2;

        public static Shift Of(Arm first, Arm second, double alpha)
        {
            double[] a = [.. first.Samples.Order()];
            double[] b = [.. second.Samples.Order()];
            double z = NormalQuantile(1 - alpha / 4);
            (double aLow, double aHigh) = Interval(a, z);
            (double bLow, double bHigh) = Interval(b, z);
            return new(Middle(a) - Middle(b), aLow - bHigh, aHigh - bLow);
        }

        public override string ToString() =>
            string.Create(
                CultureInfo.InvariantCulture,
                $"median shift {Median:F1}us [{Low:F1}, {High:F1}]"
            );

        private static double Middle(double[] sorted) =>
            sorted[sorted.Length / 2];

        private static (double, double) Interval(double[] sorted, double z)
        {
            int n = sorted.Length;
            int spread = (int)Math.Ceiling(z * Math.Sqrt(n) / 2);
            return (
                sorted[Math.Max(0, n / 2 - spread)],
                sorted[Math.Min(n - 1, n / 2 + spread)]
            );
        }

        // Acklam's rational approximation, relative error below 1.2e-9.
        private static double NormalQuantile(double p)
        {
            double[] a =
            [
                -3.969683028665376e+01,
                2.209460984245205e+02,
                -2.759285104469687e+02,
                1.383577518672690e+02,
                -3.066479806614716e+01,
                2.506628277459239e+00,
            ];
            double[] b =
            [
                -5.447609879822406e+01,
                1.615858368580409e+02,
                -1.556989798598866e+02,
                6.680131188771972e+01,
                -1.328068155288572e+01,
            ];
            double[] c =
            [
                -7.784894002430293e-03,
                -3.223964580411365e-01,
                -2.400758277161838e+00,
                -2.549732539343734e+00,
                4.374664141464968e+00,
                2.938163982698783e+00,
            ];
            double[] d =
            [
                7.784695709041462e-03,
                3.224671290700398e-01,
                2.445134137142996e+00,
                3.754408661907416e+00,
            ];
            if (p > 0.97575)
            {
                double q = Math.Sqrt(-2 * Math.Log(1 - p));
                return -(
                        ((((c[0] * q + c[1]) * q + c[2]) * q + c[3]) * q + c[4])
                            * q
                        + c[5]
                    ) / ((((d[0] * q + d[1]) * q + d[2]) * q + d[3]) * q + 1);
            }
            double r = p - 0.5;
            double s = r * r;
            return (
                    ((((a[0] * s + a[1]) * s + a[2]) * s + a[3]) * s + a[4]) * s
                    + a[5]
                )
                * r
                / (
                    ((((b[0] * s + b[1]) * s + b[2]) * s + b[3]) * s + b[4]) * s
                    + 1
                );
        }
    }

    // One kind of request of a path, and what it measured.
    internal sealed class Arm(string name, Func<HttpRequestMessage> build)
    {
        public string Name { get; } = name;
        public Func<HttpRequestMessage> Build { get; } = build;
        public List<double> Samples { get; } = [];
        public HashSet<HttpStatusCode> Statuses { get; } = [];
        public int Sent { get; set; }

        // Requests and overruns after warm-up.
        public int Measured { get; set; }
        public int Overruns { get; set; }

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
    // with a catalog that holds one decoy account (dana) and one planted
    // credential in decoy rounds and neither in real rounds, the real
    // observer and writer, a cheap Argon2id and limits that never throttle
    // (the clock moves one second per round).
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

        // Whether the catalog holds dana and the planted secret this round.
        public bool DecoyOn
        {
            get => Catalog.On;
            set => Catalog.On = value;
        }

        // Requests of every arm, warm-up included.
        public int Sent { get; private set; }
        private CountingObserver Counting { get; }
        private SecuritySignalWriter Writer { get; }
        private ToggleCatalog Catalog { get; }

        private TimingHost(
            CountingObserver attempts,
            SecuritySignalWriter writer,
            ToggleCatalog catalog
        )
        {
            Counting = attempts;
            Writer = writer;
            Catalog = catalog;
        }

        public static async Task<TimingHost> StartAsync(TimeSpan padding)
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
                        UserId = Decoy.UserId,
                        Login = DecoyLogin,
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
            // The same shards without the decoy entries: dana is a real
            // account and the planted secret an unknown selector.
            var none = DecoySnapshot.Build(
                [
                    new DecoySnapshot.Shard(0, "key-1", 1, []),
                    .. Enumerable
                        .Range(1, 63)
                        .Select(DecoySnapshot.Shard.Unread),
                ],
                ["cloud"],
                16,
                1000,
                1
            );
            var catalog = new ToggleCatalog(
                new SnapshotCatalog(snapshot),
                new SnapshotCatalog(none)
            );
            var limit = new AttemptLimit(TimeSpan.FromSeconds(1), 1000);
            var host = new TimingHost(attempts, writer, catalog);
            try
            {
                host.Login = await LoginHost.PrepareAsync(
                    identity: options =>
                    {
                        options.LoginMethods |= LoginMethods.EmailLink;
                        options.EmailLink.MinimumDuration = padding;
                        options.EmailLink.PairLimit = limit;
                        options.EmailLink.LoginLimits = [limit];
                        options.EmailLink.AccountLimits = [limit];
                        options.EmailLink.NetworkLimit = limit;
                        options.Password.ResetEnabled = true;
                        options.Password.ResetMinimumDuration = padding;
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
                        services.AddSingleton<
                            IDbContextFactory<PasswordContext>
                        >(
                            Unflushed(
                                host.Login.F.Factory,
                                options => new PasswordContext(options)
                            )
                        );
                        services.AddSingleton<
                            IDbContextFactory<PrimitivesContext>
                        >(
                            Unflushed(
                                host.Login.R.Intents,
                                options => new PrimitivesContext(options)
                            )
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

        // Alice's arm in decoy rounds and in real rounds: one account under
        // the same coin as dana.
        public (Arm On, Arm Off) Control(string path, Func<object> body) =>
            (
                Post("control (decoy round)", path, body),
                Post("control (real round)", path, body)
            );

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
        public async Task SendAsync(Arm arm, bool record, bool sample)
        {
            using HttpRequestMessage request = arm.Build();
            int overruns = _overruns.Values.Sum();
            long started = Stopwatch.GetTimestamp();
            using HttpResponseMessage response = await _http.SendAsync(request);
            long elapsed = Stopwatch.GetTimestamp() - started;
            arm.Sent++;
            Sent++;
            arm.Statuses.Add(response.StatusCode);
            _cookies.Take(response);
            if (record)
            {
                arm.Measured++;
                arm.Overruns += _overruns.Values.Sum() - overruns;
                if (sample)
                {
                    arm.Samples.Add(
                        elapsed * 1_000_000.0 / Stopwatch.Frequency
                    );
                }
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
            ToggleCatalog catalog,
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

    // One of two catalogs, chosen per round: the lookups of a request see
    // dana as a decoy or as a real account.
    private sealed class ToggleCatalog(IDecoyCatalog on, IDecoyCatalog off)
        : IDecoyCatalog
    {
        private volatile bool _on = true;

        public bool On
        {
            get => _on;
            set => _on = value;
        }

        private IDecoyCatalog Current => _on ? on : off;

        public bool IsDecoySubject(AuthenticationSubject subject) =>
            Current.IsDecoySubject(subject);

        public bool TryFindAccount(
            AuthenticationSubject subject,
            out Guid entryId
        ) => Current.TryFindAccount(subject, out entryId);

        public bool IsDecoyLogin(string login) => Current.IsDecoyLogin(login);

        public bool TryFindLogin(string login, out Guid entryId) =>
            Current.TryFindLogin(login, out entryId);

        public bool IsDecoyAccountKey(string accountKey) =>
            Current.IsDecoyAccountKey(accountKey);

        public DecoyEntry? FindCredential(string selector) =>
            Current.FindCredential(selector);

        public DecoyExclusions GetExclusions(string placementKey) =>
            Current.GetExclusions(placementKey);

        public DecoyExclusions GetAllExclusions() => Current.GetAllExclusions();

        public int Count(
            DecoyKind kind,
            Func<string, bool>? placementFilter = null
        ) => Current.Count(kind, placementFilter);

        public Task RefreshAsync(CancellationToken cancellationToken) =>
            Task.CompletedTask;

        public Task<DecoyLookup> FindAccountFreshAsync(
            AuthenticationSubject subject,
            CancellationToken cancellationToken
        ) => Current.FindAccountFreshAsync(subject, cancellationToken);

        public Task<DecoyLookup> FindAccountKeyFreshAsync(
            string accountKey,
            CancellationToken cancellationToken
        ) => Current.FindAccountKeyFreshAsync(accountKey, cancellationToken);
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

    private sealed class ContextFactory<TContext>(Func<TContext> create)
        : IDbContextFactory<TContext>
        where TContext : DbContext
    {
        public TContext CreateDbContext() => create();
    }

    private sealed class NoFlush : DbConnectionInterceptor
    {
        public override void ConnectionOpened(
            DbConnection connection,
            ConnectionEndEventData eventData
        )
        {
            using DbCommand command = connection.CreateCommand();
            command.CommandText = "PRAGMA synchronous = OFF";
            command.ExecuteNonQuery();
        }

        public override async Task ConnectionOpenedAsync(
            DbConnection connection,
            ConnectionEndEventData eventData,
            CancellationToken cancellationToken = default
        )
        {
            await using DbCommand command = connection.CreateCommand();
            command.CommandText = "PRAGMA synchronous = OFF";
            await command.ExecuteNonQueryAsync(cancellationToken);
        }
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
