// Open-loop HTTP load generator for the Tasselli benchmarks.
//
// Requests are scheduled at a constant arrival rate. Latency is measured from
// the scheduled send time, so a slow server or a busy generator shows up as
// latency instead of as fewer requests (no coordinated omission). Every
// sample is kept and percentiles are exact.
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading.Channels;

namespace Tasselli.Benchmarks.LoadGen;

internal sealed record Options
{
    public string Url { get; init; } = "http://127.0.0.1:5080";
    public string Scenario { get; init; } = "empty";
    public string Mode { get; init; } = "open";
    public double Rate { get; init; } = 100;
    public double Duration { get; init; } = 30;
    public double Warmup { get; init; } = 5;
    public int Workers { get; init; } = 256;
    public int Conns { get; init; } = 64;
    public double Timeout { get; init; } = 10;
    public int Accounts { get; init; } = 1000;
    public int AccountBase { get; init; }
    public int Sessions { get; init; } = 64;
    public int Xff { get; init; }
    public bool Xfp { get; init; } = true;
    public string Password { get; init; } = "bench-password-0001";
    public string Client { get; init; } = "bench";
    public string Label { get; init; } = "";
    public string Path { get; init; } = "/bench/empty";
    public int Count { get; init; } = 2000;
    public string Cpus { get; init; } = "0-5,12-17";
    public double Relogin { get; init; } = 600;
    public string? Out { get; init; }

    public static Options Parse(string[] args)
    {
        var o = new Options();
        for (int i = 0; i < args.Length; i++)
        {
            string key = args[i].TrimStart('-');
            string value = i + 1 < args.Length ? args[++i] : "";
            double D() => double.Parse(value, CultureInfo.InvariantCulture);
            int I() => int.Parse(value, CultureInfo.InvariantCulture);
            o = key switch
            {
                "url" => o with { Url = value.TrimEnd('/') },
                "scenario" => o with { Scenario = value },
                "mode" => o with { Mode = value },
                "rate" => o with { Rate = D() },
                "duration" => o with { Duration = D() },
                "warmup" => o with { Warmup = D() },
                "workers" => o with { Workers = I() },
                "conns" => o with { Conns = I() },
                "timeout" => o with { Timeout = D() },
                "accounts" => o with { Accounts = I() },
                "account-base" => o with { AccountBase = I() },
                "sessions" => o with { Sessions = I() },
                "xff" => o with { Xff = I() },
                "xfp" => o with { Xfp = bool.Parse(value) },
                "password" => o with { Password = value },
                "client" => o with { Client = value },
                "label" => o with { Label = value },
                "path" => o with { Path = value },
                "count" => o with { Count = I() },
                "cpus" => o with { Cpus = value },
                "relogin" => o with { Relogin = D() },
                "out" => o with { Out = value },
                _ => throw new ArgumentException("Unknown option --" + key),
            };
        }
        if (o.Mode == "rtt")
        {
            o = o with { Conns = 1, Workers = 1 };
        }
        return o;
    }
}

internal readonly record struct Sample(
    long Latency,
    long Service,
    long Lag,
    int Status
);

internal readonly record struct Session(string Access, string Binding);

internal static class Program
{
    private static Options _o = new();
    private static HttpClient _http = null!;
    private static readonly List<string> Bindings = [];
    private static Session[] _sessions = [];
    private static long _connects;

    public static async Task<int> Main(string[] args)
    {
        if (args.Length > 0 && args[0] == "summarize")
        {
            Summarize.Print(args[1..]);
            return 0;
        }
        _o = Options.Parse(args);
        _http = NewClient(_o);
        try
        {
            await SetupAsync();
        }
        catch (Exception e)
        {
            await Console.Error.WriteLineAsync("setup: " + e.Message);
            return 2;
        }
        JsonObject result =
            _o.Mode == "rtt" ? await RunRttAsync() : await RunOpenAsync();
        result["config"] = JsonSerializer.SerializeToNode(
            _o with
            {
                Password = "",
            }
        );
        result["host"] = new JsonObject
        {
            ["hostname"] = Environment.MachineName,
            ["processorCount"] = Environment.ProcessorCount,
            ["runtime"] = Environment.Version.ToString(),
            ["serverGc"] = System.Runtime.GCSettings.IsServerGC,
            ["startedAtUtc"] = DateTime.UtcNow.ToString("O"),
        };
        string json = result.ToJsonString(
            new JsonSerializerOptions { WriteIndented = true }
        );
        if (_o.Out is not null)
        {
            await File.WriteAllTextAsync(_o.Out, json);
        }
        Summary(result);
        return 0;
    }

    private static HttpClient NewClient(Options o)
    {
        var handler = new SocketsHttpHandler
        {
            MaxConnectionsPerServer = o.Conns,
            PooledConnectionLifetime = Timeout.InfiniteTimeSpan,
            PooledConnectionIdleTimeout = TimeSpan.FromMinutes(5),
            UseCookies = false,
            UseProxy = false,
            AllowAutoRedirect = false,
            AutomaticDecompression = DecompressionMethods.None,
            ConnectTimeout = TimeSpan.FromSeconds(5),
            ConnectCallback = async (context, token) =>
            {
                Interlocked.Increment(ref _connects);
                var socket = new Socket(SocketType.Stream, ProtocolType.Tcp)
                {
                    NoDelay = true,
                };
                try
                {
                    await socket.ConnectAsync(context.DnsEndPoint, token);
                    return new NetworkStream(socket, ownsSocket: true);
                }
                catch
                {
                    socket.Dispose();
                    throw;
                }
            },
        };
        return new HttpClient(handler)
        {
            Timeout = TimeSpan.FromSeconds(o.Timeout),
            DefaultRequestVersion = HttpVersion.Version11,
            DefaultVersionPolicy = HttpVersionPolicy.RequestVersionExact,
        };
    }

    private static string Token() =>
        Convert
            .ToBase64String(RandomNumberGenerator.GetBytes(32))
            .TrimEnd('=')
            .Replace('+', '-')
            .Replace('/', '_');

    private static string Login(long i) =>
        "user"
        + (_o.AccountBase + i % Math.Max(_o.Accounts, 1)).ToString(
            "D6",
            CultureInfo.InvariantCulture
        )
        + "@bench.test";

    // Client address the app sees for request seq, from 198.18.0.0/15
    // (RFC 2544 benchmarking range).
    private static string? Forwarded(long seq)
    {
        if (_o.Xff <= 0)
        {
            return null;
        }
        long k = seq % _o.Xff;
        return $"198.{18 + ((k >> 16) & 1)}.{(k >> 8) & 255}.{k & 255}";
    }

    private static HttpRequestMessage Request(
        HttpMethod method,
        string path,
        object? body,
        long seq
    )
    {
        var request = new HttpRequestMessage(method, _o.Url + path);
        if (body is not null)
        {
            request.Content = new ByteArrayContent(
                JsonSerializer.SerializeToUtf8Bytes(body)
            );
            request.Content.Headers.ContentType = new("application/json");
        }
        if (_o.Xfp)
        {
            request.Headers.TryAddWithoutValidation("X-Forwarded-Proto", "https");
        }
        if (Forwarded(seq) is { } ip)
        {
            request.Headers.TryAddWithoutValidation("X-Forwarded-For", ip);
        }
        return request;
    }

    private static async Task<(int Status, string Body)> SendAsync(
        HttpRequestMessage request
    )
    {
        using (request)
        using (HttpResponseMessage response = await _http.SendAsync(request))
        {
            return (
                (int)response.StatusCode,
                await response.Content.ReadAsStringAsync()
            );
        }
    }

    // Native client bindings and, for the session scenarios, signed-in
    // sessions. None of this is measured.
    private static async Task SetupAsync()
    {
        if (_o.Scenario is "empty" or "path" or "honeypot")
        {
            return;
        }
        for (int i = 0; i < Math.Max(64, _o.Sessions); i++)
        {
            (int status, string body) = await SendAsync(
                Request(
                    HttpMethod.Post,
                    "/auth/session/native/" + _o.Client + "/context",
                    new { },
                    i
                )
            );
            if (status != 200)
            {
                throw new InvalidOperationException(
                    $"native context: {status} {Trim(body)}"
                );
            }
            using var json = JsonDocument.Parse(body);
            Bindings.Add(json.RootElement.GetProperty("binding").GetString()!);
        }
        if (_o.Scenario is "me" or "state")
        {
            await SignInAsync();
            if (_o.Relogin > 0)
            {
                _ = Task.Run(async () =>
                {
                    using var timer = new PeriodicTimer(
                        TimeSpan.FromSeconds(_o.Relogin)
                    );
                    while (await timer.WaitForNextTickAsync())
                    {
                        try
                        {
                            await SignInAsync();
                        }
                        catch (Exception e)
                        {
                            await Console.Error.WriteLineAsync("relogin: " + e.Message);
                        }
                    }
                });
            }
        }
    }

    private static async Task SignInAsync()
    {
        var sessions = new Session[_o.Sessions];
        for (int i = 0; i < _o.Sessions; i++)
        {
            string binding = Bindings[i % Bindings.Count];
            (int status, string body) = await SendAsync(
                LoginRequest(i, Login(i), _o.Password, binding)
            );
            if (status != 200)
            {
                throw new InvalidOperationException(
                    $"sign in {Login(i)}: {status} {Trim(body)}"
                );
            }
            using var json = JsonDocument.Parse(body);
            JsonElement value = json.RootElement.GetProperty("value");
            if (value.TryGetProperty("binding", out JsonElement rebound))
            {
                binding = rebound.GetString() ?? binding;
            }
            sessions[i] = new(
                value.GetProperty("accessToken").GetString()!,
                binding
            );
        }
        Volatile.Write(ref _sessions, sessions);
    }

    private static HttpRequestMessage LoginRequest(
        long seq,
        string login,
        string password,
        string binding
    )
    {
        HttpRequestMessage request = Request(
            HttpMethod.Post,
            "/auth/identity/login/native/password",
            new
            {
                login,
                password,
                requestId = Token(),
            },
            seq
        );
        request.Headers.TryAddWithoutValidation("X-Session-Binding", binding);
        return request;
    }

    private static HttpRequestMessage Build(long seq)
    {
        string Binding() => Bindings[(int)(seq % Bindings.Count)];
        HttpRequestMessage WithBinding(HttpRequestMessage request)
        {
            request.Headers.TryAddWithoutValidation("X-Session-Binding", Binding());
            return request;
        }
        switch (_o.Scenario)
        {
            case "empty":
            case "path":
                return Request(HttpMethod.Get, _o.Path, null, seq);
            case "honeypot":
                return Request(HttpMethod.Get, "/.env", null, seq);
            case "me":
            case "state":
            {
                Session[] sessions = Volatile.Read(ref _sessions);
                Session s = sessions[seq % sessions.Length];
                HttpRequestMessage request = Request(
                    HttpMethod.Get,
                    _o.Scenario == "me" ? "/auth/session/me" : "/auth/identity/state",
                    null,
                    seq
                );
                request.Headers.TryAddWithoutValidation(
                    "Authorization",
                    "Bearer " + s.Access
                );
                request.Headers.TryAddWithoutValidation(
                    "X-Session-Binding",
                    s.Binding
                );
                return request;
            }
            case "login":
                return LoginRequest(seq, Login(seq), _o.Password, Binding());
            case "login-wrong":
                return LoginRequest(
                    seq,
                    Login(seq),
                    _o.Password + "-wrong",
                    Binding()
                );
            case "login-unknown":
                return LoginRequest(
                    seq,
                    "nobody"
                        + (seq % 1_000_000).ToString(
                            "D6",
                            CultureInfo.InvariantCulture
                        )
                        + "@bench.test",
                    _o.Password,
                    Binding()
                );
            case "reset":
                return WithBinding(
                    Request(
                        HttpMethod.Post,
                        "/auth/identity/password-reset/native/request",
                        new { login = Login(seq) },
                        seq
                    )
                );
            case "email-link":
                return WithBinding(
                    Request(
                        HttpMethod.Post,
                        "/auth/identity/login/native/email-link",
                        new { login = Login(seq) },
                        seq
                    )
                );
            default:
                throw new ArgumentException("Unknown scenario " + _o.Scenario);
        }
    }

    private static async Task<Sample> SendOneAsync(long seq, long scheduled)
    {
        HttpRequestMessage request = Build(seq);
        long start = Stopwatch.GetTimestamp();
        int status = 0;
        try
        {
            using (request)
            using (
                HttpResponseMessage response = await _http.SendAsync(
                    request,
                    HttpCompletionOption.ResponseHeadersRead
                )
            )
            {
                await response.Content.CopyToAsync(Stream.Null);
                status = (int)response.StatusCode;
            }
        }
        catch (Exception e) when (e is HttpRequestException or TaskCanceledException or IOException)
        {
            status = 0;
        }
        long done = Stopwatch.GetTimestamp();
        return new(done - scheduled, done - start, start - scheduled, status);
    }

    private static async Task<JsonObject> RunOpenAsync()
    {
        long frequency = Stopwatch.Frequency;
        double interval = frequency / _o.Rate;
        long total = (long)((_o.Warmup + _o.Duration) * _o.Rate);
        long warmupCount = (long)(_o.Warmup * _o.Rate);
        var channel = Channel.CreateBounded<(long Seq, long Sched)>(
            new BoundedChannelOptions(1 << 16)
            {
                SingleWriter = true,
                SingleReader = false,
                FullMode = BoundedChannelFullMode.Wait,
            }
        );
        var results = new List<Sample>[_o.Workers];
        long transportErrors = 0;
        long start = Stopwatch.GetTimestamp() + frequency / 5;
        long measureFrom = start + (long)(warmupCount * interval);
        Task[] workers = new Task[_o.Workers];
        for (int w = 0; w < _o.Workers; w++)
        {
            int index = w;
            results[index] = new((int)(total / _o.Workers) + 16);
            workers[w] = Task.Run(async () =>
            {
                await foreach ((long seq, long sched) in channel.Reader.ReadAllAsync())
                {
                    Sample s = await SendOneAsync(seq, sched);
                    if (s.Status == 0)
                    {
                        Interlocked.Increment(ref transportErrors);
                    }
                    if (sched >= measureFrom)
                    {
                        results[index].Add(s);
                    }
                }
            });
        }

        CpuSnapshot cpuBefore = CpuSnapshot.Read(_o.Cpus);
        long blocked = 0;
        long connectsBefore = Interlocked.Read(ref _connects);
        TimeSpan gcPauseBefore = GC.GetTotalPauseDuration();
        // The scheduler runs on its own thread so pool starvation cannot
        // delay it; sleeping to 1 ms early then spinning keeps it precise.
        var scheduler = new Thread(() =>
        {
            for (long i = 0; i < total; i++)
            {
                long sched = start + (long)(i * interval);
                while (true)
                {
                    long remaining = sched - Stopwatch.GetTimestamp();
                    if (remaining <= 0)
                    {
                        break;
                    }
                    if (remaining > frequency / 500)
                    {
                        Thread.Sleep(1);
                    }
                    else
                    {
                        Thread.SpinWait(20);
                    }
                }
                if (!channel.Writer.TryWrite((i, sched)))
                {
                    blocked++;
                    channel.Writer.WriteAsync((i, sched)).AsTask().GetAwaiter().GetResult();
                }
                if (i == warmupCount)
                {
                    cpuBefore = CpuSnapshot.Read(_o.Cpus);
                    connectsBefore = Interlocked.Read(ref _connects);
                    gcPauseBefore = GC.GetTotalPauseDuration();
                }
            }
        })
        {
            IsBackground = true,
            Priority = ThreadPriority.Highest,
            Name = "scheduler",
        };
        scheduler.Start();
        await Task.Run(scheduler.Join);
        long end = Stopwatch.GetTimestamp();
        CpuSnapshot cpuAfter = CpuSnapshot.Read(_o.Cpus);
        long connectsAfter = Interlocked.Read(ref _connects);
        TimeSpan gcPause = GC.GetTotalPauseDuration() - gcPauseBefore;
        channel.Writer.Complete();
        await Task.WhenAll(workers);
        long drained = Stopwatch.GetTimestamp();

        List<Sample> all = [.. results.SelectMany(r => r)];
        double seconds = (end - measureFrom) / (double)frequency;
        JsonObject report = Report(all, seconds);
        report["scheduleBlocked"] = blocked;
        report["drainSeconds"] = (drained - end) / (double)frequency;
        report["transportErrorsIncludingWarmup"] = transportErrors;
        report["newConnections"] = connectsAfter - connectsBefore;
        report["connReuseRatio"] =
            all.Count == 0 ? 0 : 1 - (connectsAfter - connectsBefore) / (double)all.Count;
        report["generator"] = CpuSnapshot.Stats(cpuBefore, cpuAfter, seconds, gcPause);
        return report;
    }

    private static async Task<JsonObject> RunRttAsync()
    {
        for (int i = 0; i < 50; i++)
        {
            await SendOneAsync(i, Stopwatch.GetTimestamp());
        }
        CpuSnapshot before = CpuSnapshot.Read(_o.Cpus);
        long connectsBefore = Interlocked.Read(ref _connects);
        TimeSpan gcPauseBefore = GC.GetTotalPauseDuration();
        long t0 = Stopwatch.GetTimestamp();
        var all = new List<Sample>(_o.Count);
        for (int i = 0; i < _o.Count; i++)
        {
            all.Add(await SendOneAsync(i, Stopwatch.GetTimestamp()));
        }
        double seconds = (Stopwatch.GetTimestamp() - t0) / (double)Stopwatch.Frequency;
        JsonObject report = Report(all, seconds);
        long connects = Interlocked.Read(ref _connects) - connectsBefore;
        report["newConnections"] = connects;
        report["connReuseRatio"] = 1 - connects / (double)Math.Max(all.Count, 1);
        report["generator"] = CpuSnapshot.Stats(
            before,
            CpuSnapshot.Read(_o.Cpus),
            seconds,
            GC.GetTotalPauseDuration() - gcPauseBefore
        );
        return report;
    }

    private static JsonObject Report(List<Sample> all, double seconds)
    {
        var statuses = new JsonObject();
        foreach (IGrouping<int, Sample> group in all.GroupBy(s => s.Status).OrderBy(g => g.Key))
        {
            statuses[group.Key.ToString(CultureInfo.InvariantCulture)] = group.Count();
        }
        var byStatus = new JsonObject();
        foreach (IGrouping<int, Sample> group in all.GroupBy(s => s.Status).OrderBy(g => g.Key))
        {
            byStatus[group.Key.ToString(CultureInfo.InvariantCulture)] = Dist(
                [.. group.Select(s => s.Latency)]
            );
        }
        return new JsonObject
        {
            ["requests"] = all.Count,
            ["seconds"] = seconds,
            ["achievedRate"] = all.Count / seconds,
            ["statuses"] = statuses,
            ["latencyMs"] = Dist([.. all.Select(s => s.Latency)]),
            ["latencyMsByStatus"] = byStatus,
            ["serviceMs"] = Dist([.. all.Select(s => s.Service)]),
            ["sendLagMs"] = Dist([.. all.Select(s => s.Lag)]),
        };
    }

    private static JsonObject Dist(long[] values)
    {
        Array.Sort(values);
        double scale = 1000.0 / Stopwatch.Frequency;
        double P(double p) =>
            values.Length == 0
                ? 0
                : values[(int)Math.Round(p / 100 * (values.Length - 1))] * scale;
        return new JsonObject
        {
            ["count"] = values.Length,
            ["mean"] = values.Length == 0 ? 0 : values.Average() * scale,
            ["min"] = P(0),
            ["p50"] = P(50),
            ["p90"] = P(90),
            ["p95"] = P(95),
            ["p99"] = P(99),
            ["p99.9"] = P(99.9),
            ["max"] = P(100),
        };
    }

    private static void Summary(JsonObject r)
    {
        JsonNode lat = r["latencyMs"]!;
        JsonNode lag = r["sendLagMs"]!;
        JsonNode gen = r["generator"]!;
        Console.WriteLine(
            string.Create(
                CultureInfo.InvariantCulture,
                $"requests={r["requests"]} rate={(double)r["achievedRate"]!:F1}/s statuses={r["statuses"]!.ToJsonString()} reuse={(double)r["connReuseRatio"]!:F4}"
            )
        );
        Console.WriteLine(
            string.Create(
                CultureInfo.InvariantCulture,
                $"latency ms p50={(double)lat["p50"]!:F3} p95={(double)lat["p95"]!:F3} p99={(double)lat["p99"]!:F3} max={(double)lat["max"]!:F3} | send lag ms p99={(double)lag["p99"]!:F3} max={(double)lag["max"]!:F3}"
            )
        );
        Console.WriteLine(
            string.Create(
                CultureInfo.InvariantCulture,
                $"generator cpu set busy={(double?)gen["cpuSetBusyPercent"] ?? 0:F2}% steal={(double?)gen["cpuSetStealPercent"] ?? 0:F3}% process cores={(double)gen["processCpuCores"]!:F3} gc pause ms={(double)gen["gcPauseMs"]!:F1}"
            )
        );
    }

    private static string Trim(string value) =>
        value.Length > 300 ? value[..300] : value;
}

// /proc/stat counters of the generator's CPU set and this process's CPU time.
internal sealed class CpuSnapshot
{
    private readonly Dictionary<int, ulong[]> _cpus = [];
    private TimeSpan _process;
    private long _timestamp;

    public static CpuSnapshot Read(string list)
    {
        var snapshot = new CpuSnapshot
        {
            _process = Process.GetCurrentProcess().TotalProcessorTime,
            _timestamp = Stopwatch.GetTimestamp(),
        };
        HashSet<int> wanted = ParseList(list);
        if (!File.Exists("/proc/stat"))
        {
            return snapshot;
        }
        foreach (string line in File.ReadLines("/proc/stat"))
        {
            if (!line.StartsWith("cpu", StringComparison.Ordinal) || line.StartsWith("cpu ", StringComparison.Ordinal))
            {
                continue;
            }
            string[] fields = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (
                int.TryParse(fields[0].AsSpan(3), CultureInfo.InvariantCulture, out int n)
                && wanted.Contains(n)
            )
            {
                snapshot._cpus[n] = [.. fields.Skip(1).Take(8).Select(x => ulong.Parse(x, CultureInfo.InvariantCulture))];
            }
        }
        return snapshot;
    }

    public static JsonObject Stats(CpuSnapshot before, CpuSnapshot after, double seconds, TimeSpan gcPause)
    {
        double busy = 0, steal = 0, total = 0;
        var perCpu = new JsonObject();
        foreach ((int n, ulong[] a) in after._cpus.OrderBy(p => p.Key))
        {
            if (!before._cpus.TryGetValue(n, out ulong[]? b) || a.Length < 8)
            {
                continue;
            }
            double t = 0;
            for (int i = 0; i < 8; i++)
            {
                t += a[i] - b[i];
            }
            double idle = (a[3] - b[3]) + (a[4] - b[4]);
            busy += t - idle;
            steal += a[7] - b[7];
            total += t;
            perCpu[n.ToString(CultureInfo.InvariantCulture)] = t > 0 ? Math.Round((t - idle) / t * 100, 2) : 0;
        }
        double wall = (after._timestamp - before._timestamp) / (double)Stopwatch.Frequency;
        return new JsonObject
        {
            ["cpuSetBusyPercent"] = total > 0 ? busy / total * 100 : null,
            ["cpuSetStealPercent"] = total > 0 ? steal / total * 100 : null,
            ["cpuBusyPercentPerCpu"] = perCpu,
            ["processCpuCores"] = wall > 0 ? (after._process - before._process).TotalSeconds / wall : 0,
            ["gcPauseMs"] = gcPause.TotalMilliseconds,
            ["measuredSeconds"] = seconds,
        };
    }

    private static HashSet<int> ParseList(string list)
    {
        var set = new HashSet<int>();
        foreach (string part in list.Split(',', StringSplitOptions.RemoveEmptyEntries))
        {
            string[] range = part.Split('-');
            int lo = int.Parse(range[0], CultureInfo.InvariantCulture);
            int hi = range.Length > 1 ? int.Parse(range[1], CultureInfo.InvariantCulture) : lo;
            for (int i = lo; i <= hi; i++)
            {
                set.Add(i);
            }
        }
        return set;
    }
}

// summarize <result.json>...: groups runs by label without the trailing
// "-r<N>" and prints, per group, the median and coefficient of variation of
// p50 and p95 across runs, the generator's CPU and steal, and the send lag.
internal static class Summarize
{
    public static void Print(string[] files)
    {
        var groups = new SortedDictionary<string, List<JsonNode>>(StringComparer.Ordinal);
        foreach (string file in files)
        {
            JsonNode node = JsonNode.Parse(File.ReadAllText(file))!;
            string label = (string?)node["config"]?["Label"] ?? Path.GetFileNameWithoutExtension(file);
            int cut = label.LastIndexOf("-r", StringComparison.Ordinal);
            string key = cut > 0 && int.TryParse(label.AsSpan(cut + 2), CultureInfo.InvariantCulture, out _) ? label[..cut] : label;
            if (!groups.TryGetValue(key, out List<JsonNode>? list))
            {
                groups[key] = list = [];
            }
            list.Add(node);
        }
        Console.WriteLine("group | runs | rate | p50 median ms | p50 CV % | p95 median ms | p95 CV % | p99 median ms | statuses | gen busy % | gen steal % | gen cores | lag p99 max ms | reuse min");
        foreach ((string key, List<JsonNode> runs) in groups)
        {
            double[] p50 = [.. runs.Select(r => (double)r["latencyMs"]!["p50"]!)];
            double[] p95 = [.. runs.Select(r => (double)r["latencyMs"]!["p95"]!)];
            double[] p99 = [.. runs.Select(r => (double)r["latencyMs"]!["p99"]!)];
            var statuses = new SortedDictionary<string, long>(StringComparer.Ordinal);
            foreach (JsonNode r in runs)
            {
                foreach ((string code, JsonNode? count) in r["statuses"]!.AsObject())
                {
                    statuses[code] = statuses.GetValueOrDefault(code) + (long)count!;
                }
            }
            Console.WriteLine(string.Create(CultureInfo.InvariantCulture,
                $"{key} | {runs.Count} | {runs.Average(r => (double)r["achievedRate"]!):F0} | {Median(p50):F3} | {Cv(p50):F1} | {Median(p95):F3} | {Cv(p95):F1} | {Median(p99):F3} | {string.Join(" ", statuses.Select(p => p.Key + ":" + p.Value))} | {runs.Average(r => (double?)r["generator"]!["cpuSetBusyPercent"] ?? 0):F1} | {runs.Max(r => (double?)r["generator"]!["cpuSetStealPercent"] ?? 0):F3} | {runs.Average(r => (double)r["generator"]!["processCpuCores"]!):F2} | {runs.Max(r => (double)r["sendLagMs"]!["p99"]!):F3} | {runs.Min(r => (double)r["connReuseRatio"]!):F4}"));
        }
    }

    private static double Median(double[] values)
    {
        double[] sorted = [.. values.Order()];
        int n = sorted.Length;
        return n == 0 ? 0 : n % 2 == 1 ? sorted[n / 2] : (sorted[n / 2 - 1] + sorted[n / 2]) / 2;
    }

    // Sample standard deviation over the mean, in percent.
    private static double Cv(double[] values)
    {
        if (values.Length < 2)
        {
            return 0;
        }
        double mean = values.Average();
        double variance = values.Sum(v => (v - mean) * (v - mean)) / (values.Length - 1);
        return Math.Sqrt(variance) / mean * 100;
    }
}
