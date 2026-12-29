using System.Collections.Concurrent;
using System.Security.Cryptography;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Security.Detection;
using Tasselli.Authentication.AspNetCore;

namespace Tasselli.Integrations.Tests;

public sealed class SignedCallFileTests : IDisposable
{
    private readonly string _folder = Directory
        .CreateTempSubdirectory("tasselli-calls-")
        .FullName;

    private readonly StepClock _clock = new();
    private readonly Records _log = new();
    private readonly Signals _signals = new();

    public void Dispose()
    {
        _log.Dispose();
        Directory.Delete(_folder, recursive: true);
    }

    [Fact]
    public async Task The_start_reads_the_files_and_logs_the_ids()
    {
        (string secret, string key) = SignedCallTestKeys.New();
        var signer = new SignedCallPrivateKeyFile("edge", Write("key", secret));
        var roots = new SignedCallRootsFile(
            "orders-eu",
            Write("roots", SignedCallTestCertificates.Pem("ca", true))
        );
        SignedCallPublicKeys keys = Keys(
            ("edge", Write("edge", key)),
            ("billing", Write("billing", "none\n"))
        );

        using SignedCallFileWatch caller = await StartAsync(signer, roots);
        using SignedCallFileWatch receiver = await StartAsync([.. keys.Files]);

        Assert.NotNull(keys.Find(signer.Key.KeyId));
        Assert.Equal(
            [
                "Signed calls use these keys: "
                    + signer.Key.KeyId
                    + "; orders-eu roots: "
                    + Assert
                        .Single(roots.Roots)
                        .GetCertHashString(HashAlgorithmName.SHA256),
                "Signed calls use these keys: "
                    + signer.Key.KeyId
                    + "; billing: none",
            ],
            _log.Of(LogLevel.Information)
        );
        Assert.Empty(_log.Of(LogLevel.Error));
    }

    [Fact]
    public async Task A_fault_stops_the_start_and_names_the_path_and_the_line()
    {
        string path = Path.Combine(_folder, "key");
        await RefusedAsync("missing", path);
        await RefusedAsync("cannot be read", _folder);
        await RefusedAsync("cannot be read", "");
        Write("key", "");
        await RefusedAsync("empty", path);
        Write("key", new string('\n', 4097));
        await RefusedAsync("more than 4096 bytes", path);
        Write("key", SignedCallTestKeys.New().Public + "MIIsecret");
        string message = await RefusedAsync("line 5", path);
        Assert.Contains(path, message, StringComparison.Ordinal);
        Assert.DoesNotContain("MII", message, StringComparison.Ordinal);

        async Task<string> RefusedAsync(string reason, string file)
        {
            InvalidOperationException error =
                await Assert.ThrowsAsync<InvalidOperationException>(() =>
                    StartAsync([.. Keys(("edge", file)).Files])
                );
            Assert.Contains(reason, error.Message, StringComparison.Ordinal);
            return error.Message;
        }
    }

    [Fact]
    public async Task A_file_of_4_KiB_is_read()
    {
        string key = SignedCallTestKeys.New().Public;
        SignedCallPublicKeys keys = Keys(
            ("edge", Write("edge", key.PadRight(4096, '\n')))
        );

        using SignedCallFileWatch watch = await StartAsync([.. keys.Files]);

        Assert.StartsWith("edge/", keys.Files[0].Describe());
    }

    [Fact]
    public async Task A_key_that_two_callers_have_stops_the_start()
    {
        string key = SignedCallTestKeys.New().Public;
        SignedCallPublicKeys keys = Keys(
            ("edge", Write("edge", key)),
            ("billing", Write("billing", key))
        );

        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                StartAsync([.. keys.Files])
            );

        Assert.Contains(
            "another caller",
            error.Message,
            StringComparison.Ordinal
        );
    }

    // A rename of another file over the path, and a write in place.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_new_key_comes_into_use_after_two_equal_reads(
        bool rename
    )
    {
        (string oldSecret, string oldKey) = SignedCallTestKeys.New();
        (string newSecret, string newKey) = SignedCallTestKeys.New();
        string path = Write("edge", oldKey);
        SignedCallPublicKeys keys = Keys(("edge", path));
        var signer = new SignedCallPrivateKeyFile(
            "edge",
            Write("key", oldSecret)
        );
        string oldId = IdOf(oldSecret);
        string newId = IdOf(newSecret);
        using SignedCallFileWatch watch = await StartAsync([
            signer,
            .. keys.Files,
        ]);

        if (rename)
        {
            File.Move(Write("edge.new", oldKey + newKey), path, true);
        }
        else
        {
            Write("edge", oldKey + newKey);
        }
        Write("key", newSecret);
        Task check = watch.CheckAsync(default);
        Assert.Null(keys.Find(newId));
        Assert.Equal(oldId, signer.Key.KeyId);
        await FinishAsync(check);

        Assert.NotNull(keys.Find(oldId));
        Assert.NotNull(keys.Find(newId));
        Assert.Equal(newId, signer.Key.KeyId);

        Write("edge", newKey);
        await FinishAsync(watch.CheckAsync(default));

        Assert.Null(keys.Find(oldId));
        Assert.NotNull(keys.Find(newId));
        Assert.Equal(
            [
                $"Signed calls use these keys: {oldId}; {oldId}",
                $"Signed calls use these keys: {newId}; {oldId}, {newId}",
                $"Signed calls use these keys: {newId}; {newId}",
            ],
            _log.Of(LogLevel.Information)
        );
    }

    [Fact]
    public async Task A_file_that_is_still_being_written_is_not_used()
    {
        (_, string first) = SignedCallTestKeys.New();
        (string secondSecret, string second) = SignedCallTestKeys.New();
        (string thirdSecret, string third) = SignedCallTestKeys.New();
        SignedCallPublicKeys keys = Keys(("edge", Write("edge", first)));
        using SignedCallFileWatch watch = await StartAsync([.. keys.Files]);
        string before = keys.Files[0].Describe();

        // Whole and without a fault, but only the first of two keys.
        Write("edge", second);
        Task check = watch.CheckAsync(default);
        Write("edge", second + third);
        await FinishAsync(check);

        Assert.Equal(before, keys.Files[0].Describe());
        Assert.Empty(_log.Of(LogLevel.Error));

        await FinishAsync(watch.CheckAsync(default));

        Assert.NotNull(keys.Find(IdOf(secondSecret)));
        Assert.NotNull(keys.Find(IdOf(thirdSecret)));
    }

    [Fact]
    public async Task None_locks_a_running_caller_out()
    {
        (string secret, string key) = SignedCallTestKeys.New();
        SignedCallPublicKeys keys = Keys(("edge", Write("edge", key)));
        using SignedCallFileWatch watch = await StartAsync([.. keys.Files]);

        Write("edge", "none");
        await FinishAsync(watch.CheckAsync(default));

        Assert.Null(keys.Find(IdOf(secret)));
        Assert.Equal(
            "Signed calls use these keys: edge: none",
            _log.Of(LogLevel.Information)[^1]
        );
    }

    [Fact]
    public async Task A_fault_keeps_the_keys_and_is_reported_until_it_is_over()
    {
        (string secret, string key) = SignedCallTestKeys.New();
        string path = Write("edge", key);
        SignedCallPublicKeys keys = Keys(("edge", path));
        var roots = new SignedCallRootsFile(
            "orders-eu",
            Write("roots", SignedCallTestCertificates.Pem("ca", true))
        );
        using SignedCallFileWatch watch = await StartAsync([
            .. keys.Files,
            roots,
        ]);

        File.Delete(path);
        File.Delete(roots.Path);
        await FinishAsync(watch.CheckAsync(default));
        await FinishAsync(watch.CheckAsync(default));

        Assert.NotNull(keys.Find(IdOf(secret)));
        Assert.Single(roots.Roots);
        Assert.Equal(2, _log.Of(LogLevel.Error).Length);
        Assert.Contains(
            path,
            _log.Of(LogLevel.Error)[0],
            StringComparison.Ordinal
        );
        Assert.Empty(_signals.Written);

        // Another fault is news, but the hour of the signal goes on.
        Write("edge", "hello");
        _clock.Advance(TimeSpan.FromMinutes(30));
        await FinishAsync(watch.CheckAsync(default));
        Assert.Equal(3, _log.Of(LogLevel.Error).Length);
        _clock.Advance(TimeSpan.FromMinutes(30));
        await FinishAsync(watch.CheckAsync(default));

        // The roots again after their hour; the signal is for the key file.
        Assert.Equal(4, _log.Of(LogLevel.Error).Length);
        SecuritySignal signal = Assert.Single(_signals.Written);
        Assert.Equal("tasselli.signed-call.keys", signal.Rule);
        Assert.Equal(SecuritySeverity.Medium, signal.Severity);
        Assert.Contains("line 1", signal.Detail, StringComparison.Ordinal);

        _clock.Advance(TimeSpan.FromHours(1));
        await FinishAsync(watch.CheckAsync(default));
        Assert.Equal(6, _log.Of(LogLevel.Error).Length);
        Assert.Single(_signals.Written);

        // The same content is good again: the log shows the keys once more.
        Write("edge", key);
        int entries = _log.Of(LogLevel.Information).Length;
        await FinishAsync(watch.CheckAsync(default));
        Assert.Equal(entries + 1, _log.Of(LogLevel.Information).Length);
    }

    [Fact]
    public async Task A_key_that_another_caller_has_is_refused_while_running()
    {
        (string edgeSecret, string edge) = SignedCallTestKeys.New();
        (string billingSecret, string billing) = SignedCallTestKeys.New();
        SignedCallPublicKeys keys = Keys(
            ("edge", Write("edge", edge)),
            ("billing", Write("billing", billing))
        );
        using SignedCallFileWatch watch = await StartAsync([.. keys.Files]);

        Write("billing", billing + edge);
        await FinishAsync(watch.CheckAsync(default));

        Assert.Null(keys.Find(IdOf(edgeSecret, "billing")));
        Assert.NotNull(keys.Find(IdOf(billingSecret, "billing")));
        Assert.Contains(
            "another caller",
            Assert.Single(_log.Of(LogLevel.Error)),
            StringComparison.Ordinal
        );

        // The key moves: the other caller gives it up.
        Write("edge", "none");
        await FinishAsync(watch.CheckAsync(default));

        Assert.Null(keys.Find(IdOf(edgeSecret)));
        Assert.NotNull(keys.Find(IdOf(edgeSecret, "billing")));
    }

    [Theory]
    [InlineData(UnixFileMode.GroupWrite)]
    [InlineData(UnixFileMode.OtherWrite)]
    public async Task A_file_that_others_can_write_is_a_fault_until_repaired(
        UnixFileMode others
    )
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }
        (string secret, string key) = SignedCallTestKeys.New();
        string path = Write("edge", key);
        const UnixFileMode owner =
            UnixFileMode.UserRead | UnixFileMode.UserWrite;
        SignedCallPublicKeys keys = Keys(("edge", path));
        using SignedCallFileWatch watch = await StartAsync([.. keys.Files]);

        // The content is still the one in use.
        File.SetUnixFileMode(path, owner | others);
        await FinishAsync(watch.CheckAsync(default));

        Assert.NotNull(keys.Find(IdOf(secret)));
        Assert.Contains(
            "can write",
            Assert.Single(_log.Of(LogLevel.Error)),
            StringComparison.Ordinal
        );
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            StartAsync([.. Keys(("edge", path)).Files])
        );

        File.SetUnixFileMode(path, owner);
        await FinishAsync(watch.CheckAsync(default));
        _clock.Advance(TimeSpan.FromHours(2));
        await FinishAsync(watch.CheckAsync(default));

        Assert.Single(_log.Of(LogLevel.Error));
        Assert.Empty(_signals.Written);
        Assert.Equal(2, _log.Of(LogLevel.Information).Length);
    }

    [Fact]
    public async Task A_private_key_that_others_can_read_is_a_warning()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }
        string path = Write("key", SignedCallTestKeys.New().Private);
        string open = Write("edge", SignedCallTestKeys.New().Public);
        const UnixFileMode owner =
            UnixFileMode.UserRead | UnixFileMode.UserWrite;
        File.SetUnixFileMode(path, owner | UnixFileMode.OtherRead);
        File.SetUnixFileMode(open, owner | UnixFileMode.OtherRead);

        using SignedCallFileWatch watch = await StartAsync(
            new SignedCallPrivateKeyFile("edge", path),
            Keys(("other", open)).Files[0]
        );
        await FinishAsync(watch.CheckAsync(default));

        Assert.Contains(
            path,
            Assert.Single(_log.Of(LogLevel.Warning)),
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task The_ids_are_logged_once_a_day()
    {
        SignedCallPublicKeys keys = Keys(
            ("edge", Write("edge", SignedCallTestKeys.New().Public))
        );
        using SignedCallFileWatch watch = await StartAsync([.. keys.Files]);

        _clock.Advance(TimeSpan.FromHours(23));
        await watch.CheckAsync(default);
        Assert.Single(_log.Of(LogLevel.Information));
        _clock.Advance(TimeSpan.FromHours(1));
        await watch.CheckAsync(default);
        await watch.CheckAsync(default);

        Assert.Equal(2, _log.Of(LogLevel.Information).Length);
    }

    // The service itself: a minute, then five seconds. A log that throws does
    // not end it.
    [Fact]
    public async Task The_service_reads_every_minute()
    {
        (string secret, string key) = SignedCallTestKeys.New();
        string path = Write("edge", SignedCallTestKeys.New().Public);
        SignedCallPublicKeys keys = Keys(("edge", path));
        using SignedCallFileWatch watch = await StartAsync([.. keys.Files]);
        await watch.StartAsync(default);
        try
        {
            _log.Throws = true;
            File.Delete(path);
            await StepAsync(SignedCallFileWatch.Interval);
            await StepAsync(SignedCallFileWatch.Confirmation);
            _log.Throws = false;
            Write("edge", key);
            await StepAsync(SignedCallFileWatch.Interval);
            await StepAsync(SignedCallFileWatch.Confirmation);
            await TimersAsync();

            Assert.NotNull(keys.Find(IdOf(secret)));
        }
        finally
        {
            await watch.StopAsync(default);
        }

        async Task StepAsync(TimeSpan by)
        {
            await TimersAsync();
            _clock.Advance(by);
        }

        // Waits for the service to wait: the time limit is only a guard.
        async Task TimersAsync()
        {
            using var guard = new CancellationTokenSource(
                TimeSpan.FromMinutes(1)
            );
            while (_clock.Timers == 0)
            {
                await Task.Delay(1, guard.Token);
            }
        }
    }

    [Fact]
    public async Task Calls_go_on_while_the_key_changes()
    {
        (string oldSecret, string oldKey) = SignedCallTestKeys.New();
        (string newSecret, string newKey) = SignedCallTestKeys.New();
        SignedCallPublicKeys keys = Keys(("edge", Write("edge", oldKey)));
        var signer = new SignedCallPrivateKeyFile(
            "edge",
            Write("key", oldSecret)
        );
        using SignedCallFileWatch watch = await StartAsync([
            signer,
            .. keys.Files,
        ]);
        using var stop = new CancellationTokenSource();
        int calls = 0;
        Task[] callers =
        [
            .. Enumerable
                .Range(0, 4)
                .Select(_ =>
                    Task.Run(() =>
                    {
                        while (!stop.IsCancellationRequested)
                        {
                            Call(signer, keys);
                            Interlocked.Increment(ref calls);
                        }
                    })
                ),
        ];

        await SomeAsync();
        Write("edge", oldKey + newKey);
        await FinishAsync(watch.CheckAsync(default));
        await SomeAsync();
        Write("key", newSecret);
        await FinishAsync(watch.CheckAsync(default));
        await SomeAsync();
        await stop.CancelAsync();
        await Task.WhenAll(callers);

        // The last step, once no call with the old key is under way.
        Write("edge", newKey);
        await FinishAsync(watch.CheckAsync(default));
        Call(signer, keys);
        Assert.Null(keys.Find(IdOf(oldSecret)));

        async Task SomeAsync()
        {
            int target = Volatile.Read(ref calls) + 50;
            while (
                Volatile.Read(ref calls) < target
                && !callers.Any(caller => caller.IsCompleted)
            )
            {
                await Task.Delay(1);
            }
        }
    }

    private static void Call(
        SignedCallPrivateKeyFile signer,
        SignedCallPublicKeys keys
    )
    {
        SignedCallHeaders headers = SignedCallFormat.Sign(
            signer.Key,
            "GET",
            "/orders",
            "orders-eu",
            Guid.NewGuid(),
            "acct-1042",
            SignedCallFormat.NoContext,
            [],
            DateTimeOffset.UtcNow,
            SignedCallFormat.NewRequestId()
        );
        Assert.True(
            SignedCallMessage.TryRead(
                "GET",
                "/orders",
                headers,
                out SignedCallMessage? message
            )
        );
        SignedCallPublicKey? key = keys.Find(message.Parameters.KeyId);
        Assert.NotNull(key);
        Assert.True(message.IsSignedBy(key));
    }

    private static string IdOf(string secret, string caller = "edge")
    {
        Assert.Null(
            SignedCallPem.ReadPrivateKey(
                System.Text.Encoding.ASCII.GetBytes(secret),
                caller,
                out SignedCallSigningKey? key
            )
        );
        return key!.KeyId;
    }

    private static SignedCallPublicKeys Keys(
        params (string Caller, string Path)[] callers
    ) =>
        new(
            callers.Select(caller =>
                KeyValuePair.Create(caller.Caller, caller.Path)
            )
        );

    private async Task<SignedCallFileWatch> StartAsync(
        params SignedCallFile[] files
    )
    {
        var watch = new SignedCallFileWatch(files, _clock, _log, _signals);
        await watch.StartingAsync(default);
        return watch;
    }

    // The part after the five seconds, if the check waits for them.
    private async Task FinishAsync(Task check)
    {
        _clock.Advance(SignedCallFileWatch.Confirmation);
        await check;
    }

    private string Write(string name, string text)
    {
        string path = Path.Combine(_folder, name);
        File.WriteAllText(path, text);
        if (!OperatingSystem.IsWindows())
        {
            // Whatever the umask is.
            File.SetUnixFileMode(
                path,
                UnixFileMode.UserRead | UnixFileMode.UserWrite
            );
        }
        return path;
    }

    private sealed class Records : ILogger<SignedCallFileWatch>, IDisposable
    {
        private readonly ConcurrentQueue<(LogLevel Level, string Text)> _all =
            new();

        public bool Throws { get; set; }

        public string[] Of(LogLevel level) =>
            [
                .. _all.Where(entry => entry.Level == level)
                    .Select(entry => entry.Text),
            ];

        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter
        )
        {
            if (Throws)
            {
                throw new InvalidOperationException("The log is broken.");
            }
            _all.Enqueue((logLevel, formatter(state, exception)));
        }

        public void Dispose() => _all.Clear();
    }

    private sealed class Signals : ISecuritySignalWriter
    {
        public List<SecuritySignal> Written { get; } = [];

        public bool TryWrite(SecuritySignal signal)
        {
            Written.Add(signal);
            return true;
        }
    }
}
