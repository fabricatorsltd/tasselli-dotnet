using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Routing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Security.Secrets;
using Tasselli.Application.Security.SignedCalls;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Infrastructure.Idempotency;

namespace Tasselli.Integrations.Tests;

// A second copy of one signed request.
public sealed class SignedCallRepeatTests : IAsyncLifetime, IAsyncDisposable
{
    private const string Target = "/orders";

    private readonly SignedCallReceiverFixture _host = new();
    private readonly Recorder _recorder = new();
    private RepeatContext? _database;
    private int _runs;

    public Task InitializeAsync()
    {
        _host.Options = options => options.MaximumCommandBytes = 64;
        _host.Map = Map;
        return Task.CompletedTask;
    }

    Task IAsyncLifetime.DisposeAsync() => DisposeAsync().AsTask();

    public async ValueTask DisposeAsync()
    {
        await _host.DisposeAsync();
        if (_database is not null)
        {
            await _database.Database.EnsureDeletedAsync();
            await _database.DisposeAsync();
        }
    }

    [Fact]
    public Task One_of_many_copies_runs() => CopiesAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task Server_one_of_many_copies_runs() => CopiesAsync(server: true);

    [Fact]
    public async Task A_copy_is_refused_also_when_the_first_one_failed()
    {
        await UseDatabaseAsync(server: false);
        await _host.StartAsync();
        Dictionary<string, string> call = _host.Sign("/fails", "DELETE");

        Assert.Equal(500, (await SendAsync(call, "/fails")).Status);
        SignedCallResponse copy = await SendAsync(call, "/fails");

        Assert.Equal(409, copy.Status);
        Assert.Contains(
            "\"SignedCalls.Repeated\"",
            copy.Body,
            StringComparison.Ordinal
        );
        Assert.Equal("no-store", copy.Headers["Cache-Control"]);
        Assert.Equal(1, _runs);
        Assert.Single(_host.Logs.Of(LogLevel.Warning), entry =>
            entry.Contains("arrived before", StringComparison.Ordinal)
        );
    }

    // Until the signature itself is too old. Nothing ties the row to the
    // person, or an erasure would let the copy run.
    [Fact]
    public async Task A_copy_is_refused_as_long_as_its_signature_works()
    {
        _host.Options = options =>
        {
            options.MaximumCommandBytes = 64;
            options.MaximumAge = TimeSpan.FromMinutes(5);
        };
        await UseDatabaseAsync(server: false);
        await _host.StartAsync();
        Dictionary<string, string> call = _host.Sign(
            Target,
            "DELETE",
            age: TimeSpan.FromSeconds(-10)
        );

        Assert.Equal(200, (await SendAsync(call)).Status);
        _host.Now.Now += TimeSpan.FromSeconds(310);
        Assert.Equal(409, (await SendAsync(call)).Status);

        Assert.Equal(
            1,
            await _database!
                .Database.SqlQueryRaw<int>(
                    "SELECT COUNT(*) AS Value FROM idempotency_requests WHERE SubjectKey IS NULL"
                )
                .SingleAsync()
        );
    }

    [Fact]
    public async Task Another_caller_or_request_id_is_another_call()
    {
        await UseDatabaseAsync(server: false);
        await _host.StartAsync();
        string id = SignedCallFormat.NewRequestId();

        foreach (string caller in (string[])[_host.Edge, _host.Other])
        {
            Dictionary<string, string> call = _host.Sign(
                Target,
                "DELETE",
                caller,
                requestId: id
            );
            Assert.Equal(200, (await SendAsync(call)).Status);
            Assert.Equal(409, (await SendAsync(call)).Status);
        }
        Assert.Equal(
            200,
            (await SendAsync(_host.Sign(Target, "DELETE"))).Status
        );
        Assert.Equal(3, _runs);
    }

    [Fact]
    public async Task A_copy_with_another_idempotency_key_is_refused()
    {
        await UseDatabaseAsync(server: false);
        await _host.StartAsync();
        Dictionary<string, string> call = _host.Sign(Target, "DELETE");

        call["Idempotency-Key"] = new string('a', 16);
        Assert.Equal(200, (await SendAsync(call)).Status);
        call["Idempotency-Key"] = new string('b', 16);
        Assert.Equal(409, (await SendAsync(call)).Status);
    }

    [Fact]
    public async Task A_caller_without_the_right_records_nothing()
    {
        _host.After = services =>
            services.AddSingleton<ISignedCallRecorder>(_recorder);
        _host.Map = app =>
            app.MapDelete(Target, () => "")
                .RequireSignedCall(_host.Edge)
                .RefuseRepeatedSignedCall();
        await _host.StartAsync();

        SignedCallResponse refused = await SendAsync(
            _host.Sign(Target, "DELETE", _host.Other)
        );

        Assert.Equal(403, refused.Status);
        Assert.Empty(_recorder.Calls);
    }

    [Fact]
    public async Task The_recorder_of_the_product_decides()
    {
        await UseDatabaseAsync(server: false);
        Action<IServiceCollection> database = _host.After;
        _host.After = services =>
        {
            database(services);
            services.AddSingleton<ISignedCallRecorder>(_recorder);
        };
        await _host.StartAsync();
        string id = SignedCallFormat.NewRequestId();
        Dictionary<string, string> call = _host.Sign(
            Target,
            "DELETE",
            requestId: id
        );

        Assert.Equal(200, (await SendAsync(call)).Status);
        _recorder.Answer = false;
        Assert.Equal(409, (await SendAsync(call)).Status);

        Assert.Equal(
            (_host.Edge, id, _host.Now.Now + TimeSpan.FromHours(1)),
            _recorder.Calls[0]
        );
        Assert.Equal(1, _runs);
    }

    [Fact]
    public async Task Nothing_runs_when_the_call_cannot_be_recorded()
    {
        _recorder.Error = new InvalidOperationException("acct-1042");
        _host.After = services =>
            services.AddSingleton<ISignedCallRecorder>(_recorder);
        await _host.StartAsync();

        SignedCallResponse response = await SendAsync(
            _host.Sign(Target, "DELETE")
        );

        Assert.Equal(503, response.Status);
        Assert.Contains(
            "\"SignedCalls.Unavailable\"",
            response.Body,
            StringComparison.Ordinal
        );
        Assert.Equal(0, _runs);
        Assert.DoesNotContain(
            "1042",
            Assert.Single(_host.Logs.Of(LogLevel.Error)),
            StringComparison.Ordinal
        );
    }

    [Theory]
    [InlineData("store", "AddTasselliIdempotencyStore")]
    [InlineData("twice", "more than once")]
    [InlineData("open", "needs RequireSignedCall")]
    public async Task A_mistake_stops_the_start(string mistake, string expected)
    {
        if (mistake != "store")
        {
            _host.After = services =>
                services.AddSingleton<ISignedCallRecorder>(_recorder);
        }
        _host.Map = app =>
        {
            RouteGroupBuilder group = app.MapGroup("");
            if (mistake == "twice")
            {
                group.RefuseRepeatedSignedCall();
            }
            RouteHandlerBuilder endpoint = group.MapGet("/health/live", () =>
                ""
            );
            if (mistake != "open")
            {
                endpoint.RequireSignedCall(_host.Edge);
            }
            endpoint.RefuseRepeatedSignedCall();
        };

        Assert.Contains(
            expected,
            await _host.RefusedStartAsync(),
            StringComparison.Ordinal
        );
    }

    private async Task CopiesAsync(bool server)
    {
        await UseDatabaseAsync(server);
        await _host.StartAsync();
        Dictionary<string, string> call = _host.Sign(Target, "DELETE");

        SignedCallResponse[] answers = await Task.WhenAll(
            Enumerable.Range(0, 8).Select(_ => SendAsync(call))
        );

        Assert.Equal(1, _runs);
        Assert.Single(answers, answer => answer.Status == 200);
        Assert.Equal(7, answers.Count(answer => answer.Status == 409));

        // Outside the window the signature itself is refused.
        _host.Now.Now += TimeSpan.FromSeconds(61);
        Assert.Equal(401, (await SendAsync(call)).Status);
    }

    private void Map(WebApplication app)
    {
        RouteGroupBuilder group = app.MapGroup("");
        group
            .RequireSignedCall(_host.Edge, _host.Other)
            .RefuseRepeatedSignedCall();
        group.MapDelete(Target, () => $"{Interlocked.Increment(ref _runs)}");
        group.MapDelete("/fails", string () =>
        {
            Interlocked.Increment(ref _runs);
            throw new InvalidOperationException();
        });
    }

    private Task<SignedCallResponse> SendAsync(
        Dictionary<string, string> headers,
        string target = Target
    ) => _host.SendAsync(target, headers, "DELETE");

    private async Task UseDatabaseAsync(bool server)
    {
        string name = Guid.NewGuid().ToString("N");
        var options = new DbContextOptionsBuilder<RepeatContext>();
        if (server)
        {
            TestServer.Use(options, "calls");
        }
        else
        {
            options.UseSqlite(
                "Data Source="
                    + Path.Combine(
                        Path.GetTempPath(),
                        "tasselli-calls-" + name + ".db"
                    )
                    + ";Pooling=False;Default Timeout=30"
            );
        }
        _database = new(options.Options);
        await _database.Database.EnsureCreatedAsync();
        _host.After = services =>
        {
            services.AddSingleton(options.Options);
            services.AddSingleton<
                IDbContextFactory<RepeatContext>,
                RepeatContextFactory
            >();
            services.AddSingleton<IBinarySecretProtector, PlainProtector>();
            services.AddTasselliIdempotencyStore<RepeatContext>();
        };
    }

    private sealed class RepeatContext(DbContextOptions<RepeatContext> options)
        : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder) =>
            modelBuilder.ApplyTasselliIdempotency();
    }

    private sealed class RepeatContextFactory(
        DbContextOptions<RepeatContext> options
    ) : IDbContextFactory<RepeatContext>
    {
        public RepeatContext CreateDbContext() => new(options);
    }

    private sealed class Recorder : ISignedCallRecorder
    {
        public List<(string, string, DateTimeOffset)> Calls { get; } = [];
        public bool Answer { get; set; } = true;
        public Exception? Error { get; set; }

        public Task<bool> TryRecordAsync(
            string caller,
            string requestId,
            DateTimeOffset until,
            CancellationToken cancellationToken
        )
        {
            Calls.Add((caller, requestId, until));
            return Error is null
                ? Task.FromResult(Answer)
                : Task.FromException<bool>(Error);
        }
    }

    // Nothing here stores a response.
    private sealed class PlainProtector : IBinarySecretProtector
    {
        public byte[] Protect(
            SecretProtectionScope scope,
            ReadOnlySpan<byte> plaintext,
            int maximumPlaintextBytes
        ) => plaintext.ToArray();

        public byte[] Unprotect(
            SecretProtectionScope scope,
            byte[] ciphertext,
            int maximumPlaintextBytes
        ) => ciphertext;
    }
}
