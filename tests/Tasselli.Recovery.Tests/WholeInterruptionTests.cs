using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Tasselli.Recovery;

namespace Tasselli.Integrations.Tests;

// A process can die between any two writes of the recovery. An exception is
// not the same, because the runner then frees its lease: these tests keep the
// file as it is at that instant and go on from it in another process.
public sealed class WholeInterruptionTests
{
    // What two runs of one recovery never have in common: new ids and what is
    // computed from them, values that are encrypted again, and the password
    // that nobody knows.
    private static readonly HashSet<string> Random =
    [
        "access_pending.AuditId",
        "audit_entries.ContentHash",
        "audit_entries.Id",
        "audit_entries.TransactionId",
        "audit_pending.EntryId",
        "authentication_accounts.ProtectedPayload",
        "authentication_audit.Id",
        "authentication_audit_chain.AuditId",
        "authentication_audit_chain.ContentHash",
        "authentication_passwords.ProtectedHash",
        "calendar_revocations.Id",
        "calendar_revocations.ProtectedPayload",
        "mailbox_revocations.Id",
        "mailbox_revocations.ProtectedPayload",
        "provider_grants.ProtectedPayload",
    ];

    // A step that did its work and died before its mark does it again. All of
    // them find it done, but for this one, which replaces the password that it
    // wrote: one more version and one more audit row.
    private const string Twice = "before-tasselli.passwords";

    private static readonly HashSet<string> Versions =
    [
        .. Random,
        "authentication_accounts.CredentialVersion",
        "authentication_accounts.SecurityVersion",
        "authentication_accounts.Version",
        "authentication_passwords.Version",
    ];

    [Fact]
    public async Task A_recovery_that_dies_between_two_steps_is_resumed()
    {
        await using WholeHost whole = await WholeHost.CreateAsync();
        await whole.FillAsync();
        whole.Log();
        var clock = new WaitClock(WholeHost.RestorePoint.AddHours(1));
        var deaths = new List<(string Name, DateTimeOffset Time)>();
        await RecoverAsync(whole, clock, store => new DyingStore(store, step =>
        {
            string name = deaths.Count + "-" + step;
            whole.Keep(name);
            deaths.Add((name, clock.GetUtcNow()));
        }));
        string[] expected = await whole.RowsAsync(Random);
        string[] repeated = [.. (await whole.RowsAsync(Versions)).Distinct()];
        // Before and after the mark of each step, and before the last write.
        Assert.Equal(
            2 * (RecoveryCoverageTests.Steps.Length + 1) + 1,
            deaths.Count
        );

        foreach ((string name, DateTimeOffset time) in deaths)
        {
            whole.PutBack(name);
            // The lease of the dead process has to end first.
            await RecoverAsync(whole, new(time.AddMinutes(11)), store => store);
            bool twice = name.EndsWith(Twice, StringComparison.Ordinal);
            string[] rows = await whole.RowsAsync(twice ? Versions : Random);
            Assert.Equal(
                (twice ? repeated : expected).Prepend(name),
                (twice ? rows.Distinct() : rows).Prepend(name)
            );
        }
    }

    private static async Task RecoverAsync(
        WholeHost whole,
        WaitClock clock,
        Func<IRecoveryStateStore, IRecoveryStateStore> wrap
    )
    {
        using IHost command = whole.Process(
            clock,
            new()
            {
                Keys = whole.Keys,
                CreatesKeys = false,
                Generation = 1,
                More = services =>
                {
                    ServiceDescriptor store = services.Single(item =>
                        item.ServiceType == typeof(IRecoveryStateStore)
                    );
                    services.Replace(
                        ServiceDescriptor.Describe(
                            typeof(IRecoveryStateStore),
                            provider =>
                                wrap(
                                    (IRecoveryStateStore)(
                                        store.ImplementationFactory?.Invoke(
                                            provider
                                        )
                                        ?? ActivatorUtilities.CreateInstance(
                                            provider,
                                            store.ImplementationType!
                                        )
                                    )
                                ),
                            store.Lifetime
                        )
                    );
                },
            }
        );
        await Assert.ThrowsAsync<InvalidOperationException>(command.CheckAsync);
        RecoveryReport report = await command.RecoverAsync(
            RecoveryFixture.Request()
        );
        Assert.True(report.Succeeded, report.ToText());
        await command.CheckAsync();
    }

    // Tells when the run is about to write that a step is done, when it wrote
    // it, and when it is about to complete.
    private sealed class DyingStore(
        IRecoveryStateStore store,
        Action<string> die
    ) : IRecoveryStateStore
    {
        private string[] _marks = [];

        public Task<RecoveryState?> ReadAsync(
            CancellationToken cancellationToken
        ) => store.ReadAsync(cancellationToken);

        public Task<bool> AddAsync(
            RecoveryState next,
            CancellationToken cancellationToken
        ) => store.AddAsync(next, cancellationToken);

        public Task<bool> ReplaceAsync(
            RecoveryState seen,
            RecoveryState next,
            CancellationToken cancellationToken
        ) => store.ReplaceAsync(seen, next, cancellationToken);

        public async Task<bool> WriteAsync(
            Guid token,
            RecoveryState next,
            CancellationToken cancellationToken
        )
        {
            string[] marks = [.. next.Marks().Keys];
            string? done = marks.Except(_marks).FirstOrDefault();
            _marks = marks;
            if (next.RunId is null)
            {
                die("complete");
            }
            else if (done is not null)
            {
                die("before-" + done.Replace('/', '-'));
            }
            bool written = await store.WriteAsync(
                token,
                next,
                cancellationToken
            );
            if (next.RunId is not null && done is not null)
            {
                die("after-" + done.Replace('/', '-'));
            }
            return written;
        }
    }
}
