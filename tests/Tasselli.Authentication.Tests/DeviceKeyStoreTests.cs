using System.Collections.Immutable;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Microsoft.EntityFrameworkCore;
using Tasselli.Application.Security.Erasure;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// The device key factor over the EF store: the payload member, the summary
// column, the credential index that makes a public key belong to one account,
// the extra audit rows of a commit and subject erasure. Each case runs on
// SQLite and, in the Postgres category, on the live server (PostgreSQL or
// SQL Server).
public sealed class DeviceKeyStoreTests
{
    private static readonly AuthenticationSubject Other = new(
        "cloud",
        TestUserIds.Of("user-2")
    );

    [Fact]
    public Task AnEnrolledKeyRoundTripsWithItsSummaryAndIndexRow() =>
        RoundTripAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresAnEnrolledKeyRoundTripsWithItsSummaryAndIndexRow() =>
        RoundTripAsync(true);

    [Fact]
    public Task AnAccountWrittenBefore036ReadsAsHavingNoDeviceKeys() =>
        LegacyAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresAnAccountWrittenBefore036ReadsAsHavingNoDeviceKeys() =>
        LegacyAsync(true);

    [Fact]
    public Task TheBackfillAndTheClearRecomputeTheDeviceKeyCount() =>
        BackfillAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresTheBackfillAndTheClearRecomputeTheDeviceKeyCount() =>
        BackfillAsync(true);

    [Fact]
    public Task APublicKeyOfAnotherAccountIsRefusedUntilItIsRemoved() =>
        UniqueAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresAPublicKeyOfAnotherAccountIsRefusedUntilItIsRemoved() =>
        UniqueAsync(true);

    [Fact]
    public Task TwoAccountsEnrollingOneKeyAtOnceCommitExactlyOnce() =>
        ConcurrentAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresTwoAccountsEnrollingOneKeyAtOnceCommitExactlyOnce() =>
        ConcurrentAsync(true);

    [Fact]
    public Task ConcurrentEnrollmentsOfOneAccountStopAtTheCap() =>
        CapAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresConcurrentEnrollmentsOfOneAccountStopAtTheCap() =>
        CapAsync(true);

    [Fact]
    public Task APasskeyIdCannotReachADeviceKeyIndexRow() =>
        PasskeyLookupAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresAPasskeyIdCannotReachADeviceKeyIndexRow() =>
        PasskeyLookupAsync(true);

    [Fact]
    public Task ExtraEventCodesOfACommitAreAuditedAndChainedInOrder() =>
        FollowedByAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresExtraEventCodesOfACommitAreAuditedAndChainedInOrder() =>
        FollowedByAsync(true);

    [Fact]
    public Task ErasureDeletesTheDeviceKeysAndFreesTheirPublicKeys() =>
        ErasureAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresErasureDeletesTheDeviceKeysAndFreesTheirPublicKeys() =>
        ErasureAsync(true);

    private static async Task RoundTripAsync(bool postgres)
    {
        await using var h = new DeviceKeyHarness(postgres: postgres);
        await h.InitializeAsync();
        h.Elevate();
        DeviceKeyEnrolled enrolled = await h.EnrollAsync(h.NewKey());
        AuthenticationAccount account = await h.AccountAsync();
        DeviceKeyCredential stored = Assert.Single(account.DeviceKeys);
        Assert.Equal(enrolled.KeyId, stored.Id);

        string accountKey = AuthenticationRules.SubjectKey(h.F.Subject);
        await using StrongAuthenticationTests.AuthenticationContext context =
            h.F.Factory.CreateDbContext();
        AuthenticationAccountRecord row = await context
            .Set<AuthenticationAccountRecord>()
            .SingleAsync();
        Assert.Equal(1, row.DeviceKeyCount);
        Assert.Equal(
            AuthenticationRules.Hash("device-key:" + stored.Id),
            Assert
                .Single(
                    await context
                        .Set<AuthenticationCredentialRecord>()
                        .Where(index => index.AccountKey == accountKey)
                        .ToArrayAsync()
                )
                .CredentialHash
        );
        AuthenticationFactorSummary summary = Assert.Single(
            await h.F.Store.ReadFactorSummariesAsync(
                h.F.Subject.Authority,
                [h.F.Subject.UserId],
                default
            )
        );
        Assert.Equal(1, summary.DeviceKeyCount);
        Assert.Equal(0, summary.PasskeyCount);
    }

    private static async Task LegacyAsync(bool postgres)
    {
        await using var h = new DeviceKeyHarness(postgres: postgres);
        await h.InitializeAsync();
        h.Elevate();
        await h.EnrollAsync(h.NewKey());
        string accountKey = AuthenticationRules.SubjectKey(h.F.Subject);

        // The row a 0.35.0 node wrote: no member in the payload, no column.
        await using (
            StrongAuthenticationTests.AuthenticationContext context =
                h.F.Factory.CreateDbContext()
        )
        {
            AuthenticationAccountRecord row = await context
                .Set<AuthenticationAccountRecord>()
                .SingleAsync();
            JsonObject payload = JsonNode
                .Parse(
                    h.F.StateProtector.Unprotect(
                        "account:" + accountKey,
                        row.ProtectedPayload
                    )
                )!
                .AsObject();
            Assert.True(payload.Remove("DeviceKeys"));
            row.ProtectedPayload = h.F.StateProtector.Protect(
                "account:" + accountKey,
                payload.ToJsonString()
            );
            row.DeviceKeyCount = null;
            await context.SaveChangesAsync();
        }

        Assert.Empty((await h.AccountAsync()).DeviceKeys);
        AuthenticationFactorSummary summary = Assert.Single(
            await h.F.Store.ReadFactorSummariesAsync(
                h.F.Subject.Authority,
                [h.F.Subject.UserId],
                default
            )
        );
        Assert.Equal(0, summary.DeviceKeyCount);
        Assert.Equal(
            0,
            await h.F.Store.CountPendingFactorSummariesAsync(default)
        );
    }

    private static async Task BackfillAsync(bool postgres)
    {
        await using var h = new DeviceKeyHarness(postgres: postgres);
        await h.InitializeAsync();
        h.Elevate();
        await h.EnrollAsync(h.NewKey());
        await h.EnrollAsync(h.NewKey(), "Pixel");

        async Task<int?> ColumnAsync()
        {
            await using StrongAuthenticationTests.AuthenticationContext db =
                h.F.Factory.CreateDbContext();
            return (
                await db.Set<AuthenticationAccountRecord>().SingleAsync()
            ).DeviceKeyCount;
        }

        async Task<int> CountAsync() =>
            Assert
                .Single(
                    await h.F.Store.ReadFactorSummariesAsync(
                        h.F.Subject.Authority,
                        [h.F.Subject.UserId],
                        default
                    )
                )
                .DeviceKeyCount;

        Assert.Equal(2, await ColumnAsync());
        Assert.Equal(2, await CountAsync());
        Assert.NotNull(
            await h.F.Store.ClearFactorSummariesAsync(null, 10, default)
        );
        Assert.Null(await ColumnAsync());
        // A cleared row is read from its payload until it is backfilled.
        Assert.Equal(2, await CountAsync());
        Assert.Equal(
            1,
            await h.F.Store.BackfillFactorSummariesAsync(10, default)
        );
        Assert.Equal(2, await ColumnAsync());
        Assert.Equal(2, await CountAsync());
    }

    private static async Task UniqueAsync(bool postgres)
    {
        await using var h = new DeviceKeyHarness(postgres: postgres);
        await h.InitializeAsync();
        h.Elevate();
        ECDsa key = h.NewKey();
        await CommitKeysAsync(h, Other, [h.Credential(key)]);

        // The foreign key signal asks the index whether any account holds an id.
        string id = DeviceKeyHarness.KeyId(key);
        Assert.True(
            await h.F.Store.HoldsDeviceKeyAsync(Other.Authority, id, default)
        );
        Assert.False(
            await h.F.Store.HoldsDeviceKeyAsync(
                Other.Authority,
                DeviceKeyHarness.KeyId(h.NewKey()),
                default
            )
        );
        Assert.False(
            await h.F.Store.HoldsDeviceKeyAsync("another", id, default)
        );
        Assert.Equal(
            "Authentication.FactorAlreadyExists",
            await h.CodeAsync(() => h.EnrollAsync(key))
        );
        Assert.Null(await h.F.Store.ReadAsync(h.F.Subject, default));
        Assert.Equal(
            1,
            await IndexRowsAsync(h, AuthenticationRules.SubjectKey(Other))
        );

        // Removing the key from the other account frees its public key.
        await CommitKeysAsync(h, Other, []);
        Assert.Equal(
            0,
            await IndexRowsAsync(h, AuthenticationRules.SubjectKey(Other))
        );
        Assert.False(
            await h.F.Store.HoldsDeviceKeyAsync(Other.Authority, id, default)
        );
        await h.EnrollAsync(key);
        Assert.Single((await h.AccountAsync()).DeviceKeys);
    }

    private static async Task ConcurrentAsync(bool postgres)
    {
        await using var h = new DeviceKeyHarness(postgres: postgres);
        await h.InitializeAsync();
        DeviceKeyCredential credential = h.Credential(h.NewKey());
        using var gate = new Barrier(2);

        async Task<string> RunAsync(AuthenticationSubject subject)
        {
            await Task.Yield();
            gate.SignalAndWait();
            try
            {
                await CommitKeysAsync(h, subject, [credential]);
                return "ok";
            }
            catch (StrongAuthenticationException error)
            {
                return error.Code;
            }
        }

        string[] outcomes = await Task.WhenAll(
            Task.Run(() => RunAsync(h.F.Subject)),
            Task.Run(() => RunAsync(Other))
        );

        Assert.Equal(1, outcomes.Count(value => value == "ok"));
        Assert.Equal(
            1,
            outcomes.Count(value =>
                value == "Authentication.FactorAlreadyExists"
            )
        );
        await using StrongAuthenticationTests.AuthenticationContext context =
            h.F.Factory.CreateDbContext();
        Assert.Equal(
            1,
            await context.Set<AuthenticationCredentialRecord>().CountAsync()
        );
    }

    private static async Task CapAsync(bool postgres)
    {
        await using var h = new DeviceKeyHarness(
            options => options.MaximumPerSubject = 2,
            postgres
        );
        await h.InitializeAsync();
        h.Elevate();
        await h.EnrollAsync(h.NewKey());
        DeviceKeyChallenge[] begun =
        [
            await h.Service.BeginDeviceKeyEnrollmentAsync("Two"),
            await h.Service.BeginDeviceKeyEnrollmentAsync("Three"),
        ];
        ECDsa[] keys = [h.NewKey(), h.NewKey()];

        async Task<string> RunAsync(int index)
        {
            try
            {
                await h.Service.CompleteDeviceKeyEnrollmentAsync(
                    begun[index].ChallengeId,
                    DeviceKeyHarness.PublicKey(keys[index]),
                    DeviceKeyHarness.Sign(keys[index], begun[index])
                );
                return "ok";
            }
            catch (StrongAuthenticationException error)
            {
                return error.Code;
            }
        }

        string[] outcomes = await Task.WhenAll(
            Task.Run(() => RunAsync(0)),
            Task.Run(() => RunAsync(1))
        );

        // The loser sees a moved credential version, a spent challenge or the
        // full account; none of them may leave a third key.
        Assert.Equal(1, outcomes.Count(value => value == "ok"));
        string loser = Assert.Single(outcomes, value => value != "ok");
        Assert.True(
            loser
                is "Authentication.Conflict"
                    or "Authentication.InvalidProof"
                    or "Authentication.FactorLimit",
            loser
        );
        Assert.Equal(2, (await h.AccountAsync()).DeviceKeys.Length);
        await using StrongAuthenticationTests.AuthenticationContext context =
            h.F.Factory.CreateDbContext();
        Assert.Equal(
            2,
            await context.Set<AuthenticationCredentialRecord>().CountAsync()
        );
        Assert.Equal(
            2,
            (
                await context.Set<AuthenticationAccountRecord>().SingleAsync()
            ).DeviceKeyCount
        );
    }

    private static async Task PasskeyLookupAsync(bool postgres)
    {
        await using var h = new DeviceKeyHarness(postgres: postgres);
        await h.InitializeAsync();
        h.Elevate();
        DeviceKeyEnrolled enrolled = await h.EnrollAsync(h.NewKey());

        Assert.Null(
            await h.F.Store.FindByPasskeyAsync(
                h.F.Subject.Authority,
                "device-key:" + enrolled.KeyId,
                default
            )
        );
        Assert.Null(
            await h.F.Store.FindByPasskeyAsync(
                h.F.Subject.Authority,
                enrolled.KeyId,
                default
            )
        );

        // Nor can a passkey a custom verifier named with the prefix.
        AuthenticationAccount account = AuthenticationRules.Empty(Other) with
        {
            Passkeys =
            [
                new(
                    "device-key:" + enrolled.KeyId,
                    "Key",
                    "public",
                    h.F.Clock.GetUtcNow(),
                    0,
                    [],
                    true,
                    false,
                    false,
                    "attestation",
                    "client-data"
                ),
            ],
        };
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            h.F.Store.TryCommitAsync(
                new(account, -1, null, h.F.Clock.GetUtcNow(), 1, "Test.Raced"),
                default
            )
        );
        Assert.Null(await h.F.Store.ReadAsync(Other, default));
    }

    private static async Task FollowedByAsync(bool postgres)
    {
        await using var f = AccessChainFixture.WithContext(postgres);
        await f.InitializeAsync();
        AuthenticationAccount account = AuthenticationRules.Empty(f.Subject);
        string[] followed =
        [
            "Authentication.RecoveryRegenerated",
            "Authentication.SecondEvent",
        ];

        Assert.True(
            await f.Store.TryCommitAsync(
                new(
                    account,
                    -1,
                    null,
                    f.Clock.GetUtcNow(),
                    1,
                    "Authentication.DeviceKeyEnrolled"
                )
                {
                    FollowedBy = [.. followed],
                },
                default
            )
        );

        string key = AuthenticationRules.SubjectKey(f.Subject);
        await using AccessChainContext context = f.CreateDbContext();
        AuthenticationAuditRecord[] audits = await context
            .Set<AuthenticationAuditRecord>()
            .Where(row => row.AccountKey == key)
            .ToArrayAsync();
        Assert.Equal(
            followed.Append("Authentication.DeviceKeyEnrolled").Order(),
            audits.Select(row => row.EventCode).Order()
        );
        Assert.All(audits, row =>
            Assert.Equal(audits[0].OccurredUtcTicks, row.OccurredUtcTicks)
        );
        Guid[] chained = await context
            .Set<AuthenticationAuditChainRecord>()
            .Select(row => row.AuditId)
            .ToArrayAsync();
        Assert.Equal(audits.Length, chained.Length);
        Assert.All(audits, row => Assert.Contains(row.Id, chained));
    }

    private static async Task ErasureAsync(bool postgres)
    {
        await using ErasureHarness h = await ErasureHarness.CreateAsync(
            postgres
        );
        var credential = new DeviceKeyCredential(
            "kid-" + Guid.NewGuid().ToString("N"),
            "iPhone",
            "spki",
            "ES256",
            "ios",
            h.F.Clock.GetUtcNow()
        );
        foreach (AuthenticationSubject subject in new[] { h.A, h.B })
        {
            AuthenticationAccount empty = AuthenticationRules.Empty(subject);
            Assert.True(
                await h.F.Store.TryCommitAsync(
                    new(
                        empty with
                        {
                            DeviceKeys = subject == h.A ? [credential] : [],
                        },
                        -1,
                        null,
                        h.F.Clock.GetUtcNow(),
                        1,
                        "Test.Seeded"
                    ),
                    default
                )
            );
        }
        string hash = AuthenticationRules.Hash("device-key:" + credential.Id);
        await using (ErasureContext context = h.F.CreateDbContext())
        {
            Assert.Equal(
                h.KeyA,
                await context
                    .Set<AuthenticationCredentialRecord>()
                    .Where(row => row.CredentialHash == hash)
                    .Select(row => row.AccountKey)
                    .SingleAsync()
            );
        }

        SubjectErasureReport report = await h.Eraser()
            .EraseAsync(new(h.A, "staff-1"), default);

        Assert.Equal(SubjectErasureStatus.Completed, report.Status);
        Assert.Equal(
            1,
            report
                .Stores.Single(item =>
                    item.Store == "authentication_credentials"
                )
                .Deleted
        );
        Assert.Null(await h.F.Store.ReadAsync(h.A, default));
        await using (ErasureContext context = h.F.CreateDbContext())
        {
            Assert.False(
                await context
                    .Set<AuthenticationCredentialRecord>()
                    .AnyAsync(row => row.CredentialHash == hash)
            );
        }

        // The public key is free for another account.
        AuthenticationAccount other = (
            await h.F.Store.ReadAsync(h.B, default)
        )!;
        Assert.True(
            await h.F.Store.TryCommitAsync(
                new(
                    other with
                    {
                        DeviceKeys = [credential],
                    },
                    other.Version,
                    null,
                    h.F.Clock.GetUtcNow(),
                    1,
                    "Test.Seeded"
                ),
                default
            )
        );
    }

    // The account of subject written straight to the store with exactly keys.
    private static async Task CommitKeysAsync(
        DeviceKeyHarness h,
        AuthenticationSubject subject,
        ImmutableArray<DeviceKeyCredential> keys
    )
    {
        AuthenticationAccount account = await h.F.Store.ReadAsync(
            subject,
            default
        ) ?? AuthenticationRules.Empty(subject);
        Assert.True(
            await h.F.Store.TryCommitAsync(
                new(
                    account with
                    {
                        DeviceKeys = keys,
                    },
                    account.Version,
                    null,
                    h.F.Clock.GetUtcNow(),
                    1,
                    "Test.Seeded"
                ),
                default
            )
        );
    }

    private static async Task<int> IndexRowsAsync(
        DeviceKeyHarness h,
        string accountKey
    )
    {
        await using StrongAuthenticationTests.AuthenticationContext context =
            h.F.Factory.CreateDbContext();
        return await context
            .Set<AuthenticationCredentialRecord>()
            .CountAsync(row => row.AccountKey == accountKey);
    }
}
