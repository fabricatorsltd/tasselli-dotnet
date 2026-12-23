using System.Buffers.Text;
using System.Data.Common;
using System.Text;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Tasselli.Application.Security.OneTimeIntents;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

public sealed class OneTimeIntentTests
{
    private static readonly AuthenticationSubject Subject = new(
        "cloud",
        TestUserIds.Of("user-1")
    );

    [Fact]
    public Task SqliteConcurrentConsumptionHasExactlyOneWinner() =>
        ConcurrentConsumptionAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresConcurrentConsumptionHasExactlyOneWinner() =>
        ConcurrentConsumptionAsync(postgres: true);

    [Fact]
    public Task SqliteRevocationDeletesOnlyUnconsumedIntentsOfTheFamily() =>
        RevocationAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresRevocationDeletesOnlyUnconsumedIntentsOfTheFamily() =>
        RevocationAsync(postgres: true);

    [Fact]
    public Task SqliteALegacyUserIdSpellingReadsAsGone() =>
        LegacySpellingAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresALegacyUserIdSpellingReadsAsGone() =>
        LegacySpellingAsync(postgres: true);

    [Fact]
    public Task SqliteAPurgeDeletesMoreThanOneFullBatch() =>
        LargePurgeAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresAPurgeDeletesMoreThanOneFullBatch() =>
        LargePurgeAsync(postgres: true);

    [Fact]
    public Task SqliteAPurgeRacingReplacementsOfExpiredIntentsFailsNone() =>
        PurgeRaceAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresAPurgeRacingReplacementsOfExpiredIntentsFailsNone() =>
        PurgeRaceAsync(postgres: true);

    [Fact]
    public async Task AStoreWithoutRevocationThrowsNotSupported()
    {
        var service = new OneTimeIntentService(
            new StoreWithoutRevocation(),
            new ManualClock()
        );

        await Assert.ThrowsAsync<NotSupportedException>(() =>
            service.RevokeForSubjectAsync(Subject)
        );
        await Assert.ThrowsAsync<NotSupportedException>(() =>
            service.RevokeAsync(Guid.NewGuid())
        );
        await Assert.ThrowsAsync<ArgumentException>(() =>
            service.RevokeForSubjectAsync(Subject, "Recovery")
        );
    }

    [Fact]
    public async Task ExpiredIntentIsRejectedAndNotConsumed()
    {
        await using var f = new PrimitivesFixture();
        await f.InitializeAsync();
        (OneTimeIntentService service, ManualClock clock) = Create(f);
        IssuedOneTimeIntent issued = await service.IssueAsync(
            "recovery",
            Subject,
            3,
            TimeSpan.FromMinutes(15)
        );
        clock.Now += TimeSpan.FromMinutes(15);

        OneTimeIntentRedemption result = await service.ConsumeAsync(
            issued.Token,
            "recovery",
            3
        );

        Assert.Equal(OneTimeIntentStatus.Expired, result.Status);
        Assert.Null(result.Intent);
        await using PrimitivesContext db = f.CreateDbContext();
        Assert.Null(
            (await db.Set<OneTimeIntentRecord>().SingleAsync()).ConsumedUtcTicks
        );
    }

    [Fact]
    public async Task CredentialVersionMismatchRejects()
    {
        await using var f = new PrimitivesFixture();
        await f.InitializeAsync();
        (OneTimeIntentService service, _) = Create(f);
        IssuedOneTimeIntent issued = await service.IssueAsync(
            "security-reset",
            Subject,
            3,
            TimeSpan.FromHours(1)
        );

        OneTimeIntentRedemption changed = await service.ConsumeAsync(
            issued.Token,
            "security-reset",
            4
        );

        Assert.Equal(OneTimeIntentStatus.CredentialChanged, changed.Status);
        Assert.Null(changed.Intent);
        OneTimeIntentRedemption redeemed = await service.ConsumeAsync(
            issued.Token,
            "security-reset",
            3
        );
        Assert.Equal(OneTimeIntentStatus.Redeemed, redeemed.Status);
        Assert.Equal(Subject, redeemed.Intent!.Subject);
        Assert.Equal(issued.Id, redeemed.Intent.Id);
    }

    [Fact]
    public async Task VersionResolverRunsOnlyAfterTheSecretMatched()
    {
        await using var f = new PrimitivesFixture();
        await f.InitializeAsync();
        (OneTimeIntentService service, _) = Create(f);
        IssuedOneTimeIntent issued = await service.IssueAsync(
            "recovery",
            Subject,
            5,
            TimeSpan.FromHours(1)
        );
        var versions = new Dictionary<AuthenticationSubject, long>
        {
            [Subject] = 6,
        };
        var asked = new List<AuthenticationSubject>();
        ValueTask<long> Current(
            AuthenticationSubject subject,
            CancellationToken _
        )
        {
            asked.Add(subject);
            return ValueTask.FromResult(versions[subject]);
        }
        string unknown =
            Base64Url.EncodeToString(Guid.NewGuid().ToByteArray())
            + issued.Token[22..];

        Assert.Equal(
            OneTimeIntentStatus.Invalid,
            (await service.ConsumeAsync(unknown, "recovery", Current)).Status
        );
        Assert.Empty(asked);
        Assert.Equal(
            OneTimeIntentStatus.CredentialChanged,
            (
                await service.ConsumeAsync(issued.Token, "recovery", Current)
            ).Status
        );
        versions[Subject] = 5;
        Assert.Equal(
            OneTimeIntentStatus.Redeemed,
            (
                await service.ConsumeAsync(issued.Token, "recovery", Current)
            ).Status
        );
        Assert.Equal([Subject, Subject], asked);
    }

    [Fact]
    public async Task TokenIsNeverStoredRaw()
    {
        await using var f = new PrimitivesFixture();
        await f.InitializeAsync();
        (OneTimeIntentService service, _) = Create(f);
        IssuedOneTimeIntent issued = await service.IssueAsync(
            "magic-login",
            Subject,
            0,
            TimeSpan.FromMinutes(10)
        );
        string secret = issued.Token[23..];

        await using (PrimitivesContext db = f.CreateDbContext())
        {
            OneTimeIntentRecord row = await db.Set<OneTimeIntentRecord>()
                .AsNoTracking()
                .SingleAsync();
            Assert.Equal(64, row.TokenHash.Length);
            string[] columns =
            [
                row.Purpose,
                row.Authority,
                row.UserId,
                row.TokenHash,
            ];
            Assert.All(columns, value =>
            {
                Assert.DoesNotContain(secret, value, StringComparison.Ordinal);
                Assert.DoesNotContain(
                    issued.Token,
                    value,
                    StringComparison.Ordinal
                );
            });
            Assert.NotEqual(AuthenticationRules.Hash(secret), row.TokenHash);
        }
        byte[] file = await File.ReadAllBytesAsync(f.Path);
        Assert.Equal(-1, IndexOf(file, Encoding.UTF8.GetBytes(secret)));
        Assert.Equal("[issued one-time intent]", issued.ToString());
    }

    [Fact]
    public async Task MalformedTamperedAndWrongPurposeTokensAreInvalid()
    {
        await using var f = new PrimitivesFixture();
        await f.InitializeAsync();
        (OneTimeIntentService service, _) = Create(f);
        IssuedOneTimeIntent issued = await service.IssueAsync(
            "recovery",
            Subject,
            1,
            TimeSpan.FromMinutes(10)
        );
        char last = issued.Token[^2] == 'A' ? 'B' : 'A';
        string tampered = issued.Token[..^2] + last + issued.Token[^1];
        string[] invalid =
        [
            "",
            issued.Token + "A",
            issued.Token.Replace('.', '-'),
            tampered,
            Guid.NewGuid().ToString("N") + issued.Token[32..],
        ];

        foreach (string token in invalid)
        {
            Assert.Equal(
                OneTimeIntentStatus.Invalid,
                (await service.ConsumeAsync(token, "recovery", 1)).Status
            );
        }
        Assert.Equal(
            OneTimeIntentStatus.Invalid,
            (await service.ConsumeAsync(issued.Token, "magic-login", 1)).Status
        );
        Assert.True(OneTimeIntentService.IsWellFormed(issued.Token));
        Assert.False(OneTimeIntentService.IsWellFormed(issued.Token[1..]));
        Assert.Equal(
            OneTimeIntentStatus.Redeemed,
            (await service.ConsumeAsync(issued.Token, "recovery", 1)).Status
        );
        Assert.Equal(
            OneTimeIntentStatus.AlreadyUsed,
            (await service.ConsumeAsync(issued.Token, "recovery", 1)).Status
        );
    }

    // A non-canonical last character (unused bits set) made Base64Url throw
    // FormatException out of TryParse, so a route answered 500.
    [Fact]
    public void AMalformedOrNonCanonicalTokenParsesAsFalseWithoutThrowing()
    {
        string token =
            Base64Url.EncodeToString(Guid.NewGuid().ToByteArray())
            + "."
            + Base64Url.EncodeToString(new byte[32]);
        Assert.True(OneTimeIntentService.TryParse(token, out _, out _));

        foreach (string? malformed in MalformedVariants(token))
        {
            Assert.False(
                OneTimeIntentService.TryParse(
                    malformed,
                    out Guid id,
                    out string secret
                ),
                malformed
            );
            Assert.Equal(Guid.Empty, id);
            Assert.Equal("", secret);
            Assert.False(OneTimeIntentService.IsWellFormed(malformed));
        }
        Assert.False(
            OneTimeIntentService.TryParse(
                new string('A', 22) + token[22..],
                out _,
                out _
            )
        );
        // The format is case-sensitive: a case flip stays well-formed and is
        // refused by the lookup, never by a throw.
        string flipped = FlipCase(token);
        Assert.NotEqual(token, flipped);
        Assert.True(OneTimeIntentService.TryParse(flipped, out _, out _));
    }

    [Fact]
    public async Task AMalformedOrNonCanonicalTokenRedeemsAsInvalid()
    {
        await using var f = new PrimitivesFixture();
        await f.InitializeAsync();
        (OneTimeIntentService service, _) = Create(f);
        IssuedOneTimeIntent issued = await service.IssueAsync(
            "recovery",
            Subject,
            1,
            TimeSpan.FromMinutes(10)
        );

        foreach (
            string? token in MalformedVariants(issued.Token)
                .Append(FlipCase(issued.Token))
        )
        {
            Assert.Equal(
                OneTimeIntentStatus.Invalid,
                (
                    await service.FindRedeemableAsync(
                        token!,
                        "recovery",
                        CancellationToken.None
                    )
                ).Status
            );
            Assert.Equal(
                OneTimeIntentStatus.Invalid,
                (await service.ConsumeAsync(token!, "recovery", 1)).Status
            );
        }
        Assert.Equal(
            OneTimeIntentStatus.Redeemed,
            (await service.ConsumeAsync(issued.Token, "recovery", 1)).Status
        );
    }

    [Fact]
    public async Task ConsumedIntentFinishesOnceAndExpiredIntentsArePurged()
    {
        await using var f = new PrimitivesFixture();
        await f.InitializeAsync();
        (OneTimeIntentService service, ManualClock clock) = Create(f);
        IssuedOneTimeIntent first = await service.IssueAsync(
            "recovery",
            Subject,
            1,
            TimeSpan.FromMinutes(10)
        );
        IssuedOneTimeIntent second = await service.IssueAsync(
            "recovery",
            Subject,
            1,
            TimeSpan.FromHours(2)
        );

        Assert.False(await service.FinishAsync(first.Id));
        await service.ConsumeAsync(first.Token, "recovery", 1);
        Assert.True(await service.FinishAsync(first.Id));
        Assert.False(await service.FinishAsync(first.Id));
        var store = new EfOneTimeIntentStore<PrimitivesContext>(f);
        Assert.NotNull((await store.FindAsync(first.Id, default))!.FinishedAt);
        clock.Now += TimeSpan.FromHours(1);
        Assert.Equal(1, await store.PurgeAsync(clock.Now, default));
        Assert.Null(await store.FindAsync(first.Id, default));
        Assert.NotNull(await store.FindAsync(second.Id, default));
    }

    [Fact]
    public async Task AnInvalidPurposeIsRefusedAtConsumptionAndLookup()
    {
        var service = new OneTimeIntentService(
            new StoreWithoutRevocation(),
            new ManualClock()
        );
        string token = (
            await service.IssueAsync(
                "recovery",
                Subject,
                0,
                TimeSpan.FromMinutes(5)
            )
        ).Token;

        foreach (string? purpose in new[] { "Recovery", "recovery\n", null })
        {
            ArgumentException consumed =
                await Assert.ThrowsAsync<ArgumentException>(() =>
                    service.ConsumeAsync(token, purpose!, 1)
                );
            Assert.Equal("purpose", consumed.ParamName);
            ArgumentException found =
                await Assert.ThrowsAsync<ArgumentException>(() =>
                    service.FindRedeemableAsync(token, purpose!, default)
                );
            Assert.Equal("purpose", found.ParamName);
        }
    }

    [Fact]
    public async Task IssueRejectsInvalidInput()
    {
        await using var f = new PrimitivesFixture();
        await f.InitializeAsync();
        (OneTimeIntentService service, _) = Create(f);

        await Assert.ThrowsAsync<ArgumentException>(() =>
            service.IssueAsync("Recovery", Subject, 0, TimeSpan.FromMinutes(5))
        );
        await Assert.ThrowsAsync<ArgumentException>(() =>
            service.IssueAsync(
                "recovery\n",
                Subject,
                0,
                TimeSpan.FromMinutes(5)
            )
        );
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() =>
            service.IssueAsync("recovery", Subject, -1, TimeSpan.FromMinutes(5))
        );
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() =>
            service.IssueAsync("recovery", Subject, 0, TimeSpan.FromDays(31))
        );
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            service.IssueAsync(
                "recovery",
                Subject with
                {
                    UserId = Guid.Empty,
                },
                0,
                TimeSpan.FromMinutes(5)
            )
        );
    }

    [Fact]
    public async Task IssueTakesALifetimeOfOneMinuteToThirtyDays()
    {
        await using var f = new PrimitivesFixture();
        await f.InitializeAsync();
        (OneTimeIntentService service, ManualClock clock) = Create(f);
        var tick = TimeSpan.FromTicks(1);

        foreach (
            TimeSpan lifetime in new[]
            {
                OneTimeIntentService.MinimumLifetime,
                OneTimeIntentService.MaximumLifetime,
            }
        )
        {
            IssuedOneTimeIntent issued = await service.IssueAsync(
                "recovery",
                Subject,
                0,
                lifetime
            );
            Assert.Equal(clock.Now + lifetime, issued.ExpiresAt);
        }
        foreach (
            TimeSpan lifetime in new[]
            {
                OneTimeIntentService.MinimumLifetime - tick,
                OneTimeIntentService.MaximumLifetime + tick,
            }
        )
        {
            await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() =>
                service.IssueAsync("recovery", Subject, 0, lifetime)
            );
        }
    }

    [Theory]
    [InlineData(-1, OneTimeIntentStatus.Redeemed)]
    [InlineData(0, OneTimeIntentStatus.Expired)]
    public async Task ALookupFindsAnIntentExpiredFromItsExpiryInstant(
        long ticks,
        OneTimeIntentStatus status
    )
    {
        await using var f = new PrimitivesFixture();
        await f.InitializeAsync();
        (OneTimeIntentService service, ManualClock clock) = Create(f);
        IssuedOneTimeIntent issued = await service.IssueAsync(
            "recovery",
            Subject,
            3,
            TimeSpan.FromMinutes(15)
        );
        clock.Now = issued.ExpiresAt.AddTicks(ticks);

        OneTimeIntentRedemption found = await service.FindRedeemableAsync(
            issued.Token,
            "recovery",
            default
        );

        Assert.Equal(status, found.Status);
    }

    [Fact]
    public async Task AnIntentTheStoreCannotKeepIsRefused()
    {
        await using var f = new PrimitivesFixture();
        await f.InitializeAsync();
        var store = new EfOneTimeIntentStore<PrimitivesContext>(f);
        OneTimeIntent valid = Intent("recovery");
        OneTimeIntent[] invalid =
        [
            valid with
            {
                TokenHash = valid.TokenHash[..63],
            },
            valid with
            {
                ExpiresAt = valid.CreatedAt,
            },
            valid with
            {
                ConsumedAt = valid.CreatedAt,
            },
            valid with
            {
                FinishedAt = valid.CreatedAt,
            },
            valid with
            {
                Login = "",
            },
        ];

        foreach (OneTimeIntent intent in invalid)
        {
            await Assert.ThrowsAsync<ArgumentException>(() =>
                store.AddAsync(intent, default)
            );
        }
        await using PrimitivesContext db = f.CreateDbContext();
        Assert.Equal(0, await db.Set<OneTimeIntentRecord>().CountAsync());
    }

    [Fact]
    public async Task AReplacementOutsideItsPurposeFamilyIsRefused()
    {
        await using var f = new PrimitivesFixture();
        await f.InitializeAsync();
        var store = new EfOneTimeIntentStore<PrimitivesContext>(f);

        await Assert.ThrowsAsync<ArgumentException>(() =>
            store.ReplaceForSubjectAsync(
                Intent("recovery"),
                "password-reset",
                default
            )
        );
        await Assert.ThrowsAsync<ArgumentException>(() =>
            store.ReplaceForSubjectAsync(
                Intent("recoveryx"),
                "recovery",
                default
            )
        );
        await using PrimitivesContext db = f.CreateDbContext();
        Assert.Equal(0, await db.Set<OneTimeIntentRecord>().CountAsync());
    }

    // Only a database error is retried: any other failure of an attempt
    // reaches the caller at once.
    [Fact]
    public async Task AReplacementFailureThatIsNoDatabaseErrorIsNotRetried()
    {
        await using var f = new PrimitivesFixture();
        await f.InitializeAsync();
        var factory = new FailingFactory(f, failAt: 2);
        var store = new EfOneTimeIntentStore<PrimitivesContext>(factory);
        OneTimeIntent intent = Intent("recovery");

        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                store.ReplaceForSubjectAsync(intent, "recovery", default)
            );

        Assert.Equal("attempt failed", error.Message);
        Assert.Equal(2, factory.Created);
        Assert.Null(await store.FindAsync(intent.Id, default));
    }

    [Fact]
    public async Task ASlotRowThatCannotBeWrittenEndsTheReplacement()
    {
        var inserts = new InsertCounter();
        await using var f = new PrimitivesFixture(false, inserts);
        await f.InitializeAsync();
        await using (PrimitivesContext db = f.CreateDbContext())
        {
            // Only a slot row is inserted consumed.
            await db.Database.ExecuteSqlRawAsync(
                "CREATE TRIGGER no_slot BEFORE INSERT ON one_time_intents "
                    + "WHEN NEW.ConsumedUtcTicks IS NOT NULL "
                    + "BEGIN SELECT RAISE(ABORT, 'no slot'); END"
            );
        }
        var store = new EfOneTimeIntentStore<PrimitivesContext>(f);
        OneTimeIntent intent = Intent("recovery");

        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                store.ReplaceForSubjectAsync(intent, "recovery", default)
            );

        Assert.Equal("One-time intent slot row is unavailable.", error.Message);
        // Three attempts at the slot row, then the replacement gives up.
        Assert.Equal(3, inserts.Count);
        Assert.Null(await store.FindAsync(intent.Id, default));
    }

    [Fact]
    public async Task APurgeKeepsAnIntentExpiringAtTheCutoff()
    {
        await using var f = new PrimitivesFixture();
        await f.InitializeAsync();
        var store = new EfOneTimeIntentStore<PrimitivesContext>(f);
        OneTimeIntent intent = Intent("recovery");
        await store.AddAsync(intent, default);

        Assert.Equal(0, await store.PurgeAsync(intent.ExpiresAt, default));
        Assert.Equal(
            1,
            await store.PurgeAsync(intent.ExpiresAt.AddTicks(1), default)
        );
    }

    [Fact]
    public async Task APurgeDeletesABacklogInBatches()
    {
        var commands = new StoreCommands();
        await using var f = new PrimitivesFixture(interceptors: [commands]);
        await f.InitializeAsync();
        var store = new EfOneTimeIntentStore<PrimitivesContext>(f)
        {
            PurgeBatchSize = 2,
        };
        OneTimeIntent intent = Intent("recovery");
        for (int i = 0; i < 5; i++)
        {
            await store.AddAsync(intent with { Id = Guid.NewGuid() }, default);
        }
        OneTimeIntent kept = intent with
        {
            Id = Guid.NewGuid(),
            ExpiresAt = intent.ExpiresAt.AddHours(1),
        };
        await store.AddAsync(kept, default);

        commands.Clear();
        DateTimeOffset cutoff = intent.ExpiresAt.AddTicks(1);
        Assert.Equal(5, await store.PurgeAsync(cutoff, default));
        // Two full batches and a partial one, one statement per row.
        Assert.Equal(3, commands.Of("SELECT", "one_time_intents"));
        Assert.Equal(5, commands.Of("DELETE", "one_time_intents"));
        Assert.NotNull(await store.FindAsync(kept.Id, default));

        commands.Clear();
        Assert.Equal(0, await store.PurgeAsync(cutoff, default));
        Assert.Equal(1, commands.Count);
    }

    // Stopped after its first row, a purge keeps what it deleted and the
    // next one finishes; a row renewed between the read of its key and the
    // delete stays.
    [Fact]
    public async Task AStoppedPurgeResumesAndARenewedRowStays()
    {
        var commands = new StoreCommands();
        await using var f = new PrimitivesFixture(interceptors: [commands]);
        await f.InitializeAsync();
        var store = new EfOneTimeIntentStore<PrimitivesContext>(f)
        {
            PurgeBatchSize = 2,
        };
        OneTimeIntent intent = Intent("recovery");
        for (int i = 0; i < 6; i++)
        {
            await store.AddAsync(intent with { Id = Guid.NewGuid() }, default);
        }
        DateTimeOffset cutoff = intent.ExpiresAt.AddTicks(1);
        using var stop = new CancellationTokenSource();
        commands.After = _ => stop.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            store.PurgeAsync(cutoff, stop.Token)
        );
        commands.After = null;
        Assert.Equal(5, await CountAsync());

        // The first row of the next batch is renewed just before its delete.
        commands.Before = text =>
        {
            if (!text.StartsWith("DELETE", StringComparison.Ordinal))
            {
                return;
            }
            commands.Before = null;
            using PrimitivesContext other = f.CreateDbContext();
            other
                .Set<OneTimeIntentRecord>()
                .OrderBy(row => row.Id)
                .Take(1)
                .ExecuteUpdate(update =>
                    update.SetProperty(
                        row => row.ExpiresUtcTicks,
                        cutoff.AddHours(1).UtcTicks
                    )
                );
        };
        Assert.Equal(4, await store.PurgeAsync(cutoff, default));
        Assert.Equal(1, await CountAsync());

        async Task<int> CountAsync()
        {
            await using PrimitivesContext context = f.CreateDbContext();
            return await context.Set<OneTimeIntentRecord>().CountAsync();
        }
    }

    [Fact]
    public async Task ALoginOfTheMaximumLengthIsKeptAndOneMoreIsRefused()
    {
        await using var f = new PrimitivesFixture();
        await f.InitializeAsync();
        var store = new EfOneTimeIntentStore<PrimitivesContext>(f);
        OneTimeIntent intent = Intent("email-login") with
        {
            Login = new string('l', 256),
        };

        await store.AddAsync(intent, default);
        Assert.Equal(
            intent.Login,
            (await store.FindAsync(intent.Id, default))!.Login
        );
        await Assert.ThrowsAsync<ArgumentException>(() =>
            store.AddAsync(
                Intent("email-login") with
                {
                    Login = new string('l', 257),
                },
                default
            )
        );
    }

    // Sets an unused low bit of the character at index: the selector's last
    // character carries 4 unused bits and the secret's last one 2, so a
    // canonical character there is never the alphabet's last.
    internal static string NonCanonical(string token, int index)
    {
        const string alphabet =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        return token[..index]
            + alphabet[
                alphabet.IndexOf(token[index], StringComparison.Ordinal) + 1
            ]
            + token[(index + 1)..];
    }

    private static IEnumerable<string?> MalformedVariants(string token) =>
        [
            NonCanonical(token, 21),
            NonCanonical(token, 65),
            NonCanonical(NonCanonical(token, 21), 65),
            null,
            "",
            token[..^1],
            token + "A",
            token[..5] + "+" + token[6..],
            token[..5] + "/" + token[6..],
            token[..^1] + "=",
            token + "==",
            token[..21] + "=" + token[22..],
            " " + token,
            token + " ",
            token + "\n",
            token[..5] + " " + token[6..],
            token.Replace('.', '-'),
            token.Replace('.', ':'),
            token.Replace(".", ""),
            token.Replace(".", ".."),
            token[23..] + "." + token[..22],
        ];

    private static string FlipCase(string token)
    {
        int at = token.AsSpan(0, 21).IndexOfAnyInRange('a', 'z');
        if (at < 0)
        {
            at = token.AsSpan(0, 21).IndexOfAnyInRange('A', 'Z');
        }
        char c = token[at];
        return token[..at]
            + (
                char.IsUpper(c)
                    ? char.ToLowerInvariant(c)
                    : char.ToUpperInvariant(c)
            )
            + token[(at + 1)..];
    }

    private static async Task ConcurrentConsumptionAsync(bool postgres)
    {
        await using var f = new PrimitivesFixture(postgres);
        await f.InitializeAsync();
        (OneTimeIntentService service, _) = Create(f);
        IssuedOneTimeIntent issued = await service.IssueAsync(
            "recovery",
            Subject,
            7,
            TimeSpan.FromMinutes(30)
        );

        OneTimeIntentRedemption[] results = await Task.WhenAll(
            Enumerable
                .Range(0, 16)
                .Select(_ =>
                    Task.Run(() =>
                        service.ConsumeAsync(issued.Token, "recovery", 7)
                    )
                )
        );

        Assert.Single(results, value =>
            value.Status == OneTimeIntentStatus.Redeemed
        );
        Assert.All(
            results.Where(value =>
                value.Status != OneTimeIntentStatus.Redeemed
            ),
            value => Assert.Equal(OneTimeIntentStatus.AlreadyUsed, value.Status)
        );
    }

    // A row written before 0.29 with another spelling of the user id, or a
    // user id that is no Guid: revocation matches only the lowercase "D"
    // text, so the row must not be consumable either. A case-insensitive
    // SQL Server collation also matches the uppercase spelling, so that row
    // may be revoked; either way nothing of it survives.
    private static async Task LegacySpellingAsync(bool postgres)
    {
        await using var f = new PrimitivesFixture(postgres);
        await f.InitializeAsync();
        (OneTimeIntentService service, _) = Create(f);
        string canonical = TestUserIds.Text("user-1");
        foreach (
            string stored in new[]
            {
                canonical.ToUpperInvariant(),
                "{" + canonical + "}",
                "user-1@example.test",
            }
        )
        {
            IssuedOneTimeIntent issued = await service.IssueAsync(
                "recovery",
                Subject,
                1,
                TimeSpan.FromHours(1)
            );
            await using (PrimitivesContext context = f.CreateDbContext())
            {
                OneTimeIntentRecord row = await context
                    .Set<OneTimeIntentRecord>()
                    .SingleAsync(value => value.Id == issued.Id);
                row.UserId = stored;
                await context.SaveChangesAsync();
            }

            int revoked = await service.RevokeForSubjectAsync(Subject);
            Assert.Equal(
                postgres
                && TestServer.UsesSqlServer
                && string.Equals(
                    stored,
                    canonical,
                    StringComparison.OrdinalIgnoreCase
                )
                    ? 1
                    : 0,
                revoked
            );
            Assert.Null(
                await new EfOneTimeIntentStore<PrimitivesContext>(f).FindAsync(
                    issued.Id,
                    default
                )
            );
            Assert.Equal(
                OneTimeIntentStatus.Invalid,
                (await service.ConsumeAsync(issued.Token, "recovery", 1)).Status
            );
        }
    }

    private static async Task RevocationAsync(bool postgres)
    {
        await using var f = new PrimitivesFixture(postgres);
        await f.InitializeAsync();
        (OneTimeIntentService service, _) = Create(f);
        AuthenticationSubject other = new("cloud", TestUserIds.Of("user-2"));
        async Task<string> IssueAsync(
            string purpose,
            AuthenticationSubject? subject = null
        ) =>
            (
                await service.IssueAsync(
                    purpose,
                    subject ?? Subject,
                    1,
                    TimeSpan.FromHours(1)
                )
            ).Token;
        string self = await IssueAsync("foundation.password-reset");
        string staff = await IssueAsync(
            "foundation.password-reset.staff.0123456789abcdef"
        );
        string consumed = await IssueAsync("foundation.password-reset");
        OneTimeIntent spent = (
            await service.ConsumeAsync(consumed, "foundation.password-reset", 1)
        ).Intent!;
        // Shares the prefix without the dot.
        string sibling = await IssueAsync("foundation.password-resets");
        string pattern = await IssueAsync("a_b");
        // Would match an unescaped LIKE 'a_b.%'.
        string nearMiss = await IssueAsync("axb.c");
        string link = await IssueAsync("foundation.email-link.0123abcd");
        string others = await IssueAsync("foundation.password-reset", other);

        Assert.Equal(
            2,
            await service.RevokeForSubjectAsync(
                Subject,
                "foundation.password-reset"
            )
        );
        foreach (
            (string token, string purpose) in new[]
            {
                (self, "foundation.password-reset"),
                (staff, "foundation.password-reset.staff.0123456789abcdef"),
            }
        )
        {
            Assert.Equal(
                OneTimeIntentStatus.Invalid,
                (await service.ConsumeAsync(token, purpose, 1)).Status
            );
        }
        // A consumed intent keeps its follow-up.
        Assert.True(await service.FinishAsync(spent.Id));
        Assert.Equal(1, await service.RevokeForSubjectAsync(Subject, "a_b"));
        Assert.Equal(
            OneTimeIntentStatus.Invalid,
            (await service.ConsumeAsync(pattern, "a_b", 1)).Status
        );
        Assert.Equal(
            OneTimeIntentStatus.Redeemed,
            (await service.ConsumeAsync(nearMiss, "axb.c", 1)).Status
        );
        // Every purpose: the sibling and the login link, not the consumed
        // ones nor another subject's.
        Assert.Equal(2, await service.RevokeForSubjectAsync(Subject));
        Assert.Equal(
            OneTimeIntentStatus.Invalid,
            (
                await service.ConsumeAsync(
                    sibling,
                    "foundation.password-resets",
                    1
                )
            ).Status
        );
        Assert.Equal(
            OneTimeIntentStatus.Invalid,
            (
                await service.ConsumeAsync(
                    link,
                    "foundation.email-link.0123abcd",
                    1
                )
            ).Status
        );
        Assert.Equal(0, await service.RevokeForSubjectAsync(Subject));

        // One intent: only while unconsumed.
        Assert.True(OneTimeIntentService.TryParse(others, out Guid id, out _));
        Assert.False(await service.RevokeAsync(spent.Id));
        Assert.True(await service.RevokeAsync(id));
        Assert.False(await service.RevokeAsync(id));
        Assert.Equal(
            OneTimeIntentStatus.Invalid,
            (
                await service.ConsumeAsync(
                    others,
                    "foundation.password-reset",
                    1
                )
            ).Status
        );
        await using PrimitivesContext db = f.CreateDbContext();
        Assert.Equal(2, await db.Set<OneTimeIntentRecord>().CountAsync());
    }

    private static (OneTimeIntentService Service, ManualClock Clock) Create(
        PrimitivesFixture fixture
    )
    {
        var clock = new ManualClock();
        return (
            new OneTimeIntentService(
                new EfOneTimeIntentStore<PrimitivesContext>(fixture),
                clock
            ),
            clock
        );
    }

    // Two full batches of 500 and a rest, all with one expiry.
    private static async Task LargePurgeAsync(bool postgres)
    {
        await using var f = new PrimitivesFixture(postgres);
        await f.InitializeAsync();
        var store = new EfOneTimeIntentStore<PrimitivesContext>(f);
        OneTimeIntent kept = Intent("recovery");
        await store.AddAsync(kept, default);
        await using (PrimitivesContext context = f.CreateDbContext())
        {
            context.AddRange(
                Enumerable
                    .Range(0, 1201)
                    .Select(_ => new OneTimeIntentRecord
                    {
                        Id = Guid.NewGuid(),
                        Purpose = kept.Purpose,
                        Authority = Subject.Authority,
                        UserId = AuthenticationRules.UserId(Subject.UserId),
                        TokenHash = kept.TokenHash,
                        CreatedUtcTicks = kept.CreatedAt.UtcTicks,
                        ExpiresUtcTicks = kept.ExpiresAt.UtcTicks - 1,
                    })
            );
            await context.SaveChangesAsync();
        }

        Assert.Equal(1201, await store.PurgeAsync(kept.ExpiresAt, default));

        await using PrimitivesContext db = f.CreateDbContext();
        Assert.Equal(
            kept.Id,
            (await db.Set<OneTimeIntentRecord>().SingleAsync()).Id
        );
    }

    // Every subject has an expired slot row and the expired intent it points
    // to. A replacement renews the slot before the purge deletes it, or
    // inserts it again after: either way no command fails, a retried one
    // included, and one intent stays outstanding.
    private static async Task PurgeRaceAsync(bool postgres)
    {
        var commands = new StoreCommands();
        await using var f = new PrimitivesFixture(postgres, commands);
        await f.InitializeAsync();
        var store = new EfOneTimeIntentStore<PrimitivesContext>(f);
        AuthenticationSubject[] subjects =
        [
            .. Enumerable
                .Range(0, 40)
                .Select(i => new AuthenticationSubject(
                    "cloud",
                    TestUserIds.Of("race-" + i)
                )),
        ];
        DateTimeOffset start = new ManualClock().Now;
        DateTimeOffset later = start.AddHours(1);
        foreach (AuthenticationSubject subject in subjects)
        {
            await ReplaceAsync(subject, start);
        }

        Task<int> purge = Task.Run(async () =>
        {
            int deleted = 0;
            for (int pass = 0; pass < 5; pass++)
            {
                deleted += await store.PurgeAsync(later, default);
            }
            return deleted;
        });
        // One replacement per subject, so none has a reason to fail; bounded,
        // as the other tests of the run share the server's connections.
        await Parallel.ForEachAsync(
            subjects,
            new ParallelOptions { MaxDegreeOfParallelism = 16 },
            async (subject, _) => await ReplaceAsync(subject, later)
        );

        Assert.InRange(await purge, 0, 2 * subjects.Length);
        Assert.Equal(0, commands.Failures);
        foreach (AuthenticationSubject subject in subjects)
        {
            Assert.Equal(
                1,
                await store.RevokeForSubjectAsync(subject, "recovery", default)
            );
        }

        Task ReplaceAsync(AuthenticationSubject subject, DateTimeOffset now) =>
            store.ReplaceForSubjectAsync(
                Intent("recovery") with
                {
                    Subject = subject,
                    CreatedAt = now,
                    ExpiresAt = now.AddMinutes(10),
                },
                "recovery",
                default
            );
    }

    private static OneTimeIntent Intent(string purpose)
    {
        DateTimeOffset now = new ManualClock().Now;
        return new(
            Guid.NewGuid(),
            purpose,
            Subject,
            1,
            AuthenticationRules.Hash(AuthenticationRules.Token()),
            now,
            now.AddMinutes(10)
        );
    }

    private static int IndexOf(byte[] haystack, byte[] needle)
    {
        for (int i = 0; i <= haystack.Length - needle.Length; i++)
        {
            if (haystack.AsSpan(i, needle.Length).SequenceEqual(needle))
            {
                return i;
            }
        }
        return -1;
    }

    private sealed class StoreWithoutRevocation : IOneTimeIntentStore
    {
        public Task AddAsync(
            OneTimeIntent intent,
            CancellationToken cancellationToken
        ) => Task.CompletedTask;

        public Task<OneTimeIntent?> FindAsync(
            Guid id,
            CancellationToken cancellationToken
        ) => Task.FromResult<OneTimeIntent?>(null);

        public Task<bool> TryConsumeAsync(
            Guid id,
            string tokenHash,
            string purpose,
            long credentialVersion,
            DateTimeOffset now,
            CancellationToken cancellationToken
        ) => Task.FromResult(false);

        public Task<bool> TryFinishAsync(
            Guid id,
            DateTimeOffset now,
            CancellationToken cancellationToken
        ) => Task.FromResult(false);

        public Task<int> PurgeAsync(
            DateTimeOffset expiredBefore,
            CancellationToken cancellationToken
        ) => Task.FromResult(0);
    }

    // Counts the INSERT statements the store runs.
    private sealed class InsertCounter : DbCommandInterceptor
    {
        private int _count;

        public int Count => Volatile.Read(ref _count);

        public override ValueTask<
            InterceptionResult<DbDataReader>
        > ReaderExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<DbDataReader> result,
            CancellationToken cancellationToken = default
        )
        {
            Inspect(command);
            return base.ReaderExecutingAsync(
                command,
                eventData,
                result,
                cancellationToken
            );
        }

        public override ValueTask<
            InterceptionResult<int>
        > NonQueryExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<int> result,
            CancellationToken cancellationToken = default
        )
        {
            Inspect(command);
            return base.NonQueryExecutingAsync(
                command,
                eventData,
                result,
                cancellationToken
            );
        }

        private void Inspect(DbCommand command)
        {
            if (
                command
                    .CommandText.TrimStart()
                    .StartsWith("INSERT", StringComparison.OrdinalIgnoreCase)
            )
            {
                Interlocked.Increment(ref _count);
            }
        }
    }

    // Throws on the failAt-th context it creates, and only on that one.
    private sealed class FailingFactory(
        IDbContextFactory<PrimitivesContext> inner,
        int failAt
    ) : IDbContextFactory<PrimitivesContext>
    {
        public int Created { get; private set; }

        public PrimitivesContext CreateDbContext() =>
            ++Created == failAt
                ? throw new InvalidOperationException("attempt failed")
                : inner.CreateDbContext();
    }
}
