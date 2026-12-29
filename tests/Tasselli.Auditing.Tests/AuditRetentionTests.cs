using System.Collections.Concurrent;
using System.Collections.Immutable;
using System.Diagnostics.Metrics;
using System.Text;
using System.Text.Json.Nodes;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Tasselli.Application.Auditing;
using Tasselli.Application.Scoping;
using Tasselli.Auditing;
using Tasselli.Auditing.EntityFrameworkCore;
using Tasselli.Authentication.EntityFrameworkCore;
using Tasselli.Tenancy;

namespace Tasselli.Integrations.Tests;

public sealed class AuditRetentionTests
{
    // Tests run in parallel: count only the verifications of the test that
    // sets it.
    private static readonly AsyncLocal<bool> CountsFailures = new();

    [Theory]
    [InlineData("Records:s12.c-acme.r2", "r2")]
    [InlineData("Records:s12.c-acme", "")]
    [InlineData("Records:c-acme.r2", "")]
    [InlineData("Records:default", "")]
    [InlineData("Records:t1", "")]
    [InlineData("Records:s3.c-acme.r2.x", null)]
    [InlineData("Records:s3.c-acme.2r", null)]
    [InlineData("Records:s3.c-", null)]
    [InlineData("Records:s3.t1", null)]
    [InlineData("Records:s03.c-acme.r2", null)]
    [InlineData("Records:s0.c-x.r2", "r2")]
    [InlineData("nope", null)]
    public void TheRetentionClassComesFromTheChainId(
        string chainId,
        string? expected
    ) => Assert.Equal(expected, AuditRetirements.RetentionClass(chainId));

    [Fact]
    public async Task CheckpointKeysNeverVerifyRetirementsAndTheReverse()
    {
        using var checkpointKeys = new PemAuditCheckpointSigner(
            new AuditCheckpointSigningOptions
            {
                Keys = [new("k1", AuditFixture.Pem())],
            }
        );
        using var retentionKeys = new PemAuditCheckpointSigner(
            new AuditCheckpointSigningOptions
            {
                Keys = [new("r1", AuditFixture.Pem())],
            }
        );
        string hash = AuditHashes.Genesis(AuditRetentionFixture.Chain);
        var unsigned = new AuditRetirement(
            Guid.NewGuid(),
            AuditRetentionFixture.Chain,
            3,
            hash,
            Guid.NewGuid(),
            1,
            2,
            Guid.NewGuid(),
            3,
            "r1",
            PemAuditCheckpointSigner.Es256,
            ""
        );
        AuditRetirement retirement = unsigned with
        {
            Signature = AuditChainVerifier.Encode(
                await retentionKeys.SignAsync(
                    "r1",
                    AuditRetirements.Payload(unsigned, "r1", "ES256"),
                    default
                )
            ),
        };
        Assert.True(
            AuditRetirements.SignatureValid(
                retirement,
                retentionKeys.PublicKeys
            )
        );
        // The same key id published as a checkpoint key does not help: a
        // checkpoint key never verifies a retirement.
        Assert.False(
            AuditRetirements.SignatureValid(
                retirement,
                checkpointKeys.PublicKeys
            )
        );
        Assert.False(
            AuditRetirements.SignatureValid(
                retirement,
                [checkpointKeys.PublicKeys[0] with { KeyId = "r1" }]
            )
        );

        // A checkpoint signed by the retention key verifies with no
        // checkpoint key, and its signature never verifies a retirement.
        byte[] checkpointPayload = AuditHashes.CheckpointPayload(
            AuditRetentionFixture.Chain,
            3,
            hash,
            1,
            "r1",
            "ES256"
        );
        var checkpoint = new AuditCheckpoint(
            Guid.NewGuid(),
            AuditRetentionFixture.Chain,
            3,
            hash,
            1,
            "r1",
            "ES256",
            AuditChainVerifier.Encode(
                await retentionKeys.SignAsync("r1", checkpointPayload, default)
            )
        );
        Assert.False(
            AuditChainVerifier.SignatureValid(
                checkpoint,
                checkpointKeys.PublicKeys
            )
        );
        Assert.False(
            AuditRetirements.SignatureValid(
                retirement with
                {
                    Signature = checkpoint.Signature,
                },
                retentionKeys.PublicKeys
            )
        );
    }

    [Fact]
    public async Task ARetentionKeyVerifiesOnlyFromItsValidFromUntilBeforeItsValidUntil()
    {
        using var retentionKeys = new PemAuditCheckpointSigner(
            new AuditCheckpointSigningOptions
            {
                Keys = [new("r1", AuditFixture.Pem())],
            }
        );
        var unsigned = new AuditRetirement(
            Guid.NewGuid(),
            AuditRetentionFixture.Chain,
            3,
            AuditHashes.Genesis(AuditRetentionFixture.Chain),
            Guid.NewGuid(),
            1,
            2,
            Guid.NewGuid(),
            3,
            "r1",
            PemAuditCheckpointSigner.Es256,
            ""
        );
        AuditRetirement retirement = unsigned with
        {
            Signature = AuditChainVerifier.Encode(
                await retentionKeys.SignAsync(
                    "r1",
                    AuditRetirements.Payload(unsigned, "r1", "ES256"),
                    default
                )
            ),
        };
        AuditPublicKey key = retentionKeys.PublicKeys[0];
        var retired = new DateTimeOffset(2, TimeSpan.Zero);
        Assert.True(
            AuditRetirements.SignatureValid(
                retirement,
                [key with { ValidFrom = retired }]
            )
        );
        Assert.False(
            AuditRetirements.SignatureValid(
                retirement,
                [key with { ValidFrom = retired.AddTicks(1) }]
            )
        );
        Assert.True(
            AuditRetirements.SignatureValid(
                retirement,
                [key with { ValidUntil = retired.AddTicks(1) }]
            )
        );
        Assert.False(
            AuditRetirements.SignatureValid(
                retirement,
                [key with { ValidUntil = retired }]
            )
        );
        Assert.False(
            AuditRetirements.SignatureValid(
                retirement with
                {
                    Signature = "not base64url!",
                },
                [key]
            )
        );
    }

    [Fact]
    public async Task ARetirementTimeRunsFromTickZeroToTheLastTick()
    {
        using var retentionKeys = new PemAuditCheckpointSigner(
            new AuditCheckpointSigningOptions
            {
                Keys = [new("r1", AuditFixture.Pem())],
            }
        );
        long last = DateTimeOffset.MaxValue.UtcTicks;
        foreach (
            (long retiredTicks, bool expected) in new[]
            {
                (0L, true),
                (-1L, false),
                (last, true),
                (last + 1, false),
            }
        )
        {
            var unsigned = new AuditRetirement(
                Guid.NewGuid(),
                AuditRetentionFixture.Chain,
                3,
                AuditHashes.Genesis(AuditRetentionFixture.Chain),
                Guid.NewGuid(),
                0,
                retiredTicks,
                Guid.NewGuid(),
                3,
                "r1",
                PemAuditCheckpointSigner.Es256,
                ""
            );
            AuditRetirement retirement = unsigned with
            {
                Signature = AuditChainVerifier.Encode(
                    await retentionKeys.SignAsync(
                        "r1",
                        AuditRetirements.Payload(unsigned, "r1", "ES256"),
                        default
                    )
                ),
            };
            Assert.Equal(
                expected,
                AuditRetirements.SignatureValid(
                    retirement,
                    retentionKeys.PublicKeys
                )
            );
        }
    }

    [Fact]
    public async Task AnOriginHoldsWithAZeroMinimumRetentionButNotANegativeOne()
    {
        await using AuditRetentionFixture f = await RetiredAsync();

        AuditFixture.Consistent(
            await f.VerifyAsync(options =>
                options with
                {
                    MinimumRetention = ImmutableDictionary<
                        string,
                        TimeSpan
                    >.Empty.Add("", TimeSpan.Zero),
                }
            )
        );
        await Invalid(f, options =>
            options with
            {
                MinimumRetention = ImmutableDictionary<
                    string,
                    TimeSpan
                >.Empty.Add("", TimeSpan.FromTicks(-1)),
            }
        );
    }

    [Fact]
    public async Task TheOriginIsNeitherARetiredAnchorNorComparedWithTheHeadOnceAnEntryFollowsIt()
    {
        await using AuditRetentionFixture f = await RetiredAsync();
        AuditRetirement origin = (
            await f.Source.ReadOriginAsync(AuditRetentionFixture.Chain, default)
        )!;
        AuditCheckpoint atOrigin = (
            await f.Source.LastCheckpointAsync(
                AuditRetentionFixture.Chain,
                default
            )
        )!;
        Assert.Equal(origin.CheckpointId, atOrigin.Id);

        // An anchor at the origin is checked like any checkpoint, only those
        // below it are counted as retired.
        AuditVerificationReport anchored = await f.VerifyAsync(options =>
            options with
            {
                TrustedCheckpoints = [atOrigin],
            }
        );
        Assert.Equal(0, anchored.AnchorsRetired);
        AuditFixture.Consistent(anchored);

        // One entry follows the origin, so a head left at the origin is not
        // held to the origin's hash.
        AuditVerificationReport report = await f.VerifyAsync(options =>
            options with
            {
                Head = new AuditChainHead(
                    AuditRetentionFixture.Chain,
                    origin.ThroughSequence,
                    new string('a', 64),
                    0
                ),
            }
        );
        Assert.Equal(origin.ThroughSequence + 1, report.LastSequence);
        Assert.Equal(report.FromSequence, report.LastSequence);
        AuditFixture.Consistent(report);
    }

    [Theory]
    [InlineData("a", true)]
    [InlineData("z", true)]
    [InlineData("az09_-", true)]
    [InlineData("a9", true)]
    [InlineData("aaaaaaaaaaaaaaaa", true)]
    [InlineData("aaaaaaaaaaaaaaaaa", false)]
    [InlineData("", false)]
    [InlineData("1a", false)]
    [InlineData("a!", false)]
    public void ARetentionClassIsALowercaseLetterThenUpToFifteenClassCharacters(
        string value,
        bool expected
    ) => Assert.Equal(expected, AuditRetirements.IsRetentionClass(value));

    [Fact]
    public async Task ARetirementAtATakenSequenceReturnsTheStoredOneAndAnyOtherConflictThrows()
    {
        await using var f = new AuditRetentionFixture();
        await f.InitializeAsync();
        string hash = AuditHashes.Genesis(AuditRetentionFixture.Chain);
        var first = new AuditRetirement(
            Guid.NewGuid(),
            AuditRetentionFixture.Chain,
            3,
            hash,
            Guid.NewGuid(),
            0,
            0,
            Guid.NewGuid(),
            3,
            "r1",
            "ES256",
            "signature"
        );
        AuditRetirement second = first with
        {
            Id = Guid.NewGuid(),
            ThroughSequence = 6,
        };
        Assert.Equal(first, await f.Source.AddRetirementAsync(first, default));
        Assert.Equal(
            second,
            await f.Source.AddRetirementAsync(second, default)
        );
        Assert.Equal(
            second,
            await f.Source.AddRetirementAsync(
                second with
                {
                    Id = Guid.NewGuid(),
                },
                default
            )
        );
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            f.Source.AddRetirementAsync(
                second with
                {
                    ThroughSequence = 9,
                },
                default
            )
        );
        foreach (string invalid in new[] { new string('r', 16385), "r\0r" })
        {
            AuditException error = await Assert.ThrowsAsync<AuditException>(
                () =>
                    f.Source.SetRetirementReceiptAsync(
                        first.Id,
                        invalid,
                        default
                    )
            );
            Assert.Equal(AuditErrorCodes.InvalidValue, error.Code);
        }
        string receipt = new('r', 16384);
        await f.Source.SetRetirementReceiptAsync(second.Id, receipt, default);
        Assert.Equal(
            receipt,
            (
                await f.Source.ReadOriginAsync(
                    AuditRetentionFixture.Chain,
                    default
                )
            )!.ExternalReceipt
        );
    }

    [Fact]
    public Task RetiresThroughACheckpointAndTheChainStillVerifies() =>
        RetiresAndVerifies(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresRetiresThroughACheckpointAndTheChainStillVerifies() =>
        RetiresAndVerifies(true);

    [Fact]
    public Task CrashAfterTheRowThenResume() => CrashThenResume(false, 1);

    [Fact]
    public Task CrashAfterHalfTheDeletesThenResume() =>
        CrashThenResume(false, 5);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresCrashAfterTheRowThenResume() =>
        CrashThenResume(true, 1);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresCrashAfterHalfTheDeletesThenResume() =>
        CrashThenResume(true, 5);

    [Fact]
    public Task ASealTimeTooEarlyIsRefusedAndTheEventStays() =>
        ASealTimeTooEarlyIsRefusedAndTheEventStaysCore(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresASealTimeTooEarlyIsRefusedAndTheEventStays() =>
        ASealTimeTooEarlyIsRefusedAndTheEventStaysCore(true);

    [Fact]
    public async Task AnUnsealedEventTimesOutAndRefusesTheRun()
    {
        await using var f = new AuditRetentionFixture();
        await f.InitializeAsync();
        await f.WriteAndSealAsync(4);
        f.Advance(AuditRetentionFixture.Year + TimeSpan.FromDays(1));
        f.Recorder.Seals = false;
        f.Options.AttestationTimeout = TimeSpan.FromSeconds(1);

        (AuditRetirement? retired, bool refused) = await f.RetireAsync();

        Assert.Null(retired);
        Assert.True(refused);
        Assert.Equal(4, await f.CountAsync<AuditEntryRecord>());
        Assert.Single(await f.RetiredEventsAsync());
    }

    [Fact]
    public async Task NothingIsRetiredBeforeTheRetentionPeriod()
    {
        await using var f = new AuditRetentionFixture();
        await f.InitializeAsync();
        await f.WriteAndSealAsync(4);
        f.Advance(AuditRetentionFixture.Year - TimeSpan.FromDays(1));

        (AuditRetirement? retired, bool refused) = await f.RetireAsync();

        Assert.Null(retired);
        Assert.False(refused);
        Assert.Empty(await f.RetiredEventsAsync());
    }

    [Fact]
    public async Task AChainRetentionCannotPlaceIsLoggedOnEveryPass()
    {
        await using var f = new AuditRetentionFixture();
        await f.InitializeAsync();
        await f.WriteAndSealAsync(4);
        await using (RetentionContext context = f.CreateDbContext())
        {
            // Sealed by a single-database host: a prefix outside the company
            // grammar, and a company partition of another index.
            // An Access chain is never retained here, so never warned about.
            foreach (
                string chainId in new[]
                {
                    "Records:s1.legacy",
                    "Records:s1.c-x",
                    "Access:s1.legacy",
                }
            )
            {
                context.Add(
                    new AuditChainHeadRecord
                    {
                        ChainId = chainId,
                        Sequence = 3,
                        ChainHash = AuditHashes.Genesis(chainId),
                    }
                );
            }
            await context.SaveChangesAsync();
        }
        f.Advance(AuditRetentionFixture.Year + TimeSpan.FromDays(1));
        var logger = new WarningLogger<AuditRetention>();
        using AuditRetention retention = f.Retention(logger);

        AuditRetentionResult first = await retention.RetireDatabaseAsync(
            new(0)
        );
        AuditRetentionResult second = await retention.RetireDatabaseAsync(
            new(0)
        );

        Assert.Equal(1, first.ChainsRetired);
        Assert.Equal(0, second.ChainsRetired);
        // Each pass names both Records chains, and nothing else.
        Assert.Equal(
            [
                "Records:s1.c-x",
                "Records:s1.c-x",
                "Records:s1.legacy",
                "Records:s1.legacy",
            ],
            logger
                .Warnings.Select(message =>
                {
                    Assert.StartsWith(
                        "Audit retention cannot retire chain ",
                        message,
                        StringComparison.Ordinal
                    );
                    Assert.EndsWith(
                        " in database 0: its partition prefix names no retention class or another database.",
                        message,
                        StringComparison.Ordinal
                    );
                    return message.Split(' ')[5];
                })
                .Order(StringComparer.Ordinal)
        );
    }

    [Fact]
    public async Task ABrokenRangeIsNeverRetired()
    {
        await using var f = new AuditRetentionFixture();
        await f.InitializeAsync();
        await f.WriteAndSealAsync(4);
        f.Advance(AuditRetentionFixture.Year + TimeSpan.FromDays(1));
        await using (RetentionContext db = f.CreateDbContext())
        {
            await db.Set<AuditEntryRecord>()
                .OrderBy(row => row.RecordedUtcTicks)
                .Take(1)
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(row => row.EntityType, "forged")
                );
        }

        (AuditRetirement? retired, bool refused) = await f.RetireAsync();

        Assert.Null(retired);
        Assert.True(refused);
        Assert.Empty(await f.RetiredEventsAsync());
        Assert.Equal(4, await f.CountAsync<AuditEntryRecord>());
    }

    [Theory]
    [InlineData("", 365, true)]
    [InlineData("", 1, true)]
    [InlineData("", 366, false)]
    [InlineData("", 0, false)]
    [InlineData("r2", 1, false)]
    public void AMinimumRetentionIsPositiveAndAtMostTheRetentionOfItsClass(
        string retentionClass,
        int days,
        bool expected
    )
    {
        AuditRetentionOptions options = ValidOptions();
        options.MinimumRetention[retentionClass] = TimeSpan.FromDays(days);

        Assert.Equal(expected, options.IsValid());
    }

    [Theory]
    [InlineData(null, true)]
    [InlineData(60, true)]
    [InlineData(59, false)]
    public void AHostedPassRunsAtMostOnceAMinute(int? seconds, bool expected)
    {
        AuditRetentionOptions options = ValidOptions();
        options.PassInterval = seconds is { } value
            ? TimeSpan.FromSeconds(value)
            : null;

        Assert.Equal(expected, options.IsValid());
    }

    [Fact]
    public void RetentionNeedsAClassWithAPositivePeriod()
    {
        AuditRetentionOptions options = ValidOptions();
        options.Classes.Clear();
        Assert.False(options.IsValid());
        options.Classes[""] = TimeSpan.Zero;
        Assert.False(options.IsValid());
        options.Classes[""] = TimeSpan.FromTicks(1);
        Assert.True(options.IsValid());
    }

    [Theory]
    [InlineData(10, 1000, true)]
    [InlineData(9, 1000, false)]
    [InlineData(1000, 1000, true)]
    [InlineData(1001, 1000, false)]
    public void TheAttestationPollIsAtLeastTenMillisecondsAndAtMostTheTimeout(
        int pollMilliseconds,
        int timeoutMilliseconds,
        bool expected
    )
    {
        AuditRetentionOptions options = ValidOptions();
        options.AttestationPollInterval = TimeSpan.FromMilliseconds(
            pollMilliseconds
        );
        options.AttestationTimeout = TimeSpan.FromMilliseconds(
            timeoutMilliseconds
        );

        Assert.Equal(expected, options.IsValid());
    }

    [Theory]
    [InlineData(1, true)]
    [InlineData(0, false)]
    [InlineData(5000, true)]
    [InlineData(5001, false)]
    public void ADeleteBatchHoldsOneToFiveThousandSeals(int size, bool expected)
    {
        AuditRetentionOptions options = ValidOptions();
        options.DeleteBatchSize = size;

        Assert.Equal(expected, options.IsValid());
    }

    [Fact]
    public async Task ACheckpointExactlyARetentionPeriodOldIsRetiredWhenSealedAtTheMinimum()
    {
        await using var f = new AuditRetentionFixture();
        await f.InitializeAsync();
        // Checkpoints at 1 and 4.
        await f.WriteAndSealAsync(4);
        AuditCheckpoint last = (
            await f.Source.LastCheckpointAsync(
                AuditRetentionFixture.Chain,
                default
            )
        )!;
        Assert.Equal(4, last.Sequence);
        // Both clocks, so the Audit.Retired seal is also exactly the minimum
        // retention after the checkpoint.
        f.Advance(
            TimeSpan.FromTicks(
                last.CreatedUtcTicks
                    + AuditRetentionFixture.Year.Ticks
                    - f.Clock.GetUtcNow().UtcTicks
            )
        );

        (AuditRetirement? retired, bool refused) = await f.RetireAsync();

        Assert.False(refused);
        Assert.Equal(4, retired!.ThroughSequence);
        AuditFixture.Consistent(await f.VerifyAsync());
    }

    // The wait for the Audit.Retired seal polls once a second for two
    // seconds: a seal found at the third poll retires, one that comes after
    // it does not.
    [Theory]
    [InlineData(2, true)]
    [InlineData(3, false)]
    public async Task TheAttestationWaitPollsUntilItsTimeoutAndNoLonger(
        int sealedOnDelay,
        bool retires
    )
    {
        await using var f = new AuditRetentionFixture();
        await f.InitializeAsync();
        await f.WriteAndSealAsync(4);
        f.Advance(AuditRetentionFixture.Year + TimeSpan.FromDays(1));
        f.Recorder.Seals = false;
        f.Options.AttestationTimeout = TimeSpan.FromSeconds(2);
        f.Options.AttestationPollInterval = TimeSpan.FromSeconds(1);
        using var retention = new AuditRetention(
            Microsoft.Extensions.Options.Options.Create(f.Options),
            new SingleTenantDatabaseRouter<RetentionContext>(
                f,
                null,
                f,
                NullLogger.Instance
            ),
            [f.Access],
            [f.Recorder],
            new DelayClock(f.Clock, sealedOnDelay, f.SealAccessAsync),
            NullLogger<AuditRetention>.Instance,
            f.Anchors
        );

        (AuditRetirement? retired, bool refused) = await retention.RetireAsync(
            f.Source,
            AuditRetentionFixture.Chain,
            CancellationToken.None
        );

        Assert.Equal(retires, retired is not null);
        Assert.Equal(!retires, refused);
        Assert.Single(await f.RetiredEventsAsync());
    }

    [Fact]
    public async Task ADatabaseWithMoreThanAPageOfChainsIsReadToItsLastChain()
    {
        await using var f = new AuditRetentionFixture();
        await f.InitializeAsync();
        await using (RetentionContext context = f.CreateDbContext())
        {
            // 201 chains of another database: one more than a page.
            for (int index = 0; index <= 200; index++)
            {
                string chainId = $"Records:s1.c-x{index:D3}";
                context.Add(
                    new AuditChainHeadRecord
                    {
                        ChainId = chainId,
                        Sequence = 1,
                        ChainHash = AuditHashes.Genesis(chainId),
                    }
                );
            }
            await context.SaveChangesAsync();
        }
        var logger = new WarningLogger<AuditRetention>();
        using AuditRetention retention = f.Retention(logger);

        await retention.RetireDatabaseAsync(new(0));

        Assert.Equal(201, logger.Warnings.Count);
    }

    [Fact]
    public async Task TheKeptSwitchIncludesASwitchAtTheLimitAndOneAtTheSkewBeforeTheLatest()
    {
        await using var f = new AuditRetentionFixture();
        await f.InitializeAsync();
        long first = f.Clock.GetUtcNow().UtcTicks;
        long skew = ChainAuditCapturePolicy.ClockSkew.Ticks;
        // Capture of "batch" turned on at 1, and again at 2 exactly the
        // clock skew later.
        await f.WriteAndSealAsync(
            2,
            3,
            new Dictionary<int, (string, bool)>
            {
                [1] = ("batch", true),
                [2] = ("batch", true),
            },
            (n, entry) =>
            {
                if (n == 2)
                {
                    entry.RecordedUtcTicks = first + skew;
                }
            }
        );

        // Both are the latest within the skew: the lower one is kept.
        Assert.Equal(
            1,
            await f.Source.ReadKeptSwitchAsync(
                AuditRetentionFixture.Chain,
                first + TimeSpan.TicksPerDay,
                default
            )
        );
        // With the limit at the first switch, it is the latest the policy
        // trusts and the second is dated past the limit.
        Assert.Equal(
            1,
            await f.Source.ReadKeptSwitchAsync(
                AuditRetentionFixture.Chain,
                first - skew,
                default
            )
        );
    }

    [Fact]
    public void RetentionKeysThatDoNotLoadAreNeverSeparate() =>
        Assert.False(new AuditRetentionOptions().IsSeparateFrom([]));

    [Fact]
    public async Task AnInvalidConfigurationOrARetentionKeyTrustedForCheckpointsIsRefused()
    {
        await using var f = new AuditRetentionFixture();
        AuditVerificationKeys keys = new([
            f.RetentionKeys[0] with
            {
                KeyId = "k2",
            },
        ]);

        Assert.Contains(
            "shares its key id or public key",
            Assert
                .Throws<ArgumentException>(() => f.Retention(keys: keys))
                .Message,
            StringComparison.Ordinal
        );
        f.Options.DeleteBatchSize = 0;
        Assert.Contains(
            "Invalid audit retention configuration",
            Assert.Throws<ArgumentException>(() => f.Retention()).Message,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task APassOverEveryDatabaseAddsUpWhatEachRetiredAndRefused()
    {
        await using var f = new AuditRetentionFixture();
        await f.InitializeAsync();
        await f.WriteAndSealAsync(8);
        f.Advance(AuditRetentionFixture.Year + TimeSpan.FromDays(1));
        using AuditRetention retention = f.Retention();

        await SetFirstEntityTypeAsync(f, "forged");
        Assert.Equal(new(0, 1, 0), await retention.RetireAsync());
        await SetFirstEntityTypeAsync(f, "batch");
        Assert.Equal(new(1, 0, 7), await retention.RetireAsync());
    }

    [Fact]
    public async Task ADatabaseWithoutTheAuditTablesIsSkipped()
    {
        await using var f = new AuditRetentionFixture();
        await using var other = AccessChainFixture.WithContext();
        using AuditRetention retention = f.Retention(
            router: new SingleTenantDatabaseRouter<AccessChainContext>(
                other,
                null,
                other,
                NullLogger.Instance
            )
        );

        Assert.Equal(new(0, 0, 0), await retention.RetireDatabaseAsync(new(0)));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AnAccountDatabaseThatFailsIsReportedAfterTheTenants(
        bool tenants
    )
    {
        await using var f = new AuditRetentionFixture();
        await f.InitializeAsync();
        await f.WriteAndSealAsync(8);
        f.Advance(AuditRetentionFixture.Year + TimeSpan.FromDays(1));
        FakeTenantRouter router = new(tenants ? [0, 1, 2] : [0])
        {
            Open = (_, _, _) => new(f.CreateDbContext()),
        };
        router.Unavailable.Add(0);
        router.Unavailable.Add(1);
        using AuditRetention retention = f.Retention(router: router);
        var logger = new WarningLogger<AuditRetentionService>();
        using var service = new AuditRetentionService(
            retention,
            Microsoft.Extensions.Options.Options.Create(
                new AuditRetentionOptions
                {
                    PassInterval = TimeSpan.FromHours(1),
                }
            ),
            f.Clock,
            logger
        );

        await service.StartAsync(CancellationToken.None);
        using var guard = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        while (logger.Causes.Count == 0)
        {
            await Task.Delay(20, guard.Token);
        }
        await service.StopAsync(CancellationToken.None);

        // One database: the line of a host without tenants, with its error.
        Assert.Equal(
            "The tenant is unavailable.",
            Assert
                .IsType<InvalidOperationException>(Assert.Single(logger.Causes))
                .Message
        );
        Assert.Equal(
            tenants
                ?
                [
                    "The audit retention pass of tenant database 1 failed with InvalidOperationException.",
                    "The audit retention pass failed.",
                ]
                : ["The audit retention pass failed."],
            logger.Errors
        );
        Assert.Equal<short>(tenants ? [0, 1, 2] : [0], router.Runs);
        await using RetentionContext db = f.CreateDbContext();
        Assert.Equal(tenants, await db.Set<AuditRetirementRecord>().AnyAsync());
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ATenantThatCannotBeUsedDoesNotStopTheRetentionPass(
        bool catalog
    )
    {
        // Database 1 is listed first and cannot be used.
        await using var broken = new AuditRetentionFixture();
        await broken.InitializeAsync();
        await using var f = new AuditRetentionFixture();
        await f.InitializeAsync();
        await f.WriteAndSealAsync(8);
        f.Advance(AuditRetentionFixture.Year + TimeSpan.FromDays(1));
        await using CatalogTenants<RetentionContext>? tenants = catalog
            ? await CatalogTenants<RetentionContext>.CreateAsync(
                server: false,
                new Dictionary<short, Func<RetentionContext>>
                {
                    [1] = broken.CreateDbContext,
                    [2] = f.CreateDbContext,
                },
                roles: TenantDatabaseAccess.Retention
            )
            : null;
        FakeTenantRouter router = tenants is null
            ? new FakeTenantRouter(1, 2)
            {
                AccountDatabase = new(0),
                Open = (_, _, _) => new(f.CreateDbContext()),
            }
            : new FakeTenantRouter(tenants.Router)
            {
                Running = () => tenants.Running,
                // The account database keeps no audit tables here.
                Open = (database, access, cancellationToken) =>
                    database.Index == 0
                        ? new(
                            new DbContext(
                                new DbContextOptionsBuilder()
                                    .UseSqlite("Data Source=:memory:")
                                    .Options
                            )
                        )
                        : tenants.Router.OpenAsync(
                            database,
                            access,
                            cancellationToken
                        ),
            };
        if (tenants is null)
        {
            router.Unavailable.Add(1);
        }
        else
        {
            await tenants.BreakAsync(1);
        }
        using AuditRetention retention = f.Retention(router: router);
        using var service = new AuditRetentionService(
            retention,
            Microsoft.Extensions.Options.Options.Create(
                new AuditRetentionOptions
                {
                    PassInterval = TimeSpan.FromHours(1),
                }
            ),
            f.Clock,
            NullLogger<AuditRetentionService>.Instance
        );

        await service.StartAsync(CancellationToken.None);
        using var guard = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        await using RetentionContext db = f.CreateDbContext();
        while (!await db.Set<AuditRetirementRecord>().AnyAsync(guard.Token))
        {
            await Task.Delay(20, guard.Token);
        }
        await service.StopAsync(CancellationToken.None);

        Assert.Equal<short>(catalog ? [0, 1, 2] : [1, 2], router.Runs.Order());
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    public async Task TheFailureOfTheOnlyDatabaseIsThrown(short index)
    {
        await using var f = new AuditRetentionFixture();
        using AuditRetention retention = f.Retention(
            router: new SingleTenantDatabaseRouter<RetentionContext>(
                f,
                null,
                null,
                NullLogger.Instance,
                index
            )
        );
        var logger = new WarningLogger<AuditRetentionService>();

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            retention.RetireEachAsync(logger, default)
        );

        Assert.Empty(logger.Errors);
    }

    [Fact]
    public async Task ARowLeftOutOfTheListFailsTheRetentionOfItsDatabase()
    {
        await using var f = new AuditRetentionFixture();
        await f.InitializeAsync();
        // The two ids differ only in case, and the last row has no index.
        using var listed = new ListedTenants(
            f.Clock,
            _ => f.CreateDbContext(),
            new("a", 1),
            new("b", 2),
            new("B", 3),
            new("c", 0)
        );
        using AuditRetention retention = f.Retention(router: listed.Router);
        var logger = new WarningLogger<AuditRetentionService>();

        await retention.RetireEachAsync(logger, default);

        Assert.Equal(
            new[] { -1, 2, 3 }.Select(index =>
                $"The audit retention pass of tenant database {index} failed with TenantUnavailableException."
            ),
            logger.Errors
        );
        Assert.Equal<short>([0, 1, -1, 2, 3], listed.Router.Runs);
        // The run of the host's own scheduler never answers as if it were whole.
        await Assert.ThrowsAsync<TenantUnavailableException>(() =>
            retention.RetireAsync()
        );
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [InlineData(true, true)]
    public async Task RetentionRunsInTheFrameOfItsDatabaseASuspendedOneIncluded(
        bool byChain,
        bool catalog
    )
    {
        await using var f = new AuditRetentionFixture();
        await f.InitializeAsync();
        await f.WriteAndSealAsync(8);
        f.Advance(AuditRetentionFixture.Year + TimeSpan.FromDays(1));
        await using CatalogTenants<RetentionContext>? tenants = catalog
            ? await CatalogTenants<RetentionContext>.CreateAsync(
                server: false,
                new Dictionary<short, Func<RetentionContext>>
                {
                    [1] = f.CreateDbContext,
                },
                roles: TenantDatabaseAccess.Retention
            )
            : null;
        FakeTenantRouter router = tenants is null
            ? new FakeTenantRouter(1)
            {
                AccountDatabase = new(0),
                Open = (_, _, _) => new(f.CreateDbContext()),
            }
            : new FakeTenantRouter(tenants.Router)
            {
                Running = () => tenants.Running,
                // The account database keeps no audit tables here.
                Open = (database, access, cancellationToken) =>
                    database.Index == 0
                        ? new(
                            new DbContext(
                                new DbContextOptionsBuilder()
                                    .UseSqlite("Data Source=:memory:")
                                    .Options
                            )
                        )
                        : tenants.Router.OpenAsync(
                            database,
                            access,
                            cancellationToken
                        ),
            };
        if (tenants is null)
        {
            router.Suspended.Add(1);
        }
        else
        {
            await tenants.SuspendAsync(1);
        }
        using AuditRetention retention = f.Retention(router: router);

        if (byChain)
        {
            AuditRetirement? retired = await retention.RetireChainAsync(
                new(1),
                AuditRetentionFixture.Chain
            );
            Assert.Equal(7, retired!.ThroughSequence);
        }
        else
        {
            Assert.Equal(new(1, 0, 7), await retention.RetireAsync());
        }

        // The catalog lists the account database as well.
        short[] runs = catalog && !byChain ? [0, 1] : [1];
        Assert.Equal(runs, router.Runs);
        TenantOpening[] opened =
        [
            .. router.Openings.Where(opening => opening.Index != 0),
        ];
        Assert.NotEmpty(opened);
        Assert.All(opened, opening =>
            Assert.Equal(
                (1, TenantDatabaseAccess.Retention, (short?)1),
                (opening.Index, opening.Access, opening.Frame)
            )
        );
    }

    [Fact]
    public async Task OnlyAChainOfThatDatabaseIsRetiredByItsId()
    {
        await using var f = new AuditRetentionFixture();
        await f.InitializeAsync();
        await f.WriteAndSealAsync(8);
        f.Advance(AuditRetentionFixture.Year + TimeSpan.FromDays(1));
        using AuditRetention retention = f.Retention();

        Assert.Equal(
            AuditErrorCodes.InvalidPartition,
            (
                await Assert.ThrowsAsync<AuditException>(() =>
                    retention.RetireChainAsync(new(0), "Records:s1.c-x")
                )
            ).Code
        );
        AuditRetirement? retired = await retention.RetireChainAsync(
            new(0),
            AuditRetentionFixture.Chain
        );
        Assert.Equal(7, retired!.ThroughSequence);
    }

    [Fact]
    public async Task AChainOfAClassWithoutRetentionIsNeitherRetiredNorRefused()
    {
        await using var f = new AuditRetentionFixture();
        await f.InitializeAsync();
        await f.WriteAndSealAsync(4);
        f.Advance(AuditRetentionFixture.Year + TimeSpan.FromDays(1));
        f.Options.Classes = new(StringComparer.Ordinal)
        {
            ["r2"] = AuditRetentionFixture.Year,
        };

        (AuditRetirement? retired, bool refused) = await f.RetireAsync();

        Assert.Null(retired);
        Assert.False(refused);
        Assert.Empty(await f.RetiredEventsAsync());
        Assert.Equal(4, await f.CountAsync<AuditEntryRecord>());
    }

    [Fact]
    public async Task TheArchiveCopiesTheRangeBeforeItIsRetired()
    {
        await using var f = new AuditRetentionFixture();
        await f.InitializeAsync();
        await f.WriteAndSealAsync(8);
        f.Advance(AuditRetentionFixture.Year + TimeSpan.FromDays(1));
        var archive = new RecordingArchive();
        using AuditRetention retention = f.Retention(archive: archive);

        (AuditRetirement? retired, _) = await retention.RetireAsync(
            f.Source,
            AuditRetentionFixture.Chain,
            CancellationToken.None
        );

        Assert.Equal(7, retired!.ThroughSequence);
        Assert.Equal([(AuditRetentionFixture.Chain, 1L, 7L)], archive.Ranges);
    }

    [Fact]
    public Task AnAnchorCancelledOnItsOwnIsCountedAndTheNextOneAnchors() =>
        AFailingAnchorIsCountedCore(false);

    [Fact]
    public Task AnAnchorFailingOnceTheRunIsCancelledIsCountedAndTheRunStops() =>
        AFailingAnchorIsCountedCore(true);

    [Fact]
    public Task AHostedPassThatFailsWaitsForTheNextInterval() =>
        HostedPassCore(_ => throw new OperationCanceledException());

    [Fact]
    public Task AHostedPassThatFailsWhileStoppingStops() =>
        HostedPassCore(async token =>
        {
            try
            {
                await Task.Delay(Timeout.InfiniteTimeSpan, token);
            }
            catch (OperationCanceledException) { }
            throw new InvalidOperationException("Database down.");
        });

    [Fact]
    public Task AnUnsealedEntryAboveTheOriginKeepsItsPendingRow() =>
        AnUnsealedEntryAboveTheOriginKeepsItsPendingRowCore(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresAnUnsealedEntryAboveTheOriginKeepsItsPendingRow() =>
        AnUnsealedEntryAboveTheOriginKeepsItsPendingRowCore(true);

    [Fact]
    public Task RetentionStopsBeforeTheLatestCaptureSwitch() =>
        RetentionStopsBeforeTheLatestCaptureSwitchCore(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresRetentionStopsBeforeTheLatestCaptureSwitch() =>
        RetentionStopsBeforeTheLatestCaptureSwitchCore(true);

    [Fact]
    public Task RetentionRetiresAnEarlierCaptureSwitchOfThePattern() =>
        RetentionRetiresAnEarlierCaptureSwitchOfThePatternCore(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresRetentionRetiresAnEarlierCaptureSwitchOfThePattern() =>
        RetentionRetiresAnEarlierCaptureSwitchOfThePatternCore(true);

    [Fact]
    public Task RetentionKeepsASwitchWithinTheClockSkewOfTheLatest() =>
        RetentionKeepsASwitchWithinTheClockSkewOfTheLatestCore(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresRetentionKeepsASwitchWithinTheClockSkewOfTheLatest() =>
        RetentionKeepsASwitchWithinTheClockSkewOfTheLatestCore(true);

    [Fact]
    public Task TheLowerLatestSwitchOfTwoPatternsStopsRetention() =>
        TheLowerLatestSwitchOfTwoPatternsStopsRetentionCore(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresTheLowerLatestSwitchOfTwoPatternsStopsRetention() =>
        TheLowerLatestSwitchOfTwoPatternsStopsRetentionCore(true);

    [Fact]
    public Task AFutureDatedSwitchNeverRetiresTheLatestTrustedOne() =>
        AFutureDatedSwitchNeverRetiresTheLatestTrustedOneCore(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresAFutureDatedSwitchNeverRetiresTheLatestTrustedOne() =>
        AFutureDatedSwitchNeverRetiresTheLatestTrustedOneCore(true);

    [Fact]
    public Task ANewerSwitchThePolicyIgnoresNeverRetiresTheLatestTrustedOne() =>
        ANewerSwitchThePolicyIgnoresNeverRetiresTheLatestTrustedOneCore(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresANewerSwitchThePolicyIgnoresNeverRetiresTheLatestTrustedOne() =>
        ANewerSwitchThePolicyIgnoresNeverRetiresTheLatestTrustedOneCore(true);

    [Fact]
    public Task RetentionGroupsTwoKeysOfTheSamePattern() =>
        RetentionGroupsTwoKeysOfTheSamePatternCore(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresRetentionGroupsTwoKeysOfTheSamePattern() =>
        RetentionGroupsTwoKeysOfTheSamePatternCore(true);

    [Fact]
    public async Task RetentionKeepsALatestCaptureSwitchThatIsOn()
    {
        await using var f = new AuditRetentionFixture();
        await f.InitializeAsync();
        // Checkpoints at 1, 4 and 7; an "on" of a pattern at 5.
        await f.WriteAndSealAsync(
            8,
            3,
            new Dictionary<int, (string, bool)> { [5] = ("batch.", true) }
        );
        f.Advance(AuditRetentionFixture.Year + TimeSpan.FromDays(1));

        (AuditRetirement? retired, bool refused) = await f.RetireAsync();

        Assert.False(refused);
        Assert.Equal(4, retired!.ThroughSequence);
        AuditFixture.Consistent(await f.VerifyAsync());
    }

    [Fact]
    public Task AnUnsignedRetirementRowNeverDeletesAnything() =>
        AnUnsignedRetirementRowNeverDeletesAnythingCore(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresAnUnsignedRetirementRowNeverDeletesAnything() =>
        AnUnsignedRetirementRowNeverDeletesAnythingCore(true);

    [Fact]
    public Task TheVerifierReportsEveryCauseOfAnInvalidRetirement() =>
        TheVerifierReportsEveryCauseOfAnInvalidRetirementCore(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresTheVerifierReportsEveryCauseOfAnInvalidRetirement() =>
        TheVerifierReportsEveryCauseOfAnInvalidRetirementCore(true);

    [Fact]
    public Task AFullyRetiredChainIsValidWithNoEntries() =>
        AFullyRetiredChainIsValidWithNoEntriesCore(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresAFullyRetiredChainIsValidWithNoEntries() =>
        AFullyRetiredChainIsValidWithNoEntriesCore(true);

    [Fact]
    public async Task ACsvOfARetiredChainStartsAfterTheRetirement()
    {
        await using AuditRetentionFixture f = await RetiredAsync();

        Assert.Equal((8, 1), await CsvAsync(f));
    }

    [Fact]
    public async Task ABundleWithoutAReceiptReportsRetirementUnattested()
    {
        await using AuditRetentionFixture f = await RetiredAsync();
        Assert.NotNull(await f.SignHeadAsync());
        string bundle = await f.ExportAsync();

        AuditVerificationReport report = await VerifyBundleAsync(
            f,
            bundle,
            new TicksReceiptTime()
        );

        Assert.Equal(
            [AuditVerificationIssueKind.RetirementUnattested],
            report.Issues.Select(issue => issue.Kind)
        );
        Assert.Equal(7, report.RetiredThrough);
    }

    [Fact]
    public Task ARangeBeforeTheOriginReportsRangeRetired() =>
        ARangeBeforeTheOriginReportsRangeRetiredCore(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresARangeBeforeTheOriginReportsRangeRetired() =>
        ARangeBeforeTheOriginReportsRangeRetiredCore(true);

    [Fact]
    public async Task OnlyAnIntegrityIssueAfterRangeRetiredCountsAFailure()
    {
        await using var f = new AuditRetentionFixture();
        await f.InitializeAsync();
        f.Anchors.Add(new TicksAnchor(f.AccessClock));
        await f.WriteAndSealAsync(8);
        f.Advance(AuditRetentionFixture.Year + TimeSpan.FromDays(1));
        (AuditRetirement? retired, _) = await f.RetireAsync();
        Assert.NotNull(retired!.ExternalReceipt);
        Assert.NotNull(await f.SignHeadAsync());
        string bundle = await f.ExportAsync(toSequence: 3);
        string early = bundle.Replace(
            retired.ExternalReceipt!,
            "ts:"
                + (retired.RetiredUtcTicks - 1).ToString(
                    System.Globalization.CultureInfo.InvariantCulture
                ),
            StringComparison.Ordinal
        );
        long failures = 0;
        using var listener = new MeterListener();
        listener.InstrumentPublished = (instrument, meter) =>
        {
            if (
                instrument.Meter.Name == "Tasselli.Auditing"
                && instrument.Name == "tasselli.audit.verification_failures"
            )
            {
                meter.EnableMeasurementEvents(instrument);
            }
        };
        listener.SetMeasurementEventCallback<long>(
            (_, value, _, _) =>
            {
                if (CountsFailures.Value)
                {
                    Interlocked.Add(ref failures, value);
                }
            }
        );
        listener.Start();
        CountsFailures.Value = true;

        AuditVerificationReport plain = await VerifyBundleAsync(
            f,
            bundle,
            new TicksReceiptTime()
        );
        Assert.Equal(
            [
                AuditVerificationIssueKind.RangeRetired,
                AuditVerificationIssueKind.Unauthenticated,
            ],
            plain.Issues.Select(issue => issue.Kind)
        );
        Assert.Equal(0, Interlocked.Read(ref failures));

        // A receipt earlier than the retirement time is a failure.
        AuditVerificationReport contradicted = await VerifyBundleAsync(
            f,
            early,
            new TicksReceiptTime()
        );
        Assert.Contains(contradicted.Issues, issue =>
            issue.Kind == AuditVerificationIssueKind.RetirementInvalid
        );
        Assert.Equal(1, Interlocked.Read(ref failures));
    }

    [Fact]
    public Task ABundleWithATimeStampedReceiptVerifies() =>
        ABundleWithATimeStampedReceiptVerifiesCore(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresABundleWithATimeStampedReceiptVerifies() =>
        ABundleWithATimeStampedReceiptVerifiesCore(true);

    internal static async Task<AuditRetentionFixture> RetiredAsync(
        bool postgres = false,
        DateTimeOffset? start = null
    )
    {
        var f = new AuditRetentionFixture(postgres, start);
        await f.InitializeAsync();
        await f.WriteAndSealAsync(8);
        f.Advance(AuditRetentionFixture.Year + TimeSpan.FromDays(1));
        (AuditRetirement? retired, bool refused) = await f.RetireAsync();
        Assert.False(refused);
        Assert.NotNull(retired);
        return f;
    }

    internal static async Task<AuditVerificationReport> VerifyBundleAsync(
        AuditRetentionFixture f,
        string bundle,
        IAuditReceiptTime? receipts
    )
    {
        using var stream = new MemoryStream(Encoding.UTF8.GetBytes(bundle));
        return await new AuditChainVerifier([], f.Clock).VerifyBundleAsync(
            stream,
            f.Signer.PublicKeys,
            [],
            new AuditVerificationOptions
            {
                RetentionKeys = f.RetentionKeys,
                MinimumRetention = f.MinimumRetention,
                ReceiptTime = receipts,
            }
        );
    }

    private static async Task ARangeBeforeTheOriginReportsRangeRetiredCore(
        bool server
    )
    {
        // Retired through 7 of 8.
        await using AuditRetentionFixture f = await RetiredAsync(server);

        AuditVerificationReport retired = await f.VerifyAsync(options =>
            options with
            {
                FromSequence = 1,
                ToSequence = 3,
            }
        );
        Assert.False(retired.IsValid);
        AuditVerificationIssue issue = Assert.Single(retired.Issues);
        Assert.Equal(AuditVerificationIssueKind.RangeRetired, issue.Kind);
        Assert.Equal(3, issue.Sequence);
        Assert.Equal(0, retired.EntriesChecked);
        Assert.Equal(7, retired.RetiredThrough);

        // Ending at the origin checks the retirement: retention resumes
        // with this range.
        AuditFixture.Consistent(
            await f.VerifyAsync(options => options with { ToSequence = 7 })
        );

        // A range partly retired starts after the origin, as before.
        Assert.NotNull(await f.SignHeadAsync());
        AuditVerificationReport partly = await f.VerifyAsync(options =>
            options with
            {
                FromSequence = 2,
                ToSequence = 8,
            }
        );
        AuditFixture.Consistent(partly);
        Assert.Equal(8, partly.FromSequence);
        Assert.Equal(1, partly.EntriesChecked);
    }

    private static async Task ASealTimeTooEarlyIsRefusedAndTheEventStaysCore(
        bool server
    )
    {
        await using var f = new AuditRetentionFixture(server);
        await f.InitializeAsync();
        await f.WriteAndSealAsync(7);
        f.Clock.Advance(AuditRetentionFixture.Year + TimeSpan.FromDays(1));
        // The access sealer's clock is a month behind: its seal time is
        // earlier than the checkpoint plus the minimum retention.
        f.AccessClock.Advance(
            AuditRetentionFixture.Year - TimeSpan.FromDays(30)
        );

        (AuditRetirement? retired, bool refused) = await f.RetireAsync();

        Assert.Null(retired);
        Assert.True(refused);
        Assert.Equal(0, await f.CountAsync<AuditRetirementRecord>());
        Assert.Equal(7, await f.CountAsync<AuditEntryRecord>());
        Assert.Single(await f.RetiredEventsAsync());
        AuditFixture.Consistent(await f.VerifyAsync());
    }

    private static async Task AnUnsealedEntryAboveTheOriginKeepsItsPendingRowCore(
        bool server
    )
    {
        await using var f = new AuditRetentionFixture(server);
        await f.InitializeAsync();
        await f.WriteAndSealAsync(8);
        f.Advance(AuditRetentionFixture.Year + TimeSpan.FromDays(1));
        Guid unsealed = await f.WriteUnsealedAsync();
        f.Crash.FailAt = 5;
        await Assert.ThrowsAnyAsync<InvalidOperationException>(() =>
            f.RetireAsync()
        );
        f.Crash.FailAt = 0;

        await f.RetireAsync();

        await using RetentionContext db = f.CreateDbContext();
        Assert.True(
            await db.Set<AuditPendingRecord>()
                .AnyAsync(row => row.EntryId == unsealed)
        );
        Assert.True(
            await db.Set<AuditEntryRecord>().AnyAsync(row => row.Id == unsealed)
        );
        Assert.Equal(2, await db.Set<AuditEntryRecord>().CountAsync());
    }

    private static async Task RetentionStopsBeforeTheLatestCaptureSwitchCore(
        bool server
    )
    {
        await using var f = new AuditRetentionFixture(server);
        await f.InitializeAsync();
        // Checkpoints at 1, 4 and 7; capture of "batch" turned off at 5.
        await f.WriteAndSealAsync(
            8,
            3,
            new Dictionary<int, (string, bool)> { [5] = ("batch", false) }
        );
        f.Advance(AuditRetentionFixture.Year + TimeSpan.FromDays(1));
        ChainAuditCapturePolicy policy = f.CapturePolicy();
        Assert.False(await policy.IsEnabledAsync("default", "batch", default));

        (AuditRetirement? retired, bool refused) = await f.RetireAsync();

        Assert.False(refused);
        Assert.Equal(4, retired!.ThroughSequence);
        Assert.Equal(4, await f.CountAsync<AuditEntryRecord>());
        Assert.False(
            await f.CapturePolicy().IsEnabledAsync("default", "batch", default)
        );
        AuditFixture.Consistent(await f.VerifyAsync());
        // The next pass stops there too.
        f.Advance(TimeSpan.FromDays(30));
        (retired, refused) = await f.RetireAsync();
        Assert.False(refused);
        Assert.Null(retired);

        // Recording the same value again lets a later pass retire the old
        // switch.
        await f.WriteAndSealAsync(
            2,
            3,
            new Dictionary<int, (string, bool)> { [1] = ("batch", false) }
        );
        f.Advance(AuditRetentionFixture.Year + TimeSpan.FromDays(1));
        (retired, refused) = await f.RetireAsync();
        Assert.False(refused);
        Assert.Equal(7, retired!.ThroughSequence);
        Assert.False(
            await f.CapturePolicy().IsEnabledAsync("default", "batch", default)
        );
        AuditFixture.Consistent(await f.VerifyAsync());
    }

    private static async Task RetentionRetiresAnEarlierCaptureSwitchOfThePatternCore(
        bool server
    )
    {
        await using var f = new AuditRetentionFixture(server);
        await f.InitializeAsync();
        // Capture of "batch" turned off at 2 and off again at 8: only the
        // latest one is kept.
        await f.WriteAndSealAsync(
            8,
            3,
            new Dictionary<int, (string, bool)>
            {
                [2] = ("batch", false),
                [8] = ("batch", false),
            }
        );
        f.Advance(AuditRetentionFixture.Year + TimeSpan.FromDays(1));

        (AuditRetirement? retired, bool refused) = await f.RetireAsync();

        Assert.False(refused);
        Assert.Equal(7, retired!.ThroughSequence);
        await using (RetentionContext db = f.CreateDbContext())
        {
            Assert.Equal(
                1,
                await db.Set<AuditEntryRecord>()
                    .CountAsync(row =>
                        row.EntityType == AuditCaptureSwitches.EntityType
                    )
            );
        }
        Assert.False(
            await f.CapturePolicy().IsEnabledAsync("default", "batch", default)
        );
        AuditFixture.Consistent(await f.VerifyAsync());
    }

    private static async Task RetentionKeepsASwitchWithinTheClockSkewOfTheLatestCore(
        bool server
    )
    {
        await using var f = new AuditRetentionFixture(server);
        await f.InitializeAsync();
        // Checkpoints at 1, 4 and 7; capture of "batch" turned on at 4 and
        // off at 5 a minute later: the "on" within the skew still wins.
        await f.WriteAndSealAsync(
            4,
            3,
            new Dictionary<int, (string, bool)> { [4] = ("batch", true) }
        );
        f.Advance(TimeSpan.FromMinutes(-59));
        await f.WriteAndSealAsync(
            4,
            3,
            new Dictionary<int, (string, bool)> { [1] = ("batch", false) }
        );
        f.Advance(AuditRetentionFixture.Year + TimeSpan.FromDays(1));
        Assert.True(
            await f.CapturePolicy().IsEnabledAsync("default", "batch", default)
        );

        (AuditRetirement? retired, bool refused) = await f.RetireAsync();

        Assert.False(refused);
        Assert.Equal(1, retired!.ThroughSequence);
        Assert.True(
            await f.CapturePolicy().IsEnabledAsync("default", "batch", default)
        );
        AuditFixture.Consistent(await f.VerifyAsync());
    }

    private static async Task TheLowerLatestSwitchOfTwoPatternsStopsRetentionCore(
        bool server
    )
    {
        await using var f = new AuditRetentionFixture(server);
        await f.InitializeAsync();
        // Checkpoints at 1, 4 and 7; "other" turned off at 2 and 8, "batch"
        // at 5: the lower of the latest switches decides.
        await f.WriteAndSealAsync(
            8,
            3,
            new Dictionary<int, (string, bool)>
            {
                [2] = ("other", false),
                [5] = ("batch", false),
                [8] = ("other", false),
            }
        );
        f.Advance(AuditRetentionFixture.Year + TimeSpan.FromDays(1));

        (AuditRetirement? retired, bool refused) = await f.RetireAsync();

        Assert.False(refused);
        Assert.Equal(4, retired!.ThroughSequence);
        await using (RetentionContext db = f.CreateDbContext())
        {
            Assert.Equal(
                2,
                await db.Set<AuditEntryRecord>()
                    .CountAsync(row =>
                        row.EntityType == AuditCaptureSwitches.EntityType
                    )
            );
        }
        ChainAuditCapturePolicy policy = f.CapturePolicy();
        Assert.False(await policy.IsEnabledAsync("default", "batch", default));
        Assert.False(await policy.IsEnabledAsync("default", "other", default));
        AuditFixture.Consistent(await f.VerifyAsync());
    }

    private static async Task AFutureDatedSwitchNeverRetiresTheLatestTrustedOneCore(
        bool server
    )
    {
        await using var f = new AuditRetentionFixture(server);
        await f.InitializeAsync();
        // Checkpoints at 1, 4 and 7; capture of "batch" turned off at 5, and
        // an "on" at 9 dated a day ahead of the retention host's clock, which
        // the policy ignores.
        await f.WriteAndSealAsync(
            8,
            3,
            new Dictionary<int, (string, bool)> { [5] = ("batch", false) }
        );
        f.Advance(AuditRetentionFixture.Year + TimeSpan.FromDays(2));
        await f.WriteAndSealAsync(
            1,
            3,
            new Dictionary<int, (string, bool)> { [1] = ("batch", true) }
        );
        f.Advance(-TimeSpan.FromDays(1) - TimeSpan.FromHours(1));
        Assert.False(
            await f.CapturePolicy().IsEnabledAsync("default", "batch", default)
        );

        (AuditRetirement? retired, bool refused) = await f.RetireAsync();

        Assert.False(refused);
        Assert.Equal(4, retired!.ThroughSequence);
        await using (RetentionContext db = f.CreateDbContext())
        {
            Assert.Equal(
                2,
                await db.Set<AuditEntryRecord>()
                    .CountAsync(row =>
                        row.EntityType == AuditCaptureSwitches.EntityType
                    )
            );
        }
        Assert.False(
            await f.CapturePolicy().IsEnabledAsync("default", "batch", default)
        );
    }

    private static async Task ANewerSwitchThePolicyIgnoresNeverRetiresTheLatestTrustedOneCore(
        bool server
    )
    {
        await using var f = new AuditRetentionFixture(server);
        await f.InitializeAsync();
        // Checkpoints at 1, 4 and 7; capture of "batch" turned off at 5, and
        // an "on" at 8 of another payload version, which the policy ignores.
        await f.WriteAndSealAsync(
            8,
            3,
            new Dictionary<int, (string, bool)>
            {
                [5] = ("batch", false),
                [8] = ("batch", true),
            },
            (n, entry) =>
            {
                if (n == 8)
                {
                    entry.PayloadVersion =
                        AuditRecordContent.HintedPayloadVersion;
                }
            }
        );
        f.Advance(AuditRetentionFixture.Year + TimeSpan.FromDays(1));
        Assert.False(
            await f.CapturePolicy().IsEnabledAsync("default", "batch", default)
        );

        (AuditRetirement? retired, bool refused) = await f.RetireAsync();

        Assert.False(refused);
        Assert.Equal(4, retired!.ThroughSequence);
        Assert.False(
            await f.CapturePolicy().IsEnabledAsync("default", "batch", default)
        );
    }

    private static async Task RetentionGroupsTwoKeysOfTheSamePatternCore(
        bool server
    )
    {
        await using var f = new AuditRetentionFixture(server);
        await f.InitializeAsync();
        // Checkpoints at 1, 4 and 7; capture of "batch" turned off at 2
        // under another spelling of its key and again at 5: the policy reads
        // one pattern, so retention passes the first.
        await f.WriteAndSealAsync(
            8,
            3,
            new Dictionary<int, (string, bool)>
            {
                [2] = ("batch", false),
                [5] = ("batch", false),
            },
            (n, entry) =>
            {
                if (n == 2)
                {
                    entry.EntityKey = "[ \"batch\" ]";
                }
            }
        );
        f.Advance(AuditRetentionFixture.Year + TimeSpan.FromDays(1));

        (AuditRetirement? retired, bool refused) = await f.RetireAsync();

        Assert.False(refused);
        Assert.Equal(4, retired!.ThroughSequence);
        Assert.False(
            await f.CapturePolicy().IsEnabledAsync("default", "batch", default)
        );
    }

    private static async Task AnUnsignedRetirementRowNeverDeletesAnythingCore(
        bool server
    )
    {
        await using var f = new AuditRetentionFixture(server);
        await f.InitializeAsync();
        await f.WriteAndSealAsync(4);
        AuditCheckpoint checkpoint = (
            await f.Source.LastCheckpointAsync(
                AuditRetentionFixture.Chain,
                default
            )
        )!;
        await using (RetentionContext db = f.CreateDbContext())
        {
            db.Add(
                new AuditRetirementRecord
                {
                    Id = Guid.NewGuid(),
                    ChainId = AuditRetentionFixture.Chain,
                    ThroughSequence = checkpoint.Sequence,
                    ThroughChainHash = checkpoint.ChainHash,
                    CheckpointId = checkpoint.Id,
                    CheckpointCreatedUtcTicks = checkpoint.CreatedUtcTicks,
                    RetiredUtcTicks = f.Clock.GetUtcNow().UtcTicks,
                    AccessEventId = Guid.NewGuid(),
                    KeyId = "r1",
                    Algorithm = "ES256",
                    Signature = "forged",
                }
            );
            await db.SaveChangesAsync();
        }

        (AuditRetirement? retired, bool refused) = await f.RetireAsync();

        Assert.Null(retired);
        Assert.True(refused);
        Assert.Equal(4, await f.CountAsync<AuditEntryRecord>());
        Assert.Contains((await f.VerifyAsync()).Issues, issue =>
            issue.Kind == AuditVerificationIssueKind.RetirementInvalid
        );
        // Nor does it leave an entry out of the readable copy.
        Assert.Equal((1, 4), await CsvAsync(f));
    }

    // The first sequence of the rendering and its rows.
    private static async Task<(long From, int Rows)> CsvAsync(
        AuditRetentionFixture f
    )
    {
        using var output = new MemoryStream();
        AuditExportResult result = await new AuditExporter(
            [f.Source],
            [],
            f.Clock,
            keys: new AuditVerificationKeys([])
            {
                RetentionKeys = f.RetentionKeys,
            }
        ).ExportAsync(
            output,
            new AuditExportRequest(
                AuditRetentionFixture.Chain,
                AuditExportFormat.Csv
            ),
            CancellationToken.None
        );
        return (
            result.FromSequence,
            Encoding
                .UTF8.GetString(output.ToArray())
                .Split("\r\n", StringSplitOptions.RemoveEmptyEntries)
                .Length - 1
        );
    }

    private static async Task TheVerifierReportsEveryCauseOfAnInvalidRetirementCore(
        bool server
    )
    {
        await using AuditRetentionFixture f = await RetiredAsync(server);
        AuditRetirement origin = (
            await f.Source.ReadOriginAsync(AuditRetentionFixture.Chain, default)
        )!;

        AuditFixture.Consistent(await f.VerifyAsync());

        // Signature: a field changed after signing.
        await Invalid(f, options =>
            options with
            {
                Origin = origin with
                {
                    RetiredUtcTicks = origin.RetiredUtcTicks + 1,
                },
            }
        );
        // Signature: checkpoint keys in place of the retention keys.
        await Invalid(f, options =>
            options with
            {
                RetentionKeys = f.Signer.PublicKeys,
            }
        );
        // No minimum retention for the class.
        await Invalid(f, options => options with { MinimumRetention = [] });
        // A minimum retention longer than the checkpoint's age at retirement.
        await Invalid(f, options =>
            options with
            {
                MinimumRetention = ImmutableDictionary<
                    string,
                    TimeSpan
                >.Empty.Add(
                    "",
                    AuditRetentionFixture.Year + TimeSpan.FromDays(30)
                ),
            }
        );
        // A retirement time after now (the verifier's clock is earlier).
        Assert.Contains(
            (
                await f.VerifyAsync(
                    clock: new TestClock(
                        new DateTimeOffset(
                            origin.RetiredUtcTicks,
                            TimeSpan.Zero
                        ) - TimeSpan.FromMinutes(1)
                    )
                )
            ).Issues,
            issue => issue.Kind == AuditVerificationIssueKind.RetirementInvalid
        );
        // The seal of Audit.Retired names another time.
        await using (RetentionContext db = f.CreateDbContext())
        {
            await db.Set<AccessSealRecord>()
                .Where(row => row.AuditId == origin.AccessEventId)
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(
                        row => row.SealedUtcTicks,
                        origin.RetiredUtcTicks - 1
                    )
                );
        }
        await Invalid(f, options => options);
        await using (RetentionContext db = f.CreateDbContext())
        {
            await db.Set<AccessSealRecord>()
                .Where(row => row.AuditId == origin.AccessEventId)
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(
                        row => row.SealedUtcTicks,
                        origin.RetiredUtcTicks
                    )
                );
        }
        AuditFixture.Consistent(await f.VerifyAsync());

        // Without the access chain the time is unattested, not invalid.
        AuditVerificationReport unattested = await f.VerifyAsync(options =>
            options with
            {
                AccessSource = null,
            }
        );
        Assert.Contains(unattested.Issues, issue =>
            issue.Kind == AuditVerificationIssueKind.RetirementUnattested
        );
        Assert.DoesNotContain(unattested.Issues, issue =>
            issue.Kind == AuditVerificationIssueKind.RetirementInvalid
        );

        // An anchor at the origin must carry its hash; anchors below it are
        // counted, not checked.
        AuditCheckpoint atOrigin = (
            await f.Source.LastCheckpointAsync(
                AuditRetentionFixture.Chain,
                default
            )
        )!;
        AuditVerificationReport anchored = await f.VerifyAsync(options =>
            options with
            {
                TrustedCheckpoints =
                [
                    atOrigin with
                    {
                        Sequence = 3,
                        ChainHash = new string('a', 64),
                    },
                ],
            }
        );
        Assert.Equal(1, anchored.AnchorsRetired);
        AuditFixture.Consistent(anchored);

        // The checkpoint at the origin is gone.
        await using (RetentionContext db = f.CreateDbContext())
        {
            await db.Set<AuditCheckpointRecord>()
                .Where(row => row.Id == origin.CheckpointId)
                .ExecuteDeleteAsync();
        }
        await Invalid(f, options => options);
    }

    private static async Task AFullyRetiredChainIsValidWithNoEntriesCore(
        bool server
    )
    {
        await using var f = new AuditRetentionFixture(server);
        await f.InitializeAsync();
        await f.WriteAndSealAsync(7);
        f.Advance(AuditRetentionFixture.Year + TimeSpan.FromDays(1));
        f.Anchors.Add(new TicksAnchor(f.AccessClock));

        (AuditRetirement? retired, _) = await f.RetireAsync();

        Assert.Equal(7, retired!.ThroughSequence);
        Assert.Equal(0, await f.CountAsync<AuditEntryRecord>());
        AuditVerificationReport report = await f.VerifyAsync();
        Assert.True(report.IsValid, string.Join(",", report.Issues));
        Assert.Equal(0, report.EntriesChecked);
        Assert.Equal(7, report.RetiredThrough);

        string bundle = await f.ExportAsync();
        AuditVerificationReport offline = await VerifyBundleAsync(
            f,
            bundle,
            new TicksReceiptTime()
        );
        Assert.True(offline.IsValid, string.Join(",", offline.Issues));

        // Without the origin the same bundle is empty and never valid.
        Assert.False(
            (await VerifyBundleAsync(f, WithoutOrigin(bundle), null)).IsValid
        );
    }

    private static async Task ABundleWithATimeStampedReceiptVerifiesCore(
        bool server
    )
    {
        await using var f = new AuditRetentionFixture(server);
        await f.InitializeAsync();
        f.Anchors.Add(new TicksAnchor(f.AccessClock));
        await f.WriteAndSealAsync(8);
        f.Advance(AuditRetentionFixture.Year + TimeSpan.FromDays(1));
        (AuditRetirement? retired, _) = await f.RetireAsync();
        Assert.NotNull(retired!.ExternalReceipt);
        Assert.NotNull(await f.SignHeadAsync());

        string bundle = await f.ExportAsync();
        JsonObject manifest = JsonNode
            .Parse(
                bundle.Split('\n', StringSplitOptions.RemoveEmptyEntries)[^1]
            )!
            .AsObject();
        Assert.Equal(8, manifest["fromSequence"]!.GetValue<long>());
        Assert.Equal(
            retired.Signature,
            manifest["origin"]!["signature"]!.GetValue<string>()
        );

        AuditVerificationReport report = await VerifyBundleAsync(
            f,
            bundle,
            new TicksReceiptTime()
        );
        Assert.True(report.IsValid, string.Join(",", report.Issues));
        Assert.Equal(1, report.EntriesChecked);

        // A receipt earlier than the retirement time contradicts it.
        string early = bundle.Replace(
            retired.ExternalReceipt!,
            "ts:"
                + (retired.RetiredUtcTicks - 1).ToString(
                    System.Globalization.CultureInfo.InvariantCulture
                ),
            StringComparison.Ordinal
        );
        Assert.Contains(
            (await VerifyBundleAsync(f, early, new TicksReceiptTime())).Issues,
            issue => issue.Kind == AuditVerificationIssueKind.RetirementInvalid
        );
    }

    private static string WithoutOrigin(string bundle)
    {
        string[] lines = bundle.Split(
            '\n',
            StringSplitOptions.RemoveEmptyEntries
        );
        JsonObject manifest = JsonNode.Parse(lines[^1])!.AsObject();
        manifest.Remove("origin");
        lines[^1] = manifest.ToJsonString();
        return string.Join('\n', lines) + '\n';
    }

    private static async Task Invalid(
        AuditRetentionFixture f,
        Func<AuditVerificationOptions, AuditVerificationOptions> adjust
    ) =>
        Assert.Contains((await f.VerifyAsync(adjust)).Issues, issue =>
            issue.Kind == AuditVerificationIssueKind.RetirementInvalid
        );

    private static async Task RetiresAndVerifies(bool postgres)
    {
        await using AuditRetentionFixture f = await RetiredAsync(postgres);
        AuditRetirement origin = (
            await f.Source.ReadOriginAsync(AuditRetentionFixture.Chain, default)
        )!;

        // Checkpoints at 1, 4 and 7, the head of 8 unsigned: the newest due
        // checkpoint is 7, which stays as the origin.
        Assert.Equal(7, origin.ThroughSequence);
        Assert.Equal(7, origin.EntriesRetired);
        Assert.Equal(1, await f.CountAsync<AuditEntryRecord>());
        Assert.Equal(1, await f.CountAsync<AuditSealRecord>());
        Assert.Equal([7L], await CheckpointSequencesAsync(f));
        Assert.Equal(1, await f.CountAsync<AuditRetirementRecord>());
        AuthenticationAuditRecord retiredEvent = Assert.Single(
            await f.RetiredEventsAsync()
        );
        Assert.Equal(origin.AccessEventId, retiredEvent.Id);
        AuditChainItem seal = (
            await f.Access.FindSealAsync(retiredEvent.Id, default)
        )!;
        Assert.Equal(origin.RetiredUtcTicks, seal.Seal.SealedUtcTicks);

        AuditVerificationReport report = await f.VerifyAsync();
        AuditFixture.Consistent(report);
        Assert.Equal(8, report.FromSequence);
        Assert.Equal(1, report.EntriesChecked);
        Assert.Equal(7, report.RetiredThrough);
        Assert.Equal(0, report.RetirementPending);

        // New entries keep sealing and checkpointing after the origin.
        await f.WriteAndSealAsync(4);
        AuditVerificationReport later = await f.VerifyAsync();
        AuditFixture.Consistent(later);
        Assert.Equal(5, later.EntriesChecked);
    }

    private static async Task CrashThenResume(bool postgres, int failAt)
    {
        await using var f = new AuditRetentionFixture(postgres);
        await f.InitializeAsync();
        await f.WriteAndSealAsync(8);
        f.Advance(AuditRetentionFixture.Year + TimeSpan.FromDays(1));
        f.Crash.FailAt = failAt;

        // 1: the first delete after the row; 5: the seals of the second
        // batch of two, after the first batch committed.
        await Assert.ThrowsAnyAsync<InvalidOperationException>(() =>
            f.RetireAsync()
        );

        f.Crash.FailAt = 0;
        AuditRetirement origin = (
            await f.Source.ReadOriginAsync(AuditRetentionFixture.Chain, default)
        )!;
        Assert.Equal(7, origin.ThroughSequence);
        // Leftovers are counted, not reported as an integrity issue.
        AuditVerificationReport interrupted = await f.VerifyAsync();
        AuditFixture.Consistent(interrupted);
        Assert.True(interrupted.RetirementPending > 0);
        Assert.True(await f.CountAsync<AuditEntryRecord>() > 1);

        (AuditRetirement? again, bool refused) = await f.RetireAsync();

        Assert.Null(again);
        Assert.False(refused);
        Assert.Equal(1, await f.CountAsync<AuditRetirementRecord>());
        Assert.Single(await f.RetiredEventsAsync());
        Assert.Equal(1, await f.CountAsync<AuditEntryRecord>());
        Assert.Equal([7L], await CheckpointSequencesAsync(f));
        AuditVerificationReport resumed = await f.VerifyAsync();
        AuditFixture.Consistent(resumed);
        Assert.Equal(0, resumed.RetirementPending);
        Assert.Equal(1, resumed.EntriesChecked);
    }

    private static AuditRetentionOptions ValidOptions() =>
        new()
        {
            Signing = new AuditCheckpointSigningOptions
            {
                Keys = [new("r1", AuditFixture.Pem())],
            },
            Classes = new(StringComparer.Ordinal)
            {
                [""] = AuditRetentionFixture.Year,
            },
        };

    private static async Task SetFirstEntityTypeAsync(
        AuditRetentionFixture f,
        string entityType
    )
    {
        await using RetentionContext db = f.CreateDbContext();
        await db.Set<AuditEntryRecord>()
            .OrderBy(row => row.RecordedUtcTicks)
            .Take(1)
            .ExecuteUpdateAsync(update =>
                update.SetProperty(row => row.EntityType, entityType)
            );
    }

    private static async Task AFailingAnchorIsCountedCore(bool cancelled)
    {
        await using var f = new AuditRetentionFixture();
        await f.InitializeAsync();
        using var run = new CancellationTokenSource();
        f.Anchors.Add(
            new FailingAnchor(() =>
            {
                if (!cancelled)
                {
                    return new OperationCanceledException();
                }
                run.Cancel();
                return new InvalidOperationException("Anchor down.");
            })
        );
        f.Anchors.Add(new TicksAnchor(f.AccessClock));
        await f.WriteAndSealAsync(8);
        f.Advance(AuditRetentionFixture.Year + TimeSpan.FromDays(1));
        long failures = 0;
        using var listener = new MeterListener();
        listener.InstrumentPublished = (instrument, meter) =>
        {
            if (
                instrument.Meter.Name == "Tasselli.Auditing"
                && instrument.Name == "tasselli.audit.observer_failures"
            )
            {
                meter.EnableMeasurementEvents(instrument);
            }
        };
        listener.SetMeasurementEventCallback<long>(
            (_, value, _, _) =>
            {
                if (CountsFailures.Value)
                {
                    Interlocked.Add(ref failures, value);
                }
            }
        );
        listener.Start();
        CountsFailures.Value = true;
        using AuditRetention retention = f.Retention();

        Task<(AuditRetirement? Retired, bool Refused)> retire =
            retention.RetireAsync(
                f.Source,
                AuditRetentionFixture.Chain,
                run.Token
            );

        if (cancelled)
        {
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
                retire
            );
        }
        else
        {
            Assert.StartsWith(
                "ts:",
                (await retire).Retired!.ExternalReceipt,
                StringComparison.Ordinal
            );
        }
        Assert.Equal(1, Interlocked.Read(ref failures));
    }

    // The pass interval is an hour: a second pass would mean the service did
    // not wait for it.
    private static async Task HostedPassCore(Func<CancellationToken, Task> pass)
    {
        await using var f = new AuditRetentionFixture();
        var started = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        // Runs pass on every listing of the databases and lists none.
        var router = new FakeTenantRouter
        {
            Knows = _ => throw new NotSupportedException(),
            List = async cancellationToken =>
            {
                started.TrySetResult();
                await pass(cancellationToken);
                return [];
            },
        };
        using AuditRetention retention = f.Retention(router: router);
        using var service = new AuditRetentionService(
            retention,
            Microsoft.Extensions.Options.Options.Create(
                new AuditRetentionOptions
                {
                    PassInterval = TimeSpan.FromHours(1),
                }
            ),
            f.Clock,
            NullLogger<AuditRetentionService>.Instance
        );

        await service.StartAsync(CancellationToken.None);
        await started.Task.WaitAsync(TimeSpan.FromSeconds(10));
        await Task.Delay(TimeSpan.FromMilliseconds(200));
        await service.StopAsync(CancellationToken.None);

        Assert.Equal(1, router.Listings);
        Assert.Equal(TaskStatus.RanToCompletion, service.ExecuteTask!.Status);
    }

    private static async Task<List<long>> CheckpointSequencesAsync(
        AuditRetentionFixture f
    )
    {
        await using RetentionContext db = f.CreateDbContext();
        return await db.Set<AuditCheckpointRecord>()
            .OrderBy(row => row.Sequence)
            .Select(row => row.Sequence)
            .ToListAsync();
    }

    // Its timestamp moves only by the delays it times, each firing at once;
    // the delay numbered sealOn seals the access chain first.
    private sealed class DelayClock(
        TimeProvider inner,
        int sealOn,
        Func<Task> seal
    ) : TimeProvider
    {
        private long _timestamp;
        private int _delays;

        public override long TimestampFrequency => TimeSpan.TicksPerSecond;

        public override DateTimeOffset GetUtcNow() => inner.GetUtcNow();

        public override long GetTimestamp() => Interlocked.Read(ref _timestamp);

        public override ITimer CreateTimer(
            TimerCallback callback,
            object? state,
            TimeSpan dueTime,
            TimeSpan period
        )
        {
            Interlocked.Add(ref _timestamp, dueTime.Ticks);
            bool seals = Interlocked.Increment(ref _delays) == sealOn;
            _ = Task.Run(async () =>
            {
                if (seals)
                {
                    await seal();
                }
                callback(state);
            });
            return new FiredTimer();
        }

        private sealed class FiredTimer : ITimer
        {
            public bool Change(TimeSpan dueTime, TimeSpan period) => false;

            public void Dispose() { }

            public ValueTask DisposeAsync() => ValueTask.CompletedTask;
        }
    }
}

// Keeps the text of every warning and of every error, and what caused one.
internal sealed class WarningLogger<T> : ILogger<T>
{
    private readonly ConcurrentQueue<string> _warnings = new();
    private readonly ConcurrentQueue<string> _errors = new();
    private readonly ConcurrentQueue<Exception> _causes = new();

    public IReadOnlyList<string> Warnings => [.. _warnings];

    public IReadOnlyList<string> Errors => [.. _errors];

    public IReadOnlyList<Exception> Causes => [.. _causes];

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
        ArgumentNullException.ThrowIfNull(formatter);
        if (logLevel == LogLevel.Warning)
        {
            _warnings.Enqueue(formatter(state, exception));
        }
        else if (logLevel == LogLevel.Error)
        {
            _errors.Enqueue(formatter(state, exception));
            if (exception is not null)
            {
                _causes.Enqueue(exception);
            }
        }
    }
}

internal sealed class RecordingArchive : IAuditRetirementArchive
{
    public List<(string ChainId, long From, long To)> Ranges { get; } = [];

    public ValueTask ArchiveAsync(
        IAuditChainSource source,
        string chainId,
        long fromSequence,
        long toSequence,
        CancellationToken cancellationToken
    )
    {
        Ranges.Add((chainId, fromSequence, toSequence));
        return ValueTask.CompletedTask;
    }
}

internal sealed class FailingAnchor(Func<Exception> error)
    : IAuditCheckpointAnchor
{
    public ValueTask<string?> AnchorAsync(
        AuditCheckpoint checkpoint,
        CancellationToken cancellationToken
    ) => ValueTask.FromResult<string?>(null);

    public ValueTask<string?> AnchorRetirementAsync(
        AuditRetirement retirement,
        CancellationToken cancellationToken
    ) => throw error();
}
