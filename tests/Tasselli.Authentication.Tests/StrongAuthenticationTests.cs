using System.Diagnostics.Metrics;
using System.Globalization;
using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Authentication.EntityFrameworkCore;
using Tasselli.Kernel.AspNetCore;
using Tasselli.Kernel.Common;

namespace Tasselli.Integrations.Tests;

public sealed partial class StrongAuthenticationTests
{
    private const string VectorSecret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    [Fact]
    public void OptionsAcceptEveryExactBoundAndRefuseOneStepPast()
    {
        var tick = TimeSpan.FromTicks(1);
        Action<StrongAuthenticationOptions>[] accepted =
        [
            options => options.Authority = new string('a', 128),
            options => options.Issuer = new string('i', 100),
            options => options.EnrollmentLifetime = TimeSpan.FromSeconds(30),
            options => options.EnrollmentLifetime = TimeSpan.FromMinutes(10),
            options => options.VerificationLifetime = TimeSpan.FromSeconds(30),
            options => options.VerificationLifetime = TimeSpan.FromMinutes(10),
            options => options.CompletionLifetime = TimeSpan.FromSeconds(10),
            options => options.CompletionLifetime = TimeSpan.FromMinutes(5),
            options => options.MaximumAttempts = 1,
            options => options.MaximumAttempts = 10,
            options => options.MaximumPasskeys = 1,
            options => options.MaximumPasskeys = 20,
            options => options.RecoveryCodeCount = 5,
            options => options.RecoveryCodeCount = 20,
        ];
        Action<StrongAuthenticationOptions>[] refused =
        [
            options => options.Authority = new string('a', 129),
            options => options.Issuer = new string('i', 101),
            options =>
                options.EnrollmentLifetime = TimeSpan.FromSeconds(30) - tick,
            options =>
                options.EnrollmentLifetime = TimeSpan.FromMinutes(10) + tick,
            options =>
                options.VerificationLifetime = TimeSpan.FromSeconds(30) - tick,
            options =>
                options.VerificationLifetime = TimeSpan.FromMinutes(10) + tick,
            options =>
                options.CompletionLifetime = TimeSpan.FromSeconds(10) - tick,
            options =>
                options.CompletionLifetime = TimeSpan.FromMinutes(5) + tick,
            options => options.MaximumAttempts = 0,
            options => options.MaximumAttempts = 11,
            options => options.MaximumPasskeys = 0,
            options => options.MaximumPasskeys = 21,
            options => options.RecoveryCodeCount = 4,
            options => options.RecoveryCodeCount = 21,
        ];

        foreach (Action<StrongAuthenticationOptions> configure in accepted)
        {
            var options = new StrongAuthenticationOptions
            {
                Authority = "cloud",
                Issuer = "Test product",
            };
            configure(options);
            Assert.True(options.IsValid());
        }
        foreach (Action<StrongAuthenticationOptions> configure in refused)
        {
            var options = new StrongAuthenticationOptions
            {
                Authority = "cloud",
                Issuer = "Test product",
            };
            configure(options);
            Assert.False(options.IsValid());
        }
    }

    [Theory]
    [InlineData(59L, "94287082")]
    [InlineData(1111111109L, "07081804")]
    [InlineData(1111111111L, "14050471")]
    [InlineData(1234567890L, "89005924")]
    [InlineData(2000000000L, "69279037")]
    [InlineData(20000000000L, "65353130")]
    public void TotpMatchesPublishedRfc6238Vectors(
        long seconds,
        string expected
    )
    {
        Assert.Equal(expected, Totp.Compute(VectorSecret, seconds / 30, 8));
    }

    [Fact]
    public void TotpWindowAndReplayCursorAreExplicit()
    {
        var now = DateTimeOffset.FromUnixTimeSeconds(1234567890);
        long step = now.ToUnixTimeSeconds() / 30;
        string code = Totp.Compute(VectorSecret, step);
        Assert.Equal(step, Totp.Verify(VectorSecret, code, now, step - 1));
        Assert.Null(Totp.Verify(VectorSecret, code, now, step));
        Assert.Null(Totp.Verify(VectorSecret, code, now.AddSeconds(90), -1));
        Assert.Null(Totp.Verify(VectorSecret, "12345", now, -1));
        Assert.Throws<ArgumentException>(() =>
            Totp.Compute(VectorSecret, step, 6, HashAlgorithmName.MD5)
        );
    }

    [Theory]
    [InlineData(0, true)]
    [InlineData(9, true)]
    [InlineData(10, false)]
    [InlineData(29, false)]
    public void TotpAcceptsThePreviousStepOnlyInTheFirstTenSecondsOfTheNext(
        int second,
        bool accepted
    )
    {
        long step = 1234567890 / 30;
        var now = DateTimeOffset.FromUnixTimeSeconds(step * 30 + second);
        string previous = Totp.Compute(VectorSecret, step - 1);
        Assert.Equal(
            accepted ? step - 1 : null,
            Totp.Verify(VectorSecret, previous, now, -1)
        );
        Assert.Equal(
            step,
            Totp.Verify(VectorSecret, Totp.Compute(VectorSecret, step), now, -1)
        );
    }

    [Theory]
    [InlineData(0)]
    [InlineData(9)]
    [InlineData(10)]
    [InlineData(29)]
    public void TotpRefusesTheNextStepAtAnySecond(int second)
    {
        long step = 1234567890 / 30;
        var now = DateTimeOffset.FromUnixTimeSeconds(step * 30 + second);
        Assert.Null(
            Totp.Verify(
                VectorSecret,
                Totp.Compute(VectorSecret, step + 1),
                now,
                -1
            )
        );
    }

    [Fact]
    public void TotpRefusesAReplayedPreviousStepInsideTheGrace()
    {
        long step = 1234567890 / 30;
        var now = DateTimeOffset.FromUnixTimeSeconds(step * 30 + 5);
        string previous = Totp.Compute(VectorSecret, step - 1);
        Assert.Equal(
            step - 1,
            Totp.Verify(VectorSecret, previous, now, step - 2)
        );
        Assert.Null(Totp.Verify(VectorSecret, previous, now, step - 1));
        Assert.Null(Totp.Verify(VectorSecret, previous, now, step));
    }

    [Fact]
    public void TotpRejectsANegativeStep()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            Totp.Compute(VectorSecret, -1)
        );
    }

    [Theory]
    [InlineData(0, 5, "digits")]
    [InlineData(0, 9, "digits")]
    [InlineData(-1, 6, "step")]
    public void TotpNamesTheArgumentItRefuses(
        long step,
        int digits,
        string parameter
    )
    {
        ArgumentOutOfRangeException error =
            Assert.Throws<ArgumentOutOfRangeException>(() =>
                Totp.Compute(VectorSecret, step, digits)
            );
        Assert.Equal(parameter, error.ParamName);
    }

    [Fact]
    public void TotpVerifyAtTheEpochSkipsTheStepBeforeZero()
    {
        string code = Totp.Compute(VectorSecret, 0);
        Assert.Equal(
            0L,
            Totp.Verify(
                VectorSecret,
                code,
                DateTimeOffset.FromUnixTimeSeconds(0),
                -1
            )
        );
        Assert.Equal(
            0L,
            Totp.Verify(
                VectorSecret,
                code,
                DateTimeOffset.FromUnixTimeSeconds(9),
                -1
            )
        );
    }

    [Theory]
    [InlineData(15)]
    [InlineData(129)]
    public void TotpRejectsASecretOutsideTheLengthBounds(int length)
    {
        ArgumentException error = Assert.Throws<ArgumentException>(() =>
            Totp.Compute(new string('A', length), 0)
        );
        Assert.Equal("Invalid TOTP secret.", error.Message);
    }

    [Fact]
    public void TotpRejectsACharacterOutsideTheBase32Alphabet()
    {
        ArgumentException error = Assert.Throws<ArgumentException>(() =>
            Totp.Compute("GEZDGNBVGY3TQOJ1", 0)
        );
        Assert.Equal("Invalid TOTP secret.", error.Message);
    }

    [Fact]
    public void TotpIgnoresTheBitsAfterTheLastWholeByte()
    {
        Assert.Equal("94287082", Totp.Compute(VectorSecret + "A", 1, 8));
        Assert.Equal("94287082", Totp.Compute(VectorSecret + "C", 1, 8));
        // 20 characters are 100 bits: the last 4 are not part of the key.
        Assert.Equal(
            Totp.Compute("GEZDGNBVGY3TQOJQGEZA", 1),
            Totp.Compute("GEZDGNBVGY3TQOJQGEZD", 1)
        );
        Assert.NotEqual(
            Totp.Compute("GEZDGNBVGY3TQOJQGEZA", 1),
            Totp.Compute("GEZDGNBVGY3TQOJQGEZQ", 1)
        );
    }

    [Fact]
    public void ATotpSecretIsThirtyTwoBase32Characters()
    {
        Assert.Matches("^[A-Z2-7]{32}$", Totp.CreateSecret());
    }

    [Theory]
    [InlineData(16)]
    [InlineData(128)]
    public void TotpAcceptsASecretAtTheLengthBounds(int length)
    {
        string secret = string.Concat(Enumerable.Repeat(VectorSecret, 4))[
            ..length
        ];

        Assert.Matches("^[0-9]{6}$", Totp.Compute(secret, 0));
    }

    [Theory]
    [InlineData("Authentication.SessionRestricted", ErrorType.Forbidden, 403)]
    [InlineData("Authentication.StepUpRequired", ErrorType.Unauthorized, 401)]
    [InlineData("Authentication.InvalidCredentials", ErrorType.Failure, 400)]
    [InlineData("Authentication.PasswordPolicy", ErrorType.Validation, 422)]
    [InlineData("Authentication.MfaLoginRequired", ErrorType.Unauthorized, 401)]
    [InlineData("Authentication.MfaSetupRequired", ErrorType.Forbidden, 403)]
    [InlineData(
        "Authentication.ReauthenticationRequired",
        ErrorType.Unauthorized,
        401
    )]
    [InlineData("Authentication.InvalidProof", ErrorType.Failure, 400)]
    [InlineData("Authentication.Conflict", ErrorType.Conflict, 409)]
    [InlineData("Authentication.AccountBlocked", ErrorType.Forbidden, 403)]
    [InlineData("Authentication.AccountNotLinked", ErrorType.Forbidden, 403)]
    [InlineData("Authentication.LastLoginMethod", ErrorType.Conflict, 409)]
    public void ClientErrorMapsEveryListedCode(
        string code,
        ErrorType type,
        int status
    )
    {
        Error error = Assert.IsType<Error>(
            new StrongAuthenticationException(code).ClientError,
            exactMatch: false
        );

        Assert.Equal(code, error.Code);
        Assert.Equal(type, error.Type);
        Assert.Equal(status, ErrorHttpStatus.Resolve(error));
    }

    [Fact]
    public void ClientErrorMapsAttemptsExceededAndLeavesOtherCodesUnmapped()
    {
        Assert.IsType<RetryAfterError>(
            new StrongAuthenticationException(
                "Authentication.AttemptsExceeded"
            ).ClientError
        );
        Assert.Null(
            new StrongAuthenticationException(
                "Authentication.FactorRequired"
            ).ClientError
        );
        Assert.IsType<AccountBlockedError>(
            new StrongAuthenticationException(
                "Authentication.AccountBlocked"
            ).ClientError
        );
    }

    [Fact]
    public async Task TotpEnrollmentVerificationAndOneUseRedemptionPersistEncrypted()
    {
        await using var fixture = new AuthenticationFixture();
        await fixture.InitializeAsync();
        TotpEnrollment enrollment = await fixture.EnrollTotpAsync();
        await using (
            AuthenticationContext context = fixture.Factory.CreateDbContext()
        )
        {
            AuthenticationAccountRecord row = await context
                .Set<AuthenticationAccountRecord>()
                .SingleAsync();
            Assert.DoesNotContain(
                enrollment.SharedSecret,
                row.ProtectedPayload
            );
            Assert.DoesNotContain("Totp", row.ProtectedPayload);
            Assert.Equal(0, row.SecurityVersion);
        }
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            fixture.Service.CompleteTotpEnrollmentAsync(
                enrollment.ChallengeId,
                fixture.Code(enrollment.SharedSecret)
            )
        );
        fixture.Clock.Advance();
        AuthenticationOptions challenge =
            await fixture.Service.BeginVerificationAsync(
                StrongAuthenticationMethods.Totp
            );
        AuthenticationTicket ticket =
            await fixture.Service.CompleteVerificationAsync(
                challenge.ChallengeId,
                fixture.Code(enrollment.SharedSecret)
            );
        Assert.Equal(AuthenticationAssurance.MultiFactor, ticket.Assurance);
        VerifiedAuthentication proof = await fixture.Service.RedeemAsync(
            ticket.Token,
            fixture.Subject,
            AuthenticationPurpose.StepUp
        );
        Assert.Equal(0, proof.SecurityVersion);
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            fixture.Service.RedeemAsync(
                ticket.Token,
                fixture.Subject,
                AuthenticationPurpose.StepUp
            )
        );
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            fixture.Service.CompleteVerificationAsync(
                challenge.ChallengeId,
                fixture.Code(enrollment.SharedSecret)
            )
        );
    }

    [Fact]
    public async Task RequiredPrimaryBindingPurposeFreshnessAndRealmCannotBeBypassed()
    {
        await using var fixture = new AuthenticationFixture();
        await fixture.InitializeAsync();
        TotpEnrollment enrollment = await fixture.EnrollTotpAsync();
        fixture.Clock.Advance();
        AuthenticationOptions challenge =
            await fixture.Service.BeginVerificationAsync(
                StrongAuthenticationMethods.Totp
            );
        AuthenticationActor original = fixture.Authority.Actor;
        fixture.Authority.Actor = original with
        {
            Assurance = AuthenticationAssurance.None,
        };
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            fixture.Service.CompleteVerificationAsync(
                challenge.ChallengeId,
                fixture.Code(enrollment.SharedSecret)
            )
        );
        fixture.Authority.Actor = original with
        {
            SessionBinding = "another-client",
        };
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            fixture.Service.CompleteVerificationAsync(
                challenge.ChallengeId,
                fixture.Code(enrollment.SharedSecret)
            )
        );
        fixture.Authority.Actor = original;
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            fixture.Service.CompleteVerificationAsync(
                challenge.ChallengeId,
                fixture.Code(enrollment.SharedSecret),
                AuthenticationPurpose.Login
            )
        );
        fixture.Authority.Actor = original with
        {
            Subject = new("another-authority", TestUserIds.Of("user")),
        };
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            fixture.Service.ListFactorsAsync()
        );
        fixture.Authority.Actor = original with
        {
            AuthenticatedAt = fixture.Clock.GetUtcNow().AddHours(-1),
        };
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            fixture.Service.BeginTotpEnrollmentAsync("Device")
        );
        fixture.Authority.Actor = original;
        fixture.Clock.Advance(TimeSpan.FromMinutes(4));
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            fixture.Service.CompleteVerificationAsync(
                challenge.ChallengeId,
                fixture.Code(enrollment.SharedSecret)
            )
        );
    }

    [Fact]
    public async Task DisabledMethodsRejectDirectCallsAndPreviouslyIssuedTickets()
    {
        await using var fixture = new AuthenticationFixture();
        await fixture.InitializeAsync();
        StrongAuthenticationService disabled = fixture.CreateService(
            StrongAuthenticationMethods.None
        );
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            disabled.BeginTotpEnrollmentAsync("Device")
        );
        TotpEnrollment enrollment = await fixture.EnrollTotpAsync();
        fixture.Clock.Advance();
        AuthenticationOptions challenge =
            await fixture.Service.BeginVerificationAsync(
                StrongAuthenticationMethods.Totp
            );
        AuthenticationOptions pending =
            await fixture.Service.BeginVerificationAsync(
                StrongAuthenticationMethods.Totp
            );
        AuthenticationTicket ticket =
            await fixture.Service.CompleteVerificationAsync(
                challenge.ChallengeId,
                fixture.Code(enrollment.SharedSecret)
            );
        fixture.Authority.Policy = fixture.Authority.Policy with
        {
            Methods = StrongAuthenticationMethods.None,
        };
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            fixture.Service.RedeemAsync(
                ticket.Token,
                fixture.Subject,
                AuthenticationPurpose.StepUp
            )
        );
        Assert.Equal(
            "Authentication.MethodUnavailable",
            (
                await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                    fixture.Service.BeginVerificationAsync(
                        StrongAuthenticationMethods.Totp
                    )
                )
            ).Code
        );
        Assert.Equal(
            "Authentication.MethodUnavailable",
            (
                await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                    fixture.Service.CompleteVerificationAsync(
                        pending.ChallengeId,
                        fixture.Code(enrollment.SharedSecret)
                    )
                )
            ).Code
        );
    }

    [Fact]
    public async Task ParallelChallengesCannotConsumeTheSameTotpStep()
    {
        await using var fixture = new AuthenticationFixture();
        await fixture.InitializeAsync();
        TotpEnrollment enrollment = await fixture.EnrollTotpAsync();
        fixture.Clock.Advance();
        AuthenticationOptions first =
            await fixture.Service.BeginVerificationAsync(
                StrongAuthenticationMethods.Totp
            );
        AuthenticationOptions second =
            await fixture.Service.BeginVerificationAsync(
                StrongAuthenticationMethods.Totp
            );
        string code = fixture.Code(enrollment.SharedSecret);
        bool[] results = await Task.WhenAll(
            new[] { first, second }.Select(challenge =>
                Task.Run(async () =>
                {
                    try
                    {
                        await fixture.Service.CompleteVerificationAsync(
                            challenge.ChallengeId,
                            code
                        );
                        return true;
                    }
                    catch (StrongAuthenticationException)
                    {
                        return false;
                    }
                })
            )
        );
        Assert.Single(results, success => success);
    }

    [Fact]
    public async Task AttemptReservationSerializesGuessesAndEnforcesTheBudget()
    {
        await using var fixture = new AuthenticationFixture();
        await fixture.InitializeAsync();
        TotpEnrollment enrollment =
            await fixture.Service.BeginTotpEnrollmentAsync("Device");
        AuthenticationChallenge challenge = (
            await fixture.Store.ReadChallengeAsync(
                enrollment.ChallengeId,
                default
            )
        )!;
        AuthenticationChallenge?[] reservations = await Task.WhenAll(
            Enumerable
                .Range(0, 12)
                .Select(_ =>
                    Task.Run(() =>
                        fixture.Store.TryReserveAttemptAsync(
                            challenge,
                            fixture.Clock.GetUtcNow(),
                            3,
                            default
                        )
                    )
                )
        );
        AuthenticationChallenge reserved = Assert.Single(reservations, value =>
            value is not null
        )!;
        Assert.Null(
            await fixture.Store.ReadChallengeAsync(challenge.Id, default)
        );
        await fixture.Store.RegisterFailureAsync(
            reserved,
            fixture.Clock.GetUtcNow(),
            3,
            default
        );
        for (int attempt = 1; attempt < 3; attempt++)
        {
            AuthenticationChallenge current = (
                await fixture.Store.ReadChallengeAsync(challenge.Id, default)
            )!;
            AuthenticationChallenge lease = (
                await fixture.Store.TryReserveAttemptAsync(
                    current,
                    fixture.Clock.GetUtcNow(),
                    3,
                    default
                )
            )!;
            await fixture.Store.RegisterFailureAsync(
                lease,
                fixture.Clock.GetUtcNow(),
                3,
                default
            );
        }
        AuthenticationChallenge exhausted = (
            await fixture.Store.ReadChallengeAsync(challenge.Id, default)
        )!;
        Assert.Equal(3, exhausted.Attempts);
        Assert.Null(
            await fixture.Store.TryReserveAttemptAsync(
                exhausted,
                fixture.Clock.GetUtcNow(),
                3,
                default
            )
        );
        await using AuthenticationContext read =
            fixture.Factory.CreateDbContext();
        Assert.Equal(
            3,
            await read.Set<AuthenticationAuditRecord>().CountAsync()
        );
    }

    [Fact]
    public async Task AuditFailureRollsBackAccountAndChallengeConsumption()
    {
        await using var fixture = new AuthenticationFixture();
        await fixture.InitializeAsync();
        TotpEnrollment enrollment =
            await fixture.Service.BeginTotpEnrollmentAsync("Device");
        fixture.Failure.Enabled = true;
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            fixture.Service.CompleteTotpEnrollmentAsync(
                enrollment.ChallengeId,
                fixture.Code(enrollment.SharedSecret)
            )
        );
        Assert.Null(await fixture.Store.ReadAsync(fixture.Subject, default));
        await using AuthenticationContext read =
            fixture.Factory.CreateDbContext();
        AuthenticationChallengeRecord row =
            await read.Set<AuthenticationChallengeRecord>().SingleAsync();
        Assert.Null(row.ConsumedUtcTicks);
        Assert.NotNull(row.ClaimHash); // Reservation remains burned after an uncertain failure.
        Assert.Empty(await read.Set<AuthenticationAuditRecord>().ToListAsync());
        fixture.Failure.Enabled = false;
        await fixture.EnrollTotpAsync(); // Recovery starts a fresh ceremony.
    }

    [Fact]
    public async Task RecoveryCodesAreHashedOneUseAndCannotSatisfyMfaPolicy()
    {
        await using var fixture = new AuthenticationFixture();
        await fixture.InitializeAsync();
        TotpEnrollment enrollment = await fixture.EnrollTotpAsync();
        await fixture.ElevateAsync(enrollment.SharedSecret);
        string[] codes =
        [
            .. await fixture.Service.RegenerateRecoveryCodesAsync(),
        ];
        AuthenticationAccount account = (
            await fixture.Store.ReadAsync(fixture.Subject, default)
        )!;
        Assert.DoesNotContain(codes[0], account.RecoveryHashes);
        await fixture.Service.RequireCurrentAssuranceAsync();
        AuthenticationOptions denied =
            await fixture.Service.BeginVerificationAsync(
                StrongAuthenticationMethods.Recovery
            );
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            fixture.Service.CompleteVerificationAsync(
                denied.ChallengeId,
                codes[0]
            )
        );
        fixture.Authority.Policy = fixture.Authority.Policy with
        {
            RequiredAssurance = AuthenticationAssurance.Recovery,
        };
        AuthenticationOptions accepted =
            await fixture.Service.BeginVerificationAsync(
                StrongAuthenticationMethods.Recovery
            );
        AuthenticationTicket ticket =
            await fixture.Service.CompleteVerificationAsync(
                accepted.ChallengeId,
                codes[0]
            );
        Assert.Equal(AuthenticationAssurance.Recovery, ticket.Assurance);
        AuthenticationOptions replay =
            await fixture.Service.BeginVerificationAsync(
                StrongAuthenticationMethods.Recovery
            );
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            fixture.Service.CompleteVerificationAsync(
                replay.ChallengeId,
                codes[0]
            )
        );
    }

    [Theory]
    [InlineData("not-a-recovery-code")]
    [InlineData(" ")]
    [InlineData("0123456789abcdef0123456789abcdeg")]
    public async Task AMalformedRecoveryCodeIsAFailedAttemptLikeAWrongTotpCode(
        string malformed
    )
    {
        await using var fixture = new AuthenticationFixture();
        await fixture.InitializeAsync();
        TotpEnrollment enrollment = await fixture.EnrollTotpAsync();
        await fixture.ElevateAsync(enrollment.SharedSecret);
        string[] codes =
        [
            .. await fixture.Service.RegenerateRecoveryCodesAsync(),
        ];
        fixture.Authority.Policy = fixture.Authority.Policy with
        {
            RequiredAssurance = AuthenticationAssurance.Recovery,
        };
        AuthenticationOptions options =
            await fixture.Service.BeginVerificationAsync(
                StrongAuthenticationMethods.Recovery
            );
        StrongAuthenticationException error =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                fixture.Service.CompleteVerificationAsync(
                    options.ChallengeId,
                    malformed
                )
            );
        Assert.Equal("Authentication.InvalidProof", error.Code);
        AuthenticationChallenge challenge = (
            await fixture.Store.ReadChallengeAsync(options.ChallengeId, default)
        )!;
        Assert.Equal(1, challenge.Attempts);
        AuthenticationTicket ticket =
            await fixture.Service.CompleteVerificationAsync(
                options.ChallengeId,
                codes[0]
            );
        Assert.Equal(AuthenticationAssurance.Recovery, ticket.Assurance);
    }

    [Fact]
    public async Task AStoredTotpSecretThatIsNotBase32IsAWrongCodeAndIsCounted()
    {
        await using var fixture = new AuthenticationFixture();
        await fixture.InitializeAsync();
        TotpEnrollment enrollment = await fixture.EnrollTotpAsync();
        await StoreTotpSecretAsync(fixture, "NOT A BASE32 SECRET!");
        long counted = 0;
        using var listener = new MeterListener();
        listener.InstrumentPublished = (instrument, meterListener) =>
        {
            if (
                instrument.Name
                == "tasselli.authentication.undecodable_totp_secrets"
            )
            {
                meterListener.EnableMeasurementEvents(instrument);
            }
        };
        listener.SetMeasurementEventCallback<long>(
            (_, value, _, _) => Interlocked.Add(ref counted, value)
        );
        listener.Start();
        fixture.Clock.Advance();
        AuthenticationOptions options =
            await fixture.Service.BeginVerificationAsync(
                StrongAuthenticationMethods.Totp
            );

        StrongAuthenticationException error =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                fixture.Service.CompleteVerificationAsync(
                    options.ChallengeId,
                    fixture.Code(enrollment.SharedSecret)
                )
            );

        Assert.Equal("Authentication.InvalidProof", error.Code);
        Assert.Equal(1, Interlocked.Read(ref counted));
        Assert.Null(
            Totp.Verify(
                "GEZDGNBVGY3TQOJ1",
                "123456",
                DateTimeOffset.UnixEpoch,
                -1
            )
        );
        Assert.Null(Totp.Verify(null!, "123456", DateTimeOffset.UnixEpoch, -1));
        Assert.Equal(3, Interlocked.Read(ref counted));
    }

    [Fact]
    public async Task AStoredTotpSecretInLowercaseWithSpacesStillVerifies()
    {
        await using var fixture = new AuthenticationFixture();
        await fixture.InitializeAsync();
        TotpEnrollment enrollment = await fixture.EnrollTotpAsync();
        await StoreTotpSecretAsync(
            fixture,
            string.Join(
                ' ',
                string.Concat(
                        enrollment.SharedSecret.Select(char.ToLowerInvariant)
                    )
                    .Chunk(4)
                    .Select(chunk => new string(chunk))
            )
        );
        fixture.Clock.Advance();
        AuthenticationOptions options =
            await fixture.Service.BeginVerificationAsync(
                StrongAuthenticationMethods.Totp
            );

        AuthenticationTicket ticket =
            await fixture.Service.CompleteVerificationAsync(
                options.ChallengeId,
                fixture.Code(enrollment.SharedSecret)
            );

        Assert.Equal(AuthenticationAssurance.MultiFactor, ticket.Assurance);
    }

    [Fact]
    public void TotpNormalizesCaseSpacesAndTrailingPadding()
    {
        string secret = VectorSecret[..26];
        string expected = Totp.Compute(secret, 1);
        Assert.Equal(expected, Totp.Compute(secret + "======", 1));
        Assert.Equal(
            expected,
            Totp.Compute(string.Concat(secret.Select(char.ToLowerInvariant)), 1)
        );
        Assert.Equal(
            expected,
            Totp.Compute(
                string.Join(' ', secret.Chunk(4).Select(c => new string(c))),
                1
            )
        );
        Assert.Throws<ArgumentException>(() =>
            Totp.Compute(secret[..13] + "=" + secret[13..], 1)
        );
    }

    [Fact]
    public async Task MandatoryFactorCannotBeRemovedAndCredentialEpochInvalidatesProofs()
    {
        await using var fixture = new AuthenticationFixture();
        await fixture.InitializeAsync();
        TotpEnrollment enrollment = await fixture.EnrollTotpAsync();
        await fixture.ElevateAsync(enrollment.SharedSecret);
        await fixture.Service.RequireCurrentAssuranceAsync();
        string id = (await fixture.Service.ListFactorsAsync()).Single().Id;
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            fixture.Service.RemoveFactorAsync(id)
        );
        fixture.Authority.Policy = fixture.Authority.Policy with
        {
            RequireEnrolledFactor = false,
            SessionEffect = FactorChangeSessionEffect.RevokeAll,
        };
        await fixture.Service.RemoveFactorAsync(id);
        Assert.Empty(await fixture.Service.ListFactorsAsync());
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            fixture.Service.RequireCurrentAssuranceAsync()
        );
    }

    [Fact]
    public async Task PasskeyOwnershipIsUniquePerAuthorityAndConflictRollsBack()
    {
        await using var fixture = new AuthenticationFixture();
        await fixture.InitializeAsync();
        var key = new PasskeyCredential(
            "credential",
            "Key",
            "public",
            fixture.Clock.GetUtcNow(),
            0,
            [],
            true,
            false,
            false,
            "attestation",
            "client-data"
        );
        AuthenticationAccount first = AuthenticationRules.Empty(
            fixture.Subject
        ) with
        {
            Passkeys = [key],
        };
        Assert.True(
            await fixture.Store.TryCommitAsync(
                new(
                    first,
                    -1,
                    null,
                    fixture.Clock.GetUtcNow(),
                    3,
                    "Test.Enrolled"
                ),
                default
            )
        );
        var other = new AuthenticationSubject(
            fixture.Subject.Authority,
            TestUserIds.Of("other-user")
        );
        AuthenticationAccount second = AuthenticationRules.Empty(other) with
        {
            Passkeys = [key],
        };
        Assert.False(
            await fixture.Store.TryCommitAsync(
                new(
                    second,
                    -1,
                    null,
                    fixture.Clock.GetUtcNow(),
                    3,
                    "Test.Enrolled"
                ),
                default
            )
        );
        Assert.Null(await fixture.Store.ReadAsync(other, default));
        Assert.Equal(
            fixture.Subject,
            (
                await fixture.Store.FindByPasskeyAsync(
                    fixture.Subject.Authority,
                    key.Id,
                    default
                )
            )!.Subject
        );
        Assert.Null(
            await fixture.Store.FindByPasskeyAsync(
                "other-authority",
                key.Id,
                default
            )
        );
    }

    // An enrollment begun under a redeemed step-up proof completes without a
    // new one, or with a weaker one, only on the session and versions the
    // A host authority that answers Recovery for factor management gets the
    // replacement rules: a Recovery actor removes a factor only once it holds
    // one enrolled since its authentication, and the audit rows say Recovery.
    [Fact]
    public async Task AHostAuthorityAnsweringRecoveryGetsTheReplacementRules()
    {
        await using var fixture = new AuthenticationFixture();
        await fixture.InitializeAsync();
        using ServiceProvider services = new ServiceCollection()
            .AddDataProtection()
            .Services.BuildServiceProvider();
        StrongAuthenticationService service = fixture.CreateService(
            StrongAuthenticationMethods.Totp
                | StrongAuthenticationMethods.Passkey
                | StrongAuthenticationMethods.Recovery,
            PasskeyTests.Verifier(fixture, services)
        );
        await fixture.EnrollTotpAsync();
        fixture.Clock.Advance(TimeSpan.FromDays(1));
        AuthenticationAccount account = (
            await fixture.Store.ReadAsync(fixture.Subject, default)
        )!;
        string lost = account.Totp!.Id;
        fixture.Authority.Actor = fixture.Authority.Actor with
        {
            AuthenticatedAt = fixture.Clock.GetUtcNow(),
            Assurance = AuthenticationAssurance.Recovery,
            SecurityVersion = account.SecurityVersion,
        };
        fixture.Authority.Policy = fixture.Authority.Policy with
        {
            RequiredAssurance = AuthenticationAssurance.Recovery,
            RequireEnrolledFactor = false,
        };

        StrongAuthenticationException early =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                service.RemoveFactorAsync(lost)
            );
        Assert.Equal("Authentication.FactorRequired", early.Code);

        using var device = new PasskeyTests.SoftwareAuthenticator();
        AuthenticationOptions registration =
            await service.BeginPasskeyEnrollmentAsync();
        await service.CompletePasskeyEnrollmentAsync(
            registration.ChallengeId,
            device.Register(registration.PublicKeyJson),
            "New phone"
        );
        // The enrollment alone ends no session.
        long version = (
            await fixture.Store.ReadAsync(fixture.Subject, default)
        )!.SecurityVersion;
        Assert.Equal(account.SecurityVersion, version);
        await service.RemoveFactorAsync(lost);

        // The actor carries no session id, so the completed replacement
        // cannot keep one session: the security version moves, which ends
        // every session, the actor's too.
        Assert.Null(fixture.Authority.Actor.SessionId);
        Assert.Equal(
            version + 1,
            (
                await fixture.Store.ReadAsync(fixture.Subject, default)
            )!.SecurityVersion
        );
        StrongAuthenticationException ended =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                service.BeginPasskeyEnrollmentAsync()
            );
        Assert.Equal("Authentication.StepUpRequired", ended.Code);

        await using AuthenticationContext context =
            fixture.Factory.CreateDbContext();
        string[] codes = await context
            .Set<AuthenticationAuditRecord>()
            .Where(row => row.EventCode.StartsWith("Authentication.Recovery"))
            .Select(row => row.EventCode)
            .ToArrayAsync();
        Assert.Equal(
            [
                "Authentication.RecoveryFactorRemoved",
                "Authentication.RecoveryPasskeyEnrolled",
            ],
            codes.Order()
        );
        Assert.Null(
            (await fixture.Store.ReadAsync(fixture.Subject, default))!.Totp
        );
    }

    // proof was redeemed for and within the policy's authentication age.
    [Theory]
    [InlineData(CarryChange.None)]
    [InlineData(CarryChange.WeakerProof)]
    [InlineData(CarryChange.MaximumAge)]
    [InlineData(CarryChange.Binding)]
    [InlineData(CarryChange.SecurityVersion)]
    [InlineData(CarryChange.SessionVersion)]
    [InlineData(CarryChange.Expiry)]
    public async Task EnrollmentCompletionAcceptsTheProofItsChallengeWasBegunUnder(
        CarryChange change
    )
    {
        await using var fixture = new AuthenticationFixture();
        await fixture.InitializeAsync();
        using ServiceProvider services = new ServiceCollection()
            .AddDataProtection()
            .Services.BuildServiceProvider();
        NativePasskeyVerifier verifier = PasskeyTests.Verifier(
            fixture,
            services
        );
        StrongAuthenticationService Request(AuthenticationActorScope scope) =>
            new(
                fixture.Store,
                fixture.Authority,
                Options.Create(
                    new StrongAuthenticationOptions
                    {
                        Authority = fixture.Subject.Authority,
                        Issuer = "Test product",
                        Methods =
                            StrongAuthenticationMethods.Totp
                            | StrongAuthenticationMethods.Passkey
                            | StrongAuthenticationMethods.Recovery,
                    }
                ),
                fixture.Clock,
                scope,
                verifier
            );
        using var device = new PasskeyTests.SoftwareAuthenticator();
        StrongAuthenticationService plain = Request(new());
        AuthenticationOptions registration =
            await plain.BeginPasskeyEnrollmentAsync();
        await plain.CompletePasskeyEnrollmentAsync(
            registration.ChallengeId,
            device.Register(registration.PublicKeyJson),
            "Device passkey"
        );
        fixture.Authority.Policy = fixture.Authority.Policy with
        {
            AllowStepUpFromExistingSession = true,
        };
        fixture.Clock.Advance(TimeSpan.FromMinutes(20));
        AuthenticationOptions stepUp = await plain.BeginVerificationAsync(
            StrongAuthenticationMethods.Passkey
        );
        AuthenticationTicket ticket = await plain.CompletePasskeyStepUpAsync(
            stepUp.ChallengeId,
            device.Assert(stepUp.PublicKeyJson)
        );

        if (change == CarryChange.MaximumAge)
        {
            // Shorter than the 5-minute enrollment lifetime.
            fixture.Authority.Policy = fixture.Authority.Policy with
            {
                MaximumAuthenticationAge = TimeSpan.FromMinutes(2),
            };
        }

        // The request that carries the proof, as the assurance wrapper runs it.
        var scope = new AuthenticationActorScope();
        StrongAuthenticationService begin = Request(scope);
        AuthenticationActor actor = fixture.Authority.Actor;
        scope.SetStepUp(
            (
                await begin.RedeemStepUpAsync(
                    ticket.Token,
                    fixture.Subject,
                    null,
                    actor.Assurance,
                    default
                )
            )!,
            actor.Assurance,
            actor.SessionBinding
        );
        TotpEnrollment enrollment = await begin.BeginTotpEnrollmentAsync(
            "Phone"
        );
        // A second enrollment in the same request does not carry the proof.
        TotpEnrollment second = await begin.BeginTotpEnrollmentAsync("Tablet");
        Assert.Null(
            (
                await fixture.Store.ReadChallengeAsync(
                    second.ChallengeId,
                    default
                )
            )!.StepUp
        );
        AuthenticationAccount account = (
            await fixture.Store.ReadAsync(fixture.Subject, default)
        )!;
        Assert.Equal(
            new ChallengeStepUp(
                AuthenticationAssurance.PhishingResistant,
                fixture.Clock.GetUtcNow(),
                account.SecurityVersion,
                account.SessionVersion
            )
            {
                Method = StrongAuthenticationMethods.Passkey,
            },
            (
                await fixture.Store.ReadChallengeAsync(
                    enrollment.ChallengeId,
                    default
                )
            )!.StepUp
        );
        // Only the completion of that challenge accepts it.
        Assert.Equal(
            "Authentication.StepUpRequired",
            (
                await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                    Request(new()).RegenerateRecoveryCodesAsync()
                )
            ).Code
        );
        Assert.Equal(
            "Authentication.StepUpRequired",
            (
                await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                    Request(new())
                        .CompletePasskeyEnrollmentAsync(
                            enrollment.ChallengeId,
                            "{}",
                            "Other"
                        )
                )
            ).Code
        );

        switch (change)
        {
            case CarryChange.Binding:
                fixture.Authority.Actor = actor with
                {
                    SessionBinding = "another-session-binding",
                };
                break;
            case CarryChange.SecurityVersion:
                await ChangeAsync(
                    account with
                    {
                        SecurityVersion = account.SecurityVersion + 1,
                    }
                );
                fixture.Authority.Actor = actor with
                {
                    SecurityVersion = account.SecurityVersion + 1,
                };
                break;
            case CarryChange.SessionVersion:
                await ChangeAsync(
                    account with
                    {
                        SessionVersion = account.SessionVersion + 1,
                    }
                );
                break;
            case CarryChange.Expiry:
                fixture.Clock.Advance(TimeSpan.FromMinutes(5));
                break;
            case CarryChange.MaximumAge:
                fixture.Clock.Advance(TimeSpan.FromMinutes(3));
                break;
        }
        Task Complete() =>
            Request(new())
                .CompleteTotpEnrollmentAsync(
                    enrollment.ChallengeId,
                    fixture.Code(enrollment.SharedSecret)
                );
        if (change == CarryChange.None)
        {
            await Complete();
            Assert.Equal(2, (await plain.ListFactorsAsync()).Length);
        }
        else if (change == CarryChange.WeakerProof)
        {
            // A fresh Primary proof cannot manage factors once one exists;
            // the recorded proof still can.
            var weaker = new AuthenticationActorScope();
            weaker.SetStepUp(
                new VerifiedAuthentication(
                    fixture.Subject,
                    AuthenticationAssurance.Primary,
                    fixture.Clock.GetUtcNow(),
                    account.SecurityVersion
                ),
                actor.Assurance,
                actor.SessionBinding
            );
            await Request(weaker)
                .CompleteTotpEnrollmentAsync(
                    enrollment.ChallengeId,
                    fixture.Code(enrollment.SharedSecret)
                );
            Assert.Equal(2, (await plain.ListFactorsAsync()).Length);
        }
        // A consumed challenge carries nothing either.
        Assert.Equal(
            "Authentication.StepUpRequired",
            (
                await Assert.ThrowsAsync<StrongAuthenticationException>(
                    Complete
                )
            ).Code
        );

        async Task ChangeAsync(AuthenticationAccount changed) =>
            Assert.True(
                await fixture.Store.TryCommitAsync(
                    new(
                        changed,
                        account.Version,
                        null,
                        fixture.Clock.GetUtcNow(),
                        3,
                        "Test.Changed"
                    ),
                    default
                )
            );
    }

    [Fact]
    public async Task AHostPolicyThatRevokesOtherSessionsOnAFactorChangeIsRefused()
    {
        await using var fixture = new AuthenticationFixture();
        await fixture.InitializeAsync();
        // Only a password change names the session to keep.
        fixture.Authority.Policy = fixture.Authority.Policy with
        {
            SessionEffect = FactorChangeSessionEffect.RevokeOthers,
        };

        StrongAuthenticationException error =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                fixture.Service.BeginTotpEnrollmentAsync("Device")
            );

        Assert.Equal("Authentication.InvalidPolicy", error.Code);
    }

    [Fact]
    public async Task RecoveryCodesNeedAnEnrolledFactorAndTheRecoveryMethod()
    {
        await using var fixture = new AuthenticationFixture();
        await fixture.InitializeAsync();
        Assert.Equal(
            "Authentication.FactorRequired",
            (
                await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                    fixture.Service.RegenerateRecoveryCodesAsync()
                )
            ).Code
        );
        Assert.Null(await fixture.Store.ReadAsync(fixture.Subject, default));

        TotpEnrollment enrollment = await fixture.EnrollTotpAsync();
        await fixture.ElevateAsync(enrollment.SharedSecret);
        fixture.Authority.Policy = fixture.Authority.Policy with
        {
            Methods =
                StrongAuthenticationMethods.Totp
                | StrongAuthenticationMethods.Passkey,
        };
        Assert.Equal(
            "Authentication.MethodUnavailable",
            (
                await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                    fixture.Service.RegenerateRecoveryCodesAsync()
                )
            ).Code
        );
        Assert.Empty(
            (
                await fixture.Store.ReadAsync(fixture.Subject, default)
            )!.RecoveryHashes
        );
    }

    [Fact]
    public async Task RemovingAnUnknownFactorChangesNothing()
    {
        await using var fixture = new AuthenticationFixture();
        await fixture.InitializeAsync();
        TotpEnrollment enrollment = await fixture.EnrollTotpAsync();
        await fixture.ElevateAsync(enrollment.SharedSecret);
        AuthenticationAccount before = (
            await fixture.Store.ReadAsync(fixture.Subject, default)
        )!;

        StrongAuthenticationException error =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                fixture.Service.RemoveFactorAsync("unknown-factor")
            );

        Assert.Equal("Authentication.FactorUnavailable", error.Code);
        AuthenticationAccount after = (
            await fixture.Store.ReadAsync(fixture.Subject, default)
        )!;
        Assert.Equal(before.Version, after.Version);
        Assert.Equal(before.Totp, after.Totp);
    }

    [Fact]
    public async Task OnlyLoginAndStepUpAreVerificationPurposes()
    {
        await using var fixture = new AuthenticationFixture();
        await fixture.InitializeAsync();
        TotpEnrollment enrollment = await fixture.EnrollTotpAsync();
        fixture.Clock.Advance();
        Assert.Equal(
            "Authentication.InvalidInput",
            (
                await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                    fixture.Service.BeginVerificationAsync(
                        StrongAuthenticationMethods.Totp,
                        AuthenticationPurpose.TotpEnrollment
                    )
                )
            ).Code
        );
        AuthenticationOptions challenge =
            await fixture.Service.BeginVerificationAsync(
                StrongAuthenticationMethods.Totp
            );
        Assert.Equal(
            "Authentication.InvalidInput",
            (
                await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                    fixture.Service.CompleteVerificationAsync(
                        challenge.ChallengeId,
                        fixture.Code(enrollment.SharedSecret),
                        AuthenticationPurpose.TotpEnrollment
                    )
                )
            ).Code
        );
        // Refused before the challenge or the proof is touched.
        AuthenticationTicket ticket =
            await fixture.Service.CompleteVerificationAsync(
                challenge.ChallengeId,
                fixture.Code(enrollment.SharedSecret)
            );
        Assert.Equal(
            "Authentication.InvalidInput",
            (
                await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                    fixture.Service.RedeemAsync(
                        ticket.Token,
                        fixture.Subject,
                        AuthenticationPurpose.TotpEnrollment
                    )
                )
            ).Code
        );
        await fixture.Service.RedeemAsync(
            ticket.Token,
            fixture.Subject,
            AuthenticationPurpose.StepUp
        );
    }

    [Fact]
    public async Task AProofIsRedeemedOnlyUnderTheActorsOwnSubject()
    {
        await using var fixture = new AuthenticationFixture();
        await fixture.InitializeAsync();
        TotpEnrollment enrollment = await fixture.EnrollTotpAsync();
        fixture.Clock.Advance();
        AuthenticationOptions challenge =
            await fixture.Service.BeginVerificationAsync(
                StrongAuthenticationMethods.Totp
            );
        AuthenticationTicket ticket =
            await fixture.Service.CompleteVerificationAsync(
                challenge.ChallengeId,
                fixture.Code(enrollment.SharedSecret)
            );

        StrongAuthenticationException error =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                fixture.Service.RedeemAsync(
                    ticket.Token,
                    new(fixture.Subject.Authority, TestUserIds.Of("user-2")),
                    AuthenticationPurpose.StepUp
                )
            );

        Assert.Equal("Authentication.AccessDenied", error.Code);
        VerifiedAuthentication proof = await fixture.Service.RedeemAsync(
            ticket.Token,
            fixture.Subject,
            AuthenticationPurpose.StepUp
        );
        Assert.Equal(fixture.Subject, proof.Subject);
    }

    [Fact]
    public async Task AnImpersonationSessionCannotBeginAStepUpOrRenameAFactor()
    {
        await using var fixture = new AuthenticationFixture();
        await fixture.InitializeAsync();
        await fixture.EnrollTotpAsync();
        fixture.Authority.Actor = fixture.Authority.Actor with
        {
            Impersonator = new(
                new("cloud", TestUserIds.Of("staff-1")),
                Guid.NewGuid()
            ),
        };

        StrongAuthenticationException refused =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                fixture.Service.BeginVerificationAsync(
                    StrongAuthenticationMethods.Totp
                )
            );

        Assert.Equal(
            ImpersonationActions.StepUp,
            Assert.IsType<ImpersonationRefusedError>(refused.ClientError).Action
        );
        refused = await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            fixture.Service.RenameFactorAsync("any", "Phone")
        );
        Assert.Equal(
            ImpersonationActions.FactorManagement,
            Assert.IsType<ImpersonationRefusedError>(refused.ClientError).Action
        );
    }

    [Fact]
    public async Task ALoginVerificationIsHeldToTheEpochReadBeforeThePrimary()
    {
        await using var fixture = new AuthenticationFixture();
        await fixture.InitializeAsync();
        // Read before the enrollment moved the credential version.
        var stale = new LoginEpoch(0, 0, 0);
        TotpEnrollment enrollment = await fixture.EnrollTotpAsync();
        AuthenticationAccount account = (
            await fixture.Store.ReadAsync(fixture.Subject, default)
        )!;
        var current = new LoginEpoch(
            account.SecurityVersion,
            account.SessionVersion,
            account.CredentialVersion
        );
        fixture.Clock.Advance();
        Assert.Equal(
            "Authentication.InvalidProof",
            (
                await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                    fixture.Service.BeginVerificationAsync(
                        StrongAuthenticationMethods.Totp,
                        AuthenticationPurpose.Login,
                        stale,
                        null,
                        default
                    )
                )
            ).Code
        );
        AuthenticationOptions challenge =
            await fixture.Service.BeginVerificationAsync(
                StrongAuthenticationMethods.Totp,
                AuthenticationPurpose.Login,
                current,
                null,
                default
            );

        StrongAuthenticationException error =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                fixture.Service.CompleteVerificationAsync(
                    challenge.ChallengeId,
                    fixture.Code(enrollment.SharedSecret),
                    AuthenticationPurpose.Login,
                    stale,
                    null,
                    true,
                    default
                )
            );

        Assert.Equal("Authentication.InvalidProof", error.Code);
        Assert.Empty(
            (
                await fixture.Store.ReadAsync(fixture.Subject, default)
            )!.Completions
        );
    }

    [Fact]
    public async Task APrimaryLoginProofNeedsThePrimaryMethodTheEpochAndACurrentActor()
    {
        await using var fixture = new AuthenticationFixture();
        await fixture.InitializeAsync();
        StrongAuthenticationService service = fixture.CreateService(
            StrongAuthenticationMethods.Totp
                | StrongAuthenticationMethods.Recovery
                | StrongAuthenticationMethods.Primary
        );
        fixture.Authority.Policy = fixture.Authority.Policy with
        {
            RequiredAssurance = AuthenticationAssurance.Primary,
        };
        Assert.Equal(
            "Authentication.MethodUnavailable",
            (
                await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                    service.CompletePrimaryLoginAsync()
                )
            ).Code
        );
        fixture.Authority.Policy = fixture.Authority.Policy with
        {
            Methods =
                fixture.Authority.Policy.Methods
                | StrongAuthenticationMethods.Primary,
        };
        Assert.Equal(
            "Authentication.InvalidProof",
            (
                await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                    service.CompletePrimaryLoginAsync(
                        new LoginEpoch(0, 0, 1),
                        default
                    )
                )
            ).Code
        );
        await service.CompletePrimaryLoginAsync(
            new LoginEpoch(0, 0, 0),
            default
        );

        // An actor above Primary must be at the account's security version.
        AuthenticationAccount account = (
            await fixture.Store.ReadAsync(fixture.Subject, default)
        )!;
        Assert.True(
            await fixture.Store.TryCommitAsync(
                new(
                    account with
                    {
                        SecurityVersion = account.SecurityVersion + 1,
                    },
                    account.Version,
                    null,
                    fixture.Clock.GetUtcNow(),
                    3,
                    "Test.Changed"
                ),
                default
            )
        );
        fixture.Authority.Actor = fixture.Authority.Actor with
        {
            Assurance = AuthenticationAssurance.MultiFactor,
        };
        Assert.Equal(
            "Authentication.StepUpRequired",
            (
                await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                    service.CompletePrimaryLoginAsync()
                )
            ).Code
        );
        fixture.Authority.Actor = fixture.Authority.Actor with
        {
            SecurityVersion = account.SecurityVersion + 1,
        };
        await service.CompletePrimaryLoginAsync();
    }

    [Fact]
    public async Task AnAccountHoldsAtMostTwentyUnredeemedProofs()
    {
        await using var fixture = new AuthenticationFixture();
        await fixture.InitializeAsync();
        StrongAuthenticationService service = fixture.CreateService(
            StrongAuthenticationMethods.Primary
        );
        fixture.Authority.Policy = fixture.Authority.Policy with
        {
            Methods = StrongAuthenticationMethods.Primary,
            RequiredAssurance = AuthenticationAssurance.Primary,
        };
        for (int proof = 0; proof < 20; proof++)
        {
            await service.CompletePrimaryLoginAsync();
        }

        StrongAuthenticationException error =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                service.CompletePrimaryLoginAsync()
            );

        Assert.Equal("Authentication.CompletionLimit", error.Code);
        Assert.Equal(
            20,
            (await fixture.Store.ReadAsync(fixture.Subject, default))!
                .Completions
                .Length
        );
    }

    [Fact]
    public async Task ATotpSwapBegunAtRecoveryLevelCompletesOnlyAtRecoveryLevel()
    {
        await using var fixture = new AuthenticationFixture();
        await fixture.InitializeAsync();
        await fixture.EnrollTotpAsync();
        fixture.Clock.Advance(TimeSpan.FromDays(1));
        AuthenticationAccount account = (
            await fixture.Store.ReadAsync(fixture.Subject, default)
        )!;
        fixture.Authority.Actor = fixture.Authority.Actor with
        {
            AuthenticatedAt = fixture.Clock.GetUtcNow(),
            Assurance = AuthenticationAssurance.Recovery,
            SecurityVersion = account.SecurityVersion,
        };
        fixture.Authority.Policy = fixture.Authority.Policy with
        {
            RequiredAssurance = AuthenticationAssurance.Recovery,
        };
        TotpEnrollment swap = await fixture.Service.BeginTotpEnrollmentAsync(
            "New phone"
        );
        fixture.Authority.Actor = fixture.Authority.Actor with
        {
            Assurance = AuthenticationAssurance.MultiFactor,
        };

        StrongAuthenticationException error =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                fixture.Service.CompleteTotpEnrollmentAsync(
                    swap.ChallengeId,
                    fixture.Code(swap.SharedSecret)
                )
            );

        Assert.Equal("Authentication.FactorAlreadyExists", error.Code);
        Assert.Equal(
            account.Totp,
            (await fixture.Store.ReadAsync(fixture.Subject, default))!.Totp
        );
    }

    // RevokeAll already moves the security version, so the swap does not
    // move it a second time.
    [Fact]
    public async Task ARecoveryTotpSwapUnderRevokeAllMovesTheSecurityVersionOnce()
    {
        await using var fixture = new AuthenticationFixture();
        await fixture.InitializeAsync();
        await fixture.EnrollTotpAsync();
        fixture.Clock.Advance(TimeSpan.FromDays(1));
        AuthenticationAccount account = (
            await fixture.Store.ReadAsync(fixture.Subject, default)
        )!;
        fixture.Authority.Actor = fixture.Authority.Actor with
        {
            AuthenticatedAt = fixture.Clock.GetUtcNow(),
            Assurance = AuthenticationAssurance.Recovery,
            SecurityVersion = account.SecurityVersion,
        };
        fixture.Authority.Policy = fixture.Authority.Policy with
        {
            RequiredAssurance = AuthenticationAssurance.Recovery,
            SessionEffect = FactorChangeSessionEffect.RevokeAll,
        };
        TotpEnrollment swap = await fixture.Service.BeginTotpEnrollmentAsync(
            "New phone"
        );

        await fixture.Service.CompleteTotpEnrollmentAsync(
            swap.ChallengeId,
            fixture.Code(swap.SharedSecret)
        );

        AuthenticationAccount swapped = (
            await fixture.Store.ReadAsync(fixture.Subject, default)
        )!;
        Assert.NotEqual(account.Totp!.Id, swapped.Totp!.Id);
        Assert.Equal(account.SecurityVersion + 1, swapped.SecurityVersion);
    }

    [Fact]
    public async Task APolicyAuthenticationAgeIsAboveZeroAndAtMostOneDay()
    {
        await using var fixture = new AuthenticationFixture();
        await fixture.InitializeAsync();
        AuthenticationPolicy policy = fixture.Authority.Policy;
        var tick = TimeSpan.FromTicks(1);

        foreach (TimeSpan age in new[] { tick, TimeSpan.FromDays(1) })
        {
            fixture.Authority.Policy = policy with
            {
                MaximumAuthenticationAge = age,
            };
            Assert.Empty(await fixture.Service.ListFactorsAsync());
        }
        foreach (
            TimeSpan age in new[] { TimeSpan.Zero, TimeSpan.FromDays(1) + tick }
        )
        {
            fixture.Authority.Policy = policy with
            {
                MaximumAuthenticationAge = age,
            };
            StrongAuthenticationException error =
                await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                    fixture.Service.ListFactorsAsync()
                );
            Assert.Equal("Authentication.InvalidPolicy", error.Code);
        }
    }

    [Fact]
    public async Task ASessionMeetsTheStepUpPolicyUpToExactlyItsAge()
    {
        await using var fixture = new AuthenticationFixture();
        await fixture.InitializeAsync();
        fixture.Authority.Actor = fixture.Authority.Actor with
        {
            AuthenticatedAt = fixture.Clock.GetUtcNow().AddMinutes(-10),
            Assurance = AuthenticationAssurance.MultiFactor,
        };

        await fixture.Service.RequireCurrentAssuranceAsync(false);
        fixture.Clock.Advance(TimeSpan.FromTicks(1));

        StrongAuthenticationException error =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                fixture.Service.RequireCurrentAssuranceAsync(false)
            );
        Assert.Equal("Authentication.ReauthenticationRequired", error.Code);
    }

    [Fact]
    public async Task FactorManagementAcceptsAnAuthenticationExactlyThePolicyAgeOld()
    {
        await using var fixture = new AuthenticationFixture();
        await fixture.InitializeAsync();
        fixture.Authority.Actor = fixture.Authority.Actor with
        {
            AuthenticatedAt = fixture.Clock.GetUtcNow().AddMinutes(-10),
        };

        await fixture.Service.BeginTotpEnrollmentAsync("Device");
        fixture.Clock.Advance(TimeSpan.FromTicks(1));

        StrongAuthenticationException error =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                fixture.Service.BeginTotpEnrollmentAsync("Device")
            );
        Assert.Equal("Authentication.ReauthenticationRequired", error.Code);
    }

    [Fact]
    public async Task ATooOldAuthenticationAsksForAStepUpOnlyWhenAFactorCanResolveIt()
    {
        await using var fixture = new AuthenticationFixture();
        await fixture.InitializeAsync();
        async Task<string> CodeAsync(Func<Task> action) =>
            (
                await Assert.ThrowsAsync<StrongAuthenticationException>(action)
            ).Code;
        void Age() =>
            fixture.Authority.Actor = fixture.Authority.Actor with
            {
                AuthenticatedAt = fixture.Clock.GetUtcNow().AddMinutes(-11),
            };
        fixture.Authority.Policy = fixture.Authority.Policy with
        {
            AllowStepUpFromExistingSession = true,
        };

        // No factor: only a Primary proof or a new login resolves it.
        Age();
        Assert.Equal(
            "Authentication.ReauthenticationRequired",
            await CodeAsync(() =>
                fixture.Service.RequireCurrentAssuranceAsync(false)
            )
        );
        Assert.Equal(
            "Authentication.ReauthenticationRequired",
            await CodeAsync(() =>
                fixture.Service.BeginTotpEnrollmentAsync("Device")
            )
        );

        fixture.Authority.Actor = fixture.Authority.Actor with
        {
            AuthenticatedAt = fixture.Clock.GetUtcNow(),
        };
        await fixture.EnrollTotpAsync();
        Age();
        // A TOTP the step-up accepts resolves it, for an endpoint as for
        // factor management.
        Assert.Equal(
            "Authentication.StepUpRequired",
            await CodeAsync(() =>
                fixture.Service.RequireCurrentAssuranceAsync(false)
            )
        );
        Assert.Equal(
            "Authentication.StepUpRequired",
            await CodeAsync(() =>
                fixture.Service.RegenerateRecoveryCodesAsync()
            )
        );
        // Not when the step-up cannot start from this session, nor when
        // its policy does not accept the factor the account holds.
        foreach (
            AuthenticationPolicy policy in new[]
            {
                fixture.Authority.Policy with
                {
                    AllowStepUpFromExistingSession = false,
                },
                fixture.Authority.Policy with
                {
                    Methods = StrongAuthenticationMethods.Passkey,
                },
            }
        )
        {
            fixture.Authority.Policy = policy;
            Assert.Equal(
                "Authentication.ReauthenticationRequired",
                await CodeAsync(() =>
                    fixture.Service.RequireCurrentAssuranceAsync(false)
                )
            );
            Assert.Equal(
                "Authentication.ReauthenticationRequired",
                await CodeAsync(() =>
                    fixture.Service.RegenerateRecoveryCodesAsync()
                )
            );
        }
    }

    [Fact]
    public async Task AnElevationEndsAtItsExpiryAndIsHeldToThePolicyAge()
    {
        await using var fixture = new AuthenticationFixture();
        await fixture.InitializeAsync();
        var tick = TimeSpan.FromTicks(1);
        DateTimeOffset now = fixture.Clock.GetUtcNow();
        AuthenticationAccount empty = AuthenticationRules.Empty(
            fixture.Subject
        );
        AuthenticationActor stale = fixture.Authority.Actor with
        {
            AuthenticatedAt = now.AddHours(-1),
        };
        SessionElevation Window(DateTimeOffset at) =>
            new(
                StrongAuthenticationMethods.Totp,
                AuthenticationAssurance.MultiFactor,
                at,
                now.AddMinutes(1),
                empty.SecurityVersion,
                empty.SessionVersion,
                empty.CredentialVersion
            );
        async Task<string> RefusedAsync() =>
            (
                await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                    fixture.Service.RequireCurrentAssuranceAsync(true)
                )
            ).Code;

        fixture.Authority.Actor = stale with
        {
            Elevation = Window(now.AddMinutes(-10)),
        };
        await fixture.Service.RequireCurrentAssuranceAsync(true);
        fixture.Authority.Actor = stale with
        {
            Elevation = Window(now.AddMinutes(-10) - tick),
        };
        Assert.Equal(
            "Authentication.ReauthenticationRequired",
            await RefusedAsync()
        );

        fixture.Authority.Actor = stale with { Elevation = Window(now) };
        fixture.Clock.Advance(TimeSpan.FromMinutes(1) - tick);
        await fixture.Service.RequireCurrentAssuranceAsync(true);
        fixture.Clock.Advance(tick);
        Assert.Equal(
            "Authentication.ReauthenticationRequired",
            await RefusedAsync()
        );
    }

    [Fact]
    public async Task AProofIsRedeemedUpToItsAgeAndUntilItsExpiry()
    {
        await using var fixture = new AuthenticationFixture();
        await fixture.InitializeAsync();
        StrongAuthenticationService service = fixture.CreateService(
            StrongAuthenticationMethods.Primary
        );
        fixture.Authority.Policy = fixture.Authority.Policy with
        {
            Methods = StrongAuthenticationMethods.Primary,
            RequiredAssurance = AuthenticationAssurance.Primary,
        };
        var tick = TimeSpan.FromTicks(1);
        var minimum = new AssuranceRequirement(
            AuthenticationAssurance.Primary,
            TimeSpan.FromSeconds(30)
        );
        fixture.Authority.Actor = fixture.Authority.Actor with
        {
            AuthenticatedAt = fixture.Clock.GetUtcNow().AddSeconds(-30),
        };
        AuthenticationTicket exact = await service.CompletePrimaryLoginAsync();
        AuthenticationTicket older = await service.CompletePrimaryLoginAsync();

        await service.RedeemAsync(
            exact.Token,
            fixture.Subject,
            AuthenticationPurpose.Login,
            minimum
        );
        fixture.Clock.Advance(tick);
        StrongAuthenticationException aged =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                service.RedeemAsync(
                    older.Token,
                    fixture.Subject,
                    AuthenticationPurpose.Login,
                    minimum
                )
            );
        Assert.Equal("Authentication.InvalidProof", aged.Code);

        fixture.Authority.Actor = fixture.Authority.Actor with
        {
            AuthenticatedAt = fixture.Clock.GetUtcNow(),
        };
        AuthenticationTicket current =
            await service.CompletePrimaryLoginAsync();
        AuthenticationTicket expiring =
            await service.CompletePrimaryLoginAsync();
        fixture.Clock.Advance(TimeSpan.FromMinutes(1) - tick);
        await service.RedeemAsync(
            current.Token,
            fixture.Subject,
            AuthenticationPurpose.Login
        );
        fixture.Clock.Advance(tick);
        StrongAuthenticationException expired =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                service.RedeemAsync(
                    expiring.Token,
                    fixture.Subject,
                    AuthenticationPurpose.Login
                )
            );
        Assert.Equal("Authentication.InvalidProof", expired.Code);
    }

    [Fact]
    public async Task AProofExpiringNowNoLongerCountsTowardTheTwenty()
    {
        await using var fixture = new AuthenticationFixture();
        await fixture.InitializeAsync();
        StrongAuthenticationService service = fixture.CreateService(
            StrongAuthenticationMethods.Primary
        );
        fixture.Authority.Policy = fixture.Authority.Policy with
        {
            Methods = StrongAuthenticationMethods.Primary,
            RequiredAssurance = AuthenticationAssurance.Primary,
        };
        await service.CompletePrimaryLoginAsync();
        fixture.Clock.Advance(TimeSpan.FromSeconds(1));
        for (int proof = 1; proof < 20; proof++)
        {
            await service.CompletePrimaryLoginAsync();
        }
        fixture.Clock.Advance(TimeSpan.FromSeconds(59));

        await service.CompletePrimaryLoginAsync();

        Assert.Equal(
            20,
            (await fixture.Store.ReadAsync(fixture.Subject, default))!
                .Completions
                .Length
        );
    }

    // The store repeats the expiry check, so the refusal at the exact expiry
    // shows as InvalidProof before the method check, not MethodUnavailable.
    [Fact]
    public async Task AVerificationChallengeIsUsableUntilOneTickBeforeItsExpiry()
    {
        await using var fixture = new AuthenticationFixture();
        await fixture.InitializeAsync();
        TotpEnrollment enrollment = await fixture.EnrollTotpAsync();
        fixture.Clock.Advance();
        AuthenticationOptions first =
            await fixture.Service.BeginVerificationAsync(
                StrongAuthenticationMethods.Totp
            );
        AuthenticationOptions second =
            await fixture.Service.BeginVerificationAsync(
                StrongAuthenticationMethods.Totp
            );
        var tick = TimeSpan.FromTicks(1);
        fixture.Clock.Advance(TimeSpan.FromMinutes(3) - tick);

        AuthenticationTicket ticket =
            await fixture.Service.CompleteVerificationAsync(
                first.ChallengeId,
                fixture.Code(enrollment.SharedSecret)
            );
        Assert.Equal(AuthenticationAssurance.MultiFactor, ticket.Assurance);
        fixture.Authority.Policy = fixture.Authority.Policy with
        {
            Methods = StrongAuthenticationMethods.Recovery,
        };
        async Task<string> RefusedAsync() =>
            (
                await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                    fixture.Service.CompleteVerificationAsync(
                        second.ChallengeId,
                        fixture.Code(enrollment.SharedSecret)
                    )
                )
            ).Code;
        Assert.Equal("Authentication.MethodUnavailable", await RefusedAsync());
        fixture.Clock.Advance(tick);
        Assert.Equal("Authentication.InvalidProof", await RefusedAsync());
    }

    // The store repeats the attempt check, so a spent challenge shows as
    // InvalidProof before the method check, not MethodUnavailable.
    [Fact]
    public async Task AChallengeAtTheAttemptLimitIsRefusedBeforeTheMethodCheck()
    {
        await using var fixture = new AuthenticationFixture();
        await fixture.InitializeAsync();
        TotpEnrollment enrollment = await fixture.EnrollTotpAsync();
        fixture.Clock.Advance();
        var service = new StrongAuthenticationService(
            fixture.Store,
            fixture.Authority,
            Options.Create(
                new StrongAuthenticationOptions
                {
                    Authority = fixture.Subject.Authority,
                    Issuer = "Test product",
                    Methods =
                        StrongAuthenticationMethods.Totp
                        | StrongAuthenticationMethods.Recovery,
                    MaximumAttempts = 1,
                }
            ),
            fixture.Clock
        );
        AuthenticationPolicy policy = fixture.Authority.Policy;
        long step = fixture.Clock.GetUtcNow().ToUnixTimeSeconds() / 30;
        string[] window =
        [
            .. Enumerable
                .Range(-1, 3)
                .Select(delta =>
                    Totp.Compute(enrollment.SharedSecret, step + delta)
                ),
        ];
        string wrong = Enumerable
            .Range(0, 4)
            .Select(value => value.ToString("D6", CultureInfo.InvariantCulture))
            .First(code => !window.Contains(code));
        AuthenticationOptions challenge = await service.BeginVerificationAsync(
            StrongAuthenticationMethods.Totp
        );
        async Task<string> RefusedAsync(string code) =>
            (
                await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                    service.CompleteVerificationAsync(
                        challenge.ChallengeId,
                        code
                    )
                )
            ).Code;
        AuthenticationPolicy disabled = policy with
        {
            Methods = StrongAuthenticationMethods.Recovery,
        };

        fixture.Authority.Policy = disabled;
        Assert.Equal(
            "Authentication.MethodUnavailable",
            await RefusedAsync(wrong)
        );
        fixture.Authority.Policy = policy;
        Assert.Equal("Authentication.InvalidProof", await RefusedAsync(wrong));
        fixture.Authority.Policy = disabled;
        Assert.Equal("Authentication.InvalidProof", await RefusedAsync(wrong));
    }

    [Fact]
    public async Task ARecordedStepUpIsReadForAnIdOf128CharactersUntilItsChallengeExpires()
    {
        await using var fixture = new AuthenticationFixture();
        await fixture.InitializeAsync();
        TotpEnrollment enrollment =
            await fixture.Service.BeginTotpEnrollmentAsync("Device");
        AuthenticationChallenge begun = (
            await fixture.Store.ReadChallengeAsync(
                enrollment.ChallengeId,
                default
            )
        )!;
        AuthenticationChallenge copy = begun with
        {
            Id = new string('c', 128),
            StepUp = new(
                AuthenticationAssurance.Primary,
                fixture.Clock.GetUtcNow(),
                0,
                0
            ),
        };
        await fixture.Store.CreateChallengeAsync(copy, default);
        var tick = TimeSpan.FromTicks(1);
        Task<ChallengeStepUp?> RecordedAsync(string id) =>
            fixture.Service.RecordedStepUpAsync(
                id,
                AuthenticationPurpose.TotpEnrollment,
                StrongAuthenticationMethods.Totp,
                default
            );

        Assert.Equal(copy.StepUp, await RecordedAsync(copy.Id));
        Assert.Null(await RecordedAsync(new string('c', 129)));
        fixture.Clock.Advance(
            copy.ExpiresAt - fixture.Clock.GetUtcNow() - tick
        );
        Assert.Equal(copy.StepUp, await RecordedAsync(copy.Id));
        fixture.Clock.Advance(tick);
        Assert.Null(await RecordedAsync(copy.Id));
    }

    [Fact]
    public async Task AnEnrollmentIdOf128CharactersCarriesTheProofItWasBegunUnder()
    {
        await using var fixture = new AuthenticationFixture();
        await fixture.InitializeAsync();
        TotpEnrollment enrollment =
            await fixture.Service.BeginTotpEnrollmentAsync("Device");
        AuthenticationChallenge begun = (
            await fixture.Store.ReadChallengeAsync(
                enrollment.ChallengeId,
                default
            )
        )!;
        AuthenticationChallenge copy = begun with
        {
            Id = new string('c', 128),
            StepUp = new(
                AuthenticationAssurance.Primary,
                fixture.Clock.GetUtcNow(),
                0,
                0
            ),
        };
        await fixture.Store.CreateChallengeAsync(copy, default);
        fixture.Authority.Actor = fixture.Authority.Actor with
        {
            AuthenticatedAt = fixture.Clock.GetUtcNow().AddHours(-1),
        };

        await fixture.Service.CompleteTotpEnrollmentAsync(
            copy.Id,
            fixture.Code(enrollment.SharedSecret)
        );

        Assert.NotNull(
            (await fixture.Store.ReadAsync(fixture.Subject, default))!.Totp
        );
    }

    // A Recovery session removes a factor once one enrolled at or after its
    // authentication time holds the account, the exact instant included.
    [Fact]
    public async Task ATotpEnrolledAtTheRecoveryAuthenticationTimeLetsTheOldFactorGo()
    {
        await using var fixture = new AuthenticationFixture();
        await fixture.InitializeAsync();
        using ServiceProvider services = new ServiceCollection()
            .AddDataProtection()
            .Services.BuildServiceProvider();
        StrongAuthenticationService service = fixture.CreateService(
            StrongAuthenticationMethods.Totp
                | StrongAuthenticationMethods.Passkey
                | StrongAuthenticationMethods.Recovery,
            PasskeyTests.Verifier(fixture, services)
        );
        using var device = new PasskeyTests.SoftwareAuthenticator();
        AuthenticationOptions registration =
            await service.BeginPasskeyEnrollmentAsync();
        await service.CompletePasskeyEnrollmentAsync(
            registration.ChallengeId,
            device.Register(registration.PublicKeyJson),
            "Old phone"
        );
        fixture.Clock.Advance(TimeSpan.FromDays(1));
        AuthenticationAccount account = (
            await fixture.Store.ReadAsync(fixture.Subject, default)
        )!;
        string lost = Assert.Single(account.Passkeys).Id;
        DateTimeOffset since = fixture.Clock.GetUtcNow();
        fixture.Authority.Actor = fixture.Authority.Actor with
        {
            AuthenticatedAt = since,
            Assurance = AuthenticationAssurance.Recovery,
            SecurityVersion = account.SecurityVersion,
        };
        fixture.Authority.Policy = fixture.Authority.Policy with
        {
            RequiredAssurance = AuthenticationAssurance.Recovery,
            RequireEnrolledFactor = false,
        };
        TotpEnrollment enrollment = await service.BeginTotpEnrollmentAsync(
            "New phone"
        );
        await service.CompleteTotpEnrollmentAsync(
            enrollment.ChallengeId,
            fixture.Code(enrollment.SharedSecret)
        );

        await service.RemoveFactorAsync(lost);

        AuthenticationAccount replaced = (
            await fixture.Store.ReadAsync(fixture.Subject, default)
        )!;
        Assert.Equal(since, replaced.Totp!.CreatedAt);
        Assert.Empty(replaced.Passkeys);
    }

    private static async Task StoreTotpSecretAsync(
        AuthenticationFixture fixture,
        string secret
    )
    {
        AuthenticationAccount account = (
            await fixture.Store.ReadAsync(fixture.Subject, default)
        )!;
        Assert.True(
            await fixture.Store.TryCommitAsync(
                new(
                    account with
                    {
                        Totp = account.Totp! with { Secret = secret },
                    },
                    account.Version,
                    null,
                    fixture.Clock.GetUtcNow(),
                    5,
                    "Test.Imported"
                ),
                default
            )
        );
    }

    public enum CarryChange
    {
        None,
        Binding,
        SecurityVersion,
        SessionVersion,
        Expiry,
        WeakerProof,
        MaximumAge,
    }
}
