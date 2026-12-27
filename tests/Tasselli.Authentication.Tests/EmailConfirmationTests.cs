using System.Collections.Concurrent;
using System.Collections.Immutable;
using System.Data.Common;
using System.Diagnostics;
using System.Diagnostics.Metrics;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.OneTimeIntents;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

public sealed class EmailConfirmationTests
{
    private const string Address = "ada@example.test";

    private static readonly AuthenticationSubject Subject = new(
        "cloud",
        TestUserIds.Of("user-1")
    );

    private static readonly AuthenticationSubject Other = new(
        "cloud",
        TestUserIds.Of("user-2")
    );

    private static readonly ImmutableArray<byte> CodeKey =
    [
        .. Enumerable.Range(101, 32).Select(value => (byte)value),
    ];

    private static readonly ImmutableArray<byte> PartitionKey =
    [
        .. Enumerable.Range(1, 32).Select(value => (byte)value),
    ];

    public static TheoryData<
        EmailConfirmationMode,
        EmailConfirmationReason
    > ModesAndReasons =>
        new()
        {
            {
                EmailConfirmationMode.Code,
                EmailConfirmationReason.CurrentAddress
            },
            { EmailConfirmationMode.Code, EmailConfirmationReason.NewAddress },
            {
                EmailConfirmationMode.Link,
                EmailConfirmationReason.CurrentAddress
            },
            { EmailConfirmationMode.Link, EmailConfirmationReason.NewAddress },
        };

    [Theory]
    [InlineData("123456", "123456")]
    [InlineData("123 456", "123456")]
    [InlineData(" 123-456 ", "123456")]
    [InlineData("12 34 56", "123456")]
    [InlineData("abc123", "ABC123")]
    [InlineData("AbC 1_2.3", "ABC123")]
    [InlineData("ABC\u00A0123", "ABC123")]
    [InlineData("\tABC123", "ABC123")]
    [InlineData("azAZ09", "AZAZ09")]
    public void NormalizationAcceptsSeparatorsAndCase(
        string input,
        string expected
    )
    {
        Assert.True(OneTimeCodes.TryNormalize(input, out string code));
        Assert.Equal(expected, code);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("12345")]
    [InlineData("1234567")]
    [InlineData("12345+")]
    [InlineData("12345\u0661")]
    [InlineData("\uFF11\uFF12\uFF13\uFF14\uFF15\uFF16")]
    [InlineData("12345\u00E9")]
    [InlineData("123/456")]
    [InlineData("1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9")]
    public void NormalizationRejectsEverythingElse(string? input)
    {
        Assert.False(OneTimeCodes.TryNormalize(input, out string code));
        Assert.Equal("", code);
    }

    [Fact]
    public void GenerationCoversBothAlphabetsAndDisplaysThreePlusThree()
    {
        var numeric = new HashSet<char>();
        var alphanumeric = new HashSet<char>();
        for (int i = 0; i < 2000; i++)
        {
            string digits = OneTimeCodes.Generate(OneTimeCodeFormat.Numeric);
            Assert.Matches("^[0-9]{6}\\z", digits);
            numeric.UnionWith(digits);
            string mixed = OneTimeCodes.Generate(
                OneTimeCodeFormat.Alphanumeric
            );
            Assert.Matches("^[A-Z0-9]{6}\\z", mixed);
            alphanumeric.UnionWith(mixed);
        }
        Assert.Equal(10, numeric.Count);
        Assert.Equal(36, alphanumeric.Count);
        Assert.Equal("012 345", OneTimeCodes.Display("012345"));
        Assert.Equal("ABC 123", OneTimeCodes.Display("abc-123"));
        Assert.Throws<ArgumentException>(() => OneTimeCodes.Display("12345"));
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            OneTimeCodes.Generate((OneTimeCodeFormat)7)
        );
    }

    [Theory]
    [InlineData(OneTimeCodeFormat.Numeric)]
    [InlineData(OneTimeCodeFormat.Alphanumeric)]
    public async Task ACodeConfirmsOnceWithItsChallengeTypedWithOrWithoutTheSeparator(
        OneTimeCodeFormat format
    )
    {
        await using var f = new ConfirmationFixture(options =>
            options.CodeFormat = format
        );
        await f.InitializeAsync();

        EmailConfirmationChallenge challenge = await f.Service.RequestAsync(
            Subject,
            " " + Address + " "
        );

        EmailConfirmationMessage mail = Assert.Single(f.Mailer.Sent);
        Assert.Equal(EmailConfirmationMode.Code, challenge.Mode);
        Assert.Equal(66, challenge.ChallengeId!.Length);
        Assert.Equal(EmailConfirmationMode.Code, mail.Mode);
        Assert.Null(mail.Token);
        Assert.Equal(Address, mail.Address);
        Assert.Equal(challenge.ExpiresAt, mail.ExpiresAt);
        Assert.Equal(
            f.Clock.GetUtcNow() + TimeSpan.FromMinutes(10),
            challenge.ExpiresAt
        );
        Assert.Matches(
            format == OneTimeCodeFormat.Numeric
                ? "^[0-9]{3} [0-9]{3}\\z"
                : "^[A-Z0-9]{3} [A-Z0-9]{3}\\z",
            mail.DisplayCode
        );
        Assert.Equal(mail.Code, mail.DisplayCode!.Replace(" ", ""));

        string typed =
            format == OneTimeCodeFormat.Numeric
                ? mail.DisplayCode
                : mail.Code![..3] + "-" + mail.Code[3..];
        EmailConfirmationResult confirmed = await f.Service.ConfirmCodeAsync(
            Subject,
            challenge.ChallengeId,
            typed
        );
        EmailConfirmationResult replay = await f.Service.ConfirmCodeAsync(
            Subject,
            challenge.ChallengeId,
            mail.Code!
        );

        Assert.Equal(EmailConfirmationStatus.Confirmed, confirmed.Status);
        Assert.Equal(Subject, confirmed.Subject);
        Assert.Equal(Address, confirmed.Address);
        Assert.Equal(EmailConfirmationStatus.AlreadyUsed, replay.Status);
        Assert.Null(replay.Subject);
        Assert.Equal(
            [EmailConfirmationService.ConfirmedEvent],
            f.Audit.Events.Select(value => value.Code)
        );
        await using PrimitivesContext db = f.Database.CreateDbContext();
        OneTimeIntentRecord row = await db.Set<OneTimeIntentRecord>()
            .SingleAsync(value =>
                value.Purpose == EmailConfirmationService.CodePurpose
            );
        Assert.Null(row.Login);
        Assert.DoesNotContain(mail.Code!, row.TokenHash);
        // The replacement slot: consumed, finished, without the address, and
        // pointing to the challenge with a hash no secret produces.
        OneTimeIntentRecord slot = await db.Set<OneTimeIntentRecord>()
            .SingleAsync(value =>
                value.Purpose == EmailConfirmationService.Purpose
            );
        Assert.NotNull(slot.ConsumedUtcTicks);
        Assert.NotNull(slot.FinishedUtcTicks);
        Assert.Null(slot.Login);
        Assert.Equal(
            row.Id.ToString("N") + new string('-', 32),
            slot.TokenHash
        );
    }

    [Fact]
    public async Task AWrongCodeSpendsAnAttemptAndTheCallAfterTheLastBurnsTheChallenge()
    {
        await using var f = new ConfirmationFixture();
        await f.InitializeAsync();
        EmailConfirmationChallenge challenge = await f.Service.RequestAsync(
            Subject,
            Address
        );
        string code = Assert.Single(f.Mailer.Sent).Code!;
        string wrong = code == "000000" ? "000001" : "000000";

        var statuses = new List<EmailConfirmationStatus>();
        for (int i = 0; i < 5; i++)
        {
            statuses.Add(
                (
                    await f.Service.ConfirmCodeAsync(
                        Subject,
                        challenge.ChallengeId!,
                        wrong
                    )
                ).Status
            );
        }
        EmailConfirmationResult exhausted = await f.Service.ConfirmCodeAsync(
            Subject,
            challenge.ChallengeId!,
            code
        );
        EmailConfirmationResult after = await f.Service.ConfirmCodeAsync(
            Subject,
            challenge.ChallengeId!,
            code
        );

        Assert.All(statuses, status =>
            Assert.Equal(EmailConfirmationStatus.WrongCode, status)
        );
        Assert.Equal(EmailConfirmationStatus.Exhausted, exhausted.Status);
        Assert.Equal(EmailConfirmationStatus.Invalid, after.Status);
        Assert.Equal(
            [EmailConfirmationService.ExhaustedEvent],
            f.Audit.Events.Select(value => value.Code)
        );
        await using PrimitivesContext db = f.Database.CreateDbContext();
        Assert.False(
            await db.Set<OneTimeIntentRecord>()
                .AnyAsync(value =>
                    value.Purpose == EmailConfirmationService.CodePurpose
                )
        );
    }

    [Fact]
    public async Task MalformedInputDoesNotSpendAnAttempt()
    {
        await using var f = new ConfirmationFixture(options =>
            options.MaxAttempts = 1
        );
        await f.InitializeAsync();
        EmailConfirmationChallenge challenge = await f.Service.RequestAsync(
            Subject,
            Address
        );
        string code = Assert.Single(f.Mailer.Sent).Code!;

        foreach (string input in new[] { "", "12345", "12345\u0661", "1/2" })
        {
            Assert.Equal(
                EmailConfirmationStatus.Invalid,
                (
                    await f.Service.ConfirmCodeAsync(
                        Subject,
                        challenge.ChallengeId!,
                        input
                    )
                ).Status
            );
        }

        Assert.Equal(
            EmailConfirmationStatus.Confirmed,
            (
                await f.Service.ConfirmCodeAsync(
                    Subject,
                    challenge.ChallengeId!,
                    code
                )
            ).Status
        );
    }

    [Fact]
    public async Task AnExpiredCodeIsRejectedWithoutSpendingAnAttempt()
    {
        await using var f = new ConfirmationFixture();
        await f.InitializeAsync();
        EmailConfirmationChallenge challenge = await f.Service.RequestAsync(
            Subject,
            Address
        );
        string code = Assert.Single(f.Mailer.Sent).Code!;
        f.Clock.Now += TimeSpan.FromMinutes(10);

        EmailConfirmationResult result = await f.Service.ConfirmCodeAsync(
            Subject,
            challenge.ChallengeId!,
            code
        );

        Assert.Equal(EmailConfirmationStatus.Expired, result.Status);
        await using PrimitivesContext db = f.Database.CreateDbContext();
        Assert.False(
            await db.Set<ActionLimitRecord>()
                .AnyAsync(row => row.Name == "email-confirmation.attempt")
        );
    }

    [Fact]
    public async Task AResendInvalidatesThePreviousCodeAndChallenge()
    {
        await using var f = new ConfirmationFixture();
        await f.InitializeAsync();
        EmailConfirmationChallenge first = await f.Service.RequestAsync(
            Subject,
            Address
        );
        EmailConfirmationChallenge second = await f.Service.RequestAsync(
            Subject,
            Address
        );
        string firstCode = f.Mailer.Sent[0].Code!;
        string secondCode = f.Mailer.Sent[1].Code!;

        Assert.NotEqual(first.ChallengeId, second.ChallengeId);
        Assert.Equal(
            EmailConfirmationStatus.Invalid,
            (
                await f.Service.ConfirmCodeAsync(
                    Subject,
                    first.ChallengeId!,
                    firstCode
                )
            ).Status
        );
        if (firstCode != secondCode)
        {
            Assert.Equal(
                EmailConfirmationStatus.WrongCode,
                (
                    await f.Service.ConfirmCodeAsync(
                        Subject,
                        second.ChallengeId!,
                        firstCode
                    )
                ).Status
            );
        }
        Assert.Equal(
            EmailConfirmationStatus.Confirmed,
            (
                await f.Service.ConfirmCodeAsync(
                    Subject,
                    second.ChallengeId!,
                    secondCode
                )
            ).Status
        );
    }

    [Fact]
    public async Task TheChallengeIsBoundToItsSubjectAuthorityAndPurpose()
    {
        await using var f = new ConfirmationFixture();
        await f.InitializeAsync();
        EmailConfirmationChallenge challenge = await f.Service.RequestAsync(
            Subject,
            Address
        );
        string code = Assert.Single(f.Mailer.Sent).Code!;
        string forged =
            challenge.ChallengeId![..23]
            + new string(challenge.ChallengeId[23] == 'A' ? 'B' : 'A', 1)
            + challenge.ChallengeId[24..];

        foreach (
            (AuthenticationSubject subject, string id) in new[]
            {
                (Other, challenge.ChallengeId),
                (
                    new AuthenticationSubject("tenant-b", Subject.UserId),
                    challenge.ChallengeId
                ),
                (Subject, forged),
                (Subject, "not-a-challenge"),
                (
                    Subject,
                    System.Buffers.Text.Base64Url.EncodeToString(
                        Guid.NewGuid().ToByteArray()
                    ) + challenge.ChallengeId[22..]
                ),
            }
        )
        {
            Assert.Equal(
                EmailConfirmationStatus.Invalid,
                (await f.Service.ConfirmCodeAsync(subject, id, code)).Status
            );
        }

        // The code alone is no bearer: the intent service and the link path
        // refuse the challenge id.
        var intents = new OneTimeIntentService(f.Store, f.Clock);
        Assert.Equal(
            OneTimeIntentStatus.Invalid,
            (
                await intents.ConsumeAsync(
                    challenge.ChallengeId,
                    EmailConfirmationService.CodePurpose,
                    0
                )
            ).Status
        );
        Assert.Equal(
            EmailConfirmationStatus.Invalid,
            (await f.Service.ConfirmLinkAsync(challenge.ChallengeId)).Status
        );
        // None of the refusals spent an attempt: the challenge still confirms.
        Assert.Equal(
            EmailConfirmationStatus.Confirmed,
            (
                await f.Service.ConfirmCodeAsync(
                    Subject,
                    challenge.ChallengeId,
                    code
                )
            ).Status
        );
    }

    [Fact]
    public async Task StrayBitsInAChallengeOrTokenAnswerInvalidWithoutThrowing()
    {
        await using var f = new ConfirmationFixture();
        await f.InitializeAsync();
        EmailConfirmationChallenge challenge = await f.Service.RequestAsync(
            Subject,
            Address
        );
        string id = challenge.ChallengeId!;
        string code = f.Mailer.Sent[0].Code!;

        foreach (
            string stray in new[]
            {
                id[..21] + (id[21] == 'B' ? "C" : "B") + id[22..],
                id[..65] + (id[65] == 'B' ? "C" : "B"),
                "PHdxqbW8GpBPU_rpSnts8F.KYzKyT04jtsA_z2EghR_sYbrrePWhKWsZJ8F-foCHNF",
            }
        )
        {
            Assert.Equal(
                EmailConfirmationStatus.Invalid,
                (await f.Service.ConfirmCodeAsync(Subject, stray, code)).Status
            );
            Assert.Equal(
                EmailConfirmationStatus.Invalid,
                (await f.Service.ConfirmLinkAsync(stray, Subject)).Status
            );
        }
        Assert.Equal(
            EmailConfirmationStatus.Confirmed,
            (await f.Service.ConfirmCodeAsync(Subject, id, code)).Status
        );
    }

    [Fact]
    public async Task LinkModeConfirmsOnceAndItsTokenIsNoCodeChallenge()
    {
        await using var f = new ConfirmationFixture(options =>
            options.Mode = EmailConfirmationMode.Link
        );
        await f.InitializeAsync();

        EmailConfirmationChallenge challenge = await f.Service.RequestAsync(
            Subject,
            Address
        );

        EmailConfirmationMessage mail = Assert.Single(f.Mailer.Sent);
        Assert.Equal(EmailConfirmationMode.Link, challenge.Mode);
        Assert.Null(challenge.ChallengeId);
        Assert.Null(mail.Code);
        Assert.Null(mail.DisplayCode);
        Assert.True(OneTimeIntentService.IsWellFormed(mail.Token));
        Assert.Equal(
            f.Clock.GetUtcNow() + TimeSpan.FromDays(1),
            mail.ExpiresAt
        );
        Assert.Equal(
            EmailConfirmationStatus.Invalid,
            (
                await f.Service.ConfirmCodeAsync(Subject, mail.Token!, "123456")
            ).Status
        );
        EmailConfirmationResult confirmed = await f.Service.ConfirmLinkAsync(
            mail.Token!
        );
        Assert.Equal(EmailConfirmationStatus.Confirmed, confirmed.Status);
        Assert.Equal(Subject, confirmed.Subject);
        Assert.Equal(Address, confirmed.Address);
        Assert.Equal(
            EmailConfirmationStatus.AlreadyUsed,
            (await f.Service.ConfirmLinkAsync(mail.Token!)).Status
        );
    }

    // The token names the account, so a link opened without a subject is held
    // to that account's version too.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ACredentialChangeInvalidatesTheOutstandingLink(
        bool withSubject
    )
    {
        await using var f = new ConfirmationFixture(options =>
            options.Mode = EmailConfirmationMode.Link
        );
        await f.InitializeAsync();
        f.Audit.Versions[Subject] = 3;
        f.Audit.Versions[Other] = 8;
        await f.Service.RequestAsync(Subject, Address);
        await f.Service.RequestAsync(Other, Address);
        f.Audit.Versions[Subject] = 4;

        for (int i = 0; i < 2; i++)
        {
            EmailConfirmationResult refused = await ConfirmAsync(0, Subject);
            Assert.Equal(EmailConfirmationStatus.Invalid, refused.Status);
            Assert.Null(refused.Address);
        }
        Assert.Empty(f.Audit.Events);
        Assert.Equal(
            EmailConfirmationStatus.Confirmed,
            (await ConfirmAsync(1, Other)).Status
        );

        await f.Service.RequestAsync(Subject, Address);
        Assert.Equal(
            EmailConfirmationStatus.Confirmed,
            (await ConfirmAsync(2, Subject)).Status
        );

        Task<EmailConfirmationResult> ConfirmAsync(
            int sent,
            AuthenticationSubject subject
        ) =>
            withSubject
                ? f.Service.ConfirmLinkAsync(
                    f.Mailer.Sent[sent].Token!,
                    subject
                )
                : f.Service.ConfirmLinkAsync(f.Mailer.Sent[sent].Token!);
    }

    [Fact]
    public async Task ACredentialChangeInvalidatesTheOutstandingCode()
    {
        await using var f = new ConfirmationFixture();
        await f.InitializeAsync();
        f.Audit.Versions[Subject] = 3;
        EmailConfirmationChallenge before = await f.Service.RequestAsync(
            Subject,
            Address
        );
        f.Audit.Versions[Subject] = 4;

        Assert.Equal(
            EmailConfirmationStatus.Invalid,
            (await ConfirmAsync(before, 0)).Status
        );
        Assert.Empty(f.Audit.Events);
        EmailConfirmationChallenge after = await f.Service.RequestAsync(
            Subject,
            Address
        );
        Assert.Equal(
            EmailConfirmationStatus.Confirmed,
            (await ConfirmAsync(after, 1)).Status
        );

        Task<EmailConfirmationResult> ConfirmAsync(
            EmailConfirmationChallenge challenge,
            int sent
        ) =>
            f.Service.ConfirmCodeAsync(
                Subject,
                challenge.ChallengeId!,
                f.Mailer.Sent[sent].Code!
            );
    }

    // An intent that carries version 0 redeems only for an account at 0, and
    // without an account store every confirmation carries it.
    [Fact]
    public async Task ALinkAtVersionZeroRedeemsOnlyForAnAccountThatNeverChanged()
    {
        await using var f = new ConfirmationFixture(options =>
            options.Mode = EmailConfirmationMode.Link
        );
        await f.InitializeAsync();
        var bare = new EmailConfirmationService(
            f.Store,
            f.Limiter,
            f.Mailer,
            Microsoft.Extensions.Options.Options.Create(f.Options),
            f.Time
        );
        await bare.RequestAsync(Subject, Address);
        await bare.RequestAsync(Other, Address);
        f.Audit.Versions[Other] = 1;

        Assert.Equal(
            EmailConfirmationStatus.Confirmed,
            (await f.Service.ConfirmLinkAsync(f.Mailer.Sent[0].Token!)).Status
        );
        Assert.Equal(
            EmailConfirmationStatus.Invalid,
            (await f.Service.ConfirmLinkAsync(f.Mailer.Sent[1].Token!)).Status
        );
        Assert.Equal(
            EmailConfirmationStatus.Confirmed,
            (await bare.ConfirmLinkAsync(f.Mailer.Sent[1].Token!)).Status
        );
    }

    [Theory]
    [InlineData(EmailConfirmationMode.Link)]
    [InlineData(EmailConfirmationMode.Code)]
    public async Task APasswordResetInvalidatesTheOutstandingConfirmation(
        EmailConfirmationMode mode
    )
    {
        var mailer = new CapturingMailer();
        await using var r = new ResetFixture(more: services =>
        {
            services.AddSingleton<IEmailConfirmationMailer>(mailer);
            services.AddTasselliEmailConfirmation(options =>
            {
                options.Mode = mode;
                options.CodeKey = CodeKey;
                options.MinimumDuration = TimeSpan.Zero;
            });
        });
        await r.InitializeAsync();
        await r.F.SeedAsync();
        EmailConfirmationService confirmations =
            r.F.Services.GetRequiredService<EmailConfirmationService>();
        EmailConfirmationChallenge before = await confirmations.RequestAsync(
            r.F.Subject,
            Address
        );
        await r.Reset.RequestAsync(
            "alice@example.com",
            PasswordFixture.Network
        );
        Assert.Equal(
            PasswordResetStatus.Completed,
            await r.Reset.CompleteAsync(
                Assert.Single(r.Mailer.Links).Token,
                "a brand new passphrase"
            )
        );

        Assert.Equal(
            EmailConfirmationStatus.Invalid,
            (await ConfirmAsync(before, mailer.Sent[0])).Status
        );
        EmailConfirmationChallenge after = await confirmations.RequestAsync(
            r.F.Subject,
            Address
        );
        Assert.Equal(
            EmailConfirmationStatus.Confirmed,
            (await ConfirmAsync(after, mailer.Sent[1])).Status
        );

        Task<EmailConfirmationResult> ConfirmAsync(
            EmailConfirmationChallenge challenge,
            EmailConfirmationMessage mail
        ) =>
            mode == EmailConfirmationMode.Link
                ? confirmations.ConfirmLinkAsync(mail.Token!)
                : confirmations.ConfirmCodeAsync(
                    r.F.Subject,
                    challenge.ChallengeId!,
                    mail.Code!
                );
    }

    [Fact]
    public async Task ALinkBoundToTheReadingSubjectRefusesAnotherAccount()
    {
        await using var f = new ConfirmationFixture(options =>
            options.Mode = EmailConfirmationMode.Link
        );
        await f.InitializeAsync();
        // Another account asked to confirm the reader's address.
        await f.Service.RequestAsync(Other, Address);
        string token = f.Mailer.Sent[0].Token!;

        Assert.Equal(
            EmailConfirmationStatus.Invalid,
            (await f.Service.ConfirmLinkAsync(token, Subject)).Status
        );
        EmailConfirmationResult own = await f.Service.ConfirmLinkAsync(
            token,
            Other
        );
        Assert.Equal(EmailConfirmationStatus.Confirmed, own.Status);
        Assert.Equal(Other, own.Subject);
    }

    [Fact]
    public async Task ALinkOfAnotherSubjectAnswersInvalidWhateverItsState()
    {
        await using var f = new ConfirmationFixture(options =>
            options.Mode = EmailConfirmationMode.Link
        );
        await f.InitializeAsync();
        var invalid = new EmailConfirmationResult(
            EmailConfirmationStatus.Invalid
        );
        await f.Service.RequestAsync(Other, Address);
        string used = f.Mailer.Sent[0].Token!;

        Assert.Equal(invalid, await f.Service.ConfirmLinkAsync(used, Subject));
        Assert.Equal(
            EmailConfirmationStatus.Confirmed,
            (await f.Service.ConfirmLinkAsync(used, Other)).Status
        );
        Assert.Equal(invalid, await f.Service.ConfirmLinkAsync(used, Subject));
        Assert.Equal(
            EmailConfirmationStatus.AlreadyUsed,
            (await f.Service.ConfirmLinkAsync(used, Other)).Status
        );
        Assert.Equal(
            EmailConfirmationStatus.AlreadyUsed,
            (await f.Service.ConfirmLinkAsync(used)).Status
        );

        await f.Service.RequestAsync(Other, Address);
        string expired = f.Mailer.Sent[1].Token!;
        f.Clock.Now += TimeSpan.FromDays(1);
        Assert.Equal(
            invalid,
            await f.Service.ConfirmLinkAsync(expired, Subject)
        );
        Assert.Equal(
            EmailConfirmationStatus.Expired,
            (await f.Service.ConfirmLinkAsync(expired, Other)).Status
        );
        Assert.Equal(
            EmailConfirmationStatus.Expired,
            (await f.Service.ConfirmLinkAsync(expired)).Status
        );
    }

    [Fact]
    public async Task LinkModeRejectsExpiredAndRevokedLinks()
    {
        await using var f = new ConfirmationFixture(options =>
            options.Mode = EmailConfirmationMode.Link
        );
        await f.InitializeAsync();
        await f.Service.RequestAsync(Subject, Address);
        string expired = f.Mailer.Sent[0].Token!;
        f.Clock.Now += TimeSpan.FromDays(1);
        Assert.Equal(
            EmailConfirmationStatus.Expired,
            (await f.Service.ConfirmLinkAsync(expired)).Status
        );

        await f.Service.RequestAsync(Subject, Address);
        Assert.Equal(1, await f.Service.RevokeAsync(Subject));
        Assert.Equal(
            EmailConfirmationStatus.Invalid,
            (await f.Service.ConfirmLinkAsync(f.Mailer.Sent[1].Token!)).Status
        );
    }

    [Fact]
    public async Task ConfirmationPurposesStayOutOfTheExistingLinkFamilies()
    {
        await using var f = new ConfirmationFixture();
        await f.InitializeAsync();
        EmailConfirmationChallenge challenge = await f.Service.RequestAsync(
            Subject,
            Address
        );
        var intents = new OneTimeIntentService(f.Store, f.Clock);

        Assert.Equal(
            0,
            await intents.RevokeForSubjectAsync(
                Subject,
                EmailLinkLoginService.Purpose
            )
        );
        Assert.Equal(
            0,
            await intents.RevokeForSubjectAsync(
                Subject,
                PasswordResetService.Purpose
            )
        );
        Assert.Equal(
            EmailConfirmationStatus.Confirmed,
            (
                await f.Service.ConfirmCodeAsync(
                    Subject,
                    challenge.ChallengeId!,
                    f.Mailer.Sent[0].Code!
                )
            ).Status
        );
    }

    // Fills one key of one reason, over any address or any account.
    [Theory]
    [InlineData(EmailConfirmationReason.CurrentAddress, true)]
    [InlineData(EmailConfirmationReason.CurrentAddress, false)]
    [InlineData(EmailConfirmationReason.NewAddress, true)]
    [InlineData(EmailConfirmationReason.NewAddress, false)]
    public async Task AFullKeyOfOneReasonLeavesTheOtherFree(
        EmailConfirmationReason full,
        bool account
    )
    {
        ImmutableArray<AttemptLimit> one = [new(TimeSpan.FromHours(1), 1)];
        await using var f = new ConfirmationFixture(options =>
        {
            options.AccountLimits = account ? one : [];
            options.NewAddressAccountLimits = account ? one : [];
            options.AddressLimits = account ? [] : one;
            options.NewAddressLimits = account ? [] : one;
        });
        await f.InitializeAsync();
        AuthenticationSubject second = account ? Subject : Other;
        string address = account ? "grace@example.test" : Address;

        await f.Service.RequestAsync(Subject, Address, full);
        await f.Service.RequestAsync(second, address, full);
        Assert.Single(f.Mailer.Sent);
        await f.Service.RequestAsync(second, address, OtherThan(full));

        Assert.Equal(
            [full, OtherThan(full)],
            f.Mailer.Sent.Select(mail => mail.Reason)
        );
    }

    [Fact]
    public async Task ANewAddressHasItsOwnDefaultLimits()
    {
        await using var f = new ConfirmationFixture();
        await f.InitializeAsync();

        // Three mails an hour to one address, five an hour from one account.
        for (int i = 0; i < 4; i++)
        {
            await f.Service.RequestAsync(
                Subject,
                Address,
                EmailConfirmationReason.NewAddress
            );
        }
        Assert.Equal(3, f.Mailer.Sent.Count);
        for (int i = 0; i < 4; i++)
        {
            await f.Service.RequestAsync(
                Subject,
                $"user{i}@example.test",
                EmailConfirmationReason.NewAddress
            );
        }
        Assert.Equal(5, f.Mailer.Sent.Count);
    }

    [Theory]
    [MemberData(nameof(ModesAndReasons))]
    public async Task AConfirmationRedeemsOnlyForItsReason(
        EmailConfirmationMode mode,
        EmailConfirmationReason reason
    )
    {
        await using var f = new ConfirmationFixture(options =>
        {
            options.Mode = mode;
            options.MaxAttempts = 1;
        });
        await f.InitializeAsync();
        EmailConfirmationChallenge challenge = await f.Service.RequestAsync(
            Subject,
            Address,
            reason
        );
        EmailConfirmationMessage mail = Assert.Single(f.Mailer.Sent);
        Assert.Equal(reason, mail.Reason);

        // Twice: with one attempt per challenge, a refusal that spent it
        // would answer Exhausted or burn the challenge.
        for (int i = 0; i < 2; i++)
        {
            EmailConfirmationResult refused = await RedeemAsync(
                f.Service,
                challenge,
                mail,
                OtherThan(reason)
            );
            Assert.Equal(EmailConfirmationStatus.Invalid, refused.Status);
            Assert.Null(refused.Reason);
        }
        Assert.Empty(f.Audit.Events);
        EmailConfirmationResult confirmed = await RedeemAsync(
            f.Service,
            challenge,
            mail,
            reason
        );

        Assert.Equal(EmailConfirmationStatus.Confirmed, confirmed.Status);
        Assert.Equal(Address, confirmed.Address);
        Assert.Equal(reason, confirmed.Reason);
        Assert.Equal(
            [
                reason == EmailConfirmationReason.NewAddress
                    ? "Authentication.EmailChangeConfirmed"
                    : "Authentication.EmailConfirmed",
            ],
            f.Audit.Events.Select(value => value.Code)
        );
    }

    // The calls without a reason, on a confirmation of a new address.
    [Theory]
    [InlineData(EmailConfirmationMode.Code)]
    [InlineData(EmailConfirmationMode.Link)]
    public async Task ACallWithoutAReasonRefusesANewAddress(
        EmailConfirmationMode mode
    )
    {
        await using var f = new ConfirmationFixture(options =>
            options.Mode = mode
        );
        await f.InitializeAsync();
        EmailConfirmationChallenge challenge = await f.Service.RequestAsync(
            Subject,
            Address,
            EmailConfirmationReason.NewAddress
        );
        EmailConfirmationMessage mail = Assert.Single(f.Mailer.Sent);

        EmailConfirmationResult[] refused =
            mode == EmailConfirmationMode.Code
                ?
                [
                    await f.Service.ConfirmCodeAsync(
                        Subject,
                        challenge.ChallengeId!,
                        mail.Code!
                    ),
                ]
                :
                [
                    await f.Service.ConfirmLinkAsync(mail.Token!),
                    await f.Service.ConfirmLinkAsync(mail.Token!, Subject),
                ];

        Assert.All(refused, result =>
            Assert.Equal(EmailConfirmationStatus.Invalid, result.Status)
        );
        Assert.Equal(
            EmailConfirmationStatus.Confirmed,
            (
                await RedeemAsync(
                    f.Service,
                    challenge,
                    mail,
                    EmailConfirmationReason.NewAddress
                )
            ).Status
        );
    }

    [Theory]
    [MemberData(nameof(ModesAndReasons))]
    public async Task ARequestRevokesOnlyTheConfirmationOfItsReason(
        EmailConfirmationMode mode,
        EmailConfirmationReason reason
    )
    {
        await using var f = new ConfirmationFixture(options =>
            options.Mode = mode
        );
        await f.InitializeAsync();
        EmailConfirmationChallenge kept = await f.Service.RequestAsync(
            Subject,
            Address,
            OtherThan(reason)
        );
        EmailConfirmationChallenge replaced = await f.Service.RequestAsync(
            Subject,
            "new@example.test",
            reason
        );
        await f.Service.RequestAsync(Subject, "new@example.test", reason);

        Assert.Equal(
            EmailConfirmationStatus.Invalid,
            (
                await RedeemAsync(f.Service, replaced, f.Mailer.Sent[1], reason)
            ).Status
        );
        Assert.Equal(
            EmailConfirmationStatus.Confirmed,
            (
                await RedeemAsync(
                    f.Service,
                    kept,
                    f.Mailer.Sent[0],
                    OtherThan(reason)
                )
            ).Status
        );
    }

    // A confirmed new address ends the confirmation of the address the person
    // leaves; a confirmed current address leaves an open change alone.
    [Theory]
    [MemberData(nameof(ModesAndReasons))]
    public async Task AConfirmedNewAddressRevokesTheCurrentOne(
        EmailConfirmationMode mode,
        EmailConfirmationReason confirmed
    )
    {
        await using var f = new ConfirmationFixture(options =>
            options.Mode = mode
        );
        await f.InitializeAsync();
        EmailConfirmationChallenge other = await f.Service.RequestAsync(
            Subject,
            Address,
            OtherThan(confirmed)
        );
        EmailConfirmationChallenge first = await f.Service.RequestAsync(
            Subject,
            "new@example.test",
            confirmed
        );

        Assert.Equal(
            EmailConfirmationStatus.Confirmed,
            (
                await RedeemAsync(f.Service, first, f.Mailer.Sent[1], confirmed)
            ).Status
        );

        Assert.Equal(
            confirmed == EmailConfirmationReason.NewAddress
                ? EmailConfirmationStatus.Invalid
                : EmailConfirmationStatus.Confirmed,
            (
                await RedeemAsync(
                    f.Service,
                    other,
                    f.Mailer.Sent[0],
                    OtherThan(confirmed)
                )
            ).Status
        );
    }

    [Theory]
    [MemberData(nameof(ModesAndReasons))]
    public async Task AConfirmedNewAddressRevokesTheLinksMailedToTheOldOne(
        EmailConfirmationMode mode,
        EmailConfirmationReason confirmed
    )
    {
        await using var f = new ConfirmationFixture(options =>
            options.Mode = mode
        );
        await f.InitializeAsync();
        var intents = new OneTimeIntentService(f.Store, f.Time);
        async Task<Guid> IssueAsync(
            string purpose,
            AuthenticationSubject subject
        ) =>
            (
                await intents.IssueAsync(
                    purpose,
                    subject,
                    0,
                    TimeSpan.FromMinutes(15)
                )
            ).Id;
        Guid[] mailed =
        [
            await IssueAsync(EmailLinkLoginService.Purpose, Subject),
            await IssueAsync(EmailLinkLoginService.Purpose + ".ab", Subject),
            await IssueAsync(PasswordResetService.Purpose, Subject),
            await IssueAsync(
                PasswordResetService.Purpose + ".staff.ab",
                Subject
            ),
        ];
        Guid[] kept =
        [
            await IssueAsync("product.invitation", Subject),
            await IssueAsync(
                EmailLinkLoginService.Purpose,
                new("cloud", TestUserIds.Of("somebody-else"))
            ),
        ];
        EmailConfirmationChallenge challenge = await f.Service.RequestAsync(
            Subject,
            "new@example.test",
            confirmed
        );

        Assert.Equal(
            EmailConfirmationStatus.Confirmed,
            (
                await RedeemAsync(
                    f.Service,
                    challenge,
                    Assert.Single(f.Mailer.Sent),
                    confirmed
                )
            ).Status
        );

        foreach (Guid id in mailed)
        {
            Assert.Equal(
                confirmed == EmailConfirmationReason.NewAddress,
                await f.Store.FindAsync(id, default) is null
            );
        }
        foreach (Guid id in kept)
        {
            Assert.NotNull(await f.Store.FindAsync(id, default));
        }
        // The confirmation that revoked them is still known as spent.
        Assert.Equal(
            EmailConfirmationStatus.AlreadyUsed,
            (
                await RedeemAsync(
                    f.Service,
                    challenge,
                    f.Mailer.Sent[0],
                    confirmed
                )
            ).Status
        );
    }

    [Theory]
    [InlineData(EmailConfirmationMode.Code, typeof(NotSupportedException))]
    [InlineData(EmailConfirmationMode.Code, typeof(TimeoutException))]
    [InlineData(EmailConfirmationMode.Link, typeof(NotSupportedException))]
    [InlineData(EmailConfirmationMode.Link, typeof(OperationCanceledException))]
    public async Task ANewAddressStaysConfirmedWhenTheRevocationFails(
        EmailConfirmationMode mode,
        Type failure
    )
    {
        long failures = 0;
        using var listener = new MeterListener();
        listener.InstrumentPublished = (instrument, meter) =>
        {
            if (
                instrument.Name
                == "tasselli.email_confirmation.revocation_failures"
            )
            {
                meter.EnableMeasurementEvents(instrument);
            }
        };
        listener.SetMeasurementEventCallback<long>(
            (_, value, _, _) => Interlocked.Add(ref failures, value)
        );
        listener.Start();
        await using var f = new ConfirmationFixture(options =>
            options.Mode = mode
        );
        await f.InitializeAsync();
        var service = new EmailConfirmationService(
            new RefusedConsumption(f.Store)
            {
                Revocation = (Exception)Activator.CreateInstance(failure)!,
            },
            f.Limiter,
            f.Mailer,
            Options.Create(f.Options),
            f.Time,
            f.Audit
        );
        EmailConfirmationChallenge challenge = await service.RequestAsync(
            Subject,
            Address,
            EmailConfirmationReason.NewAddress
        );

        EmailConfirmationResult result = await RedeemAsync(
            service,
            challenge,
            Assert.Single(f.Mailer.Sent),
            EmailConfirmationReason.NewAddress
        );

        Assert.Equal(EmailConfirmationStatus.Confirmed, result.Status);
        Assert.Equal(Address, result.Address);
        // One for each kind of link: a failure does not skip the others.
        Assert.Equal(3, Interlocked.Read(ref failures));
        Assert.Equal(
            [EmailConfirmationService.NewAddressConfirmedEvent],
            f.Audit.Events.Select(value => value.Code)
        );
    }

    [Fact]
    public async Task TheSpentAttemptsOfANewAddressWriteTheirOwnEvent()
    {
        await using var f = new ConfirmationFixture(options =>
            options.MaxAttempts = 1
        );
        await f.InitializeAsync();
        EmailConfirmationChallenge challenge = await f.Service.RequestAsync(
            Subject,
            Address,
            EmailConfirmationReason.NewAddress
        );
        string code = Assert.Single(f.Mailer.Sent).Code!;

        var statuses = new List<EmailConfirmationStatus>();
        foreach (
            string typed in new[]
            {
                code == "000000" ? "000001" : "000000",
                code,
            }
        )
        {
            statuses.Add(
                (
                    await f.Service.ConfirmCodeAsync(
                        Subject,
                        challenge.ChallengeId!,
                        typed,
                        EmailConfirmationReason.NewAddress
                    )
                ).Status
            );
        }

        Assert.Equal(
            [
                EmailConfirmationStatus.WrongCode,
                EmailConfirmationStatus.Exhausted,
            ],
            statuses
        );
        Assert.Equal(
            ["Authentication.EmailChangeConfirmationExhausted"],
            f.Audit.Events.Select(value => value.Code)
        );
    }

    [Theory]
    [InlineData(EmailConfirmationReason.CurrentAddress)]
    [InlineData(EmailConfirmationReason.NewAddress)]
    public async Task RevokeAsyncEndsOneReasonOrBoth(
        EmailConfirmationReason reason
    )
    {
        await using var f = new ConfirmationFixture();
        await f.InitializeAsync();
        await f.Service.RequestAsync(Subject, Address);
        await f.Service.RequestAsync(
            Subject,
            Address,
            EmailConfirmationReason.NewAddress
        );

        Assert.Equal(1, await f.Service.RevokeAsync(Subject, reason));
        Assert.Equal(0, await f.Service.RevokeAsync(Subject, reason));
        await f.Service.RequestAsync(Subject, Address, reason);
        Assert.Equal(2, await f.Service.RevokeAsync(Subject));
    }

    // A literal default in the last place is the cancellation token of the
    // calls without a reason: this compiles, and RevokeAsync ends both.
    [Fact]
    public async Task ALiteralDefaultStaysTheCancellationToken()
    {
        await using var f = new ConfirmationFixture();
        await f.InitializeAsync();
        await f.Service.RequestAsync(
            Subject,
            Address,
            EmailConfirmationReason.NewAddress
        );
        EmailConfirmationChallenge challenge = await f.Service.RequestAsync(
            Subject,
            Address,
            default
        );

        Assert.Equal(
            EmailConfirmationStatus.Invalid,
            (
                await f.Service.ConfirmCodeAsync(
                    Subject,
                    challenge.ChallengeId!,
                    "",
                    default
                )
            ).Status
        );
        Assert.Equal(
            EmailConfirmationStatus.Invalid,
            (await f.Service.ConfirmLinkAsync("", Subject, default)).Status
        );
        Assert.Equal(2, await f.Service.RevokeAsync(Subject, default));
    }

    [Fact]
    public async Task AnUndefinedReasonThrows()
    {
        await using var f = new ConfirmationFixture();
        await f.InitializeAsync();
        const EmailConfirmationReason undefined = (EmailConfirmationReason)7;

        foreach (
            Func<Task> call in new Func<Task>[]
            {
                () => f.Service.RequestAsync(Subject, Address, undefined),
                () => f.Service.ConfirmCodeAsync(Subject, "", "", undefined),
                () => f.Service.ConfirmLinkAsync("", Subject, undefined),
                () => f.Service.RevokeAsync(Subject, undefined),
            }
        )
        {
            await Assert.ThrowsAsync<ArgumentOutOfRangeException>(call);
        }
        Assert.Empty(f.Mailer.Sent);
    }

    [Fact]
    public Task SqliteConcurrentRedemptionHasExactlyOneWinner() =>
        ConcurrentRedemptionAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresConcurrentRedemptionHasExactlyOneWinner() =>
        ConcurrentRedemptionAsync(postgres: true);

    [Fact]
    public Task SqliteParallelGuessesStayWithinTheAttempts() =>
        ParallelGuessesAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresParallelGuessesStayWithinTheAttempts() =>
        ParallelGuessesAsync(postgres: true);

    [Theory]
    [InlineData(EmailConfirmationMode.Code)]
    [InlineData(EmailConfirmationMode.Link)]
    public Task SqliteConcurrentResendsLeaveOneConfirmation(
        EmailConfirmationMode mode
    ) => ConcurrentResendAsync(postgres: false, mode);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresConcurrentCodeResendsLeaveOneChallenge() =>
        ConcurrentResendAsync(postgres: true, EmailConfirmationMode.Code);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresConcurrentLinkResendsLeaveOneLink() =>
        ConcurrentResendAsync(postgres: true, EmailConfirmationMode.Link);

    [Fact]
    public Task SqliteConcurrentReplacementsOfManySubjectsLeaveOneEach() =>
        ConcurrentSubjectsAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresConcurrentReplacementsOfManySubjectsLeaveOneEach() =>
        ConcurrentSubjectsAsync(postgres: true);

    [Fact]
    public async Task ADeadlockVictimReplacementIsRetriedABoundedNumberOfTimes()
    {
        var victim = new DeadlockVictim("one_time_intents");
        await using var database = new PrimitivesFixture(
            false,
            victim.Interceptors
        );
        await database.InitializeAsync();
        var store = new EfOneTimeIntentStore<PrimitivesContext>(database);
        DateTimeOffset now = DateTimeOffset.UtcNow;

        DbUpdateException error = await Assert.ThrowsAsync<DbUpdateException>(
            () =>
                store.ReplaceForSubjectAsync(
                    new OneTimeIntent(
                        Guid.NewGuid(),
                        EmailConfirmationService.CodePurpose,
                        Subject,
                        0,
                        new string('a', 64),
                        now,
                        now.AddMinutes(10)
                    ),
                    EmailConfirmationService.Purpose,
                    CancellationToken.None
                )
        );

        // The insert error, not the failed rollback, once per attempt.
        Assert.IsType<DeadlockVictim.Error>(error.InnerException);
        Assert.Equal(3, victim.Inserts);
    }

    [Fact]
    public async Task ThrottledFailedAndSentRequestsAnswerAlike()
    {
        await using var f = new ConfirmationFixture(
            options =>
            {
                options.AddressLimits = [new(TimeSpan.FromHours(1), 1)];
                options.MinimumDuration = TimeSpan.FromMilliseconds(150);
            },
            TimeProvider.System
        );
        await f.InitializeAsync();

        var sent = Stopwatch.StartNew();
        EmailConfirmationChallenge first = await f.Service.RequestAsync(
            Subject,
            Address
        );
        sent.Stop();
        var throttled = Stopwatch.StartNew();
        EmailConfirmationChallenge limited = await f.Service.RequestAsync(
            Other,
            Address.ToUpperInvariant()
        );
        throttled.Stop();
        f.Mailer.Fail = true;
        var failing = Stopwatch.StartNew();
        EmailConfirmationChallenge failed = await f.Service.RequestAsync(
            new AuthenticationSubject("cloud", TestUserIds.Of("user-3")),
            "grace@example.test"
        );
        failing.Stop();

        Assert.Single(f.Mailer.Sent);
        foreach (
            EmailConfirmationChallenge answer in new[]
            {
                first,
                limited,
                failed,
            }
        )
        {
            Assert.Equal(EmailConfirmationMode.Code, answer.Mode);
            Assert.True(OneTimeIntentService.IsWellFormed(answer.ChallengeId));
            Assert.InRange(
                answer.ExpiresAt - DateTimeOffset.UtcNow,
                TimeSpan.FromMinutes(9),
                TimeSpan.FromMinutes(10)
            );
        }
        foreach (Stopwatch watch in new[] { sent, throttled, failing })
        {
            Assert.True(watch.Elapsed >= TimeSpan.FromMilliseconds(140));
        }
        // The throttled answer redeems nothing, whatever the code.
        Assert.Equal(
            EmailConfirmationStatus.Invalid,
            (
                await f.Service.ConfirmCodeAsync(
                    Other,
                    limited.ChallengeId!,
                    "123456"
                )
            ).Status
        );
        // The throttled resend left the first challenge valid.
        Assert.Equal(
            EmailConfirmationStatus.Confirmed,
            (
                await f.Service.ConfirmCodeAsync(
                    Subject,
                    first.ChallengeId!,
                    f.Mailer.Sent[0].Code!
                )
            ).Status
        );
    }

    [Fact]
    public async Task TheAccountKeyEndsRequestsSilently()
    {
        await using var f = new ConfirmationFixture(options =>
            options.AccountLimits = [new(TimeSpan.FromHours(1), 2)]
        );
        await f.InitializeAsync();

        for (int i = 0; i < 4; i++)
        {
            await f.Service.RequestAsync(Subject, $"user{i}@example.test");
        }

        Assert.Equal(2, f.Mailer.Sent.Count);
    }

    [Fact]
    public async Task AnInvalidAddressOrSubjectThrows()
    {
        await using var f = new ConfirmationFixture();
        await f.InitializeAsync();

        foreach (
            string address in new[]
            {
                "",
                "  ",
                "a\nb@example.test",
                new('a', 257),
            }
        )
        {
            StrongAuthenticationException error =
                await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                    f.Service.RequestAsync(Subject, address)
                );
            Assert.Equal("Authentication.InvalidInput", error.Code);
        }
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Service.RequestAsync(new("cloud", Guid.Empty), Address)
        );
        Assert.Empty(f.Mailer.Sent);
    }

    [Fact]
    public async Task ACodeKeyIsNeededToRecomputeTheStoredDigest()
    {
        await using var f = new ConfirmationFixture();
        await f.InitializeAsync();
        EmailConfirmationChallenge challenge = await f.Service.RequestAsync(
            Subject,
            Address
        );
        string code = f.Mailer.Sent[0].Code!;
        // Same database, same challenge, no key (Link mode needs none): the
        // digest differs.
        var keyless = new EmailConfirmationService(
            f.Store,
            f.Limiter,
            f.Mailer,
            Options.Create(new TasselliEmailConfirmationOptions()),
            f.Clock
        );

        Assert.Equal(
            EmailConfirmationStatus.WrongCode,
            (
                await keyless.ConfirmCodeAsync(
                    Subject,
                    challenge.ChallengeId!,
                    code
                )
            ).Status
        );
        Assert.Equal(
            EmailConfirmationStatus.Confirmed,
            (
                await f.Service.ConfirmCodeAsync(
                    Subject,
                    challenge.ChallengeId!,
                    code
                )
            ).Status
        );
    }

    [Fact]
    public void InvalidOptionsAreRefused()
    {
        foreach (
            Action<TasselliEmailConfirmationOptions> change in new Action<TasselliEmailConfirmationOptions>[]
            {
                options => options.Mode = (EmailConfirmationMode)5,
                options => options.CodeFormat = (OneTimeCodeFormat)5,
                options => options.CodeLifetime = TimeSpan.FromMinutes(1),
                options => options.CodeLifetime = TimeSpan.FromMinutes(31),
                options => options.LinkLifetime = TimeSpan.FromDays(8),
                options => options.MaxAttempts = 0,
                options => options.MaxAttempts = 11,
                options => options.AddressLimits = default,
                options => options.NewAddressLimits = default,
                options =>
                    options.NewAddressAccountLimits = [
                        new(TimeSpan.FromHours(1), 1),
                        new(TimeSpan.FromHours(1), 2),
                    ],
                options =>
                    options.AccountLimits = [
                        new(TimeSpan.FromHours(1), 1),
                        new(TimeSpan.FromHours(1), 2),
                    ],
                options => options.MinimumDuration = TimeSpan.FromSeconds(3),
                options => options.CodeKey = [1, 2, 3],
                options => options.Mode = EmailConfirmationMode.Code,
            }
        )
        {
            var options = new TasselliEmailConfirmationOptions();
            change(options);
            Assert.Throws<OptionsValidationException>(() =>
                new EmailConfirmationService(
                    new NoIntents(),
                    new NoLimits(),
                    new CapturingMailer(),
                    Options.Create(options),
                    TimeProvider.System
                )
            );
        }
        Assert.Equal(
            "[email confirmation options]",
            new TasselliEmailConfirmationOptions().ToString()
        );
    }

    [Fact]
    public void TheOptionBoundsAreInclusive()
    {
        foreach (
            Action<TasselliEmailConfirmationOptions> change in new Action<TasselliEmailConfirmationOptions>[]
            {
                options => options.CodeLifetime = TimeSpan.FromMinutes(30),
                options => options.LinkLifetime = TimeSpan.FromMinutes(5),
                options => options.LinkLifetime = TimeSpan.FromDays(7),
                options => options.MinimumDuration = TimeSpan.FromSeconds(2),
            }
        )
        {
            var options = new TasselliEmailConfirmationOptions();
            change(options);
            Assert.NotNull(
                new EmailConfirmationService(
                    new NoIntents(),
                    new NoLimits(),
                    new CapturingMailer(),
                    Options.Create(options),
                    TimeProvider.System
                )
            );
        }
    }

    [Theory]
    [InlineData(0)]
    [InlineData(31)]
    public void CodeModeRequiresACodeKey(int length)
    {
        var keyless = new TasselliEmailConfirmationOptions
        {
            Mode = EmailConfirmationMode.Code,
            CodeKey = [.. new byte[length]],
        };

        OptionsValidationException constructed =
            Assert.Throws<OptionsValidationException>(() =>
                new EmailConfirmationService(
                    new NoIntents(),
                    new NoLimits(),
                    new CapturingMailer(),
                    Options.Create(keyless),
                    TimeProvider.System
                )
            );
        Assert.Contains("CodeKey", constructed.Message);

        var services = new ServiceCollection();
        services.AddSingleton<IOneTimeIntentStore>(new NoIntents());
        services.AddSingleton<IAuthenticationAttemptLimiter>(new NoLimits());
        services.AddSingleton<IEmailConfirmationMailer>(new CapturingMailer());
        services.AddTasselliEmailConfirmation(options =>
        {
            options.Mode = EmailConfirmationMode.Code;
            options.CodeKey = [.. new byte[length]];
        });
        using ServiceProvider provider = services.BuildServiceProvider();
        OptionsValidationException started =
            Assert.Throws<OptionsValidationException>(() =>
                provider
                    .GetRequiredService<
                        IOptions<TasselliEmailConfirmationOptions>
                    >()
                    .Value
            );
        Assert.Equal(
            [
                "Tasselli email confirmation in Code mode needs a CodeKey of at least 32 random bytes from the secret store.",
            ],
            started.Failures
        );
    }

    [Fact]
    public void LinkModeNeedsNoCodeKey()
    {
        var services = new ServiceCollection();
        services.AddSingleton<IOneTimeIntentStore>(new NoIntents());
        services.AddSingleton<IAuthenticationAttemptLimiter>(new NoLimits());
        services.AddSingleton<IEmailConfirmationMailer>(new CapturingMailer());
        services.AddTasselliEmailConfirmation();
        using ServiceProvider provider = services.BuildServiceProvider();

        TasselliEmailConfirmationOptions options = provider
            .GetRequiredService<IOptions<TasselliEmailConfirmationOptions>>()
            .Value;

        Assert.Equal(EmailConfirmationMode.Link, options.Mode);
        Assert.True(options.CodeKey.IsEmpty);
    }

    [Fact]
    public void StartFailsWithoutTheStoresAndTheMailer()
    {
        var services = new ServiceCollection();
        services.AddTasselliEmailConfirmation(options =>
        {
            options.Mode = EmailConfirmationMode.Code;
            options.CodeKey = CodeKey;
        });
        using ServiceProvider provider = services.BuildServiceProvider();

        OptionsValidationException error =
            Assert.Throws<OptionsValidationException>(() =>
                provider
                    .GetRequiredService<
                        IOptions<TasselliEmailConfirmationOptions>
                    >()
                    .Value
            );
        Assert.Contains("IEmailConfirmationMailer", error.Message);
    }

    [Fact]
    public async Task DependencyInjectionBuildsTheServiceWithTheRegisteredStores()
    {
        await using var f = new ConfirmationFixture();
        await f.InitializeAsync();
        var services = new ServiceCollection();
        services.AddSingleton<IDbContextFactory<PrimitivesContext>>(f.Database);
        services.AddTasselliOneTimeIntentStore<PrimitivesContext>();
        services.AddSingleton<IAuthenticationAttemptLimiter>(f.Limiter);
        services.AddSingleton<IEmailConfirmationMailer>(f.Mailer);
        services.AddTasselliEmailConfirmation(options =>
        {
            options.Mode = EmailConfirmationMode.Code;
            options.CodeKey = CodeKey;
            options.MinimumDuration = TimeSpan.Zero;
        });
        await using ServiceProvider provider = services.BuildServiceProvider(
            new ServiceProviderOptions
            {
                ValidateOnBuild = true,
                ValidateScopes = true,
            }
        );
        await using AsyncServiceScope scope = provider.CreateAsyncScope();

        EmailConfirmationService service =
            scope.ServiceProvider.GetRequiredService<EmailConfirmationService>();
        EmailConfirmationChallenge challenge = await service.RequestAsync(
            Subject,
            Address
        );

        Assert.Equal(
            EmailConfirmationStatus.Confirmed,
            (
                await service.ConfirmCodeAsync(
                    Subject,
                    challenge.ChallengeId!,
                    f.Mailer.Sent[0].Code!
                )
            ).Status
        );
    }

    [Fact]
    public async Task NoCodeChallengeOrTokenReachesTheLogs()
    {
        var lines = new ConcurrentQueue<string>();
        await using var f = new ConfirmationFixture(
            configure: null,
            clock: null,
            log: lines.Enqueue
        );
        await f.InitializeAsync();

        EmailConfirmationChallenge challenge = await f.Service.RequestAsync(
            Subject,
            Address
        );
        EmailConfirmationMessage mail = f.Mailer.Sent[0];
        string wrong = mail.Code == "000000" ? "000001" : "000000";
        await f.Service.ConfirmCodeAsync(
            Subject,
            challenge.ChallengeId!,
            wrong
        );
        await f.Service.ConfirmCodeAsync(
            Subject,
            challenge.ChallengeId!,
            mail.DisplayCode!
        );
        f.Options.Mode = EmailConfirmationMode.Link;
        await f.Service.RequestAsync(Subject, Address);
        string token = f.Mailer.Sent[1].Token!;
        await f.Service.ConfirmLinkAsync(token);

        Assert.NotEmpty(lines);
        string all = string.Join("\n", lines);
        Assert.Contains("one_time_intents", all);
        foreach (
            string secret in new[]
            {
                mail.Code!,
                mail.DisplayCode!,
                challenge.ChallengeId!,
                challenge.ChallengeId![23..],
                token,
                token[23..],
            }
        )
        {
            Assert.DoesNotContain(secret, all);
        }
        foreach (
            object value in new object[]
            {
                challenge,
                mail,
                new EmailConfirmationResult(EmailConfirmationStatus.Confirmed)
                {
                    Subject = Subject,
                    Address = Address,
                },
            }
        )
        {
            string text = value.ToString()!;
            Assert.StartsWith("[email confirmation", text);
            Assert.DoesNotContain(Address, text);
        }
    }

    [Fact]
    public async Task TheSubjectErasureFindsTheConfirmationLimitRows()
    {
        await using var f = new ConfirmationFixture();
        await f.InitializeAsync();
        await f.Service.RequestAsync(Subject, " " + Address);
        await f.Service.RequestAsync(
            Subject,
            " " + Address,
            EmailConfirmationReason.NewAddress
        );

        ImmutableArray<string> digests = ActionLimitDigest.Erasure(
            PartitionKey,
            AuthenticationRules.SubjectKey(Subject),
            [Address.ToUpperInvariant()],
            new PasswordCredentialOptions(),
            new TasselliIdentityOptions(),
            f.Options
        );

        await using PrimitivesContext db = f.Database.CreateDbContext();
        List<ActionLimitRecord> rows = await db.Set<ActionLimitRecord>()
            .ToListAsync();
        Assert.Equal(8, rows.Count);
        Assert.All(rows, row => Assert.Contains(row.KeyHash, digests));
    }

    [Fact]
    public async Task TheStoreWritesASecretFreeAuditRow()
    {
        await using var f = new AccessContextFixture();
        await f.InitializeAsync();

        await f.Store.RecordSubjectEventAsync(
            f.Subject.Authority,
            f.Subject,
            EmailConfirmationService.ConfirmedEvent,
            f.Clock.GetUtcNow(),
            default
        );

        Assert.Equal(
            1,
            await f.AuditCountAsync(EmailConfirmationService.ConfirmedEvent)
        );
    }

    // A consumption refused after the code matched answers from the row as
    // read again: expired at this instant, or else invalid.
    [Theory]
    [InlineData(true, EmailConfirmationStatus.Expired)]
    [InlineData(false, EmailConfirmationStatus.Invalid)]
    public async Task ARefusedConsumptionAnswersFromTheRowReadAfterIt(
        bool expiresNow,
        EmailConfirmationStatus expected
    )
    {
        await using var f = new ConfirmationFixture();
        await f.InitializeAsync();
        var refused = new RefusedConsumption(f.Store);
        var service = new EmailConfirmationService(
            refused,
            f.Limiter,
            f.Mailer,
            Microsoft.Extensions.Options.Options.Create(f.Options),
            f.Time,
            f.Audit
        );
        EmailConfirmationChallenge challenge = await service.RequestAsync(
            Subject,
            Address
        );
        refused.After = expiresNow
            ? row => row with { ExpiresAt = f.Clock.GetUtcNow() }
            : row => row;

        EmailConfirmationResult result = await service.ConfirmCodeAsync(
            Subject,
            challenge.ChallengeId!,
            Assert.Single(f.Mailer.Sent).Code!
        );

        Assert.Equal(expected, result.Status);
        Assert.Null(result.Subject);
        Assert.Empty(f.Audit.Events);
    }

    private static EmailConfirmationReason OtherThan(
        EmailConfirmationReason reason
    ) =>
        reason == EmailConfirmationReason.NewAddress
            ? EmailConfirmationReason.CurrentAddress
            : EmailConfirmationReason.NewAddress;

    private static Task<EmailConfirmationResult> RedeemAsync(
        EmailConfirmationService service,
        EmailConfirmationChallenge challenge,
        EmailConfirmationMessage mail,
        EmailConfirmationReason reason
    ) =>
        mail.Mode == EmailConfirmationMode.Code
            ? service.ConfirmCodeAsync(
                Subject,
                challenge.ChallengeId!,
                mail.Code!,
                reason
            )
            : service.ConfirmLinkAsync(mail.Token!, Subject, reason);

    private static async Task ConcurrentRedemptionAsync(bool postgres)
    {
        await using var f = new ConfirmationFixture(
            options => options.MaxAttempts = 10,
            postgres: postgres
        );
        await f.InitializeAsync();
        EmailConfirmationChallenge challenge = await f.Service.RequestAsync(
            Subject,
            Address
        );
        string code = f.Mailer.Sent[0].Code!;

        EmailConfirmationResult[] results = await Task.WhenAll(
            Enumerable
                .Range(0, 8)
                .Select(_ =>
                    Task.Run(() =>
                        f.Service.ConfirmCodeAsync(
                            Subject,
                            challenge.ChallengeId!,
                            code
                        )
                    )
                )
        );

        Assert.Single(results, value =>
            value.Status == EmailConfirmationStatus.Confirmed
        );
        Assert.All(
            results.Where(value =>
                value.Status != EmailConfirmationStatus.Confirmed
            ),
            value =>
                Assert.Equal(EmailConfirmationStatus.AlreadyUsed, value.Status)
        );
        Assert.Single(f.Audit.Events, value =>
            value.Code == EmailConfirmationService.ConfirmedEvent
        );
    }

    // The first request's insert waits until the second request deleted the
    // outstanding confirmations, or for two seconds when the second waits
    // for the first. Without one replacement per subject both inserts land.
    private static async Task ConcurrentResendAsync(
        bool postgres,
        EmailConfirmationMode mode
    )
    {
        var gate = new ResendGate();
        await using var f = new ConfirmationFixture(
            options => options.Mode = mode,
            postgres: postgres,
            gate: gate
        );
        await f.InitializeAsync();

        Task<EmailConfirmationChallenge> first = Task.Run(() =>
        {
            ResendGate.Role.Value = ResendGate.First;
            return f.Service.RequestAsync(Subject, Address);
        });
        await gate.Holding.WaitAsync(TimeSpan.FromSeconds(30));
        Task<EmailConfirmationChallenge> second = Task.Run(() =>
        {
            ResendGate.Role.Value = ResendGate.Second;
            return f.Service.RequestAsync(Subject, Address);
        });
        await Task.WhenAll(first, second);

        Assert.Equal(2, f.Mailer.Sent.Count);
        Assert.Equal(1, await f.Service.RevokeAsync(Subject));
    }

    // A small table, where a subject query may scan every row: replacements
    // of different subjects must not wait for, or deadlock, each other.
    private static async Task ConcurrentSubjectsAsync(bool postgres)
    {
        await using var f = new ConfirmationFixture(postgres: postgres);
        await f.InitializeAsync();
        AuthenticationSubject[] subjects =
        [
            .. Enumerable
                .Range(0, 20)
                .Select(i => new AuthenticationSubject(
                    "cloud",
                    TestUserIds.Of("parallel-" + i)
                )),
        ];
        DateTimeOffset now = f.Clock.GetUtcNow();

        await Task.WhenAll(
            subjects.SelectMany(subject =>
                Enumerable
                    .Range(0, 3)
                    .Select(_ =>
                        Task.Run(() =>
                            f.Store.ReplaceForSubjectAsync(
                                new OneTimeIntent(
                                    Guid.NewGuid(),
                                    EmailConfirmationService.CodePurpose,
                                    subject,
                                    0,
                                    new string('a', 64),
                                    now,
                                    now.AddMinutes(10)
                                ),
                                EmailConfirmationService.Purpose,
                                CancellationToken.None
                            )
                        )
                    )
            )
        );

        foreach (AuthenticationSubject subject in subjects)
        {
            Assert.Equal(
                1,
                await f.Store.RevokeForSubjectAsync(
                    subject,
                    EmailConfirmationService.Purpose,
                    CancellationToken.None
                )
            );
        }
    }

    private static async Task ParallelGuessesAsync(bool postgres)
    {
        await using var f = new ConfirmationFixture(postgres: postgres);
        await f.InitializeAsync();
        EmailConfirmationChallenge challenge = await f.Service.RequestAsync(
            Subject,
            Address
        );
        string code = f.Mailer.Sent[0].Code!;
        string wrong = code == "000000" ? "000001" : "000000";

        EmailConfirmationResult[] results = await Task.WhenAll(
            Enumerable
                .Range(0, 16)
                .Select(_ =>
                    Task.Run(() =>
                        f.Service.ConfirmCodeAsync(
                            Subject,
                            challenge.ChallengeId!,
                            wrong
                        )
                    )
                )
        );

        Assert.Equal(
            5,
            results.Count(value =>
                value.Status == EmailConfirmationStatus.WrongCode
            )
        );
        Assert.All(
            results.Where(value =>
                value.Status != EmailConfirmationStatus.WrongCode
            ),
            value =>
                Assert.Contains(
                    value.Status,
                    new[]
                    {
                        EmailConfirmationStatus.Exhausted,
                        EmailConfirmationStatus.Invalid,
                    }
                )
        );
        Assert.Contains(results, value =>
            value.Status == EmailConfirmationStatus.Exhausted
        );
        Assert.Equal(
            EmailConfirmationStatus.Invalid,
            (
                await f.Service.ConfirmCodeAsync(
                    Subject,
                    challenge.ChallengeId!,
                    code
                )
            ).Status
        );
        Assert.Single(f.Audit.Events, value =>
            value.Code == EmailConfirmationService.ExhaustedEvent
        );
    }

    private sealed class ConfirmationFixture : IAsyncDisposable
    {
        public PrimitivesFixture Database { get; }
        public IDbContextFactory<PrimitivesContext> Factory { get; }
        public TasselliEmailConfirmationOptions Options { get; } = new();
        public ManualClock Clock { get; } = new();
        public TimeProvider Time { get; }
        public CapturingMailer Mailer { get; } = new();
        public AuditSpy Audit { get; } = new();
        public EfOneTimeIntentStore<PrimitivesContext> Store { get; }
        public EfAuthenticationAttemptLimiter<PrimitivesContext> Limiter { get; }
        public EmailConfirmationService Service { get; }

        public ConfirmationFixture(
            Action<TasselliEmailConfirmationOptions>? configure = null,
            TimeProvider? clock = null,
            Action<string>? log = null,
            bool postgres = false,
            ResendGate? gate = null
        )
        {
            Database = gate is null
                ? new PrimitivesFixture(postgres)
                : new PrimitivesFixture(postgres, gate);
            Factory = log is null
                ? Database
                : new LoggingFactory(Database, log);
            Options.Mode = EmailConfirmationMode.Code;
            Options.CodeKey = CodeKey;
            Options.MinimumDuration = TimeSpan.Zero;
            configure?.Invoke(Options);
            Time = clock ?? Clock;
            Store = new EfOneTimeIntentStore<PrimitivesContext>(Factory);
            Limiter = new EfAuthenticationAttemptLimiter<PrimitivesContext>(
                Factory,
                new ActionLimiterOptions { PartitionKey = PartitionKey }
            );
            Service = new EmailConfirmationService(
                Store,
                Limiter,
                Mailer,
                Microsoft.Extensions.Options.Options.Create(Options),
                Time,
                Audit
            );
        }

        public Task InitializeAsync() => Database.InitializeAsync();

        public ValueTask DisposeAsync() => Database.DisposeAsync();
    }

    private sealed class ResendGate : DbCommandInterceptor
    {
        public const string First = "first";
        public const string Second = "second";

        public static readonly AsyncLocal<string?> Role = new();

        private readonly TaskCompletionSource _holding = new(
            TaskCreationOptions.RunContinuationsAsynchronously
        );

        private readonly TaskCompletionSource _deleted = new(
            TaskCreationOptions.RunContinuationsAsynchronously
        );

        public Task Holding => _holding.Task;

        public override async ValueTask<
            InterceptionResult<DbDataReader>
        > ReaderExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<DbDataReader> result,
            CancellationToken cancellationToken = default
        )
        {
            await HoldAsync(command);
            return result;
        }

        public override async ValueTask<
            InterceptionResult<int>
        > NonQueryExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<int> result,
            CancellationToken cancellationToken = default
        )
        {
            await HoldAsync(command);
            return result;
        }

        public override ValueTask<int> NonQueryExecutedAsync(
            DbCommand command,
            CommandExecutedEventData eventData,
            int result,
            CancellationToken cancellationToken = default
        )
        {
            if (
                Role.Value == Second
                && command.CommandText.Contains(
                    "DELETE",
                    StringComparison.OrdinalIgnoreCase
                )
            )
            {
                _deleted.TrySetResult();
            }
            return ValueTask.FromResult(result);
        }

        private async Task HoldAsync(DbCommand command)
        {
            if (
                Role.Value != First
                || !command.CommandText.Contains(
                    "INSERT",
                    StringComparison.OrdinalIgnoreCase
                )
                || !command
                    .Parameters.Cast<DbParameter>()
                    .Any(parameter => parameter.Value is Address)
                || !_holding.TrySetResult()
            )
            {
                return;
            }
            try
            {
                await _deleted.Task.WaitAsync(TimeSpan.FromSeconds(2));
            }
            catch (TimeoutException) { }
        }
    }

    private sealed class LoggingFactory(
        PrimitivesFixture database,
        Action<string> log
    ) : IDbContextFactory<PrimitivesContext>
    {
        private readonly DbContextOptions<PrimitivesContext> _options =
            new DbContextOptionsBuilder<PrimitivesContext>()
                .UseSqlite(
                    "Data Source="
                        + database.Path
                        + ";Pooling=False;Default Timeout=30"
                )
                .LogTo(log, LogLevel.Trace)
                .EnableSensitiveDataLogging()
                .Options;

        public PrimitivesContext CreateDbContext() => new(_options);
    }

    private sealed class CapturingMailer : IEmailConfirmationMailer
    {
        public List<EmailConfirmationMessage> Sent { get; } = [];
        public bool Fail { get; set; }

        public Task SendAsync(
            EmailConfirmationMessage message,
            CancellationToken cancellationToken
        )
        {
            if (Fail)
            {
                throw new InvalidOperationException("mail transport down");
            }
            lock (Sent)
            {
                Sent.Add(message);
            }
            return Task.CompletedTask;
        }
    }

    private sealed class AuditSpy : IStrongAuthenticationStore
    {
        public ConcurrentQueue<(
            AuthenticationSubject Subject,
            string Code
        )> Events { get; } = new();

        // The credential version of an account; none has no row.
        public ConcurrentDictionary<
            AuthenticationSubject,
            long
        > Versions { get; } = new();

        public Task RecordSubjectEventAsync(
            string authority,
            AuthenticationSubject subject,
            string eventCode,
            DateTimeOffset now,
            CancellationToken cancellationToken
        )
        {
            Assert.Equal(subject.Authority, authority);
            Events.Enqueue((subject, eventCode));
            return Task.CompletedTask;
        }

        public Task<AuthenticationAccount?> ReadAsync(
            AuthenticationSubject subject,
            CancellationToken cancellationToken
        ) =>
            Task.FromResult(
                Versions.TryGetValue(subject, out long version)
                    ? AuthenticationRules.Empty(subject) with
                    {
                        CredentialVersion = version,
                    }
                    : null
            );

        public Task<AuthenticationAccount?> FindByPasskeyAsync(
            string authority,
            string credentialId,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task CreateChallengeAsync(
            AuthenticationChallenge challenge,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task<AuthenticationChallenge?> ReadChallengeAsync(
            string challengeId,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task<AuthenticationChallenge?> TryReserveAttemptAsync(
            AuthenticationChallenge challenge,
            DateTimeOffset now,
            int maximumAttempts,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task<bool> TryCommitAsync(
            AuthenticationCommit commit,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task RegisterFailureAsync(
            AuthenticationChallenge challenge,
            DateTimeOffset now,
            int maximumAttempts,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();
    }

    // Refuses every consumption once After is set, and from then on
    // returns the row After makes of the stored one.
    private sealed class RefusedConsumption(IOneTimeIntentStore inner)
        : IOneTimeIntentStore
    {
        private bool _refused;

        public Func<OneTimeIntent, OneTimeIntent>? After { get; set; }

        // What a revocation of the subject's intents throws.
        public Exception? Revocation { get; init; }

        public Task AddAsync(
            OneTimeIntent intent,
            CancellationToken cancellationToken
        ) => inner.AddAsync(intent, cancellationToken);

        public async Task<OneTimeIntent?> FindAsync(
            Guid id,
            CancellationToken cancellationToken
        )
        {
            OneTimeIntent? row = await inner.FindAsync(id, cancellationToken);
            return _refused && row is not null && After is { } after
                ? after(row)
                : row;
        }

        public Task<bool> TryConsumeAsync(
            Guid id,
            string tokenHash,
            string purpose,
            long credentialVersion,
            DateTimeOffset now,
            CancellationToken cancellationToken
        )
        {
            if (After is null)
            {
                return inner.TryConsumeAsync(
                    id,
                    tokenHash,
                    purpose,
                    credentialVersion,
                    now,
                    cancellationToken
                );
            }
            _refused = true;
            return Task.FromResult(false);
        }

        public Task<bool> TryFinishAsync(
            Guid id,
            DateTimeOffset now,
            CancellationToken cancellationToken
        ) => inner.TryFinishAsync(id, now, cancellationToken);

        public Task<int> PurgeAsync(
            DateTimeOffset expiredBefore,
            CancellationToken cancellationToken
        ) => inner.PurgeAsync(expiredBefore, cancellationToken);

        public Task<int> RevokeForSubjectAsync(
            AuthenticationSubject subject,
            string? purpose,
            CancellationToken cancellationToken
        ) =>
            Revocation is null
                ? inner.RevokeForSubjectAsync(
                    subject,
                    purpose,
                    cancellationToken
                )
                : throw Revocation;

        public Task ReplaceForSubjectAsync(
            OneTimeIntent intent,
            string purpose,
            CancellationToken cancellationToken
        ) => inner.ReplaceForSubjectAsync(intent, purpose, cancellationToken);

        public Task<bool> TryRevokeAsync(
            Guid id,
            CancellationToken cancellationToken
        ) => inner.TryRevokeAsync(id, cancellationToken);
    }

    private sealed class NoIntents : IOneTimeIntentStore
    {
        public Task AddAsync(
            OneTimeIntent intent,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task<OneTimeIntent?> FindAsync(
            Guid id,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task<bool> TryConsumeAsync(
            Guid id,
            string tokenHash,
            string purpose,
            long credentialVersion,
            DateTimeOffset now,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task<bool> TryFinishAsync(
            Guid id,
            DateTimeOffset now,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task<int> PurgeAsync(
            DateTimeOffset expiredBefore,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();
    }

    private sealed class NoLimits : IAuthenticationAttemptLimiter
    {
        public Task<Tasselli.Kernel.Common.Result> TryAcquireAsync(
            IReadOnlyList<Tasselli.Application.Security.ActionLimits.ActionLimitKey> keys,
            DateTimeOffset now,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task ReleaseAsync(
            IReadOnlyList<Tasselli.Application.Security.ActionLimits.ActionLimitKey> keys,
            DateTimeOffset acquiredAt,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();
    }
}
