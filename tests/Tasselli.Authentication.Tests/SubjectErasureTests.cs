using System.Collections.Immutable;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.ActionLimits;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.Erasure;
using Tasselli.Application.Security.OneTimeIntents;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.Access;
using Tasselli.Authentication.ActionConfirmation;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Authentication.EntityFrameworkCore;
using Tasselli.Kernel.Common;

namespace Tasselli.Integrations.Tests;

// Subject erasure, identity stage and orchestration (design 12, tests 1
// to 12 and 20 to 27). Subjects A and B share an authority; A also acted
// as staff on B's account. Synthetic data only.
public sealed partial class SubjectErasureTests
{
    [Fact]
    public Task ErasingASubjectRemovesItsIdentityRowsAndKeepsEverythingElse() =>
        ErasesTheSubject(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresErasingASubjectRemovesItsIdentityRowsAndKeepsEverythingElse() =>
        ErasesTheSubject(true);

    [Fact]
    public Task ASecondRunChangesNothingAndANewIdWritesANewEvent() =>
        Idempotent(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresASecondRunChangesNothingAndANewIdWritesANewEvent() =>
        Idempotent(true);

    [Fact]
    public Task TwoConcurrentRunsWithOneIdWriteOneEvent() => Concurrent(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresTwoConcurrentRunsWithOneIdWriteOneEvent() =>
        Concurrent(true);

    [Fact]
    public Task AnIdOfAnotherEventIsRefusedBeforeAnyWrite() => ReusedId(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresAnIdOfAnotherEventIsRefusedBeforeAnyWrite() =>
        ReusedId(true);

    [Fact]
    public async Task ASubjectWithoutAuditRowsGetsAnEventWithoutItsKey()
    {
        await using ErasureHarness h = await ErasureHarness.CreateAsync(false);
        var subject = new AuthenticationSubject("cloud", TestUserIds.Of("c"));
        SubjectErasureReport report = await h.Eraser()
            .EraseAsync(new(subject, "staff-1"), default);

        Assert.Equal(SubjectErasureStatus.Completed, report.Status);
        AuthenticationAuditRecord erased = await h.EventAsync(report.ErasureId);
        Assert.Null(erased.AccountKey);
        Assert.Equal("staff-1", erased.ActorKey);
    }

    [Fact]
    public async Task InvalidRequestsAreRefusedBeforeAnyRead()
    {
        await using ErasureHarness h = await ErasureHarness.CreateAsync(false);
        await h.SeedAsync();
        string before = await h.SnapshotAsync();
        SubjectErasureRequest valid = new(h.A, "staff-1");
        SubjectErasureRequest[] invalid =
        [
            valid with
            {
                ActorKey = "bad key",
            },
            valid with
            {
                ErasureId = Guid.Empty,
            },
            valid with
            {
                Subject = new("cloud", Guid.Empty),
            },
            valid with
            {
                Logins = [.. Enumerable.Repeat("x", 17)],
            },
            valid with
            {
                MailAddresses = [new string('a', 321)],
            },
            valid with
            {
                ActorKeys = ["bad key"],
            },
            valid with
            {
                PreviewTexts = [new string('a', 201)],
            },
            valid with
            {
                PreviewTexts = ["  "],
            },
            valid with
            {
                PreviewTexts = [.. Enumerable.Repeat("Ada", 9)],
            },
            valid with
            {
                LegacyTokenUserId = Guid.Empty,
            },
        ];
        foreach (SubjectErasureRequest request in invalid)
        {
            SubjectErasureReport report = await h.Eraser()
                .EraseAsync(request, default);
            Assert.Equal(SubjectErasureStatus.Refused, report.Status);
            Assert.Equal(SubjectErasureErrors.InvalidRequest, report.ErrorCode);
            Assert.Empty(report.Stores);
            Assert.False(report.EventWritten);
        }
        Assert.Equal(before, await h.SnapshotAsync());
    }

    // G-5: a preview text of 1 or 2 characters does not refuse the run; it
    // is left out of every stage and counted once per distinct text.
    [Fact]
    public async Task ShortPreviewTextsAreSkippedAndCounted()
    {
        await using ErasureHarness h = await ErasureHarness.CreateAsync(false);
        await h.SeedAsync();
        var product = new ProductParticipant(["users"], "users");

        SubjectErasureReport report = await h.Eraser(participants: [product])
            .EraseAsync(
                new(h.A, "staff-1")
                {
                    PreviewTexts = ["Ada Lovelace", "Al", "A", "Al"],
                },
                default
            );

        Assert.Equal(SubjectErasureStatus.Completed, report.Status);
        Assert.True(report.EventWritten);
        Assert.Equal(2, report.PreviewTextsSkipped);
        Assert.Equal(
            "Ada Lovelace",
            Assert.Single(Assert.Single(product.Requests).PreviewTexts)
        );
        Assert.Equal(0, await h.AccountRowsAsync(h.KeyA));

        SubjectErasureReport none = await h.Eraser()
            .EraseAsync(
                new(h.A, "staff-1") { PreviewTexts = ["Ada Lovelace"] },
                default
            );
        Assert.Equal(0, none.PreviewTextsSkipped);
    }

    // A preview text of 200 characters is the longest accepted.
    [Fact]
    public async Task APreviewTextOfTwoHundredCharactersIsAccepted()
    {
        await using ErasureHarness h = await ErasureHarness.CreateAsync(false);
        await h.SeedAsync();

        SubjectErasureReport report = await h.Eraser()
            .EraseAsync(
                new(h.A, "staff-1") { PreviewTexts = [new string('a', 200)] },
                default
            );

        Assert.Equal(SubjectErasureStatus.Completed, report.Status);
        Assert.Null(report.ErrorCode);
    }

    // G-5: a subject with more texts than one request takes is erased in
    // slices under one ErasureId; each slice erases its own texts and only
    // the first writes the event.
    [Fact]
    public async Task SlicesUnderOneErasureIdEraseEveryLoginWithOneEvent()
    {
        await using ErasureHarness h = await ErasureHarness.CreateAsync(false);
        await h.SeedAsync();
        string[] logins =
        [
            .. Enumerable.Range(1, 20).Select(i => $"a{i}@example.invalid"),
        ];
        foreach (string login in logins)
        {
            await h.AddLoginLimitsAsync(login);
        }
        var id = Guid.NewGuid();

        SubjectErasureReport first = await h.Eraser()
            .EraseAsync(
                new(h.A, "staff-1")
                {
                    ErasureId = id,
                    Logins = [.. logins[..16]],
                },
                default
            );

        Assert.Equal(SubjectErasureStatus.Completed, first.Status);
        Assert.True(first.EventWritten);
        Assert.Equal(0, await h.LoginLimitRowsAsync(logins[0]));
        Assert.Equal(0, await h.LoginLimitRowsAsync(logins[15]));
        Assert.NotEqual(0, await h.LoginLimitRowsAsync(logins[16]));

        SubjectErasureReport second = await h.Eraser()
            .EraseAsync(
                new(h.A, "staff-1")
                {
                    ErasureId = id,
                    Logins = [.. logins[16..]],
                },
                default
            );

        Assert.Equal(SubjectErasureStatus.Completed, second.Status);
        Assert.False(second.EventWritten);
        foreach (string login in logins)
        {
            Assert.Equal(0, await h.LoginLimitRowsAsync(login));
        }
        Assert.Equal(1, await h.ErasureEventsAsync());
    }

    // G-6: a login another account resolves to now keeps that account's
    // attempt limits; logins nobody resolves and the subject's own go.
    [Fact]
    public async Task ALoginOfAnotherAccountKeepsItsAttemptLimits()
    {
        await using ErasureHarness h = await ErasureHarness.CreateAsync(false);
        await h.SeedAsync();
        string[] logins =
        [
            "own@example.invalid",
            "recycled@example.invalid",
            "gone@example.invalid",
        ];
        foreach (string login in logins)
        {
            await h.AddLoginLimitsAsync(login);
        }
        var resolver = new LoginOwners(
            new()
            {
                ["own@example.invalid"] = h.A,
                ["recycled@example.invalid"] = h.B,
            }
        );
        await using ServiceProvider services = new ServiceCollection()
            .AddSingleton<IAuthenticationAccountResolver>(resolver)
            .BuildServiceProvider();

        SubjectErasureReport report = await h.Eraser(services: services)
            .EraseAsync(
                new(h.A, "staff-1")
                {
                    Logins =
                    [
                        .. logins,
                        " Own@example.invalid ",
                        "RECYCLED@example.invalid",
                    ],
                },
                default
            );

        Assert.Equal(SubjectErasureStatus.Completed, report.Status);
        Assert.Equal(1, report.LoginsSkipped);
        Assert.Equal(0, await h.LoginLimitRowsAsync("own@example.invalid"));
        Assert.Equal(0, await h.LoginLimitRowsAsync("gone@example.invalid"));
        Assert.NotEqual(
            0,
            await h.LoginLimitRowsAsync("recycled@example.invalid")
        );
        Assert.Equal(
            SubjectErasureOutcome.Done,
            report
                .Stores.Single(store => store.Store == "action_limits")
                .Outcome
        );
        // One question per login the digests tell apart.
        Assert.Single(resolver.Asked, login =>
            string.Equals(
                login,
                "recycled@example.invalid",
                StringComparison.OrdinalIgnoreCase
            )
        );
        Assert.Single(resolver.Asked, login =>
            string.Equals(
                login,
                "own@example.invalid",
                StringComparison.OrdinalIgnoreCase
            )
        );
        Assert.Equal(3, resolver.Asked.Count);
    }

    // G-6: a resolver that cannot answer keeps the login's rows (fail
    // closed) and leaves the run Incomplete, so a retry finishes it.
    [Fact]
    public async Task AResolverFailureKeepsTheLoginsLimitsAndTheRunIncomplete()
    {
        await using ErasureHarness h = await ErasureHarness.CreateAsync(false);
        await h.SeedAsync();
        await h.AddLoginLimitsAsync("own@example.invalid");
        var resolver = new LoginOwners([]) { Throw = true };
        await using ServiceProvider services = new ServiceCollection()
            .AddSingleton<IAuthenticationAccountResolver>(resolver)
            .BuildServiceProvider();
        var id = Guid.NewGuid();

        SubjectErasureReport failed = await h.Eraser(services: services)
            .EraseAsync(
                new(h.A, "staff-1")
                {
                    ErasureId = id,
                    Logins = ["own@example.invalid"],
                },
                default
            );

        Assert.Equal(SubjectErasureStatus.Incomplete, failed.Status);
        Assert.Equal(1, failed.LoginsSkipped);
        Assert.Equal(
            SubjectErasureOutcome.Partial,
            failed
                .Stores.Single(store => store.Store == "action_limits")
                .Outcome
        );
        Assert.NotEqual(0, await h.LoginLimitRowsAsync("own@example.invalid"));
        Assert.Equal(0, await h.AccountRowsAsync(h.KeyA));

        resolver.Throw = false;
        SubjectErasureReport retry = await h.Eraser(services: services)
            .EraseAsync(
                new(h.A, "staff-1")
                {
                    ErasureId = id,
                    Logins = ["own@example.invalid"],
                },
                default
            );

        Assert.Equal(SubjectErasureStatus.Completed, retry.Status);
        Assert.Equal(0, retry.LoginsSkipped);
        Assert.Equal(0, await h.LoginLimitRowsAsync("own@example.invalid"));
    }

    [Fact]
    public async Task ALegacyTokenUserIdOfAnotherUserIsRefused()
    {
        await using ErasureHarness h = await ErasureHarness.CreateAsync(false);
        await h.SeedAsync();
        string before = await h.SnapshotAsync();
        var legacy = new LegacyScopeStore();

        SubjectErasureReport refused = await h.Eraser(stores: [legacy])
            .EraseAsync(
                new(h.A, "staff-1") { LegacyTokenUserId = h.B.UserId },
                default
            );

        Assert.Equal(SubjectErasureStatus.Refused, refused.Status);
        Assert.Equal(SubjectErasureErrors.InvalidRequest, refused.ErrorCode);
        Assert.Empty(legacy.Seen);
        Assert.Equal(before, await h.SnapshotAsync());

        SubjectErasureReport erased = await h.Eraser(stores: [legacy])
            .EraseAsync(
                new(h.A, "staff-1") { LegacyTokenUserId = h.A.UserId },
                default
            );

        Assert.NotEqual(SubjectErasureStatus.Refused, erased.Status);
        Assert.Equal(h.A.UserId, Assert.Single(legacy.Seen));
    }

    [Fact]
    public async Task AFailedStageLeavesTheRunIncompleteAndARetryFinishesIt()
    {
        await using ErasureHarness h = await ErasureHarness.CreateAsync(false);
        await h.SeedAsync();
        var failing = new ThrowingStore { Throw = true };
        var id = Guid.NewGuid();

        SubjectErasureReport first = await h.Eraser(stores: [failing])
            .EraseAsync(new(h.A, "staff-1") { ErasureId = id }, default);

        Assert.Equal(SubjectErasureStatus.Incomplete, first.Status);
        Assert.True(first.EventWritten);
        SubjectErasureStoreReport failed = Assert.Single(first.Stores, store =>
            store.Outcome == SubjectErasureOutcome.Failed
        );
        Assert.Equal(SubjectErasureErrors.ParticipantFailed, failed.ErrorCode);
        Assert.Equal(0, await h.AccountRowsAsync(h.KeyA));

        failing.Throw = false;
        SubjectErasureReport retry = await h.Eraser(stores: [failing])
            .EraseAsync(new(h.A, "staff-1") { ErasureId = id }, default);

        Assert.Equal(SubjectErasureStatus.Completed, retry.Status);
        Assert.False(retry.EventWritten);
        Assert.Equal(1, await h.ErasureEventsAsync());
    }

    // O-1: with StopProductsAfterFailure the first failed participant stops
    // the product participants not yet run; Tasselli stores, the identity
    // stage and the mail second pass still run, and a rerun finishes.
    [Fact]
    public async Task AStopAfterFailureLeavesLaterProductsForARerun()
    {
        await using ErasureHarness h = await ErasureHarness.CreateAsync(false);
        await h.SeedAsync();
        var mail = new RecordingParticipant(
            "product.mail",
            SubjectErasureStage.Mail,
            ["mail"]
        );
        var first = new RecordingParticipant(
            "product.first",
            SubjectErasureStage.Product,
            ["orders"]
        )
        {
            Throw = true,
        };
        var later = new RecordingParticipant(
            "product.later",
            SubjectErasureStage.Product,
            ["users", "tokens"]
        );
        var store = new ThrowingStore();
        var options = new SubjectErasureOptions
        {
            StopProductsAfterFailure = true,
        };
        var id = Guid.NewGuid();

        SubjectErasureReport report = await h.Eraser(
                stores: [store],
                participants: [mail, first, later],
                options: options
            )
            .EraseAsync(new(h.A, "staff-1") { ErasureId = id }, default);

        Assert.Equal(SubjectErasureStatus.Incomplete, report.Status);
        Assert.True(report.EventWritten);
        Assert.Equal(0, later.Calls);
        Assert.Equal(2, mail.Calls);
        Assert.Equal(1, store.Calls);
        Assert.Equal(0, await h.AccountRowsAsync(h.KeyA));
        Assert.Equal(
            SubjectErasureErrors.ParticipantFailed,
            report
                .Stores.Single(item => item.Participant == "product.first")
                .ErrorCode
        );
        SubjectErasureStoreReport[] skipped =
        [
            .. report.Stores.Where(item => item.Participant == "product.later"),
        ];
        Assert.Equal(["users", "tokens"], skipped.Select(item => item.Store));
        Assert.All(skipped, item =>
        {
            Assert.Equal(SubjectErasureOutcome.Skipped, item.Outcome);
            Assert.Equal(
                SubjectErasureErrors.ParticipantNotRun,
                item.ErrorCode
            );
        });

        first.Throw = false;
        SubjectErasureReport retry = await h.Eraser(
                stores: [store],
                participants: [mail, first, later],
                options: options
            )
            .EraseAsync(new(h.A, "staff-1") { ErasureId = id }, default);

        Assert.Equal(SubjectErasureStatus.Completed, retry.Status);
        Assert.False(retry.EventWritten);
        Assert.Equal(1, later.Calls);
        Assert.All(retry.Stores, item => Assert.Null(item.ErrorCode));
    }

    // O-1: a store left unreported, an undeclared store and a Mail-stage
    // failure in the first pass all stop the later products; the failing
    // Mail-stage participant still gets its second pass.
    [Fact]
    public async Task EveryKindOfParticipantFailureStopsLaterProducts()
    {
        await using ErasureHarness h = await ErasureHarness.CreateAsync(false);
        var failingMail = new RecordingParticipant(
            "product.mail",
            SubjectErasureStage.Mail,
            ["mail"]
        )
        {
            Throw = true,
        };
        (ISubjectErasureParticipant Failing, string Code)[] cases =
        [
            (
                new ProductParticipant(["users", "orders"], "users"),
                SubjectErasureErrors.StoreNotReported
            ),
            (
                new ProductParticipant(["users"], "elsewhere"),
                SubjectErasureErrors.ParticipantFailed
            ),
            (failingMail, SubjectErasureErrors.ParticipantFailed),
        ];
        foreach ((ISubjectErasureParticipant failing, string code) in cases)
        {
            var later = new RecordingParticipant(
                "product.later",
                SubjectErasureStage.Product,
                ["tokens"]
            );

            SubjectErasureReport report = await h.Eraser(
                    participants: [failing, later],
                    options: new() { StopProductsAfterFailure = true }
                )
                .EraseAsync(new(h.A, "staff-1"), default);

            Assert.Equal(SubjectErasureStatus.Incomplete, report.Status);
            Assert.Contains(report.Stores, item =>
                item.Participant == failing.Name
                && item.Outcome == SubjectErasureOutcome.Failed
                && item.ErrorCode == code
            );
            Assert.Equal(0, later.Calls);
            SubjectErasureStoreReport skipped = Assert.Single(
                report.Stores,
                item => item.Participant == "product.later"
            );
            Assert.Equal(SubjectErasureOutcome.Skipped, skipped.Outcome);
            Assert.Equal(
                SubjectErasureErrors.ParticipantNotRun,
                skipped.ErrorCode
            );
        }
        Assert.Equal(2, failingMail.Calls);
    }

    // A run held back by the stop still reports the rerun a store owes.
    [Fact]
    public async Task AStoppedRunStillOwesTheRerunAStoreAsksFor()
    {
        await using ErasureHarness h = await ErasureHarness.CreateAsync(false);
        var first = new RecordingParticipant(
            "product.first",
            SubjectErasureStage.Product,
            ["orders"]
        )
        {
            Throw = true,
        };
        var later = new RecordingParticipant(
            "product.later",
            SubjectErasureStage.Product,
            ["users"]
        );

        SubjectErasureReport report = await h.Eraser(
                stores: [new DelayingStore()],
                participants: [first, later],
                options: new() { StopProductsAfterFailure = true }
            )
            .EraseAsync(new(h.A, "staff-1"), default);

        Assert.Equal(SubjectErasureStatus.Incomplete, report.Status);
        Assert.Equal(TimeSpan.FromMinutes(1), report.RerunAfter);
        Assert.Equal(0, later.Calls);
        Assert.Equal(
            SubjectErasureErrors.ParticipantNotRun,
            report
                .Stores.Single(item => item.Participant == "product.later")
                .ErrorCode
        );
    }

    [Fact]
    public async Task ByDefaultAFailedParticipantDoesNotStopTheOthers()
    {
        await using ErasureHarness h = await ErasureHarness.CreateAsync(false);
        var first = new RecordingParticipant(
            "product.first",
            SubjectErasureStage.Product,
            ["orders"]
        )
        {
            Throw = true,
        };
        var later = new RecordingParticipant(
            "product.later",
            SubjectErasureStage.Product,
            ["users"]
        );

        SubjectErasureReport report = await h.Eraser(
                participants: [first, later]
            )
            .EraseAsync(new(h.A, "staff-1"), default);

        Assert.Equal(SubjectErasureStatus.Incomplete, report.Status);
        Assert.Equal(1, later.Calls);
        Assert.Equal(
            SubjectErasureOutcome.Done,
            report
                .Stores.Single(item => item.Participant == "product.later")
                .Outcome
        );
    }

    // O-2: a participant sees the store reports of the run before its call;
    // in the second pass they include the identity stage.
    [Fact]
    public async Task ParticipantsSeeTheEarlierStoresOfTheRun()
    {
        await using ErasureHarness h = await ErasureHarness.CreateAsync(false);
        await h.SeedAsync();
        var mail = new RecordingParticipant(
            "product.mail",
            SubjectErasureStage.Mail,
            ["mail"]
        );
        var first = new RecordingParticipant(
            "product.first",
            SubjectErasureStage.Product,
            ["orders"]
        );
        var later = new RecordingParticipant(
            "product.later",
            SubjectErasureStage.Product,
            ["users"]
        );

        SubjectErasureReport report = await h.Eraser(
                stores: [new ThrowingStore()],
                participants: [mail, first, later]
            )
            .EraseAsync(new(h.A, "staff-1"), default);

        Assert.Equal(SubjectErasureStatus.Completed, report.Status);
        Assert.Empty(mail.Seen[0]);
        Assert.Equal(
            [
                "product.mail/mail/Done/1",
                "test.failing/test/Done/0",
                "product.first/orders/Done/1",
            ],
            later.Seen.Single().Select(Line)
        );
        ImmutableArray<SubjectErasureStoreReport> second = mail.Seen[1];
        Assert.Contains(second, item =>
            item.Participant == SubjectErasureNames.Identity
            && item.Store == "authentication_accounts"
        );
        Assert.Equal(
            "product.later/users/Done/1",
            Line(second.Single(item => item.Participant == "product.later"))
        );
        // Every report before the call, in report order; the final report
        // then adds this call's counts to its first-pass entry.
        Assert.Equal(
            report
                .Stores.Take(second.Length)
                .Select(item => item.Participant + "/" + item.Store),
            second.Select(item => item.Participant + "/" + item.Store)
        );
        Assert.Equal(report.Stores.Length, second.Length);

        static string Line(SubjectErasureStoreReport item) =>
            item.Participant
            + "/"
            + item.Store
            + "/"
            + item.Outcome
            + "/"
            + item.Deleted;
    }

    // M-1: the second mail pass keeps what the first pass left: rows pending
    // or unreadable there and its worse outcome stay in the merged report.
    [Fact]
    public async Task TheSecondMailPassKeepsTheFirstPassLeftovers()
    {
        await using ErasureHarness h = await ErasureHarness.CreateAsync(false);
        await h.SeedAsync();
        var mail = new TwoPassMailStore();

        SubjectErasureReport report = await h.Eraser(stores: [mail])
            .EraseAsync(new(h.A, "staff-1"), default);

        Assert.Equal(2, mail.Calls);
        Assert.Equal(SubjectErasureStatus.Incomplete, report.Status);
        SubjectErasureStoreReport merged = Assert.Single(report.Stores, store =>
            store.Store == "test_mail"
        );
        Assert.Equal(SubjectErasureOutcome.Partial, merged.Outcome);
        Assert.Equal(1, merged.Pending);
        Assert.Equal(1, merged.Unreadable);
        Assert.Equal(3, merged.Redacted);
    }

    // Of two mail passes with outcomes of the same severity the second's
    // wins, and the longer rerun either pass asks for is kept.
    [Fact]
    public async Task TheSecondMailPassWinsATieAndTheLongerRerunIsKept()
    {
        await using ErasureHarness h = await ErasureHarness.CreateAsync(false);
        await h.SeedAsync();
        var mail = new ScriptedMailStore(
            new("test.scripted", "test_mail", SubjectErasureOutcome.Failed)
            {
                ErrorCode = "first.pass",
                RerunAfter = TimeSpan.FromMinutes(1),
            },
            new("test.scripted", "test_mail", SubjectErasureOutcome.Failed)
            {
                ErrorCode = "second.pass",
                RerunAfter = TimeSpan.FromMinutes(5),
            }
        );

        SubjectErasureReport report = await h.Eraser(stores: [mail])
            .EraseAsync(new(h.A, "staff-1"), default);

        SubjectErasureStoreReport merged = Assert.Single(report.Stores, store =>
            store.Store == "test_mail"
        );
        Assert.Equal("second.pass", merged.ErrorCode);
        Assert.Equal(TimeSpan.FromMinutes(5), merged.RerunAfter);
        Assert.Equal(TimeSpan.FromMinutes(5), report.RerunAfter);
    }

    // A rerun after zero is no rerun: the run is Completed.
    [Fact]
    public async Task ARerunAfterZeroOwesNoRerun()
    {
        await using ErasureHarness h = await ErasureHarness.CreateAsync(false);
        await h.SeedAsync();
        SubjectErasureStoreReport done = new(
            "test.scripted",
            "test_mail",
            SubjectErasureOutcome.Done
        )
        {
            RerunAfter = TimeSpan.Zero,
        };
        var mail = new ScriptedMailStore(done, done);

        SubjectErasureReport report = await h.Eraser(stores: [mail])
            .EraseAsync(new(h.A, "staff-1"), default);

        Assert.Equal(SubjectErasureStatus.Completed, report.Status);
        Assert.Null(report.RerunAfter);
    }

    // M-2: a registered intent store or action limiter whose rows live
    // outside the identity context fails its table, so the run is not
    // reported Completed; stores over the identity context are erased.
    [Fact]
    public async Task StoresTheIdentityStageCannotReachKeepTheRunIncomplete()
    {
        await using ErasureHarness h = await ErasureHarness.CreateAsync(false);
        await h.SeedAsync();
        var id = Guid.NewGuid();
        await using ServiceProvider elsewhere = new ServiceCollection()
            .AddSingleton<IOneTimeIntentStore>(
                new EfOneTimeIntentStore<DbContext>(null!)
            )
            .AddSingleton<IActionLimiter>(new OtherLimiter())
            .AddSingleton<IAccessContextStore>(h.F.Store)
            .AddSingleton<IOidcLoginIntentStore>(
                new EfOidcLoginIntentStore<DbContext>(null!)
            )
            .AddSingleton<IExternalLoginIntentStore>(new OtherIntentStore())
            .AddSingleton<IActionConfirmationStore>(
                new OtherConfirmationStore()
            )
            .AddSingleton<IRememberedFactorStore>(new OtherRememberedStore())
            .AddSingleton<IAccessPolicyStore>(new OtherAccessPolicyStore())
            .BuildServiceProvider();

        SubjectErasureReport report = await h.Eraser(services: elsewhere)
            .EraseAsync(new(h.A, "staff-1") { ErasureId = id }, default);

        Assert.Equal(SubjectErasureStatus.Incomplete, report.Status);
        foreach (
            string store in new[]
            {
                "one_time_intents",
                "action_limits",
                "authentication_oidc_login_intents",
                "authentication_external_login_intents",
                "authentication_action_confirmations",
                "authentication_remembered_factors",
                "authentication_network_zones",
            }
        )
        {
            SubjectErasureStoreReport failed = report.Stores.Single(item =>
                item.Store == store
            );
            Assert.Equal(SubjectErasureOutcome.Failed, failed.Outcome);
            Assert.Equal(
                SubjectErasureErrors.StoreUnreachable,
                failed.ErrorCode
            );
        }
        Assert.Equal(
            SubjectErasureOutcome.Done,
            report
                .Stores.Single(item =>
                    item.Store == "authentication_access_context"
                )
                .Outcome
        );

        await using ErasureContext scoped = h.F.CreateDbContext();
        await using ServiceProvider own = new ServiceCollection()
            .AddSingleton<IAccessPolicyStore>(
                new EfAccessPolicyStore<ErasureContext>(
                    h.F,
                    AccessPolicyTestSupport.Snapshot(),
                    Options.Create(
                        new InteractiveSessionOptions
                        {
                            Authority = "cloud",
                            ApplicationId = "app",
                        }
                    ),
                    h.F.StateProtector
                )
            )
            .AddSingleton<IActionConfirmationStore>(
                new EfActionConfirmationStore<ErasureContext>(
                    h.F,
                    scoped,
                    Options.Create(new ActionConfirmationStoreOptions()),
                    h.F.StateProtector
                )
            )
            .AddSingleton<IOneTimeIntentStore>(
                new EfOneTimeIntentStore<ErasureContext>(null!)
            )
            .AddSingleton<IOidcLoginIntentStore>(
                new EfOidcLoginIntentStore<ErasureContext>(null!)
            )
            .AddSingleton<IExternalLoginIntentStore>(
                new EfExternalLoginIntentStore<ErasureContext>(null!)
            )
            .BuildServiceProvider();
        SubjectErasureReport retry = await h.Eraser(services: own)
            .EraseAsync(new(h.A, "staff-1") { ErasureId = id }, default);
        Assert.Equal(SubjectErasureStatus.Completed, retry.Status);
    }

    [Fact]
    public async Task ACancelledRunBeforeTheIdentityStageWritesNothingThere()
    {
        await using ErasureHarness h = await ErasureHarness.CreateAsync(false);
        await h.SeedAsync();
        using var cancel = new CancellationTokenSource();
        var participant = new CancellingParticipant(cancel);
        var id = Guid.NewGuid();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            h.Eraser(participants: [participant])
                .EraseAsync(
                    new(h.A, "staff-1") { ErasureId = id },
                    cancel.Token
                )
        );

        Assert.Equal(1, await h.AccountRowsAsync(h.KeyA));
        Assert.Equal(0, await h.ErasureEventsAsync());

        SubjectErasureReport retry = await h.Eraser(
                participants: [new CancellingParticipant(null)]
            )
            .EraseAsync(new(h.A, "staff-1") { ErasureId = id }, default);
        Assert.Equal(SubjectErasureStatus.Completed, retry.Status);
        Assert.True(retry.EventWritten);
        Assert.Equal(0, await h.AccountRowsAsync(h.KeyA));
    }

    [Fact]
    public async Task AnAccountWrittenAgainDuringTheRunIsReported()
    {
        await using ErasureHarness h = await ErasureHarness.CreateAsync(false);
        await h.SeedAsync();
        var recreate = new RecreatingStore(h);

        SubjectErasureReport report = await h.Eraser(stores: [recreate])
            .EraseAsync(new(h.A, "staff-1"), default);

        Assert.True(recreate.Recreated);
        Assert.True(report.AccountRecreated);
        Assert.Equal(SubjectErasureStatus.Incomplete, report.Status);
        Assert.All(report.Stores, store =>
            Assert.NotEqual(SubjectErasureOutcome.Failed, store.Outcome)
        );
    }

    // G-4: a declared store the participant left out is Failed with
    // Erasure.StoreNotReported, never assumed Done; a participant that
    // reports every declared store completes.
    [Fact]
    public async Task AProductParticipantReportsOnlyItsDeclaredStores()
    {
        await using ErasureHarness h = await ErasureHarness.CreateAsync(false);
        var honest = new ProductParticipant(["users", "orders"], "users");
        var liar = new ProductParticipant(["users"], "elsewhere");

        SubjectErasureReport report = await h.Eraser(
                participants: [honest, liar]
            )
            .EraseAsync(new(h.A, "staff-1"), default);

        Assert.Equal(SubjectErasureStatus.Incomplete, report.Status);
        Assert.Equal(
            ["users", "orders"],
            report
                .Stores.Where(store => store.Participant == "product.honest")
                .Select(store => store.Store)
        );
        Assert.Equal(
            1,
            report
                .Stores.Single(store =>
                    store.Participant == "product.honest"
                    && store.Store == "users"
                )
                .Deleted
        );
        Assert.Equal(
            SubjectErasureOutcome.Failed,
            report
                .Stores.Single(store => store.Participant == "product.liar")
                .Outcome
        );
        SubjectErasureStoreReport silent = report.Stores.Single(store =>
            store.Participant == "product.honest" && store.Store == "orders"
        );
        Assert.Equal(SubjectErasureOutcome.Failed, silent.Outcome);
        Assert.Equal(SubjectErasureErrors.StoreNotReported, silent.ErrorCode);
        SubjectErasureRequest seen = Assert.Single(honest.Requests);
        Assert.Equal("staff-1", seen.ActorKey);
        Assert.Equal(h.A, seen.Subject);

        SubjectErasureReport complete = await h.Eraser(
                participants: [new ProductParticipant(["users"], "users")]
            )
            .EraseAsync(new(h.A, "staff-1"), default);

        Assert.Equal(SubjectErasureStatus.Completed, complete.Status);
        Assert.Equal(
            SubjectErasureOutcome.Done,
            complete
                .Stores.Single(store => store.Participant == "product.honest")
                .Outcome
        );
    }

    // Test 9: a decoy answers exactly as a subject with nothing to erase,
    // keeps every row, writes the event and queues one signal.
    [Fact]
    public async Task ADecoyRunAnswersAsASubjectWithNothingToErase()
    {
        await using ErasureHarness h = await ErasureHarness.CreateAsync(false);
        await h.SeedAsync();
        var catalog = new FakeDecoyCatalog();
        Guid entry = catalog.AddAccount(h.A, "decoy-a@example.invalid").Id;
        var signals = new RecordingSignalWriter();
        var product = new ProductParticipant(["users"], "users");
        string before = await h.SnapshotAsync(withAudit: false);

        var stop = new SubjectErasureOptions
        {
            StopProductsAfterFailure = true,
        };
        SubjectErasureReport decoy = await h.Eraser(
                catalog: catalog,
                signals: signals,
                participants: [product],
                options: stop
            )
            .EraseAsync(
                new(h.A, "staff-1")
                {
                    Logins = ["decoy-a@example.invalid"],
                    PreviewTexts = ["Al", "Ada Lovelace"],
                },
                default
            );

        Assert.Equal(before, await h.SnapshotAsync(withAudit: false));
        Assert.Empty(product.Requests);
        Assert.True(decoy.EventWritten);
        Assert.False(decoy.AccountRecreated);
        SecuritySignal signal = Assert.Single(signals.Signals);
        Assert.Equal(SecurityRules.DecoyErasureAttempt, signal.Rule);
        Assert.Equal(SecuritySeverity.High, signal.Severity);
        Assert.Equal(entry, signal.DecoyEntryId);
        Assert.Equal(decoy.ErasureId.ToString("D"), signal.Detail);
        Assert.Null(signal.ActorKey);
        Assert.Null(signal.SourcePartition);
        Assert.Null(signal.SubjectKey);

        // A subject with nothing to erase and as many audit rows.
        var empty = new AuthenticationSubject("cloud", TestUserIds.Of("empty"));
        int kept = decoy
            .Stores.Single(store => store.Store == "authentication_audit")
            .Kept;
        for (int i = 0; i < kept; i++)
        {
            await h.F.Store.RecordLoginFailureAsync(
                "cloud",
                empty,
                "Authentication.EmailLinkRejected",
                h.F.Clock.GetUtcNow(),
                default
            );
        }
        SubjectErasureReport real = await h.Eraser(
                catalog: catalog,
                signals: signals,
                participants: [new ProductParticipant(["users"], "users", 0)],
                options: stop
            )
            .EraseAsync(
                new(empty, "staff-1") { PreviewTexts = ["Al", "Ada Lovelace"] },
                default
            );

        Assert.Equal(real.Status, decoy.Status);
        Assert.Equal(Shape(real), Shape(decoy));
        Assert.Equal(real.RerunAfter, decoy.RerunAfter);
        Assert.Equal(real.LoginsSkipped, decoy.LoginsSkipped);
        Assert.Equal(1, decoy.PreviewTextsSkipped);
        Assert.Equal(real.PreviewTextsSkipped, decoy.PreviewTextsSkipped);
        Assert.Equal(real.AccountRecreated, decoy.AccountRecreated);
        Assert.Equal(SubjectErasureStatus.Completed, decoy.Status);
        Assert.Single(signals.Signals);
    }

    [Fact]
    public async Task ACatalogThatCannotConfirmEndsTheRunWithNothingTouched()
    {
        await using ErasureHarness h = await ErasureHarness.CreateAsync(false);
        await h.SeedAsync();
        string before = await h.SnapshotAsync();
        foreach (
            IDecoyCatalog catalog in new IDecoyCatalog[]
            {
                new FakeDecoyCatalog { Unavailable = true },
                new ThrowingDecoyCatalog(),
            }
        )
        {
            SubjectErasureReport report = await h.Eraser(catalog: catalog)
                .EraseAsync(new(h.A, "staff-1"), default);

            Assert.Equal(SubjectErasureStatus.Incomplete, report.Status);
            SubjectErasureStoreReport store = Assert.Single(report.Stores);
            Assert.Equal("tasselli.decoys", store.Participant);
            Assert.Equal(SubjectErasureOutcome.Failed, store.Outcome);
            Assert.Equal(
                SubjectErasureErrors.ParticipantFailed,
                store.ErrorCode
            );
            Assert.False(report.EventWritten);
        }
        Assert.Equal(before, await h.SnapshotAsync());
    }

    // L-2: a login check that throws ends the run unavailable instead of
    // dropping the subject's address or login from the request silently.
    [Fact]
    public async Task ALoginCheckThatThrowsEndsTheRunWithNothingTouched()
    {
        await using ErasureHarness h = await ErasureHarness.CreateAsync(false);
        await h.SeedAsync();
        string before = await h.SnapshotAsync();

        SubjectErasureReport report = await h.Eraser(
                catalog: new FakeDecoyCatalog { LoginCheckThrows = true }
            )
            .EraseAsync(
                new(h.A, "staff-1") { MailAddresses = ["ada@example.invalid"] },
                default
            );

        Assert.Equal(SubjectErasureStatus.Incomplete, report.Status);
        SubjectErasureStoreReport store = Assert.Single(report.Stores);
        Assert.Equal("tasselli.decoys", store.Participant);
        Assert.Equal(SubjectErasureOutcome.Failed, store.Outcome);
        Assert.False(report.EventWritten);
        Assert.Equal(before, await h.SnapshotAsync());
    }

    // Tests 22 to 27: the gate confirms only an exact committed claim, and
    // every other answer refuses before any write.
    [Fact]
    public async Task TheGateConfirmsOnlyAnExactCommittedClaim()
    {
        await using ErasureHarness h = await ErasureHarness.CreateAsync(false);
        await h.SeedAsync();
        string before = await h.SnapshotAsync();
        var id = Guid.NewGuid();
        Func<SubjectErasureClaim?>[] refused =
        [
            () => null,
            () =>
                new("cloud", h.B.UserId, id, SubjectErasureClaimState.Erasing),
            () =>
                new("other", h.A.UserId, id, SubjectErasureClaimState.Erasing),
            () =>
                new(
                    "cloud",
                    h.A.UserId,
                    Guid.NewGuid(),
                    SubjectErasureClaimState.Erasing
                ),
            () => new("cloud", h.A.UserId, id, (SubjectErasureClaimState)0),
            () => throw new InvalidOperationException("secret gate text"),
        ];
        foreach (Func<SubjectErasureClaim?> answer in refused)
        {
            var gate = new TestGate(answer);
            SubjectErasureReport report = await h.Eraser(gate: gate)
                .EraseAsync(new(h.A, "staff-1") { ErasureId = id }, default);

            Assert.Equal(SubjectErasureStatus.Refused, report.Status);
            Assert.Equal(SubjectErasureErrors.NotConfirmed, report.ErrorCode);
            Assert.Empty(report.Stores);
            Assert.DoesNotContain("secret", JsonSerializer.Serialize(report));
            Assert.Equal((h.A, id), Assert.Single(gate.Calls));
        }
        Assert.Equal(before, await h.SnapshotAsync());

        SubjectErasureReport erasing = await h.Eraser(
                gate: new TestGate(() =>
                    new(
                        "cloud",
                        h.A.UserId,
                        id,
                        SubjectErasureClaimState.Erasing
                    )
                )
            )
            .EraseAsync(new(h.A, "staff-1") { ErasureId = id }, default);
        Assert.Equal(SubjectErasureStatus.Completed, erasing.Status);
        Assert.True(erasing.EventWritten);

        // The detection rerun after the product marked the request Erased.
        SubjectErasureReport erased = await h.Eraser(
                gate: new TestGate(() =>
                    new(
                        "cloud",
                        h.A.UserId,
                        id,
                        SubjectErasureClaimState.Erased
                    )
                )
            )
            .EraseAsync(new(h.A, "staff-1") { ErasureId = id }, default);
        Assert.Equal(SubjectErasureStatus.Completed, erased.Status);
        Assert.False(erased.EventWritten);
        Assert.Equal(1, await h.ErasureEventsAsync());
    }

    [Fact]
    public async Task AGateThatTimesOutOrIsCancelledRefusesOrCancels()
    {
        await using ErasureHarness h = await ErasureHarness.CreateAsync(false);
        await h.SeedAsync();
        string before = await h.SnapshotAsync();
        var entered = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        var release = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        var slow = new TestGate(
            () =>
                new(
                    "cloud",
                    h.A.UserId,
                    Guid.Empty,
                    SubjectErasureClaimState.Erasing
                ),
            () => release.Task
        );

        try
        {
            SubjectErasureReport report = await h.Eraser(
                    gate: slow,
                    options: new() { GateTimeout = TimeSpan.FromSeconds(1) }
                )
                .EraseAsync(new(h.A, "staff-1"), default);
            Assert.Equal(SubjectErasureErrors.NotConfirmed, report.ErrorCode);

            var cancelGate = new TestGate(
                () => null,
                () =>
                {
                    entered.TrySetResult();
                    return release.Task;
                }
            );
            using var cancel = new CancellationTokenSource();
            Task<SubjectErasureReport> erasing = h.Eraser(gate: cancelGate)
                .EraseAsync(new(h.A, "staff-1"), cancel.Token);
            await entered.Task.WaitAsync(TimeSpan.FromSeconds(10));
            await cancel.CancelAsync();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
                erasing
            );
        }
        finally
        {
            release.TrySetResult();
        }
        Assert.Equal(before, await h.SnapshotAsync());
    }

    // Uniform with Q-E3: a decoy without a claim answers as a real subject
    // without a claim, and no signal is queued.
    [Fact]
    public async Task ADecoyWithAGateAndNoClaimIsRefusedAsAnySubject()
    {
        await using ErasureHarness h = await ErasureHarness.CreateAsync(false);
        await h.SeedAsync();
        var catalog = new FakeDecoyCatalog();
        catalog.AddAccount(h.A, "decoy-a@example.invalid");
        var signals = new RecordingSignalWriter();

        SubjectErasureReport report = await h.Eraser(
                gate: new TestGate(() => null),
                catalog: catalog,
                signals: signals
            )
            .EraseAsync(new(h.A, "staff-1"), default);

        Assert.Equal(SubjectErasureErrors.NotConfirmed, report.ErrorCode);
        Assert.Empty(signals.Signals);
        Assert.Equal(0, catalog.Refreshes);
    }

    [Fact]
    public async Task UnreadableChallengesAreCountedAndLeaveTheRunIncomplete()
    {
        await using ErasureHarness h = await ErasureHarness.CreateAsync(false);
        await h.SeedAsync();
        await using (ErasureContext context = h.F.CreateDbContext())
        {
            context.Add(
                new AuthenticationChallengeRecord
                {
                    Key = new string('c', 64),
                    CreatedUtcTicks = h.F.Clock.GetUtcNow().UtcTicks,
                    ExpiresUtcTicks = h
                        .F.Clock.GetUtcNow()
                        .AddMinutes(5)
                        .UtcTicks,
                    ProtectedPayload = "not a payload",
                }
            );
            await context.SaveChangesAsync();
        }

        SubjectErasureReport report = await h.Eraser()
            .EraseAsync(new(h.A, "staff-1"), default);

        Assert.Equal(SubjectErasureStatus.Incomplete, report.Status);
        Assert.Equal(
            1,
            report
                .Stores.Single(store =>
                    store.Store == "authentication_challenges"
                )
                .Unreadable
        );
        Assert.Equal(0, await h.AccountRowsAsync(h.KeyA));
    }

    // More rows than one scan page: every page after the first starts past
    // the last key of the one before.
    [Fact]
    public async Task ChallengesBeyondTheFirstPageAreScanned()
    {
        await using ErasureHarness h = await ErasureHarness.CreateAsync(false);
        await h.SeedAsync();
        long now = h.F.Clock.GetUtcNow().UtcTicks;
        await using (ErasureContext context = h.F.CreateDbContext())
        {
            for (int i = 0; i < 201; i++)
            {
                context.Add(
                    new AuthenticationChallengeRecord
                    {
                        Key = AuthenticationRules.Hash("unreadable-" + i),
                        CreatedUtcTicks = now,
                        ExpiresUtcTicks = h
                            .F.Clock.GetUtcNow()
                            .AddMinutes(5)
                            .UtcTicks,
                        ProtectedPayload = "not a payload",
                    }
                );
            }
            await context.SaveChangesAsync();
        }

        SubjectErasureReport report = await h.Eraser()
            .EraseAsync(new(h.A, "staff-1"), default);

        Assert.Equal(
            201,
            report
                .Stores.Single(store =>
                    store.Store == "authentication_challenges"
                )
                .Unreadable
        );
        Assert.Equal(0, await h.ChallengesOfAsync(h.A));
    }

    // An access context row is keyed by an account key of at most 64
    // characters; a longer actor key owns none.
    [Fact]
    public async Task AnActorKeyOfSixtyFourCharactersHasItsAccessContextErased()
    {
        await using ErasureHarness h = await ErasureHarness.CreateAsync(false);
        await h.SeedAsync();
        string longest = new('k', 64);
        string longer = new('k', 65);
        long now = h.F.Clock.GetUtcNow().UtcTicks;
        await using (ErasureContext context = h.F.CreateDbContext())
        {
            foreach (string owner in new[] { longest, longer })
            {
                context.Add(
                    new AuthenticationAccessContextRecord
                    {
                        AuditId = Guid.NewGuid(),
                        AccountKey = owner,
                        OccurredUtcTicks = now,
                        ProtectedContext = "context",
                        Commitment = new string('0', 64),
                        ExpiresUtcTicks = now + TimeSpan.FromDays(1).Ticks,
                    }
                );
            }
            await context.SaveChangesAsync();
        }

        await h.Eraser()
            .EraseAsync(
                new(h.A, "staff-1") { ActorKeys = [longest, longer] },
                default
            );

        await using ErasureContext after = h.F.CreateDbContext();
        Assert.Equal(
            longer,
            Assert.Single(
                await after
                    .Set<AuthenticationAccessContextRecord>()
                    .Where(row =>
                        row.AccountKey == longest || row.AccountKey == longer
                    )
                    .Select(row => row.AccountKey)
                    .ToArrayAsync()
            )
        );
    }

    // A block author key is at most 64 characters too, so an actor key of
    // that length is removed from the blocks it wrote.
    [Fact]
    public async Task AnActorKeyOfSixtyFourCharactersIsRemovedFromItsBlocks()
    {
        await using ErasureHarness h = await ErasureHarness.CreateAsync(false);
        await h.SeedAsync();
        string longest = new('k', 64);
        long now = h.F.Clock.GetUtcNow().UtcTicks;
        await using (ErasureContext context = h.F.CreateDbContext())
        {
            context.Add(
                ErasureHarness.Block(
                    "by-longest",
                    longest,
                    now,
                    now + TimeSpan.FromDays(1).Ticks
                )
            );
            await context.SaveChangesAsync();
        }

        await h.Eraser()
            .EraseAsync(new(h.A, "staff-1") { ActorKeys = [longest] }, default);

        Assert.Null((await h.BlockAuthorsAsync())["by-longest"]);
    }

    // Only a runtime block loses its author key; any other row of the zone
    // table is left as it is.
    [Fact]
    public async Task OnlyBlockRowsLoseTheErasedAuthorKey()
    {
        await using ErasureHarness h = await ErasureHarness.CreateAsync(false);
        await h.SeedAsync();
        NetworkZoneRecord zone = ErasureHarness.Block(
            "erased-author-zone",
            h.KeyA,
            h.F.Clock.GetUtcNow().UtcTicks,
            0
        );
        zone.TenantId = "tenant-1";
        zone.Kind = "zone";
        zone.ExpiresUtcTicks = null;
        await using (ErasureContext context = h.F.CreateDbContext())
        {
            context.Add(zone);
            await context.SaveChangesAsync();
        }

        await h.Eraser().EraseAsync(new(h.A, "staff-1"), default);

        await using ErasureContext after = h.F.CreateDbContext();
        NetworkZoneRecord kept = await after
            .Set<NetworkZoneRecord>()
            .AsNoTracking()
            .SingleAsync(row => row.ZoneId == "erased-author-zone");
        Assert.Equal(h.KeyA, kept.AuthorKey);
        Assert.Equal(1, kept.Version);
    }

    // A resolver answer that names no valid subject owns no account, so
    // the login belongs to someone else and keeps its limits.
    [Fact]
    public async Task ALoginResolvedToAnInvalidSubjectKeepsItsAttemptLimits()
    {
        await using ErasureHarness h = await ErasureHarness.CreateAsync(false);
        await h.SeedAsync();
        await h.AddLoginLimitsAsync("broken@example.invalid");
        var resolver = new LoginOwners(
            new() { ["broken@example.invalid"] = new("cloud", Guid.Empty) }
        );
        await using ServiceProvider services = new ServiceCollection()
            .AddSingleton<IAuthenticationAccountResolver>(resolver)
            .BuildServiceProvider();

        SubjectErasureReport report = await h.Eraser(services: services)
            .EraseAsync(
                new(h.A, "staff-1") { Logins = ["broken@example.invalid"] },
                default
            );

        Assert.Equal(SubjectErasureStatus.Completed, report.Status);
        Assert.Equal(1, report.LoginsSkipped);
        Assert.NotEqual(
            0,
            await h.LoginLimitRowsAsync("broken@example.invalid")
        );
    }

    // Under a case-insensitive collation the query also returns an intent
    // of another spelling; only an ordinal match of both fields proves the
    // legacy pair.
    [Fact]
    public async Task ALegacyIntentOfAnotherSpellingProvesNothing()
    {
        string path = System.IO.Path.Combine(
            System.IO.Path.GetTempPath(),
            "tasselli-nocase-" + Guid.NewGuid().ToString("N") + ".db"
        );
        var factory = new CaseInsensitiveFactory(
            new DbContextOptionsBuilder<CaseInsensitiveContext>()
                .UseSqlite("Data Source=" + path + ";Pooling=False")
                .Options
        );
        try
        {
            await using (
                CaseInsensitiveContext context = factory.CreateDbContext()
            )
            {
                await context.Database.EnsureCreatedAsync();
                context.Add(
                    new OneTimeIntentRecord
                    {
                        Id = Guid.NewGuid(),
                        Purpose = "password-reset",
                        Authority = "cloud",
                        UserId = "legacy-user-1",
                        TokenHash = AuthenticationRules.Hash("intent"),
                        CreatedUtcTicks = 1,
                        ExpiresUtcTicks = 2,
                    }
                );
                await context.SaveChangesAsync();
            }
            var store = new EfStrongAuthenticationStore<CaseInsensitiveContext>(
                factory,
                new DataProtectionAuthenticationStateProtector(
                    new EphemeralDataProtectionProvider()
                )
            );

            LegacySubjectBinding exact = await store.BindLegacySubjectAsync(
                "cloud",
                "legacy-user-1",
                AuthenticationRules.LegacySubjectKey("cloud", "legacy-user-1"),
                null,
                default
            );
            LegacySubjectBinding other = await store.BindLegacySubjectAsync(
                "cloud",
                "LEGACY-User-1",
                AuthenticationRules.LegacySubjectKey("cloud", "LEGACY-User-1"),
                null,
                default
            );

            Assert.Equal(LegacySubjectProof.Proven, exact.Proof);
            Assert.Equal(LegacySubjectProof.NothingFound, other.Proof);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void TheReportAndTheRequestAreRedacted()
    {
        var request = new SubjectErasureRequest(
            new("cloud", TestUserIds.Of("user-1")),
            "staff-1"
        )
        {
            Logins = ["a@example.invalid"],
            MailAddresses = ["a@example.invalid"],
        };
        var store = new SubjectErasureStoreReport(
            "tasselli.mail",
            "mail_outbox",
            SubjectErasureOutcome.Done
        );
        var report = new SubjectErasureReport(
            request.ErasureId,
            SubjectErasureStatus.Completed,
            DateTimeOffset.UnixEpoch,
            DateTimeOffset.UnixEpoch,
            [store]
        );
        Assert.Equal("[subject erasure request]", request.ToString());
        Assert.Equal("[subject erasure report]", report.ToString());
        Assert.Equal("[subject erasure store report]", store.ToString());
        Assert.DoesNotContain("example", JsonSerializer.Serialize(report));
    }

    [Fact]
    public async Task TheDigestHelperFindsTheRowsTheLimiterWrites()
    {
        await using ErasureHarness h = await ErasureHarness.CreateAsync(false);
        await using ErasureContext context = h.F.CreateDbContext();
        await using IDbContextTransaction transaction =
            await context.Database.BeginTransactionAsync();
        var limiter = new EfActionLimiter<ErasureContext>(context, h.Limits);
        var key = new Tasselli.Application.Security.ActionLimits.ActionLimitKey(
            "password.reauth",
            h.KeyA,
            TimeSpan.FromMinutes(15),
            5
        );
        Assert.True(
            (
                await limiter.TryAcquireAsync([key], h.F.Clock.GetUtcNow())
            ).IsSuccess
        );
        await transaction.CommitAsync();

        string digest = ActionLimitDigest.KeyHash(
            [.. h.Limits.PartitionKey],
            key.Name,
            key.Window.Ticks,
            key.Partition
        );
        Assert.True(
            await context
                .Set<ActionLimitRecord>()
                .AnyAsync(row => row.KeyHash == digest)
        );
    }

    // The zone test limit row under a configured window, not the default:
    // the erasure reads AccessLimitOptions from the host.
    [Fact]
    public async Task TheZoneTestLimitRowGoesUnderTheConfiguredWindow()
    {
        await using ErasureHarness h = await ErasureHarness.CreateAsync(false);
        var access = new AccessLimitOptions
        {
            ZoneTestLimit = new(TimeSpan.FromMinutes(5), 7),
        };
        var key = new ActionLimitKey(
            AccessLimitOptions.ZoneTestKey,
            h.KeyA,
            access.ZoneTestLimit.Window,
            access.ZoneTestLimit.Max
        );
        string digest = ActionLimitDigest.KeyHash(
            [.. h.Limits.PartitionKey],
            key.Name,
            key.Window.Ticks,
            key.Partition
        );
        await using (ErasureContext context = h.F.CreateDbContext())
        {
            await using IDbContextTransaction transaction =
                await context.Database.BeginTransactionAsync();
            Assert.True(
                (
                    await new EfActionLimiter<ErasureContext>(
                        context,
                        h.Limits
                    ).TryAcquireAsync([key], h.F.Clock.GetUtcNow())
                ).IsSuccess
            );
            await transaction.CommitAsync();
        }
        await using ServiceProvider services = new ServiceCollection()
            .AddSingleton(Options.Create(access))
            .BuildServiceProvider();

        SubjectErasureReport report = await h.Eraser(services: services)
            .EraseAsync(new(h.A, "staff-1"), default);

        Assert.Equal(SubjectErasureStatus.Completed, report.Status);
        await using ErasureContext after = h.F.CreateDbContext();
        Assert.False(
            await after
                .Set<ActionLimitRecord>()
                .AnyAsync(row => row.KeyHash == digest)
        );
    }

    // The same for the email confirmation account limit: the erasure reads
    // TasselliEmailConfirmationOptions from the host.
    [Fact]
    public async Task TheEmailConfirmationLimitRowGoesUnderTheConfiguredWindow()
    {
        await using ErasureHarness h = await ErasureHarness.CreateAsync(false);
        var confirmation = new TasselliEmailConfirmationOptions
        {
            AccountLimits = [new(TimeSpan.FromMinutes(7), 4)],
        };
        var key = new ActionLimitKey(
            "email-confirmation.account",
            h.KeyA,
            TimeSpan.FromMinutes(7),
            4
        );
        string digest = ActionLimitDigest.KeyHash(
            [.. h.Limits.PartitionKey],
            key.Name,
            key.Window.Ticks,
            key.Partition
        );
        await using (ErasureContext context = h.F.CreateDbContext())
        {
            await using IDbContextTransaction transaction =
                await context.Database.BeginTransactionAsync();
            Assert.True(
                (
                    await new EfActionLimiter<ErasureContext>(
                        context,
                        h.Limits
                    ).TryAcquireAsync([key], h.F.Clock.GetUtcNow())
                ).IsSuccess
            );
            await transaction.CommitAsync();
        }
        await using ServiceProvider services = new ServiceCollection()
            .AddSingleton(Options.Create(confirmation))
            .BuildServiceProvider();

        SubjectErasureReport report = await h.Eraser(services: services)
            .EraseAsync(new(h.A, "staff-1"), default);

        Assert.Equal(SubjectErasureStatus.Completed, report.Status);
        await using ErasureContext after = h.F.CreateDbContext();
        Assert.False(
            await after
                .Set<ActionLimitRecord>()
                .AnyAsync(row => row.KeyHash == digest)
        );
    }

    // The limits of device keys, their approvals and their wake-ups.
    [Fact]
    public async Task TheDeviceKeyLimitRowsGoUnderTheConfiguredWindows()
    {
        await using ErasureHarness h = await ErasureHarness.CreateAsync(false);
        var window = TimeSpan.FromMinutes(7);
        ActionLimitKey[] keys =
        [
            new("device-key.enroll.subject", h.KeyA, window, 4),
            new("device-key-approval.begin.subject", h.KeyA, window, 4),
            new("device-key-approval.wake.subject", h.KeyA, window, 4),
            // Of the other subject: it stays.
            new("device-key-approval.wake.subject", h.KeyB, window, 4),
        ];
        await using (ErasureContext context = h.F.CreateDbContext())
        {
            await using IDbContextTransaction transaction =
                await context.Database.BeginTransactionAsync();
            Assert.True(
                (
                    await new EfActionLimiter<ErasureContext>(
                        context,
                        h.Limits
                    ).TryAcquireAsync(keys, h.F.Clock.GetUtcNow())
                ).IsSuccess
            );
            await transaction.CommitAsync();
        }
        await using ServiceProvider services = new ServiceCollection()
            .AddSingleton(
                Options.Create(
                    new DeviceKeyOptions { EnrollmentLimit = new(window, 4) }
                )
            )
            .AddSingleton(
                Options.Create(
                    new DeviceKeyApprovalOptions { BeginLimit = new(window, 4) }
                )
            )
            .AddSingleton(
                Options.Create(
                    new ApprovalPushOptions { WakeLimit = new(window, 4) }
                )
            )
            .BuildServiceProvider();

        SubjectErasureReport report = await h.Eraser(services: services)
            .EraseAsync(new(h.A, "staff-1"), default);

        Assert.Equal(SubjectErasureStatus.Completed, report.Status);
        await using ErasureContext after = h.F.CreateDbContext();
        Assert.Equal(
            [
                ActionLimitDigest.KeyHash(
                    [.. h.Limits.PartitionKey],
                    keys[3].Name,
                    window.Ticks,
                    h.KeyB
                ),
            ],
            await after
                .Set<ActionLimitRecord>()
                .Select(row => row.KeyHash)
                .ToListAsync()
        );
    }

    [Fact]
    public void RegistrationRequiresTheIdentityStageAndRefusesTheReservedStage()
    {
        var missing = new ServiceCollection();
        missing.AddTasselliSubjectErasure();
        using (ServiceProvider provider = missing.BuildServiceProvider())
        {
            Assert.Throws<OptionsValidationException>(() =>
                provider
                    .GetRequiredService<IOptions<SubjectErasureOptions>>()
                    .Value
            );
        }

        var reserved = new ServiceCollection();
        reserved.AddTasselliSubjectErasure();
        reserved.AddScoped<ISubjectErasureIdentity, NoIdentity>();
        reserved.AddTasselliSubjectErasureParticipant<ReservedParticipant>();
        using (ServiceProvider provider = reserved.BuildServiceProvider())
        {
            OptionsValidationException error =
                Assert.Throws<OptionsValidationException>(() =>
                    provider
                        .GetRequiredService<IOptions<SubjectErasureOptions>>()
                        .Value
                );
            Assert.Contains("reserved Identity stage", error.Message);
        }

        var valid = new ServiceCollection();
        valid.AddTasselliSubjectErasure();
        valid.AddScoped<ISubjectErasureIdentity, NoIdentity>();
        using (ServiceProvider provider = valid.BuildServiceProvider())
        {
            Assert.NotNull(
                provider
                    .GetRequiredService<IOptions<SubjectErasureOptions>>()
                    .Value
            );
        }
    }

    [Fact]
    public void TheGateRegistrationReplacesAnEarlierGate()
    {
        var services = new ServiceCollection();
        services.AddSingleton<ISubjectErasureGate>(new TestGate(() => null));
        services.AddTasselliSubjectErasureGate<TestGate>();

        ServiceDescriptor gate = Assert.Single(services, descriptor =>
            descriptor.ServiceType == typeof(ISubjectErasureGate)
        );
        Assert.Equal(typeof(TestGate), gate.ImplementationType);
        Assert.Equal(ServiceLifetime.Scoped, gate.Lifetime);
    }

    [Fact]
    public async Task ALegacyDecoyRunQueuesOneSignalAndOnlyProbes()
    {
        const string legacy = "legacy-decoy";
        var entry = Guid.NewGuid();
        var identity = new LegacyIdentity();
        var signals = new RecordingSignalWriter();
        var request = new LegacySubjectErasureRequest(
            "cloud",
            legacy,
            TestUserIds.Of("replacement"),
            null,
            "staff-1"
        );
        var eraser = new LegacySubjectEraser(
            identity,
            [],
            new ConfirmingAuthorizer(),
            Options.Create(
                new StrongAuthenticationOptions { Authority = "cloud" }
            ),
            Options.Create(new SubjectErasureOptions()),
            new ManualClock(),
            new LegacyDecoyCatalog(
                AuthenticationRules.LegacySubjectKey("cloud", legacy),
                entry
            ),
            signals
        );

        SubjectErasureReport report = await eraser.EraseLegacyAsync(
            request,
            default
        );

        Assert.Equal(SubjectErasureStatus.Completed, report.Status);
        Assert.True(Assert.Single(identity.Erased).Probe);
        SecuritySignal signal = Assert.Single(signals.Signals);
        Assert.Equal(SecurityRules.DecoyErasureAttempt, signal.Rule);
        Assert.Equal(SecuritySeverity.High, signal.Severity);
        Assert.Equal(entry, signal.DecoyEntryId);
        Assert.Equal(request.ErasureId.ToString("D"), signal.Detail);
    }

    // Test 16: a resolver that maps the subject key to a tenant puts the
    // event in that tenant's chain, and both chains verify.
    [Fact]
    public async Task TheEventLandsInTheSubjectsPartitionedChain()
    {
        await using ErasureHarness h = await ErasureHarness.CreateAsync(
            false,
            new AccessChainTests.SubjectPartitionResolver()
        );
        await h.SeedAsync();

        SubjectErasureReport report = await h.Eraser()
            .EraseAsync(new(h.A, "staff-1"), default);

        string chain = "Access:p-" + h.KeyA[..8];
        Assert.Equal(chain, (await h.F.ChainAsync(report.ErasureId)).ChainId);
        await h.F.SealAsync(chain);
        Assert.True((await h.F.VerifyAsync(chain)).IsValid);
        string other = "Access:p-" + h.KeyB[..8];
        await h.F.SealAsync(other);
        Assert.True((await h.F.VerifyAsync(other)).IsValid);
    }

    [Fact]
    public async Task TheRegisteredStackResolvesAndErases()
    {
        await using ErasureHarness h = await ErasureHarness.CreateAsync(false);
        await h.SeedAsync();
        var services = new ServiceCollection();
        services.AddSingleton<IDbContextFactory<ErasureContext>>(h.F);
        services.AddSingleton(h.F.StateProtector);
        services.AddSingleton<TimeProvider>(h.F.Clock);
        services.AddStrongAuthenticationStore<ErasureContext>();
        services.AddTasselliSubjectErasure();
        services.AddTasselliIdentityErasure<ErasureContext>();
        services.AddTasselliSubjectErasureParticipant<RegisteredParticipant>();
        await using ServiceProvider provider = services.BuildServiceProvider(
            new ServiceProviderOptions
            {
                ValidateScopes = true,
                ValidateOnBuild = true,
            }
        );
        Assert.NotNull(
            provider.GetRequiredService<IOptions<SubjectErasureOptions>>().Value
        );
        await using AsyncServiceScope scope = provider.CreateAsyncScope();

        SubjectErasureReport report = await scope
            .ServiceProvider.GetRequiredService<ISubjectEraser>()
            .EraseAsync(new(h.A, "staff-1"), default);

        Assert.Equal(SubjectErasureStatus.Completed, report.Status);
        Assert.True(report.EventWritten);
        Assert.Contains(report.Stores, store =>
            store.Participant == "product.registered"
        );
        Assert.Equal(0, await h.AccountRowsAsync(h.KeyA));
    }

    private static async Task ErasesTheSubject(bool postgres)
    {
        await using ErasureHarness h = await ErasureHarness.CreateAsync(
            postgres
        );
        ErasureSeed seed = await h.SeedAsync();
        // L-4: the chain is sealed over the seeded rows first, so the run
        // deletes rows a sealed chain already covers.
        await h.F.SealAsync();
        Assert.True((await h.F.VerifyAsync()).IsValid);
        await using (ErasureContext context = h.F.CreateDbContext())
        {
            // Access context rows of A whose events the sealed chain covers.
            Guid[] chained = await context
                .Set<AuthenticationAuditChainRecord>()
                .Select(row => row.AuditId)
                .ToArrayAsync();
            Guid[] contexts = await context
                .Set<AuthenticationAccessContextRecord>()
                .Where(row => row.AccountKey == h.KeyA)
                .Select(row => row.AuditId)
                .ToArrayAsync();
            Assert.Contains(contexts, chained.Contains);
        }
        string other = await h.OtherSubjectSnapshotAsync();

        SubjectErasureReport report = await h.Eraser()
            .EraseAsync(
                new(h.A, "staff-1")
                {
                    ActorKeys = ["staff-a"],
                    Logins = [" A@Example.invalid "],
                },
                default
            );

        Assert.Equal(SubjectErasureStatus.Completed, report.Status);
        Assert.True(report.EventWritten);
        Assert.False(report.AccountRecreated);
        int Deleted(string store) =>
            report.Stores.Single(item => item.Store == store).Deleted;
        Assert.Equal(seed.Sessions, Deleted("interactive_sessions"));
        Assert.Equal(seed.Tokens, Deleted("interactive_session_tokens"));
        Assert.Equal(1, Deleted("authentication_login_continuations"));
        Assert.Equal(1, Deleted("authentication_oidc_login_intents"));
        Assert.Equal(1, Deleted("authentication_external_login_intents"));
        Assert.Equal(1, Deleted("authentication_passwords"));
        Assert.Equal(1, Deleted("authentication_credentials"));
        Assert.Equal(seed.Challenges, Deleted("authentication_challenges"));
        Assert.Equal(2, Deleted("one_time_intents"));
        Assert.Equal(seed.Limits, Deleted("action_limits"));
        Assert.Equal(
            seed.ActionConfirmations,
            Deleted("authentication_action_confirmations")
        );
        Assert.Equal(
            seed.RememberedFactors,
            Deleted("authentication_remembered_factors")
        );
        Assert.Equal(
            seed.AccessContext,
            Deleted("authentication_access_context")
        );
        // Blocks are kept with their author key removed, not deleted.
        SubjectErasureStoreReport blocks = report.Stores.Single(item =>
            item.Store == "authentication_network_zones"
        );
        Assert.Equal(0, blocks.Deleted);
        Assert.Equal(seed.BlockAuthors, blocks.Redacted);
        Assert.Equal(1, Deleted("authentication_accounts"));
        Assert.Equal(
            seed.AuditRows,
            report
                .Stores.Single(item => item.Store == "authentication_audit")
                .Kept
        );

        await h.AssertNothingOfAAsync();
        Dictionary<string, string?> authors = await h.BlockAuthorsAsync();
        Assert.Equal(
            ["a-one", "a-staff", "a-two", "b-one", "nobody"],
            authors.Keys.Order()
        );
        Assert.Equal(h.KeyB, authors["b-one"]);
        Assert.Null(authors["a-one"]);
        Assert.Null(authors["a-two"]);
        Assert.Null(authors["a-staff"]);
        Assert.Null(authors["nobody"]);
        Assert.Equal(2, await h.BlockVersionAsync("a-one"));
        Assert.Equal(1, await h.BlockVersionAsync("b-one"));
        Assert.Equal(other, await h.OtherSubjectSnapshotAsync());
        Assert.True(await h.PairRowExistsAsync());
        // Audit detail rows stay with their kept events.
        Assert.Equal(1, await h.ActionDetailRowsAsync(h.KeyA));

        AuthenticationAuditRecord erased = await h.EventAsync(report.ErasureId);
        Assert.Equal("Authentication.SubjectErased", erased.EventCode);
        Assert.Equal(h.KeyA, erased.AccountKey);
        Assert.Equal("staff-1", erased.ActorKey);
        Assert.Equal(seed.AuditRows + 1, await h.AuditRowsAsync(h.KeyA));
        await using (ErasureContext context = h.F.CreateDbContext())
        {
            Assert.False(
                await context
                    .Set<AuthenticationAccessContextRecord>()
                    .AnyAsync(row => row.AuditId == report.ErasureId)
            );
        }

        // Test 3: the chain keeps verifying with the event in it. The head is
        // signed so the tail after the earlier checkpoint is covered too.
        await h.F.SealAsync();
        Assert.NotNull(await h.F.SignHeadAsync());
        Assert.True((await h.F.VerifyAsync()).IsValid);
        Assert.Equal(
            "Access:default",
            (await h.F.ChainAsync(report.ErasureId)).ChainId
        );
    }

    private static async Task Idempotent(bool postgres)
    {
        await using ErasureHarness h = await ErasureHarness.CreateAsync(
            postgres
        );
        await h.SeedAsync();
        var id = Guid.NewGuid();
        await h.Eraser()
            .EraseAsync(new(h.A, "staff-1") { ErasureId = id }, default);
        string after = await h.SnapshotAsync();

        SubjectErasureReport again = await h.Eraser()
            .EraseAsync(new(h.A, "staff-1") { ErasureId = id }, default);

        Assert.Equal(SubjectErasureStatus.Completed, again.Status);
        Assert.False(again.EventWritten);
        Assert.All(again.Stores, store =>
        {
            Assert.Equal(0, store.Deleted);
            Assert.Equal(0, store.Redacted);
        });
        Assert.Equal(after, await h.SnapshotAsync());

        SubjectErasureReport third = await h.Eraser()
            .EraseAsync(new(h.A, "staff-1"), default);
        Assert.True(third.EventWritten);
        Assert.All(third.Stores, store => Assert.Equal(0, store.Deleted));
        Assert.Equal(2, await h.ErasureEventsAsync());
        await h.F.SealAsync();
        Assert.True((await h.F.VerifyAsync()).IsValid);
    }

    private static async Task Concurrent(bool postgres)
    {
        await using ErasureHarness h = await ErasureHarness.CreateAsync(
            postgres
        );
        await h.SeedAsync();
        var id = Guid.NewGuid();

        SubjectErasureRequest request = new(h.A, "staff-1")
        {
            ErasureId = id,
            ActorKeys = ["staff-a"],
            Logins = ["a@example.invalid"],
        };
        SubjectErasureReport[] reports = await Task.WhenAll(
            Task.Run(() => h.Eraser().EraseAsync(request, default)),
            Task.Run(() => h.Eraser().EraseAsync(request, default))
        );

        Assert.All(reports, report =>
            Assert.NotEqual(SubjectErasureStatus.Refused, report.Status)
        );
        Assert.Single(reports, report => report.EventWritten);
        Assert.Equal(1, await h.ErasureEventsAsync());
        await h.AssertNothingOfAAsync();
    }

    private static async Task ReusedId(bool postgres)
    {
        await using ErasureHarness h = await ErasureHarness.CreateAsync(
            postgres
        );
        await h.SeedAsync();
        Guid created = (await h.F.AuditsAsync())
            .First(row => row.EventCode == "Authentication.SessionCreated")
            .Id;
        string before = await h.SnapshotAsync();
        var probe = new ThrowingStore();

        SubjectErasureReport report = await h.Eraser(stores: [probe])
            .EraseAsync(new(h.A, "staff-1") { ErasureId = created }, default);

        Assert.Equal(SubjectErasureStatus.Refused, report.Status);
        Assert.Equal(SubjectErasureErrors.InvalidRequest, report.ErrorCode);
        Assert.Equal(0, probe.Calls);
        Assert.Equal(before, await h.SnapshotAsync());
    }

    private static string[] Shape(SubjectErasureReport report) =>
        [
            .. report.Stores.Select(store =>
                JsonSerializer.Serialize(
                    store with
                    {
                        Kept =
                            store.Store == "authentication_audit"
                                ? 0
                                : store.Kept,
                    }
                )
            ),
        ];

    // Stands in for the legacy session stage and records the user id it was
    // asked to erase.
    private sealed class LegacyScopeStore : ISubjectErasureStore
    {
        public List<Guid?> Seen { get; } = [];

        public string Name => "test.legacy";

        public SubjectErasureStage Stage => SubjectErasureStage.Legacy;

        public Task<ImmutableArray<SubjectErasureStoreReport>> EraseAsync(
            SubjectErasureScope scope,
            CancellationToken cancellationToken
        )
        {
            Seen.Add(scope.LegacyTokenUserId);
            return Task.FromResult<ImmutableArray<SubjectErasureStoreReport>>([
                new(Name, "test_legacy", SubjectErasureOutcome.Done),
            ]);
        }
    }

    private sealed class OtherIntentStore : IExternalLoginIntentStore
    {
        public Task CreateAsync(
            ExternalLoginIntent intent,
            CancellationToken cancellationToken
        ) => Task.CompletedTask;

        public Task<ExternalLoginIntent?> TryConsumeAsync(
            string intentId,
            ExternalProviderBinding provider,
            string browserBindingHash,
            DateTimeOffset now,
            CancellationToken cancellationToken
        ) => Task.FromResult<ExternalLoginIntent?>(null);
    }

    private sealed class OtherAccessPolicyStore : IAccessPolicyStore
    {
        public Task<AccessTenantPolicy> GetTenantPolicyAsync(
            string tenantId,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task<AccessTenantSettings> GetTenantSettingsAsync(
            string tenantId,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task PutTenantSettingsAsync(
            string tenantId,
            AccessTenantSettings settings,
            AccessChangeContext change,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task PutZoneAsync(
            string tenantId,
            TenantNetworkZone zone,
            AccessChangeContext change,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task<bool> DeleteZoneAsync(
            string tenantId,
            string zoneId,
            AccessChangeContext change,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task PutRuleAsync(
            string tenantId,
            AccessRule rule,
            AccessChangeContext change,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task<bool> DeleteRuleAsync(
            string tenantId,
            string ruleId,
            AccessChangeContext change,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task PutCountriesAsync(
            string tenantId,
            CountryConditions countries,
            AccessChangeContext change,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task<ImmutableArray<SourceBlock>> ListBlocksAsync(
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task PutBlockAsync(
            SourceBlock block,
            AccessChangeContext change,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task<bool> DeleteBlockAsync(
            string blockId,
            AccessChangeContext change,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();
    }

    private sealed class OtherRememberedStore : IRememberedFactorStore
    {
        public Task<RememberedFactorGrant> IssueAsync(
            RememberedFactorIssue issue,
            DateTimeOffset now,
            CancellationToken cancellationToken = default
        ) => throw new NotSupportedException();

        public Task<RememberedFactorGrant?> FindAsync(
            string secretHash,
            CancellationToken cancellationToken = default
        ) => throw new NotSupportedException();

        public Task<RememberedFactorGrant?> FindByIdAsync(
            Guid id,
            CancellationToken cancellationToken = default
        ) => throw new NotSupportedException();

        public Task<bool> RecordUsedAsync(
            RememberedFactorGrant grant,
            DateTimeOffset now,
            CancellationToken cancellationToken = default
        ) => throw new NotSupportedException();

        public Task RecordRejectedAsync(
            RememberedFactorGrant grant,
            RememberedFactorRejection reason,
            DateTimeOffset now,
            CancellationToken cancellationToken = default
        ) => throw new NotSupportedException();

        public Task<bool> RevokeAsync(
            RememberedFactorGrant grant,
            DateTimeOffset now,
            CancellationToken cancellationToken = default
        ) => throw new NotSupportedException();

        public Task<int> RevokeAllAsync(
            AuthenticationSubject subject,
            DateTimeOffset now,
            CancellationToken cancellationToken = default
        ) => throw new NotSupportedException();

        public Task<int> PurgeAsync(
            DateTimeOffset now,
            CancellationToken cancellationToken = default
        ) => throw new NotSupportedException();
    }

    private sealed class OtherConfirmationStore : IActionConfirmationStore
    {
        public Task<ActionIssueOutcome> IssueAsync(
            ActionChallengeRequest request,
            DateTimeOffset now,
            CancellationToken cancellationToken = default
        ) => throw new NotSupportedException();

        public Task<ActionChallenge?> FindChallengeAsync(
            string challengeId,
            AuthenticationSubject subject,
            Guid sessionId,
            DateTimeOffset now,
            CancellationToken cancellationToken = default
        ) => throw new NotSupportedException();

        public Task<ActionMismatchOutcome> RecordMismatchAsync(
            ActionChallenge challenge,
            DateTimeOffset now,
            CancellationToken cancellationToken = default
        ) => throw new NotSupportedException();

        public Task<ActionTicket?> VerifyAsync(
            ActionChallenge challenge,
            ActionVerification verification,
            DateTimeOffset now,
            CancellationToken cancellationToken = default
        ) => throw new NotSupportedException();

        public Task<ActionTicketLookup> FindTicketAsync(
            string ticket,
            AuthenticationSubject subject,
            Guid sessionId,
            DateTimeOffset now,
            CancellationToken cancellationToken = default
        ) => throw new NotSupportedException();

        public Task RecordRejectedTicketAsync(
            ActionTicketLookup lookup,
            AuthenticationSubject subject,
            Guid sessionId,
            DateTimeOffset now,
            CancellationToken cancellationToken = default
        ) => throw new NotSupportedException();

        public Task<ActionConsumption> ConsumeAsync(
            ActionConsumeRequest request,
            DateTimeOffset now,
            CancellationToken cancellationToken = default
        ) => throw new NotSupportedException();

        public Task<int> PurgeAsync(
            DateTimeOffset now,
            CancellationToken cancellationToken = default
        ) => throw new NotSupportedException();
    }

    private sealed class OtherLimiter : IActionLimiter
    {
        public Task<Result> TryAcquireAsync(
            IReadOnlyList<ActionLimitKey> keys,
            DateTimeOffset now,
            CancellationToken cancellationToken = default
        ) => Task.FromResult(Result.Success());
    }

    private sealed class TwoPassMailStore : ISubjectErasureStore
    {
        public int Calls { get; private set; }

        public string Name => "test.mail";

        public SubjectErasureStage Stage => SubjectErasureStage.Mail;

        public Task<ImmutableArray<SubjectErasureStoreReport>> EraseAsync(
            SubjectErasureScope scope,
            CancellationToken cancellationToken
        )
        {
            Calls++;
            SubjectErasureStoreReport report =
                Calls == 1
                    ? new(Name, "test_mail", SubjectErasureOutcome.Partial)
                    {
                        Redacted = 2,
                        Pending = 1,
                        Unreadable = 1,
                    }
                    : new(Name, "test_mail", SubjectErasureOutcome.Done)
                    {
                        Redacted = 1,
                    };
            return Task.FromResult<ImmutableArray<SubjectErasureStoreReport>>([
                report,
            ]);
        }
    }

    // Answers each mail pass with the next scripted report.
    private sealed class ScriptedMailStore(
        params SubjectErasureStoreReport[] passes
    ) : ISubjectErasureStore
    {
        private int _calls;

        public string Name => "test.scripted";

        public SubjectErasureStage Stage => SubjectErasureStage.Mail;

        public Task<ImmutableArray<SubjectErasureStoreReport>> EraseAsync(
            SubjectErasureScope scope,
            CancellationToken cancellationToken
        ) =>
            Task.FromResult<ImmutableArray<SubjectErasureStoreReport>>([
                passes[_calls++],
            ]);
    }

    // Records the earlier store reports of every call.
    private sealed class RecordingParticipant(
        string name,
        SubjectErasureStage stage,
        ImmutableArray<string> stores
    ) : ISubjectErasureParticipant
    {
        public bool Throw { get; set; }

        public int Calls { get; private set; }

        public List<ImmutableArray<SubjectErasureStoreReport>> Seen { get; } =
        [];

        public string Name => name;

        public SubjectErasureStage Stage => stage;

        public ImmutableArray<string> Stores => stores;

        public Task<ImmutableArray<SubjectErasureStoreReport>> EraseAsync(
            SubjectErasureContext context,
            CancellationToken cancellationToken
        )
        {
            Calls++;
            Seen.Add(context.EarlierStores);
            return Throw
                ? throw new InvalidOperationException("participant down")
                : Task.FromResult<ImmutableArray<SubjectErasureStoreReport>>([
                    .. stores.Select(store => new SubjectErasureStoreReport(
                        name,
                        store,
                        SubjectErasureOutcome.Done
                    )
                    {
                        Deleted = 1,
                    }),
                ]);
        }
    }

    private sealed class DelayingStore : ISubjectErasureStore
    {
        public string Name => "test.delaying";

        public SubjectErasureStage Stage => SubjectErasureStage.Detection;

        public Task<ImmutableArray<SubjectErasureStoreReport>> EraseAsync(
            SubjectErasureScope scope,
            CancellationToken cancellationToken
        ) =>
            Task.FromResult<ImmutableArray<SubjectErasureStoreReport>>([
                new(Name, "signals", SubjectErasureOutcome.Done)
                {
                    RerunAfter = TimeSpan.FromMinutes(1),
                },
            ]);
    }

    private sealed class ThrowingStore : ISubjectErasureStore
    {
        public bool Throw { get; set; }

        public int Calls { get; private set; }

        public string Name => "test.failing";

        public SubjectErasureStage Stage => SubjectErasureStage.Detection;

        public Task<ImmutableArray<SubjectErasureStoreReport>> EraseAsync(
            SubjectErasureScope scope,
            CancellationToken cancellationToken
        )
        {
            Calls++;
            return Throw
                ? throw new InvalidOperationException("secret failure")
                : Task.FromResult<ImmutableArray<SubjectErasureStoreReport>>([
                    new(Name, "test", SubjectErasureOutcome.Done),
                ]);
        }
    }

    // Writes the account row again in the second mail pass, after the
    // identity stage, as a login by a subject still resolved would.
    private sealed class RecreatingStore(ErasureHarness harness)
        : ISubjectErasureStore
    {
        private int _calls;

        public bool Recreated { get; private set; }

        public string Name => "test.recreate";

        public SubjectErasureStage Stage => SubjectErasureStage.Mail;

        public async Task<ImmutableArray<SubjectErasureStoreReport>> EraseAsync(
            SubjectErasureScope scope,
            CancellationToken cancellationToken
        )
        {
            if (++_calls == 2)
            {
                await harness.AddAccountAsync(scope.AccountKey);
                Recreated = true;
            }
            return [new(Name, "test", SubjectErasureOutcome.Done)];
        }
    }

    private sealed class CancellingParticipant(CancellationTokenSource? cancel)
        : ISubjectErasureParticipant
    {
        public string Name => "product.cancel";

        public SubjectErasureStage Stage => SubjectErasureStage.Product;

        public ImmutableArray<string> Stores => ["users"];

        public async Task<ImmutableArray<SubjectErasureStoreReport>> EraseAsync(
            SubjectErasureContext context,
            CancellationToken cancellationToken
        )
        {
            if (cancel is not null)
            {
                await cancel.CancelAsync();
            }
            cancellationToken.ThrowIfCancellationRequested();
            return [new(Name, "users", SubjectErasureOutcome.Done)];
        }
    }

    // The product's login resolution: a login maps to the account that
    // uses it now, or to nothing.
    private sealed class LoginOwners(
        Dictionary<string, AuthenticationSubject> owners
    ) : IAuthenticationAccountResolver
    {
        public bool Throw { get; set; }

        public List<string> Asked { get; } = [];

        public Task<AuthenticationSubject?> FindByLoginAsync(
            string login,
            CancellationToken cancellationToken
        )
        {
            Asked.Add(login);
            if (Throw)
            {
                throw new InvalidOperationException("resolver down");
            }
            return Task.FromResult(
                owners
                    .Where(owner =>
                        string.Equals(
                            owner.Key,
                            login,
                            StringComparison.OrdinalIgnoreCase
                        )
                    )
                    .Select(owner => (AuthenticationSubject?)owner.Value)
                    .FirstOrDefault()
            );
        }
    }

    private sealed class ProductParticipant(
        ImmutableArray<string> stores,
        string? reports,
        int deleted = 1
    ) : ISubjectErasureParticipant
    {
        public List<SubjectErasureRequest> Requests { get; } = [];

        public string Name =>
            reports == "elsewhere" ? "product.liar" : "product.honest";

        public SubjectErasureStage Stage => SubjectErasureStage.Product;

        public ImmutableArray<string> Stores => stores;

        public Task<ImmutableArray<SubjectErasureStoreReport>> EraseAsync(
            SubjectErasureContext context,
            CancellationToken cancellationToken
        )
        {
            Requests.Add(context.Request);
            return Task.FromResult<ImmutableArray<SubjectErasureStoreReport>>(
                reports is null
                    ? []
                    :
                    [
                        new("any", reports, SubjectErasureOutcome.Done)
                        {
                            Deleted = deleted,
                        },
                    ]
            );
        }
    }

    private sealed class RegisteredParticipant : ISubjectErasureParticipant
    {
        public string Name => "product.registered";

        public SubjectErasureStage Stage => SubjectErasureStage.Product;

        public ImmutableArray<string> Stores => ["users"];

        public Task<ImmutableArray<SubjectErasureStoreReport>> EraseAsync(
            SubjectErasureContext context,
            CancellationToken cancellationToken
        ) =>
            Task.FromResult<ImmutableArray<SubjectErasureStoreReport>>([
                new(Name, "users", SubjectErasureOutcome.Done),
            ]);
    }

    private sealed class ReservedParticipant : ISubjectErasureParticipant
    {
        public string Name => "product.reserved";

        public SubjectErasureStage Stage => SubjectErasureStage.Identity;

        public ImmutableArray<string> Stores => ["users"];

        public Task<ImmutableArray<SubjectErasureStoreReport>> EraseAsync(
            SubjectErasureContext context,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();
    }

    // Proves every legacy key and records the scopes it is asked to erase.
    private sealed class LegacyIdentity : ISubjectErasureIdentity
    {
        public List<SubjectErasureScope> Erased { get; } = [];

        public Task<SubjectErasurePreflight> PreflightAsync(
            SubjectErasureScope scope,
            CancellationToken cancellationToken
        ) => Task.FromResult(new SubjectErasurePreflight(false, null, 0));

        public Task<SubjectErasureIdentityResult> EraseAsync(
            SubjectErasureScope scope,
            string actorKey,
            SubjectErasurePreflight preflight,
            CancellationToken cancellationToken
        )
        {
            Erased.Add(scope);
            return Task.FromResult(new SubjectErasureIdentityResult([], true));
        }

        public Task<bool> AccountExistsAsync(
            string accountKey,
            CancellationToken cancellationToken
        ) => Task.FromResult(false);

        public Task<LegacySubjectBinding> BindLegacyAsync(
            string authority,
            string legacyUserId,
            string accountKey,
            string? tenantPartition,
            CancellationToken cancellationToken
        ) =>
            Task.FromResult(
                new LegacySubjectBinding(LegacySubjectProof.Proven, false)
            );
    }

    private sealed class ConfirmingAuthorizer : ILegacySubjectErasureAuthorizer
    {
        public Task<bool> ConfirmAsync(
            LegacySubjectErasureRequest request,
            CancellationToken cancellationToken
        ) => Task.FromResult(true);
    }

    // Names one legacy account key as a decoy; a legacy run asks nothing else.
    private sealed class LegacyDecoyCatalog(string accountKey, Guid entry)
        : IDecoyCatalog
    {
        public bool IsDecoySubject(AuthenticationSubject subject) => false;

        public bool TryFindAccount(
            AuthenticationSubject subject,
            out Guid entryId
        )
        {
            entryId = Guid.Empty;
            return false;
        }

        public bool IsDecoyLogin(string login) => false;

        public bool TryFindLogin(string login, out Guid entryId)
        {
            entryId = Guid.Empty;
            return false;
        }

        public bool IsDecoyAccountKey(string key) => key == accountKey;

        public DecoyEntry? FindCredential(string selector) => null;

        public DecoyExclusions GetExclusions(string placementKey) =>
            throw new NotSupportedException();

        public DecoyExclusions GetAllExclusions() =>
            throw new NotSupportedException();

        public int Count(
            DecoyKind kind,
            Func<string, bool>? placementFilter = null
        ) => 0;

        public Task RefreshAsync(CancellationToken cancellationToken) =>
            Task.CompletedTask;

        public Task<DecoyLookup> FindAccountFreshAsync(
            AuthenticationSubject subject,
            CancellationToken cancellationToken
        ) => Task.FromResult(DecoyLookup.NotDecoy);

        public Task<DecoyLookup> FindAccountKeyFreshAsync(
            string key,
            CancellationToken cancellationToken
        ) =>
            Task.FromResult(
                key == accountKey
                    ? new DecoyLookup(DecoyLookupResult.Decoy, entry)
                    : DecoyLookup.NotDecoy
            );
    }

    private sealed class NoIdentity : ISubjectErasureIdentity
    {
        public Task<SubjectErasurePreflight> PreflightAsync(
            SubjectErasureScope scope,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task<SubjectErasureIdentityResult> EraseAsync(
            SubjectErasureScope scope,
            string actorKey,
            SubjectErasurePreflight preflight,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task<bool> AccountExistsAsync(
            string accountKey,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task<LegacySubjectBinding> BindLegacyAsync(
            string authority,
            string legacyUserId,
            string accountKey,
            string? tenantPartition,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();
    }

    private sealed class CaseInsensitiveContext(
        DbContextOptions<CaseInsensitiveContext> options
    ) : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            modelBuilder.ApplyConfiguration(
                new AuthenticationAccountConfiguration()
            );
            modelBuilder.ApplyConfiguration(
                new AuthenticationAuditConfiguration()
            );
            modelBuilder.ApplyConfiguration(new OneTimeIntentConfiguration());
            modelBuilder
                .Entity<OneTimeIntentRecord>()
                .Property(row => row.UserId)
                .UseCollation("NOCASE");
        }
    }

    private sealed class CaseInsensitiveFactory(
        DbContextOptions<CaseInsensitiveContext> options
    ) : IDbContextFactory<CaseInsensitiveContext>
    {
        public CaseInsensitiveContext CreateDbContext() => new(options);
    }
}
